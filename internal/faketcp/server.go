package faketcp

import (
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"kot/internal/crypto"
	"kot/internal/firewall"
	"kot/internal/packet"
	"kot/internal/rawlink"
	"kot/pkg/transport"
)

var _ transport.ServerPacketConn = (*ServerConn)(nil)

type ServerConfig struct {
	Env                rawlink.NetEnv
	ListenPort         uint16
	ListenPorts        []uint16            // optional multi-port list (overrides ListenPort when non-empty)
	ListenPortRanges   []rawlink.PortRange // optional O(1) port intervals (combined with ListenPorts/ListenPort)
	DualStack          bool                // accept both IPv4 and IPv6 clients on listen port(s) and reply from pkt.DstIP
	SharePort          bool                // share listen port(s) natively with an existing kernel TCP service (e.g. Caddy) via NFQUEUE
	SharePorts         []uint16            // optional subset of ListenPorts in share_port mode; nil/empty means all ListenPorts
	SharePortRanges    []rawlink.PortRange // optional O(1) share_port intervals; nil/empty means all ListenPortRanges
	ShareDestroyOrphan bool                // tear down hijacked orphan kernel sockets via NETLINK_SOCK_DIAG SOCK_DESTROY
	ShareVerdict       func(packetID uint32, verdict uint32, mark uint32)
	PSK                []byte
	Cipher             string
	TLS                crypto.TLSOptions
	FallbackAddr       string // optional real HTTPS fallback target for unauthenticated active probes
	OutboundInterface  string // optional egress interface name for fallback dials
	VerifyChecksum     bool
	PendingLimit       int
	PendingTimeout     time.Duration
	SessionTimeout     time.Duration
	Hooks              Hooks
	// Optional deterministic ISN for testing 32-bit sequence wrap-around.
	InitialSeq *uint32
}

const (
	maxPendingTLSClientHello   = 4096
	maxPendingTLSOOO           = 4
	maxShareNFQHeld            = 16
	shareNFQTimeout            = 150 * time.Millisecond
	minShareTLSSeg1Bytes       = 1180
	cachedAuthRetryMinInterval = 100 * time.Millisecond
)

type nfqHeldPkt struct {
	id    uint32
	seq   uint32
	rawIP []byte // non-nil only while awaiting kernel SYN-ACK replay
}

type pendingEntry struct {
	mu           sync.Mutex
	localPort    uint16
	srcMAC       [6]byte
	tpl          packet.HeaderTemplate
	peerOffer    packet.TCPOptions
	kernelWScale int8   // -1 until observed on kernel SYN-ACK in share_port mode
	kernelMSS    uint16 // observed on kernel SYN-ACK in share_port mode
	kernelTS     bool   // observed on kernel SYN-ACK in share_port mode
	tsOffset     uint32
	ipID         atomic.Uint32
	isnC         uint32
	isnS         uint32
	synAckSeen   bool
	createdAt    time.Time
	chReasm      tlsRecordReassembler
	nfqHeld      []nfqHeldPkt
	nfqFirstAt   time.Time
}

type activePeer struct {
	mu     sync.Mutex
	key    PeerKey
	addr   net.Addr // pre-boxed net.Addr to avoid RX heap allocs
	srcMAC [6]byte
	cipher *crypto.SessionCipher
	tcpSession
	authSeq          uint32
	clientAuthSeq    uint32
	createdAt        time.Time
	cachedServerAuth []byte
	hasCachedAuth    atomic.Bool
	lastSeen         atomic.Int64
	lastAuthRx       atomic.Int64
	lastAuthReplyNs  atomic.Int64
	peerMSS          uint16
	localMSS         uint16
}

type rxDecryptJob struct {
	peer  *activePeer
	seq   uint32
	buf   *[packet.MaxFrameSize]byte
	n     int
	nowNs int64
}

type serverLinkBundle struct {
	link  rawlink.RawLink
	batch rawlink.BatchWriter
	gso   rawlink.GSOBatchWriter
}

type serverPortConfig struct {
	singlePort         bool
	singleListenPort   uint16
	listenRanges       []rawlink.PortRange
	sharePort          bool
	shareRanges        []rawlink.PortRange
	shareDestroyOrphan bool
	shareVerdict       func(uint32, uint32, uint32)
}

type serverRuntimeConfig struct {
	psk               []byte
	cipher            string
	tls               crypto.TLSOptions
	fallbackAddr      string
	outboundInterface string
}

type ServerConn struct {
	cfg       ServerConfig
	portCfg   atomic.Pointer[serverPortConfig]
	rtCfg     atomic.Pointer[serverRuntimeConfig]
	linkSnap  atomic.Pointer[serverLinkBundle]
	localAddr *PeerAddr
	localMTU  int
	pool      *packet.FramePool

	mu            sync.RWMutex
	pending       map[PeerKey]*pendingEntry
	active        map[PeerKey]*activePeer
	activeSnap    atomic.Pointer[map[PeerKey]*activePeer]
	fallbacks     map[PeerKey]*fallbackPeer
	fallbackCount atomic.Int32
	coarseNowNs   atomic.Int64

	rxWorkers       []chan rxDecryptJob
	rxInFlight      []atomic.Int32
	rxCh            chan rxItem
	readDL          *deadlineSignal
	peerCloseFn     atomic.Pointer[func(net.Addr)]
	datagramHandler atomic.Pointer[transport.DatagramHandler]
	closeMu         sync.Mutex
	closed          bool
	closedAtomic    atomic.Bool
	readErr         error
	onDead          atomic.Pointer[func(error)]
	doneCh          chan struct{}
}

func buildServerPortConfig(listenPort uint16, listenPorts []uint16, listenRanges []rawlink.PortRange, sharePorts []uint16, shareRanges []rawlink.PortRange, sharePort, shareDestroyOrphan bool, shareVerdict func(uint32, uint32, uint32)) (*serverPortConfig, uint16) {
	var rawListen []rawlink.PortRange
	rawListen = append(rawListen, listenRanges...)
	for _, p := range listenPorts {
		if p != 0 {
			rawListen = append(rawListen, rawlink.PortRange{Start: p, End: p})
		}
	}
	if len(rawListen) == 0 && listenPort != 0 {
		rawListen = append(rawListen, rawlink.PortRange{Start: listenPort, End: listenPort})
	}
	normListen := rawlink.CoalescePortRanges(rawListen)
	singlePort := len(normListen) == 1 && normListen[0].Start == normListen[0].End
	var primaryPort uint16
	if len(normListen) > 0 {
		primaryPort = normListen[0].Start
	}
	var normShare []rawlink.PortRange
	if sharePort && (len(sharePorts) > 0 || len(shareRanges) > 0) {
		var rawShare []rawlink.PortRange
		rawShare = append(rawShare, shareRanges...)
		for _, p := range sharePorts {
			if p != 0 {
				rawShare = append(rawShare, rawlink.PortRange{Start: p, End: p})
			}
		}
		normShare = rawlink.CoalescePortRanges(rawShare)
	}
	return &serverPortConfig{
		singlePort:         singlePort,
		singleListenPort:   primaryPort,
		listenRanges:       normListen,
		sharePort:          sharePort,
		shareRanges:        normShare,
		shareDestroyOrphan: shareDestroyOrphan,
		shareVerdict:       shareVerdict,
	}, primaryPort
}

func portInRanges(ranges []rawlink.PortRange, port uint16) bool {
	for _, r := range ranges {
		if port < r.Start {
			return false
		}
		if port <= r.End {
			return true
		}
	}
	return false
}

func (s *ServerConn) currentLink() *serverLinkBundle {
	return s.linkSnap.Load()
}

func (s *ServerConn) writeLinkPacket(data []byte) error {
	lb := s.linkSnap.Load()
	if lb == nil || lb.link == nil {
		return ErrConnClosed
	}
	return lb.link.WritePacketData(data)
}

func (s *ServerConn) currentPortCfg() *serverPortConfig {
	return s.portCfg.Load()
}

func (s *ServerConn) currentRuntimeCfg() *serverRuntimeConfig {
	return s.rtCfg.Load()
}

// UpdateRuntimeConfig atomically updates PSK, cipher, TLS options, fallback address,
// and outbound interface for subsequent handshakes without disrupting active sessions.
func (s *ServerConn) UpdateRuntimeConfig(psk []byte, cipher string, tlsOpts crypto.TLSOptions, fallbackAddr, outboundIface string) {
	prev := s.rtCfg.Load()
	if cipher == "" {
		cipher = crypto.CipherAuto
	}
	if tlsOpts.Cipher == "" {
		tlsOpts.Cipher = cipher
	}
	if tlsOpts.Flights == nil {
		if prev != nil && prev.tls.Flights != nil {
			tlsOpts.Flights = prev.tls.Flights
		} else {
			tlsOpts.Flights = crypto.NewTLSFlightStore()
		}
	}
	pskCopy := append([]byte(nil), psk...)
	next := &serverRuntimeConfig{
		psk:               pskCopy,
		cipher:            cipher,
		tls:               tlsOpts,
		fallbackAddr:      fallbackAddr,
		outboundInterface: outboundIface,
	}
	s.rtCfg.Store(next)
}

// SwapListenConfig performs a Make-Before-Break replacement of the raw packet link
// and listen/share port sets while keeping existing active sessions alive.
func (s *ServerConn) SwapListenConfig(
	newLink rawlink.RawLink,
	listenPorts, sharedPorts []uint16,
	sharePort, shareDestroyOrphan bool,
	shareVerdict func(uint32, uint32, uint32),
) {
	s.SwapListenRangesConfig(newLink, listenPorts, nil, sharedPorts, nil, sharePort, shareDestroyOrphan, shareVerdict)
}

// SwapListenRangesConfig performs a Make-Before-Break replacement of the raw packet
// link and O(1) listen/share port intervals while keeping active sessions alive.
func (s *ServerConn) SwapListenRangesConfig(
	newLink rawlink.RawLink,
	listenPorts []uint16, listenRanges []rawlink.PortRange,
	sharedPorts []uint16, sharedRanges []rawlink.PortRange,
	sharePort, shareDestroyOrphan bool,
	shareVerdict func(uint32, uint32, uint32),
) {
	s.closeMu.Lock()
	if s.closed {
		s.closeMu.Unlock()
		if newLink != nil {
			_ = newLink.Close()
		}
		return
	}
	pc, primaryPort := buildServerPortConfig(0, listenPorts, listenRanges, sharedPorts, sharedRanges, sharePort, shareDestroyOrphan, shareVerdict)
	if primaryPort == 0 {
		if prev := s.portCfg.Load(); prev != nil {
			primaryPort = prev.singleListenPort
		}
	}
	if newLink == nil {
		s.portCfg.Store(pc)
		s.closeMu.Unlock()
		return
	}
	bw, _ := newLink.(rawlink.BatchWriter)
	gso, _ := newLink.(rawlink.GSOBatchWriter)
	newLB := &serverLinkBundle{link: newLink, batch: bw, gso: gso}
	oldLB := s.linkSnap.Swap(newLB)
	s.portCfg.Store(pc)
	s.closeMu.Unlock()

	if oldLB == nil || oldLB.link != newLink {
		go s.readLoop(newLB)
	}
	if oldLB != nil && oldLB.link != nil && oldLB.link != newLink {
		_ = oldLB.link.Close()
	}
}

func ListenServer(link rawlink.RawLink, cfg ServerConfig) (*ServerConn, error) {
	if cfg.Env.LocalIP.IsValid() {
		cfg.Env.LocalIP = cfg.Env.LocalIP.Unmap()
	}
	if cfg.Cipher == "" {
		cfg.Cipher = crypto.CipherAuto
	}
	if cfg.TLS.Cipher == "" {
		cfg.TLS.Cipher = cfg.Cipher
	}
	if cfg.PendingLimit <= 0 {
		cfg.PendingLimit = 4096
	}
	if cfg.PendingTimeout <= 0 {
		cfg.PendingTimeout = 5 * time.Second
	}
	if cfg.SessionTimeout <= 0 {
		cfg.SessionTimeout = 90 * time.Second
	}
	if cfg.TLS.Flights == nil {
		cfg.TLS.Flights = crypto.NewTLSFlightStore()
	}

	nWorkers := defaultRXWorkerCount()
	var workers []chan rxDecryptJob
	var inFlight []atomic.Int32
	if nWorkers > 0 {
		workers = make([]chan rxDecryptJob, nWorkers)
		inFlight = make([]atomic.Int32, nWorkers)
		for i := range workers {
			workers[i] = make(chan rxDecryptJob, 4096)
		}
	}

	pc, primaryPort := buildServerPortConfig(cfg.ListenPort, cfg.ListenPorts, cfg.ListenPortRanges, cfg.SharePorts, cfg.SharePortRanges, cfg.SharePort, cfg.ShareDestroyOrphan, cfg.ShareVerdict)
	if cfg.ListenPort == 0 {
		cfg.ListenPort = primaryPort
	}

	bw, _ := link.(rawlink.BatchWriter)
	gso, _ := link.(rawlink.GSOBatchWriter)
	initLB := &serverLinkBundle{link: link, batch: bw, gso: gso}
	initActive := make(map[PeerKey]*activePeer)
	s := &ServerConn{
		cfg:       cfg,
		localAddr: NewPeerAddr(cfg.Env.LocalIP, primaryPort),
		localMTU:  detectLocalInterfaceMTU(cfg.Env.InterfaceName),
		pool:      packet.NewFramePool(),
		pending:   make(map[PeerKey]*pendingEntry),
		active:    make(map[PeerKey]*activePeer),
		fallbacks: make(map[PeerKey]*fallbackPeer),
		rxWorkers: workers,
		rxInFlight: inFlight,
		rxCh:      make(chan rxItem, 8192),
		readDL:    newDeadlineSignal(),
		doneCh:    make(chan struct{}),
	}
	s.portCfg.Store(pc)
	s.rtCfg.Store(&serverRuntimeConfig{
		psk:               append([]byte(nil), cfg.PSK...),
		cipher:            cfg.Cipher,
		tls:               cfg.TLS,
		fallbackAddr:      cfg.FallbackAddr,
		outboundInterface: cfg.OutboundInterface,
	})
	s.linkSnap.Store(initLB)
	s.activeSnap.Store(&initActive)
	s.coarseNowNs.Store(time.Now().UnixNano())
	for i, ch := range s.rxWorkers {
		go s.rxWorkerLoop(i, ch)
	}
	go s.readLoop(initLB)
	go s.gcLoop()
	return s, nil
}

func (s *ServerConn) PendingCount() int {
	s.mu.RLock()
	n := len(s.pending)
	s.mu.RUnlock()
	return n
}

func (s *ServerConn) ActiveCount() int {
	s.mu.RLock()
	n := len(s.active)
	s.mu.RUnlock()
	return n
}

// SetTLSFlights atomically updates the sampled real-site TLS 1.3 ServerHello flight
// shapes used when answering authenticated TLS-camouflaged clients.
func (s *ServerConn) SetTLSFlights(profiles []crypto.TLSFlightProfile) {
	if rc := s.currentRuntimeCfg(); rc != nil && rc.tls.Flights != nil {
		rc.tls.Flights.Set(profiles)
	}
}

// TLSFlightCount returns the number of active sampled ServerHello flight profiles.
func (s *ServerConn) TLSFlightCount() int {
	if rc := s.currentRuntimeCfg(); rc != nil && rc.tls.Flights != nil {
		return rc.tls.Flights.Count()
	}
	return 0
}

func (s *ServerConn) PeerMAC(key PeerKey) ([6]byte, bool) {
	s.mu.RLock()
	p, ok := s.active[key]
	s.mu.RUnlock()
	if !ok {
		return [6]byte{}, false
	}
	return p.srcMAC, true
}

func (s *ServerConn) publishActiveLocked() {
	snap := make(map[PeerKey]*activePeer, len(s.active))
	for k, v := range s.active {
		snap[k] = v
	}
	s.activeSnap.Store(&snap)
}

func (s *ServerConn) lookupActive(key PeerKey) *activePeer {
	snap := s.activeSnap.Load()
	if ap := (*snap)[key]; ap != nil {
		return ap
	}
	if key.LocalPort != 0 {
		return (*snap)[PeerKey{IP: key.IP, Port: key.Port}]
	}
	return nil
}

func (s *ServerConn) lookupActiveWithLocal(key PeerKey, localPort uint16) *activePeer {
	snap := s.activeSnap.Load()
	if ap := (*snap)[key]; ap != nil {
		return ap
	}
	if key.LocalPort != 0 {
		return (*snap)[PeerKey{IP: key.IP, Port: key.Port}]
	}
	if localPort != 0 {
		return (*snap)[PeerKey{IP: key.IP, Port: key.Port, LocalPort: localPort}]
	}
	return nil
}

func (s *ServerConn) matchesListenPort(port uint16) bool {
	pc := s.currentPortCfg()
	if pc.singlePort {
		return port == pc.singleListenPort
	}
	return portInRanges(pc.listenRanges, port)
}

func (s *ServerConn) matchesLocalIP(ip netip.Addr) bool {
	if s.cfg.DualStack || !s.cfg.Env.LocalIP.IsValid() {
		return true
	}
	if s.cfg.Env.LocalIP.IsUnspecified() {
		return ip.Is6() == s.cfg.Env.LocalIP.Is6()
	}
	return ip == s.cfg.Env.LocalIP
}

func (s *ServerConn) isSharePort(port uint16) bool {
	pc := s.currentPortCfg()
	if !pc.sharePort {
		return false
	}
	if len(pc.shareRanges) == 0 {
		return true
	}
	return portInRanges(pc.shareRanges, port)
}

func (s *ServerConn) peerKey(ip netip.Addr, port, localPort uint16) PeerKey {
	if s.currentPortCfg().singlePort {
		return PeerKey{IP: ip, Port: port}
	}
	return PeerKey{IP: ip, Port: port, LocalPort: localPort}
}

func (s *ServerConn) peerAddr(ip netip.Addr, port, localPort uint16) *PeerAddr {
	if s.currentPortCfg().singlePort {
		return NewPeerAddr(ip, port)
	}
	return NewPeerAddrWithLocal(ip, port, localPort)
}

func (s *ServerConn) effectiveLocalMSS(isV6 bool, kernelMSS uint16) uint16 {
	m := localMTUtoMSS(s.localMTU, isV6)
	if kernelMSS >= 536 && (m == 0 || kernelMSS < m) {
		m = kernelMSS
	}
	return m
}

func (s *ServerConn) readLoop(lb *serverLinkBundle) {
	var parsed packet.ParsedFrame
	var pktCount uint32
	nowNs := time.Now().UnixNano()
	s.coarseNowNs.Store(nowNs)
	exitErr := readPacketLoopErr(lb.link, func(raw []byte) {
		err := packet.ParseFrameDataFast(raw, s.cfg.VerifyChecksum, &parsed)
		if err != nil && !(s.currentPortCfg().sharePort && errors.Is(err, packet.ErrBadTCPChecksum)) {
			return
		}
		isShareSYNACK := s.isSharePort(parsed.SrcPort) &&
			(parsed.Flags&(packet.FlagSYN|packet.FlagACK)) == (packet.FlagSYN|packet.FlagACK)
		if err != nil && !isShareSYNACK {
			return
		}
		if isShareSYNACK {
			if !s.matchesLocalIP(parsed.SrcIP) {
				return
			}
			s.recordKernelSYNACK(&parsed)
			return
		}
		if !s.matchesListenPort(parsed.DstPort) || !s.matchesLocalIP(parsed.DstIP) {
			return
		}
		pktCount++
		if (pktCount & 63) == 0 {
			s.coarseNowNs.Store(time.Now().UnixNano())
		}
		nowNs := s.coarseNowNs.Load()
		if nowNs == 0 {
			nowNs = time.Now().UnixNano()
			s.coarseNowNs.Store(nowNs)
		}
		s.handleFrame(&parsed, nowNs)
	})
	// Only shut down the ServerConn when the currently active link exits;
	// closing a replaced link after SwapListenConfig must leave ServerConn running.
	if s.linkSnap.Load() == lb {
		unexpected := false
		s.closeMu.Lock()
		if !s.closed {
			unexpected = true
			if exitErr == nil {
				exitErr = ErrConnClosed
			}
			s.readErr = exitErr
		}
		s.closeMu.Unlock()
		_ = s.Close()
		if unexpected {
			if fnPtr := s.onDead.Load(); fnPtr != nil && *fnPtr != nil {
				go (*fnPtr)(exitErr)
			}
		}
	}
}

func (s *ServerConn) handleFrame(pkt *packet.ParsedFrame, nowNs int64) {
	// In share_port mode, capture kernel-emitted outgoing SYN-ACKs to learn isnS and L2/L3 tuple.
	if s.isSharePort(pkt.SrcPort) && (pkt.Flags&(packet.FlagSYN|packet.FlagACK)) == (packet.FlagSYN|packet.FlagACK) {
		s.recordKernelSYNACK(pkt)
		return
	}

	key := s.peerKey(pkt.SrcIP, pkt.SrcPort, pkt.DstPort)

	// 1. SYN (without ACK): register in bounded Pending Table and reply SYN-ACK (unless share_port).
	if (pkt.Flags&packet.FlagSYN) != 0 && (pkt.Flags&packet.FlagACK) == 0 {
		s.handleSYN(key, pkt, time.Now())
		return
	}

	// Check active fallback probe relay before normal packet handling (lock-free skip when empty).
	if s.fallbackCount.Load() > 0 {
		s.mu.RLock()
		fp := s.fallbacks[key]
		s.mu.RUnlock()
		if fp != nil {
			s.handleFallbackFrame(fp, pkt)
			return
		}
	}

	// Ignore RST/FIN on server without emitting anything.
	if (pkt.Flags & packet.FlagRST) != 0 {
		return
	}

	if len(pkt.Payload) == 0 {
		// Pure ACK: refresh active peer lastSeen if known.
		if ap := s.lookupActiveWithLocal(key, pkt.DstPort); ap != nil {
			ap.lastSeen.Store(nowNs)
		}
		return
	}

	// Dual-mode active peer dispatch: inspect the authenticated peer's negotiated
	// framing mode rather than requiring strict server-side TLS config parity.
	if ap := s.lookupActiveWithLocal(key, pkt.DstPort); ap != nil {
		if ap.tsEnabled.Load() {
			updatePeerTS(&ap.peerTSVal, pkt.Options)
		}
		if ap.cipher.IsTLSMode() {
			if crypto.IsTLSChangeCipherSpecRecord(pkt.Payload) {
				ap.advanceRcvNxtDirect(pkt.Seq + uint32(len(pkt.Payload)))
				ap.lastSeen.Store(nowNs)
				return
			}
			if pkt.Payload[0] == crypto.TLSRecordHandshake && ap.hasCachedAuth.Load() &&
				pkt.Seq == ap.clientAuthSeq && time.Since(ap.createdAt) < s.cfg.PendingTimeout {
				s.handleClientAuth(key, pkt, time.Now())
				return
			}
			// Ignore late retransmitted ClientHello continuation segments after promotion.
			if ap.hasCachedAuth.Load() && !SeqAfter(pkt.Seq+uint32(len(pkt.Payload)), ap.rcvNxtAtomic.Load()) {
				return
			}
			s.handleDataPeer(key, ap, pkt, nowNs)
			return
		}
		if pkt.Payload[0] == crypto.FrameData {
			s.handleDataPeer(key, ap, pkt, nowNs)
			return
		}
		if pkt.Payload[0] == crypto.FrameClientAuth && ap.hasCachedAuth.Load() &&
			pkt.Seq == ap.clientAuthSeq && time.Since(ap.createdAt) < s.cfg.PendingTimeout {
			s.handleClientAuth(key, pkt, time.Now())
			return
		}
		if !s.isSharePort(pkt.DstPort) && s.cfg.Hooks.OnAuthDrop != nil {
			s.cfg.Hooks.OnAuthDrop()
		}
		return
	}

	// In share_port mode, unauthenticated handshake inspection happens exclusively
	// on the NFQUEUE path so we can hold/drop packets before Caddy sees them.
	if s.isSharePort(pkt.DstPort) {
		return
	}
	// Auto-detect TLS 1.3 ClientHello vs Native ClientAuth (with optional FallbackAddr probe relay).
	s.handleClientAuth(key, pkt, time.Now())
}

// SetPeerCloseHandler registers an optional callback invoked when an active peer
// is closed via an authenticated close notice or evicted by SessionTimeout.
func (s *ServerConn) SetPeerCloseHandler(fn func(net.Addr)) {
	if fn == nil {
		s.peerCloseFn.Store(nil)
		return
	}
	s.peerCloseFn.Store(&fn)
}

// SetPeerGSOAllowed toggles loss-aware TCP GSO super-frame emission for peer.
// When false, flushRun sends individual packets via sendmmsg so a
// single-skb drop never wipes out an 8-packet GSO burst.
func (s *ServerConn) SetPeerGSOAllowed(addr net.Addr, allowed bool) {
	pa, ok := addr.(*PeerAddr)
	if !ok {
		return
	}
	snap := s.activeSnap.Load()
	if snap == nil {
		return
	}
	if peer := (*snap)[pa.Key()]; peer != nil {
		peer.gsoBlocked.Store(!allowed)
	}
}

func (s *ServerConn) notifyPeerClose(addr net.Addr) {
	if addr == nil {
		return
	}
	if s.cfg.Hooks.OnPeerClose != nil {
		s.cfg.Hooks.OnPeerClose(addr)
	}
	if fnPtr := s.peerCloseFn.Load(); fnPtr != nil && *fnPtr != nil {
		(*fnPtr)(addr)
	}
}

func (s *ServerConn) gcLoop() {
	interval := s.cfg.PendingTimeout / 2
	if s.currentPortCfg().sharePort && interval > 100*time.Millisecond {
		interval = 100 * time.Millisecond
	}
	if interval < 20*time.Millisecond {
		interval = 20 * time.Millisecond
	}
	if interval > 250*time.Millisecond {
		interval = 250 * time.Millisecond
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-s.doneCh:
			return
		case now := <-ticker.C:
			s.coarseNowNs.Store(now.UnixNano())
			s.mu.Lock()
			var flushPass []nfqHeldPkt
			for k, pe := range s.pending {
				expired := now.Sub(pe.createdAt) >= s.cfg.PendingTimeout
				pe.mu.Lock()
				nfqTimedOut := len(pe.nfqHeld) > 0 && !pe.nfqFirstAt.IsZero() && now.Sub(pe.nfqFirstAt) >= shareNFQTimeout
				if (expired || nfqTimedOut) && len(pe.nfqHeld) > 0 {
					flushPass = append(flushPass, pe.nfqHeld...)
					pe.nfqHeld = nil
				}
				pe.mu.Unlock()
				if expired || nfqTimedOut {
					delete(s.pending, k)
				}
			}
			activeChanged := false
			var evicted []net.Addr
			for k, ap := range s.active {
				last := time.Unix(0, ap.lastSeen.Load())
				if now.Sub(last) >= s.cfg.SessionTimeout {
					delete(s.active, k)
					activeChanged = true
					evicted = append(evicted, ap.addr)
				}
			}
			if activeChanged {
				s.publishActiveLocked()
			}
			s.mu.Unlock()
			if len(flushPass) > 0 {
				s.releaseHeldNFQ(flushPass, firewall.MarkSharePass)
			}
			for _, addr := range evicted {
				s.notifyPeerClose(addr)
			}
		}
	}
}

func (s *ServerConn) ReadFrom(p []byte) (int, net.Addr, error) {
	return readFromCh(s.rxCh, s.pool, s.readDL, s.doneCh, func() error { return ErrConnClosed }, p)
}

func (s *ServerConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	select {
	case <-s.doneCh:
		return 0, ErrConnClosed
	default:
	}
	pa, ok := addr.(*PeerAddr)
	if !ok {
		return 0, ErrUnknownPeer
	}
	key := pa.Key()
	peer := s.lookupActive(key)
	if peer == nil {
		return 0, ErrUnknownPeer
	}
	n, err := peer.writeSinglePacket(s.pool, peer.cipher, s.writeLinkPacket, p, len(s.rxCh), cap(s.rxCh), func(error) {
		s.mu.Lock()
		delete(s.active, peer.key)
		s.publishActiveLocked()
		s.mu.Unlock()
	})
	if err == nil && s.cfg.Hooks.OnTx != nil {
		s.cfg.Hooks.OnTx(n)
	}
	return n, err
}

// Done is closed when ServerConn shuts down.
func (s *ServerConn) Done() <-chan struct{} {
	return s.doneCh
}

// IsClosed reports whether ServerConn has been closed.
func (s *ServerConn) IsClosed() bool {
	return s.closedAtomic.Load()
}

// Err returns the unexpected readLoop exit error, if any.
func (s *ServerConn) Err() error {
	s.closeMu.Lock()
	err := s.readErr
	s.closeMu.Unlock()
	return err
}

// SetOnDead registers a callback invoked asynchronously once if readLoop exits unexpectedly.
func (s *ServerConn) SetOnDead(fn func(error)) {
	if fn == nil {
		s.onDead.Store(nil)
		return
	}
	s.onDead.Store(&fn)
}

func (s *ServerConn) Close() error {
	var flushPass []nfqHeldPkt
	var activeLink rawlink.RawLink
	s.closeMu.Lock()
	if !s.closed {
		s.closed = true
		s.closedAtomic.Store(true)
		close(s.doneCh)
		if lb := s.linkSnap.Load(); lb != nil && lb.link != nil {
			activeLink = lb.link
		}
		s.mu.Lock()
		for _, fp := range s.fallbacks {
			fp.close()
		}
		for k, pe := range s.pending {
			pe.mu.Lock()
			if len(pe.nfqHeld) > 0 {
				flushPass = append(flushPass, pe.nfqHeld...)
				pe.nfqHeld = nil
			}
			pe.mu.Unlock()
			delete(s.pending, k)
		}
		s.mu.Unlock()
	}
	s.closeMu.Unlock()
	if activeLink != nil {
		_ = activeLink.Close()
	}
	if len(flushPass) > 0 {
		s.releaseHeldNFQ(flushPass, firewall.MarkSharePass)
	}
	for {
		select {
		case item := <-s.rxCh:
			s.pool.Put(item.buf)
		default:
			return nil
		}
	}
}

func (s *ServerConn) LocalAddr() net.Addr { return s.localAddr }

func (s *ServerConn) activePeerByAddr(addr net.Addr) *activePeer {
	pa, ok := addr.(*PeerAddr)
	if !ok || pa == nil {
		return nil
	}
	snap := s.activeSnap.Load()
	if snap == nil {
		return nil
	}
	key := PeerKey{IP: pa.IP.Unmap(), Port: pa.Port, LocalPort: pa.LocalPort}
	if ap := (*snap)[key]; ap != nil {
		return ap
	}
	if key.LocalPort != 0 {
		return (*snap)[PeerKey{IP: key.IP, Port: key.Port}]
	}
	return nil
}

// PeerMSS returns the TCP MSS observed in addr's SYN packet (0 if unavailable).
func (s *ServerConn) PeerMSS(addr net.Addr) int {
	peer := s.activePeerByAddr(addr)
	if peer == nil {
		return 0
	}
	return int(peer.peerMSS)
}

// SafeKCPMTU computes the largest non-fragmenting KCP MTU for addr from the
// passively learned SYN MSS and local NIC/kernel MSS. Returns 0 if unavailable.
func (s *ServerConn) SafeKCPMTU(addr net.Addr, fecEnabled bool) int {
	peer := s.activePeerByAddr(addr)
	if peer == nil {
		return 0
	}
	tlsMode := s.currentRuntimeCfg().tls.Enabled
	if peer.cipher != nil {
		tlsMode = peer.cipher.IsTLSMode()
	}
	return peer.calcSafeKCPMTU(peer.peerMSS, peer.localMSS, tlsMode, fecEnabled)
}

// PeerIsTLSMode reports whether addr uses TLS 1.3 record framing.
func (s *ServerConn) PeerIsTLSMode(addr net.Addr) bool {
	peer := s.activePeerByAddr(addr)
	if peer == nil || peer.cipher == nil {
		return false
	}
	return peer.cipher.IsTLSMode()
}

// PeerLastAuthRxNano returns the Unix nanosecond timestamp of the last
// AEAD-authenticated payload received from addr (0 if unknown).
func (s *ServerConn) PeerLastAuthRxNano(addr net.Addr) int64 {
	peer := s.activePeerByAddr(addr)
	if peer == nil {
		return 0
	}
	return peer.lastAuthRx.Load()
}

// ClosePeer evicts an active peer by address and notifies the peer-close handler.
func (s *ServerConn) ClosePeer(addr net.Addr) {
	pa, ok := addr.(*PeerAddr)
	if !ok || pa == nil {
		return
	}
	key := PeerKey{IP: pa.IP.Unmap(), Port: pa.Port, LocalPort: pa.LocalPort}
	var closedAddr net.Addr
	s.mu.Lock()
	if cur, exists := s.active[key]; exists {
		delete(s.active, key)
		s.publishActiveLocked()
		closedAddr = cur.addr
	}
	s.mu.Unlock()
	if closedAddr != nil {
		s.notifyPeerClose(closedAddr)
	}
}

func (s *ServerConn) SetDeadline(t time.Time) error {
	s.readDL.Set(t)
	return nil
}

func (s *ServerConn) SetReadDeadline(t time.Time) error {
	s.readDL.Set(t)
	return nil
}

func (s *ServerConn) SetWriteDeadline(t time.Time) error {
	return nil
}

// Capabilities reports Fake-TCP server transport capabilities.
func (s *ServerConn) Capabilities() transport.Capabilities {
	name := "faketcp-l2"
	if s.cfg.Env.IsLayer3 {
		name = "faketcp-l3"
	}
	return transport.Capabilities{
		Name:              name,
		Reliable:          false,
		SupportsPortHop:   false,
		SupportsDatagram:  true,
		RequiresPrivilege: true,
		MaxPayloadMTU:     packet.MaxTLSPlaintextLen - 1,
	}
}

// SetDatagramHandler registers the callback receiving decrypted native datagrams.
func (s *ServerConn) SetDatagramHandler(fn transport.DatagramHandler) {
	if fn == nil {
		s.datagramHandler.Store(nil)
		return
	}
	s.datagramHandler.Store(&fn)
}

// WriteDatagram encrypts and transmits a typed native datagram to peer addr bypassing KCP/smux.
func (s *ServerConn) WriteDatagram(addr net.Addr, frameKind byte, payload []byte) (int, error) {
	pa, ok := addr.(*PeerAddr)
	if !ok {
		return 0, ErrUnknownPeer
	}
	key := pa.Key()
	peer := s.lookupActive(key)
	if peer == nil {
		return 0, ErrUnknownPeer
	}
	n, err := peer.writeSingleTypedPacket(s.pool, peer.cipher, s.writeLinkPacket, frameKind, payload, len(s.rxCh), cap(s.rxCh), func(error) {
		s.mu.Lock()
		delete(s.active, key)
		s.publishActiveLocked()
		s.mu.Unlock()
	})
	if err == nil && s.cfg.Hooks.OnTx != nil {
		s.cfg.Hooks.OnTx(n)
	}
	return n, err
}

// SetPeerWirePayloadCap updates the adaptive wire-length cap used by small-TLS coalescing for peer addr.
func (s *ServerConn) SetPeerWirePayloadCap(addr net.Addr, maxWire int) {
	peer := s.activePeerByAddr(addr)
	if peer == nil {
		return
	}
	peer.SetWirePayloadCap(maxWire)
}
