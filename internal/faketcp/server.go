package faketcp

import (
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"kcp-over-tcp/internal/crypto"
	"kcp-over-tcp/internal/firewall"
	"kcp-over-tcp/internal/packet"
	"kcp-over-tcp/internal/rawlink"
)

type ServerConfig struct {
	Env                rawlink.NetEnv
	ListenPort         uint16
	ListenPorts        []uint16 // optional multi-port list (overrides ListenPort when non-empty)
	DualStack          bool     // accept both IPv4 and IPv6 clients on listen port(s) and reply from pkt.DstIP
	SharePort          bool     // share listen port(s) natively with an existing kernel TCP service (e.g. Caddy) via NFQUEUE
	SharePorts         []uint16 // optional subset of ListenPorts in share_port mode; nil/empty means all ListenPorts
	ShareDestroyOrphan bool     // tear down hijacked orphan kernel sockets via NETLINK_SOCK_DIAG SOCK_DESTROY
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

type ServerConn struct {
	cfg              ServerConfig
	singlePort       bool
	singleListenPort uint16
	listenPortSet    map[uint16]struct{}
	sharePortSet     map[uint16]struct{}
	link             rawlink.RawLink
	linkBatch        rawlink.BatchWriter
	linkGSO          rawlink.GSOBatchWriter
	localAddr        *PeerAddr
	localMTU         int
	pool             *packet.FramePool

	mu            sync.RWMutex
	pending       map[PeerKey]*pendingEntry
	active        map[PeerKey]*activePeer
	activeSnap    atomic.Pointer[map[PeerKey]*activePeer]
	fallbacks     map[PeerKey]*fallbackPeer
	fallbackCount atomic.Int32
	coarseNowNs   atomic.Int64

	rxWorkers   []chan rxDecryptJob
	rxInFlight  []atomic.Int32
	rxCh        chan rxItem
	readDL      *deadlineSignal
	peerCloseFn atomic.Pointer[func(net.Addr)]
	closeMu      sync.Mutex
	closed       bool
	closedAtomic atomic.Bool
	readErr      error
	onDead       atomic.Pointer[func(error)]
	doneCh       chan struct{}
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

	portSet := make(map[uint16]struct{})
	for _, p := range cfg.ListenPorts {
		if p != 0 {
			portSet[p] = struct{}{}
		}
	}
	if len(portSet) == 0 && cfg.ListenPort != 0 {
		portSet[cfg.ListenPort] = struct{}{}
	}
	singlePort := len(portSet) == 1
	var primaryPort uint16
	for p := range portSet {
		if primaryPort == 0 || p < primaryPort {
			primaryPort = p
		}
	}
	if cfg.ListenPort == 0 {
		cfg.ListenPort = primaryPort
	}
	var shareSet map[uint16]struct{}
	if cfg.SharePort && len(cfg.SharePorts) > 0 {
		shareSet = make(map[uint16]struct{}, len(cfg.SharePorts))
		for _, p := range cfg.SharePorts {
			if p != 0 {
				shareSet[p] = struct{}{}
			}
		}
	}

	bw, _ := link.(rawlink.BatchWriter)
	gso, _ := link.(rawlink.GSOBatchWriter)
	initActive := make(map[PeerKey]*activePeer)
	s := &ServerConn{
		cfg:              cfg,
		singlePort:       singlePort,
		singleListenPort: primaryPort,
		listenPortSet:    portSet,
		sharePortSet:     shareSet,
		link:             link,
		linkBatch:        bw,
		linkGSO:          gso,
		localAddr:        NewPeerAddr(cfg.Env.LocalIP, primaryPort),
		localMTU:         detectLocalInterfaceMTU(cfg.Env.InterfaceName),
		pool:             packet.NewFramePool(),
		pending:          make(map[PeerKey]*pendingEntry),
		active:           make(map[PeerKey]*activePeer),
		fallbacks:        make(map[PeerKey]*fallbackPeer),
		rxWorkers:        workers,
		rxInFlight:       inFlight,
		rxCh:             make(chan rxItem, 8192),
		readDL:           newDeadlineSignal(),
		doneCh:           make(chan struct{}),
	}
	s.activeSnap.Store(&initActive)
	s.coarseNowNs.Store(time.Now().UnixNano())
	for i, ch := range s.rxWorkers {
		go s.rxWorkerLoop(i, ch)
	}
	go s.readLoop()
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
	if s.cfg.TLS.Flights != nil {
		s.cfg.TLS.Flights.Set(profiles)
	}
}

// TLSFlightCount returns the number of active sampled ServerHello flight profiles.
func (s *ServerConn) TLSFlightCount() int {
	if s.cfg.TLS.Flights == nil {
		return 0
	}
	return s.cfg.TLS.Flights.Count()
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
	return (*snap)[key]
}

func (s *ServerConn) matchesListenPort(port uint16) bool {
	if s.singlePort {
		return port == s.singleListenPort
	}
	_, ok := s.listenPortSet[port]
	return ok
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
	if !s.cfg.SharePort {
		return false
	}
	if len(s.sharePortSet) == 0 {
		return true
	}
	_, ok := s.sharePortSet[port]
	return ok
}

func (s *ServerConn) peerKey(ip netip.Addr, port, localPort uint16) PeerKey {
	if s.singlePort {
		return PeerKey{IP: ip, Port: port}
	}
	return PeerKey{IP: ip, Port: port, LocalPort: localPort}
}

func (s *ServerConn) peerAddr(ip netip.Addr, port, localPort uint16) *PeerAddr {
	if s.singlePort {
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

func (s *ServerConn) readLoop() {
	var parsed packet.ParsedFrame
	var pktCount uint32
	nowNs := time.Now().UnixNano()
	s.coarseNowNs.Store(nowNs)
	exitErr := readPacketLoopErr(s.link, func(raw []byte) {
		err := packet.ParseFrameDataFast(raw, s.cfg.VerifyChecksum, &parsed)
		if err != nil && !(s.cfg.SharePort && errors.Is(err, packet.ErrBadTCPChecksum)) {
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
		if ap := s.lookupActive(key); ap != nil {
			ap.lastSeen.Store(nowNs)
		}
		return
	}

	// Dual-mode active peer dispatch: inspect the authenticated peer's negotiated
	// framing mode rather than requiring strict server-side TLS config parity.
	if ap := s.lookupActive(key); ap != nil {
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
	if s.cfg.SharePort && interval > 100*time.Millisecond {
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
	n, err := peer.writeSinglePacket(s.pool, peer.cipher, s.link.WritePacketData, p, len(s.rxCh), cap(s.rxCh), func(error) {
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
	var closeLink bool
	s.closeMu.Lock()
	if !s.closed {
		s.closed = true
		s.closedAtomic.Store(true)
		closeLink = s.link != nil
		close(s.doneCh)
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
	if closeLink {
		_ = s.link.Close()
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
	return (*snap)[key]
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
	tlsMode := s.cfg.TLS.Enabled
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
