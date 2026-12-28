package faketcp

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"runtime"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"kcp-over-tcp/internal/crypto"
	"kcp-over-tcp/internal/firewall"
	"kcp-over-tcp/internal/nfqueue"
	"kcp-over-tcp/internal/packet"
	"kcp-over-tcp/internal/rawlink"
)

type ServerConfig struct {
	Env            rawlink.NetEnv
	ListenPort     uint16
	ListenPorts    []uint16 // optional multi-port list (overrides ListenPort when non-empty)
	DualStack      bool     // accept both IPv4 and IPv6 clients on listen port(s) and reply from pkt.DstIP
	SharePort          bool     // share listen port(s) natively with an existing kernel TCP service (e.g. Caddy) via NFQUEUE
	SharePorts         []uint16 // optional subset of ListenPorts in share_port mode; nil/empty means all ListenPorts
	ShareDestroyOrphan bool     // tear down hijacked orphan kernel sockets via NETLINK_SOCK_DIAG SOCK_DESTROY
	ShareVerdict       func(packetID uint32, verdict uint32, mark uint32)
	PSK            []byte
	Cipher         string
	TLS            crypto.TLSOptions
	FallbackAddr      string // optional real HTTPS fallback target for unauthenticated active probes
	OutboundInterface string // optional egress interface name for fallback dials
	VerifyChecksum    bool
	PendingLimit   int
	PendingTimeout time.Duration
	SessionTimeout time.Duration
	Hooks          Hooks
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
	id  uint32
	seq uint32
}

type pendingEntry struct {
	mu            sync.Mutex
	localPort     uint16
	srcMAC        [6]byte
	tpl           packet.HeaderTemplate
	peerOffer     packet.TCPOptions
	kernelWScale  int8   // -1 until observed on kernel SYN-ACK in share_port mode
	kernelMSS     uint16 // observed on kernel SYN-ACK in share_port mode
	kernelTS      bool   // observed on kernel SYN-ACK in share_port mode
	tsOffset      uint32
	ipID          atomic.Uint32
	isnC          uint32
	isnS          uint32
	synAckSeen    bool
	createdAt     time.Time
	chStarted     bool
	chExpectedLen int
	chRcvNxt      uint32
	chBuf         []byte
	chOOO         map[uint32][]byte
	nfqHeld       []nfqHeldPkt
	nfqFirstAt    time.Time
}

type activePeer struct {
	mu               sync.Mutex
	key              PeerKey
	addr             net.Addr // pre-boxed net.Addr to avoid RX heap allocs
	srcMAC           [6]byte
	tpl              packet.HeaderTemplate
	cipher           *crypto.SessionCipher
	sndNxt           uint32
	rcvNxtAtomic     atomic.Uint32
	rxSeq            tcpRxSeqTracker
	authSeq          uint32
	clientAuthSeq    uint32
	createdAt        time.Time
	cachedServerAuth []byte
	hasCachedAuth    atomic.Bool
	lastSeen         atomic.Int64
	lastAuthRx       atomic.Int64
	lastAuthReplyNs  atomic.Int64
	lastTxNano       atomic.Int64
	lastPureAckNs    atomic.Int64
	rxUnackedPkts    atomic.Uint32
	txInFlight       atomic.Int32
	pshCounter       atomic.Uint32
	ipID             atomic.Uint32
	peerMSS          uint16
	peerSACK         bool
	tsOn             bool
	tsOffset         uint32
	peerTSVal        atomic.Uint32
	localMSS         uint16
	winTrack         tcpWindowTracker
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
	closeMu     sync.Mutex
	closed      bool
	doneCh      chan struct{}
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

	nWorkers := runtime.NumCPU()
	if nWorkers < 2 {
		nWorkers = 0
	} else if nWorkers > 4 {
		nWorkers = 4
	}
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

func (s *ServerConn) readLoop() {
	var parsed packet.ParsedFrame
	var pktCount uint32
	nowNs := time.Now().UnixNano()
	s.coarseNowNs.Store(nowNs)
	for {
		raw, err := s.link.ZeroCopyReadPacketData()
		if err != nil {
			_ = s.Close()
			return
		}
		err = packet.ParseFrameDataFast(raw, s.cfg.VerifyChecksum, &parsed)
		if err != nil && !(s.cfg.SharePort && errors.Is(err, packet.ErrBadTCPChecksum)) {
			continue
		}
		isShareSYNACK := s.isSharePort(parsed.SrcPort) &&
			(parsed.Flags&(packet.FlagSYN|packet.FlagACK)) == (packet.FlagSYN|packet.FlagACK)
		if err != nil && !isShareSYNACK {
			continue
		}
		if isShareSYNACK {
			if !s.cfg.DualStack && s.cfg.Env.LocalIP.IsValid() {
				if s.cfg.Env.LocalIP.IsUnspecified() {
					if parsed.SrcIP.Is6() != s.cfg.Env.LocalIP.Is6() {
						continue
					}
				} else if parsed.SrcIP != s.cfg.Env.LocalIP {
					continue
				}
			}
			s.recordKernelSYNACK(&parsed)
			continue
		}
		if !s.matchesListenPort(parsed.DstPort) {
			continue
		}
		if !s.cfg.DualStack && s.cfg.Env.LocalIP.IsValid() {
			if s.cfg.Env.LocalIP.IsUnspecified() {
				if parsed.DstIP.Is6() != s.cfg.Env.LocalIP.Is6() {
					continue
				}
			} else if parsed.DstIP != s.cfg.Env.LocalIP {
				continue
			}
		}
		pktCount++
		if (pktCount & 63) == 0 {
			nowNs = time.Now().UnixNano()
			s.coarseNowNs.Store(nowNs)
		}
		s.handleFrame(&parsed, nowNs)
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
		if ap.tsOn && len(pkt.Options) > 0 {
			if opt := packet.ParseTCPOptions(pkt.Options); opt.TS {
				ap.peerTSVal.Store(opt.TSVal)
			}
		}
		if ap.cipher.IsTLSMode() {
			if pkt.Payload[0] == crypto.TLSRecordChangeCipherSpec {
				ap.rxSeq.advanceDirect(pkt.Seq + uint32(len(pkt.Payload)))
				ap.rcvNxtAtomic.Store(ap.rxSeq.load())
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

func (s *ServerConn) recordKernelSYNACK(pkt *packet.ParsedFrame) {
	key := s.peerKey(pkt.DstIP, pkt.DstPort, pkt.SrcPort)
	s.mu.Lock()
	pe := s.pending[key]
	if pe == nil {
		s.mu.Unlock()
		return
	}
	pe.mu.Lock()
	pe.localPort = pkt.SrcPort
	pe.isnS = pkt.Seq
	pe.synAckSeen = true
	kOffer := packet.ParseTCPOptions(pkt.Options)
	if kOffer.Scale >= 0 {
		pe.kernelWScale = kOffer.Scale
	} else {
		pe.kernelWScale = 0
	}
	if kOffer.MSS >= 536 {
		pe.kernelMSS = kOffer.MSS
	}
	if kOffer.TS {
		pe.kernelTS = true
		pe.tsOffset = kOffer.TSVal - uint32(time.Since(tsEpoch).Milliseconds())
	}
	pe.srcMAC = pkt.DstMAC
	srcMAC := pkt.SrcMAC
	pe.tpl = packet.NewHeaderTemplate(
		net.HardwareAddr(srcMAC[:]),
		net.HardwareAddr(pkt.DstMAC[:]),
		pkt.SrcIP,
		pkt.DstIP,
		pkt.SrcPort,
		pkt.DstPort,
	)
	pe.tpl.SetTTL(serverProfileLinux.ttl)
	pe.mu.Unlock()
	s.mu.Unlock()
}

func (s *ServerConn) emitShareVerdict(id, verdict, mark uint32) {
	if s.cfg.ShareVerdict != nil {
		s.cfg.ShareVerdict(id, verdict, mark)
	}
}

func (s *ServerConn) releaseHeldNFQ(held []nfqHeldPkt, mark uint32) {
	if len(held) == 0 {
		return
	}
	if mark == firewall.MarkSharePass && len(held) > 1 {
		sort.Slice(held, func(i, j int) bool {
			return SeqAfter(held[j].seq, held[i].seq)
		})
	}
	for _, h := range held {
		s.emitShareVerdict(h.id, nfqueue.NFRepeat, mark)
	}
}

// HandleSharePacket inspects a packet queued by NFQUEUE in share_port mode.
// Unauthenticated flows are passed directly to the existing kernel TCP service
// (e.g. Caddy) via MarkSharePass; authenticated kcp-over-tcp flows are claimed
// via MarkShareHijack and promoted into activePeers using the kernel's isnS.
func (s *ServerConn) HandleSharePacket(nfqID uint32, rawIP []byte) {
	var pkt packet.ParsedFrame
	if err := packet.ParseIPPacket(rawIP, s.cfg.VerifyChecksum, &pkt); err != nil {
		s.emitShareVerdict(nfqID, nfqueue.NFAccept, 0)
		return
	}
	if !s.matchesListenPort(pkt.DstPort) || !s.isSharePort(pkt.DstPort) {
		s.emitShareVerdict(nfqID, nfqueue.NFAccept, 0)
		return
	}
	// Pure ACKs (e.g. 3WHS final ACK) carry no auth payload; let kernel finish handshake
	// without setting ct mark so the first data packet (ClientHello) still hits NFQUEUE.
	if len(pkt.Payload) == 0 {
		s.emitShareVerdict(nfqID, nfqueue.NFAccept, 0)
		return
	}

	key := s.peerKey(pkt.SrcIP, pkt.SrcPort, pkt.DstPort)
	if s.lookupActive(key) != nil {
		s.emitShareVerdict(nfqID, nfqueue.NFRepeat, firewall.MarkShareHijack)
		return
	}

	now := time.Now()
	s.mu.RLock()
	pe := s.pending[key]
	s.mu.RUnlock()
	if pe == nil || now.Sub(pe.createdAt) >= s.cfg.PendingTimeout {
		s.emitShareVerdict(nfqID, nfqueue.NFRepeat, firewall.MarkSharePass)
		return
	}
	pe.mu.Lock()
	synAckOK := pe.synAckSeen
	isnC := pe.isnC
	isnS := pe.isnS
	chStarted := pe.chStarted
	hasOOO := len(pe.chOOO) > 0
	heldCount := len(pe.nfqHeld)
	pe.mu.Unlock()
	if !synAckOK {
		// Brief bounded wait (up to 10ms) for AF_PACKET to ingest the kernel's
		// outgoing SYN-ACK before failing open to the co-hosted kernel service.
		for wait := 0; wait < 50 && !synAckOK; wait++ {
			time.Sleep(200 * time.Microsecond)
			pe.mu.Lock()
			synAckOK = pe.synAckSeen
			isnS = pe.isnS
			pe.mu.Unlock()
		}
	}
	if !synAckOK {
		// Fail open to Caddy if we missed the kernel's outgoing SYN-ACK.
		s.emitShareVerdict(nfqID, nfqueue.NFRepeat, firewall.MarkSharePass)
		return
	}

	isNativeCandidate := !chStarted && heldCount == 0 && !hasOOO && pkt.Seq == isnC+1 && len(pkt.Payload) == crypto.AuthFrameLen && pkt.Payload[0] == crypto.FrameClientAuth
	tlsTotal, isTLSStart := isTLSClientHelloStart(pkt.Payload)
	isOOOAfterISN := !chStarted && SeqAfter(pkt.Seq, isnC+1)
	// Real kcp-over-tcp ClientHellos always segment at >= 536B (MSS floor). Tiny
	// partial ClientHello probes (<512B declaring a larger record) are passed straight
	// to the kernel service with zero NFQUEUE hold delay to prevent slow-split timing oracles.
	isTinySplitTLSProbe := !chStarted && heldCount == 0 && !hasOOO && pkt.Seq == isnC+1 &&
		isTLSStart && len(pkt.Payload) < tlsTotal && len(pkt.Payload) < minShareTLSSeg1Bytes
	if isTinySplitTLSProbe || (!chStarted && !isTLSStart && !isNativeCandidate && !isOOOAfterISN && heldCount == 0 && !hasOOO) {
		if pkt.Seq == isnC+1 {
			s.mu.Lock()
			delete(s.pending, key)
			s.mu.Unlock()
		}
		s.emitShareVerdict(nfqID, nfqueue.NFRepeat, firewall.MarkSharePass)
		return
	}

	var serverAuth []byte
	var sessCipher *crypto.SessionCipher
	var err error
	authPayload := pkt.Payload
	authStartSeq := pkt.Seq

	if isNativeCandidate {
		serverAuth, sessCipher, err = crypto.ServerHandleClientAuth(s.cfg.PSK, isnC, isnS, pkt.Payload, s.cfg.Cipher)
	} else {
		var needMore bool
		authPayload, authStartSeq, needMore, _, _ = pe.ingestTLSClientHello(pkt.Seq, pkt.Payload)
		if needMore {
			pe.mu.Lock()
			pe.nfqHeld = append(pe.nfqHeld, nfqHeldPkt{id: nfqID, seq: pkt.Seq})
			if pe.nfqFirstAt.IsZero() {
				pe.nfqFirstAt = now
			}
			overflow := len(pe.nfqHeld) >= maxShareNFQHeld
			var flush []nfqHeldPkt
			if overflow {
				flush = pe.nfqHeld
				pe.nfqHeld = nil
			}
			pe.mu.Unlock()
			if overflow {
				s.mu.Lock()
				delete(s.pending, key)
				s.mu.Unlock()
				s.releaseHeldNFQ(flush, firewall.MarkSharePass)
			}
			return
		}
		serverAuth, sessCipher, err = crypto.ServerHandleTLSClientHello(s.cfg.PSK, isnC, isnS, authPayload, s.cfg.Cipher, s.cfg.TLS)
	}

	pe.mu.Lock()
	held := pe.nfqHeld
	pe.nfqHeld = nil
	tpl := pe.tpl
	srcMAC := pe.srcMAC
	peerScale := pe.peerOffer.Scale
	peerMSS := pe.peerOffer.MSS
	peerSACK := pe.peerOffer.SACK
	peerTSVal := pe.peerOffer.TSVal
	if len(pkt.Options) > 0 {
		if opt := packet.ParseTCPOptions(pkt.Options); opt.TS {
			peerTSVal = opt.TSVal
		}
	}
	kernelWScale := pe.kernelWScale
	kernelMSS := pe.kernelMSS
	tsOn := pe.peerOffer.TS && pe.kernelTS
	tsOffset := pe.tsOffset
	initIPID := pe.ipID.Load()
	pe.mu.Unlock()
	all := append(held, nfqHeldPkt{id: nfqID, seq: pkt.Seq})

	if err != nil {
		if s.cfg.Hooks.OnAuthDrop != nil {
			s.cfg.Hooks.OnAuthDrop()
		}
		s.mu.Lock()
		delete(s.pending, key)
		s.mu.Unlock()
		s.releaseHeldNFQ(all, firewall.MarkSharePass)
		return
	}

	rcvNxt := isnC + 1
	endSeq := authStartSeq + uint32(len(authPayload))
	if SeqAfter(endSeq, rcvNxt) {
		rcvNxt = endSeq
	}
	authSeq := isnS + 1
	localMSS := s.effectiveLocalMSS(tpl.IsIPv6(), kernelMSS)
	peer := &activePeer{
		key:              key,
		addr:             s.peerAddr(pkt.SrcIP, pkt.SrcPort, pkt.DstPort),
		srcMAC:           srcMAC,
		tpl:              tpl,
		cipher:           sessCipher,
		sndNxt:           authSeq + uint32(len(serverAuth)),
		authSeq:          authSeq,
		clientAuthSeq:    authStartSeq,
		createdAt:        now,
		cachedServerAuth: serverAuth,
		peerMSS:          peerMSS,
		peerSACK:         peerSACK,
		tsOn:             tsOn,
		tsOffset:         tsOffset,
		localMSS:         localMSS,
	}
	peer.peerTSVal.Store(peerTSVal)
	peer.rxSeq.init(rcvNxt)
	peer.rcvNxtAtomic.Store(rcvNxt)
	peer.hasCachedAuth.Store(len(serverAuth) > 0)
	peer.ipID.Store(initIPID)
	peer.lastSeen.Store(now.UnixNano())
	peer.lastAuthRx.Store(now.UnixNano())
	peer.lastAuthReplyNs.Store(now.UnixNano())
	peer.lastTxNano.Store(now.UnixNano())
	localScale := serverProfileLinux.wscale
	if kernelWScale >= 0 {
		localScale = uint8(kernelWScale)
	}
	peer.winTrack.init(serverProfileLinux.initWindow(tpl.IsIPv6()), serverProfileLinux.maxWin, localScale)
	peer.winTrack.setNegotiatedScale(localScale, peerScale)
	peer.winTrack.onRecv(uint32(len(authPayload)))

	s.mu.Lock()
	delete(s.pending, key)
	s.active[key] = peer
	s.publishActiveLocked()
	s.mu.Unlock()

	s.releaseHeldNFQ(all, firewall.MarkShareHijack)
	if s.cfg.ShareDestroyOrphan {
		srcIP, srcPort := pkt.SrcIP, pkt.SrcPort
		dstIP, dstPort := pkt.DstIP, pkt.DstPort
		time.AfterFunc(50*time.Millisecond, func() {
			s.mu.RLock()
			closed := s.closed
			s.mu.RUnlock()
			if closed {
				return
			}
			_ = destroyKernelTCPSocket(dstIP, dstPort, srcIP, srcPort)
		})
	}
	s.sendAuthFlight(&peer.tpl, serverAuth, authSeq, rcvNxt, &peer.ipID, &peer.winTrack, effectiveSegMSSWithLocal(&peer.tpl, peer.peerMSS, peer.localMSS), peer.tsOn, peer.tsOffset, peer.peerTSVal.Load())
}

func (s *ServerConn) effectiveLocalMSS(isV6 bool, kernelMSS uint16) uint16 {
	m := localMTUtoMSS(s.localMTU, isV6)
	if kernelMSS >= 536 && (m == 0 || kernelMSS < m) {
		m = kernelMSS
	}
	return m
}

func (s *ServerConn) handleSYN(key PeerKey, pkt *packet.ParsedFrame, now time.Time) {
	s.mu.Lock()
	pe, exists := s.pending[key]
	if !exists {
		if len(s.pending) >= s.cfg.PendingLimit {
			// Evict expired pending entries first.
			for k, v := range s.pending {
				if now.Sub(v.createdAt) >= s.cfg.PendingTimeout {
					delete(s.pending, k)
				}
			}
			if len(s.pending) >= s.cfg.PendingLimit {
				s.mu.Unlock()
				if s.cfg.Hooks.OnAuthDrop != nil {
					s.cfg.Hooks.OnAuthDrop()
				}
				return
			}
		}
		isnS := cryptoRandUint32()
		if s.cfg.InitialSeq != nil {
			isnS = *s.cfg.InitialSeq
		}
		dstIP := pkt.DstIP
		if !s.cfg.DualStack && s.cfg.Env.LocalIP.IsValid() && !s.cfg.Env.LocalIP.IsUnspecified() {
			dstIP = s.cfg.Env.LocalIP
		}
		pe = &pendingEntry{
			localPort: pkt.DstPort,
			srcMAC:    pkt.SrcMAC,
			tpl: packet.NewHeaderTemplate(
				net.HardwareAddr(s.cfg.Env.LocalMAC[:]),
				net.HardwareAddr(pkt.SrcMAC[:]),
				dstIP,
				pkt.SrcIP,
				pkt.DstPort,
				pkt.SrcPort,
			),
			peerOffer:    packet.ParseTCPOptions(pkt.Options),
			kernelWScale: -1,
			tsOffset:     cryptoRandUint32(),
			isnC:         pkt.Seq,
			isnS:         isnS,
			createdAt:    now,
		}
		pe.ipID.Store(cryptoRandUint32() & 0xFFFF)
		pe.tpl.SetTTL(serverProfileLinux.ttl)
		s.pending[key] = pe
	} else {
		pe.isnC = pkt.Seq
		pe.srcMAC = pkt.SrcMAC
		pe.peerOffer = packet.ParseTCPOptions(pkt.Options)
		pe.createdAt = now
	}
	tpl := pe.tpl
	peerOffer := pe.peerOffer
	tsOffset := pe.tsOffset
	isnS := pe.isnS
	ackNum := pe.isnC + 1
	s.mu.Unlock()

	if s.isSharePort(pkt.DstPort) {
		// Kernel TCP stack replies SYN-ACK natively in share_port mode.
		return
	}

	buf := s.pool.Get()
	var optBuf [24]byte
	synOpts := buildServerSYNACKOptions(optBuf[:], peerOffer, tpl.IsIPv6(), tcpTimestampMs(tsOffset))
	synWin := serverProfileLinux.synWindow(tpl.IsIPv6())
	// Authentic Linux server SYN-ACKs emit IPv4 Identification = 0 (DF=1).
	n := tpl.BuildSYNACKWithOpts(buf[:], isnS, ackNum, synWin, synOpts, 0)
	_ = s.link.WritePacketData(buf[:n])
	s.pool.Put(buf)
}

func (s *ServerConn) handleClientAuth(key PeerKey, pkt *packet.ParsedFrame, now time.Time) {
	// Idempotent re-reply if client already promoted but missed ServerAuth.
	s.mu.RLock()
	ap := s.active[key]
	s.mu.RUnlock()
	if ap != nil {
		ap.mu.Lock()
		cached := ap.cachedServerAuth
		authSeq := ap.authSeq
		rcvNxt := ap.rcvNxtAtomic.Load()
		tpl := ap.tpl
		peerMSS := ap.peerMSS
		ap.mu.Unlock()
		if len(cached) > 0 {
			nowNs := now.UnixNano()
			prevReplyNs := ap.lastAuthReplyNs.Load()
			if nowNs-prevReplyNs < int64(cachedAuthRetryMinInterval) || !ap.lastAuthReplyNs.CompareAndSwap(prevReplyNs, nowNs) {
				return
			}
			ap.lastSeen.Store(nowNs)
			segMax := effectiveSegMSSWithLocal(&tpl, peerMSS, ap.localMSS)
			if segMax > 1200 {
				segMax = 1200
			}
			s.sendAuthFlight(&tpl, cached, authSeq, rcvNxt, &ap.ipID, &ap.winTrack, segMax, ap.tsOn, ap.tsOffset, ap.peerTSVal.Load())
		} else if s.cfg.Hooks.OnAuthDrop != nil {
			s.cfg.Hooks.OnAuthDrop()
		}
		return
	}

	s.mu.RLock()
	pe := s.pending[key]
	s.mu.RUnlock()
	if pe == nil || now.Sub(pe.createdAt) >= s.cfg.PendingTimeout {
		if s.cfg.Hooks.OnAuthDrop != nil {
			s.cfg.Hooks.OnAuthDrop()
		}
		return
	}

	var serverAuth []byte
	var sessCipher *crypto.SessionCipher
	var err error
	authPayload := pkt.Payload
	authStartSeq := pkt.Seq

	pe.mu.Lock()
	chStarted := pe.chStarted
	hasOOO := len(pe.chOOO) > 0
	pe.mu.Unlock()
	tlsTotal, isTLSStart := isTLSClientHelloStart(pkt.Payload)
	isNativeCand := !chStarted && !hasOOO && pkt.Seq == pe.isnC+1 && len(pkt.Payload) == crypto.AuthFrameLen && pkt.Payload[0] == crypto.FrameClientAuth
	isOOOAfterISN := !chStarted && SeqAfter(pkt.Seq, pe.isnC+1)
	// Tiny partial TLS ClientHello probes (<512B declaring a larger record) in
	// standalone mode are handed straight to FallbackAddr so active probes never
	// hit a 5-second pending-table hang oracle.
	isTinySplitTLSProbe := !chStarted && !hasOOO && pkt.Seq == pe.isnC+1 &&
		isTLSStart && len(pkt.Payload) < tlsTotal && len(pkt.Payload) < minShareTLSSeg1Bytes && s.cfg.FallbackAddr != ""

	if isTinySplitTLSProbe {
		if s.cfg.Hooks.OnAuthDrop != nil {
			s.cfg.Hooks.OnAuthDrop()
		}
		s.startFallback(key, pe, pkt)
		return
	} else if isNativeCand {
		serverAuth, sessCipher, err = crypto.ServerHandleClientAuth(s.cfg.PSK, pe.isnC, pe.isnS, pkt.Payload, s.cfg.Cipher)
		if err != nil {
			if s.cfg.Hooks.OnAuthDrop != nil {
				s.cfg.Hooks.OnAuthDrop()
			}
			return
		}
	} else if chStarted || isTLSStart || isOOOAfterISN || hasOOO {
		// Reassemble multi-segment / out-of-order PQ TLS ClientHello (Chrome 155 / Firefox 148 / Safari 26.3 ~1.5-2.0KB).
		var needMore bool
		var ackNum uint32
		var extraOOO map[uint32][]byte
		authPayload, authStartSeq, needMore, ackNum, extraOOO = pe.ingestTLSClientHello(pkt.Seq, pkt.Payload)
		if needMore {
			// Immediately ACK contiguous received bytes like real Linux TCP,
			// advancing the flow's IPv4 ID sequentially into the promoted session.
			buf := s.pool.Get()
			initWin := serverProfileLinux.initWindow(pe.tpl.IsIPv6())
			var win uint16
			if pe.peerOffer.Scale >= 0 {
				win = uint16(initWin >> serverProfileLinux.wscale)
			} else if initWin > 0xFFFF {
				win = 0xFFFF
			} else {
				win = uint16(initWin)
			}
			var n int
			if pe.peerOffer.TS {
				peerTS := pe.peerOffer.TSVal
				if len(pkt.Options) > 0 {
					if opt := packet.ParseTCPOptions(pkt.Options); opt.TS {
						peerTS = opt.TSVal
					}
				}
				n = pe.tpl.BuildACKWithTS(buf[:], pe.isnS+1, ackNum, win, tcpTimestampMs(pe.tsOffset), peerTS, uint16(pe.ipID.Add(1)))
			} else {
				n = pe.tpl.BuildACKWithWindow(buf[:], pe.isnS+1, ackNum, win, uint16(pe.ipID.Add(1)))
			}
			_ = s.link.WritePacketData(buf[:n])
			s.pool.Put(buf)
			return
		}
		serverAuth, sessCipher, err = crypto.ServerHandleTLSClientHello(s.cfg.PSK, pe.isnC, pe.isnS, authPayload, s.cfg.Cipher, s.cfg.TLS)
		if err != nil {
			if s.cfg.Hooks.OnAuthDrop != nil {
				s.cfg.Hooks.OnAuthDrop()
			}
			if s.cfg.FallbackAddr != "" {
				fbPkt := *pkt
				fbPkt.Seq = authStartSeq
				fbPkt.Payload = authPayload
				s.startFallback(key, pe, &fbPkt)
				if len(extraOOO) > 0 {
					s.mu.RLock()
					fp := s.fallbacks[key]
					s.mu.RUnlock()
					if fp != nil {
						for oSeq, oData := range extraOOO {
							op := *pkt
							op.Seq = oSeq
							op.Payload = oData
							s.handleFallbackFrame(fp, &op)
						}
					}
				}
			} else {
				// Evict failed pending entry so client retransmissions of seg2 cannot
				// re-enter ingestTLSClientHello and emit backward ACKs (ack=isnC+1).
				s.mu.Lock()
				if cur, ok := s.pending[key]; ok && cur == pe {
					delete(s.pending, key)
				}
				s.mu.Unlock()
			}
			return
		}
	} else {
		if s.cfg.Hooks.OnAuthDrop != nil {
			s.cfg.Hooks.OnAuthDrop()
		}
		if s.cfg.TLS.Enabled && s.cfg.FallbackAddr != "" {
			s.startFallback(key, pe, pkt)
		} else {
			s.mu.Lock()
			if cur, ok := s.pending[key]; ok && cur == pe {
				delete(s.pending, key)
			}
			s.mu.Unlock()
		}
		return
	}

	rcvNxt := pe.isnC + 1
	endSeq := authStartSeq + uint32(len(authPayload))
	if SeqAfter(endSeq, rcvNxt) {
		rcvNxt = endSeq
	}
	authSeq := pe.isnS + 1
	localMSS := s.effectiveLocalMSS(pe.tpl.IsIPv6(), 0)
	peer := &activePeer{
		key:              key,
		addr:             s.peerAddr(pkt.SrcIP, pkt.SrcPort, pe.localPort),
		srcMAC:           pe.srcMAC,
		tpl:              pe.tpl,
		cipher:           sessCipher,
		sndNxt:           authSeq + uint32(len(serverAuth)),
		authSeq:          authSeq,
		clientAuthSeq:    authStartSeq,
		createdAt:        now,
		cachedServerAuth: serverAuth,
		peerMSS:          pe.peerOffer.MSS,
		peerSACK:         pe.peerOffer.SACK,
		tsOn:             pe.peerOffer.TS,
		tsOffset:         pe.tsOffset,
		localMSS:         localMSS,
	}
	peerTSVal := pe.peerOffer.TSVal
	if len(pkt.Options) > 0 {
		if opt := packet.ParseTCPOptions(pkt.Options); opt.TS {
			peerTSVal = opt.TSVal
		}
	}
	peer.peerTSVal.Store(peerTSVal)
	peer.rxSeq.init(rcvNxt)
	peer.rcvNxtAtomic.Store(rcvNxt)
	peer.hasCachedAuth.Store(len(serverAuth) > 0)
	peer.ipID.Store(pe.ipID.Load())
	peer.lastSeen.Store(now.UnixNano())
	peer.lastAuthRx.Store(now.UnixNano())
	peer.lastAuthReplyNs.Store(now.UnixNano())
	peer.lastTxNano.Store(now.UnixNano())
	peer.winTrack.init(serverProfileLinux.initWindow(pe.tpl.IsIPv6()), serverProfileLinux.maxWin, serverProfileLinux.wscale)
	peer.winTrack.setNegotiatedScale(serverProfileLinux.wscale, pe.peerOffer.Scale)
	peer.winTrack.onRecv(uint32(len(authPayload)))

	s.mu.Lock()
	delete(s.pending, key)
	s.active[key] = peer
	s.publishActiveLocked()
	s.mu.Unlock()

	s.sendAuthFlight(&peer.tpl, serverAuth, authSeq, rcvNxt, &peer.ipID, &peer.winTrack, effectiveSegMSSWithLocal(&peer.tpl, peer.peerMSS, peer.localMSS), peer.tsOn, peer.tsOffset, peer.peerTSVal.Load())
}

func isTLSClientHelloStart(payload []byte) (int, bool) {
	if len(payload) < 5 || payload[0] != crypto.TLSRecordHandshake {
		return 0, false
	}
	ver := binary.BigEndian.Uint16(payload[1:3])
	if ver != crypto.TLSVersion10 && ver != crypto.TLSVersion12 {
		return 0, false
	}
	recLen := int(binary.BigEndian.Uint16(payload[3:5]))
	total := 5 + recLen
	if recLen < 4 || total > maxPendingTLSClientHello {
		return 0, false
	}
	return total, true
}

// ingestTLSClientHello reassembles multi-segment and out-of-order TLS ClientHello
// records (such as Chrome 155 / Firefox 148 / Safari 26.3 ~1.5-2.0KB with X25519MLKEM768) while keeping single-segment
// handshakes on a zero-allocation fast path.
func (pe *pendingEntry) ingestTLSClientHello(seq uint32, payload []byte) (out []byte, startSeq uint32, needMore bool, ackNum uint32, extraOOO map[uint32][]byte) {
	pe.mu.Lock()
	defer pe.mu.Unlock()

	isnStart := pe.isnC + 1
	if !pe.chStarted {
		if seq == isnStart {
			total, ok := isTLSClientHelloStart(payload)
			if !ok {
				extra := pe.chOOO
				pe.chOOO = nil
				return payload, seq, false, 0, extra
			}
			if len(payload) >= total {
				return payload, seq, false, 0, nil
			}
			pe.chStarted = true
			pe.chExpectedLen = total
			pe.chRcvNxt = isnStart
			pe.chBuf = make([]byte, 0, total)
		} else if len(payload) > 0 && SeqAfter(seq, isnStart) {
			rel := uint32(seq - isnStart)
			if int(rel)+len(payload) <= maxPendingTLSClientHello && len(pe.chOOO) < maxPendingTLSOOO {
				if pe.chOOO == nil {
					pe.chOOO = make(map[uint32][]byte, 2)
				}
				if prev, exists := pe.chOOO[seq]; !exists || len(payload) > len(prev) {
					pe.chOOO[seq] = append([]byte(nil), payload...)
				}
				return nil, isnStart, true, isnStart, nil
			}
			return payload, seq, false, 0, nil
		} else {
			return payload, seq, false, 0, nil
		}
	}

	if len(payload) > 0 {
		endSeq := seq + uint32(len(payload))
		if !SeqAfter(seq, pe.chRcvNxt) {
			if SeqAfter(endSeq, pe.chRcvNxt) {
				skip := int(pe.chRcvNxt - seq)
				need := pe.chExpectedLen - len(pe.chBuf)
				chunk := payload[skip:]
				if len(chunk) > need {
					chunk = chunk[:need]
				}
				pe.chBuf = append(pe.chBuf, chunk...)
				pe.chRcvNxt += uint32(len(chunk))
			}
		} else if len(pe.chOOO) < maxPendingTLSOOO {
			rel := uint32(seq - isnStart)
			if int(rel)+len(payload) <= maxPendingTLSClientHello {
				if pe.chOOO == nil {
					pe.chOOO = make(map[uint32][]byte, 2)
				}
				if prev, exists := pe.chOOO[seq]; !exists || len(payload) > len(prev) {
					pe.chOOO[seq] = append([]byte(nil), payload...)
				}
			}
		}
	}

	for len(pe.chOOO) > 0 && len(pe.chBuf) < pe.chExpectedLen {
		progressed := false
		for oSeq, oData := range pe.chOOO {
			oEnd := oSeq + uint32(len(oData))
			if !SeqAfter(oSeq, pe.chRcvNxt) {
				delete(pe.chOOO, oSeq)
				if SeqAfter(oEnd, pe.chRcvNxt) {
					skip := int(pe.chRcvNxt - oSeq)
					need := pe.chExpectedLen - len(pe.chBuf)
					chunk := oData[skip:]
					if len(chunk) > need {
						chunk = chunk[:need]
					}
					pe.chBuf = append(pe.chBuf, chunk...)
					pe.chRcvNxt += uint32(len(chunk))
					progressed = true
				}
			}
		}
		if !progressed {
			break
		}
	}

	if len(pe.chBuf) >= pe.chExpectedLen {
		full := pe.chBuf[:pe.chExpectedLen]
		pe.chBuf = nil
		pe.chOOO = nil
		pe.chStarted = false
		return full, isnStart, false, 0, nil
	}
	return nil, isnStart, true, pe.chRcvNxt, nil
}

func (s *ServerConn) sendAuthFlight(tpl *packet.HeaderTemplate, payload []byte, seq, ack uint32, ipID *atomic.Uint32, winTrack *tcpWindowTracker, maxSeg int, tsOn bool, tsOffset, peerTS uint32) {
	if maxSeg <= 0 {
		maxSeg = tpl.MaxTCPPayload()
	}
	if tsOn && maxSeg > 12 {
		maxSeg -= 12
	}
	var segs [][]byte
	for off := 0; off < len(payload); off += maxSeg {
		end := off + maxSeg
		if end > len(payload) {
			end = len(payload)
		}
		segs = append(segs, payload[off:end])
	}
	curSeq := seq
	hdrLen := tpl.HeaderLen()
	for i, seg := range segs {
		buf := s.pool.Get()
		copy(buf[hdrLen:], seg)
		flags := packet.FlagACK
		if i == len(segs)-1 {
			flags = packet.FlagPSH | packet.FlagACK
		}
		win := winTrack.advertise(len(s.rxCh), cap(s.rxCh), curSeq)
		var n int
		var err error
		if tsOn {
			n, err = tpl.BuildDataFrameWithTS(buf[:], len(seg), curSeq, ack, flags, win, tcpTimestampMs(tsOffset), peerTS, uint16(ipID.Add(1)))
		} else {
			n, err = tpl.BuildDataFrameWithOpts(buf[:], len(seg), curSeq, ack, flags, win, uint16(ipID.Add(1)))
		}
		if err == nil {
			_ = s.link.WritePacketData(buf[:n])
		}
		s.pool.Put(buf)
		curSeq += uint32(len(seg))
	}
}

func (s *ServerConn) rxWorkerLoop(shard int, ch chan rxDecryptJob) {
	for {
		select {
		case <-s.doneCh:
			for {
				select {
				case job := <-ch:
					s.pool.Put(job.buf)
					s.rxInFlight[shard].Add(-1)
				default:
					return
				}
			}
		case job := <-ch:
			s.decryptAndDeliverOwned(job.peer, job.seq, job.buf, job.n, job.nowNs)
			s.rxInFlight[shard].Add(-1)
		}
	}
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

func (s *ServerConn) buildPeerDataFrame(peer *activePeer, buf []byte, payloadLen int, seq, ack uint32, flags uint8, win uint16) (int, error) {
	if peer.tsOn {
		return peer.tpl.BuildDataFrameWithTS(buf, payloadLen, seq, ack, flags, win, tcpTimestampMs(peer.tsOffset), peer.peerTSVal.Load(), uint16(peer.ipID.Add(1)))
	}
	return peer.tpl.BuildDataFrameWithOpts(buf, payloadLen, seq, ack, flags, win, uint16(peer.ipID.Add(1)))
}

func (s *ServerConn) handleAuthenticatedClose(peer *activePeer, endSeq uint32) {
	removed := false
	s.mu.Lock()
	if cur, ok := s.active[peer.key]; ok && cur == peer {
		delete(s.active, peer.key)
		s.publishActiveLocked()
		removed = true
	}
	s.mu.Unlock()
	if removed {
		if peer.cipher != nil && peer.cipher.IsTLSMode() {
			cnBuf := s.pool.Get()
			hdrLen := peer.tpl.HeaderLen()
			peer.mu.Lock()
			cnSeq := peer.sndNxt
			cnLen := peer.cipher.BuildV2CloseNotify(cnBuf[hdrLen:], cnSeq)
			if cnLen > 0 {
				peer.sndNxt += uint32(cnLen)
			}
			peer.mu.Unlock()
			if cnLen > 0 {
				cnWin := peer.winTrack.advertise(len(s.rxCh), cap(s.rxCh), cnSeq)
				if frameLen, err := s.buildPeerDataFrame(peer, cnBuf[:], cnLen, cnSeq, endSeq, packet.FlagPSH|packet.FlagACK, cnWin); err == nil {
					_ = s.link.WritePacketData(cnBuf[:frameLen])
				}
			}
			s.pool.Put(cnBuf)
		}
		peer.mu.Lock()
		finSeq := peer.sndNxt
		peer.sndNxt++
		peer.mu.Unlock()
		finAck := endSeq + 1 // account for client's accompanying FIN
		finWin := peer.winTrack.advertise(len(s.rxCh), cap(s.rxCh), finSeq)
		finBuf := s.pool.Get()
		if finLen, err := s.buildPeerDataFrame(peer, finBuf[:], 0, finSeq, finAck, packet.FlagFIN|packet.FlagACK, finWin); err == nil {
			_ = s.link.WritePacketData(finBuf[:finLen])
		}
		s.pool.Put(finBuf)
		s.notifyPeerClose(peer.addr)
	}
}

func (s *ServerConn) sendV2Keepalive(peer *activePeer, isPong bool) {
	if peer == nil || peer.cipher == nil || !peer.cipher.IsTLSMode() {
		return
	}
	frame := s.pool.Get()
	hdrLen := peer.tpl.HeaderLen()
	sealedLen, err := peer.cipher.SealV2KeepaliveInto(frame[hdrLen:], isPong)
	if err != nil {
		s.pool.Put(frame)
		return
	}
	peer.mu.Lock()
	seq := peer.sndNxt
	peer.sndNxt += uint32(sealedLen)
	peer.mu.Unlock()
	ack := peer.rcvNxtAtomic.Load()
	win := peer.winTrack.advertise(len(s.rxCh), cap(s.rxCh), seq)
	frameLen, err := s.buildPeerDataFrame(peer, frame[:], sealedLen, seq, ack, packet.FlagPSH|packet.FlagACK, win)
	if err == nil {
		if s.link.WritePacketData(frame[:frameLen]) == nil {
			peer.lastTxNano.Store(time.Now().UnixNano())
		}
	}
	s.pool.Put(frame)
}

func (s *ServerConn) recordPeerRxData(peer *activePeer, seq, wireLen uint32, nowNs int64) {
	peer.winTrack.onRecv(wireLen)
	ackNum, sackCount, s1L, s1R, s2L, s2R, sackChanged := peer.rxSeq.onData(seq, wireLen, nowNs, peer.winTrack.windowBytes())
	peer.rcvNxtAtomic.Store(ackNum)
	if (wireLen < 500 && !sackChanged) || peer.txInFlight.Load() > 0 {
		return
	}
	unacked := peer.rxUnackedPkts.Add(1)
	prevAckNs := peer.lastPureAckNs.Load()
	due := false
	if sackChanged && nowNs-prevAckNs >= int64(pureAckGapInterval) {
		due = true
	} else if unacked >= pureAckDataThreshold && nowNs-prevAckNs >= int64(pureAckMinInterval) {
		if sackCount > 0 && !sackChanged {
			sackCount = 0
		}
		due = true
	}
	if due && peer.lastPureAckNs.CompareAndSwap(prevAckNs, nowNs) {
		peer.rxUnackedPkts.Store(0)
		peer.mu.Lock()
		txSeq := peer.sndNxt
		peer.mu.Unlock()
		buf := s.pool.Get()
		win := peer.winTrack.advertise(len(s.rxCh), cap(s.rxCh), txSeq)
		useSACK := sackCount > 0 && peer.peerSACK
		var n int
		switch {
		case peer.tsOn && useSACK:
			n = peer.tpl.BuildACKWithTSSACK(buf[:], txSeq, ackNum, win, tcpTimestampMs(peer.tsOffset), peer.peerTSVal.Load(), sackCount, s1L, s1R, s2L, s2R, uint16(peer.ipID.Add(1)))
		case peer.tsOn:
			n = peer.tpl.BuildACKWithTS(buf[:], txSeq, ackNum, win, tcpTimestampMs(peer.tsOffset), peer.peerTSVal.Load(), uint16(peer.ipID.Add(1)))
		case useSACK:
			n = peer.tpl.BuildACKWithSACK2(buf[:], txSeq, ackNum, win, sackCount, s1L, s1R, s2L, s2R, uint16(peer.ipID.Add(1)))
		default:
			n = peer.tpl.BuildACKWithWindow(buf[:], txSeq, ackNum, win, uint16(peer.ipID.Add(1)))
		}
		if s.link.WritePacketData(buf[:n]) == nil {
			peer.lastTxNano.Store(nowNs)
			if useSACK {
				peer.rxSeq.markSACKSent(ackNum, s1L, s1R)
			}
		}
		s.pool.Put(buf)
	}
}

func (s *ServerConn) noteKeepaliveMeta(peer *activePeer, nowNs int64, isPing bool) {
	if peer.hasCachedAuth.Load() {
		peer.mu.Lock()
		peer.cachedServerAuth = nil
		peer.hasCachedAuth.Store(false)
		peer.mu.Unlock()
	}
	peer.lastSeen.Store(nowNs)
	peer.lastAuthRx.Store(nowNs)
	if isPing {
		go s.sendV2Keepalive(peer, true)
	}
}

func (s *ServerConn) noteKeepaliveRx(peer *activePeer, endSeq uint32, wireLen int, nowNs int64, isPing bool) {
	s.recordPeerRxData(peer, endSeq-uint32(wireLen), uint32(wireLen), nowNs)
	s.noteKeepaliveMeta(peer, nowNs, isPing)
}

func (s *ServerConn) deliverDecrypted(peer *activePeer, endSeq uint32, outBuf *[packet.MaxFrameSize]byte, outOff, outLen int, nowNs int64) {
	if peer.hasCachedAuth.Load() {
		peer.mu.Lock()
		peer.cachedServerAuth = nil
		peer.hasCachedAuth.Store(false)
		peer.mu.Unlock()
	}
	peer.lastSeen.Store(nowNs)
	peer.lastAuthRx.Store(nowNs)

	if !peer.cipher.IsTLSMode() && outLen == len(closeNoticePayload) && bytes.Equal(outBuf[outOff:outOff+outLen], closeNoticePayload) {
		s.pool.Put(outBuf)
		s.handleAuthenticatedClose(peer, endSeq)
		return
	}

	if s.cfg.Hooks.OnRx != nil {
		s.cfg.Hooks.OnRx(outLen)
	}

	select {
	case s.rxCh <- rxItem{buf: outBuf, off: outOff, n: outLen, addr: peer.addr}:
	default:
		s.pool.Put(outBuf)
	}
}

func (s *ServerConn) finishDeliver(peer *activePeer, endSeq uint32, wireLen int, outBuf *[packet.MaxFrameSize]byte, outOff, outLen int, nowNs int64) {
	s.recordPeerRxData(peer, endSeq-uint32(wireLen), uint32(wireLen), nowNs)
	s.deliverDecrypted(peer, endSeq, outBuf, outOff, outLen, nowNs)
}

func (s *ServerConn) decryptAndDeliverOwned(peer *activePeer, seq uint32, cipherBuf *[packet.MaxFrameSize]byte, payloadLen int, nowNs int64) {
	payload := cipherBuf[:payloadLen]
	// O(1) multi-record fast path for small-batch coalescing & NIC GRO.
	if peer.cipher.IsTLSMode() && crypto.IsMultiTLSAppData(payload) {
		var subBuf [64][]byte
		if subs, ok := crypto.SplitCoalescedFrames(payload, true, peer.cipher.LastRxContLen(), subBuf[:]); ok {
			delivered := false
			subSeq := seq
			for _, sub := range subs {
				if len(sub) > packet.MaxFrameSize {
					break
				}
				sb := s.pool.Get()
				pl, serr := peer.cipher.OpenInto(sb[:], sub)
				if serr != nil {
					s.pool.Put(sb)
					if errors.Is(serr, crypto.ErrV2KeepalivePing) || errors.Is(serr, crypto.ErrV2KeepalivePong) {
						delivered = true
						s.noteKeepaliveMeta(peer, nowNs, errors.Is(serr, crypto.ErrV2KeepalivePing))
						subSeq += uint32(len(sub))
						continue
					}
					break
				}
				delivered = true
				s.deliverDecrypted(peer, subSeq+uint32(len(sub)), sb, 0, len(pl), nowNs)
				subSeq += uint32(len(sub))
			}
			s.pool.Put(cipherBuf)
			if delivered {
				s.recordPeerRxData(peer, seq, uint32(payloadLen), nowNs)
			} else if s.cfg.Hooks.OnAuthDrop != nil {
				s.cfg.Hooks.OnAuthDrop()
			}
			return
		}
	}
	off, n, err := peer.cipher.OpenInPlace(payload)
	if err != nil {
		s.pool.Put(cipherBuf)
		if errors.Is(err, crypto.ErrV2KeepalivePing) || errors.Is(err, crypto.ErrV2KeepalivePong) {
			s.noteKeepaliveRx(peer, seq+uint32(payloadLen), payloadLen, nowNs, errors.Is(err, crypto.ErrV2KeepalivePing))
			return
		}
		if s.cfg.Hooks.OnAuthDrop != nil {
			s.cfg.Hooks.OnAuthDrop()
		}
		return
	}
	s.finishDeliver(peer, seq+uint32(payloadLen), payloadLen, cipherBuf, off, n, nowNs)
}

func (s *ServerConn) decryptAndDeliver(peer *activePeer, seq uint32, payload []byte, nowNs int64) {
	if peer.cipher.IsTLSMode() && crypto.IsMultiTLSAppData(payload) {
		var subBuf [64][]byte
		if subs, ok := crypto.SplitCoalescedFrames(payload, true, peer.cipher.LastRxContLen(), subBuf[:]); ok {
			delivered := false
			subSeq := seq
			for _, sub := range subs {
				if len(sub) > packet.MaxFrameSize {
					break
				}
				sb := s.pool.Get()
				pl, serr := peer.cipher.OpenInto(sb[:], sub)
				if serr != nil {
					s.pool.Put(sb)
					if errors.Is(serr, crypto.ErrV2KeepalivePing) || errors.Is(serr, crypto.ErrV2KeepalivePong) {
						delivered = true
						s.noteKeepaliveMeta(peer, nowNs, errors.Is(serr, crypto.ErrV2KeepalivePing))
						subSeq += uint32(len(sub))
						continue
					}
					break
				}
				delivered = true
				s.deliverDecrypted(peer, subSeq+uint32(len(sub)), sb, 0, len(pl), nowNs)
				subSeq += uint32(len(sub))
			}
			if delivered {
				s.recordPeerRxData(peer, seq, uint32(len(payload)), nowNs)
				return
			}
		}
	}
	plainBuf := s.pool.Get()
	plain, err := peer.cipher.OpenInto(plainBuf[:], payload)
	if err != nil {
		if errors.Is(err, crypto.ErrV2KeepalivePing) || errors.Is(err, crypto.ErrV2KeepalivePong) {
			s.pool.Put(plainBuf)
			s.noteKeepaliveRx(peer, seq+uint32(len(payload)), len(payload), nowNs, errors.Is(err, crypto.ErrV2KeepalivePing))
			return
		}
		// Small-packet NIC GRO coalescing fallback (<= maxTCPPayload).
		if len(payload) >= 48 {
			var subBuf [64][]byte
			if subs, ok := crypto.SplitCoalescedFrames(payload, peer.cipher.IsTLSMode(), peer.cipher.LastRxContLen(), subBuf[:]); ok {
				delivered := false
				subSeq := seq
				for _, sub := range subs {
					if len(sub) > packet.MaxFrameSize {
						break
					}
					sb := s.pool.Get()
					pl, serr := peer.cipher.OpenInto(sb[:], sub)
					if serr != nil {
						s.pool.Put(sb)
						if errors.Is(serr, crypto.ErrV2KeepalivePing) || errors.Is(serr, crypto.ErrV2KeepalivePong) {
							delivered = true
							s.noteKeepaliveMeta(peer, nowNs, errors.Is(serr, crypto.ErrV2KeepalivePing))
							subSeq += uint32(len(sub))
							continue
						}
						break
					}
					delivered = true
					s.deliverDecrypted(peer, subSeq+uint32(len(sub)), sb, 0, len(pl), nowNs)
					subSeq += uint32(len(sub))
				}
				if delivered {
					s.recordPeerRxData(peer, seq, uint32(len(payload)), nowNs)
					s.pool.Put(plainBuf)
					return
				}
			}
		}
		s.pool.Put(plainBuf)
		if s.cfg.Hooks.OnAuthDrop != nil {
			s.cfg.Hooks.OnAuthDrop()
		}
		return
	}
	s.finishDeliver(peer, seq+uint32(len(payload)), len(payload), plainBuf, 0, len(plain), nowNs)
}

func (s *ServerConn) handleDataPeer(key PeerKey, peer *activePeer, pkt *packet.ParsedFrame, nowNs int64) {
	if len(pkt.Payload) == 0 {
		return
	}
	if peer.cipher.IsTLSMode() && len(pkt.Payload) == crypto.V2CloseNotifyLen && peer.cipher.VerifyV2CloseNotify(pkt.Payload, pkt.Seq) {
		endSeq := pkt.Seq + uint32(len(pkt.Payload))
		peer.winTrack.onRecv(uint32(len(pkt.Payload)))
		peer.rxSeq.advanceDirect(endSeq)
		peer.rcvNxtAtomic.Store(peer.rxSeq.load())
		s.handleAuthenticatedClose(peer, endSeq)
		return
	}
	maxSeg := packet.MaxTCPPayload
	if pkt.SrcIP.Is6() {
		maxSeg = packet.MaxTCPPayloadV6
	}
	// De-coalesce >MTU Linux NIC GRO frames into individual <=MaxFrameSize sub-frames
	// dispatched sequentially onto the exact same per-session RX worker shard.
	if len(pkt.Payload) > maxSeg {
		var subBuf [64][]byte
		subs, ok := crypto.SplitCoalescedFrames(pkt.Payload, peer.cipher.IsTLSMode(), peer.cipher.LastRxContLen(), subBuf[:])
		if !ok {
			if s.cfg.Hooks.OnAuthDrop != nil {
				s.cfg.Hooks.OnAuthDrop()
			}
			return
		}
		subSeq := pkt.Seq
		for _, sub := range subs {
			if len(sub) > packet.MaxFrameSize {
				break
			}
			if nWorkers := len(s.rxWorkers); nWorkers > 0 {
				shard := peerKeyShard(key, nWorkers)
				ch := s.rxWorkers[shard]
				cipherBuf := s.pool.Get()
				n := copy(cipherBuf[:], sub)
				s.rxInFlight[shard].Add(1)
				select {
				case ch <- rxDecryptJob{
					peer:  peer,
					seq:   subSeq,
					buf:   cipherBuf,
					n:     n,
					nowNs: nowNs,
				}:
				default:
					s.rxInFlight[shard].Add(-1)
					s.pool.Put(cipherBuf)
				}
			} else {
				s.decryptAndDeliver(peer, subSeq, sub, nowNs)
			}
			subSeq += uint32(len(sub))
		}
		return
	}

	// Dispatch non-empty data frames from authenticated peers to per-session sharded
	// multi-core AEAD decrypt workers on >=2 CPUs, preserving strict FIFO order per flow.
	// When the shard queue is empty, small packets (<=256B, e.g. KCP ACKs on download
	// servers) decrypt inline to avoid unnecessary copy + channel futex wakeups.
	if nWorkers := len(s.rxWorkers); nWorkers > 0 && len(pkt.Payload) <= packet.MaxFrameSize {
		shard := peerKeyShard(key, nWorkers)
		ch := s.rxWorkers[shard]
		if len(pkt.Payload) <= rxInlineFastPathMaxBytes && s.rxInFlight[shard].Load() == 0 {
			s.decryptAndDeliver(peer, pkt.Seq, pkt.Payload, nowNs)
			return
		}
		cipherBuf := s.pool.Get()
		copy(cipherBuf[:], pkt.Payload)
		s.rxInFlight[shard].Add(1)
		select {
		case ch <- rxDecryptJob{
			peer:  peer,
			seq:   pkt.Seq,
			buf:   cipherBuf,
			n:     len(pkt.Payload),
			nowNs: nowNs,
		}:
		default:
			s.rxInFlight[shard].Add(-1)
			s.pool.Put(cipherBuf)
		}
		return
	}

	s.decryptAndDeliver(peer, pkt.Seq, pkt.Payload, nowNs)
}

func (s *ServerConn) gcLoop() {
	interval := s.cfg.PendingTimeout / 2
	if s.cfg.SharePort && interval > 100*time.Millisecond {
		interval = 100 * time.Millisecond
	}
	if interval < 20*time.Millisecond {
		interval = 20 * time.Millisecond
	}
	if interval > time.Second {
		interval = time.Second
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
	if s.readDL.IsExpired() {
		return 0, nil, ErrDeadlineExceed
	}
	select {
	case item := <-s.rxCh:
		n := copy(p, item.buf[item.off:item.off+item.n])
		s.pool.Put(item.buf)
		return n, item.addr, nil
	default:
	}
	select {
	case item := <-s.rxCh:
		n := copy(p, item.buf[item.off:item.off+item.n])
		s.pool.Put(item.buf)
		return n, item.addr, nil
	case <-s.readDL.Chan():
		return 0, nil, ErrDeadlineExceed
	case <-s.doneCh:
		return 0, nil, ErrConnClosed
	}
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

	peer := s.lookupActive(pa.Key())
	if peer == nil {
		return 0, ErrUnknownPeer
	}
	maxPlain := maxPlaintextForTemplate(&peer.tpl, peer.cipher)
	if peer.tsOn && maxPlain > 12 {
		maxPlain -= 12
	}
	if len(p) > maxPlain {
		return 0, packet.ErrPayloadTooLarge
	}

	frame := s.pool.Get()
	hdrLen := peer.tpl.HeaderLen()
	sealedLen, err := peer.cipher.SealInto(frame[hdrLen:], p)
	if err != nil {
		s.pool.Put(frame)
		if errors.Is(err, crypto.ErrCounterExhausted) {
			s.mu.Lock()
			delete(s.active, pa.Key())
			s.publishActiveLocked()
			s.mu.Unlock()
		}
		return 0, err
	}

	peer.txInFlight.Add(1)
	peer.mu.Lock()
	seq := peer.sndNxt
	peer.sndNxt += uint32(sealedLen)
	peer.mu.Unlock()
	ack := peer.rcvNxtAtomic.Load()

	nowNs := time.Now().UnixNano()
	prevTx := peer.lastTxNano.Load()
	flags := packet.FlagACK
	if sealedLen < 1200 || nowNs-prevTx > int64(5*time.Millisecond) || peer.pshCounter.Add(1)%5 == 0 {
		flags = packet.FlagPSH | packet.FlagACK
	}
	win := peer.winTrack.advertise(len(s.rxCh), cap(s.rxCh), seq)
	frameLen, err := s.buildPeerDataFrame(peer, frame[:], sealedLen, seq, ack, flags, win)
	if err != nil {
		peer.txInFlight.Add(-1)
		s.pool.Put(frame)
		return 0, err
	}
	err = s.link.WritePacketData(frame[:frameLen])
	peer.txInFlight.Add(-1)
	s.pool.Put(frame)
	if err != nil {
		return 0, err
	}
	peer.lastTxNano.Store(nowNs)
	peer.rxUnackedPkts.Store(0)
	if s.cfg.Hooks.OnTx != nil {
		s.cfg.Hooks.OnTx(len(p))
	}
	return len(p), nil
}

func (s *ServerConn) Close() error {
	s.closeMu.Lock()
	if !s.closed {
		s.closed = true
		close(s.doneCh)
		s.mu.Lock()
		for _, fp := range s.fallbacks {
			fp.close()
		}
		s.mu.Unlock()
	}
	s.closeMu.Unlock()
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
	if peer == nil || (peer.peerMSS == 0 && peer.localMSS == 0) {
		return 0
	}
	eff := effectiveSegMSSWithLocal(&peer.tpl, peer.peerMSS, peer.localMSS)
	if peer.tsOn && eff > 12 {
		eff -= 12
	}
	overhead := packet.AEADHeaderLen + packet.AEADTagLen
	if s.cfg.TLS.Enabled {
		overhead = packet.TLSDataHeaderLen + packet.AEADTagLen + 1
	}
	if fecEnabled {
		overhead += 10
	}
	mtu := eff - overhead
	if mtu < 512 {
		mtu = 512
	}
	return mtu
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
