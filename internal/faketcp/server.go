package faketcp

import (
	"errors"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"kcp-over-tcp/internal/crypto"
	"kcp-over-tcp/internal/packet"
	"kcp-over-tcp/internal/rawlink"
)

type ServerConfig struct {
	Env            rawlink.NetEnv
	ListenPort     uint16
	PSK            []byte
	Cipher         string
	TLS            crypto.TLSOptions
	FallbackAddr   string // optional real HTTPS fallback target for unauthenticated active probes
	VerifyChecksum bool
	PendingLimit   int
	PendingTimeout time.Duration
	SessionTimeout time.Duration
	Hooks          Hooks
	// Optional deterministic ISN for testing 32-bit sequence wrap-around.
	InitialSeq *uint32
}

type pendingEntry struct {
	srcMAC    [6]byte
	tpl       packet.HeaderTemplate
	isnC      uint32
	isnS      uint32
	createdAt time.Time
}

type activePeer struct {
	mu               sync.Mutex
	key              PeerKey
	addr             net.Addr // pre-boxed net.Addr to avoid RX heap allocs
	srcMAC           [6]byte
	tpl              packet.HeaderTemplate
	cipher           *crypto.SessionCipher
	sndNxt           uint32
	rcvNxt           uint32
	authSeq          uint32
	cachedServerAuth []byte
	lastSeen         atomic.Int64
	lastTxNano       atomic.Int64
	ipID             atomic.Uint32
}

type rxDecryptJob struct {
	peer  *activePeer
	seq   uint32
	buf   *[packet.MaxFrameSize]byte
	n     int
	nowNs int64
}

type ServerConn struct {
	cfg       ServerConfig
	link      rawlink.RawLink
	localAddr *PeerAddr
	pool      *packet.FramePool

	mu        sync.RWMutex
	pending   map[PeerKey]*pendingEntry
	active    map[PeerKey]*activePeer
	fallbacks map[PeerKey]*fallbackPeer

	rxWorkers []chan rxDecryptJob
	rxCh      chan rxItem
	readDL    *deadlineSignal
	closeMu   sync.Mutex
	closed    bool
	doneCh    chan struct{}
}

func ListenServer(link rawlink.RawLink, cfg ServerConfig) (*ServerConn, error) {
	if cfg.Cipher == "" {
		cfg.Cipher = "aes-256-gcm"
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

	nWorkers := runtime.NumCPU()
	if nWorkers < 2 {
		nWorkers = 0
	} else if nWorkers > 4 {
		nWorkers = 4
	}
	var workers []chan rxDecryptJob
	if nWorkers > 0 {
		workers = make([]chan rxDecryptJob, nWorkers)
		for i := range workers {
			workers[i] = make(chan rxDecryptJob, 8192)
		}
	}

	s := &ServerConn{
		cfg:       cfg,
		link:      link,
		localAddr: NewPeerAddr(cfg.Env.LocalIP, cfg.ListenPort),
		pool:      packet.NewFramePool(),
		pending:   make(map[PeerKey]*pendingEntry),
		active:    make(map[PeerKey]*activePeer),
		fallbacks: make(map[PeerKey]*fallbackPeer),
		rxWorkers: workers,
		rxCh:      make(chan rxItem, 16384),
		readDL:    newDeadlineSignal(),
		doneCh:    make(chan struct{}),
	}
	for _, ch := range s.rxWorkers {
		go s.rxWorkerLoop(ch)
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

func (s *ServerConn) PeerMAC(key PeerKey) ([6]byte, bool) {
	s.mu.RLock()
	p, ok := s.active[key]
	s.mu.RUnlock()
	if !ok {
		return [6]byte{}, false
	}
	return p.srcMAC, true
}

func (s *ServerConn) readLoop() {
	var parsed packet.ParsedFrame
	for {
		raw, err := s.link.ZeroCopyReadPacketData()
		if err != nil {
			_ = s.Close()
			return
		}
		if err := packet.ParseFrameDataFast(raw, s.cfg.VerifyChecksum, &parsed); err != nil {
			continue
		}
		if parsed.DstPort != s.cfg.ListenPort {
			continue
		}
		if s.cfg.Env.LocalIP != ([4]byte{}) && parsed.DstIP != s.cfg.Env.LocalIP {
			continue
		}
		s.handleFrame(&parsed)
	}
}

func (s *ServerConn) handleFrame(pkt *packet.ParsedFrame) {
	key := PeerKey{IP: pkt.SrcIP, Port: pkt.SrcPort}
	now := time.Now()

	// 1. SYN (without ACK): register in bounded Pending Table and reply SYN-ACK.
	if (pkt.Flags&packet.FlagSYN) != 0 && (pkt.Flags&packet.FlagACK) == 0 {
		s.handleSYN(key, pkt, now)
		return
	}

	// Check active fallback probe relay before normal packet handling.
	s.mu.RLock()
	fp := s.fallbacks[key]
	s.mu.RUnlock()
	if fp != nil {
		s.handleFallbackFrame(fp, pkt)
		return
	}

	// Ignore RST/FIN on server without emitting anything.
	if (pkt.Flags & packet.FlagRST) != 0 {
		return
	}

	if len(pkt.Payload) == 0 {
		// Pure ACK: refresh active peer rcvNxt/lastSeen if known.
		s.mu.RLock()
		ap := s.active[key]
		s.mu.RUnlock()
		if ap != nil {
			ap.lastSeen.Store(now.UnixNano())
		}
		return
	}

	if s.cfg.TLS.Enabled {
		// Check active authenticated peers first so virtual multi-segment TLS continuation
		// packets (arbitrary high-entropy first byte) decrypt directly on the fast path.
		s.mu.RLock()
		ap := s.active[key]
		s.mu.RUnlock()
		if ap != nil {
			if pkt.Payload[0] == crypto.TLSRecordChangeCipherSpec {
				endSeq := pkt.Seq + uint32(len(pkt.Payload))
				ap.mu.Lock()
				if SeqAfter(endSeq, ap.rcvNxt) {
					ap.rcvNxt = endSeq
				}
				ap.mu.Unlock()
				ap.lastSeen.Store(now.UnixNano())
				return
			}
			if pkt.Payload[0] == crypto.TLSRecordHandshake {
				ap.mu.Lock()
				hasCached := len(ap.cachedServerAuth) > 0
				ap.mu.Unlock()
				if hasCached {
					s.handleClientAuth(key, pkt, now)
					return
				}
			}
			s.handleData(key, pkt, now)
			return
		}
		// Unauthenticated peer: attempt TLS ClientHello auth (or fallback in Step 4).
		s.handleClientAuth(key, pkt, now)
		return
	}

	switch pkt.Payload[0] {
	case crypto.FrameClientAuth:
		s.handleClientAuth(key, pkt, now)
	case crypto.FrameData:
		s.handleData(key, pkt, now)
	default:
		if s.cfg.Hooks.OnAuthDrop != nil {
			s.cfg.Hooks.OnAuthDrop()
		}
	}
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
		if s.cfg.Env.LocalIP != ([4]byte{}) {
			dstIP = s.cfg.Env.LocalIP
		}
		pe = &pendingEntry{
			srcMAC: pkt.SrcMAC,
			tpl: packet.NewHeaderTemplate(
				net.HardwareAddr(s.cfg.Env.LocalMAC[:]),
				net.HardwareAddr(pkt.SrcMAC[:]),
				dstIP,
				pkt.SrcIP,
				s.cfg.ListenPort,
				pkt.SrcPort,
			),
			isnC:      pkt.Seq,
			isnS:      isnS,
			createdAt: now,
		}
		s.pending[key] = pe
	} else {
		pe.isnC = pkt.Seq
		pe.srcMAC = pkt.SrcMAC
		pe.createdAt = now
	}
	tpl := pe.tpl
	isnS := pe.isnS
	ackNum := pe.isnC + 1
	s.mu.Unlock()

	buf := s.pool.Get()
	n := tpl.BuildSYNACK(buf[:], isnS, ackNum, uint16(cryptoRandUint32()))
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
		rcvNxt := ap.rcvNxt
		tpl := ap.tpl
		ap.mu.Unlock()
		if len(cached) > 0 {
			ap.lastSeen.Store(now.UnixNano())
			s.sendAuthFlight(&tpl, cached, authSeq, rcvNxt, &ap.ipID)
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
	if s.cfg.TLS.Enabled {
		serverAuth, sessCipher, err = crypto.ServerHandleTLSClientHello(s.cfg.PSK, pe.isnC, pe.isnS, pkt.Payload, s.cfg.Cipher, s.cfg.TLS)
	} else {
		serverAuth, sessCipher, err = crypto.ServerHandleClientAuth(s.cfg.PSK, pe.isnC, pe.isnS, pkt.Payload, s.cfg.Cipher)
	}
	if err != nil {
		if s.cfg.Hooks.OnAuthDrop != nil {
			s.cfg.Hooks.OnAuthDrop()
		}
		if s.cfg.TLS.Enabled && s.cfg.FallbackAddr != "" {
			s.startFallback(key, pe, pkt)
		}
		return
	}

	rcvNxt := pe.isnC + 1
	endSeq := pkt.Seq + uint32(len(pkt.Payload))
	if SeqAfter(endSeq, rcvNxt) {
		rcvNxt = endSeq
	}
	authSeq := pe.isnS + 1
	peer := &activePeer{
		key:              key,
		addr:             NewPeerAddr(pkt.SrcIP, pkt.SrcPort),
		srcMAC:           pe.srcMAC,
		tpl:              pe.tpl,
		cipher:           sessCipher,
		sndNxt:           authSeq + uint32(len(serverAuth)),
		rcvNxt:           rcvNxt,
		authSeq:          authSeq,
		cachedServerAuth: serverAuth,
	}
	peer.ipID.Store(cryptoRandUint32() & 0xFFFF)
	peer.lastSeen.Store(now.UnixNano())
	peer.lastTxNano.Store(now.UnixNano())

	s.mu.Lock()
	delete(s.pending, key)
	s.active[key] = peer
	s.mu.Unlock()

	s.sendAuthFlight(&peer.tpl, serverAuth, authSeq, rcvNxt, &peer.ipID)
}

func (s *ServerConn) sendAuthFlight(tpl *packet.HeaderTemplate, payload []byte, seq, ack uint32, ipID *atomic.Uint32) {
	segs := crypto.SplitTLSRecordsForTCP(payload, 1360)
	curSeq := seq
	for i, seg := range segs {
		buf := s.pool.Get()
		copy(buf[packet.FixedHeaderLen:], seg)
		flags := packet.FlagACK
		if i == len(segs)-1 {
			flags = packet.FlagPSH | packet.FlagACK
		}
		n, err := tpl.BuildDataFrameWithOpts(buf[:], len(seg), curSeq, ack, flags, packet.DefaultWindow, uint16(ipID.Add(1)))
		if err == nil {
			_ = s.link.WritePacketData(buf[:n])
		}
		s.pool.Put(buf)
		curSeq += uint32(len(seg))
	}
}

func (s *ServerConn) rxWorkerLoop(ch chan rxDecryptJob) {
	for {
		select {
		case <-s.doneCh:
			for {
				select {
				case job := <-ch:
					s.pool.Put(job.buf)
				default:
					return
				}
			}
		case job := <-ch:
			s.decryptAndDeliver(job.peer, job.seq, job.buf[:job.n], job.nowNs)
			s.pool.Put(job.buf)
		}
	}
}

func (s *ServerConn) decryptAndDeliver(peer *activePeer, seq uint32, payload []byte, nowNs int64) {
	plainBuf := s.pool.Get()
	plain, err := peer.cipher.OpenInto(plainBuf[:], payload)
	if err != nil {
		s.pool.Put(plainBuf)
		if s.cfg.Hooks.OnAuthDrop != nil {
			s.cfg.Hooks.OnAuthDrop()
		}
		return
	}

	endSeq := seq + uint32(len(payload))
	peer.mu.Lock()
	if SeqAfter(endSeq, peer.rcvNxt) {
		peer.rcvNxt = endSeq
	}
	// Once encrypted data arrives, client clearly received ServerAuth; drop cached copy.
	if peer.cachedServerAuth != nil {
		peer.cachedServerAuth = nil
	}
	peer.mu.Unlock()
	peer.lastSeen.Store(nowNs)

	if s.cfg.Hooks.OnRx != nil {
		s.cfg.Hooks.OnRx(len(plain))
	}

	select {
	case s.rxCh <- rxItem{buf: plainBuf, n: len(plain), addr: peer.addr}:
	default:
		s.pool.Put(plainBuf)
	}
}

func (s *ServerConn) handleData(key PeerKey, pkt *packet.ParsedFrame, now time.Time) {
	s.mu.RLock()
	peer := s.active[key]
	s.mu.RUnlock()
	if peer == nil {
		if s.cfg.Hooks.OnAuthDrop != nil {
			s.cfg.Hooks.OnAuthDrop()
		}
		return
	}

	nowNs := now.UnixNano()
	// Dispatch all non-empty data frames from authenticated peers to per-session sharded
	// multi-core AEAD decrypt workers on >=2 CPUs, preserving strict FIFO order across all
	// packet sizes (including <512B tail segments) while avoiding worker wakeups on pure ACKs.
	if nWorkers := len(s.rxWorkers); nWorkers > 0 && len(pkt.Payload) > 0 && len(pkt.Payload) <= packet.MaxFrameSize {
		cipherBuf := s.pool.Get()
		copy(cipherBuf[:], pkt.Payload)
		shard := (uint32(key.Port) ^ uint32(key.IP[3])) % uint32(nWorkers)
		select {
		case s.rxWorkers[shard] <- rxDecryptJob{
			peer:  peer,
			seq:   pkt.Seq,
			buf:   cipherBuf,
			n:     len(pkt.Payload),
			nowNs: nowNs,
		}:
		default:
			s.pool.Put(cipherBuf)
		}
		return
	}

	s.decryptAndDeliver(peer, pkt.Seq, pkt.Payload, nowNs)
}

func (s *ServerConn) gcLoop() {
	interval := s.cfg.PendingTimeout / 2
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
			s.mu.Lock()
			for k, pe := range s.pending {
				if now.Sub(pe.createdAt) >= s.cfg.PendingTimeout {
					delete(s.pending, k)
				}
			}
			for k, ap := range s.active {
				last := time.Unix(0, ap.lastSeen.Load())
				if now.Sub(last) >= s.cfg.SessionTimeout {
					delete(s.active, k)
				}
			}
			s.mu.Unlock()
		}
	}
}

func (s *ServerConn) ReadFrom(p []byte) (int, net.Addr, error) {
	if s.readDL.IsExpired() {
		return 0, nil, ErrDeadlineExceed
	}
	select {
	case item := <-s.rxCh:
		n := copy(p, item.buf[:item.n])
		s.pool.Put(item.buf)
		return n, item.addr, nil
	default:
	}
	select {
	case item := <-s.rxCh:
		n := copy(p, item.buf[:item.n])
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

	s.mu.RLock()
	peer := s.active[pa.Key()]
	s.mu.RUnlock()
	if peer == nil {
		return 0, ErrUnknownPeer
	}
	if len(p) > peer.cipher.MaxPlaintextLen() {
		return 0, packet.ErrPayloadTooLarge
	}

	frame := s.pool.Get()
	sealedLen, err := peer.cipher.SealInto(frame[packet.FixedHeaderLen:], p)
	if err != nil {
		s.pool.Put(frame)
		if errors.Is(err, crypto.ErrCounterExhausted) {
			s.mu.Lock()
			delete(s.active, pa.Key())
			s.mu.Unlock()
		}
		return 0, err
	}

	peer.mu.Lock()
	seq := peer.sndNxt
	peer.sndNxt += uint32(sealedLen)
	ack := peer.rcvNxt
	peer.mu.Unlock()

	nowNs := time.Now().UnixNano()
	prevTx := peer.lastTxNano.Load()
	flags := packet.FlagACK
	if sealedLen < 1200 || nowNs-prevTx > int64(2*time.Millisecond) {
		flags = packet.FlagPSH | packet.FlagACK
	}
	win := dynamicTCPWindow(len(s.rxCh), cap(s.rxCh), seq)
	frameLen, err := peer.tpl.BuildDataFrameWithOpts(frame[:], sealedLen, seq, ack, flags, win, uint16(peer.ipID.Add(1)))
	if err != nil {
		s.pool.Put(frame)
		return 0, err
	}
	err = s.link.WritePacketData(frame[:frameLen])
	s.pool.Put(frame)
	if err != nil {
		return 0, err
	}
	peer.lastTxNano.Store(nowNs)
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
