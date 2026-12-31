package udpmasq

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/ipv4"

	"kot/internal/config"
	"kot/pkg/transport"
)

const (
	// DefaultMaxBindPorts caps OS UDP sockets bound for large port ranges.
	DefaultMaxBindPorts = 64
	defaultPeerTimeout  = 90 * time.Second
)

// ServerConfig configures a zero-privilege multi-port UDP/HTTP3-Masquerade listener.
type ServerConfig struct {
	ListenIP       netip.Addr
	ListenPort     uint16
	ListenRanges   []config.PortRange
	MaxBindPorts   int
	PSK            []byte
	Cipher         string
	ServerNames    []string
	Obfs           string
	MasqueradeAddr string
	SessionTimeout time.Duration
}

type runtimeCfg struct {
	psk         []byte
	cipherPref  byte
	serverNames []string
	obfs        string
}

type pendingQUICInit struct {
	reasm     cryptoReassembler
	rawPkts   [][]byte
	sock      *net.UDPConn
	src       *net.UDPAddr
	createdAt time.Time
}

type cachedInitResp struct {
	pkts      [][]byte
	expiresAt time.Time
}

type serverPeer struct {
	dcid       [dcidLen]byte
	stableAddr *net.UDPAddr // handed to KCP / PacedPacketConn; immutable for session lifetime
	stableKey  string
	baseEpoch  *epochState
	dual       *dualEpochCipher

	txAddr        atomic.Pointer[net.UDPAddr]
	txSock        atomic.Pointer[net.UDPConn]
	sharedLocalIP atomic.Pointer[netip.Addr]
	sharedDstPort atomic.Uint32

	lastRxNs atomic.Int64
	wireCap  atomic.Int32

	pqMu      sync.Mutex
	pqReasm   pqReassembler
	pqCTFrags [][]byte
	pqNext    *epochState
	pqDone    bool
	pqAcked   atomic.Bool
}

// ServerConn implements transport.ServerPacketConn over standard unprivileged UDP sockets.
type ServerConn struct {
	sockets      []*net.UDPConn
	sockBatches  map[*net.UDPConn]*udpBatchSocket
	boundPorts   []uint16
	skippedPorts []uint16
	primaryAddr  *net.UDPAddr
	sessTimeout time.Duration
	masq        *masqueradeRelay
	nonces      *nonceReplayCache
	shareSender *rawUDPResponder

	rtCfg atomic.Pointer[runtimeCfg]

	mu            sync.RWMutex
	byDCID        map[[dcidLen]byte]*serverPeer
	byStable      map[string]*serverPeer
	pendingMu     sync.Mutex
	pendingInits  map[string]*pendingQUICInit
	initRespMu    sync.Mutex
	initRespCache map[[16]byte]cachedInitResp

	dgHandler    atomic.Pointer[transport.DatagramHandler]
	closeHandler atomic.Pointer[func(net.Addr)]

	rxCh    chan rxItem
	readDL  atomic.Int64
	doneCh  chan struct{}
	closed  atomic.Bool
	closeMu sync.Mutex
	wg      sync.WaitGroup
}

var _ transport.ServerPacketConn = (*ServerConn)(nil)

// ListenServer binds one or more unprivileged UDP sockets deterministically sampled
// from ListenRanges (up to MaxBindPorts, default 64). Passing ListenPort == 0 with no
// ranges binds a single ephemeral port discoverable via BoundPorts().
func ListenServer(cfg ServerConfig) (*ServerConn, error) {
	if len(cfg.PSK) == 0 {
		return nil, errors.New("udpmasq: psk is required")
	}
	maxBind := cfg.MaxBindPorts
	if maxBind <= 0 {
		maxBind = DefaultMaxBindPorts
	}
	var ports []uint16
	if len(cfg.ListenRanges) > 0 {
		ports = config.SamplePortsFromRanges(cfg.ListenRanges, cfg.ListenPort, maxBind)
	} else {
		ports = []uint16{cfg.ListenPort}
	}
	listenIP := cfg.ListenIP
	network := "udp"
	var ipSlice net.IP
	if listenIP.IsValid() {
		listenIP = listenIP.Unmap()
		if listenIP.Is4() {
			network = "udp4"
			ipSlice = net.IP(listenIP.AsSlice())
		} else if !listenIP.IsUnspecified() {
			network = "udp6"
			ipSlice = net.IP(listenIP.AsSlice())
		}
		// For unspecified "::", keep network="udp" and ipSlice=nil so Go binds
		// dual-stack (IPV6_V6ONLY=0) on IPv6 hosts and falls back on IPv4-only hosts.
	}

	var sockets []*net.UDPConn
	var boundPorts []uint16
	var skippedPorts []uint16
	var lastErr error
	for _, p := range ports {
		ua := &net.UDPAddr{IP: ipSlice, Port: int(p)}
		c, err := net.ListenUDP(network, ua)
		if err != nil {
			lastErr = err
			if len(ports) > 1 {
				skippedPorts = append(skippedPorts, p)
				continue
			}
			for _, sc := range sockets {
				_ = sc.Close()
			}
			return nil, fmt.Errorf("udpmasq: listen udp %s: %w", ua.String(), err)
		}
		_ = c.SetReadBuffer(udpSockBufBytes)
		_ = c.SetWriteBuffer(udpSockBufBytes)
		sockets = append(sockets, c)
		if la, ok := c.LocalAddr().(*net.UDPAddr); ok {
			boundPorts = append(boundPorts, uint16(la.Port))
		}
	}
	if len(sockets) == 0 {
		if lastErr != nil {
			return nil, fmt.Errorf("udpmasq: no UDP sockets bound: %w", lastErr)
		}
		return nil, errors.New("udpmasq: no UDP sockets bound")
	}
	st := cfg.SessionTimeout
	if st <= 0 {
		st = defaultPeerTimeout
	}
	batches := make(map[*net.UDPConn]*udpBatchSocket, len(sockets))
	for _, sock := range sockets {
		la, ok := sock.LocalAddr().(*net.UDPAddr)
		isV4Only := ok && la.IP != nil && la.IP.To4() != nil
		batches[sock] = newUDPBatchSocket(sock, isV4Only)
	}
	s := &ServerConn{
		sockets:      sockets,
		sockBatches:  batches,
		boundPorts:   boundPorts,
		skippedPorts: skippedPorts,
		primaryAddr:  sockets[0].LocalAddr().(*net.UDPAddr),
		sessTimeout: st,
		masq:        newMasqueradeRelay(cfg.MasqueradeAddr),
		nonces:      newNonceReplayCache(),
		byDCID:        make(map[[dcidLen]byte]*serverPeer),
		byStable:      make(map[string]*serverPeer),
		pendingInits:  make(map[string]*pendingQUICInit),
		initRespCache: make(map[[16]byte]cachedInitResp),
		rxCh:          make(chan rxItem, 8192),
		doneCh:       make(chan struct{}),
	}
	s.rtCfg.Store(&runtimeCfg{
		psk:         append([]byte(nil), cfg.PSK...),
		cipherPref:  cipherIDFromName(cfg.Cipher),
		serverNames: append([]string(nil), cfg.ServerNames...),
		obfs:        cfg.Obfs,
	})

	for _, sock := range sockets {
		s.wg.Add(1)
		go s.readLoop(sock)
	}
	s.wg.Add(1)
	go s.gcLoop()
	return s, nil
}

// BoundPorts returns the concrete local UDP ports bound by this listener.
func (s *ServerConn) BoundPorts() []uint16 {
	return append([]uint16(nil), s.boundPorts...)
}

// SkippedPorts returns ports that could not be bound (e.g. occupied by Caddy HTTP/3 on :443).
func (s *ServerConn) SkippedPorts() []uint16 {
	return append([]uint16(nil), s.skippedPorts...)
}

// UpdateRuntimeConfig atomically updates PSK, cipher preference, XOR obfuscation,
// and masquerade relay target for new handshakes and unauthenticated traffic.
func (s *ServerConn) UpdateRuntimeConfig(psk []byte, cipherName, obfs, masqueradeAddr string) {
	prev := s.rtCfg.Load()
	var sNames []string
	if prev != nil {
		sNames = prev.serverNames
	}
	s.rtCfg.Store(&runtimeCfg{
		psk:         append([]byte(nil), psk...),
		cipherPref:  cipherIDFromName(cipherName),
		serverNames: sNames,
		obfs:        obfs,
	})
	if s.masq != nil {
		s.masq.setTarget(masqueradeAddr)
	}
}

func (s *ServerConn) lookupInitResp(nonce [16]byte, now time.Time) ([][]byte, bool) {
	s.initRespMu.Lock()
	defer s.initRespMu.Unlock()
	ent, ok := s.initRespCache[nonce]
	if !ok || !now.Before(ent.expiresAt) {
		if ok {
			delete(s.initRespCache, nonce)
		}
		return nil, false
	}
	return ent.pkts, true
}

func (s *ServerConn) storeInitResp(nonce [16]byte, pkts [][]byte, now time.Time) {
	s.initRespMu.Lock()
	defer s.initRespMu.Unlock()
	if len(s.initRespCache) >= 512 {
		for k, v := range s.initRespCache {
			if !now.Before(v.expiresAt) {
				delete(s.initRespCache, k)
			}
		}
		if len(s.initRespCache) >= 512 {
			for k := range s.initRespCache {
				delete(s.initRespCache, k)
				if len(s.initRespCache) < 256 {
					break
				}
			}
		}
	}
	s.initRespCache[nonce] = cachedInitResp{
		pkts:      pkts,
		expiresAt: now.Add(3 * time.Second),
	}
}

func (s *ServerConn) readLoop(sock *net.UDPConn) {
	defer s.wg.Done()
	bs := s.sockBatches[sock]
	var unwrapBuf [2048]byte
	var plainBuf [2048]byte
	var batchNowNs int64
	onPacket := func(src *net.UDPAddr, rawPkt []byte) {
		if len(rawPkt) <= 0 {
			return
		}
		if batchNowNs == 0 {
			batchNowNs = time.Now().UnixNano()
		}
		rt := s.rtCfg.Load()
		pkt, ok := obfsUnwrap(unwrapBuf[:0], rawPkt, rt.obfs)
		if !ok {
			s.masq.forward(sock, src, rawPkt)
			return
		}
		if isLongHeader(pkt) {
			pktType, _, _, _, ok := parseQUICLongHeaderIDs(pkt)
			if ok && pktType == 2 {
				return
			}
			if s.handleInitial(sock, src, pkt, rawPkt, rt) {
				return
			}
			return
		}
		dcid, ok := parseShortDCID(pkt)
		if !ok {
			s.masq.forward(sock, src, rawPkt)
			return
		}
		s.mu.RLock()
		peer := s.byDCID[dcid]
		s.mu.RUnlock()
		if peer == nil {
			s.masq.forward(sock, src, rawPkt)
			return
		}
		fk, pl, usedEpoch, err := peer.dual.open(plainBuf[:0], pkt, batchNowNs)
		if err != nil {
			if err != errReplay {
				s.masq.forward(sock, src, rawPkt)
			}
			return
		}
		// Seamless client port hopping & NAT migration: update return socket and remote
		// UDP address atomically while keeping peer.stableAddr fixed for KCP/PacedPacketConn.
		peer.lastRxNs.Store(batchNowNs)
		curTX := peer.txAddr.Load()
		if curTX == nil || curTX.Port != src.Port || !curTX.IP.Equal(src.IP) {
			peer.txAddr.Store(cloneUDPAddr(src))
		}
		if peer.txSock.Load() != sock {
			peer.txSock.Store(sock)
		}
		if peer.sharedDstPort.Load() != 0 {
			peer.sharedDstPort.Store(0)
		}
		if usedEpoch == 1 && !peer.pqAcked.Swap(true) {
			peer.pqMu.Lock()
			if peer.pqNext != nil {
				peer.dual.activateTX(peer.pqNext)
			}
			peer.pqMu.Unlock()
		}

		s.processPeerFrame(peer, fk, pl, rt)
	}
	for {
		batchNowNs = 0
		err := bs.readBatch(onPacket)
		if err != nil {
			if s.closed.Load() {
				return
			}
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			// Transient errors retry briefly; fatal socket errors close the server
			// so Serve/ReadFrom never hang silently as zombies.
			if ne, ok := err.(net.Error); ok && ne.Temporary() {
				time.Sleep(10 * time.Millisecond)
				continue
			}
			_ = s.Close()
			return
		}
	}
}

func (s *ServerConn) handleInitial(sock *net.UDPConn, src *net.UDPAddr, pkt, rawPkt []byte, rt *runtimeCfg) bool {
	now := time.Now()
	_, dcid, _, _, ok := parseQUICLongHeaderIDs(pkt)
	if !ok || len(dcid) == 0 {
		s.masq.forward(sock, src, rawPkt)
		return false
	}
	dec, err := openQUICInitialPacket(pkt, dcid, true)
	if err != nil {
		s.masq.forward(sock, src, rawPkt)
		return false
	}
	pendingKey := string(dcid)
	s.pendingMu.Lock()
	pe := s.pendingInits[pendingKey]
	if pe == nil {
		if len(s.pendingInits) >= 4096 {
			for k, v := range s.pendingInits {
				if now.Sub(v.createdAt) >= 5*time.Second {
					delete(s.pendingInits, k)
				}
			}
			if len(s.pendingInits) >= 4096 {
				s.pendingMu.Unlock()
				s.masq.forward(sock, src, rawPkt)
				return false
			}
		}
		pe = &pendingQUICInit{
			sock:      sock,
			src:       cloneUDPAddr(src),
			createdAt: now,
		}
		s.pendingInits[pendingKey] = pe
	}
	rawCopy := make([]byte, len(rawPkt))
	copy(rawCopy, rawPkt)
	pe.rawPkts = append(pe.rawPkts, rawCopy)
	chMsg, complete := pe.reasm.add(dec.cryptoFrags)
	var flushRaw [][]byte
	if complete {
		delete(s.pendingInits, pendingKey)
		flushRaw = pe.rawPkts
	}
	s.pendingMu.Unlock()
	if !complete {
		return true
	}

	req, err := parseAndVerifyQUICClientHello(chMsg, dcid, rt.psk, rt.serverNames, now)
	if err != nil {
		for _, rp := range flushRaw {
			s.masq.forward(sock, src, rp)
		}
		return false
	}
	var nonce16 [16]byte
	copy(nonce16[:12], req.cliNonce[:])
	if s.nonces.seenOrAdd(nonce16, now) {
		// Client retransmitted Initial because a ServerHello fragment was lost;
		// re-emit the cached ServerHello within the 3s grace window instead of dropping.
		if cached, ok := s.lookupInitResp(nonce16, now); ok {
			for _, wp := range cached {
				_, _ = sock.WriteToUDP(obfsWrap(wp, rt.obfs), src)
			}
			return true
		}
		for _, rp := range flushRaw {
			s.masq.forward(sock, src, rp)
		}
		return false
	}
	cliPub, err := ecdh.X25519().NewPublicKey(req.x25519Pub[:])
	if err != nil {
		return false
	}
	srvPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return false
	}
	xShared, err := srvPriv.ECDH(cliPub)
	if err != nil {
		return false
	}
	ekObj, err := mlkem.NewEncapsulationKey768(req.mlkemEK)
	if err != nil {
		return false
	}
	mlkemShared, mlkemCT := ekObj.Encapsulate()
	negCipher := negotiateCipherID(req.cipherPref, rt.cipherPref)

	var sessDCID [dcidLen]byte
	_, _ = rand.Read(sessDCID[:])
	respPkts, srvNonce, err := buildQUICServerInitialAndHandshake(
		rt.psk, dcid, dec.scid, sessDCID[:], dec.pn, req.cliNonce,
		srvPriv.PublicKey().Bytes(), mlkemCT, negCipher,
	)
	if err != nil {
		return false
	}
	ek, err := deriveV3PQSessionKeys(xShared, mlkemShared, rt.psk, req.cliNonce[:], srvNonce[:], false)
	if err != nil {
		return false
	}
	es, err := newEpochState(0, sessDCID, negCipher, ek)
	if err != nil {
		return false
	}
	stable := cloneUDPAddr(src)
	peer := &serverPeer{
		dcid:       sessDCID,
		stableAddr: stable,
		stableKey:  stable.String(),
		baseEpoch:  es,
		dual:       newDualEpochCipher(es),
	}
	peer.txAddr.Store(cloneUDPAddr(src))
	peer.txSock.Store(sock)
	peer.lastRxNs.Store(now.UnixNano())

	s.mu.Lock()
	if old := s.byStable[peer.stableKey]; old != nil {
		delete(s.byDCID, old.dcid)
	}
	s.byDCID[peer.dcid] = peer
	s.byStable[peer.stableKey] = peer
	s.mu.Unlock()
	s.storeInitResp(nonce16, respPkts, now)

	for _, wp := range respPkts {
		_, _ = sock.WriteToUDP(obfsWrap(wp, rt.obfs), src)
	}
	return true
}

func (s *ServerConn) processPeerFrame(peer *serverPeer, fk byte, pl []byte, rt *runtimeCfg) {
	switch fk {
	case transport.FrameKindStream:
		if len(pl) > 2048 {
			return
		}
		fb := getUDPFrame()
		n := copy(fb[:], pl)
		select {
		case s.rxCh <- rxItem{addr: peer.stableAddr, buf: fb, n: n}:
		default:
			putUDPFrame(fb)
		}
	case transport.FrameKindDatagram, transport.FrameKindDatagramFEC:
		if fnPtr := s.dgHandler.Load(); fnPtr != nil && *fnPtr != nil {
			(*fnPtr)(peer.stableAddr, fk, pl)
		}
	case transport.FrameKindKeepalive:
		// Echo a 1-byte pong (marker=1) when client sends a keepalive ping (marker=0)
		// so idle client slots refresh lastRxNs without ping-pong loops.
		if len(pl) == 0 || pl[0] == 0 {
			_, _ = s.sendPeerFrame(peer, transport.FrameKindKeepalive, []byte{1}, rt.obfs)
		}
	case transport.FrameKindCloseNotify:
		s.removePeer(peer, true)
	case frameKindTransportCtrl:
		s.handleCtrl(peer, pl, rt.obfs)
	}
}

func (s *ServerConn) handleCtrl(peer *serverPeer, pl []byte, obfs string) {
	if len(pl) < pqHdrLen {
		return
	}
	op := pl[0]
	switch op {
	case ctrlOpHopProbe:
		// Echo explicit hop-ack and keepalive via updated peer.txSock/txAddr.
		ack := []byte{ctrlOpHopAck, pl[1], pl[2], pl[3], pl[4], pl[5]}
		s.sendPeerFrame(peer, frameKindTransportCtrl, ack, obfs)
		s.sendPeerFrame(peer, transport.FrameKindKeepalive, []byte{0}, obfs)
	case pqOpEKFrag:
		epoch := pl[1]
		if epoch != 1 {
			return
		}
		totalLen := int(binary.BigEndian.Uint16(pl[2:4]))
		off := int(binary.BigEndian.Uint16(pl[4:6]))
		if totalLen != pqEKSize {
			return
		}
		fullEK, complete := peer.pqReasm.add(totalLen, off, pl[pqHdrLen:])
		if !complete {
			return
		}
		peer.pqMu.Lock()
		if !peer.pqDone {
			ek, err := mlkem.NewEncapsulationKey768(fullEK)
			if err != nil {
				peer.pqMu.Unlock()
				return
			}
			shared, ct := ek.Encapsulate()
			nextState, err := derivePQEpochState(peer.baseEpoch, shared, epoch, false)
			if err != nil {
				peer.pqMu.Unlock()
				return
			}
			peer.dual.installRXNext(nextState, time.Now())
			peer.pqNext = nextState
			peer.pqCTFrags = fragmentPQPayload(pqOpCTFrag, epoch, ct)
			peer.pqDone = true
		}
		frags := peer.pqCTFrags
		peer.pqMu.Unlock()
		for _, f := range frags {
			s.sendPeerFrame(peer, frameKindTransportCtrl, f, obfs)
		}
	case pqOpAck:
		if pl[1] == 1 && !peer.pqAcked.Swap(true) {
			peer.pqMu.Lock()
			if peer.pqNext != nil {
				peer.dual.activateTX(peer.pqNext)
			}
			peer.pqMu.Unlock()
		}
	}
}

func (s *ServerConn) sendPeerFrame(peer *serverPeer, frameKind byte, payload []byte, obfs string) (int, error) {
	sealBuf := getUDPFrame()
	wire, err := peer.dual.seal(sealBuf[:0], frameKind, payload)
	if err != nil {
		putUDPFrame(sealBuf)
		return 0, err
	}
	var wrapBuf *[2048]byte
	if obfs != "" {
		wrapBuf = getUDPFrame()
		wire = obfsWrapInto(wrapBuf[:0], wire, obfs)
	}
	sock := peer.txSock.Load()
	addr := peer.txAddr.Load()
	if addr == nil || (sock == nil && peer.sharedDstPort.Load() == 0) {
		if wrapBuf != nil {
			putUDPFrame(wrapBuf)
		}
		putUDPFrame(sealBuf)
		return 0, errors.New("udpmasq: peer route unavailable")
	}
	err = s.sendReplyForPeer(peer, sock, addr, wire)
	if wrapBuf != nil {
		putUDPFrame(wrapBuf)
	}
	putUDPFrame(sealBuf)
	if err != nil {
		return 0, err
	}
	return len(payload), nil
}

func (s *ServerConn) removePeer(peer *serverPeer, notify bool) {
	s.mu.Lock()
	if cur := s.byDCID[peer.dcid]; cur == peer {
		delete(s.byDCID, peer.dcid)
	}
	if cur := s.byStable[peer.stableKey]; cur == peer {
		delete(s.byStable, peer.stableKey)
	}
	s.mu.Unlock()
	if notify {
		if fnPtr := s.closeHandler.Load(); fnPtr != nil && *fnPtr != nil {
			(*fnPtr)(peer.stableAddr)
		}
	}
}

func (s *ServerConn) gcLoop() {
	defer s.wg.Done()
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-s.doneCh:
			return
		case <-t.C:
			cutoff := time.Now().Add(-s.sessTimeout).UnixNano()
			var stale []*serverPeer
			s.mu.RLock()
			for _, p := range s.byDCID {
				if p.lastRxNs.Load() < cutoff {
					stale = append(stale, p)
				}
			}
			s.mu.RUnlock()
			for _, p := range stale {
				s.removePeer(p, true)
			}
			now := time.Now()
			var expired []*pendingQUICInit
			s.pendingMu.Lock()
			for k, pe := range s.pendingInits {
				if now.Sub(pe.createdAt) >= 3*time.Second {
					expired = append(expired, pe)
					delete(s.pendingInits, k)
				}
			}
			s.pendingMu.Unlock()
			s.initRespMu.Lock()
			for k, v := range s.initRespCache {
				if !now.Before(v.expiresAt) {
					delete(s.initRespCache, k)
				}
			}
			s.initRespMu.Unlock()
			for _, pe := range expired {
				for _, rp := range pe.rawPkts {
					s.masq.forward(pe.sock, pe.src, rp)
				}
			}
		}
	}
}

func (s *ServerConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		select {
		case item := <-s.rxCh:
			n := copy(p, item.buf[:item.n])
			putUDPFrame(item.buf)
			return n, item.addr, nil
		default:
		}
		dlNs := s.readDL.Load()
		var timer *time.Timer
		var timerCh <-chan time.Time
		if dlNs > 0 {
			rem := time.Until(time.Unix(0, dlNs))
			if rem <= 0 {
				return 0, nil, osTimeoutErr{}
			}
			timer = time.NewTimer(rem)
			timerCh = timer.C
		}
		select {
		case <-s.doneCh:
			if timer != nil {
				timer.Stop()
			}
			return 0, nil, io.EOF
		case item := <-s.rxCh:
			if timer != nil {
				timer.Stop()
			}
			n := copy(p, item.buf[:item.n])
			putUDPFrame(item.buf)
			return n, item.addr, nil
		case <-timerCh:
			return 0, nil, osTimeoutErr{}
		}
	}
}

// ReadBatch reads up to len(ms) queued stream frames in a single call.
func (s *ServerConn) ReadBatch(ms []ipv4.Message, _ int) (int, error) {
	if len(ms) == 0 {
		return 0, nil
	}
	var first rxItem
	select {
	case first = <-s.rxCh:
	default:
		dlNs := s.readDL.Load()
		var timer *time.Timer
		var timerCh <-chan time.Time
		if dlNs > 0 {
			rem := time.Until(time.Unix(0, dlNs))
			if rem <= 0 {
				return 0, osTimeoutErr{}
			}
			timer = time.NewTimer(rem)
			timerCh = timer.C
		}
		select {
		case <-s.doneCh:
			if timer != nil {
				timer.Stop()
			}
			return 0, io.EOF
		case first = <-s.rxCh:
			if timer != nil {
				timer.Stop()
			}
		case <-timerCh:
			return 0, osTimeoutErr{}
		}
	}
	n := copy(ms[0].Buffers[0], first.buf[:first.n])
	ms[0].N = n
	ms[0].Addr = first.addr
	putUDPFrame(first.buf)
	count := 1
	for count < len(ms) {
		select {
		case item := <-s.rxCh:
			k := copy(ms[count].Buffers[0], item.buf[:item.n])
			ms[count].N = k
			ms[count].Addr = item.addr
			putUDPFrame(item.buf)
			count++
		default:
			return count, nil
		}
	}
	return count, nil
}

// WriteBatch seals and sends batches grouped by destination peer using UDP_SEGMENT GSO / sendmmsg on Linux.
func (s *ServerConn) WriteBatch(ms []ipv4.Message, _ int) (int, error) {
	if len(ms) == 0 {
		return 0, nil
	}
	obfs := s.rtCfg.Load().obfs
	bSlices := getUDPBatchSlices()
	defer putUDPBatchSlices(bSlices)
	var (
		runSock  *net.UDPConn
		runPeer  *serverPeer
		runAddr  *net.UDPAddr
		runKey   string
		lastKey  string
		lastPeer *serverPeer
		scratch  [2048]byte
		sent     int
	)
	flush := func() error {
		if len(bSlices.pkts) == 0 {
			return nil
		}
		if runSock == nil {
			n, err := s.sendReplyBatchForPeer(runPeer, runAddr, bSlices.pkts)
			sent += n
			if err != nil {
				return err
			}
			bSlices.pkts = bSlices.pkts[:0]
			return nil
		}
		bs := s.sockBatches[runSock]
		if bs == nil {
			for i, p := range bSlices.pkts {
				if _, err := runSock.WriteToUDP(p, runAddr); err != nil {
					sent += i
					return err
				}
			}
			sent += len(bSlices.pkts)
		} else {
			n, err := bs.writeBatchTo(runAddr, bSlices.pkts)
			sent += n
			if err != nil {
				return err
			}
		}
		bSlices.pkts = bSlices.pkts[:0]
		return nil
	}
	for i := range ms {
		addr := ms[i].Addr
		if addr == nil {
			continue
		}
		var peer *serverPeer
		var key string
		if lastPeer != nil && addr == lastPeer.stableAddr {
			peer = lastPeer
			key = lastKey
		} else {
			key = addr.String()
			if key == lastKey && lastPeer != nil {
				peer = lastPeer
			} else {
				s.mu.RLock()
				peer = s.byStable[key]
				s.mu.RUnlock()
				lastKey = key
				lastPeer = peer
			}
		}
		if peer == nil {
			continue
		}
		sock := peer.txSock.Load()
		txAddr := peer.txAddr.Load()
		if txAddr == nil || (sock == nil && peer.sharedDstPort.Load() == 0) {
			continue
		}
		if len(bSlices.pkts) > 0 && (sock != runSock || key != runKey) {
			if err := flush(); err != nil {
				return sent, err
			}
		}
		plain := flattenMsgBuffers(ms[i].Buffers, scratch[:])
		sealBuf := getUDPFrame()
		bSlices.pooled = append(bSlices.pooled, sealBuf)
		wire, err := peer.dual.seal(sealBuf[:0], transport.FrameKindStream, plain)
		if err != nil {
			return sent, err
		}
		if obfs != "" {
			wrapBuf := getUDPFrame()
			bSlices.pooled = append(bSlices.pooled, wrapBuf)
			wire = obfsWrapInto(wrapBuf[:0], wire, obfs)
		}
		runSock = sock
		runPeer = peer
		runAddr = txAddr
		runKey = key
		bSlices.pkts = append(bSlices.pkts, wire)
	}
	if err := flush(); err != nil {
		return sent, err
	}
	return len(ms), nil
}

func (s *ServerConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if addr == nil {
		return 0, errors.New("udpmasq: nil addr")
	}
	s.mu.RLock()
	peer := s.byStable[addr.String()]
	s.mu.RUnlock()
	if peer == nil {
		return 0, errors.New("udpmasq: unknown peer")
	}
	return s.sendPeerFrame(peer, transport.FrameKindStream, p, s.rtCfg.Load().obfs)
}

func (s *ServerConn) WriteDatagram(addr net.Addr, frameKind byte, payload []byte) (int, error) {
	if addr == nil {
		return 0, errors.New("udpmasq: nil addr")
	}
	if frameKind != transport.FrameKindDatagram && frameKind != transport.FrameKindDatagramFEC {
		frameKind = transport.FrameKindDatagram
	}
	s.mu.RLock()
	peer := s.byStable[addr.String()]
	s.mu.RUnlock()
	if peer == nil {
		return 0, errors.New("udpmasq: unknown peer")
	}
	return s.sendPeerFrame(peer, frameKind, payload, s.rtCfg.Load().obfs)
}

func (s *ServerConn) SetDatagramHandler(fn transport.DatagramHandler) {
	if fn == nil {
		s.dgHandler.Store(nil)
		return
	}
	s.dgHandler.Store(&fn)
}

func (s *ServerConn) SetPeerCloseHandler(fn func(addr net.Addr)) {
	if fn == nil {
		s.closeHandler.Store(nil)
		return
	}
	s.closeHandler.Store(&fn)
}

func (s *ServerConn) ClosePeer(addr net.Addr) {
	if addr == nil {
		return
	}
	s.mu.RLock()
	peer := s.byStable[addr.String()]
	s.mu.RUnlock()
	if peer != nil {
		s.sendPeerFrame(peer, transport.FrameKindCloseNotify, []byte{0}, s.rtCfg.Load().obfs)
		s.removePeer(peer, false)
	}
}

func (s *ServerConn) SetPeerWirePayloadCap(addr net.Addr, maxWire int) {
	if addr == nil {
		return
	}
	s.mu.RLock()
	peer := s.byStable[addr.String()]
	s.mu.RUnlock()
	if peer != nil {
		peer.wireCap.Store(int32(maxWire))
	}
}

func (s *ServerConn) PeerIsTLSMode(_ net.Addr) bool { return true }

func (s *ServerConn) PeerLastAuthRxNano(addr net.Addr) int64 {
	if addr == nil {
		return 0
	}
	s.mu.RLock()
	peer := s.byStable[addr.String()]
	s.mu.RUnlock()
	if peer == nil {
		return 0
	}
	return peer.lastRxNs.Load()
}

func (s *ServerConn) SafeKCPMTU(addr net.Addr, fecEnabled bool) int {
	obfs := s.rtCfg.Load().obfs
	mtu := 1350 - shortHdrLen - 1 - aeadTagLen
	if obfs != "" {
		mtu -= obfsSaltLen
	}
	if fecEnabled {
		mtu -= 10
	}
	if addr != nil {
		s.mu.RLock()
		peer := s.byStable[addr.String()]
		s.mu.RUnlock()
		if peer != nil {
			if wc := int(peer.wireCap.Load()); wc > 0 {
				capMTU := wc - 28 - shortHdrLen - 1 - aeadTagLen
				if fecEnabled {
					capMTU -= 10
				}
				if capMTU < mtu {
					mtu = capMTU
				}
			}
		}
	}
	if mtu < 256 {
		mtu = 256
	}
	return mtu
}

func (s *ServerConn) Capabilities() transport.Capabilities {
	return transport.Capabilities{
		Name:              "udp-h3masq",
		Reliable:          false,
		SupportsPortHop:   true,
		SupportsDatagram:  true,
		RequiresPrivilege: false,
		MaxPayloadMTU:     1350,
	}
}

func (s *ServerConn) LocalAddr() net.Addr { return s.primaryAddr }
func (s *ServerConn) SetDeadline(t time.Time) error {
	return s.SetReadDeadline(t)
}
func (s *ServerConn) SetReadDeadline(t time.Time) error {
	if t.IsZero() {
		s.readDL.Store(0)
	} else {
		s.readDL.Store(t.UnixNano())
	}
	return nil
}
func (s *ServerConn) SetWriteDeadline(_ time.Time) error { return nil }

func (s *ServerConn) Close() error {
	s.closeMu.Lock()
	if s.closed.Swap(true) {
		s.closeMu.Unlock()
		return nil
	}
	close(s.doneCh)
	s.closeMu.Unlock()
	if s.masq != nil {
		s.masq.close()
	}
	var firstErr error
	for _, sock := range s.sockets {
		if err := sock.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	s.mu.Lock()
	sender := s.shareSender
	s.shareSender = nil
	s.mu.Unlock()
	if sender != nil {
		_ = sender.close()
	}
	s.wg.Wait()
	for _, bs := range s.sockBatches {
		if bs != nil {
			bs.releaseRxBuffers()
		}
	}
	for {
		select {
		case item := <-s.rxCh:
			putUDPFrame(item.buf)
		default:
			return firstErr
		}
	}
}
