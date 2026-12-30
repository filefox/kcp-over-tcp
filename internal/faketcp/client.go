package faketcp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"kot/internal/crypto"
	"kot/internal/packet"
	"kot/internal/rawlink"
	"kot/pkg/transport"
)

var _ transport.PacketSession = (*ClientConn)(nil)

type ClientConfig struct {
	Env               rawlink.NetEnv
	ServerIP          netip.Addr
	ServerPort        uint16
	PSK               []byte
	Cipher            string
	TLS               crypto.TLSOptions
	VerifyChecksum    bool
	KeepaliveInterval time.Duration
	HandshakeTimeout  time.Duration
	Hooks             Hooks
	// Optional deterministic ISN for testing 32-bit sequence wrap-around.
	InitialSeq *uint32
}

type ClientConn struct {
	cfg          ClientConfig
	writer       func([]byte) error
	strictWriter func([]byte) error
	batchWriter  rawlink.BatchWriter
	gsoWriter   rawlink.GSOBatchWriter
	link        rawlink.RawLink
	mux         *ClientMux
	localPort   uint16
	localAddr   *PeerAddr
	remoteAddr  *PeerAddr
	pool        *packet.FramePool

	tcpSession

	stateMu          sync.Mutex
	phase            uint8 // 0=synSent, 1=authSent, 2=established
	phaseAtomic      atomic.Uint32
	isnC             uint32
	isnS             uint32
	authPayloadLen   uint32
	serverAuthEndSeq uint32
	establishedAt    time.Time
	handshake        *crypto.ClientHandshake
	tlsHandshake     *crypto.TLSClientHandshake
	shReasm          tlsRecordReassembler
	wireCipherSuite  uint16
	usedPQ           atomic.Bool
	cipher           *crypto.SessionCipher
	cipherAtomic     atomic.Pointer[crypto.SessionCipher]

	synAckCh         chan uint32
	authDoneCh       chan struct{}
	authDoneOnce     sync.Once
	shFlightDoneCh   chan struct{}
	shFlightDoneOnce sync.Once

	lastRxNano         atomic.Int64
	lastProbeNano      atomic.Int64
	lastChallengeAckNs atomic.Int64
	coarseNowNs        atomic.Int64
	peerMSS            atomic.Uint32
	localMTU           int
	stackProfile       tcpStackProfile

	curGatewayMAC      atomic.Uint64
	datagramHandler    atomic.Pointer[transport.DatagramHandler]
	rxCh               chan rxItem
	readDL          *deadlineSignal
	closeMu         sync.Mutex
	closeNoticeSent atomic.Bool
	closing         atomic.Bool
	peerFinCh       chan struct{}
	peerFinOnce     sync.Once
	closed          bool
	closedAtomic    atomic.Bool
	closeErr        error
	doneCh          chan struct{}
}

const (
	clientPhaseSynSent     = 0
	clientPhaseAuthSent    = 1
	clientPhaseEstablished = 2

	maxClientSHReasm = 2048
	maxClientSHOOO   = 4
)

func (c *ClientConn) resetServerHelloReasmLocked() {
	c.shReasm.reset()
}

func (c *ClientConn) ingestServerHelloLocked(seq uint32, payload []byte) (fullSH []byte, endSeq uint32, needACK bool, ackNum uint32) {
	return c.shReasm.ingestServerHello(c.isnS+1, seq, payload)
}

// DialClient establishes a stateful Fake-TCP + 1-RTT X25519/PSK authenticated PacketConn
// over an exclusive RawLink.
func DialClient(ctx context.Context, link rawlink.RawLink, cfg ClientConfig) (*ClientConn, error) {
	return dialClientInternal(ctx, link, nil, cfg)
}

// DialClientOnMux establishes a stateful Fake-TCP PacketConn sharing a ClientMux.
func DialClientOnMux(ctx context.Context, mux *ClientMux, cfg ClientConfig) (*ClientConn, error) {
	return dialClientInternal(ctx, nil, mux, cfg)
}

func normalizeClientConfig(cfg ClientConfig) ClientConfig {
	if cfg.ServerIP.IsValid() {
		cfg.ServerIP = cfg.ServerIP.Unmap()
	}
	if cfg.Env.LocalIP.IsValid() {
		cfg.Env.LocalIP = cfg.Env.LocalIP.Unmap()
	}
	if cfg.Cipher == "" {
		cfg.Cipher = crypto.CipherAuto
	}
	if cfg.TLS.Cipher == "" {
		cfg.TLS.Cipher = cfg.Cipher
	}
	if cfg.KeepaliveInterval <= 0 {
		cfg.KeepaliveInterval = 20 * time.Second
	}
	if cfg.HandshakeTimeout <= 0 {
		cfg.HandshakeTimeout = 5 * time.Second
	}
	return cfg
}

type dstMACWriter struct {
	sess   *tcpSession
	write  func([]byte) error
	strict func([]byte) error
	batch  rawlink.BatchWriter
	gso    rawlink.GSOBatchWriter
}

func (w *dstMACWriter) writePacket(data []byte) error {
	w.sess.applyDstMAC(data)
	return w.write(data)
}

func (w *dstMACWriter) writePacketStrict(data []byte) error {
	w.sess.applyDstMAC(data)
	if w.strict != nil {
		return w.strict(data)
	}
	return w.write(data)
}

func (w *dstMACWriter) WritePacketBatch(frames [][]byte) (int, error) {
	for _, f := range frames {
		w.sess.applyDstMAC(f)
	}
	return w.batch.WritePacketBatch(frames)
}

func (w *dstMACWriter) GSOEnabled() bool {
	return w.gso != nil && w.gso.GSOEnabled()
}

func (w *dstMACWriter) WriteGSOBatch(items []rawlink.GSOBatchItem) (int, error) {
	for i := range items {
		w.sess.applyDstMAC(items[i].Hdr)
	}
	return w.gso.WriteGSOBatch(items)
}

func packMAC(mac [6]byte) uint64 {
	return (uint64(1) << 48) |
		(uint64(mac[0]) << 40) |
		(uint64(mac[1]) << 32) |
		(uint64(mac[2]) << 24) |
		(uint64(mac[3]) << 16) |
		(uint64(mac[4]) << 8) |
		uint64(mac[5])
}

func (c *ClientConn) bindTransport(link rawlink.RawLink, mux *ClientMux) error {
	c.curGatewayMAC.Store(packMAC(c.cfg.Env.GatewayMAC))
	if mux != nil {
		port, err := mux.allocatePortHandlers(muxPortHandler{
			onFrame:       c.handleFrame,
			onOwnedFrame:  c.handleFrameOwned,
			cipherHint:    c.cipherHint,
			onOversized:   c.handleOversizedUnSplitFrame,
			onAuthDrop:    c.cfg.Hooks.OnAuthDrop,
			onRxQueueDrop: c.cfg.Hooks.OnRxQueueDrop,
			onGatewayMAC:  c.SetGatewayMAC,
		})
		if err != nil {
			return err
		}
		c.localPort = port
		dw := &dstMACWriter{
			sess:   &c.tcpSession,
			write:  mux.WritePacketData,
			strict: mux.WritePacketDataStrict,
			batch:  mux,
		}
		if mux.linkGSO != nil {
			dw.gso = mux
		}
		c.writer = dw.writePacket
		c.strictWriter = dw.writePacketStrict
		c.batchWriter = dw
		if dw.gso != nil {
			c.gsoWriter = dw
		}
		return nil
	}
	c.localPort = randomEphemeralPort()
	dw := &dstMACWriter{
		sess:  &c.tcpSession,
		write: link.WritePacketData,
	}
	if sw, ok := link.(rawlink.StrictPacketWriter); ok {
		dw.strict = sw.WritePacketDataStrict
	}
	if bw, ok := link.(rawlink.BatchWriter); ok {
		dw.batch = bw
		c.batchWriter = dw
	}
	if gw, ok := link.(rawlink.GSOBatchWriter); ok {
		dw.gso = gw
		c.gsoWriter = dw
	}
	c.writer = dw.writePacket
	c.strictWriter = dw.writePacketStrict
	return nil
}

// SetGatewayMAC patches the outgoing Ethernet destination MAC in-place when
// oldMAC matches the connection's current gateway MAC (or oldMAC is zero),
// letting active Fake-TCP sessions survive AP roaming / gateway MAC changes.
func (c *ClientConn) SetGatewayMAC(oldMAC, newMAC [6]byte) {
	if newMAC == ([6]byte{}) {
		return
	}
	next := packMAC(newMAC)
	if oldMAC == ([6]byte{}) {
		c.curGatewayMAC.Store(next)
		c.tcpSession.SetDstMAC(newMAC)
		return
	}
	want := packMAC(oldMAC)
	if c.curGatewayMAC.CompareAndSwap(want, next) {
		c.tcpSession.SetDstMAC(newMAC)
	}
}

func dialClientInternal(ctx context.Context, link rawlink.RawLink, mux *ClientMux, cfg ClientConfig) (*ClientConn, error) {
	cfg = normalizeClientConfig(cfg)
	isnC := cryptoRandUint32()
	if cfg.InitialSeq != nil {
		isnC = *cfg.InitialSeq
	}

	pool := packet.NewFramePool()
	if mux != nil && mux.pool != nil {
		pool = mux.pool
	}

	c := &ClientConn{
		cfg:            cfg,
		link:           link,
		mux:            mux,
		remoteAddr:     NewPeerAddr(cfg.ServerIP, cfg.ServerPort),
		pool:           pool,
		isnC:           isnC,
		synAckCh:       make(chan uint32, 1),
		authDoneCh:     make(chan struct{}),
		shFlightDoneCh: make(chan struct{}),
		peerFinCh:      make(chan struct{}),
		rxCh:           make(chan rxItem, 2048),
		readDL:         newDeadlineSignal(),
		doneCh:         make(chan struct{}),
	}
	c.tsOffset = cryptoRandUint32()
	c.ipID.Store(cryptoRandUint32() & 0xFFFF)

	if err := c.bindTransport(link, mux); err != nil {
		return nil, err
	}

	c.localAddr = NewPeerAddr(cfg.Env.LocalIP, c.localPort)
	c.localMTU = detectLocalInterfaceMTU(cfg.Env.InterfaceName)
	c.stackProfile = clientStackProfile(cfg.TLS.Fingerprint)
	c.zeroIPID = c.stackProfile.zeroIPID
	c.tpl = packet.NewHeaderTemplate(
		net.HardwareAddr(cfg.Env.LocalMAC[:]),
		net.HardwareAddr(cfg.Env.GatewayMAC[:]),
		cfg.Env.LocalIP,
		cfg.ServerIP,
		c.localPort,
		cfg.ServerPort,
	)
	c.tpl.SetTTL(c.stackProfile.ttl)
	c.winTrack.init(c.stackProfile.initWindow(c.tpl.IsIPv6()), c.stackProfile.maxWin, c.stackProfile.wscale)

	if mux == nil {
		go c.directReadLoop()
		go c.coarseClockLoop()
	}

	hsCtx, cancel := context.WithTimeout(ctx, cfg.HandshakeTimeout)
	defer cancel()

	if err := c.performHandshake(hsCtx); err != nil {
		_ = c.Close()
		return nil, err
	}

	now := time.Now().UnixNano()
	c.coarseNowNs.Store(now)
	c.lastTxNano.Store(now)
	c.lastRxNano.Store(now)
	go c.keepaliveLoop()
	return c, nil
}

func (c *ClientConn) coarseClockLoop() {
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-c.doneCh:
			return
		case now := <-ticker.C:
			c.coarseNowNs.Store(now.UnixNano())
		}
	}
}

func (c *ClientConn) cipherHint() (tlsMode bool, hintSegLen int) {
	sc := c.cipherAtomic.Load()
	if sc == nil {
		return c.cfg.TLS.Enabled, -1
	}
	return sc.IsTLSMode(), sc.LastRxContLen()
}

func (c *ClientConn) rxNowNs() int64 {
	if c.mux != nil {
		if ns := c.mux.coarseNowNs.Load(); ns != 0 {
			return ns
		}
	}
	if ns := c.coarseNowNs.Load(); ns != 0 {
		return ns
	}
	return time.Now().UnixNano()
}

func (c *ClientConn) getClosedErr() error {
	c.closeMu.Lock()
	err := c.closeErr
	c.closeMu.Unlock()
	if err == nil {
		return ErrConnClosed
	}
	return err
}

// SetPeerGSOAllowed toggles loss-aware TCP GSO super-frame emission for this connection.
func (c *ClientConn) SetPeerGSOAllowed(_ net.Addr, allowed bool) {
	c.gsoBlocked.Store(!allowed)
}

func (c *ClientConn) directReadLoop() {
	var parsed packet.ParsedFrame
	var subBuf [64][]byte
	var pktCount uint32
	for {
		raw, err := c.link.ZeroCopyReadPacketData()
		if err != nil {
			c.fail(err)
			return
		}
		if (pktCount & 31) == 0 {
			c.coarseNowNs.Store(time.Now().UnixNano())
		}
		pktCount++
		if err := packet.ParseFrameDataFast(raw, c.cfg.VerifyChecksum, &parsed); err != nil {
			continue
		}
		maxSeg := packet.MaxTCPPayload
		if parsed.SrcIP.Is6() {
			maxSeg = packet.MaxTCPPayloadV6
		}
		if len(parsed.Payload) > maxSeg && (parsed.Flags&(packet.FlagSYN|packet.FlagRST)) == 0 {
			tlsMode, hintSeg := c.cipherHint()
			if hintSeg < 0 {
				c.handleFrame(&parsed)
				continue
			}
			if subs, ok := crypto.SplitCoalescedFrames(parsed.Payload, tlsMode, hintSeg, subBuf[:]); ok {
				subSeq := parsed.Seq
				for _, sub := range subs {
					if len(sub) > packet.MaxFrameSize {
						break
					}
					sp := parsed
					sp.Seq = subSeq
					sp.Payload = sub
					c.handleFrame(&sp)
					subSeq += uint32(len(sub))
				}
				continue
			}
			if c.handleOversizedUnSplitFrame(&parsed) {
				continue
			}
			if c.cfg.Hooks.OnAuthDrop != nil {
				c.cfg.Hooks.OnAuthDrop()
			}
			continue
		}
		c.handleFrame(&parsed)
	}
}

func (c *ClientConn) waitHandshakeSYNACK(ctx context.Context) (uint32, time.Duration, error) {
	// RFC 6298 / RFC 9002 initial handshake PTO: start at 280ms so 200-270ms
	// transoceanic paths complete in 1 RTT without firing premature duplicate SYNs.
	backoff := 280 * time.Millisecond
	txSent := 0
	txDrops := 0
	var lastTXErr error
	var firstSYNSentAt time.Time
	for {
		now := time.Now()
		if err := c.sendSYN(); err != nil {
			if errors.Is(err, rawlink.ErrTXCongested) {
				txDrops++
				lastTXErr = err
			} else {
				return 0, 0, fmt.Errorf("%w: send SYN: %v", ErrHandshakeFail, err)
			}
		} else {
			txSent++
			if txSent == 1 {
				firstSYNSentAt = now
			}
		}
		timer := time.NewTimer(backoff)
		select {
		case isnS := <-c.synAckCh:
			timer.Stop()
			// Karn's algorithm (RFC 6298 §3): only sample handshake RTT from an
			// unambiguous non-retransmitted SYN.
			var synRTT time.Duration
			if txSent == 1 && !firstSYNSentAt.IsZero() {
				synRTT = time.Since(firstSYNSentAt)
			}
			return isnS, synRTT, nil
		case <-c.doneCh:
			timer.Stop()
			return 0, 0, c.getClosedErr()
		case <-ctx.Done():
			timer.Stop()
			if txDrops > 0 {
				return 0, 0, fmt.Errorf("%w: %w (tx_sent=%d tx_drops=%d last_tx_err=%v): %v", ErrHandshakeFail, ErrSYNACKTimeout, txSent, txDrops, lastTXErr, ctx.Err())
			}
			return 0, 0, fmt.Errorf("%w: %w (tx_sent=%d tx_drops=0): %v", ErrHandshakeFail, ErrSYNACKTimeout, txSent, ctx.Err())
		case <-timer.C:
			backoff = min((backoff*3)/2, 1000*time.Millisecond)
		}
	}
}

func (c *ClientConn) completeServerAuthFlight() error {
	if !c.cfg.TLS.Enabled {
		_ = c.sendACK(c.loadSeq(), c.rcvNxtAtomic.Load())
		return nil
	}
	waitTimer := time.NewTimer(15 * time.Millisecond)
	select {
	case <-c.shFlightDoneCh:
		waitTimer.Stop()
	case <-waitTimer.C:
	case <-c.doneCh:
		waitTimer.Stop()
		return c.getClosedErr()
	}
	c.stateMu.Lock()
	suite := c.wireCipherSuite
	c.stateMu.Unlock()
	finFlight := crypto.BuildTLSClientFinishedFlightForCipher(suite)
	s := c.reserveSeq(uint32(len(finFlight)))
	_ = c.sendRawPayload(finFlight, s, c.rcvNxtAtomic.Load(), 0)
	return nil
}

func (c *ClientConn) performHandshake(ctx context.Context) error {
	isnS, synRTT, err := c.waitHandshakeSYNACK(ctx)
	if err != nil {
		return err
	}

	var (
		ch         *crypto.ClientHandshake
		tlsCH      *crypto.TLSClientHandshake
		clientAuth []byte
	)
	if c.cfg.TLS.Enabled {
		tlsCH, clientAuth, err = crypto.NewTLSClientHandshake(c.cfg.PSK, c.isnC, isnS, c.cfg.TLS)
	} else {
		ch, clientAuth, err = crypto.NewClientHandshake(c.cfg.PSK, c.isnC, isnS)
	}
	if err != nil {
		return fmt.Errorf("%w: %v", ErrHandshakeFail, err)
	}

	authSeq := c.isnC + 1
	ackNum := isnS + 1
	c.stateMu.Lock()
	c.isnS = isnS
	c.setSeq(authSeq)
	c.rxSeq.init(ackNum)
	c.rcvNxtAtomic.Store(ackNum)
	c.authPayloadLen = uint32(len(clientAuth))
	c.handshake = ch
	c.tlsHandshake = tlsCH
	c.phase = clientPhaseAuthSent
	c.phaseAtomic.Store(clientPhaseAuthSent)
	c.stateMu.Unlock()

	if err := c.sendACK(authSeq, ackNum); err != nil {
		return fmt.Errorf("%w: send ACK: %v", ErrHandshakeFail, err)
	}

	// Send 1-RTT ClientAuth with fixed authSeq on retry, sizing the initial RTO
	// from the measured SYN-ACK RTT (RFC 6298 / RFC 9002 PTO) so high-RTT links
	// avoid false duplicate ClientHello flights and spurious MSS step-downs.
	backoff := 280 * time.Millisecond
	if synRTT > 0 {
		pto := synRTT*2 + 80*time.Millisecond
		if pto > backoff {
			backoff = min(pto, 1200*time.Millisecond)
		}
	}
	attempt := 0
	for {
		localMSS := localMTUtoMSS(c.localMTU, c.tpl.IsIPv6())
		maxSeg := effectiveSegMSSWithLocal(&c.tpl, uint16(c.peerMSS.Load()), localMSS)
		if attempt == 1 && maxSeg > 1360 {
			maxSeg = 1360
		} else if attempt >= 2 && maxSeg > 1200 {
			maxSeg = 1200
		}
		if localMSS >= 536 && int(localMSS) < maxSeg {
			maxSeg = int(localMSS)
		}
		if err := c.sendRawPayload(clientAuth, authSeq, ackNum, maxSeg); err != nil {
			return fmt.Errorf("%w: send ClientAuth: %v", ErrHandshakeFail, err)
		}
		timer := time.NewTimer(backoff)
		select {
		case <-c.authDoneCh:
			timer.Stop()
			return c.completeServerAuthFlight()
		case <-c.doneCh:
			timer.Stop()
			return c.getClosedErr()
		case <-ctx.Done():
			timer.Stop()
			return fmt.Errorf("%w: ServerAuth timeout: %v", ErrHandshakeFail, ctx.Err())
		case <-timer.C:
			attempt++
			backoff = min((backoff*3)/2, 1200*time.Millisecond)
		}
	}
}

func (c *ClientConn) sendSYN() error {
	buf := c.pool.Get()
	var optBuf [24]byte
	opts := buildClientSYNOptions(optBuf[:], c.stackProfile, c.tpl.IsIPv6(), tcpTimestampMs(c.tsOffset))
	n := c.tpl.BuildSYNWithOpts(buf[:], c.isnC, c.stackProfile.synWindow(c.tpl.IsIPv6()), opts, c.nextIPID())
	wf := c.strictWriter
	if wf == nil {
		wf = c.writer
	}
	err := wf(buf[:n])
	c.pool.Put(buf)
	if err == nil {
		c.lastTxNano.Store(time.Now().UnixNano())
	}
	return err
}

func (c *ClientConn) sendACK(seq, ack uint32) error {
	return c.tcpSession.sendACK(c.pool, c.writer, seq, ack, len(c.rxCh), cap(c.rxCh))
}

func (c *ClientConn) recordRxData(seq, payloadLen uint32, nowNs int64) {
	c.tcpSession.recordRxData(c.pool, c.writer, seq, payloadLen, nowNs, len(c.rxCh), cap(c.rxCh))
}

// sendChallengeACK emits a rate-limited RFC 5961 Section 3.2/7 Challenge ACK
// in response to an in-window non-exact RST segment without closing the connection.
func (c *ClientConn) sendChallengeACK(rcvNxt uint32) {
	nowNs := time.Now().UnixNano()
	prev := c.lastChallengeAckNs.Load()
	if prev != 0 && nowNs-prev < int64(challengeAckMinInterval) {
		return
	}
	if !c.lastChallengeAckNs.CompareAndSwap(prev, nowNs) {
		return
	}
	_ = c.sendACK(c.loadSeq(), rcvNxt)
}

// sendCloseNotice emits a single AEAD-authenticated graceful-close control frame
// on established connections so updated servers immediately release the session
// (and stop KCP retransmissions) without trusting spoofable plain TCP FIN/RST.
func (c *ClientConn) sendCloseNotice() {
	if !c.closeNoticeSent.CompareAndSwap(false, true) {
		return
	}
	if c.phaseAtomic.Load() != clientPhaseEstablished {
		return
	}
	cipher := c.cipherAtomic.Load()
	if cipher == nil {
		return
	}
	frame := c.pool.Get()
	defer c.pool.Put(frame)

	hdrLen := c.tpl.HeaderLen()
	var (
		seq       uint32
		sealedLen int
	)
	if cipher.IsTLSMode() {
		c.seqMu.Lock()
		seq = c.sndNxt
		sealedLen = cipher.BuildV2CloseNotify(frame[hdrLen:], seq)
		if sealedLen > 0 {
			c.sndNxt += uint32(sealedLen)
		}
		c.seqMu.Unlock()
		if sealedLen <= 0 {
			return
		}
	} else {
		var err error
		sealedLen, err = cipher.SealInto(frame[hdrLen:], closeNoticePayload)
		if err != nil {
			return
		}
		seq = c.reserveSeq(uint32(sealedLen))
	}
	ack := c.rcvNxtAtomic.Load()
	win := c.winTrack.advertise(len(c.rxCh), cap(c.rxCh), seq)
	if frameLen, err := c.buildDataFrame(frame[:], sealedLen, seq, ack, packet.FlagPSH|packet.FlagACK, win); err == nil {
		_ = c.writer(frame[:frameLen])
	}
}

func (c *ClientConn) sendV2Keepalive(isPong bool) {
	if c.phaseAtomic.Load() != clientPhaseEstablished {
		return
	}
	c.tcpSession.sendV2Keepalive(c.pool, c.cipherAtomic.Load(), c.writer, isPong, len(c.rxCh), cap(c.rxCh))
}

func (c *ClientConn) sendFIN() {
	if c.phaseAtomic.Load() == clientPhaseSynSent {
		return
	}
	s := c.reserveSeq(1)
	buf := c.pool.Get()
	win := c.winTrack.advertise(len(c.rxCh), cap(c.rxCh), s)
	n, err := c.buildDataFrame(buf[:], 0, s, c.rcvNxtAtomic.Load(), packet.FlagFIN|packet.FlagACK, win)
	if err == nil {
		_ = c.writer(buf[:n])
	}
	c.pool.Put(buf)
}

func (c *ClientConn) sendRawPayload(payload []byte, seq, ack uint32, maxSeg int) error {
	if maxSeg <= 0 {
		maxSeg = effectiveSegMSSWithLocal(&c.tpl, uint16(c.peerMSS.Load()), localMTUtoMSS(c.localMTU, c.tpl.IsIPv6()))
	}
	return c.tcpSession.sendSegmented(c.pool, c.writer, payload, seq, ack, maxSeg, len(c.rxCh), cap(c.rxCh))
}

func (c *ClientConn) handleFrame(pkt *packet.ParsedFrame) {
	c.handleFrameInternal(pkt, nil)
}

func (c *ClientConn) handleFrameOwned(pkt *packet.ParsedFrame, ownedBuf *[packet.MaxFrameSize]byte) {
	c.handleFrameInternal(pkt, ownedBuf)
}

func (c *ClientConn) enqueuePlaintext(buf *[packet.MaxFrameSize]byte, off, n int) {
	if c.cfg.Hooks.OnRx != nil {
		c.cfg.Hooks.OnRx(n)
	}
	select {
	case c.rxCh <- rxItem{buf: buf, off: off, n: n, addr: c.remoteAddr}:
	default:
		if c.cfg.Hooks.OnRxQueueDrop != nil {
			c.cfg.Hooks.OnRxQueueDrop()
		}
		c.pool.Put(buf)
	}
}

func (c *ClientConn) handleClosingFrame(pkt *packet.ParsedFrame, ownedBuf *[packet.MaxFrameSize]byte) {
	if len(pkt.Payload) > 0 {
		c.advanceRcvNxtDirect(pkt.Seq + uint32(len(pkt.Payload)))
	}
	if (pkt.Flags & packet.FlagFIN) != 0 {
		c.advanceRcvNxtDirect(pkt.Seq + uint32(len(pkt.Payload)) + 1)
		_ = c.sendACK(c.loadSeq(), c.rcvNxtAtomic.Load())
		c.peerFinOnce.Do(func() { close(c.peerFinCh) })
	}
	if ownedBuf != nil {
		c.pool.Put(ownedBuf)
	}
}

func (c *ClientConn) isTrailingServerHelloCert(pkt *packet.ParsedFrame) bool {
	if !c.cfg.TLS.Enabled {
		return false
	}
	c.stateMu.Lock()
	ok := !c.establishedAt.IsZero() && time.Since(c.establishedAt) < 3*time.Second &&
		uint32(pkt.Seq-(c.isnS+1)) < 32768
	c.stateMu.Unlock()
	return ok
}

func (c *ClientConn) handleOversizedUnSplitFrame(pkt *packet.ParsedFrame) bool {
	if !c.cfg.TLS.Enabled || pkt.SrcIP != c.cfg.ServerIP || pkt.SrcPort != c.cfg.ServerPort || pkt.DstPort != c.localPort {
		return false
	}
	phase := c.phaseAtomic.Load()
	if phase == clientPhaseAuthSent {
		c.handleFrame(pkt)
		return true
	}
	if phase == clientPhaseEstablished && c.isTrailingServerHelloCert(pkt) {
		c.advanceRcvNxtDirect(pkt.Seq + uint32(len(pkt.Payload)))
		if (pkt.Flags & packet.FlagPSH) != 0 {
			c.shFlightDoneOnce.Do(func() { close(c.shFlightDoneCh) })
		}
		return true
	}
	return false
}

func (c *ClientConn) handleDecryptError(
	cipher *crypto.SessionCipher,
	pkt *packet.ParsedFrame,
	ownedBuf, outBuf *[packet.MaxFrameSize]byte,
	err error,
	onPlain func(uint32, *[packet.MaxFrameSize]byte, int, byte),
	onKeepalive func(bool),
) {
	defer c.pool.Put(outBuf)
	payloadLen := uint32(len(pkt.Payload))
	if errors.Is(err, crypto.ErrV2KeepalivePing) || errors.Is(err, crypto.ErrV2KeepalivePong) {
		nowNs := time.Now().UnixNano()
		c.recordRxData(pkt.Seq, payloadLen, nowNs)
		c.lastRxNano.Store(nowNs)
		if errors.Is(err, crypto.ErrV2KeepalivePing) {
			go c.sendV2Keepalive(true)
		}
		return
	}
	// Fallback: small-packet GRO coalescing (<= maxTCPPayload) — split and decrypt each sub-frame.
	if ownedBuf == nil && payloadLen >= 48 {
		nowNs := c.rxNowNs()
		if _, delivered := decryptCoalescedFrames(c.pool, cipher, pkt.Payload, pkt.Seq, cipher.IsTLSMode(), onPlain, onKeepalive); delivered {
			c.recordRxData(pkt.Seq, payloadLen, nowNs)
			c.lastRxNano.Store(nowNs)
			return
		}
	}
	if c.isTrailingServerHelloCert(pkt) {
		endSeq := pkt.Seq + payloadLen
		c.advanceRcvNxtDirect(endSeq)
		if (pkt.Flags & packet.FlagPSH) != 0 {
			c.shFlightDoneOnce.Do(func() { close(c.shFlightDoneCh) })
		}
		return
	}
	if c.cfg.Hooks.OnAuthDrop != nil {
		c.cfg.Hooks.OnAuthDrop()
	}
}

func (c *ClientConn) handleEstablishedData(pkt *packet.ParsedFrame, ownedBuf *[packet.MaxFrameSize]byte) {
	if c.tsEnabled.Load() {
		updatePeerTS(&c.peerTSVal, pkt.Options)
	}
	if c.closing.Load() {
		c.handleClosingFrame(pkt, ownedBuf)
		return
	}
	if len(pkt.Payload) == 0 {
		if ownedBuf != nil {
			c.pool.Put(ownedBuf)
		}
		return
	}
	cipher := c.cipherAtomic.Load()
	if cipher == nil {
		if ownedBuf != nil {
			c.pool.Put(ownedBuf)
		}
		if c.cfg.Hooks.OnAuthDrop != nil {
			c.cfg.Hooks.OnAuthDrop()
		}
		return
	}
	if c.cfg.TLS.Enabled {
		if crypto.IsTLSChangeCipherSpecRecord(pkt.Payload) {
			c.winTrack.onRecv(uint32(len(pkt.Payload)))
			c.advanceRcvNxtDirect(pkt.Seq + uint32(len(pkt.Payload)))
			if (pkt.Flags & packet.FlagPSH) != 0 {
				c.shFlightDoneOnce.Do(func() { close(c.shFlightDoneCh) })
			}
			if ownedBuf != nil {
				c.pool.Put(ownedBuf)
			}
			return
		}
	} else if pkt.Payload[0] != crypto.FrameData && pkt.Payload[0] != crypto.FrameDatagram && pkt.Payload[0] != crypto.FrameDatagramFEC {
		if ownedBuf != nil {
			c.pool.Put(ownedBuf)
		}
		if c.cfg.Hooks.OnAuthDrop != nil {
			c.cfg.Hooks.OnAuthDrop()
		}
		return
	}

	dispatchPlain := func(sb *[packet.MaxFrameSize]byte, off, n int, kind byte) {
		if kind == crypto.FrameKindDatagram || kind == crypto.FrameKindDatagramFEC {
			if fnPtr := c.datagramHandler.Load(); fnPtr != nil && *fnPtr != nil {
				(*fnPtr)(c.remoteAddr, kind, sb[off:off+n])
			}
			c.pool.Put(sb)
			return
		}
		c.enqueuePlaintext(sb, off, n)
	}
	onPlain := func(_ uint32, sb *[packet.MaxFrameSize]byte, n int, kind byte) {
		dispatchPlain(sb, 0, n, kind)
	}
	onKeepalive := func(isPing bool) {
		if isPing {
			go c.sendV2Keepalive(true)
		}
	}

	if c.cfg.TLS.Enabled && crypto.IsMultiTLSAppData(pkt.Payload) {
		nowNs := c.rxNowNs()
		if splitOK, delivered := decryptCoalescedFrames(c.pool, cipher, pkt.Payload, pkt.Seq, true, onPlain, onKeepalive); splitOK {
			if ownedBuf != nil {
				c.pool.Put(ownedBuf)
			}
			if delivered {
				c.recordRxData(pkt.Seq, uint32(len(pkt.Payload)), nowNs)
				c.lastRxNano.Store(nowNs)
				return
			}
			if c.isTrailingServerHelloCert(pkt) {
				c.advanceRcvNxtDirect(pkt.Seq + uint32(len(pkt.Payload)))
				if (pkt.Flags & packet.FlagPSH) != 0 {
					c.shFlightDoneOnce.Do(func() { close(c.shFlightDoneCh) })
				}
				return
			}
			if c.cfg.Hooks.OnAuthDrop != nil {
				c.cfg.Hooks.OnAuthDrop()
			}
			return
		}
	}

	var (
		outBuf         *[packet.MaxFrameSize]byte
		outOff, outLen int
		frameKind      byte
		err            error
	)
	if ownedBuf != nil {
		outOff, outLen, frameKind, err = cipher.OpenTypedInPlace(pkt.Payload)
		outBuf = ownedBuf
	} else {
		outBuf = c.pool.Get()
		var plain []byte
		plain, frameKind, err = cipher.OpenTypedInto(outBuf[:], pkt.Payload)
		outLen = len(plain)
	}
	if err != nil {
		c.handleDecryptError(cipher, pkt, ownedBuf, outBuf, err, onPlain, onKeepalive)
		return
	}

	nowNs := c.rxNowNs()
	c.recordRxData(pkt.Seq, uint32(len(pkt.Payload)), nowNs)
	c.lastRxNano.Store(nowNs)
	dispatchPlain(outBuf, outOff, outLen, frameKind)
}

func (c *ClientConn) handleFrameInternal(pkt *packet.ParsedFrame, ownedBuf *[packet.MaxFrameSize]byte) {
	if c.closedAtomic.Load() || pkt.SrcIP != c.cfg.ServerIP || pkt.SrcPort != c.cfg.ServerPort || pkt.DstPort != c.localPort {
		if ownedBuf != nil {
			c.pool.Put(ownedBuf)
		}
		return
	}

	// Lock-free hot path for established data frames (no stateMu, in-place AEAD decrypt when ownedBuf != nil).
	if c.phaseAtomic.Load() == clientPhaseEstablished && (pkt.Flags&packet.FlagRST) == 0 {
		c.handleEstablishedData(pkt, ownedBuf)
		return
	}

	if ownedBuf != nil {
		defer c.pool.Put(ownedBuf)
	}

	c.stateMu.Lock()
	phase := c.phase
	rcvNxt := c.rcvNxtAtomic.Load()
	hs := c.handshake
	tlsHS := c.tlsHandshake
	c.stateMu.Unlock()

	if phase == clientPhaseSynSent {
		if (pkt.Flags & packet.FlagRST) != 0 {
			// RFC 793 / RFC 5961: in SYN-SENT a RST is acceptable iff ACK matches ISN+1.
			if (pkt.Flags&packet.FlagACK) != 0 && pkt.Ack == c.isnC+1 {
				c.fail(ErrPeerReset)
			}
			return
		}
		if (pkt.Flags&(packet.FlagSYN|packet.FlagACK)) == (packet.FlagSYN|packet.FlagACK) && pkt.Ack == c.isnC+1 {
			offer := packet.ParseTCPOptions(pkt.Options)
			if offer.MSS > 0 {
				c.peerMSS.Store(uint32(offer.MSS))
			}
			if offer.SACK {
				c.peerSACK.Store(true)
			}
			if c.stackProfile.useTS && offer.TS {
				c.tsEnabled.Store(true)
				c.peerTSVal.Store(offer.TSVal)
			}
			c.winTrack.setNegotiatedScale(c.stackProfile.wscale, offer.Scale)
			select {
			case c.synAckCh <- pkt.Seq:
			default:
			}
		}
		return
	}

	// RFC 5961 Section 3.2 strict RST validation:
	// - Exact match (SEG.SEQ == RCV.NXT): genuine reset -> tear down connection.
	// - In-window non-exact (RCV.NXT < SEG.SEQ < RCV.NXT + RCV.WND): do NOT reset;
	//   reply with a rate-limited Challenge ACK so spoofed/injected RSTs cannot kill the flow.
	// - Outside window: silently drop.
	if (pkt.Flags & packet.FlagRST) != 0 {
		if pkt.Seq == rcvNxt {
			c.fail(ErrPeerReset)
		} else if uint32(pkt.Seq-rcvNxt) < c.winTrack.windowBytes() {
			c.sendChallengeACK(rcvNxt)
		}
		return
	}

	if phase == clientPhaseAuthSent {
		c.handleServerAuthFrame(pkt, hs, tlsHS)
	}
}

func (c *ClientConn) handleServerAuthFrame(pkt *packet.ParsedFrame, hs *crypto.ClientHandshake, tlsHS *crypto.TLSClientHandshake) {
	var sessCipher *crypto.SessionCipher
	var err error
	matched := false
	endSeq := pkt.Seq + uint32(len(pkt.Payload))
	if c.cfg.TLS.Enabled {
		if tlsHS != nil {
			c.stateMu.Lock()
			fullSH, reasmEnd, needACK, ackNum := c.ingestServerHelloLocked(pkt.Seq, pkt.Payload)
			c.stateMu.Unlock()
			if needACK {
				_ = c.sendACK(c.loadSeq(), ackNum)
				return
			}
			if fullSH == nil {
				return
			}
			endSeq = reasmEnd
			matched = true
			sessCipher, err = tlsHS.Complete(fullSH)
		}
	} else if len(pkt.Payload) == crypto.AuthFrameLen && pkt.Payload[0] == crypto.FrameServerAuth && hs != nil {
		matched = true
		sessCipher, err = hs.Complete(pkt.Payload, c.cfg.Cipher)
	}
	if !matched {
		return
	}
	if err != nil {
		if c.cfg.TLS.Enabled {
			c.stateMu.Lock()
			c.resetServerHelloReasmLocked()
			c.stateMu.Unlock()
		}
		if c.cfg.Hooks.OnAuthDrop != nil {
			c.cfg.Hooks.OnAuthDrop()
		}
		return
	}
	c.stateMu.Lock()
	if c.phase == clientPhaseAuthSent {
		if tlsHS != nil {
			c.wireCipherSuite = tlsHS.WireCipherSuite()
			c.usedPQ.Store(tlsHS.UsedPQ())
		}
		c.resetServerHelloReasmLocked()
		c.cipher = sessCipher
		c.cipherAtomic.Store(sessCipher)
		c.handshake = nil
		c.tlsHandshake = nil
		c.setSeq(c.isnC + 1 + c.authPayloadLen)
		c.advanceRcvNxtDirect(endSeq)
		c.serverAuthEndSeq = endSeq
		c.establishedAt = time.Now()
		c.phase = clientPhaseEstablished
		c.phaseAtomic.Store(clientPhaseEstablished)
	}
	c.stateMu.Unlock()
	if c.cfg.Hooks.OnCipher != nil {
		c.cfg.Hooks.OnCipher(c.cfg.Cipher, sessCipher.Name())
	}
	if (pkt.Flags & packet.FlagPSH) != 0 {
		c.shFlightDoneOnce.Do(func() { close(c.shFlightDoneCh) })
	}
	c.authDoneOnce.Do(func() { close(c.authDoneCh) })
}

func (c *ClientConn) keepaliveLoop() {
	base := c.cfg.KeepaliveInterval
	isTLS := c.cfg.TLS.Enabled
	nextWait := func() time.Duration {
		if isTLS {
			// Variable-interval keepalive in [7s, 13s) so idle flows avoid
			// fixed-periodicity signatures while staying safely below aggressive
			// corporate NAT/firewall idle timeouts (15-20s), slotSilentStallNoRx
			// (18s), slotSilentDeadNoRx (28s), and serverDeadNoRx (35s).
			return 7*time.Second + time.Duration(cryptoRandUint32()%6000)*time.Millisecond
		}
		// Randomize heartbeat interval in [0.75x, 1.50x] to eliminate fixed periodic spikes.
		jitterPct := 75 + int(cryptoRandUint32()%76)
		d := time.Duration(int64(base) * int64(jitterPct) / 100)
		if d < time.Second {
			d = time.Second
		}
		return d
	}
	timer := time.NewTimer(nextWait())
	defer timer.Stop()
	for {
		select {
		case <-c.doneCh:
			return
		case <-timer.C:
			if isTLS {
				sinceRx := time.Since(time.Unix(0, c.lastRxNano.Load()))
				if sinceRx < 6*time.Second {
					timer.Reset(3*time.Second + time.Duration(cryptoRandUint32()%3000)*time.Millisecond)
					continue
				}
				c.sendV2Keepalive(false)
				if sinceRx >= 12*time.Second {
					timer.Reset(2*time.Second + time.Duration(cryptoRandUint32()%2000)*time.Millisecond)
					continue
				}
			} else {
				lastTx := time.Unix(0, c.lastTxNano.Load())
				if time.Since(lastTx) >= base {
					_ = c.sendACK(c.loadSeq(), c.rcvNxtAtomic.Load())
				}
			}
			timer.Reset(nextWait())
		}
	}
}

func (c *ClientConn) fail(err error) {
	var linkToClose rawlink.RawLink
	c.closeMu.Lock()
	first := !c.closed
	if first {
		c.closed = true
		c.closedAtomic.Store(true)
		c.closeErr = err
		close(c.doneCh)
		if c.mux != nil {
			c.mux.ReleasePort(c.localPort)
		} else if c.link != nil {
			linkToClose = c.link
		}
	}
	c.closeMu.Unlock()
	if linkToClose != nil {
		_ = linkToClose.Close()
	}
	if first && c.cfg.Hooks.OnClose != nil {
		c.cfg.Hooks.OnClose(err)
	}
}

// Done returns a channel closed when the Fake-TCP connection is closed or reset.
func (c *ClientConn) Done() <-chan struct{} {
	return c.doneCh
}

// NegotiatedCipher returns the active AEAD cipher name selected during handshake.
func (c *ClientConn) NegotiatedCipher() string {
	if sc := c.cipherAtomic.Load(); sc != nil {
		return sc.Name()
	}
	return c.cfg.Cipher
}

// IsTLSMode reports whether this connection uses TLS 1.3 record framing.
func (c *ClientConn) IsTLSMode() bool {
	return c.cfg.TLS.Enabled
}

// UsedPQ reports whether the TLS handshake completed with X25519MLKEM768.
func (c *ClientConn) UsedPQ() bool {
	return c.usedPQ.Load()
}

func (c *ClientConn) ReadFrom(p []byte) (int, net.Addr, error) {
	return readFromCh(c.rxCh, c.pool, c.readDL, c.doneCh, c.getClosedErr, p)
}

func (c *ClientConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	select {
	case <-c.doneCh:
		return 0, c.getClosedErr()
	default:
	}

	cipher := c.cipherAtomic.Load()
	if cipher == nil {
		return 0, ErrConnClosed
	}
	n, err := c.tcpSession.writeSinglePacket(c.pool, cipher, c.writer, p, len(c.rxCh), cap(c.rxCh), c.fail)
	if err == nil && c.cfg.Hooks.OnTx != nil {
		c.cfg.Hooks.OnTx(n)
	}
	return n, err
}

func (c *ClientConn) Close() error {
	wasEstablished := c.phaseAtomic.Load() == clientPhaseEstablished
	if wasEstablished {
		c.closing.Store(true)
	}
	c.sendCloseNotice()
	c.sendFIN()
	if wasEstablished {
		// Only wait briefly (<=120ms) for server's close_notify + FIN|ACK when the
		// peer was recently reachable; skip the wait on dead/blackholed slots so
		// shutdown, roaming, and hibernation teardown never stall 120ms per slot.
		lastRx := c.lastRxNano.Load()
		if lastRx > 0 && time.Now().UnixNano()-lastRx < int64(5*time.Second) {
			t := time.NewTimer(120 * time.Millisecond)
			select {
			case <-c.peerFinCh:
				t.Stop()
			case <-c.doneCh:
				t.Stop()
			case <-t.C:
			}
		}
	}
	c.fail(ErrConnClosed)
	// Drain any pooled buffers waiting in rxCh.
	for {
		select {
		case item := <-c.rxCh:
			c.pool.Put(item.buf)
		default:
			return nil
		}
	}
}

func (c *ClientConn) LocalAddr() net.Addr  { return c.localAddr }
func (c *ClientConn) RemoteAddr() net.Addr { return c.remoteAddr }

// LastRxNano returns the Unix nanosecond timestamp of the last AEAD-authenticated payload received.
func (c *ClientConn) LastRxNano() int64 { return c.lastRxNano.Load() }

// ProbeKeepalive triggers a rate-limited (at most once per 2s) asynchronous v2
// keepalive ping when TLS mode is active so pool dispatchers can verify silent
// slots without blocking or altering TLS traffic camouflage.
func (c *ClientConn) ProbeKeepalive() {
	if !c.cfg.TLS.Enabled || c.closing.Load() || c.phaseAtomic.Load() != clientPhaseEstablished {
		return
	}
	nowNs := time.Now().UnixNano()
	prev := c.lastProbeNano.Load()
	if prev > 0 && nowNs-prev < int64(2*time.Second) {
		return
	}
	if c.lastProbeNano.CompareAndSwap(prev, nowNs) {
		go c.sendV2Keepalive(false)
	}
}

// PeerMSS returns the TCP MSS observed in the peer's SYN-ACK (0 if absent).
func (c *ClientConn) PeerMSS() int {
	return int(c.peerMSS.Load())
}

// SafeKCPMTU computes the largest non-fragmenting KCP MTU from the peer's
// passively learned (possibly middlebox-clamped) SYN-ACK MSS. Returns 0 if no
// MSS option was seen.
func (c *ClientConn) SafeKCPMTU(fecEnabled bool) int {
	localMSS := localMTUtoMSS(c.localMTU, c.tpl.IsIPv6())
	return c.tcpSession.calcSafeKCPMTU(uint16(c.peerMSS.Load()), localMSS, c.cfg.TLS.Enabled, fecEnabled)
}

// Capabilities reports Fake-TCP transport capabilities.
func (c *ClientConn) Capabilities() transport.Capabilities {
	name := "faketcp-l2"
	if c.cfg.Env.IsLayer3 {
		name = "faketcp-l3"
	}
	maxMTU := c.SafeKCPMTU(false)
	if maxMTU <= 0 {
		maxMTU = packet.MaxPlaintextLen
		if c.cfg.TLS.Enabled {
			maxMTU = packet.MaxTLSPlaintextLen - 1
		}
	}
	return transport.Capabilities{
		Name:              name,
		Reliable:          false,
		SupportsPortHop:   false,
		SupportsDatagram:  true,
		RequiresPrivilege: true,
		MaxPayloadMTU:     maxMTU,
	}
}

// PeerKey returns the stable peer key string for this connection.
func (c *ClientConn) PeerKey() string { return c.remoteAddr.String() }

// SafePayloadMTU satisfies transport.PacketSession.
func (c *ClientConn) SafePayloadMTU(fecEnabled bool) int { return c.SafeKCPMTU(fecEnabled) }

// LastAuthRxUnixNano satisfies transport.PacketSession.
func (c *ClientConn) LastAuthRxUnixNano() int64 { return c.lastRxNano.Load() }

// SetDatagramHandler registers the callback receiving decrypted native datagrams.
func (c *ClientConn) SetDatagramHandler(fn transport.DatagramHandler) {
	if fn == nil {
		c.datagramHandler.Store(nil)
		return
	}
	c.datagramHandler.Store(&fn)
}

// WriteDatagram encrypts and transmits a typed native datagram bypassing KCP/smux.
func (c *ClientConn) WriteDatagram(frameKind byte, payload []byte) (int, error) {
	select {
	case <-c.doneCh:
		return 0, c.getClosedErr()
	default:
	}
	cipher := c.cipherAtomic.Load()
	if cipher == nil {
		return 0, ErrConnClosed
	}
	n, err := c.tcpSession.writeSingleTypedPacket(c.pool, cipher, c.writer, frameKind, payload, len(c.rxCh), cap(c.rxCh), c.fail)
	if err == nil && c.cfg.Hooks.OnTx != nil {
		c.cfg.Hooks.OnTx(n)
	}
	return n, err
}

// HopPort returns transport.ErrUnsupported on Fake-TCP; pool uses make-before-break port hopping.
func (c *ClientConn) HopPort(context.Context, uint16) error {
	return transport.ErrUnsupported
}

func (c *ClientConn) SetDeadline(t time.Time) error {
	c.readDL.Set(t)
	return nil
}

func (c *ClientConn) SetReadDeadline(t time.Time) error {
	c.readDL.Set(t)
	return nil
}

func (c *ClientConn) SetWriteDeadline(t time.Time) error {
	return nil
}
