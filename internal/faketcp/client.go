package faketcp

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"kcp-over-tcp/internal/crypto"
	"kcp-over-tcp/internal/packet"
	"kcp-over-tcp/internal/rawlink"
)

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
	cfg         ClientConfig
	writer      func([]byte) error
	batchWriter func([][]byte) (int, error)
	gsoWriter   rawlink.GSOBatchWriter
	ownsLink    bool
	link       rawlink.RawLink
	mux        *ClientMux
	localPort  uint16
	localAddr  *PeerAddr
	remoteAddr *PeerAddr
	pool       *packet.FramePool
	tpl        packet.HeaderTemplate

	stateMu          sync.Mutex
	phase            uint8 // 0=synSent, 1=authSent, 2=established
	phaseAtomic      atomic.Uint32
	isnC             uint32
	isnS             uint32
	sndNxt           uint32
	rcvNxtAtomic     atomic.Uint32
	rxSeq            tcpRxSeqTracker
	authPayloadLen   uint32
	serverAuthEndSeq uint32
	establishedAt    time.Time
	handshake        *crypto.ClientHandshake
	tlsHandshake     *crypto.TLSClientHandshake
	shBuf            []byte
	shExpectedLen    int
	shRcvNxt         uint32
	shOOO            map[uint32][]byte
	wireCipherSuite  uint16
	usedPQ           atomic.Bool
	cipher           *crypto.SessionCipher
	cipherAtomic     atomic.Pointer[crypto.SessionCipher]

	synAckCh         chan uint32
	authDoneCh       chan struct{}
	authDoneOnce     sync.Once
	shFlightDoneCh   chan struct{}
	shFlightDoneOnce sync.Once

	ipID               atomic.Uint32
	lastTxNano         atomic.Int64
	lastRxNano         atomic.Int64
	lastChallengeAckNs atomic.Int64
	lastPureAckNs      atomic.Int64
	coarseNowNs        atomic.Int64
	rxUnackedPkts      atomic.Uint32
	txInFlight         atomic.Int32
	pshCounter         atomic.Uint32
	peerMSS            atomic.Uint32
	peerSACK           atomic.Bool
	tsEnabled          atomic.Bool
	tsOffset           uint32
	peerTSVal          atomic.Uint32
	localMTU           int
	stackProfile       tcpStackProfile
	winTrack           tcpWindowTracker

	rxCh            chan rxItem
	readDL          *deadlineSignal
	closeMu         sync.Mutex
	closeNoticeSent atomic.Bool
	closing         atomic.Bool
	peerFinCh       chan struct{}
	peerFinOnce     sync.Once
	closed          bool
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
	c.shBuf = nil
	c.shExpectedLen = 0
	c.shRcvNxt = 0
	c.shOOO = nil
}

// ingestServerHelloLocked reassembles single-segment, split, overlapping, and
// out-of-order TLS ServerHello records anchored at isnS+1.
func (c *ClientConn) ingestServerHelloLocked(seq uint32, payload []byte) (fullSH []byte, endSeq uint32, needACK bool, ackNum uint32) {
	isnStart := c.isnS + 1
	endSeq = seq + uint32(len(payload))
	if len(c.shBuf) == 0 {
		if seq == isnStart && len(payload) > 5 && payload[0] == crypto.TLSRecordHandshake {
			recLen := int(binary.BigEndian.Uint16(payload[3:5]))
			total := 5 + recLen
			if total <= len(payload) || total > maxClientSHReasm {
				c.shOOO = nil
				return payload, endSeq, false, 0
			}
			c.shBuf = append(c.shBuf[:0], payload...)
			c.shExpectedLen = total
			c.shRcvNxt = endSeq
		} else if len(payload) > 0 && SeqAfter(seq, isnStart) {
			rel := uint32(seq - isnStart)
			if int(rel)+len(payload) <= maxClientSHReasm && len(c.shOOO) < maxClientSHOOO {
				if c.shOOO == nil {
					c.shOOO = make(map[uint32][]byte, 2)
				}
				if prev, exists := c.shOOO[seq]; !exists || len(payload) > len(prev) {
					c.shOOO[seq] = append([]byte(nil), payload...)
				}
				return nil, 0, true, isnStart
			}
			return nil, 0, false, 0
		} else if len(payload) > 5 && payload[0] == crypto.TLSRecordHandshake {
			return payload, endSeq, false, 0
		} else {
			return nil, 0, false, 0
		}
	} else if len(payload) > 0 {
		if !SeqAfter(seq, c.shRcvNxt) {
			if SeqAfter(endSeq, c.shRcvNxt) {
				skip := int(c.shRcvNxt - seq)
				need := c.shExpectedLen - len(c.shBuf)
				chunk := payload[skip:]
				if len(chunk) > need {
					chunk = chunk[:need]
				}
				c.shBuf = append(c.shBuf, chunk...)
				c.shRcvNxt += uint32(len(chunk))
			}
		} else if len(c.shOOO) < maxClientSHOOO {
			rel := uint32(seq - isnStart)
			if int(rel)+len(payload) <= maxClientSHReasm {
				if c.shOOO == nil {
					c.shOOO = make(map[uint32][]byte, 2)
				}
				if prev, exists := c.shOOO[seq]; !exists || len(payload) > len(prev) {
					c.shOOO[seq] = append([]byte(nil), payload...)
				}
			}
		}
	}

	// Drain any contiguous out-of-order segments unlocked by c.shRcvNxt advancing.
	for len(c.shOOO) > 0 && len(c.shBuf) < c.shExpectedLen {
		progressed := false
		for oSeq, oData := range c.shOOO {
			if SeqAfter(oSeq, c.shRcvNxt) {
				continue
			}
			delete(c.shOOO, oSeq)
			oEnd := oSeq + uint32(len(oData))
			if SeqAfter(oEnd, c.shRcvNxt) {
				skip := int(c.shRcvNxt - oSeq)
				need := c.shExpectedLen - len(c.shBuf)
				chunk := oData[skip:]
				if len(chunk) > need {
					chunk = chunk[:need]
				}
				c.shBuf = append(c.shBuf, chunk...)
				c.shRcvNxt += uint32(len(chunk))
			}
			progressed = true
			break
		}
		if !progressed {
			break
		}
	}

	if len(c.shBuf) >= c.shExpectedLen {
		fullSH = append([]byte(nil), c.shBuf[:c.shExpectedLen]...)
		endSeq = c.shRcvNxt
		c.shOOO = nil
		return fullSH, endSeq, false, 0
	}
	return nil, 0, true, c.shRcvNxt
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

func dialClientInternal(ctx context.Context, link rawlink.RawLink, mux *ClientMux, cfg ClientConfig) (*ClientConn, error) {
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

	isnC := cryptoRandUint32()
	if cfg.InitialSeq != nil {
		isnC = *cfg.InitialSeq
	}

	pool := packet.NewFramePool()
	if mux != nil && mux.pool != nil {
		pool = mux.pool
	}

	c := &ClientConn{
		cfg:        cfg,
		link:       link,
		mux:        mux,
		remoteAddr: NewPeerAddr(cfg.ServerIP, cfg.ServerPort),
		pool:       pool,
		isnC:           isnC,
		synAckCh:       make(chan uint32, 1),
		authDoneCh:     make(chan struct{}),
		shFlightDoneCh: make(chan struct{}),
		peerFinCh:      make(chan struct{}),
		rxCh:           make(chan rxItem, 4096),
		readDL:     newDeadlineSignal(),
		doneCh:     make(chan struct{}),
		tsOffset:   cryptoRandUint32(),
	}
	c.ipID.Store(cryptoRandUint32() & 0xFFFF)

	var onAuthDrop func()
	if c.cfg.Hooks.OnAuthDrop != nil {
		onAuthDrop = c.cfg.Hooks.OnAuthDrop
	}
	if mux != nil {
		port, err := mux.allocatePortOwned(c.handleFrame, c.handleFrameOwned, c.cipherHint, onAuthDrop)
		if err != nil {
			return nil, err
		}
		c.localPort = port
		c.writer = mux.WritePacketData
		c.batchWriter = mux.WritePacketBatch
		if mux.linkGSO != nil {
			c.gsoWriter = mux
		}
	} else {
		c.localPort = randomEphemeralPort()
		c.ownsLink = false
		c.writer = link.WritePacketData
		if bw, ok := link.(rawlink.BatchWriter); ok {
			c.batchWriter = bw.WritePacketBatch
		}
		if gw, ok := link.(rawlink.GSOBatchWriter); ok {
			c.gsoWriter = gw
		}
	}

	c.localAddr = NewPeerAddr(cfg.Env.LocalIP, c.localPort)
	c.localMTU = detectLocalInterfaceMTU(cfg.Env.InterfaceName)
	c.stackProfile = clientStackProfile(cfg.TLS.Fingerprint)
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

func (c *ClientConn) cipherHint() (tlsMode bool, hintSegLen int) {
	sc := c.cipherAtomic.Load()
	if sc == nil {
		return c.cfg.TLS.Enabled, 0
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
			if c.cfg.Hooks.OnAuthDrop != nil {
				c.cfg.Hooks.OnAuthDrop()
			}
			continue
		}
		c.handleFrame(&parsed)
	}
}

func (c *ClientConn) performHandshake(ctx context.Context) error {
	// Phase 1: TCP 3-way handshake (SYN -> SYN-ACK -> ACK)
	backoff := 200 * time.Millisecond
	var isnS uint32
	for {
		if err := c.sendSYN(); err != nil {
			return fmt.Errorf("%w: send SYN: %v", ErrHandshakeFail, err)
		}
		timer := time.NewTimer(backoff)
		select {
		case isnS = <-c.synAckCh:
			timer.Stop()
			goto synDone
		case <-c.doneCh:
			timer.Stop()
			return ErrConnClosed
		case <-ctx.Done():
			timer.Stop()
			return fmt.Errorf("%w: SYN-ACK timeout: %v", ErrHandshakeFail, ctx.Err())
		case <-timer.C:
			backoff += 100 * time.Millisecond
			if backoff > 400*time.Millisecond {
				backoff = 400 * time.Millisecond
			}
		}
	}

synDone:
	var ch *crypto.ClientHandshake
	var tlsCH *crypto.TLSClientHandshake
	var clientAuth []byte
	var err error
	if c.cfg.TLS.Enabled {
		tlsCH, clientAuth, err = crypto.NewTLSClientHandshake(c.cfg.PSK, c.isnC, isnS, c.cfg.TLS)
	} else {
		ch, clientAuth, err = crypto.NewClientHandshake(c.cfg.PSK, c.isnC, isnS)
	}
	if err != nil {
		return fmt.Errorf("%w: %v", ErrHandshakeFail, err)
	}

	c.stateMu.Lock()
	c.isnS = isnS
	c.sndNxt = c.isnC + 1
	c.rxSeq.init(isnS + 1)
	c.rcvNxtAtomic.Store(isnS + 1)
	c.authPayloadLen = uint32(len(clientAuth))
	c.handshake = ch
	c.tlsHandshake = tlsCH
	c.phase = clientPhaseAuthSent
	c.phaseAtomic.Store(clientPhaseAuthSent)
	authSeq := c.sndNxt
	ackNum := c.rcvNxtAtomic.Load()
	c.stateMu.Unlock()

	// Complete TCP 3WHS with ACK
	if err := c.sendACK(authSeq, ackNum); err != nil {
		return fmt.Errorf("%w: send ACK: %v", ErrHandshakeFail, err)
	}

	// Phase 2: Immediately send 1-RTT ClientAuth with fixed authSeq on retry.
	// Start at the negotiated peer MSS (1460/1440 on standard links) and step down
	// on timeout to tolerate un-clamped low-MTU tunnel blackholes.
	backoff = 200 * time.Millisecond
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
			// ACK ServerAuth and (in TLS mode) wait briefly for trailing Certificate/Finished
			// segments (signaled immediately on PSH) before sending RFC 8446 CCS + Finished.
			if c.cfg.TLS.Enabled {
				waitTimer := time.NewTimer(15 * time.Millisecond)
				select {
				case <-c.shFlightDoneCh:
					waitTimer.Stop()
				case <-waitTimer.C:
				case <-c.doneCh:
					waitTimer.Stop()
					return ErrConnClosed
				}
				c.stateMu.Lock()
				suite := c.wireCipherSuite
				s := c.sndNxt
				finFlight := crypto.BuildTLSClientFinishedFlightForCipher(suite)
				c.sndNxt += uint32(len(finFlight))
				c.stateMu.Unlock()
				_ = c.sendRawPayload(finFlight, s, c.rcvNxtAtomic.Load(), 0)
			} else {
				c.stateMu.Lock()
				s := c.sndNxt
				c.stateMu.Unlock()
				_ = c.sendACK(s, c.rcvNxtAtomic.Load())
			}
			return nil
		case <-c.doneCh:
			timer.Stop()
			return ErrConnClosed
		case <-ctx.Done():
			timer.Stop()
			return fmt.Errorf("%w: ServerAuth timeout: %v", ErrHandshakeFail, ctx.Err())
		case <-timer.C:
			attempt++
			backoff += 100 * time.Millisecond
			if backoff > 400*time.Millisecond {
				backoff = 400 * time.Millisecond
			}
		}
	}
}

func (c *ClientConn) nextIPID() uint16 {
	if c.stackProfile.zeroIPID {
		return 0
	}
	return uint16(c.ipID.Add(1))
}

func (c *ClientConn) sendSYN() error {
	buf := c.pool.Get()
	var optBuf [24]byte
	opts := buildClientSYNOptions(optBuf[:], c.stackProfile, c.tpl.IsIPv6(), tcpTimestampMs(c.tsOffset))
	n := c.tpl.BuildSYNWithOpts(buf[:], c.isnC, c.stackProfile.synWindow(c.tpl.IsIPv6()), opts, c.nextIPID())
	err := c.writer(buf[:n])
	c.pool.Put(buf)
	if err == nil {
		c.lastTxNano.Store(time.Now().UnixNano())
	}
	return err
}

func dynamicTCPWindow(rxLen, rxCap int, seq uint32) uint16 {
	// Vary window naturally like a real OS socket receive buffer (never frozen at 65535).
	base := uint32(packet.DefaultWindow)
	if rxCap > 0 && rxLen > 0 {
		used := (uint32(rxLen) * 16384) / uint32(rxCap)
		if used < base-8192 {
			base -= used
		}
	}
	// Add gentle low-order jitter (~0..2048) tied to sequence progression.
	jitter := ((seq >> 4) ^ (seq >> 12)) & 0x07FF
	if base > 4096+jitter {
		base -= jitter
	}
	return uint16(base)
}

const (
	challengeAckMinInterval = 20 * time.Millisecond
	pureAckMinInterval      = 2 * time.Millisecond
	pureAckDataThreshold    = 6
	pureAckGapInterval      = 12 * time.Millisecond
)

func (c *ClientConn) buildDataFrame(buf []byte, payloadLen int, seq, ack uint32, flags uint8, win uint16) (int, error) {
	if c.tsEnabled.Load() {
		return c.tpl.BuildDataFrameWithTS(buf, payloadLen, seq, ack, flags, win, tcpTimestampMs(c.tsOffset), c.peerTSVal.Load(), c.nextIPID())
	}
	return c.tpl.BuildDataFrameWithOpts(buf, payloadLen, seq, ack, flags, win, c.nextIPID())
}

func (c *ClientConn) sendACK(seq, ack uint32) error {
	buf := c.pool.Get()
	win := c.winTrack.advertise(len(c.rxCh), cap(c.rxCh), seq)
	var n int
	if c.tsEnabled.Load() {
		n = c.tpl.BuildACKWithTS(buf[:], seq, ack, win, tcpTimestampMs(c.tsOffset), c.peerTSVal.Load(), c.nextIPID())
	} else {
		n = c.tpl.BuildACKWithWindow(buf[:], seq, ack, win, c.nextIPID())
	}
	err := c.writer(buf[:n])
	c.pool.Put(buf)
	if err == nil {
		c.lastTxNano.Store(time.Now().UnixNano())
	}
	return err
}

func (c *ClientConn) sendPureACKWithOptionalSACK(ack uint32, sackCount int, s1L, s1R, s2L, s2R uint32, nowNs int64) {
	if c.txInFlight.Load() > 0 {
		return
	}
	c.stateMu.Lock()
	seq := c.sndNxt
	c.stateMu.Unlock()
	buf := c.pool.Get()
	win := c.winTrack.advertise(len(c.rxCh), cap(c.rxCh), seq)
	var n int
	tsOn := c.tsEnabled.Load()
	useSACK := sackCount > 0 && c.peerSACK.Load()
	if tsOn && useSACK {
		n = c.tpl.BuildACKWithTSSACK(buf[:], seq, ack, win, tcpTimestampMs(c.tsOffset), c.peerTSVal.Load(), sackCount, s1L, s1R, s2L, s2R, c.nextIPID())
	} else if tsOn {
		n = c.tpl.BuildACKWithTS(buf[:], seq, ack, win, tcpTimestampMs(c.tsOffset), c.peerTSVal.Load(), c.nextIPID())
	} else if useSACK {
		n = c.tpl.BuildACKWithSACK2(buf[:], seq, ack, win, sackCount, s1L, s1R, s2L, s2R, c.nextIPID())
	} else {
		n = c.tpl.BuildACKWithWindow(buf[:], seq, ack, win, c.nextIPID())
	}
	err := c.writer(buf[:n])
	c.pool.Put(buf)
	if err == nil {
		c.lastTxNano.Store(nowNs)
		if useSACK {
			c.rxSeq.markSACKSent(ack, s1L, s1R)
		}
	}
}

func (c *ClientConn) recordRxData(seq, payloadLen uint32, nowNs int64) {
	c.winTrack.onRecv(payloadLen)
	ackNum, sackCount, s1L, s1R, s2L, s2R, sackChanged := c.rxSeq.onData(seq, payloadLen, nowNs, c.winTrack.windowBytes())
	c.rcvNxtAtomic.Store(ackNum)
	if (payloadLen < 500 && sackCount == 0) || c.txInFlight.Load() > 0 {
		return
	}
	unacked := c.rxUnackedPkts.Add(1)
	prevAckNs := c.lastPureAckNs.Load()
	due := false
	emitSACK := sackCount
	if sackCount > 0 && sackChanged && nowNs-prevAckNs >= int64(pureAckGapInterval) {
		due = true
	} else if unacked >= pureAckDataThreshold && nowNs-prevAckNs >= int64(pureAckMinInterval) {
		due = true
		if sackCount > 0 && !sackChanged {
			emitSACK = 0
		}
	}
	if due && c.lastPureAckNs.CompareAndSwap(prevAckNs, nowNs) {
		c.rxUnackedPkts.Store(0)
		c.sendPureACKWithOptionalSACK(ackNum, emitSACK, s1L, s1R, s2L, s2R, nowNs)
	}
}

func (c *ClientConn) advanceRcvNxtDirect(endSeq uint32) {
	c.rxSeq.advanceDirect(endSeq)
	c.rcvNxtAtomic.Store(c.rxSeq.load())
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
	c.stateMu.Lock()
	s := c.sndNxt
	c.stateMu.Unlock()
	_ = c.sendACK(s, rcvNxt)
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
	hdrLen := c.tpl.HeaderLen()
	var sealedLen int
	if cipher.IsTLSMode() {
		c.stateMu.Lock()
		seq := c.sndNxt
		sealedLen = cipher.BuildV2CloseNotify(frame[hdrLen:], seq)
		if sealedLen <= 0 {
			c.stateMu.Unlock()
			c.pool.Put(frame)
			return
		}
		c.sndNxt += uint32(sealedLen)
		c.stateMu.Unlock()
		ack := c.rcvNxtAtomic.Load()
		win := c.winTrack.advertise(len(c.rxCh), cap(c.rxCh), seq)
		frameLen, err := c.buildDataFrame(frame[:], sealedLen, seq, ack, packet.FlagPSH|packet.FlagACK, win)
		if err == nil {
			_ = c.writer(frame[:frameLen])
		}
		c.pool.Put(frame)
		return
	}
	sealedLen, err := cipher.SealInto(frame[hdrLen:], closeNoticePayload)
	if err != nil {
		c.pool.Put(frame)
		return
	}
	c.stateMu.Lock()
	seq := c.sndNxt
	c.sndNxt += uint32(sealedLen)
	c.stateMu.Unlock()
	ack := c.rcvNxtAtomic.Load()
	win := c.winTrack.advertise(len(c.rxCh), cap(c.rxCh), seq)
	frameLen, err := c.buildDataFrame(frame[:], sealedLen, seq, ack, packet.FlagPSH|packet.FlagACK, win)
	if err == nil {
		_ = c.writer(frame[:frameLen])
	}
	c.pool.Put(frame)
}

func (c *ClientConn) sendV2Keepalive(isPong bool) {
	if c.phaseAtomic.Load() != clientPhaseEstablished {
		return
	}
	cipher := c.cipherAtomic.Load()
	if cipher == nil || !cipher.IsTLSMode() {
		return
	}
	frame := c.pool.Get()
	hdrLen := c.tpl.HeaderLen()
	sealedLen, err := cipher.SealV2KeepaliveInto(frame[hdrLen:], isPong)
	if err != nil {
		c.pool.Put(frame)
		return
	}
	c.stateMu.Lock()
	seq := c.sndNxt
	c.sndNxt += uint32(sealedLen)
	c.stateMu.Unlock()
	ack := c.rcvNxtAtomic.Load()
	win := c.winTrack.advertise(len(c.rxCh), cap(c.rxCh), seq)
	frameLen, err := c.buildDataFrame(frame[:], sealedLen, seq, ack, packet.FlagPSH|packet.FlagACK, win)
	if err == nil {
		if c.writer(frame[:frameLen]) == nil {
			c.lastTxNano.Store(time.Now().UnixNano())
		}
	}
	c.pool.Put(frame)
}

func (c *ClientConn) sendFIN() {
	c.stateMu.Lock()
	s := c.sndNxt
	phase := c.phase
	if phase != clientPhaseSynSent {
		c.sndNxt++
	}
	c.stateMu.Unlock()
	if phase == clientPhaseSynSent {
		return
	}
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
	if c.tsEnabled.Load() && maxSeg > 12 {
		maxSeg -= 12
	}
	hdrLen := c.tpl.HeaderLen()
	for off := 0; off < len(payload) || (len(payload) == 0 && off == 0); {
		end := off + maxSeg
		if end > len(payload) {
			end = len(payload)
		}
		seg := payload[off:end]
		flags := uint8(packet.FlagACK)
		if end == len(payload) {
			flags = packet.FlagPSH | packet.FlagACK
		}
		buf := c.pool.Get()
		copy(buf[hdrLen:], seg)
		win := c.winTrack.advertise(len(c.rxCh), cap(c.rxCh), seq+uint32(off))
		n, err := c.buildDataFrame(buf[:], len(seg), seq+uint32(off), ack, flags, win)
		if err != nil {
			c.pool.Put(buf)
			return err
		}
		err = c.writer(buf[:n])
		c.pool.Put(buf)
		if err != nil {
			return err
		}
		c.lastTxNano.Store(time.Now().UnixNano())
		if len(payload) == 0 {
			break
		}
		off = end
	}
	return nil
}

func (c *ClientConn) handleFrame(pkt *packet.ParsedFrame) {
	c.handleFrameInternal(pkt, nil)
}

func (c *ClientConn) handleFrameOwned(pkt *packet.ParsedFrame, ownedBuf *[packet.MaxFrameSize]byte) {
	c.handleFrameInternal(pkt, ownedBuf)
}

func (c *ClientConn) handleFrameInternal(pkt *packet.ParsedFrame, ownedBuf *[packet.MaxFrameSize]byte) {
	if pkt.SrcIP != c.cfg.ServerIP || pkt.SrcPort != c.cfg.ServerPort || pkt.DstPort != c.localPort {
		if ownedBuf != nil {
			c.pool.Put(ownedBuf)
		}
		return
	}

	// Lock-free hot path for established data frames (no stateMu, in-place AEAD decrypt when ownedBuf != nil).
	if c.phaseAtomic.Load() == clientPhaseEstablished && (pkt.Flags&packet.FlagRST) == 0 {
		if c.tsEnabled.Load() && len(pkt.Options) >= 10 {
			if opt := packet.ParseTCPOptions(pkt.Options); opt.TS {
				c.peerTSVal.Store(opt.TSVal)
			}
		}
		// Graceful 4-way FIN completion when closing: acknowledge server's FIN|ACK.
		if c.closing.Load() {
			if len(pkt.Payload) > 0 {
				c.advanceRcvNxtDirect(pkt.Seq + uint32(len(pkt.Payload)))
			}
			if (pkt.Flags & packet.FlagFIN) != 0 {
				finEnd := pkt.Seq + uint32(len(pkt.Payload)) + 1
				c.advanceRcvNxtDirect(finEnd)
				c.stateMu.Lock()
				s := c.sndNxt
				c.stateMu.Unlock()
				_ = c.sendACK(s, c.rcvNxtAtomic.Load())
				c.peerFinOnce.Do(func() { close(c.peerFinCh) })
			}
			if ownedBuf != nil {
				c.pool.Put(ownedBuf)
			}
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
			if pkt.Payload[0] == crypto.TLSRecordChangeCipherSpec {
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
		} else if pkt.Payload[0] != crypto.FrameData {
			if ownedBuf != nil {
				c.pool.Put(ownedBuf)
			}
			if c.cfg.Hooks.OnAuthDrop != nil {
				c.cfg.Hooks.OnAuthDrop()
			}
			return
		}

		if c.cfg.TLS.Enabled && crypto.IsMultiTLSAppData(pkt.Payload) {
			var subBuf [64][]byte
			if subs, ok := crypto.SplitCoalescedFrames(pkt.Payload, true, cipher.LastRxContLen(), subBuf[:]); ok {
				nowNs := c.rxNowNs()
				delivered := false
				for _, sub := range subs {
					if len(sub) > packet.MaxFrameSize {
						break
					}
					sb := c.pool.Get()
					pl, serr := cipher.OpenInto(sb[:], sub)
					if serr != nil {
						c.pool.Put(sb)
						if errors.Is(serr, crypto.ErrV2KeepalivePing) || errors.Is(serr, crypto.ErrV2KeepalivePong) {
							delivered = true
							if errors.Is(serr, crypto.ErrV2KeepalivePing) {
								go c.sendV2Keepalive(true)
							}
							continue
						}
						break
					}
					delivered = true
					if c.cfg.Hooks.OnRx != nil {
						c.cfg.Hooks.OnRx(len(pl))
					}
					select {
					case c.rxCh <- rxItem{buf: sb, off: 0, n: len(pl), addr: c.remoteAddr}:
					default:
						c.pool.Put(sb)
					}
				}
				if ownedBuf != nil {
					c.pool.Put(ownedBuf)
				}
				if delivered {
					c.recordRxData(pkt.Seq, uint32(len(pkt.Payload)), nowNs)
					c.lastRxNano.Store(nowNs)
					return
				}
				if c.cfg.Hooks.OnAuthDrop != nil {
					c.cfg.Hooks.OnAuthDrop()
				}
				return
			}
		}

		var outBuf *[packet.MaxFrameSize]byte
		var outOff, outLen int
		var err error
		if ownedBuf != nil {
			outOff, outLen, err = cipher.OpenInPlace(pkt.Payload)
			outBuf = ownedBuf
		} else {
			outBuf = c.pool.Get()
			var plain []byte
			plain, err = cipher.OpenInto(outBuf[:], pkt.Payload)
			outLen = len(plain)
		}
		if err != nil {
			if errors.Is(err, crypto.ErrV2KeepalivePing) || errors.Is(err, crypto.ErrV2KeepalivePong) {
				nowNs := c.rxNowNs()
				c.recordRxData(pkt.Seq, uint32(len(pkt.Payload)), nowNs)
				c.lastRxNano.Store(nowNs)
				c.pool.Put(outBuf)
				if errors.Is(err, crypto.ErrV2KeepalivePing) {
					go c.sendV2Keepalive(true)
				}
				return
			}
			payloadLen := uint32(len(pkt.Payload))
			// Fallback: small-packet GRO coalescing (<= maxTCPPayload) — split and decrypt each sub-frame.
			if ownedBuf == nil && payloadLen >= 48 {
				var subBuf [64][]byte
				if subs, ok := crypto.SplitCoalescedFrames(pkt.Payload, cipher.IsTLSMode(), cipher.LastRxContLen(), subBuf[:]); ok {
					delivered := false
					nowNs := c.rxNowNs()
					for _, sub := range subs {
						if len(sub) > packet.MaxFrameSize {
							break
						}
						sb := c.pool.Get()
						pl, serr := cipher.OpenInto(sb[:], sub)
						if serr != nil {
							c.pool.Put(sb)
							if errors.Is(serr, crypto.ErrV2KeepalivePing) || errors.Is(serr, crypto.ErrV2KeepalivePong) {
								delivered = true
								if errors.Is(serr, crypto.ErrV2KeepalivePing) {
									go c.sendV2Keepalive(true)
								}
								continue
							}
							break
						}
						delivered = true
						if c.cfg.Hooks.OnRx != nil {
							c.cfg.Hooks.OnRx(len(pl))
						}
						select {
						case c.rxCh <- rxItem{buf: sb, off: 0, n: len(pl), addr: c.remoteAddr}:
						default:
							c.pool.Put(sb)
						}
					}
					if delivered {
						c.recordRxData(pkt.Seq, payloadLen, nowNs)
						c.lastRxNano.Store(nowNs)
						c.pool.Put(outBuf)
						return
					}
				}
			}
			c.pool.Put(outBuf)
			if c.cfg.TLS.Enabled {
				endSeq := pkt.Seq + payloadLen
				c.stateMu.Lock()
				isTrailingCert := !c.establishedAt.IsZero() && time.Since(c.establishedAt) < 3*time.Second &&
					uint32(pkt.Seq-c.serverAuthEndSeq) < 16384
				c.stateMu.Unlock()
				if isTrailingCert {
					c.advanceRcvNxtDirect(endSeq)
					if (pkt.Flags & packet.FlagPSH) != 0 {
						c.shFlightDoneOnce.Do(func() { close(c.shFlightDoneCh) })
					}
					return
				}
			}
			if c.cfg.Hooks.OnAuthDrop != nil {
				c.cfg.Hooks.OnAuthDrop()
			}
			return
		}

		nowNs := c.rxNowNs()
		c.recordRxData(pkt.Seq, uint32(len(pkt.Payload)), nowNs)
		c.lastRxNano.Store(nowNs)
		if c.cfg.Hooks.OnRx != nil {
			c.cfg.Hooks.OnRx(outLen)
		}
		select {
		case c.rxCh <- rxItem{buf: outBuf, off: outOff, n: outLen, addr: c.remoteAddr}:
		default:
			c.pool.Put(outBuf)
		}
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
		var sessCipher *crypto.SessionCipher
		var err error
		matched := false
		endSeq := pkt.Seq + uint32(len(pkt.Payload))
		if c.cfg.TLS.Enabled {
			if tlsHS != nil {
				c.stateMu.Lock()
				fullSH, reasmEnd, needACK, ackNum := c.ingestServerHelloLocked(pkt.Seq, pkt.Payload)
				authSeq := c.sndNxt
				c.stateMu.Unlock()
				if needACK {
					_ = c.sendACK(authSeq, ackNum)
					return
				}
				if fullSH == nil {
					return
				}
				endSeq = reasmEnd
				matched = true
				sessCipher, err = tlsHS.Complete(fullSH)
			}
		} else {
			if len(pkt.Payload) == crypto.AuthFrameLen && pkt.Payload[0] == crypto.FrameServerAuth && hs != nil {
				matched = true
				sessCipher, err = hs.Complete(pkt.Payload, c.cfg.Cipher)
			}
		}
		if matched {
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
				c.sndNxt = c.isnC + 1 + c.authPayloadLen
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
		return
	}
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
					c.stateMu.Lock()
					s := c.sndNxt
					c.stateMu.Unlock()
					_ = c.sendACK(s, c.rcvNxtAtomic.Load())
				}
			}
			timer.Reset(nextWait())
		}
	}
}

func (c *ClientConn) fail(err error) {
	c.closeMu.Lock()
	first := !c.closed
	if first {
		c.closed = true
		c.closeErr = err
		close(c.doneCh)
		if c.mux != nil {
			c.mux.ReleasePort(c.localPort)
		}
	}
	c.closeMu.Unlock()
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
	if c.readDL.IsExpired() {
		return 0, nil, ErrDeadlineExceed
	}
	select {
	case item := <-c.rxCh:
		n := copy(p, item.buf[item.off:item.off+item.n])
		c.pool.Put(item.buf)
		return n, item.addr, nil
	default:
	}
	select {
	case item := <-c.rxCh:
		n := copy(p, item.buf[item.off:item.off+item.n])
		c.pool.Put(item.buf)
		return n, item.addr, nil
	case <-c.readDL.Chan():
		return 0, nil, ErrDeadlineExceed
	case <-c.doneCh:
		c.closeMu.Lock()
		err := c.closeErr
		c.closeMu.Unlock()
		if err == nil {
			err = ErrConnClosed
		}
		return 0, nil, err
	}
}

func (c *ClientConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	select {
	case <-c.doneCh:
		c.closeMu.Lock()
		err := c.closeErr
		c.closeMu.Unlock()
		if err == nil {
			err = ErrConnClosed
		}
		return 0, err
	default:
	}

	cipher := c.cipherAtomic.Load()
	if cipher == nil {
		return 0, ErrConnClosed
	}
	maxPlain := maxPlaintextForTemplate(&c.tpl, cipher)
	if c.tsEnabled.Load() && maxPlain > 12 {
		maxPlain -= 12
	}
	if len(p) > maxPlain {
		return 0, packet.ErrPayloadTooLarge
	}

	frame := c.pool.Get()
	hdrLen := c.tpl.HeaderLen()
	sealedLen, err := cipher.SealInto(frame[hdrLen:], p)
	if err != nil {
		c.pool.Put(frame)
		if errors.Is(err, crypto.ErrCounterExhausted) {
			c.fail(err)
		}
		return 0, err
	}

	c.txInFlight.Add(1)
	c.stateMu.Lock()
	seq := c.sndNxt
	c.sndNxt += uint32(sealedLen)
	c.stateMu.Unlock()
	ack := c.rcvNxtAtomic.Load()

	nowNs := time.Now().UnixNano()
	prevTx := c.lastTxNano.Load()
	flags := packet.FlagACK
	if sealedLen < 1200 || nowNs-prevTx > int64(5*time.Millisecond) || c.pshCounter.Add(1)%5 == 0 {
		flags = packet.FlagPSH | packet.FlagACK
	}
	win := c.winTrack.advertise(len(c.rxCh), cap(c.rxCh), seq)
	frameLen, err := c.buildDataFrame(frame[:], sealedLen, seq, ack, flags, win)
	if err != nil {
		c.txInFlight.Add(-1)
		c.pool.Put(frame)
		return 0, err
	}
	err = c.writer(frame[:frameLen])
	c.txInFlight.Add(-1)
	c.pool.Put(frame)
	if err != nil {
		return 0, err
	}
	c.lastTxNano.Store(nowNs)
	c.rxUnackedPkts.Store(0)
	if c.cfg.Hooks.OnTx != nil {
		c.cfg.Hooks.OnTx(len(p))
	}
	return len(p), nil
}

func (c *ClientConn) Close() error {
	wasEstablished := c.phaseAtomic.Load() == clientPhaseEstablished
	if wasEstablished {
		c.closing.Store(true)
	}
	c.sendCloseNotice()
	c.sendFIN()
	if wasEstablished {
		// Briefly wait (<=120ms) for server's close_notify + FIN|ACK so we reply
		// with the final TCP ACK and complete a standard 4-way teardown.
		t := time.NewTimer(120 * time.Millisecond)
		select {
		case <-c.peerFinCh:
			t.Stop()
		case <-c.doneCh:
			t.Stop()
		case <-t.C:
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

// PeerMSS returns the TCP MSS observed in the peer's SYN-ACK (0 if absent).
func (c *ClientConn) PeerMSS() int {
	return int(c.peerMSS.Load())
}

// SafeKCPMTU computes the largest non-fragmenting KCP MTU from the peer's
// passively learned (possibly middlebox-clamped) SYN-ACK MSS. Returns 0 if no
// MSS option was seen.
func (c *ClientConn) SafeKCPMTU(fecEnabled bool) int {
	pmss := int(c.peerMSS.Load())
	localMSS := localMTUtoMSS(c.localMTU, c.tpl.IsIPv6())
	if pmss <= 0 && localMSS == 0 {
		return 0
	}
	eff := effectiveSegMSSWithLocal(&c.tpl, uint16(pmss), localMSS)
	if c.tsEnabled.Load() && eff > 12 {
		eff -= 12
	}
	overhead := packet.AEADHeaderLen + packet.AEADTagLen
	if c.cfg.TLS.Enabled {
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
