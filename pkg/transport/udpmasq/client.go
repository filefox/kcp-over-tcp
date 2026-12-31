package udpmasq

import (
	"context"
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
	"syscall"
	"time"

	"golang.org/x/net/ipv4"

	"kot/pkg/transport"
)

var udpFramePool = sync.Pool{
	New: func() any {
		return new([2048]byte)
	},
}

func getUDPFrame() *[2048]byte {
	return udpFramePool.Get().(*[2048]byte)
}

func putUDPFrame(b *[2048]byte) {
	if b != nil {
		udpFramePool.Put(b)
	}
}

func flattenMsgBuffers(buffers [][]byte, scratch []byte) []byte {
	if len(buffers) == 1 {
		return buffers[0]
	}
	if len(buffers) == 0 {
		return nil
	}
	off := 0
	for _, buf := range buffers {
		off += copy(scratch[off:], buf)
	}
	return scratch[:off]
}

// ClientConfig configures a zero-privilege UDP/HTTP3-Masquerade client session.
type ClientConfig struct {
	ServerIP         netip.Addr
	ServerPort       uint16
	PSK              []byte
	Cipher           string
	SNI              string
	Fingerprint      string // chrome (default), firefox, safari
	Obfs             string
	HandshakeTimeout time.Duration
	Keepalive        time.Duration
	DisablePQ        bool
	Control          func(network, address string, c syscall.RawConn) error
}

type rxItem struct {
	addr net.Addr
	buf  *[2048]byte
	n    int
}

// ClientConn implements transport.PacketSession over a standard unprivileged UDP socket
// with QUIC v1-shaped headers, X25519+PSK mutual auth, fragmented ML-KEM-768 upgrade,
// optional XOR obfuscation, and zero-downtime HopPort.
type ClientConn struct {
	udpConn   *net.UDPConn
	batchSock *udpBatchSocket
	serverIP  net.IP
	obfsKey   string
	dual      *dualEpochCipher
	dcid      [dcidLen]byte
	keepalive time.Duration

	remotePort atomic.Uint32
	targetAddr atomic.Pointer[net.UDPAddr]
	stableAddr *net.UDPAddr
	peerKeyStr string

	hopProbeMu    sync.Mutex
	hopWaitPort   atomic.Uint32
	hopProbeNonce atomic.Uint32
	hopAckCh      chan uint16

	lastRxNs   atomic.Int64
	usedPQ     atomic.Bool
	wireCap    atomic.Int32
	cipherName atomic.Pointer[string]
	dgHandler  atomic.Pointer[transport.DatagramHandler]

	rxCh    chan rxItem
	readDL  atomic.Int64
	doneCh  chan struct{}
	closed  atomic.Bool
	closeMu sync.Mutex

	pqOnce sync.Once
}

var _ transport.PacketSession = (*ClientConn)(nil)

// DialClient performs a 1-RTT X25519+PSK QUIC v1 Initial-shaped handshake over an
// unprivileged UDP socket, then launches background fragmented ML-KEM-768 PQ rekeying.
func DialClient(ctx context.Context, cfg ClientConfig) (*ClientConn, error) {
	if !cfg.ServerIP.IsValid() || cfg.ServerPort == 0 || len(cfg.PSK) == 0 {
		return nil, errors.New("udpmasq: server_ip, server_port, and psk are required")
	}
	hsTimeout := cfg.HandshakeTimeout
	if hsTimeout <= 0 {
		hsTimeout = 5 * time.Second
	}
	keepalive := cfg.Keepalive
	if keepalive <= 0 {
		keepalive = 20 * time.Second
	}
	serverIP := cfg.ServerIP.Unmap()
	network := "udp4"
	if serverIP.Is6() {
		network = "udp6"
	}
	var udpConn *net.UDPConn
	var err error
	if cfg.Control != nil {
		lc := net.ListenConfig{Control: cfg.Control}
		pc, lerr := lc.ListenPacket(ctx, network, "")
		if lerr != nil {
			return nil, fmt.Errorf("udpmasq: bind udp socket: %w", lerr)
		}
		var ok bool
		udpConn, ok = pc.(*net.UDPConn)
		if !ok {
			_ = pc.Close()
			return nil, errors.New("udpmasq: listen packet did not return *net.UDPConn")
		}
	} else {
		udpConn, err = net.ListenUDP(network, nil)
		if err != nil {
			return nil, fmt.Errorf("udpmasq: bind udp socket: %w", err)
		}
	}
	_ = udpConn.SetReadBuffer(udpClientSockBufBytes)
	_ = udpConn.SetWriteBuffer(udpClientSockBufBytes)

	fp := normalizeFP(cfg.Fingerprint)
	var scid []byte
	switch fp {
	case "firefox":
		scid = randBytes(3)
	case "safari":
		scid = randBytes(8)
	default: // chrome: 0-byte SCID matching QUICChrome_146
		scid = nil
	}

	cipherPref := cipherIDFromName(cfg.Cipher)
	type pendingInit struct {
		dcid          [dcidLen]byte
		cliPriv       *ecdh.PrivateKey
		mlkemDK       *mlkem.DecapsulationKey768
		cliNonce      [12]byte
		wrappedFlight [][]byte
		reasm         cryptoReassembler
	}
	newAttempt := func() (*pendingInit, error) {
		att := &pendingInit{}
		_, _ = rand.Read(att.dcid[:])
		flight, cliPriv, mlkemDK, cliNonce, ferr := buildQUICClientInitialFlight(
			cfg.PSK, att.dcid[:], scid, cipherPref, cfg.SNI, fp, serverIP.Is6(), time.Now(),
		)
		if ferr != nil {
			return nil, ferr
		}
		att.cliPriv = cliPriv
		att.mlkemDK = mlkemDK
		att.cliNonce = cliNonce
		att.wrappedFlight = make([][]byte, len(flight))
		for i, dg := range flight {
			att.wrappedFlight[i] = obfsWrap(dg, cfg.Obfs)
		}
		return att, nil
	}
	firstAtt, err := newAttempt()
	if err != nil {
		_ = udpConn.Close()
		return nil, err
	}
	attempts := []*pendingInit{firstAtt}
	srvUDP := &net.UDPAddr{IP: net.IP(serverIP.AsSlice()), Port: int(cfg.ServerPort)}

	hsCtx, cancelHS := context.WithTimeout(ctx, hsTimeout)
	defer cancelHS()

	var es *epochState
	var sessDCID [dcidLen]byte
	// RFC 9002-inspired initial handshake PTO: start at 450ms so 340-410ms
	// transoceanic paths complete in 1 RTT without firing duplicate ML-KEM flights.
	backoff := 450 * time.Millisecond
	var buf [2048]byte
	var unwrapBuf [2048]byte
	for round := 0; ; round++ {
		sendAtt := attempts[len(attempts)-1]
		// Round 0 sends flight #0. Round 1 retransmits flight #0 to recover a
		// lost fragment via server pendingInits / initRespCache without extra
		// ML-KEM keygen. Round >= 2 rotates cliNonce/dcid while retaining prior
		// attempts so slow or cached ServerHellos still complete immediately.
		if round >= 2 {
			if fresh, ferr := newAttempt(); ferr == nil {
				attempts = append(attempts, fresh)
				if len(attempts) > 6 {
					attempts = attempts[len(attempts)-6:]
				}
				sendAtt = fresh
			}
		}
		for _, dg := range sendAtt.wrappedFlight {
			if _, err := udpConn.WriteToUDP(dg, srvUDP); err != nil {
				_ = udpConn.Close()
				return nil, fmt.Errorf("udpmasq: send initial: %w", err)
			}
		}
		dl := time.Now().Add(backoff)
		if d, ok := hsCtx.Deadline(); ok && d.Before(dl) {
			dl = d
		}
		_ = udpConn.SetReadDeadline(dl)
		for {
			n, _, err := udpConn.ReadFromUDP(buf[:])
			if err != nil {
				break
			}
			if n <= 0 {
				continue
			}
			raw, ok := obfsUnwrap(unwrapBuf[:0], buf[:n], cfg.Obfs)
			if !ok {
				continue
			}
			for _, att := range attempts {
				dec, derr := openQUICInitialPacket(raw, att.dcid[:], false)
				if derr != nil || len(dec.scid) != dcidLen {
					continue
				}
				shMsg, complete := att.reasm.add(dec.cryptoFrags)
				if !complete {
					continue
				}
				negCipher, srvNonce, srvXPub, mlkemCT, perr := parseAndVerifyQUICServerHello(shMsg, att.dcid[:], att.cliNonce, cfg.PSK)
				if perr != nil {
					continue
				}
				srvPub, err := ecdh.X25519().NewPublicKey(srvXPub[:])
				if err != nil {
					continue
				}
				xShared, err := att.cliPriv.ECDH(srvPub)
				if err != nil {
					continue
				}
				mlkemShared, err := att.mlkemDK.Decapsulate(mlkemCT)
				if err != nil {
					continue
				}
				ek, err := deriveV3PQSessionKeys(xShared, mlkemShared, cfg.PSK, att.cliNonce[:], srvNonce[:], true)
				if err != nil {
					continue
				}
				copy(sessDCID[:], dec.scid)
				es, err = newEpochState(0, sessDCID, negCipher, ek)
				if err == nil {
					// Emit a realistic ~68B QUIC Handshake Client Finished packet for wire symmetry.
					hsFin := obfsWrap(buildSyntheticQUICHandshake(sessDCID[:], scid, 0, 68), cfg.Obfs)
					_, _ = udpConn.WriteToUDP(hsFin, srvUDP)
					break
				}
			}
			if es != nil {
				break
			}
		}
		if es != nil {
			break
		}
		if hsCtx.Err() != nil {
			_ = udpConn.Close()
			return nil, fmt.Errorf("udpmasq: handshake timeout: %w", hsCtx.Err())
		}
		backoff = min((backoff*5)/3, 1200*time.Millisecond)
	}
	_ = udpConn.SetReadDeadline(time.Time{})

	ipCopy := make(net.IP, len(srvUDP.IP))
	copy(ipCopy, srvUDP.IP)
	stableAddr := &net.UDPAddr{IP: ipCopy, Port: int(cfg.ServerPort)}
	c := &ClientConn{
		udpConn:    udpConn,
		batchSock:  newUDPBatchSocketSized(udpConn, serverIP.Is4(), udpClientGROBatchSize),
		serverIP:   ipCopy,
		obfsKey:    cfg.Obfs,
		dual:       newDualEpochCipher(es),
		dcid:       es.dcid,
		keepalive:  keepalive,
		stableAddr: stableAddr,
		peerKeyStr: stableAddr.String(),
		rxCh:       make(chan rxItem, 2048),
		hopAckCh:   make(chan uint16, 1),
		doneCh:     make(chan struct{}),
	}
	c.remotePort.Store(uint32(cfg.ServerPort))
	c.targetAddr.Store(&net.UDPAddr{IP: ipCopy, Port: int(cfg.ServerPort)})
	c.lastRxNs.Store(time.Now().UnixNano())
	c.usedPQ.Store(true) // 1-RTT X25519MLKEM768 completed synchronously inside Initial handshake
	cn := es.cipherName
	c.cipherName.Store(&cn)

	ctCh := make(chan []byte, 16)
	go c.rxLoop(ctCh)
	go c.keepaliveLoop()
	return c, nil
}

func (c *ClientConn) currentUDPTarget() *net.UDPAddr {
	if a := c.targetAddr.Load(); a != nil {
		return a
	}
	return &net.UDPAddr{IP: c.serverIP, Port: int(c.remotePort.Load())}
}

func (c *ClientConn) drainRxCh() {
	for {
		select {
		case item := <-c.rxCh:
			putUDPFrame(item.buf)
		default:
			return
		}
	}
}

func (c *ClientConn) rxLoop(ctCh chan<- []byte) {
	defer func() {
		c.batchSock.releaseRxBuffers()
		c.drainRxCh()
	}()
	var unwrapBuf [2048]byte
	var plainBuf [2048]byte
	closeConn := false
	var batchNowNs int64
	onPacket := func(from *net.UDPAddr, pkt []byte) {
		if closeConn || len(pkt) <= 0 {
			return
		}
		if batchNowNs == 0 {
			batchNowNs = time.Now().UnixNano()
		}
		raw, ok := obfsUnwrap(unwrapBuf[:0], pkt, c.obfsKey)
		if !ok {
			return
		}
		dcid, ok := parseShortDCID(raw)
		if !ok || dcid != c.dcid {
			return
		}
		fk, pl, _, err := c.dual.open(plainBuf[:0], raw, batchNowNs)
		if err != nil {
			return
		}
		c.lastRxNs.Store(batchNowNs)
		if wp := uint16(c.hopWaitPort.Load()); wp != 0 {
			isHopAck := fk == frameKindTransportCtrl && len(pl) >= pqHdrLen && pl[0] == ctrlOpHopAck &&
				binary.BigEndian.Uint32(pl[2:6]) == c.hopProbeNonce.Load()
			if isHopAck || (from != nil && from.Port == int(wp)) {
				select {
				case c.hopAckCh <- wp:
				default:
				}
			}
		}
		switch fk {
		case transport.FrameKindStream:
			if len(pl) > 2048 {
				return
			}
			fb := getUDPFrame()
			n := copy(fb[:], pl)
			select {
			case c.rxCh <- rxItem{addr: c.stableAddr, buf: fb, n: n}:
			default:
				putUDPFrame(fb)
			}
		case transport.FrameKindDatagram, transport.FrameKindDatagramFEC:
			if fnPtr := c.dgHandler.Load(); fnPtr != nil && *fnPtr != nil {
				(*fnPtr)(c.stableAddr, fk, pl)
			}
		case transport.FrameKindKeepalive:
			// Refreshed lastRxNs above.
		case transport.FrameKindCloseNotify:
			closeConn = true
		case frameKindTransportCtrl:
			if len(pl) >= pqHdrLen && pl[0] == pqOpCTFrag {
				cp := make([]byte, len(pl))
				copy(cp, pl)
				select {
				case ctCh <- cp:
				default:
				}
			}
		}
	}
	for {
		batchNowNs = 0
		err := c.batchSock.readBatch(onPacket)
		if closeConn {
			_ = c.Close()
			return
		}
		if err != nil {
			if c.closed.Load() {
				return
			}
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			_ = c.Close()
			return
		}
	}
}

func (c *ClientConn) runPQRekey(base *epochState, ctCh <-chan []byte) {
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return
	}
	ekBytes := dk.EncapsulationKey().Bytes()
	const nextEpoch = byte(1)
	ekFrags := fragmentPQPayload(pqOpEKFrag, nextEpoch, ekBytes)

	var reasm pqReassembler
	ticker := time.NewTicker(120 * time.Millisecond)
	defer ticker.Stop()

	sendAll := func() {
		for _, f := range ekFrags {
			if c.closed.Load() {
				return
			}
			_, _ = c.sendFrame(frameKindTransportCtrl, f)
		}
	}
	sendAll()

	tries := 1
	for {
		select {
		case <-c.doneCh:
			return
		case frag := <-ctCh:
			if len(frag) < pqHdrLen || frag[1] != nextEpoch {
				continue
			}
			totalLen := int(binary.BigEndian.Uint16(frag[2:4]))
			off := int(binary.BigEndian.Uint16(frag[4:6]))
			if totalLen != pqCTSize {
				continue
			}
			fullCT, done := reasm.add(totalLen, off, frag[pqHdrLen:])
			if !done {
				continue
			}
			shared, err := dk.Decapsulate(fullCT)
			if err != nil {
				return
			}
			nextState, err := derivePQEpochState(base, shared, nextEpoch, true)
			if err != nil {
				return
			}
			now := time.Now()
			c.dual.installRXNext(nextState, now)
			c.dual.activateTX(nextState)
			c.usedPQ.Store(true)
			ack := []byte{pqOpAck, nextEpoch, 0, 0, 0, 0}
			for i := 0; i < 3; i++ {
				_, _ = c.sendFrame(frameKindTransportCtrl, ack)
			}
			return
		case <-ticker.C:
			if tries >= pqMaxRekeyTries {
				return
			}
			tries++
			sendAll()
		}
	}
}

func (c *ClientConn) keepaliveLoop() {
	interval := c.keepalive
	if interval > 8*time.Second {
		interval = 8 * time.Second
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-c.doneCh:
			return
		case <-t.C:
			// Only emit an active ping when idle (no recent RX for >= interval/2)
			// so active bulk streams pay zero overhead while idle slots stay fresh
			// below ClientPool's 10s suspect / 28s dead-slot reaper thresholds.
			if time.Now().UnixNano()-c.lastRxNs.Load() >= int64(interval/2) {
				c.ProbeKeepalive()
			}
		}
	}
}

func (c *ClientConn) sendFrame(frameKind byte, payload []byte) (int, error) {
	return c.sendFrameTo(c.currentUDPTarget(), frameKind, payload)
}

func (c *ClientConn) sendFrameTo(target *net.UDPAddr, frameKind byte, payload []byte) (int, error) {
	if c.closed.Load() {
		return 0, io.EOF
	}
	sealBuf := getUDPFrame()
	wire, err := c.dual.seal(sealBuf[:0], frameKind, payload)
	if err != nil {
		putUDPFrame(sealBuf)
		return 0, err
	}
	var wrapBuf *[2048]byte
	if c.obfsKey != "" {
		wrapBuf = getUDPFrame()
		wire = obfsWrapInto(wrapBuf[:0], wire, c.obfsKey)
	}
	err = c.batchSock.writeSingle(target, wire)
	if wrapBuf != nil {
		putUDPFrame(wrapBuf)
	}
	putUDPFrame(sealBuf)
	if err != nil {
		return 0, err
	}
	return len(payload), nil
}

func (c *ClientConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		// Fast-path: pop immediately when rxCh already has data without allocating a timer.
		select {
		case item := <-c.rxCh:
			n := copy(p, item.buf[:item.n])
			putUDPFrame(item.buf)
			return n, item.addr, nil
		default:
		}
		dlNs := c.readDL.Load()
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
		case <-c.doneCh:
			if timer != nil {
				timer.Stop()
			}
			return 0, nil, io.EOF
		case item := <-c.rxCh:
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
func (c *ClientConn) ReadBatch(ms []ipv4.Message, _ int) (int, error) {
	if len(ms) == 0 {
		return 0, nil
	}
	var first rxItem
	select {
	case first = <-c.rxCh:
	default:
		dlNs := c.readDL.Load()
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
		case <-c.doneCh:
			if timer != nil {
				timer.Stop()
			}
			return 0, io.EOF
		case first = <-c.rxCh:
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
		case item := <-c.rxCh:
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

// WriteBatch seals and transmits a batch of stream frames via UDP_SEGMENT GSO / sendmmsg on Linux.
func (c *ClientConn) WriteBatch(ms []ipv4.Message, _ int) (int, error) {
	if c.closed.Load() {
		return 0, io.EOF
	}
	if len(ms) == 0 {
		return 0, nil
	}
	bs := getUDPBatchSlices()
	defer putUDPBatchSlices(bs)
	var scratch [2048]byte
	for i := range ms {
		plain := flattenMsgBuffers(ms[i].Buffers, scratch[:])
		sealBuf := getUDPFrame()
		bs.pooled = append(bs.pooled, sealBuf)
		wire, err := c.dual.seal(sealBuf[:0], transport.FrameKindStream, plain)
		if err != nil {
			return 0, err
		}
		if c.obfsKey != "" {
			wrapBuf := getUDPFrame()
			bs.pooled = append(bs.pooled, wrapBuf)
			wire = obfsWrapInto(wrapBuf[:0], wire, c.obfsKey)
		}
		bs.pkts = append(bs.pkts, wire)
	}
	return c.batchSock.writeBatchTo(c.currentUDPTarget(), bs.pkts)
}

func (c *ClientConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	return c.sendFrame(transport.FrameKindStream, p)
}

func (c *ClientConn) WriteDatagram(frameKind byte, payload []byte) (int, error) {
	if frameKind != transport.FrameKindDatagram && frameKind != transport.FrameKindDatagramFEC {
		frameKind = transport.FrameKindDatagram
	}
	return c.sendFrame(frameKind, payload)
}

func (c *ClientConn) SetDatagramHandler(fn transport.DatagramHandler) {
	if fn == nil {
		c.dgHandler.Store(nil)
		return
	}
	c.dgHandler.Store(&fn)
}

func (c *ClientConn) SetWirePayloadCap(maxWire int) {
	c.wireCap.Store(int32(maxWire))
}

func (c *ClientConn) HopPort(ctx context.Context, nextPort uint16) error {
	if nextPort == 0 || c.closed.Load() {
		return errors.New("udpmasq: invalid hop port or closed")
	}
	if uint16(c.remotePort.Load()) == nextPort {
		return nil
	}
	c.hopProbeMu.Lock()
	defer c.hopProbeMu.Unlock()

	// Drain any stale ack before arming the probe waiter.
	for {
		select {
		case <-c.hopAckCh:
		default:
			goto drained
		}
	}
drained:
	var probe [pqHdrLen]byte
	probe[0] = ctrlOpHopProbe
	_, _ = rand.Read(probe[2:6])
	nonce := binary.BigEndian.Uint32(probe[2:6])
	if nonce == 0 {
		nonce = 1
		binary.BigEndian.PutUint32(probe[2:6], nonce)
	}
	c.hopProbeNonce.Store(nonce)
	c.hopWaitPort.Store(uint32(nextPort))
	defer func() {
		c.hopWaitPort.Store(0)
		c.hopProbeNonce.Store(0)
	}()

	target := &net.UDPAddr{IP: c.serverIP, Port: int(nextPort)}

	if _, err := c.sendFrameTo(target, frameKindTransportCtrl, probe[:]); err != nil {
		return err
	}
	maxWait := 1800 * time.Millisecond
	totalTimer := time.NewTimer(maxWait)
	defer totalTimer.Stop()
	retry1 := time.NewTimer(300 * time.Millisecond)
	defer retry1.Stop()
	retry2 := time.NewTimer(750 * time.Millisecond)
	defer retry2.Stop()
	retry1Ch := retry1.C
	retry2Ch := retry2.C

	for {
		select {
		case ackPort := <-c.hopAckCh:
			if ackPort == nextPort {
				c.remotePort.Store(uint32(nextPort))
				c.targetAddr.Store(target)
				return nil
			}
		case <-retry1Ch:
			retry1Ch = nil
			_, _ = c.sendFrameTo(target, frameKindTransportCtrl, probe[:])
		case <-retry2Ch:
			retry2Ch = nil
			_, _ = c.sendFrameTo(target, frameKindTransportCtrl, probe[:])
		case <-totalTimer.C:
			// Snap the server's return socket back to the current port in case
			// the probe reached the server but the reply was asymmetrically blocked.
			c.ProbeKeepalive()
			return errors.New("udpmasq: hop target port unreachable")
		case <-ctx.Done():
			c.ProbeKeepalive()
			return errors.New("udpmasq: hop target port unreachable")
		case <-c.doneCh:
			return io.EOF
		}
	}
}

func (c *ClientConn) Close() error {
	c.closeMu.Lock()
	if c.closed.Swap(true) {
		c.closeMu.Unlock()
		return nil
	}
	close(c.doneCh)
	c.closeMu.Unlock()
	if wire, err := c.dual.seal(nil, transport.FrameKindCloseNotify, []byte{0}); err == nil {
		_, _ = c.udpConn.WriteToUDP(obfsWrap(wire, c.obfsKey), c.currentUDPTarget())
	}
	return c.udpConn.Close()
}

func (c *ClientConn) LocalAddr() net.Addr  { return c.udpConn.LocalAddr() }
func (c *ClientConn) RemoteAddr() net.Addr { return c.stableAddr }
func (c *ClientConn) SetDeadline(t time.Time) error {
	return c.SetReadDeadline(t)
}
func (c *ClientConn) SetReadDeadline(t time.Time) error {
	if t.IsZero() {
		c.readDL.Store(0)
	} else {
		c.readDL.Store(t.UnixNano())
	}
	return nil
}
func (c *ClientConn) SetWriteDeadline(_ time.Time) error { return nil }

func (c *ClientConn) Capabilities() transport.Capabilities {
	return transport.Capabilities{
		Name:              "udp-h3masq",
		Reliable:          false,
		SupportsPortHop:   true,
		SupportsDatagram:  true,
		RequiresPrivilege: false,
		MaxPayloadMTU:     1350,
	}
}
func (c *ClientConn) PeerKey() string          { return c.peerKeyStr }
func (c *ClientConn) Done() <-chan struct{}    { return c.doneCh }
func (c *ClientConn) IsTLSMode() bool          { return true }
func (c *ClientConn) UsedPQ() bool             { return c.usedPQ.Load() }
func (c *ClientConn) NegotiatedCipher() string {
	if p := c.cipherName.Load(); p != nil {
		return *p
	}
	return ""
}
func (c *ClientConn) SafePayloadMTU(fecEnabled bool) int {
	mtu := 1350 - shortHdrLen - 1 - aeadTagLen
	if c.obfsKey != "" {
		mtu -= obfsSaltLen
	}
	if fecEnabled {
		mtu -= 10
	}
	if wc := int(c.wireCap.Load()); wc > 0 {
		capMTU := wc - 28 - shortHdrLen - 1 - aeadTagLen
		if fecEnabled {
			capMTU -= 10
		}
		if capMTU < mtu {
			mtu = capMTU
		}
	}
	if mtu < 256 {
		mtu = 256
	}
	return mtu
}
func (c *ClientConn) LastAuthRxUnixNano() int64 { return c.lastRxNs.Load() }
func (c *ClientConn) ProbeKeepalive() {
	// Send a lightweight hop-probe ping on the current target port (echoed as
	// ctrlOpHopAck + Keepalive by both current and older v3.0 servers) so
	// idle slots receive a genuine bidirectional Pong refreshing lastRxNs and
	// preventing false 28s silent-dead slot reaping.
	var ping [pqHdrLen]byte
	ping[0] = ctrlOpHopProbe
	ping[1] = 0xFF // keepalive-echo marker
	_, _ = c.sendFrame(frameKindTransportCtrl, ping[:])
}

type osTimeoutErr struct{}

func (osTimeoutErr) Error() string   { return "i/o timeout" }
func (osTimeoutErr) Timeout() bool   { return true }
func (osTimeoutErr) Temporary() bool { return true }
