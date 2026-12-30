package faketcp

import (
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"kot/internal/crypto"
	"kot/internal/packet"
	"kot/internal/rawlink"
)

const (
	challengeAckMinInterval = 20 * time.Millisecond
	pureAckMinInterval      = 2 * time.Millisecond
	pureAckDataThreshold    = 6
	pureAckGapInterval      = 12 * time.Millisecond
)

// packetSink abstracts single-packet, batch (sendmmsg), and GSO transmission
// uniformly across ClientConn (mux or direct RawLink) and ServerConn.
type packetSink struct {
	gso   rawlink.GSOBatchWriter
	batch rawlink.BatchWriter
	write func([]byte) error
}

func (s packetSink) writeBatch(frames [][]byte) error {
	if s.batch != nil {
		_, err := s.batch.WritePacketBatch(frames)
		return err
	}
	for _, f := range frames {
		if err := s.write(f); err != nil {
			return err
		}
	}
	return nil
}

// tcpSession encapsulates the active per-connection Fake-TCP wire state shared
// by ClientConn and server activePeer (zero-alloc embedded struct).
type tcpSession struct {
	tpl           packet.HeaderTemplate
	seqMu         sync.Mutex
	sndNxt        uint32
	rcvNxtAtomic  atomic.Uint32
	rxSeq         tcpRxSeqTracker
	ipID          atomic.Uint32
	zeroIPID      bool
	lastTxNano    atomic.Int64
	lastPureAckNs atomic.Int64
	rxUnackedPkts atomic.Uint32
	txInFlight    atomic.Int32
	pshCounter    atomic.Uint32
	peerSACK      atomic.Bool
	tsEnabled     atomic.Bool
	tsOffset      uint32
	peerTSVal      atomic.Uint32
	gsoBlocked     atomic.Bool
	dstMACOverride atomic.Uint64 // 0 = template MAC unchanged; else (1<<48) | big-endian 6B MAC
	wirePayloadCap atomic.Int32  // optional adaptive wire-length cap for drop-window/size-split shaping
	winTrack       tcpWindowTracker
}

func (s *tcpSession) SetWirePayloadCap(maxWire int) {
	if maxWire <= 0 {
		s.wirePayloadCap.Store(0)
		return
	}
	s.wirePayloadCap.Store(int32(maxWire))
}

func (s *tcpSession) SetDstMAC(mac [6]byte) {
	v := (uint64(1) << 48) |
		(uint64(mac[0]) << 40) |
		(uint64(mac[1]) << 32) |
		(uint64(mac[2]) << 24) |
		(uint64(mac[3]) << 16) |
		(uint64(mac[4]) << 8) |
		uint64(mac[5])
	s.dstMACOverride.Store(v)
}

func (s *tcpSession) applyDstMAC(frame []byte) {
	v := s.dstMACOverride.Load()
	if v == 0 || len(frame) < 6 {
		return
	}
	frame[0] = byte(v >> 40)
	frame[1] = byte(v >> 32)
	frame[2] = byte(v >> 24)
	frame[3] = byte(v >> 16)
	frame[4] = byte(v >> 8)
	frame[5] = byte(v)
}

func (s *tcpSession) loadSeq() uint32 {
	s.seqMu.Lock()
	v := s.sndNxt
	s.seqMu.Unlock()
	return v
}

func (s *tcpSession) setSeq(v uint32) {
	s.seqMu.Lock()
	s.sndNxt = v
	s.seqMu.Unlock()
}

func (s *tcpSession) reserveSeq(delta uint32) uint32 {
	s.seqMu.Lock()
	seq := s.sndNxt
	s.sndNxt += delta
	s.seqMu.Unlock()
	return seq
}

func (s *tcpSession) nextIPID() uint16 {
	if s.zeroIPID {
		return 0
	}
	return uint16(s.ipID.Add(1))
}

func (s *tcpSession) reserveIPIDs(n int) uint32 {
	if s.zeroIPID || n <= 0 {
		return 0
	}
	return s.ipID.Add(uint32(n)) - uint32(n) + 1
}

func (s *tcpSession) maxPlaintext(cipher *crypto.SessionCipher) int {
	mp := maxPlaintextForTemplate(&s.tpl, cipher)
	if s.tsEnabled.Load() && mp > 12 {
		mp -= 12
	}
	return mp
}

func (s *tcpSession) buildDataFrame(buf []byte, payloadLen int, seq, ack uint32, flags uint8, win uint16) (int, error) {
	if s.tsEnabled.Load() {
		return s.tpl.BuildDataFrameWithTS(buf, payloadLen, seq, ack, flags, win, tcpTimestampMs(s.tsOffset), s.peerTSVal.Load(), s.nextIPID())
	}
	return s.tpl.BuildDataFrameWithOpts(buf, payloadLen, seq, ack, flags, win, s.nextIPID())
}

func (s *tcpSession) buildACK(buf []byte, seq, ack uint32, win uint16, sackCount int, s1L, s1R, s2L, s2R uint32) (n int, usedSACK bool) {
	tsOn := s.tsEnabled.Load()
	usedSACK = sackCount > 0 && s.peerSACK.Load()
	switch {
	case tsOn && usedSACK:
		n = s.tpl.BuildACKWithTSSACK(buf, seq, ack, win, tcpTimestampMs(s.tsOffset), s.peerTSVal.Load(), sackCount, s1L, s1R, s2L, s2R, s.nextIPID())
	case tsOn:
		n = s.tpl.BuildACKWithTS(buf, seq, ack, win, tcpTimestampMs(s.tsOffset), s.peerTSVal.Load(), s.nextIPID())
	case usedSACK:
		n = s.tpl.BuildACKWithSACK2(buf, seq, ack, win, sackCount, s1L, s1R, s2L, s2R, s.nextIPID())
	default:
		n = s.tpl.BuildACKWithWindow(buf, seq, ack, win, s.nextIPID())
	}
	return n, usedSACK
}

func (s *tcpSession) sendACK(pool *packet.FramePool, writeFn func([]byte) error, seq, ack uint32, rxLen, rxCap int) error {
	buf := pool.Get()
	win := s.winTrack.advertise(rxLen, rxCap, seq)
	n, _ := s.buildACK(buf[:], seq, ack, win, 0, 0, 0, 0, 0)
	err := writeFn(buf[:n])
	pool.Put(buf)
	if err == nil {
		s.lastTxNano.Store(time.Now().UnixNano())
	}
	return err
}

func (s *tcpSession) advanceRcvNxtDirect(endSeq uint32) {
	s.rxSeq.advanceDirect(endSeq)
	s.rcvNxtAtomic.Store(s.rxSeq.load())
}

// recordRxData updates TCP receive window/sequence tracking and emits a rate-limited
// pure ACK (with optional RFC 2018 2-block SACK) when no data TX is in flight.
func (s *tcpSession) recordRxData(pool *packet.FramePool, writeFn func([]byte) error, seq, wireLen uint32, nowNs int64, rxLen, rxCap int) {
	s.winTrack.onRecv(wireLen)
	ackNum, sackCount, s1L, s1R, s2L, s2R, sackChanged := s.rxSeq.onData(seq, wireLen, nowNs, s.winTrack.windowBytes())
	s.rcvNxtAtomic.Store(ackNum)
	if (wireLen < 500 && !sackChanged) || s.txInFlight.Load() > 0 {
		return
	}
	unacked := s.rxUnackedPkts.Add(1)
	prevAckNs := s.lastPureAckNs.Load()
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
	if !due || !s.lastPureAckNs.CompareAndSwap(prevAckNs, nowNs) {
		return
	}
	s.rxUnackedPkts.Store(0)
	if s.txInFlight.Load() > 0 {
		return
	}
	txSeq := s.loadSeq()
	buf := pool.Get()
	win := s.winTrack.advertise(rxLen, rxCap, txSeq)
	n, usedSACK := s.buildACK(buf[:], txSeq, ackNum, win, emitSACK, s1L, s1R, s2L, s2R)
	if writeFn(buf[:n]) == nil {
		s.lastTxNano.Store(nowNs)
		if usedSACK {
			s.rxSeq.markSACKSent(ackNum, s1L, s1R)
		}
	}
	pool.Put(buf)
}

func (s *tcpSession) sendV2Keepalive(pool *packet.FramePool, cipher *crypto.SessionCipher, writeFn func([]byte) error, isPong bool, rxLen, rxCap int) {
	if cipher == nil || !cipher.IsTLSMode() {
		return
	}
	frame := pool.Get()
	hdrLen := s.tpl.HeaderLen()
	sealedLen, err := cipher.SealV2KeepaliveInto(frame[hdrLen:], isPong)
	if err != nil {
		pool.Put(frame)
		return
	}
	seq := s.reserveSeq(uint32(sealedLen))
	ack := s.rcvNxtAtomic.Load()
	win := s.winTrack.advertise(rxLen, rxCap, seq)
	frameLen, err := s.buildDataFrame(frame[:], sealedLen, seq, ack, packet.FlagPSH|packet.FlagACK, win)
	if err == nil && writeFn(frame[:frameLen]) == nil {
		s.lastTxNano.Store(time.Now().UnixNano())
	}
	pool.Put(frame)
}

// sendSegmented transmits a raw byte slice in <=maxSeg TCP segments starting at seq,
// setting PSH|ACK only on the final segment.
func (s *tcpSession) sendSegmented(pool *packet.FramePool, writeFn func([]byte) error, payload []byte, seq, ack uint32, maxSeg, rxLen, rxCap int) error {
	if maxSeg <= 0 {
		maxSeg = s.tpl.MaxTCPPayload()
	}
	if s.tsEnabled.Load() && maxSeg > 12 {
		maxSeg -= 12
	}
	hdrLen := s.tpl.HeaderLen()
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
		buf := pool.Get()
		copy(buf[hdrLen:], seg)
		win := s.winTrack.advertise(rxLen, rxCap, seq+uint32(off))
		n, err := s.buildDataFrame(buf[:], len(seg), seq+uint32(off), ack, flags, win)
		if err != nil {
			pool.Put(buf)
			return err
		}
		err = writeFn(buf[:n])
		pool.Put(buf)
		if err != nil {
			return err
		}
		s.lastTxNano.Store(time.Now().UnixNano())
		if len(payload) == 0 {
			break
		}
		off = end
	}
	return nil
}

// writeSinglePacket encrypts and transmits a single stream packet over the Fake-TCP session.
func (s *tcpSession) writeSinglePacket(
	pool *packet.FramePool,
	cipher *crypto.SessionCipher,
	writeFn func([]byte) error,
	p []byte,
	rxLen, rxCap int,
	onCounterExhausted func(error),
) (int, error) {
	return s.writeSingleTypedPacket(pool, cipher, writeFn, crypto.FrameKindStream, p, rxLen, rxCap, onCounterExhausted)
}

// writeSingleTypedPacket encrypts and transmits a single typed frame (stream,
// native datagram, or datagram FEC) over the Fake-TCP session.
func (s *tcpSession) writeSingleTypedPacket(
	pool *packet.FramePool,
	cipher *crypto.SessionCipher,
	writeFn func([]byte) error,
	frameKind byte,
	p []byte,
	rxLen, rxCap int,
	onCounterExhausted func(error),
) (int, error) {
	if len(p) > s.maxPlaintext(cipher) {
		return 0, packet.ErrPayloadTooLarge
	}
	frame := pool.Get()
	hdrLen := s.tpl.HeaderLen()
	sealedLen, err := cipher.SealTypedInto(frame[hdrLen:], frameKind, p)
	if err != nil {
		pool.Put(frame)
		if errors.Is(err, crypto.ErrCounterExhausted) && onCounterExhausted != nil {
			onCounterExhausted(err)
		}
		return 0, err
	}

	s.txInFlight.Add(1)
	seq := s.reserveSeq(uint32(sealedLen))
	ack := s.rcvNxtAtomic.Load()

	nowNs := time.Now().UnixNano()
	prevTx := s.lastTxNano.Load()
	flags := packet.FlagACK
	if sealedLen < 1200 || nowNs-prevTx > int64(5*time.Millisecond) || s.pshCounter.Add(1)%5 == 0 {
		flags = packet.FlagPSH | packet.FlagACK
	}
	win := s.winTrack.advertise(rxLen, rxCap, seq)
	frameLen, err := s.buildDataFrame(frame[:], sealedLen, seq, ack, flags, win)
	if err != nil {
		s.txInFlight.Add(-1)
		pool.Put(frame)
		return 0, err
	}
	err = writeFn(frame[:frameLen])
	s.txInFlight.Add(-1)
	pool.Put(frame)
	if err != nil {
		return 0, err
	}
	s.lastTxNano.Store(nowNs)
	s.rxUnackedPkts.Store(0)
	return len(p), nil
}

// calcSafeKCPMTU computes the largest non-fragmenting KCP MTU from the observed
// peer MSS, local interface/kernel MSS, TCP Timestamp overhead, and framing mode.
func (s *tcpSession) calcSafeKCPMTU(peerMSS, localMSS uint16, tlsMode, fecEnabled bool) int {
	if peerMSS == 0 && localMSS == 0 {
		return 0
	}
	eff := effectiveSegMSSWithLocal(&s.tpl, peerMSS, localMSS)
	if s.tsEnabled.Load() && eff > 12 {
		eff -= 12
	}
	overhead := packet.AEADHeaderLen + packet.AEADTagLen
	if tlsMode {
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
