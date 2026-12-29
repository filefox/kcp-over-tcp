package kcp

import (
	"crypto/subtle"
	"encoding/binary"
	"math/bits"
	"sync"
	"sync/atomic"
)

const (
	streamEncRingSlots = 64
	streamEncRingMask  = streamEncRingSlots - 1
	streamDecRingSlots = 64
	streamDecRingMask  = streamDecRingSlots - 1
	streamMaxOutBufs   = 6
	streamMaxCauchyID  = 126

	streamHarqMagic0     = 'S'
	streamHarqMagic1     = 'Q'
	streamHarqVersion    = 1
	StreamHARQNackOOBLen = 10 // [magic0][magic1][ver][flags][targetSeq:4B BE][missing:2B BE]
)

// StreamFECStats reports runtime counters for sliding-window StreamFEC.
type StreamFECStats struct {
	XORRepairs     uint64
	CauchyRepairs  uint64
	HARQRepairs    uint64
	TailRepairs    uint64
	RecoveredPkts  uint64
	SkippedOverCap uint64
	ActiveWindow   int
	ActiveEqs      int
	Profile        StreamFECProfile
}

// streamCoeff returns the Extended Cauchy coding coefficient for (repairID, seq):
//   - repairID == 0: 1 (pure XOR)
//   - repairID in [1..126]: gfInv[byte(seq&127) ^ byte(128+repairID)]
func streamCoeff(repairID uint8, seq uint32) byte {
	if repairID == 0 {
		return 1
	}
	return gfInv[byte(seq&127)^byte(128+repairID)]
}

// kcpFrameMaxPushSN returns the highest KCP PUSH segment sequence number inside frame.
func kcpFrameMaxPushSN(frame []byte) (maxSN uint32, hasPush bool) {
	for len(frame) >= IKCP_OVERHEAD {
		cmd := frame[4]
		sn := binary.LittleEndian.Uint32(frame[12:16])
		length := int(binary.LittleEndian.Uint32(frame[20:24]))
		if length < 0 || IKCP_OVERHEAD+length > len(frame) {
			return maxSN, hasPush
		}
		if cmd == IKCP_CMD_PUSH {
			if !hasPush || _itimediff(sn, maxSN) > 0 {
				maxSN = sn
				hasPush = true
			}
		}
		frame = frame[IKCP_OVERHEAD+length:]
	}
	return maxSN, hasPush
}

// EncodeStreamHARQNackOOB encodes a 10-byte OOB NACK requesting `missing`
// additional StreamFEC Cauchy repairs covering `targetSeq`.
func EncodeStreamHARQNackOOB(targetSeq uint32, missing uint16) [StreamHARQNackOOBLen]byte {
	var buf [StreamHARQNackOOBLen]byte
	buf[0] = streamHarqMagic0
	buf[1] = streamHarqMagic1
	buf[2] = streamHarqVersion
	buf[3] = 0
	binary.BigEndian.PutUint32(buf[4:8], targetSeq)
	binary.BigEndian.PutUint16(buf[8:10], missing)
	return buf
}

// DecodeStreamHARQNackOOB parses a 10-byte StreamFEC HARQ OOB NACK payload.
func DecodeStreamHARQNackOOB(data []byte) (targetSeq uint32, missing uint16, ok bool) {
	if len(data) != StreamHARQNackOOBLen || data[0] != streamHarqMagic0 || data[1] != streamHarqMagic1 || data[2] != streamHarqVersion {
		return 0, 0, false
	}
	missing = binary.BigEndian.Uint16(data[8:10])
	if missing == 0 {
		return 0, 0, false
	}
	return binary.BigEndian.Uint32(data[4:8]), missing, true
}

type streamEncSlot struct {
	valid    bool
	seq      uint32
	length   int
	zeroedTo int
	kcpMaxSN uint32
	hasKCPSN bool
	buf      [maxPacketSize]byte
}

// streamFECEncoder implements a zero-allocation sliding-window FEC encoder using
// one rolling XOR accumulator (repairID=0) plus on-demand Extended Cauchy
// repairs (repairID=1..126), with KCP snd_una elastic window pruning.
type streamFECEncoder struct {
	mu sync.Mutex

	headerOffset  int
	payloadOffset int

	// Lock-free configuration and KCP UNA feedback knobs.
	fecPct           atomic.Int32
	bypassMarker     atomic.Bool
	tailFlushEnabled atomic.Bool
	tailLossPermille atomic.Uint32
	tailPolicerMode  atomic.Bool
	ackedKCPSN       atomic.Uint32
	hasAckedKCPSN    atomic.Bool
	profileOverride  atomic.Uint32

	// Sliding window state guarded by mu.
	slots        [streamEncRingSlots]streamEncSlot
	xorAcc       [maxPacketSize]byte
	xorHighWater int
	winStart     uint32
	winLen       int
	harqStart    uint32
	harqLen      int
	nextSeq      uint32
	lastXOREnd   uint32
	hasLastXOR   bool
	nextCauchyID uint8
	repairCredit int
	unprotected       int
	tailSealed        bool
	seqAtSeal         uint32
	inlineTailSent    int
	deferredRepair    [maxPacketSize]byte
	deferredRepairLen int

	// Reusable scratch buffers returned by encode/flushTail (copied immediately by postProcess).
	outBufs [streamMaxOutBufs][maxPacketSize]byte
	lastOut [streamMaxOutBufs][]byte

	// Counters (atomic for lock-free snapshot reads).
	xorRepairs    atomic.Uint64
	cauchyRepairs atomic.Uint64
	harqRepairs   atomic.Uint64
	tailRepairs   atomic.Uint64
}

func newStreamFECEncoder(headerOffset int) *streamFECEncoder {
	enc := &streamFECEncoder{
		headerOffset:  headerOffset,
		payloadOffset: headerOffset + fecHeaderSize,
		nextCauchyID:  1,
	}
	return enc
}

func (enc *streamFECEncoder) SetFECPct(pct int) {
	if pct < 0 {
		pct = 0
	} else if pct > 95 {
		pct = 95
	}
	enc.fecPct.Store(int32(pct))
}

func (enc *streamFECEncoder) SetBypassMarker(enable bool) {
	enc.bypassMarker.Store(enable)
}

func (enc *streamFECEncoder) SetTailFlush(enable bool) {
	enc.tailFlushEnabled.Store(enable)
}

func (enc *streamFECEncoder) TailFlushEnabled() bool {
	return enc.tailFlushEnabled.Load()
}

func (enc *streamFECEncoder) SetTailLossPermille(permille uint32) {
	if permille > 750 {
		permille = 750
	}
	enc.tailLossPermille.Store(permille)
}

// SetTailPolicerMode notifies StreamFEC when the host path is under a hard
// policer or active congestion so tail-closing FEC relaxes its confidence and
// caps burst amplification to avoid policer drop loops (F2).
func (enc *streamFECEncoder) SetTailPolicerMode(active bool) {
	enc.tailPolicerMode.Store(active)
}

func (enc *streamFECEncoder) tailParityTargetLocked(m int) int {
	loss := float64(enc.tailLossPermille.Load()) / 1000.0
	policer := enc.tailPolicerMode.Load()
	conf := 0.995
	maxTail := streamMaxOutBufs
	switch {
	case policer:
		conf = 0.98
		if m <= 3 {
			conf = 0.99
		}
		maxTail = 3
	case loss >= 0.18:
		conf = 0.99
		if m <= 3 {
			conf = 0.992
		}
		maxTail = 4
	default:
		if m <= 3 {
			conf = 0.999
		}
	}
	return MinFECParityForConfidence(m, loss, conf, maxTail)
}

func (enc *streamFECEncoder) SetAckedKCPSN(una uint32) {
	enc.ackedKCPSN.Store(una)
	enc.hasAckedKCPSN.Store(true)
}

func (enc *streamFECEncoder) SetProfile(p StreamFECProfile) {
	enc.profileOverride.Store(uint32(p))
}

func (enc *streamFECEncoder) effectiveProfile() StreamFECProfile {
	p := StreamFECProfile(enc.profileOverride.Load())
	if p == StreamFECProfileAuto {
		return detectStreamFECProfile()
	}
	return p
}

func (enc *streamFECEncoder) maxWindowForPct(pct int) int {
	pp := paramsForStreamFECProfile(enc.effectiveProfile())
	if pct >= 50 && pp.maxWindowHighFEC > pp.maxWindow {
		return pp.maxWindowHighFEC
	}
	return pp.maxWindow
}

func (enc *streamFECEncoder) resetWindowLocked() {
	for i := 0; i < enc.harqLen; i++ {
		s := &enc.slots[(enc.harqStart+uint32(i))&streamEncRingMask]
		s.valid = false
		s.length = 0
		s.zeroedTo = 0
		s.hasKCPSN = false
	}
	for i := 0; i < enc.winLen; i++ {
		s := &enc.slots[(enc.winStart+uint32(i))&streamEncRingMask]
		s.valid = false
		s.length = 0
		s.zeroedTo = 0
		s.hasKCPSN = false
	}
	if enc.xorHighWater > 0 {
		clear(enc.xorAcc[:enc.xorHighWater])
		enc.xorHighWater = 0
	}
	enc.winLen = 0
	enc.harqLen = 0
	enc.hasLastXOR = false
	enc.repairCredit = 0
	enc.unprotected = 0
	enc.tailSealed = true
	enc.inlineTailSent = 0
	enc.deferredRepairLen = 0
}

func (enc *streamFECEncoder) evictOldestLocked() {
	if enc.winLen <= 0 {
		return
	}
	slot := &enc.slots[enc.winStart&streamEncRingMask]
	if slot.valid && slot.seq == enc.winStart && slot.length > 0 {
		subtle.XORBytes(enc.xorAcc[:slot.length], enc.xorAcc[:slot.length], slot.buf[:slot.length])
	}
	// Keep the slot bytes intact in the 64-slot ring for extended HARQ retention
	// until overwritten 64 packets later.
	enc.winStart++
	enc.winLen--
	if enc.winLen == 0 {
		if enc.xorHighWater > 0 {
			clear(enc.xorAcc[:enc.xorHighWater])
			enc.xorHighWater = 0
		}
		enc.hasLastXOR = false
	}
}

func (enc *streamFECEncoder) pruneWindowLocked(maxWin int, reserveOne bool) {
	if enc.hasAckedKCPSN.Load() {
		acked := enc.ackedKCPSN.Load()
		for enc.winLen > 0 {
			slot := &enc.slots[enc.winStart&streamEncRingMask]
			if !slot.valid || !slot.hasKCPSN || _itimediff(acked, slot.kcpMaxSN) <= 0 {
				break
			}
			enc.evictOldestLocked()
		}
	}
	limit := maxWin
	if reserveOne && limit > 0 {
		limit--
	}
	for enc.winLen > limit {
		enc.evictOldestLocked()
	}
}

func (enc *streamFECEncoder) nextCauchyIDLocked() uint8 {
	id := enc.nextCauchyID
	enc.nextCauchyID++
	if enc.nextCauchyID > streamMaxCauchyID {
		enc.nextCauchyID = 1
	}
	return id
}

func (enc *streamFECEncoder) windowMaxLenLocked() int {
	maxLen := 0
	for i := 0; i < enc.winLen; i++ {
		slot := &enc.slots[(enc.winStart+uint32(i))&streamEncRingMask]
		if slot.valid && slot.length > maxLen {
			maxLen = slot.length
		}
	}
	return maxLen
}

func (enc *streamFECEncoder) emitCauchyRangeLocked(dst []byte, flags uint8, startSeq uint32, winLen int, maxOutSize int) []byte {
	if winLen <= 0 || winLen > streamEncRingSlots {
		return nil
	}
	var srcSlots [streamEncRingSlots]*streamEncSlot
	var srcPtrs [streamEncRingSlots]*byte
	var c0 [streamEncRingSlots]byte
	nSrc := 0
	maxLen := 0
	repairID := enc.nextCauchyIDLocked()
	for i := 0; i < winLen; i++ {
		seq := startSeq + uint32(i)
		slot := &enc.slots[seq&streamEncRingMask]
		if !slot.valid || slot.seq != seq || slot.length == 0 {
			continue
		}
		if slot.length > maxLen {
			maxLen = slot.length
		}
		srcSlots[nSrc] = slot
		srcPtrs[nSrc] = &slot.buf[0]
		c0[nSrc] = streamCoeff(repairID, seq)
		nSrc++
	}
	hdrEnd := enc.headerOffset + streamRepairHeaderSize
	if maxLen < 2 || hdrEnd+maxLen > maxOutSize || hdrEnd+maxLen > len(dst) {
		return nil
	}
	maxLenPad := (maxLen + 63) &^ 63
	usePad := maxLenPad <= maxPacketSize && hdrEnd+maxLenPad <= len(dst)
	effLen := maxLen
	if usePad {
		effLen = maxLenPad
	}
	for i := 0; i < nSrc; i++ {
		slot := srcSlots[i]
		if slot.zeroedTo < effLen {
			clear(slot.buf[slot.zeroedTo:effLen])
			slot.zeroedTo = effLen
		}
	}
	payload := dst[hdrEnd : hdrEnd+effLen]
	gfCauchy1Slice(payload, srcPtrs[:nSrc], c0[:nSrc], effLen)
	if flags == 0 {
		enc.cauchyRepairs.Add(1)
	}
	hdr := dst[enc.headerOffset:hdrEnd]
	binary.LittleEndian.PutUint32(hdr[0:4], startSeq)
	binary.LittleEndian.PutUint16(hdr[4:6], uint16(flags)<<8|typeStreamRepair)
	hdr[6] = byte(winLen)
	hdr[7] = repairID
	binary.LittleEndian.PutUint16(hdr[8:10], uint16(maxLen))
	return dst[:hdrEnd+maxLen]
}

func (enc *streamFECEncoder) emitRepairLocked(dst []byte, flags uint8, maxOutSize int) []byte {
	if enc.winLen <= 0 || enc.winLen > 128 {
		return nil
	}
	endSeq := enc.winStart + uint32(enc.winLen-1)

	// Use the O(1) rolling XOR accumulator whenever a proactive repair starts
	// strictly after the previous XOR repair's coverage (disjoint XOR intervals,
	// zero GF multiplies on both TX and single-loss RX).
	if flags == 0 && (!enc.hasLastXOR || _itimediff(enc.lastXOREnd, enc.winStart) < 0) {
		maxLen := enc.windowMaxLenLocked()
		hdrEnd := enc.headerOffset + streamRepairHeaderSize
		if maxLen < 2 || hdrEnd+maxLen > maxOutSize || hdrEnd+maxLen > len(dst) {
			return nil
		}
		payload := dst[hdrEnd : hdrEnd+maxLen]
		copy(payload, enc.xorAcc[:maxLen])
		enc.lastXOREnd = endSeq
		enc.hasLastXOR = true
		enc.xorRepairs.Add(1)
		hdr := dst[enc.headerOffset:hdrEnd]
		binary.LittleEndian.PutUint32(hdr[0:4], enc.winStart)
		binary.LittleEndian.PutUint16(hdr[4:6], uint16(flags)<<8|typeStreamRepair)
		hdr[6] = byte(enc.winLen)
		hdr[7] = 0
		binary.LittleEndian.PutUint16(hdr[8:10], uint16(maxLen))
		return dst[:hdrEnd+maxLen]
	}
	return enc.emitCauchyRangeLocked(dst, flags, enc.winStart, enc.winLen, maxOutSize)
}

// encode tags data packet b with typeStreamData (0x00f7), updates the sliding
// window and rolling XOR accumulator, and returns 0..streamMaxOutBufs repair
// packets backed by enc.outBufs (valid until the next encoder call).
func (enc *streamFECEncoder) encode(b []byte, maxOutSize int) [][]byte {
	if len(b) < enc.payloadOffset+2 {
		return nil
	}
	bypass := enc.bypassMarker.Load()
	// Pure ACK/WASK/WINS frames bypass FEC encoding so control traffic never
	// consumes window slots or triggers tail flushes.
	if bypass && len(b) >= enc.payloadOffset+2+IKCP_OVERHEAD && !kcpFrameHasPush(b[enc.payloadOffset+2:]) {
		binary.LittleEndian.PutUint32(b[enc.headerOffset:], 0)
		binary.LittleEndian.PutUint16(b[enc.headerOffset+4:], uint16(fecTierBypass)<<8|typeData)
		binary.LittleEndian.PutUint16(b[enc.payloadOffset:], uint16(len(b[enc.payloadOffset:])))
		return nil
	}

	pct := int(enc.fecPct.Load())
	if pct <= 0 && bypass {
		binary.LittleEndian.PutUint32(b[enc.headerOffset:], 0)
		binary.LittleEndian.PutUint16(b[enc.headerOffset+4:], uint16(fecTierBypass)<<8|typeData)
		binary.LittleEndian.PutUint16(b[enc.payloadOffset:], uint16(len(b[enc.payloadOffset:])))
		enc.mu.Lock()
		if enc.winLen > 0 || enc.harqLen > 0 {
			enc.resetWindowLocked()
		} else {
			enc.repairCredit = 0
			enc.unprotected = 0
			enc.tailSealed = true
			enc.deferredRepairLen = 0
		}
		enc.mu.Unlock()
		return nil
	}

	payload := b[enc.payloadOffset:]
	plen := len(payload)
	if plen > maxPacketSize {
		plen = maxPacketSize
	}
	binary.LittleEndian.PutUint16(payload, uint16(plen))
	kcpMaxSN, hasKCPSN := kcpFrameMaxPushSN(payload[2:plen])

	enc.mu.Lock()
	defer enc.mu.Unlock()

	if pct <= 0 {
		if enc.winLen > 0 || enc.harqLen > 0 {
			enc.resetWindowLocked()
		}
		seq := enc.nextSeq
		enc.nextSeq++
		binary.LittleEndian.PutUint32(b[enc.headerOffset:], seq)
		binary.LittleEndian.PutUint16(b[enc.headerOffset+4:], typeStreamData)
		return nil
	}

	maxWin := enc.maxWindowForPct(pct)
	enc.pruneWindowLocked(maxWin, true)

	seq := enc.nextSeq
	enc.nextSeq++
	if enc.winLen == 0 {
		enc.winStart = seq
	}

	binary.LittleEndian.PutUint32(b[enc.headerOffset:], seq)
	binary.LittleEndian.PutUint16(b[enc.headerOffset+4:], typeStreamData)

	if enc.harqLen == 0 {
		enc.harqStart = seq
	} else if enc.harqLen >= streamEncRingSlots {
		enc.harqStart++
		enc.harqLen--
	}
	slot := &enc.slots[seq&streamEncRingMask]
	slot.valid = true
	slot.seq = seq
	slot.length = plen
	slot.kcpMaxSN = kcpMaxSN
	slot.hasKCPSN = hasKCPSN
	copy(slot.buf[:plen], payload[:plen])
	pad := (plen + 63) &^ 63
	if pad > maxPacketSize {
		pad = maxPacketSize
	}
	if pad > plen {
		clear(slot.buf[plen:pad])
	}
	slot.zeroedTo = pad
	enc.harqLen++
	if enc.winLen+1 > enc.harqLen {
		enc.harqStart = enc.winStart
		enc.harqLen = enc.winLen + 1
	}

	if plen > enc.xorHighWater {
		clear(enc.xorAcc[enc.xorHighWater:plen])
		enc.xorHighWater = plen
	}
	subtle.XORBytes(enc.xorAcc[:plen], enc.xorAcc[:plen], slot.buf[:plen])
	enc.winLen++
	enc.unprotected++
	enc.tailSealed = false
	enc.inlineTailSent = 0

	enc.repairCredit += pct
	nOut := 0
	emittedCurrent := false
	// Interleaved repair emission (F1): if the previous dual-Cauchy SIMD pass
	// produced a deferred 2nd repair, emit it after this data packet so two
	// repairs are never transmitted back-to-back into the same burst drop.
	if enc.deferredRepairLen > 0 {
		if enc.deferredRepairLen <= maxOutSize && enc.deferredRepairLen <= len(enc.outBufs[0]) {
			copy(enc.outBufs[0][:enc.deferredRepairLen], enc.deferredRepair[:enc.deferredRepairLen])
			nOut = 1
		}
		enc.deferredRepairLen = 0
	}
	if nOut == 0 {
		canXOR := !enc.hasLastXOR || _itimediff(enc.lastXOREnd, enc.winStart) < 0
		if pct >= 35 && !canXOR {
			if enc.repairCredit >= 200 {
				r0, r1 := enc.emit2CauchyRangeLocked(enc.outBufs[0][:], enc.deferredRepair[:], 0, enc.winStart, enc.winLen, maxOutSize)
				enc.repairCredit -= 200
				if r0 != nil {
					nOut = 1
					emittedCurrent = true
				}
				if r1 != nil {
					enc.deferredRepairLen = len(r1)
				}
			}
		} else if enc.repairCredit >= 100 {
			rep := enc.emitRepairLocked(enc.outBufs[0][:], 0, maxOutSize)
			enc.repairCredit -= 100
			if rep != nil {
				nOut = 1
				emittedCurrent = true
			}
		}
	}
	if emittedCurrent {
		enc.unprotected = 0
	}
	if nOut > 0 {
		return enc.lastOutSlice(nOut)
	}
	return nil
}

func (enc *streamFECEncoder) lastOutSlice(n int) [][]byte {
	// Lengths are encoded in each repair packet's own header (hdrEnd + maxLen).
	hdrEnd := enc.headerOffset + streamRepairHeaderSize
	for i := 0; i < n; i++ {
		ml := int(binary.LittleEndian.Uint16(enc.outBufs[i][enc.headerOffset+8 : hdrEnd]))
		enc.lastOut[i] = enc.outBufs[i][:hdrEnd+ml]
	}
	return enc.lastOut[:n]
}

func (enc *streamFECEncoder) HasPendingTail() bool {
	if enc.fecPct.Load() <= 0 {
		return false
	}
	enc.mu.Lock()
	pending := enc.winLen > 0 && (!enc.tailSealed || enc.deferredRepairLen > 0)
	enc.mu.Unlock()
	return pending
}

// CanInlineTailFlush reports whether the encoder currently holds a tiny
// unsealed interactive burst (1..maxUnprotected source packets) eligible for
// immediate 0ms inline tail-closing FEC without waiting for the 2ms timer.
func (enc *streamFECEncoder) CanInlineTailFlush(maxUnprotected int) bool {
	if enc.fecPct.Load() <= 0 {
		return false
	}
	enc.mu.Lock()
	ok := enc.winLen > 0 && !enc.tailSealed && enc.inlineTailSent == 0 && enc.unprotected > 0 && enc.unprotected <= maxUnprotected
	enc.mu.Unlock()
	return ok
}

// flushInlineTailOne emits a single immediate (0ms) tail repair for a tiny
// interactive burst to recover single random drops without waiting 2ms, while
// leaving any remaining required tail repairs for the 2ms timer (staggered to
// survive short correlated micro-bursts at zero extra total bandwidth).
func (enc *streamFECEncoder) flushInlineTailOne(maxOutSize int) ([]byte, bool) {
	pct := int(enc.fecPct.Load())
	if pct <= 0 {
		return nil, false
	}
	enc.mu.Lock()
	defer enc.mu.Unlock()
	if enc.tailSealed || enc.winLen <= 0 || enc.inlineTailSent > 0 || enc.unprotected <= 0 {
		return nil, false
	}
	m := enc.unprotected
	want := enc.tailParityTargetLocked(m)
	if want <= 0 {
		enc.tailSealed = true
		enc.seqAtSeal = enc.nextSeq
		enc.unprotected = 0
		enc.repairCredit = 0
		enc.deferredRepairLen = 0
		return nil, false
	}
	maxWin := enc.maxWindowForPct(pct)
	enc.pruneWindowLocked(maxWin, false)
	if enc.winLen <= 0 {
		return nil, false
	}
	var rep []byte
	if enc.deferredRepairLen > 0 && enc.deferredRepairLen <= maxOutSize && enc.deferredRepairLen <= len(enc.outBufs[0]) {
		copy(enc.outBufs[0][:enc.deferredRepairLen], enc.deferredRepair[:enc.deferredRepairLen])
		enc.deferredRepairLen = 0
		rep = enc.lastOutSlice(1)[0]
	} else if r := enc.emitRepairLocked(enc.outBufs[0][:], 0, maxOutSize); r != nil {
		enc.tailRepairs.Add(1)
		rep = enc.lastOutSlice(1)[0]
	}
	if rep == nil {
		return nil, false
	}
	enc.inlineTailSent = 1
	if want <= 1 {
		enc.tailSealed = true
		enc.seqAtSeal = enc.nextSeq
		enc.unprotected = 0
		enc.repairCredit = 0
		return rep, false
	}
	return rep, true
}

func (enc *streamFECEncoder) emit2CauchyRangeLocked(dst0, dst1 []byte, flags uint8, startSeq uint32, winLen int, maxOutSize int) ([]byte, []byte) {
	if winLen <= 0 || winLen > streamEncRingSlots {
		return nil, nil
	}
	var srcSlots [streamEncRingSlots]*streamEncSlot
	var srcPtrs [streamEncRingSlots]*byte
	var c0 [streamEncRingSlots]byte
	var c1 [streamEncRingSlots]byte
	nSrc := 0
	maxLen := 0
	id0 := enc.nextCauchyIDLocked()
	id1 := enc.nextCauchyIDLocked()
	for i := 0; i < winLen; i++ {
		seq := startSeq + uint32(i)
		slot := &enc.slots[seq&streamEncRingMask]
		if !slot.valid || slot.seq != seq || slot.length == 0 {
			continue
		}
		if slot.length > maxLen {
			maxLen = slot.length
		}
		srcSlots[nSrc] = slot
		srcPtrs[nSrc] = &slot.buf[0]
		c0[nSrc] = streamCoeff(id0, seq)
		c1[nSrc] = streamCoeff(id1, seq)
		nSrc++
	}
	hdrEnd := enc.headerOffset + streamRepairHeaderSize
	if maxLen < 2 || hdrEnd+maxLen > maxOutSize || hdrEnd+maxLen > len(dst0) || hdrEnd+maxLen > len(dst1) {
		return nil, nil
	}
	maxLenPad := (maxLen + 63) &^ 63
	usePad := maxLenPad <= maxPacketSize && hdrEnd+maxLenPad <= len(dst0) && hdrEnd+maxLenPad <= len(dst1)
	effLen := maxLen
	if usePad {
		effLen = maxLenPad
	}
	for i := 0; i < nSrc; i++ {
		slot := srcSlots[i]
		if slot.zeroedTo < effLen {
			clear(slot.buf[slot.zeroedTo:effLen])
			slot.zeroedTo = effLen
		}
	}
	p0 := dst0[hdrEnd : hdrEnd+effLen]
	p1 := dst1[hdrEnd : hdrEnd+effLen]
	gfCauchy2Slice(p0, p1, srcPtrs[:nSrc], c0[:nSrc], c1[:nSrc], effLen)
	if flags == 0 {
		enc.cauchyRepairs.Add(2)
	}
	flagWord := uint16(flags)<<8 | typeStreamRepair
	hdr0 := dst0[enc.headerOffset:hdrEnd]
	binary.LittleEndian.PutUint32(hdr0[0:4], startSeq)
	binary.LittleEndian.PutUint16(hdr0[4:6], flagWord)
	hdr0[6] = byte(winLen)
	hdr0[7] = id0
	binary.LittleEndian.PutUint16(hdr0[8:10], uint16(maxLen))
	hdr1 := dst1[enc.headerOffset:hdrEnd]
	binary.LittleEndian.PutUint32(hdr1[0:4], startSeq)
	binary.LittleEndian.PutUint16(hdr1[4:6], flagWord)
	hdr1[6] = byte(winLen)
	hdr1[7] = id1
	binary.LittleEndian.PutUint16(hdr1[8:10], uint16(maxLen))
	return dst0[:hdrEnd+maxLen], dst1[:hdrEnd+maxLen]
}

func (enc *streamFECEncoder) emit4CauchyRangeLocked(dst0, dst1, dst2, dst3 []byte, flags uint8, startSeq uint32, winLen int, maxOutSize int) ([]byte, []byte, []byte, []byte) {
	if winLen <= 0 || winLen > streamEncRingSlots {
		return nil, nil, nil, nil
	}
	var srcSlots [streamEncRingSlots]*streamEncSlot
	var srcPtrs [streamEncRingSlots]*byte
	var c0, c1, c2, c3 [streamEncRingSlots]byte
	nSrc := 0
	maxLen := 0
	id0 := enc.nextCauchyIDLocked()
	id1 := enc.nextCauchyIDLocked()
	id2 := enc.nextCauchyIDLocked()
	id3 := enc.nextCauchyIDLocked()
	for i := 0; i < winLen; i++ {
		seq := startSeq + uint32(i)
		slot := &enc.slots[seq&streamEncRingMask]
		if !slot.valid || slot.seq != seq || slot.length == 0 {
			continue
		}
		if slot.length > maxLen {
			maxLen = slot.length
		}
		srcSlots[nSrc] = slot
		srcPtrs[nSrc] = &slot.buf[0]
		c0[nSrc] = streamCoeff(id0, seq)
		c1[nSrc] = streamCoeff(id1, seq)
		c2[nSrc] = streamCoeff(id2, seq)
		c3[nSrc] = streamCoeff(id3, seq)
		nSrc++
	}
	hdrEnd := enc.headerOffset + streamRepairHeaderSize
	if maxLen < 2 || hdrEnd+maxLen > maxOutSize ||
		hdrEnd+maxLen > len(dst0) || hdrEnd+maxLen > len(dst1) ||
		hdrEnd+maxLen > len(dst2) || hdrEnd+maxLen > len(dst3) {
		return nil, nil, nil, nil
	}
	maxLenPad := (maxLen + 31) &^ 31
	usePad := maxLenPad <= maxPacketSize &&
		hdrEnd+maxLenPad <= len(dst0) && hdrEnd+maxLenPad <= len(dst1) &&
		hdrEnd+maxLenPad <= len(dst2) && hdrEnd+maxLenPad <= len(dst3)
	effLen := maxLen
	if usePad {
		effLen = maxLenPad
	}
	for i := 0; i < nSrc; i++ {
		slot := srcSlots[i]
		if slot.zeroedTo < effLen {
			clear(slot.buf[slot.zeroedTo:effLen])
			slot.zeroedTo = effLen
		}
	}
	gfCauchy4Slice(
		dst0[hdrEnd:hdrEnd+effLen], dst1[hdrEnd:hdrEnd+effLen],
		dst2[hdrEnd:hdrEnd+effLen], dst3[hdrEnd:hdrEnd+effLen],
		srcPtrs[:nSrc], c0[:nSrc], c1[:nSrc], c2[:nSrc], c3[:nSrc], effLen,
	)
	if flags == 0 {
		enc.cauchyRepairs.Add(4)
	}
	flagWord := uint16(flags)<<8 | typeStreamRepair
	writeHdr := func(dst []byte, id uint8) []byte {
		hdr := dst[enc.headerOffset:hdrEnd]
		binary.LittleEndian.PutUint32(hdr[0:4], startSeq)
		binary.LittleEndian.PutUint16(hdr[4:6], flagWord)
		hdr[6] = byte(winLen)
		hdr[7] = id
		binary.LittleEndian.PutUint16(hdr[8:10], uint16(maxLen))
		return dst[:hdrEnd+maxLen]
	}
	return writeHdr(dst0, id0), writeHdr(dst1, id1), writeHdr(dst2, id2), writeHdr(dst3, id3)
}

func (enc *streamFECEncoder) flushTail(maxOutSize int) [][]byte {
	pct := int(enc.fecPct.Load())
	if pct <= 0 {
		return nil
	}
	enc.mu.Lock()
	defer enc.mu.Unlock()
	if enc.winLen <= 0 || (enc.tailSealed && enc.deferredRepairLen == 0) {
		return nil
	}
	if enc.tailSealed {
		n := enc.deferredRepairLen
		enc.deferredRepairLen = 0
		if n > 0 && n <= maxOutSize && n <= len(enc.outBufs[0]) {
			copy(enc.outBufs[0][:n], enc.deferredRepair[:n])
			return enc.lastOutSlice(1)
		}
		return nil
	}
	m := enc.unprotected
	already := enc.inlineTailSent
	enc.inlineTailSent = 0
	if m <= 0 {
		// Last packet just emitted one proactive repair, leaving the burst tail
		// without subsequent sliding coverage. Top up to target confidence.
		already++
		m = enc.winLen
		if m > 4 {
			m = 4
		}
	}
	want := enc.tailParityTargetLocked(m)
	nTail := want - already
	enc.tailSealed = true
	enc.seqAtSeal = enc.nextSeq
	enc.unprotected = 0
	enc.repairCredit = 0
	deferredLen := enc.deferredRepairLen
	enc.deferredRepairLen = 0
	if nTail <= 0 {
		return nil
	}
	maxWin := enc.maxWindowForPct(pct)
	enc.pruneWindowLocked(maxWin, false)
	if enc.winLen <= 0 {
		return nil
	}
	nOut := 0
	if deferredLen > 0 && deferredLen <= maxOutSize && deferredLen <= len(enc.outBufs[0]) {
		copy(enc.outBufs[0][:deferredLen], enc.deferredRepair[:deferredLen])
		nOut = 1
	}
	for nOut < nTail && nOut < streamMaxOutBufs {
		canXOR := !enc.hasLastXOR || _itimediff(enc.lastXOREnd, enc.winStart) < 0
		if nTail-nOut >= 4 && nOut+3 < streamMaxOutBufs && !canXOR {
			r0, r1, r2, r3 := enc.emit4CauchyRangeLocked(
				enc.outBufs[nOut][:], enc.outBufs[nOut+1][:], enc.outBufs[nOut+2][:], enc.outBufs[nOut+3][:],
				0, enc.winStart, enc.winLen, maxOutSize,
			)
			if r0 != nil && r1 != nil && r2 != nil && r3 != nil {
				nOut += 4
				enc.tailRepairs.Add(4)
				continue
			}
		}
		if nTail-nOut >= 2 && nOut+1 < streamMaxOutBufs && !canXOR {
			r0, r1 := enc.emit2CauchyRangeLocked(enc.outBufs[nOut][:], enc.outBufs[nOut+1][:], 0, enc.winStart, enc.winLen, maxOutSize)
			if r0 != nil && r1 != nil {
				nOut += 2
				enc.tailRepairs.Add(2)
				continue
			}
		}
		if rep := enc.emitRepairLocked(enc.outBufs[nOut][:], 0, maxOutSize); rep != nil {
			nOut++
			enc.tailRepairs.Add(1)
		} else {
			break
		}
	}
	if nOut == 0 {
		return nil
	}
	return enc.lastOutSlice(nOut)
}

// flushCrossBurstTail emits 1 fresh linearly independent Cauchy repair packet
// over the sealed tail window if no new source packet was sent since flushTail.
// This bridges short correlated burst drops (~10-20ms) without waiting for KCP RTO.
func (enc *streamFECEncoder) flushCrossBurstTail(maxOutSize int) []byte {
	if enc.fecPct.Load() <= 0 {
		return nil
	}
	enc.mu.Lock()
	defer enc.mu.Unlock()
	if !enc.tailSealed || enc.winLen <= 0 || enc.nextSeq != enc.seqAtSeal {
		return nil
	}
	rep := enc.emitCauchyRangeLocked(enc.outBufs[0][:], 0, enc.winStart, enc.winLen, maxOutSize)
	if rep == nil {
		return nil
	}
	enc.tailRepairs.Add(1)
	return enc.lastOutSlice(1)[0]
}

// takeHARQRepairs emits up to `missing` (capped at harqMaxPerNack) fresh
// Cauchy repair packets (0x01f8) directly from the live encoder window,
// returning newly pooled buffers owned by the caller.
func (enc *streamFECEncoder) takeHARQRepairs(targetSeq uint32, missing int, maxOutSize int) [][]byte {
	if missing <= 0 {
		return nil
	}
	if missing > harqMaxPerNack {
		missing = harqMaxPerNack
	}
	enc.mu.Lock()
	defer enc.mu.Unlock()
	if enc.harqLen <= 0 {
		return nil
	}
	harqEnd := enc.harqStart + uint32(enc.harqLen-1)
	if _itimediff(targetSeq, enc.harqStart) < 0 || _itimediff(targetSeq, harqEnd) > 0 {
		return nil
	}
	var hStart uint32
	var hLen int
	if enc.winLen > 0 && _itimediff(targetSeq, enc.winStart) >= 0 && _itimediff(targetSeq, enc.winStart+uint32(enc.winLen-1)) <= 0 {
		hStart = enc.winStart
		hLen = enc.winLen
	} else {
		maxWin := paramsForStreamFECProfile(enc.effectiveProfile()).maxWindow
		avail := int(_itimediff(harqEnd, targetSeq)) + 1
		hStart = targetSeq
		hLen = avail
		if hLen > maxWin {
			hLen = maxWin
		}
	}
	out := make([][]byte, 0, missing)
	for i := 0; i < missing; {
		if i+3 < missing {
			b0 := defaultBufferPool.Get()
			b1 := defaultBufferPool.Get()
			b2 := defaultBufferPool.Get()
			b3 := defaultBufferPool.Get()
			r0, r1, r2, r3 := enc.emit4CauchyRangeLocked(b0, b1, b2, b3, streamRepairFlagHARQ, hStart, hLen, maxOutSize)
			if r0 != nil && r1 != nil && r2 != nil && r3 != nil {
				enc.harqRepairs.Add(4)
				out = append(out, r0, r1, r2, r3)
				i += 4
				continue
			}
			defaultBufferPool.Put(b0)
			defaultBufferPool.Put(b1)
			defaultBufferPool.Put(b2)
			defaultBufferPool.Put(b3)
			break
		}
		if i+1 < missing {
			buf0 := defaultBufferPool.Get()
			buf1 := defaultBufferPool.Get()
			r0, r1 := enc.emit2CauchyRangeLocked(buf0, buf1, streamRepairFlagHARQ, hStart, hLen, maxOutSize)
			if r0 != nil && r1 != nil {
				enc.harqRepairs.Add(2)
				out = append(out, r0, r1)
				i += 2
				continue
			}
			defaultBufferPool.Put(buf0)
			defaultBufferPool.Put(buf1)
			break
		}
		buf := defaultBufferPool.Get()
		rep := enc.emitCauchyRangeLocked(buf, streamRepairFlagHARQ, hStart, hLen, maxOutSize)
		if rep == nil {
			defaultBufferPool.Put(buf)
			break
		}
		enc.harqRepairs.Add(1)
		out = append(out, rep)
		i++
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func (enc *streamFECEncoder) activeWindow() int {
	enc.mu.Lock()
	w := enc.winLen
	enc.mu.Unlock()
	return w
}

// -----------------------------------------------------------------------
// Sliding-window Extended Cauchy incremental RREF decoder
// -----------------------------------------------------------------------

type streamDecSlot struct {
	present bool
	seq     uint32
	length  int
	buf     [maxPacketSize]byte // flat inline ring: zero sync.Pool ops on RX hot path
}

type streamEq struct {
	coeffs [streamDecRingSlots]byte
	seqs   [streamDecRingSlots]uint32
	mask   uint64
	nnz    int
	maxLen int
	data   [maxPacketSize]byte
}

func (eq *streamEq) reset() {
	w := eq.mask
	for w != 0 {
		bit := bits.TrailingZeros64(w)
		eq.coeffs[bit] = 0
		w &= w - 1
	}
	eq.mask = 0
	eq.nnz = 0
	eq.maxLen = 0
}

func (eq *streamEq) hasSlot(slot int) bool {
	return eq.mask&(uint64(1)<<uint(slot)) != 0
}

func (eq *streamEq) setTerm(slot int, seq uint32, c byte) {
	if c == 0 {
		eq.clearTerm(slot)
		return
	}
	bit := uint64(1) << uint(slot)
	if eq.mask&bit == 0 {
		eq.mask |= bit
		eq.nnz++
	}
	eq.coeffs[slot] = c
	eq.seqs[slot] = seq
}

func (eq *streamEq) clearTerm(slot int) {
	bit := uint64(1) << uint(slot)
	if eq.mask&bit != 0 {
		eq.mask &^= bit
		eq.coeffs[slot] = 0
		eq.nnz--
	}
}

func (eq *streamEq) firstSlot() int {
	if eq.mask == 0 {
		return -1
	}
	return bits.TrailingZeros64(eq.mask)
}

func (eq *streamEq) minSeq() (uint32, bool) {
	found := false
	var minS uint32
	w := eq.mask
	for w != 0 {
		bit := bits.TrailingZeros64(w)
		s := eq.seqs[bit]
		if !found || _itimediff(s, minS) < 0 {
			minS = s
			found = true
		}
		w &= w - 1
	}
	return minS, found
}

// eliminateKnown subtracts c * knownData for the term at `slot`.
func (eq *streamEq) eliminateKnown(slot int, known []byte) {
	c := eq.coeffs[slot]
	if c == 0 {
		return
	}
	klen := len(known)
	if klen > eq.maxLen {
		clear(eq.data[eq.maxLen:klen])
		eq.maxLen = klen
	}
	if klen > 0 {
		gfMulAddSlice(eq.data[:klen], known, c)
	}
	eq.clearTerm(slot)
}

// addScaled computes eq ^= f * src (both coefficients and payload bytes).
// Caller guarantees src has consistent seqs on any overlapping slot.
func (eq *streamEq) addScaled(src *streamEq, f byte) {
	if f == 0 || src.nnz == 0 {
		return
	}
	if src.maxLen > eq.maxLen {
		clear(eq.data[eq.maxLen:src.maxLen])
		eq.maxLen = src.maxLen
	}
	if src.maxLen > 0 {
		gfMulAddSlice(eq.data[:src.maxLen], src.data[:src.maxLen], f)
	}
	w := src.mask
	for w != 0 {
		idx := bits.TrailingZeros64(w)
		var delta byte
		if f == 1 {
			delta = src.coeffs[idx]
		} else {
			delta = gfMul(f, src.coeffs[idx])
		}
		if delta != 0 {
			nc := eq.coeffs[idx] ^ delta
			if nc == 0 {
				eq.clearTerm(idx)
			} else {
				eq.setTerm(idx, src.seqs[idx], nc)
			}
		}
		w &= w - 1
	}
}

type streamHarqNackReq struct {
	targetSeq uint32
	missing   uint16
}

type streamFECDecoder struct {
	ring      [streamDecRingSlots]streamDecSlot
	pivots    [streamDecRingSlots]*streamEq
	pivotMask uint64
	activeEqs int
	freeEqs   []*streamEq

	hasNewest       bool
	firstSeq        uint32
	newestSeq       uint32
	profileOverride atomic.Uint32
	harqWaitMs      atomic.Uint32

	// HARQ gap tracking
	gapValid      bool
	gapTargetSeq  uint32
	gapFirstMs    uint32
	harqRequested uint8
	harqLastMs    uint32

	// Counters
	recoveredPkts  atomic.Uint64
	skippedOverCap atomic.Uint64
}

func newStreamFECDecoder() *streamFECDecoder {
	return &streamFECDecoder{
		freeEqs: make([]*streamEq, 0, 8),
	}
}

func (dec *streamFECDecoder) SetProfile(p StreamFECProfile) {
	dec.profileOverride.Store(uint32(p))
}

func (dec *streamFECDecoder) SetHARQWaitMs(ms uint32) {
	if ms == 0 {
		dec.harqWaitMs.Store(0)
		return
	}
	if ms < harqTailWaitMs {
		ms = harqTailWaitMs
	} else if ms > 80 {
		ms = 80
	}
	dec.harqWaitMs.Store(ms)
}

func (dec *streamFECDecoder) effectiveParams() streamFECProfileParams {
	p := StreamFECProfile(dec.profileOverride.Load())
	return paramsForStreamFECProfile(p)
}

func (dec *streamFECDecoder) allocEq() *streamEq {
	if n := len(dec.freeEqs); n > 0 {
		eq := dec.freeEqs[n-1]
		dec.freeEqs[n-1] = nil
		dec.freeEqs = dec.freeEqs[:n-1]
		eq.reset()
		return eq
	}
	return new(streamEq)
}

func (dec *streamFECDecoder) freeEq(eq *streamEq) {
	eq.reset()
	if len(dec.freeEqs) < 36 {
		dec.freeEqs = append(dec.freeEqs, eq)
	}
}

func (dec *streamFECDecoder) removePivot(p int) *streamEq {
	eq := dec.pivots[p]
	if eq == nil {
		return nil
	}
	dec.pivots[p] = nil
	dec.pivotMask &^= uint64(1) << uint(p)
	dec.activeEqs--
	return eq
}

func (dec *streamFECDecoder) storePivot(p int, eq *streamEq) {
	dec.pivots[p] = eq
	dec.pivotMask |= uint64(1) << uint(p)
	dec.activeEqs++
}

func (dec *streamFECDecoder) clear() {
	for i := range dec.ring {
		dec.ring[i].present = false
		dec.ring[i].length = 0
	}
	w := dec.pivotMask
	for w != 0 {
		idx := bits.TrailingZeros64(w)
		if eq := dec.pivots[idx]; eq != nil {
			dec.freeEq(eq)
			dec.pivots[idx] = nil
		}
		w &= w - 1
	}
	dec.pivotMask = 0
	dec.activeEqs = 0
	dec.hasNewest = false
	dec.gapValid = false
	dec.harqRequested = 0
}

func (dec *streamFECDecoder) retireSeqFromPivots(slot int, oldSeq uint32) {
	if dec.activeEqs == 0 {
		return
	}
	var toDrop [streamDecRingSlots]int
	nDrop := 0
	w := dec.pivotMask
	for w != 0 {
		p := bits.TrailingZeros64(w)
		eq := dec.pivots[p]
		if eq != nil && eq.hasSlot(slot) && eq.seqs[slot] == oldSeq {
			toDrop[nDrop] = p
			nDrop++
		}
		w &= w - 1
	}
	for i := 0; i < nDrop; i++ {
		if eq := dec.removePivot(toDrop[i]); eq != nil {
			dec.freeEq(eq)
		}
	}
}

func (dec *streamFECDecoder) advanceNewest(seq uint32) {
	if !dec.hasNewest {
		dec.hasNewest = true
		dec.firstSeq = seq
		dec.newestSeq = seq
		return
	}
	diff := _itimediff(seq, dec.newestSeq)
	if diff <= 0 {
		return
	}
	if diff > 256 {
		dec.clear()
		dec.hasNewest = true
		dec.firstSeq = seq
		dec.newestSeq = seq
		return
	}
	// Evict every sequence strictly older than seq - (streamDecRingSlots - 1).
	for i := int32(0); i < diff; i++ {
		evSeq := (dec.newestSeq + uint32(i+1)) - uint32(streamDecRingSlots)
		slot := int(evSeq & streamDecRingMask)
		if dec.ring[slot].present && dec.ring[slot].seq == evSeq {
			dec.ring[slot].present = false
			dec.ring[slot].length = 0
		}
		dec.retireSeqFromPivots(slot, evSeq)
	}
	dec.newestSeq = seq
	if _itimediff(dec.newestSeq, dec.firstSeq) >= streamDecRingSlots {
		dec.firstSeq = dec.newestSeq - uint32(streamDecRingSlots-1)
	}
}

func (dec *streamFECDecoder) evictOldestPivot() {
	if dec.activeEqs == 0 {
		return
	}
	bestP := -1
	var bestSeq uint32
	w := dec.pivotMask
	for w != 0 {
		p := bits.TrailingZeros64(w)
		if eq := dec.pivots[p]; eq != nil {
			if ms, ok := eq.minSeq(); ok {
				if bestP < 0 || _itimediff(ms, bestSeq) < 0 {
					bestP = p
					bestSeq = ms
				}
			}
		}
		w &= w - 1
	}
	if bestP >= 0 {
		if eq := dec.removePivot(bestP); eq != nil {
			dec.freeEq(eq)
		}
	}
}

func (dec *streamFECDecoder) hasKnown(seq uint32) ([]byte, bool) {
	slot := &dec.ring[seq&streamDecRingMask]
	if slot.present && slot.seq == seq {
		return slot.buf[:slot.length], true
	}
	return nil, false
}

func (dec *streamFECDecoder) storeKnown(seq uint32, payload []byte) {
	slotIdx := int(seq & streamDecRingMask)
	slot := &dec.ring[slotIdx]
	if slot.present && slot.seq == seq {
		return
	}
	n := len(payload)
	if n > maxPacketSize {
		n = maxPacketSize
	}
	copy(slot.buf[:n], payload[:n])
	slot.present = true
	slot.seq = seq
	slot.length = n
}

// substituteKnown eliminates a newly known packet `seq` from all active pivots
// and queues any pivot that drops to nnz==1 for cascading recovery.
func (dec *streamFECDecoder) substituteKnown(seq uint32, known []byte, solvedQueue *[]*streamEq) {
	if dec.activeEqs == 0 {
		return
	}
	slot := int(seq & streamDecRingMask)
	var hit [streamDecRingSlots]int
	nHit := 0
	w := dec.pivotMask
	for w != 0 {
		p := bits.TrailingZeros64(w)
		eq := dec.pivots[p]
		if eq != nil && eq.hasSlot(slot) && eq.seqs[slot] == seq {
			hit[nHit] = p
			nHit++
		}
		w &= w - 1
	}
	for i := 0; i < nHit; i++ {
		p := hit[i]
		eq := dec.pivots[p]
		if eq == nil {
			continue
		}
		eq.eliminateKnown(slot, known)
		if eq.nnz == 0 {
			dec.removePivot(p)
			dec.freeEq(eq)
		} else if eq.nnz == 1 {
			dec.removePivot(p)
			*solvedQueue = append(*solvedQueue, eq)
		}
	}
}

func (dec *streamFECDecoder) finishSolved(solvedQueue []*streamEq, recovered [][]byte) [][]byte {
	for len(solvedQueue) > 0 {
		eq := solvedQueue[len(solvedQueue)-1]
		solvedQueue = solvedQueue[:len(solvedQueue)-1]
		if eq.nnz != 1 {
			dec.freeEq(eq)
			continue
		}
		slot := eq.firstSlot()
		if slot < 0 {
			dec.freeEq(eq)
			continue
		}
		seq := eq.seqs[slot]
		if dec.hasNewest && _itimediff(dec.newestSeq, seq) >= streamDecRingSlots {
			dec.freeEq(eq)
			continue
		}
		if _, exists := dec.hasKnown(seq); exists {
			dec.freeEq(eq)
			continue
		}
		c := eq.coeffs[slot]
		if c != 1 {
			gfMulSlice(eq.data[:eq.maxLen], eq.data[:eq.maxLen], gfInv[c])
		}
		if eq.maxLen < 2 {
			dec.freeEq(eq)
			continue
		}
		sz := int(binary.LittleEndian.Uint16(eq.data[0:2]))
		if sz < 2 || sz > eq.maxLen || sz > maxPacketSize {
			dec.freeEq(eq)
			continue
		}
		payload := eq.data[:sz]
		dec.storeKnown(seq, payload)

		// Return a distinct pooled buffer because caller recycles it to defaultBufferPool.
		out := defaultBufferPool.Get()[:sz]
		copy(out, payload)
		recovered = append(recovered, out)

		// Cascade using the stored ring copy before recycling eq.
		stored := dec.ring[seq&streamDecRingMask].buf[:sz]
		dec.freeEq(eq)
		dec.substituteKnown(seq, stored, &solvedQueue)
	}
	return recovered
}

func (dec *streamFECDecoder) integrateEquation(eq *streamEq, pp streamFECProfileParams) [][]byte {
	var solvedQueue []*streamEq
	var recovered [][]byte

	if eq.nnz == 0 {
		dec.freeEq(eq)
		DefaultSnmp.increaseFECFullShardSet()
		return nil
	}
	if eq.nnz == 1 {
		solvedQueue = append(solvedQueue, eq)
		recovered = dec.finishSolved(solvedQueue, recovered)
		if len(recovered) > 0 {
			dec.recoveredPkts.Add(uint64(len(recovered)))
			DefaultSnmp.addFECRecovered(len(recovered))
		}
		return recovered
	}

	// Reduce incoming equation against existing RREF pivots.
	w := dec.pivotMask
	for w != 0 {
		p := bits.TrailingZeros64(w)
		if eq.hasSlot(p) {
			piv := dec.pivots[p]
			if piv != nil && piv.seqs[p] == eq.seqs[p] {
				f := eq.coeffs[p]
				eq.addScaled(piv, f)
			}
		}
		w &= w - 1
	}

	if eq.nnz == 0 {
		dec.freeEq(eq)
		return nil
	}
	if eq.nnz == 1 {
		solvedQueue = append(solvedQueue, eq)
		recovered = dec.finishSolved(solvedQueue, recovered)
		if len(recovered) > 0 {
			dec.recoveredPkts.Add(uint64(len(recovered)))
			DefaultSnmp.addFECRecovered(len(recovered))
		}
		return recovered
	}

	if eq.nnz > pp.maxSolveUnknowns*2 || eq.nnz > pp.maxEqs {
		dec.freeEq(eq)
		dec.skippedOverCap.Add(1)
		return nil
	}

	// Ensure bounded pivot count on low-CPU profiles.
	for dec.activeEqs >= pp.maxEqs {
		dec.evictOldestPivot()
	}

	pNew := eq.firstSlot()
	if pNew < 0 {
		dec.freeEq(eq)
		return nil
	}
	// Normalize pivot coefficient to 1.
	if c := eq.coeffs[pNew]; c != 1 {
		inv := gfInv[c]
		if eq.maxLen > 0 {
			gfMulSlice(eq.data[:eq.maxLen], eq.data[:eq.maxLen], inv)
		}
		w := eq.mask
		for w != 0 {
			idx := bits.TrailingZeros64(w)
			eq.coeffs[idx] = gfMul(eq.coeffs[idx], inv)
			w &= w - 1
		}
	}
	// Sanity: slot pNew must not already be occupied after reduction.
	if dec.pivots[pNew] != nil {
		dec.freeEq(eq)
		return nil
	}
	dec.storePivot(pNew, eq)

	// Back-substitute eq into all existing pivots containing pNew.
	var affected [streamDecRingSlots]int
	nAff := 0
	w = dec.pivotMask
	for w != 0 {
		q := bits.TrailingZeros64(w)
		if q == pNew {
			w &= w - 1
			continue
		}
		peq := dec.pivots[q]
		if peq != nil && peq.hasSlot(pNew) && peq.seqs[pNew] == eq.seqs[pNew] {
			affected[nAff] = q
			nAff++
		}
		w &= w - 1
	}
	for i := 0; i < nAff; i++ {
		q := affected[i]
		peq := dec.pivots[q]
		if peq == nil {
			continue
		}
		peq.addScaled(eq, peq.coeffs[pNew])
		if peq.nnz == 0 {
			dec.removePivot(q)
			dec.freeEq(peq)
		} else if peq.nnz == 1 {
			dec.removePivot(q)
			solvedQueue = append(solvedQueue, peq)
		}
	}

	if len(solvedQueue) > 0 {
		recovered = dec.finishSolved(solvedQueue, recovered)
		if len(recovered) > 0 {
			dec.recoveredPkts.Add(uint64(len(recovered)))
			DefaultSnmp.addFECRecovered(len(recovered))
		}
	}
	return recovered
}

func (dec *streamFECDecoder) decode(in fecPacket) [][]byte {
	if len(in) > maxPacketSize || len(in) < fecHeaderSize {
		return nil
	}
	f := in.flag()
	if f == typeStreamData {
		if len(in) < fecHeaderSize+2 {
			return nil
		}
		seq := in.seqid()
		if dec.hasNewest && _itimediff(dec.newestSeq, seq) >= streamDecRingSlots {
			return nil
		}
		dec.advanceNewest(seq)
		if _itimediff(seq, dec.firstSeq) < 0 {
			dec.firstSeq = seq
		}
		if _, dup := dec.hasKnown(seq); dup {
			return nil
		}
		payload := in[fecHeaderSize:]
		dec.storeKnown(seq, payload)
		if dec.activeEqs == 0 {
			return nil
		}
		var solvedQueue []*streamEq
		slot := &dec.ring[seq&streamDecRingMask]
		dec.substituteKnown(seq, slot.buf[:slot.length], &solvedQueue)
		if len(solvedQueue) == 0 {
			return nil
		}
		rec := dec.finishSolved(solvedQueue, nil)
		if len(rec) > 0 {
			dec.recoveredPkts.Add(uint64(len(rec)))
			DefaultSnmp.addFECRecovered(len(rec))
		}
		return rec
	}
	if f != typeStreamRepair {
		return nil
	}
	if len(in) < streamRepairHeaderSize+2 {
		return nil
	}
	baseSeq := binary.LittleEndian.Uint32(in[0:4])
	winLen := int(in[6])
	repairID := in[7]
	maxLen := int(binary.LittleEndian.Uint16(in[8:10]))
	if winLen <= 0 || winLen > streamDecRingSlots || repairID > streamMaxCauchyID || maxLen < 2 || maxLen > maxPacketSize || streamRepairHeaderSize+maxLen > len(in) {
		return nil
	}
	DefaultSnmp.increaseFECParityShards()

	endSeq := baseSeq + uint32(winLen-1)
	if dec.hasNewest && _itimediff(dec.newestSeq, baseSeq) >= streamDecRingSlots {
		return nil
	}
	dec.advanceNewest(endSeq)
	if _itimediff(baseSeq, dec.firstSeq) < 0 && _itimediff(dec.newestSeq, baseSeq) < streamDecRingSlots {
		dec.firstSeq = baseSeq
	}
	if dec.hasNewest && _itimediff(dec.newestSeq, baseSeq) >= streamDecRingSlots {
		return nil
	}

	pp := dec.effectiveParams()

	// Fast metadata pre-scan: avoid allocEq, payload copy, and GF/XOR math
	// when the repair window already has 0 missing packets (common on live links)
	// or exceeds maxSolveUnknowns.
	missingCnt := 0
	for i := 0; i < winLen; i++ {
		seq := baseSeq + uint32(i)
		if _, ok := dec.hasKnown(seq); !ok {
			missingCnt++
			if missingCnt > pp.maxSolveUnknowns {
				dec.skippedOverCap.Add(1)
				return nil
			}
		}
	}
	if missingCnt == 0 {
		DefaultSnmp.increaseFECFullShardSet()
		return nil
	}

	eq := dec.allocEq()
	eq.maxLen = maxLen
	copy(eq.data[:maxLen], in[streamRepairHeaderSize:streamRepairHeaderSize+maxLen])

	unknowns := 0
	havePending := false
	var pendingKnown []byte
	var pendingC byte
	for i := 0; i < winLen; i++ {
		seq := baseSeq + uint32(i)
		c := streamCoeff(repairID, seq)
		if known, ok := dec.hasKnown(seq); ok {
			klen := len(known)
			if klen > maxLen {
				klen = maxLen
			}
			if klen > 0 {
				if repairID == 0 {
					subtle.XORBytes(eq.data[:klen], eq.data[:klen], known[:klen])
				} else if !havePending {
					pendingKnown = known[:klen]
					pendingC = c
					havePending = true
				} else {
					cur := known[:klen]
					nCommon := len(pendingKnown)
					if len(cur) < nCommon {
						nCommon = len(cur)
					}
					gfMulAdd2Slice(eq.data[:nCommon], pendingKnown[:nCommon], cur[:nCommon], pendingC, c)
					if len(pendingKnown) > nCommon {
						gfMulAddSlice(eq.data[nCommon:len(pendingKnown)], pendingKnown[nCommon:], pendingC)
					} else if len(cur) > nCommon {
						gfMulAddSlice(eq.data[nCommon:len(cur)], cur[nCommon:], c)
					}
					havePending = false
				}
			}
		} else {
			unknowns++
			if unknowns > pp.maxSolveUnknowns {
				dec.freeEq(eq)
				dec.skippedOverCap.Add(1)
				return nil
			}
			eq.setTerm(int(seq&streamDecRingMask), seq, c)
		}
	}
	if havePending {
		gfMulAddSlice(eq.data[:len(pendingKnown)], pendingKnown, pendingC)
	}

	return dec.integrateEquation(eq, pp)
}

// collectHARQNacks detects the earliest missing sequence number strictly behind
// newestSeq that has persisted >= harqTailWaitMs and emits a StreamFEC HARQ NACK.
func (dec *streamFECDecoder) collectHARQNacks(nowMs uint32, srttMs uint32, out []streamHarqNackReq) []streamHarqNackReq {
	if dec == nil || !dec.hasNewest {
		return out
	}
	// Find the earliest missing seq within the recent window (up to 48 packets back,
	// never earlier than dec.firstSeq to avoid spurious wraparound gaps at startup).
	span := int(_itimediff(dec.newestSeq, dec.firstSeq))
	if span <= 0 {
		dec.gapValid = false
		dec.harqRequested = 0
		return out
	}
	lookback := 48
	if span < lookback {
		lookback = span
	}
	foundGap := false
	var firstMissing uint32
	missingCount := 0
	for i := lookback; i >= 1; i-- {
		s := dec.newestSeq - uint32(i)
		if _, ok := dec.hasKnown(s); !ok {
			if !foundGap {
				firstMissing = s
				foundGap = true
			}
			missingCount++
		}
	}
	if !foundGap {
		dec.gapValid = false
		dec.harqRequested = 0
		return out
	}
	if !dec.gapValid || dec.gapTargetSeq != firstMissing {
		dec.gapValid = true
		dec.gapTargetSeq = firstMissing
		dec.gapFirstMs = nowMs
		dec.harqRequested = 0
		return out
	}
	waitMs := int32(dec.harqWaitMs.Load())
	if waitMs < harqTailWaitMs {
		waitMs = harqTailWaitMs
	}
	if _itimediff(nowMs, dec.gapFirstMs) < waitMs {
		return out
	}
	if dec.harqRequested >= harqMaxRounds {
		return out
	}
	cooldown := int32(srttMs)
	if cooldown < harqMinCooldown {
		cooldown = harqMinCooldown
	}
	if dec.harqRequested > 0 && _itimediff(nowMs, dec.harqLastMs) < cooldown {
		return out
	}
	if missingCount > harqMaxPerNack {
		missingCount = harqMaxPerNack
	}
	dec.harqRequested++
	dec.harqLastMs = nowMs
	return append(out, streamHarqNackReq{
		targetSeq: firstMissing,
		missing:   uint16(missingCount),
	})
}

func (dec *streamFECDecoder) hasPendingGap() bool {
	return dec != nil && dec.gapValid && dec.harqRequested < harqMaxRounds
}
