package crypto

import (
	"encoding/binary"
	"math"

	"kot/internal/packet"
)

// sealTLSHeaderSegmentLocked seals an enveloped payload into a TLS 1.3 Application Data
// record starting at dst[0] with the given declaredLen in the 5-byte TLS record header.
// When deferHP is false, it also applies single-block AES header protection immediately.
func (s *SessionCipher) sealTLSHeaderSegmentLocked(dst, env []byte, declaredLen int, deferHP bool) (counter uint64, needed int) {
	segLen := 8 + len(env) + packet.AEADTagLen
	needed = packet.TLSRecordHeaderLen + segLen

	s.txCounter++
	counter = s.txCounter

	dst[0] = TLSRecordAppData
	dst[1] = 0x03
	dst[2] = 0x03
	binary.BigEndian.PutUint16(dst[3:5], uint16(declaredLen))

	// AAD = 5B TLS record header || 8B unmasked counter.
	copy(s.txAAD[0:5], dst[0:5])
	binary.BigEndian.PutUint64(s.txAAD[5:13], counter)

	fillNonce(&s.txNonce, &s.txIV, counter)
	s.txAEAD.Seal(dst[13:13], s.txNonce[:], env, s.txAAD[:])

	if !deferHP {
		s.txHP.Encrypt(s.txMask[:], dst[needed-packet.AEADTagLen:needed])
		binary.LittleEndian.PutUint64(dst[5:13], binary.LittleEndian.Uint64(s.txAAD[5:13])^binary.LittleEndian.Uint64(s.txMask[0:8]))
	}
	return counter, needed
}

// sealTLSContSegmentLocked seals a continuation segment of a virtual multi-segment
// TLS 1.3 record (no 5-byte prefix) starting at dst[0].
func (s *SessionCipher) sealTLSContSegmentLocked(dst, env []byte, segLen int, deferHP bool) (counter uint64) {
	s.txCounter++
	counter = s.txCounter

	s.txAAD[0] = 0
	s.txAAD[1] = 0
	s.txAAD[2] = 0
	binary.BigEndian.PutUint16(s.txAAD[3:5], uint16(segLen))
	binary.BigEndian.PutUint64(s.txAAD[5:13], counter)

	fillNonce(&s.txNonce, &s.txIV, counter)
	s.txAEAD.Seal(dst[8:8], s.txNonce[:], env, s.txAAD[:])

	if !deferHP {
		s.txHP.Encrypt(s.txMask[:], dst[segLen-packet.AEADTagLen:segLen])
		binary.LittleEndian.PutUint64(dst[0:8], binary.LittleEndian.Uint64(s.txAAD[5:13])^binary.LittleEndian.Uint64(s.txMask[0:8]))
	}
	return counter
}

func (s *SessionCipher) sealTLSTypedInto(dst []byte, frameKind byte, plaintext []byte) (int, error) {
	s.txMu.Lock()
	if s.txCounter == math.MaxUint64 {
		s.txMu.Unlock()
		return 0, ErrCounterExhausted
	}
	var pt []byte
	var ok bool
	if frameKind == FrameKindDatagram || frameKind == FrameKindDatagramFEC {
		// Keep datagrams lean (no extra bulk padding that could trip size cliffs).
		pt, ok = s.wrapV2KindWithPadLocked(frameKind, plaintext, 0)
	} else {
		pt, ok = s.wrapV2KindLocked(frameKind, plaintext)
	}
	if !ok {
		s.txMu.Unlock()
		return 0, ErrDstTooSmall
	}
	segLen := 8 + len(pt) + packet.AEADTagLen
	needed := packet.TLSRecordHeaderLen + segLen
	if len(dst) < needed || segLen > 0xFFFF {
		s.txMu.Unlock()
		return 0, ErrDstTooSmall
	}
	// Exact standalone TLS 1.3 Application Data record header so single-packet
	// TX never leaves an unterminated virtual record on the TCP byte stream.
	_, n := s.sealTLSHeaderSegmentLocked(dst, pt, segLen, false)
	s.txMu.Unlock()
	return n, nil
}

// SealV2KeepaliveInto emits a standalone variable-length (46..110B wire)
// encrypted v2 keepalive Ping or Pong TLS 1.3 Application Data record.
func (s *SessionCipher) SealV2KeepaliveInto(dst []byte, isPong bool) (int, error) {
	if !s.tlsMode {
		return 0, ErrInvalidDataFrame
	}
	s.txMu.Lock()
	if s.txCounter == math.MaxUint64 {
		s.txMu.Unlock()
		return 0, ErrCounterExhausted
	}
	padLen := 16 + int(s.nextPadRandLocked()%65) // 16..80B -> env 17..81B -> wire 46..110B
	envLen := 1 + padLen
	segLen := 8 + envLen + packet.AEADTagLen
	needed := packet.TLSRecordHeaderLen + segLen
	if len(dst) < needed {
		s.txMu.Unlock()
		return 0, ErrDstTooSmall
	}
	if isPong {
		s.txScratch[0] = v2EnvKeepalivePong
	} else {
		s.txScratch[0] = v2EnvKeepalivePing
	}
	clear(s.txScratch[1:envLen])

	_, n := s.sealTLSHeaderSegmentLocked(dst, s.txScratch[:envLen], segLen, false)
	s.txMu.Unlock()
	return n, nil
}

// planTLSBatchRunLocked looks ahead from plaintexts[i] for a contiguous run of bulk
// (>=1000B) payloads whose lengths stay within v2EnvMaxPad of each other so they can
// coalesce into a single virtual multi-segment TLS 1.3 record (~2.8..15.8KB).
func (s *SessionCipher) planTLSBatchRunLocked(plaintexts [][]byte, dst0Len, i int) (run, targetPlainLen int) {
	origLen := len(plaintexts[i])
	if origLen < 1000 {
		return 1, origLen
	}
	k := len(plaintexts)
	minL, maxL := origLen, origLen
	nextCounter := s.txCounter + 1
	maxRun := 7 + int(((nextCounter*2654435761)>>28)%5) // 7..11 segments (~10..15.8KB)
	run = 1
	for i+run < k && run < maxRun {
		nl := len(plaintexts[i+run])
		if nl < 1000 {
			break
		}
		nMin, nMax := minL, maxL
		if nl < nMin {
			nMin = nl
		}
		if nl > nMax {
			nMax = nl
		}
		if nMax-nMin > v2EnvMaxPad {
			break
		}
		candSegLen := 8 + 1 + nMax + packet.AEADTagLen
		if (run+1)*candSegLen > 16000 || packet.TLSRecordHeaderLen+candSegLen > dst0Len {
			break
		}
		minL, maxL = nMin, nMax
		run++
	}
	if run < 2 {
		return 1, origLen
	}
	targetPlainLen = maxL
	// Gently diversify virtual record segment sizes when below conservative
	// IPv6-safe ceiling (1368B plaintext -> 1398B wire <= 1440B MSS) to avoid
	// rigid single-value record-length spikes while keeping overhead <1%.
	slack := v2EnvMaxPad - (maxL - minL)
	const safeJitterFloor = 1300
	const safeJitterCeiling = 1368
	if slack > 0 && targetPlainLen >= safeJitterFloor && targetPlainLen < safeJitterCeiling {
		extraMax := safeJitterCeiling - targetPlainLen
		if extraMax > slack {
			extraMax = slack
		}
		if extraMax > 16 {
			extraMax = 16
		}
		extra := int(s.nextPadRandLocked() % uint64(extraMax+1))
		candSegLen := 8 + 1 + targetPlainLen + extra + packet.AEADTagLen
		if run*candSegLen <= 16000 && packet.TLSRecordHeaderLen+candSegLen <= dst0Len {
			targetPlainLen += extra
		}
	}
	return run, targetPlainLen
}

// applyVAESHeaderProtectionLocked runs batched 256-bit VAES header protection
// across up to 64 sealed TLS segments in chunks of 8 blocks.
func (s *SessionCipher) applyVAESHeaderProtectionLocked(dsts [][]byte, outLens []int, hdrOffs *[64]int, counters *[64]uint64, k int) {
	for base := 0; base < k; base += 8 {
		n := k - base
		if n > 8 {
			n = 8
		}
		for j := 0; j < n; j++ {
			idx := base + j
			wl := outLens[idx]
			copy(s.txHPIn[j*16:j*16+16], dsts[idx][wl-packet.AEADTagLen:wl])
		}
		s.txHPMulti.EncryptBlocks(s.txHPOut[:n*16], s.txHPIn[:n*16], n)
		for j := 0; j < n; j++ {
			idx := base + j
			off := hdrOffs[idx]
			var cb [8]byte
			binary.BigEndian.PutUint64(cb[:], counters[idx])
			binary.LittleEndian.PutUint64(dsts[idx][off:off+8], binary.LittleEndian.Uint64(cb[:])^binary.LittleEndian.Uint64(s.txHPOut[j*16:j*16+8]))
		}
	}
}

// SealBatchInto encrypts len(plaintexts) payloads into dsts[i] under a single txMu lock,
// writing each resulting wire length into outLens[i].
func (s *SessionCipher) SealBatchInto(dsts [][]byte, plaintexts [][]byte, outLens []int) (int, error) {
	k := len(plaintexts)
	if k == 0 {
		return 0, nil
	}
	s.txMu.Lock()
	if s.txCounter > math.MaxUint64-uint64(k) {
		s.txMu.Unlock()
		return 0, ErrCounterExhausted
	}
	if !s.tlsMode {
		for i := 0; i < k; i++ {
			pt := plaintexts[i]
			dst := dsts[i]
			needed := packet.AEADHeaderLen + len(pt) + packet.AEADTagLen
			if len(dst) < needed {
				s.txMu.Unlock()
				return i, ErrDstTooSmall
			}
			s.txCounter++
			counter := s.txCounter
			dst[0] = FrameData
			binary.BigEndian.PutUint64(dst[1:9], counter)
			fillNonce(&s.txNonce, &s.txIV, counter)
			s.txAEAD.Seal(dst[9:9], s.txNonce[:], pt, dst[:9])
			outLens[i] = needed
		}
		s.txMu.Unlock()
		return k, nil
	}

	deferHP := s.txHPMulti != nil && k <= 64
	var hdrOffs [64]int
	var counters [64]uint64
	for i := 0; i < k; {
		run, targetPlainLen := s.planTLSBatchRunLocked(plaintexts, len(dsts[i]), i)

		var pt []byte
		var ok bool
		if run >= 2 {
			pt, ok = s.wrapV2WithPadLocked(plaintexts[i], targetPlainLen-len(plaintexts[i]))
		} else {
			pt, ok = s.wrapV2Locked(plaintexts[i])
		}
		if !ok {
			s.txMu.Unlock()
			return i, ErrDstTooSmall
		}
		segLen := 8 + len(pt) + packet.AEADTagLen
		needed := packet.TLSRecordHeaderLen + segLen
		if segLen > 0xFFFF || len(dsts[i]) < needed {
			s.txMu.Unlock()
			return i, ErrDstTooSmall
		}
		for r := 1; r < run; r++ {
			if len(dsts[i+r]) < segLen {
				s.txMu.Unlock()
				return i, ErrDstTooSmall
			}
		}

		counter, wl := s.sealTLSHeaderSegmentLocked(dsts[i], pt, segLen*run, deferHP)
		if deferHP {
			hdrOffs[i] = 5
			counters[i] = counter
		}
		outLens[i] = wl

		for r := 1; r < run; r++ {
			idx := i + r
			rpt, ok := s.wrapV2WithPadLocked(plaintexts[idx], targetPlainLen-len(plaintexts[idx]))
			if !ok {
				s.txMu.Unlock()
				return idx, ErrDstTooSmall
			}
			rcounter := s.sealTLSContSegmentLocked(dsts[idx], rpt, segLen, deferHP)
			if deferHP {
				hdrOffs[idx] = 0
				counters[idx] = rcounter
			}
			outLens[idx] = segLen
		}
		i += run
	}
	if deferHP {
		s.applyVAESHeaderProtectionLocked(dsts, outLens, &hdrOffs, &counters, k)
	}
	s.txMu.Unlock()
	return k, nil
}

// prepareTLSHeaderCandidateLocked checks whether framePayload carries a plausible
// 5-byte TLS 1.3 Application Data header, unmasks its counter into s.rxAAD, and
// returns (recLen, counter, ok). Caller holds s.rxMu and has populated s.rxMask.
func (s *SessionCipher) prepareTLSHeaderCandidateLocked(framePayload []byte) (recLen int, counter uint64, ok bool) {
	const minHdrLen = packet.TLSDataHeaderLen + packet.AEADTagLen // 29B
	if len(framePayload) < minHdrLen ||
		framePayload[0] != TLSRecordAppData || framePayload[1] != 0x03 || framePayload[2] != 0x03 {
		return 0, 0, false
	}
	recLen = int(binary.BigEndian.Uint16(framePayload[3:5]))
	if recLen < len(framePayload)-packet.TLSRecordHeaderLen || recLen > 16384 {
		return 0, 0, false
	}
	copy(s.rxAAD[0:5], framePayload[0:5])
	binary.LittleEndian.PutUint64(s.rxAAD[5:13], binary.LittleEndian.Uint64(framePayload[5:13])^binary.LittleEndian.Uint64(s.rxMask[0:8]))
	return recLen, binary.BigEndian.Uint64(s.rxAAD[5:13]), true
}

// prepareTLSContLocked populates s.rxAAD for a headerless continuation segment
// and returns the unmasked counter. Caller holds s.rxMu and has populated s.rxMask.
func (s *SessionCipher) prepareTLSContLocked(framePayload []byte) uint64 {
	s.rxAAD[0] = 0
	s.rxAAD[1] = 0
	s.rxAAD[2] = 0
	binary.BigEndian.PutUint16(s.rxAAD[3:5], uint16(len(framePayload)))
	binary.LittleEndian.PutUint64(s.rxAAD[5:13], binary.LittleEndian.Uint64(framePayload[0:8])^binary.LittleEndian.Uint64(s.rxMask[0:8]))
	return binary.BigEndian.Uint64(s.rxAAD[5:13])
}

func (s *SessionCipher) openTLSTypedInto(dst []byte, framePayload []byte) ([]byte, byte, error) {
	const minContLen = 8 + packet.AEADTagLen                      // 24B
	const minHdrLen = packet.TLSDataHeaderLen + packet.AEADTagLen // 29B
	if len(framePayload) < minContLen {
		return nil, 0, ErrInvalidDataFrame
	}

	s.rxMu.Lock()
	// Derive 8B counter mask once from the trailing 16B AEAD tag (shared layout for both formats).
	s.rxHP.Encrypt(s.rxMask[:], framePayload[len(framePayload)-packet.AEADTagLen:])

	// Fast path 1: Packet carries a 5-byte TLS 1.3 Application Data header (standalone or 1st virtual segment).
	if recLen, counter, ok := s.prepareTLSHeaderCandidateLocked(framePayload); ok {
		if cap(dst) < len(framePayload)-minHdrLen {
			s.rxMu.Unlock()
			return nil, 0, ErrDstTooSmall
		}
		if s.rxWindow.Check(counter) {
			fillNonce(&s.rxNonce, &s.rxIV, counter)
			if plain, err := s.rxAEAD.Open(dst[:0], s.rxNonce[:], framePayload[13:], s.rxAAD[:]); err == nil {
				s.rxWindow.Accept(counter)
				s.rxMu.Unlock()
				if recLen > len(framePayload)-packet.TLSRecordHeaderLen {
					s.recordRxContLen(len(framePayload) - packet.TLSRecordHeaderLen)
				}
				return unwrapV2EnvelopeTyped(plain)
			}
		} else if recLen == len(framePayload)-packet.TLSRecordHeaderLen {
			// Exact standalone record with replayed counter.
			s.rxMu.Unlock()
			return nil, 0, ErrReplay
		}
	}

	// Fast path 2: Continuation segment of a virtual multi-segment TLS record (no 5B prefix).
	if cap(dst) < len(framePayload)-minContLen {
		s.rxMu.Unlock()
		return nil, 0, ErrDstTooSmall
	}
	counter := s.prepareTLSContLocked(framePayload)
	if !s.rxWindow.Check(counter) {
		s.rxMu.Unlock()
		return nil, 0, ErrReplay
	}
	fillNonce(&s.rxNonce, &s.rxIV, counter)
	plain, err := s.rxAEAD.Open(dst[:0], s.rxNonce[:], framePayload[8:], s.rxAAD[:])
	if err != nil {
		s.rxMu.Unlock()
		return nil, 0, err
	}
	s.rxWindow.Accept(counter)
	s.rxMu.Unlock()
	s.recordRxContLen(len(framePayload))
	return unwrapV2EnvelopeTyped(plain)
}

func (s *SessionCipher) openTLSTypedInPlace(framePayload []byte) (int, int, byte, error) {
	const minContLen = 8 + packet.AEADTagLen // 24B
	if len(framePayload) < minContLen {
		return 0, 0, 0, ErrInvalidDataFrame
	}

	s.rxMu.Lock()
	s.rxHP.Encrypt(s.rxMask[:], framePayload[len(framePayload)-packet.AEADTagLen:])

	// Fast path 1: 5B TLS 1.3 Application Data header + 8B masked counter.
	// Only invoke in-place Open after rxWindow.Check(counter) passes so a random
	// continuation segment whose first 3 bytes happen to be 17 03 03 leaves framePayload intact.
	if recLen, counter, ok := s.prepareTLSHeaderCandidateLocked(framePayload); ok {
		if s.rxWindow.Check(counter) {
			fillNonce(&s.rxNonce, &s.rxIV, counter)
			if plain, err := s.rxAEAD.Open(framePayload[13:13], s.rxNonce[:], framePayload[13:], s.rxAAD[:]); err == nil {
				s.rxWindow.Accept(counter)
				s.rxMu.Unlock()
				if recLen > len(framePayload)-packet.TLSRecordHeaderLen {
					s.recordRxContLen(len(framePayload) - packet.TLSRecordHeaderLen)
				}
				return unwrapV2EnvelopeTypedOffsets(framePayload, 13, len(plain))
			}
			// In-place Open mutated framePayload[13:], so we must not fall through.
			s.rxMu.Unlock()
			return 0, 0, 0, ErrInvalidDataFrame
		} else if recLen == len(framePayload)-packet.TLSRecordHeaderLen {
			s.rxMu.Unlock()
			return 0, 0, 0, ErrReplay
		}
	}

	// Fast path 2: Continuation segment of a virtual multi-segment TLS record (no 5B prefix).
	counter := s.prepareTLSContLocked(framePayload)
	if !s.rxWindow.Check(counter) {
		s.rxMu.Unlock()
		return 0, 0, 0, ErrReplay
	}
	fillNonce(&s.rxNonce, &s.rxIV, counter)
	plain, err := s.rxAEAD.Open(framePayload[8:8], s.rxNonce[:], framePayload[8:], s.rxAAD[:])
	if err != nil {
		s.rxMu.Unlock()
		return 0, 0, 0, err
	}
	s.rxWindow.Accept(counter)
	s.rxMu.Unlock()
	s.recordRxContLen(len(framePayload))
	return unwrapV2EnvelopeTypedOffsets(framePayload, 8, len(plain))
}
