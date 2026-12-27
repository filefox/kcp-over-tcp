package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"strings"
	"sync"
	"sync/atomic"

	"golang.org/x/crypto/chacha20poly1305"

	"kcp-over-tcp/internal/packet"
)

const (
	CipherAuto             = "auto"
	CipherAES128GCM        = "aes-128-gcm"
	CipherAES256GCM        = "aes-256-gcm"
	CipherChaCha20Poly1305 = "chacha20-poly1305"
)

// NormalizeCipher lowercases and trims a cipher name, mapping empty string to "auto".
func NormalizeCipher(name string) string {
	s := strings.ToLower(strings.TrimSpace(name))
	if s == "" {
		return CipherAuto
	}
	return s
}

var (
	ErrCounterExhausted = errors.New("aead tx counter exhausted")
	ErrReplay           = errors.New("replayed or stale packet counter")
	ErrInvalidDataFrame = errors.New("invalid encrypted data frame")
	ErrDstTooSmall      = errors.New("destination buffer too small")
	ErrV2KeepalivePing  = errors.New("v2 keepalive ping")
	ErrV2KeepalivePong  = errors.New("v2 keepalive pong")
)

const (
	V2CloseNotifyLen   = 24
	v2EnvMaxPad        = 48
	v2EnvKeepalivePing = 0xFF
	v2EnvKeepalivePong = 0xFE
)

type SessionCipher struct {
	cipherName string
	tlsMode    bool

	txMu       sync.Mutex
	txAEAD     cipher.AEAD
	txHP       cipher.Block     // AES block for QUIC-style counter header protection in TLS mode
	txHPMulti  *vaesBlockCipher // optional 256-bit VAES multi-block HP encoder
	txHPKey    [32]byte
	txIV       [12]byte
	txNonce    [12]byte
	txAAD      [13]byte
	txMask     [16]byte
	txHPIn     [8 * 16]byte
	txHPOut    [8 * 16]byte
	txPadState uint64
	txScratch  [packet.MaxTCPPayload]byte
	txCounter  uint64

	rxMu          sync.Mutex
	rxAEAD        cipher.AEAD
	rxHP          cipher.Block
	rxHPKey       [32]byte
	rxIV          [12]byte
	rxNonce       [12]byte
	rxAAD         [13]byte
	rxMask        [16]byte
	rxWindow      ReplayWindow
	lastRxContLen atomic.Uint32 // last valid continuation TLS / native frame length (GRO split hint)
}

func makeAEAD(cipherName string, key [32]byte) (cipher.AEAD, error) {
	switch cipherName {
	case CipherAES128GCM:
		return newFastAESGCM(key[:16])
	case CipherAES256GCM:
		return newFastAESGCM(key[:])
	case CipherChaCha20Poly1305:
		return chacha20poly1305.New(key[:])
	default:
		return nil, fmt.Errorf("unsupported cipher %q", cipherName)
	}
}

func NewSessionCipher(cipherName string, txKey [32]byte, txIV [12]byte, rxKey [32]byte, rxIV [12]byte) (*SessionCipher, error) {
	cipherName = NormalizeCipher(cipherName)
	txAEAD, err := makeAEAD(cipherName, txKey)
	if err != nil {
		return nil, err
	}
	rxAEAD, err := makeAEAD(cipherName, rxKey)
	if err != nil {
		return nil, err
	}
	return &SessionCipher{
		cipherName: cipherName,
		txAEAD:     txAEAD,
		txIV:       txIV,
		rxAEAD:     rxAEAD,
		rxIV:       rxIV,
	}, nil
}

// Name returns the active AEAD cipher name (e.g. "aes-128-gcm").
func (s *SessionCipher) Name() string { return s.cipherName }

// NewTLSSessionCipher creates a v2.0 TLS-framed SessionCipher wrapping every packet
// in a TLS 1.3 Application Data record (0x17 0x03 0x03 <len>) with AES header protection,
// a 1-byte envelope (random small-packet padding 1..48B, keepalive Ping/Pong), and
// exact 24B close_notify authentication keyed by the per-direction HP keys.
func NewTLSSessionCipher(cipherName string, txKey [32]byte, txIV [12]byte, txHPKey [32]byte, rxKey [32]byte, rxIV [12]byte, rxHPKey [32]byte) (*SessionCipher, error) {
	sc, err := NewSessionCipher(cipherName, txKey, txIV, rxKey, rxIV)
	if err != nil {
		return nil, err
	}
	hpKeyLen := 32
	if cipherName == "aes-128-gcm" {
		hpKeyLen = 16
	}
	txHP, txHPMulti, err := newFastAESHP(txHPKey[:hpKeyLen])
	if err != nil {
		return nil, err
	}
	rxHP, err := aes.NewCipher(rxHPKey[:hpKeyLen])
	if err != nil {
		return nil, err
	}
	sc.tlsMode = true
	sc.txHP = txHP
	sc.txHPMulti = txHPMulti
	sc.rxHP = rxHP
	sc.txHPKey = txHPKey
	sc.rxHPKey = rxHPKey
	var seed [8]byte
	_, _ = rand.Read(seed[:])
	sc.txPadState = binary.LittleEndian.Uint64(seed[:])
	if sc.txPadState == 0 {
		sc.txPadState = 0x9e3779b97f4a7c15
	}
	return sc, nil
}

func (s *SessionCipher) IsTLSMode() bool { return s.tlsMode }

func (s *SessionCipher) nextPadRandLocked() uint64 {
	x := s.txPadState
	if x == 0 {
		x = 0x9e3779b97f4a7c15
	}
	x ^= x << 13
	x ^= x >> 7
	x ^= x << 17
	s.txPadState = x
	return x
}

func (s *SessionCipher) wrapV2WithPadLocked(pt []byte, padLen int) ([]byte, bool) {
	if padLen < 0 || padLen > v2EnvMaxPad {
		return nil, false
	}
	envLen := 1 + len(pt) + padLen
	if envLen > len(s.txScratch) {
		return nil, false
	}
	s.txScratch[0] = byte(padLen)
	copy(s.txScratch[1:1+len(pt)], pt)
	if padLen > 0 {
		clear(s.txScratch[1+len(pt) : envLen])
	}
	return s.txScratch[:envLen], true
}

func (s *SessionCipher) wrapV2Locked(pt []byte) ([]byte, bool) {
	padLen := 0
	if len(pt) < 256 {
		padLen = 1 + int(s.nextPadRandLocked()%v2EnvMaxPad)
	} else if len(pt) <= 1340 {
		// Lightweight 1..16B jitter on standalone medium packets (e.g. 32KB smux
		// remainder tails ~1176-1184B) dissolves fixed record-length spikes while
		// keeping full-MTU bulk packets (>1340B) at 0B extra overhead.
		padLen = 1 + int(s.nextPadRandLocked()%16)
	}
	return s.wrapV2WithPadLocked(pt, padLen)
}

func unwrapV2Envelope(plain []byte) ([]byte, error) {
	if len(plain) < 1 {
		return nil, ErrInvalidDataFrame
	}
	b0 := plain[0]
	switch b0 {
	case v2EnvKeepalivePing:
		return nil, ErrV2KeepalivePing
	case v2EnvKeepalivePong:
		return nil, ErrV2KeepalivePong
	}
	padLen := int(b0)
	if padLen > v2EnvMaxPad || 1+padLen > len(plain) {
		return nil, ErrInvalidDataFrame
	}
	n := len(plain) - 1 - padLen
	copy(plain[:n], plain[1:1+n])
	return plain[:n], nil
}

func unwrapV2EnvelopeOffsets(buf []byte, off, n int) (int, int, error) {
	if n < 1 {
		return 0, 0, ErrInvalidDataFrame
	}
	b0 := buf[off]
	switch b0 {
	case v2EnvKeepalivePing:
		return 0, 0, ErrV2KeepalivePing
	case v2EnvKeepalivePong:
		return 0, 0, ErrV2KeepalivePong
	}
	padLen := int(b0)
	if padLen > v2EnvMaxPad || 1+padLen > n {
		return 0, 0, ErrInvalidDataFrame
	}
	return off + 1, n - 1 - padLen, nil
}

// LastRxContLen returns the wire length of the most recently authenticated
// continuation TLS or native frame (used as an RX GRO de-coalescing hint).
func (s *SessionCipher) LastRxContLen() int {
	return int(s.lastRxContLen.Load())
}

func isValidTLSAppDataAt(b []byte) (int, bool) {
	if len(b) < 29 || b[0] != TLSRecordAppData || b[1] != 0x03 || b[2] != 0x03 {
		return 0, false
	}
	recLen := int(binary.BigEndian.Uint16(b[3:5]))
	if recLen < 24 || recLen > 16384 {
		return 0, false
	}
	return recLen, true
}

// IsMultiTLSAppData reports in O(1) whether payload begins with a complete
// standalone TLS 1.3 Application Data record immediately followed by another
// valid TLS 1.3 Application Data record (from NIC GRO or small-batch coalescing).
func IsMultiTLSAppData(payload []byte) bool {
	recLen, ok := isValidTLSAppDataAt(payload)
	if !ok {
		return false
	}
	full := 5 + recLen
	if full+29 > len(payload) {
		return false
	}
	_, ok2 := isValidTLSAppDataAt(payload[full:])
	return ok2
}

func tlsTailValid(rem []byte, seg int) bool {
	if len(rem) == 0 {
		return true
	}
	if _, ok := isValidTLSAppDataAt(rem); ok {
		return true
	}
	if len(rem) >= 24 && len(rem)%seg == 0 {
		return true
	}
	// Check if a sequence of seg-sized continuation chunks ends at EOF or a TLS record header.
	for pos := seg; pos <= len(rem); pos += seg {
		if pos == len(rem) {
			return true
		}
		if _, ok := isValidTLSAppDataAt(rem[pos:]); ok {
			return true
		}
	}
	return false
}

// SplitCoalescedFrames splits a NIC-GRO-coalesced Fake-TCP payload into individual
// wire sub-frames (each <= maxSeg) using framing headers, record lengths, or
// hintSegLen (last authenticated continuation/native frame length).
func SplitCoalescedFrames(payload []byte, tlsMode bool, hintSegLen int, dst [][]byte) ([][]byte, bool) {
	const maxSeg = packet.MaxTCPPayload
	out := dst[:0]
	n := len(payload)
	if n < 48 {
		return nil, false
	}
	if !tlsMode {
		pos := 0
		for pos < n {
			if payload[pos] != FrameData || n-pos < 25 {
				return nil, false
			}
			curCtr := binary.BigEndian.Uint64(payload[pos+1 : pos+9])
			if pos+maxSeg >= n && n-pos <= maxSeg {
				out = append(out, payload[pos:n])
				return out, len(out) >= 2
			}
			if hintSegLen >= 25 && hintSegLen <= maxSeg && pos+hintSegLen < n && payload[pos+hintSegLen] == FrameData {
				if n-pos-hintSegLen >= 25 {
					nc := binary.BigEndian.Uint64(payload[pos+hintSegLen+1 : pos+hintSegLen+9])
					if nc != curCtr && ((nc > curCtr && nc-curCtr <= 64) || (curCtr > nc && curCtr-nc <= 64)) {
						out = append(out, payload[pos:pos+hintSegLen])
						pos += hintSegLen
						continue
					}
				}
			}
			limit := maxSeg
			if n-pos-25 < limit {
				limit = n - pos - 25
			}
			matched := 0
			for pass := 0; pass < 2 && matched == 0; pass++ {
				for seg := 25; seg <= limit; seg++ {
					if payload[pos+seg] != FrameData {
						continue
					}
					nc := binary.BigEndian.Uint64(payload[pos+seg+1 : pos+seg+9])
					if pass == 0 {
						if nc == curCtr+1 {
							matched = seg
							break
						}
					} else if nc != curCtr && ((nc > curCtr && nc-curCtr <= 64) || (curCtr > nc && curCtr-nc <= 64)) {
						matched = seg
						break
					}
				}
			}
			if matched == 0 {
				return nil, false
			}
			out = append(out, payload[pos:pos+matched])
			pos += matched
		}
		return out, len(out) >= 2
	}

	// TLS mode: handle standalone records, virtual multi-segment records (17 03 03 <K*segLen>),
	// and pure continuation bursts. Remember the active virtual record's segment size in
	// segHint so cold-start GRO bursts (when caller hintSegLen == 0) still split cleanly.
	segHint := hintSegLen
	pos := 0
	for pos < n {
		rem := n - pos
		if recLen, ok := isValidTLSAppDataAt(payload[pos:]); ok {
			full := 5 + recLen
			if full <= maxSeg && full <= rem && (full == rem || func() bool { _, ok := isValidTLSAppDataAt(payload[pos+full:]); return ok }()) {
				out = append(out, payload[pos:pos+full])
				pos += full
				continue
			}
			if segHint >= 24 && segHint <= maxSeg-5 && recLen > segHint && pos+5+segHint <= n && recLen%segHint == 0 {
				if tlsTailValid(payload[pos+5+segHint:], segHint) {
					out = append(out, payload[pos:pos+5+segHint])
					pos += 5 + segHint
					continue
				}
			}
			matchedSeg := 0
			for pass := 0; pass < 2 && matchedSeg == 0; pass++ {
				for k := 2; k <= 12; k++ {
					if recLen%k != 0 {
						continue
					}
					seg := recLen / k
					if (pass == 0 && seg >= 1000 && seg <= maxSeg-5) || (pass == 1 && seg >= 24 && seg < 1000) {
						if pos+5+seg > n {
							continue
						}
						if tlsTailValid(payload[pos+5+seg:], seg) {
							matchedSeg = seg
							break
						}
					}
				}
			}
			if matchedSeg > 0 {
				segHint = matchedSeg
				out = append(out, payload[pos:pos+5+matchedSeg])
				pos += 5 + matchedSeg
				continue
			}
			if rem <= maxSeg {
				out = append(out, payload[pos:n])
				return out, len(out) >= 2
			}
			return nil, false
		}

		// Continuation segment without 5B TLS record header.
		if rem <= maxSeg && pos > 0 {
			out = append(out, payload[pos:n])
			return out, len(out) >= 2
		}
		if segHint >= 24 && segHint <= maxSeg-5 && pos+segHint <= n && tlsTailValid(payload[pos+segHint:], segHint) {
			out = append(out, payload[pos:pos+segHint])
			pos += segHint
			continue
		}
		if pos == 0 {
			found := false
			for pass := 0; pass < 2 && !found; pass++ {
				for m := 2; m <= 48; m++ {
					if n%m != 0 {
						continue
					}
					seg := n / m
					if (pass == 0 && seg >= 1000 && seg <= maxSeg-5) || (pass == 1 && seg >= 24 && seg < 1000) {
						for i := 0; i < m; i++ {
							out = append(out, payload[i*seg:(i+1)*seg])
						}
						found = true
						break
					}
				}
			}
			if found {
				return out, len(out) >= 2
			}
		}
		return nil, false
	}
	return out, len(out) >= 2
}

func (s *SessionCipher) MaxPlaintextLen() int {
	if s.tlsMode {
		return packet.MaxTLSPlaintextLen - 1
	}
	return packet.MaxPlaintextLen
}

func fillNonce(dst *[12]byte, iv *[12]byte, counter uint64) {
	*dst = *iv
	dst[4] ^= byte(counter >> 56)
	dst[5] ^= byte(counter >> 48)
	dst[6] ^= byte(counter >> 40)
	dst[7] ^= byte(counter >> 32)
	dst[8] ^= byte(counter >> 24)
	dst[9] ^= byte(counter >> 16)
	dst[10] ^= byte(counter >> 8)
	dst[11] ^= byte(counter)
}

// SealInto encrypts plaintext directly into dst with zero heap allocations.
// Native mode: [0x03][8B Counter][Ciphertext][16B Tag]
// TLS mode:    [0x17 0x03 0x03 2B-Len][8B HP-Masked Counter][Ciphertext][16B Tag]
func (s *SessionCipher) SealInto(dst []byte, plaintext []byte) (int, error) {
	if s.tlsMode {
		return s.sealTLSInto(dst, plaintext)
	}
	needed := packet.AEADHeaderLen + len(plaintext) + packet.AEADTagLen
	if len(dst) < needed {
		return 0, ErrDstTooSmall
	}

	s.txMu.Lock()
	if s.txCounter == math.MaxUint64 {
		s.txMu.Unlock()
		return 0, ErrCounterExhausted
	}
	s.txCounter++
	counter := s.txCounter
	dst[0] = FrameData
	binary.BigEndian.PutUint64(dst[1:9], counter)
	fillNonce(&s.txNonce, &s.txIV, counter)
	s.txAEAD.Seal(dst[9:9], s.txNonce[:], plaintext, dst[:9])
	s.txMu.Unlock()
	return needed, nil
}

func (s *SessionCipher) sealTLSInto(dst []byte, plaintext []byte) (int, error) {
	s.txMu.Lock()
	if s.txCounter == math.MaxUint64 {
		s.txMu.Unlock()
		return 0, ErrCounterExhausted
	}
	pt, ok := s.wrapV2Locked(plaintext)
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
	s.txCounter++
	counter := s.txCounter

	// Write an exact standalone TLS 1.3 Application Data record header so single-packet
	// TX never leaves an unterminated virtual record on the TCP byte stream.
	dst[0] = TLSRecordAppData
	dst[1] = 0x03
	dst[2] = 0x03
	binary.BigEndian.PutUint16(dst[3:5], uint16(segLen))

	// AAD = 5B TLS record header || 8B unmasked counter.
	copy(s.txAAD[0:5], dst[0:5])
	binary.BigEndian.PutUint64(s.txAAD[5:13], counter)

	fillNonce(&s.txNonce, &s.txIV, counter)
	s.txAEAD.Seal(dst[13:13], s.txNonce[:], pt, s.txAAD[:])

	// QUIC-style header protection: derive 8B counter mask from AES(hpKey, AEADTag).
	s.txHP.Encrypt(s.txMask[:], dst[needed-packet.AEADTagLen:needed])
	binary.LittleEndian.PutUint64(dst[5:13], binary.LittleEndian.Uint64(s.txAAD[5:13])^binary.LittleEndian.Uint64(s.txMask[0:8]))
	s.txMu.Unlock()
	return needed, nil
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

	s.txCounter++
	counter := s.txCounter
	dst[0] = TLSRecordAppData
	dst[1] = 0x03
	dst[2] = 0x03
	binary.BigEndian.PutUint16(dst[3:5], uint16(segLen))
	copy(s.txAAD[0:5], dst[0:5])
	binary.BigEndian.PutUint64(s.txAAD[5:13], counter)
	fillNonce(&s.txNonce, &s.txIV, counter)
	s.txAEAD.Seal(dst[13:13], s.txNonce[:], s.txScratch[:envLen], s.txAAD[:])
	s.txHP.Encrypt(s.txMask[:], dst[needed-packet.AEADTagLen:needed])
	binary.LittleEndian.PutUint64(dst[5:13], binary.LittleEndian.Uint64(s.txAAD[5:13])^binary.LittleEndian.Uint64(s.txMask[0:8]))
	s.txMu.Unlock()
	return needed, nil
}

// BuildV2CloseNotify writes an exact 24-byte TLS 1.3 close_notify-shaped
// record authenticated with HMAC-SHA256(txHPKey, "kcp-tcp-v2-close" || seqBE).
func (s *SessionCipher) BuildV2CloseNotify(dst []byte, seq uint32) int {
	if !s.tlsMode || len(dst) < V2CloseNotifyLen {
		return 0
	}
	dst[0] = TLSRecordAppData
	dst[1] = 0x03
	dst[2] = 0x03
	dst[3] = 0x00
	dst[4] = 0x13
	var seqB [4]byte
	binary.BigEndian.PutUint32(seqB[:], seq)
	mac := hmac.New(sha256.New, s.txHPKey[:])
	mac.Write([]byte(tlsV2CloseDomain))
	mac.Write(seqB[:])
	var tag [32]byte
	mac.Sum(tag[:0])
	copy(dst[5:V2CloseNotifyLen], tag[:19])
	return V2CloseNotifyLen
}

// VerifyV2CloseNotify checks a 24-byte v2 close_notify record against rxHPKey and seq.
func (s *SessionCipher) VerifyV2CloseNotify(framePayload []byte, seq uint32) bool {
	if !s.tlsMode || len(framePayload) != V2CloseNotifyLen {
		return false
	}
	if framePayload[0] != TLSRecordAppData || framePayload[1] != 0x03 || framePayload[2] != 0x03 ||
		framePayload[3] != 0x00 || framePayload[4] != 0x13 {
		return false
	}
	var seqB [4]byte
	binary.BigEndian.PutUint32(seqB[:], seq)
	mac := hmac.New(sha256.New, s.rxHPKey[:])
	mac.Write([]byte(tlsV2CloseDomain))
	mac.Write(seqB[:])
	var tag [32]byte
	mac.Sum(tag[:0])
	return hmac.Equal(framePayload[5:V2CloseNotifyLen], tag[:19])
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

	var hdrOffs [64]int
	var counters [64]uint64
	for i := 0; i < k; {
		origLen := len(plaintexts[i])
		// Look ahead for a contiguous run of bulk (>=1000B) payloads within this
		// batch whose lengths stay within v2EnvMaxPad (48B) of each other (e.g.
		// 1350B KCP data + 1354B StreamFEC repair packets). Pad them to a common
		// target segment length so they coalesce into a realistic multi-segment
		// TLS 1.3 record (~2.8KB..15.8KB) and also stay GSO-aligned on TX.
		run := 1
		targetPlainLen := origLen
		if origLen >= 1000 {
			minL, maxL := origLen, origLen
			nextCounter := s.txCounter + 1
			maxRun := 7 + int(((nextCounter*2654435761)>>28)%5) // 7..11 segments (~10..15.8KB)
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
				if (run+1)*candSegLen > 16000 || packet.TLSRecordHeaderLen+candSegLen > len(dsts[i]) {
					break
				}
				minL, maxL = nMin, nMax
				run++
			}
			if run >= 2 {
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
					if run*candSegLen <= 16000 && packet.TLSRecordHeaderLen+candSegLen <= len(dsts[i]) {
						targetPlainLen += extra
					}
				}
			}
		}

		var pt []byte
		var ok bool
		if run >= 2 {
			pt, ok = s.wrapV2WithPadLocked(plaintexts[i], targetPlainLen-origLen)
		} else {
			pt, ok = s.wrapV2Locked(plaintexts[i])
		}
		if !ok {
			s.txMu.Unlock()
			return i, ErrDstTooSmall
		}
		segLen := 8 + len(pt) + packet.AEADTagLen
		needed := packet.TLSRecordHeaderLen + segLen
		if segLen > 0xFFFF {
			s.txMu.Unlock()
			return i, ErrDstTooSmall
		}

		// Pre-check destination buffers for the entire run before writing the header.
		if len(dsts[i]) < needed {
			s.txMu.Unlock()
			return i, ErrDstTooSmall
		}
		for r := 1; r < run; r++ {
			if len(dsts[i+r]) < segLen {
				s.txMu.Unlock()
				return i, ErrDstTooSmall
			}
		}

		declaredLen := segLen * run
		s.txCounter++
		counter := s.txCounter
		dst := dsts[i]

		dst[0] = TLSRecordAppData
		dst[1] = 0x03
		dst[2] = 0x03
		binary.BigEndian.PutUint16(dst[3:5], uint16(declaredLen))

		copy(s.txAAD[0:5], dst[0:5])
		binary.BigEndian.PutUint64(s.txAAD[5:13], counter)

		fillNonce(&s.txNonce, &s.txIV, counter)
		s.txAEAD.Seal(dst[13:13], s.txNonce[:], pt, s.txAAD[:])
		if s.txHPMulti != nil && k <= 64 {
			hdrOffs[i] = 5
			counters[i] = counter
		} else {
			s.txHP.Encrypt(s.txMask[:], dst[needed-packet.AEADTagLen:needed])
			binary.LittleEndian.PutUint64(dst[5:13], binary.LittleEndian.Uint64(s.txAAD[5:13])^binary.LittleEndian.Uint64(s.txMask[0:8]))
		}
		outLens[i] = needed

		for r := 1; r < run; r++ {
			idx := i + r
			rpt, ok := s.wrapV2WithPadLocked(plaintexts[idx], targetPlainLen-len(plaintexts[idx]))
			if !ok {
				s.txMu.Unlock()
				return idx, ErrDstTooSmall
			}
			rdst := dsts[idx]
			s.txCounter++
			rcounter := s.txCounter

			s.txAAD[0] = 0
			s.txAAD[1] = 0
			s.txAAD[2] = 0
			binary.BigEndian.PutUint16(s.txAAD[3:5], uint16(segLen))
			binary.BigEndian.PutUint64(s.txAAD[5:13], rcounter)

			fillNonce(&s.txNonce, &s.txIV, rcounter)
			s.txAEAD.Seal(rdst[8:8], s.txNonce[:], rpt, s.txAAD[:])
			if s.txHPMulti != nil && k <= 64 {
				hdrOffs[idx] = 0
				counters[idx] = rcounter
			} else {
				s.txHP.Encrypt(s.txMask[:], rdst[segLen-packet.AEADTagLen:segLen])
				binary.LittleEndian.PutUint64(rdst[0:8], binary.LittleEndian.Uint64(s.txAAD[5:13])^binary.LittleEndian.Uint64(s.txMask[0:8]))
			}
			outLens[idx] = segLen
		}
		i += run
	}
	if s.txHPMulti != nil && k <= 64 {
		// Batch header-protection AES evaluations in 256-bit VAES chunks of up to 8 blocks.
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
	s.txMu.Unlock()
	return k, nil
}

// OpenInto checks anti-replay, verifies AEAD, decrypts directly into dst, and
// commits the counter to the replay window only on authentication success.
func (s *SessionCipher) OpenInto(dst []byte, framePayload []byte) ([]byte, error) {
	if s.tlsMode {
		return s.openTLSInto(dst, framePayload)
	}
	if len(framePayload) < packet.AEADHeaderLen+packet.AEADTagLen || framePayload[0] != FrameData {
		return nil, ErrInvalidDataFrame
	}
	plainLen := len(framePayload) - packet.AEADHeaderLen - packet.AEADTagLen
	if cap(dst) < plainLen {
		return nil, ErrDstTooSmall
	}

	counter := binary.BigEndian.Uint64(framePayload[1:9])
	s.rxMu.Lock()
	if !s.rxWindow.Check(counter) {
		s.rxMu.Unlock()
		return nil, ErrReplay
	}
	fillNonce(&s.rxNonce, &s.rxIV, counter)
	plain, err := s.rxAEAD.Open(dst[:0], s.rxNonce[:], framePayload[9:], framePayload[:9])
	if err != nil {
		s.rxMu.Unlock()
		return nil, err
	}
	s.rxWindow.Accept(counter)
	s.rxMu.Unlock()
	if len(framePayload) >= 500 {
		s.lastRxContLen.Store(uint32(len(framePayload)))
	}
	return plain, nil
}

func (s *SessionCipher) openTLSInto(dst []byte, framePayload []byte) ([]byte, error) {
	const minContLen = 8 + packet.AEADTagLen // 24B
	const minHdrLen = packet.TLSDataHeaderLen + packet.AEADTagLen // 29B
	if len(framePayload) < minContLen {
		return nil, ErrInvalidDataFrame
	}

	s.rxMu.Lock()
	// Derive 8B counter mask once from the trailing 16B AEAD tag (shared layout for both formats).
	s.rxHP.Encrypt(s.rxMask[:], framePayload[len(framePayload)-packet.AEADTagLen:])

	// Fast path 1: Packet carries a 5-byte TLS 1.3 Application Data header (standalone or 1st virtual segment).
	if len(framePayload) >= minHdrLen &&
		framePayload[0] == TLSRecordAppData && framePayload[1] == 0x03 && framePayload[2] == 0x03 {
		recLen := int(binary.BigEndian.Uint16(framePayload[3:5]))
		if recLen >= len(framePayload)-packet.TLSRecordHeaderLen && recLen <= 16384 {
			plainLen := len(framePayload) - minHdrLen
			if cap(dst) < plainLen {
				s.rxMu.Unlock()
				return nil, ErrDstTooSmall
			}
			copy(s.rxAAD[0:5], framePayload[0:5])
			binary.LittleEndian.PutUint64(s.rxAAD[5:13], binary.LittleEndian.Uint64(framePayload[5:13])^binary.LittleEndian.Uint64(s.rxMask[0:8]))
			counter := binary.BigEndian.Uint64(s.rxAAD[5:13])
			if s.rxWindow.Check(counter) {
				fillNonce(&s.rxNonce, &s.rxIV, counter)
				if plain, err := s.rxAEAD.Open(dst[:0], s.rxNonce[:], framePayload[13:], s.rxAAD[:]); err == nil {
					s.rxWindow.Accept(counter)
					s.rxMu.Unlock()
					if recLen > len(framePayload)-packet.TLSRecordHeaderLen {
						if contLen := len(framePayload) - packet.TLSRecordHeaderLen; contLen >= 500 {
							s.lastRxContLen.Store(uint32(contLen))
						}
					}
					return unwrapV2Envelope(plain)
				}
			} else if recLen == len(framePayload)-packet.TLSRecordHeaderLen {
				// Exact standalone record with replayed counter.
				s.rxMu.Unlock()
				return nil, ErrReplay
			}
		}
	}

	// Fast path 2: Continuation segment of a virtual multi-segment TLS record (no 5B prefix).
	plainLen := len(framePayload) - minContLen
	if cap(dst) < plainLen {
		s.rxMu.Unlock()
		return nil, ErrDstTooSmall
	}
	s.rxAAD[0] = 0
	s.rxAAD[1] = 0
	s.rxAAD[2] = 0
	binary.BigEndian.PutUint16(s.rxAAD[3:5], uint16(len(framePayload)))
	binary.LittleEndian.PutUint64(s.rxAAD[5:13], binary.LittleEndian.Uint64(framePayload[0:8])^binary.LittleEndian.Uint64(s.rxMask[0:8]))
	counter := binary.BigEndian.Uint64(s.rxAAD[5:13])
	if !s.rxWindow.Check(counter) {
		s.rxMu.Unlock()
		return nil, ErrReplay
	}
	fillNonce(&s.rxNonce, &s.rxIV, counter)
	plain, err := s.rxAEAD.Open(dst[:0], s.rxNonce[:], framePayload[8:], s.rxAAD[:])
	if err != nil {
		s.rxMu.Unlock()
		return nil, err
	}
	s.rxWindow.Accept(counter)
	s.rxMu.Unlock()
	if len(framePayload) >= 500 {
		s.lastRxContLen.Store(uint32(len(framePayload)))
	}
	return unwrapV2Envelope(plain)
}

// OpenInPlace verifies anti-replay and AEAD, decrypting ciphertext in-place inside
// framePayload and returning the plaintext slice offset and length within framePayload.
// Callers retain ownership of framePayload's backing buffer with zero extra pool allocation.
func (s *SessionCipher) OpenInPlace(framePayload []byte) (int, int, error) {
	if s.tlsMode {
		return s.openTLSInPlace(framePayload)
	}
	if len(framePayload) < packet.AEADHeaderLen+packet.AEADTagLen || framePayload[0] != FrameData {
		return 0, 0, ErrInvalidDataFrame
	}
	counter := binary.BigEndian.Uint64(framePayload[1:9])
	s.rxMu.Lock()
	if !s.rxWindow.Check(counter) {
		s.rxMu.Unlock()
		return 0, 0, ErrReplay
	}
	fillNonce(&s.rxNonce, &s.rxIV, counter)
	plain, err := s.rxAEAD.Open(framePayload[9:9], s.rxNonce[:], framePayload[9:], framePayload[:9])
	if err != nil {
		s.rxMu.Unlock()
		return 0, 0, err
	}
	s.rxWindow.Accept(counter)
	s.rxMu.Unlock()
	if len(framePayload) >= 500 {
		s.lastRxContLen.Store(uint32(len(framePayload)))
	}
	return 9, len(plain), nil
}

func (s *SessionCipher) openTLSInPlace(framePayload []byte) (int, int, error) {
	const minContLen = 8 + packet.AEADTagLen // 24B
	const minHdrLen = packet.TLSDataHeaderLen + packet.AEADTagLen // 29B
	if len(framePayload) < minContLen {
		return 0, 0, ErrInvalidDataFrame
	}

	s.rxMu.Lock()
	s.rxHP.Encrypt(s.rxMask[:], framePayload[len(framePayload)-packet.AEADTagLen:])

	// Fast path 1: 5B TLS 1.3 Application Data header + 8B masked counter.
	// Only invoke in-place Open after rxWindow.Check(counter) passes so a random
	// continuation segment whose first 3 bytes happen to be 17 03 03 leaves framePayload intact.
	if len(framePayload) >= minHdrLen &&
		framePayload[0] == TLSRecordAppData && framePayload[1] == 0x03 && framePayload[2] == 0x03 {
		recLen := int(binary.BigEndian.Uint16(framePayload[3:5]))
		if recLen >= len(framePayload)-packet.TLSRecordHeaderLen && recLen <= 16384 {
			copy(s.rxAAD[0:5], framePayload[0:5])
			binary.LittleEndian.PutUint64(s.rxAAD[5:13], binary.LittleEndian.Uint64(framePayload[5:13])^binary.LittleEndian.Uint64(s.rxMask[0:8]))
			counter := binary.BigEndian.Uint64(s.rxAAD[5:13])
			if s.rxWindow.Check(counter) {
				fillNonce(&s.rxNonce, &s.rxIV, counter)
				if plain, err := s.rxAEAD.Open(framePayload[13:13], s.rxNonce[:], framePayload[13:], s.rxAAD[:]); err == nil {
					s.rxWindow.Accept(counter)
					s.rxMu.Unlock()
					if recLen > len(framePayload)-packet.TLSRecordHeaderLen {
						if contLen := len(framePayload) - packet.TLSRecordHeaderLen; contLen >= 500 {
							s.lastRxContLen.Store(uint32(contLen))
						}
					}
					return unwrapV2EnvelopeOffsets(framePayload, 13, len(plain))
				}
				s.rxMu.Unlock()
				return 0, 0, ErrInvalidDataFrame
			} else if recLen == len(framePayload)-packet.TLSRecordHeaderLen {
				s.rxMu.Unlock()
				return 0, 0, ErrReplay
			}
		}
	}

	// Fast path 2: Continuation segment of a virtual multi-segment TLS record (no 5B prefix).
	s.rxAAD[0] = 0
	s.rxAAD[1] = 0
	s.rxAAD[2] = 0
	binary.BigEndian.PutUint16(s.rxAAD[3:5], uint16(len(framePayload)))
	binary.LittleEndian.PutUint64(s.rxAAD[5:13], binary.LittleEndian.Uint64(framePayload[0:8])^binary.LittleEndian.Uint64(s.rxMask[0:8]))
	counter := binary.BigEndian.Uint64(s.rxAAD[5:13])
	if !s.rxWindow.Check(counter) {
		s.rxMu.Unlock()
		return 0, 0, ErrReplay
	}
	fillNonce(&s.rxNonce, &s.rxIV, counter)
	plain, err := s.rxAEAD.Open(framePayload[8:8], s.rxNonce[:], framePayload[8:], s.rxAAD[:])
	if err != nil {
		s.rxMu.Unlock()
		return 0, 0, err
	}
	s.rxWindow.Accept(counter)
	s.rxMu.Unlock()
	if len(framePayload) >= 500 {
		s.lastRxContLen.Store(uint32(len(framePayload)))
	}
	return unwrapV2EnvelopeOffsets(framePayload, 8, len(plain))
}
