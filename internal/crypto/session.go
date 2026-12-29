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

// LastRxContLen returns the wire length of the most recently authenticated
// continuation TLS or native frame (used as an RX GRO de-coalescing hint).
func (s *SessionCipher) LastRxContLen() int {
	return int(s.lastRxContLen.Load())
}

func (s *SessionCipher) recordRxContLen(n int) {
	if n >= 500 {
		s.lastRxContLen.Store(uint32(n))
	}
}

func (s *SessionCipher) MaxPlaintextLen() int {
	if s.tlsMode {
		return packet.MaxTLSPlaintextLen - 1
	}
	return packet.MaxPlaintextLen
}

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

func unwrapV2Envelope(plain []byte) ([]byte, error) {
	off, n, err := unwrapV2EnvelopeOffsets(plain, 0, len(plain))
	if err != nil {
		return nil, err
	}
	copy(plain[:n], plain[off:off+n])
	return plain[:n], nil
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

func computeV2CloseTag(key *[32]byte, seq uint32) [19]byte {
	var seqB [4]byte
	binary.BigEndian.PutUint32(seqB[:], seq)
	mac := hmac.New(sha256.New, key[:])
	mac.Write([]byte(tlsV2CloseDomain))
	mac.Write(seqB[:])
	var full [32]byte
	mac.Sum(full[:0])
	var tag [19]byte
	copy(tag[:], full[:19])
	return tag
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
	tag := computeV2CloseTag(&s.txHPKey, seq)
	copy(dst[5:V2CloseNotifyLen], tag[:])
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
	tag := computeV2CloseTag(&s.rxHPKey, seq)
	return hmac.Equal(framePayload[5:V2CloseNotifyLen], tag[:])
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
	s.recordRxContLen(len(framePayload))
	return plain, nil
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
	s.recordRxContLen(len(framePayload))
	return 9, len(plain), nil
}
