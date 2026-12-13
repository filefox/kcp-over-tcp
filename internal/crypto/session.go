package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"sync"

	"golang.org/x/crypto/chacha20poly1305"

	"kcp-over-tcp/internal/packet"
)

var (
	ErrCounterExhausted = errors.New("aead tx counter exhausted")
	ErrReplay           = errors.New("replayed or stale packet counter")
	ErrInvalidDataFrame = errors.New("invalid encrypted data frame")
	ErrDstTooSmall      = errors.New("destination buffer too small")
)

type SessionCipher struct {
	txMu      sync.Mutex
	txAEAD    cipher.AEAD
	txIV      [12]byte
	txNonce   [12]byte
	txCounter uint64

	rxMu     sync.Mutex
	rxAEAD   cipher.AEAD
	rxIV     [12]byte
	rxNonce  [12]byte
	rxWindow ReplayWindow
}

func makeAEAD(cipherName string, key [32]byte) (cipher.AEAD, error) {
	switch cipherName {
	case "aes-256-gcm":
		blk, err := aes.NewCipher(key[:])
		if err != nil {
			return nil, err
		}
		return cipher.NewGCM(blk)
	case "chacha20-poly1305":
		return chacha20poly1305.New(key[:])
	default:
		return nil, fmt.Errorf("unsupported cipher %q", cipherName)
	}
}

func NewSessionCipher(cipherName string, txKey [32]byte, txIV [12]byte, rxKey [32]byte, rxIV [12]byte) (*SessionCipher, error) {
	txAEAD, err := makeAEAD(cipherName, txKey)
	if err != nil {
		return nil, err
	}
	rxAEAD, err := makeAEAD(cipherName, rxKey)
	if err != nil {
		return nil, err
	}
	return &SessionCipher{
		txAEAD: txAEAD,
		txIV:   txIV,
		rxAEAD: rxAEAD,
		rxIV:   rxIV,
	}, nil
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

// SealInto encrypts plaintext directly into dst as:
// [1B FrameData=0x03][8B BigEndian Counter][Ciphertext][16B AEAD Tag]
// with AAD = dst[:9]. Performs zero heap allocations.
func (s *SessionCipher) SealInto(dst []byte, plaintext []byte) (int, error) {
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
	return plain, nil
}
