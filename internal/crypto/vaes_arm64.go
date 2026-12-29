//go:build arm64 && !purego && !noasm

package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"sync/atomic"

	"golang.org/x/sys/cpu"
)

var (
	vaesHasGCM           = false
	arm64HasAESHP        = cpu.ARM64.HasAES
	vaesForceFallback    atomic.Bool
	arm64HPForceFallback atomic.Bool
)

//go:noescape
func arm64AESECBMultiBlocksAsm(rk128 *[15][16]byte, nr int, dst, src *byte, nBlocks int)

func newFastAESGCM(key []byte) (cipher.AEAD, error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(blk)
}

type vaesBlockCipher struct {
	rk128 [15][16]byte
	nr    int
	std   cipher.Block
}

func newFastAESHP(key []byte) (cipher.Block, *vaesBlockCipher, error) {
	std, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, err
	}
	if !arm64HasAESHP || arm64HPForceFallback.Load() || (len(key) != 16 && len(key) != 32) {
		return std, nil, nil
	}
	mb := &vaesBlockCipher{std: std}
	mb.nr = expandAESRoundKeys128(key, &mb.rk128)
	var zero, want, got [16]byte
	std.Encrypt(want[:], zero[:])
	arm64AESECBMultiBlocksAsm(&mb.rk128, mb.nr, &got[0], &zero[0], 1)
	if got != want {
		return std, nil, nil
	}
	return std, mb, nil
}

// EncryptBlocks encrypts n contiguous 16-byte blocks from src into dst using
// 4-way pipelined ARMv8-A Crypto AES instructions (AESE + AESMC).
func (m *vaesBlockCipher) EncryptBlocks(dst, src []byte, n int) {
	if n <= 0 {
		return
	}
	arm64AESECBMultiBlocksAsm(&m.rk128, m.nr, &dst[0], &src[0], n)
}
