//go:build !((amd64 || arm64) && !purego && !noasm)

package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"sync/atomic"
)

var (
	vaesHasGCM        = false
	vaesForceFallback atomic.Bool
)

func newFastAESGCM(key []byte) (cipher.AEAD, error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(blk)
}

type vaesBlockCipher struct{}

func newFastAESHP(key []byte) (cipher.Block, *vaesBlockCipher, error) {
	std, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, err
	}
	return std, nil, nil
}

func (m *vaesBlockCipher) EncryptBlocks(dst, src []byte, n int) {}
