//go:build arm64 && !purego && !noasm

package crypto

import (
	"bytes"
	"crypto/aes"
	"math/rand"
	"testing"
)

func TestARM64BatchedHPDifferentialAndZeroAlloc(t *testing.T) {
	if !arm64HasAESHP {
		t.Skip("CPU lacks ARMv8 AES extension")
	}
	defer arm64HPForceFallback.Store(false)

	rng := rand.New(rand.NewSource(2026))
	for _, keyLen := range []int{16, 32} {
		key := make([]byte, keyLen)
		rng.Read(key)

		std, err := aes.NewCipher(key)
		if err != nil {
			t.Fatalf("aes.NewCipher(%d): %v", keyLen, err)
		}
		_, mb, err := newFastAESHP(key)
		if err != nil || mb == nil {
			t.Fatalf("expected ARM64 batched HP cipher for keyLen=%d, got mb=%v err=%v", keyLen, mb, err)
		}

		for _, nBlocks := range []int{0, 1, 2, 3, 4, 5, 7, 8, 9, 15, 16, 17, 32, 64} {
			src := make([]byte, nBlocks*16)
			rng.Read(src)
			want := make([]byte, nBlocks*16)
			for i := 0; i < nBlocks; i++ {
				std.Encrypt(want[i*16:(i+1)*16], src[i*16:(i+1)*16])
			}
			got := make([]byte, nBlocks*16)
			mb.EncryptBlocks(got, src, nBlocks)
			if !bytes.Equal(got, want) {
				t.Fatalf("ARM64 EncryptBlocks mismatch keyLen=%d nBlocks=%d", keyLen, nBlocks)
			}

			inplace := append([]byte(nil), src...)
			mb.EncryptBlocks(inplace, inplace, nBlocks)
			if !bytes.Equal(inplace, want) {
				t.Fatalf("ARM64 EncryptBlocks in-place mismatch keyLen=%d nBlocks=%d", keyLen, nBlocks)
			}
		}

		src := make([]byte, 32*16)
		dst := make([]byte, 32*16)
		if allocs := testing.AllocsPerRun(50, func() {
			mb.EncryptBlocks(dst, src, 32)
		}); allocs != 0 {
			t.Fatalf("expected 0 allocs/op for ARM64 EncryptBlocks, got %.1f", allocs)
		}
	}
}
