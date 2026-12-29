//go:build amd64 && !purego && !noasm

package crypto

import (
	"bytes"
	"crypto/aes"
	"math/rand"
	"testing"
)

func TestAESNIBatchedHPDifferentialAndZeroAlloc(t *testing.T) {
	if !aesniHasHP {
		t.Skip("CPU lacks AES-NI")
	}
	defer func() {
		vaesForceFallback.Store(false)
		aesniForceFallback.Store(false)
	}()

	rng := rand.New(rand.NewSource(1337))
	for _, keyLen := range []int{16, 32} {
		key := make([]byte, keyLen)
		rng.Read(key)

		std, err := aes.NewCipher(key)
		if err != nil {
			t.Fatalf("aes.NewCipher(%d): %v", keyLen, err)
		}

		// Force VAES off so newFastAESHP selects the 128-bit AES-NI path.
		vaesForceFallback.Store(true)
		aesniForceFallback.Store(false)
		_, mb, err := newFastAESHP(key)
		if err != nil || mb == nil {
			t.Fatalf("expected AES-NI batched HP cipher for keyLen=%d, got mb=%v err=%v", keyLen, mb, err)
		}
		if mb.useVAES {
			t.Fatalf("expected useVAES=false when vaesForceFallback=true")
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
				t.Fatalf("AES-NI EncryptBlocks mismatch keyLen=%d nBlocks=%d", keyLen, nBlocks)
			}

			// In-place aliasing check (dst == src).
			inplace := append([]byte(nil), src...)
			mb.EncryptBlocks(inplace, inplace, nBlocks)
			if !bytes.Equal(inplace, want) {
				t.Fatalf("AES-NI EncryptBlocks in-place mismatch keyLen=%d nBlocks=%d", keyLen, nBlocks)
			}
		}

		src := make([]byte, 32*16)
		dst := make([]byte, 32*16)
		if allocs := testing.AllocsPerRun(50, func() {
			mb.EncryptBlocks(dst, src, 32)
		}); allocs != 0 {
			t.Fatalf("expected 0 allocs/op for AES-NI EncryptBlocks, got %.1f", allocs)
		}
	}
}

func BenchmarkBatchedHP32Blocks(b *testing.B) {
	key := make([]byte, 16)
	for i := range key {
		key[i] = byte(i + 1)
	}
	src := make([]byte, 32*16)
	dst := make([]byte, 32*16)
	for i := range src {
		src[i] = byte(i*17 + 3)
	}
	defer func() {
		vaesForceFallback.Store(false)
		aesniForceFallback.Store(false)
	}()

	b.Run("VAES256_32blk", func(b *testing.B) {
		if !vaesHasGCM {
			b.Skip("no VAES")
		}
		vaesForceFallback.Store(false)
		_, mb, _ := newFastAESHP(key)
		b.SetBytes(int64(len(src)))
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			mb.EncryptBlocks(dst, src, 32)
		}
	})

	b.Run("AESNI128_32blk", func(b *testing.B) {
		if !aesniHasHP {
			b.Skip("no AES-NI")
		}
		vaesForceFallback.Store(true)
		aesniForceFallback.Store(false)
		_, mb, _ := newFastAESHP(key)
		b.SetBytes(int64(len(src)))
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			mb.EncryptBlocks(dst, src, 32)
		}
	})

	b.Run("StdlibLoop_32blk", func(b *testing.B) {
		std, _ := aes.NewCipher(key)
		b.SetBytes(int64(len(src)))
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			for k := 0; k < 32; k++ {
				std.Encrypt(dst[k*16:(k+1)*16], src[k*16:(k+1)*16])
			}
		}
	})
}
