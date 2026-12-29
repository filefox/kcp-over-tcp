//go:build amd64 && !purego && !noasm

package crypto

import (
	"bytes"
	"crypto/aes"
	"math/rand"
	"testing"
)

func TestVAESGCMDifferentialAndZeroAlloc(t *testing.T) {
	if !vaesHasGCM {
		t.Skip("CPU lacks AVX2+VAES+VPCLMULQDQ")
	}
	for _, keyLen := range []int{16, 32} {
		key := make([]byte, keyLen)
		for i := range key {
			key[i] = byte(i*17 + 3)
		}
		vaesForceFallback.Store(true)
		refAEAD, err := newFastAESGCM(key)
		vaesForceFallback.Store(false)
		if err != nil {
			t.Fatalf("ref newFastAESGCM(%d): %v", keyLen, err)
		}
		fastAEAD, err := newFastAESGCM(key)
		if err != nil {
			t.Fatalf("fast newFastAESGCM(%d): %v", keyLen, err)
		}
		if _, ok := fastAEAD.(*vaesGCM); !ok {
			t.Fatalf("expected *vaesGCM for keyLen=%d, got %T", keyLen, fastAEAD)
		}

		var nonce [12]byte
		for i := range nonce {
			nonce[i] = byte(0xA0 + i)
		}

		ptLens := []int{0, 1, 7, 8, 9, 15, 16, 17, 31, 32, 33, 47, 48, 63, 64, 127, 128, 129, 143, 144, 145, 255, 256, 272, 1000, 1350, 1431, 1435, 4096}
		aadLens := []int{0, 1, 9, 13, 16, 17, 64}
		for _, ptLen := range ptLens {
			pt := make([]byte, ptLen)
			for i := range pt {
				pt[i] = byte((i*29 + ptLen) & 0xFF)
			}
			for _, aadLen := range aadLens {
				aad := make([]byte, aadLen)
				for i := range aad {
					aad[i] = byte((i*13 + aadLen) & 0xFF)
				}
				wantCT := refAEAD.Seal(nil, nonce[:], pt, aad)
				gotCT := fastAEAD.Seal(nil, nonce[:], pt, aad)
				if !bytes.Equal(gotCT, wantCT) {
					t.Fatalf("keyLen=%d ptLen=%d aadLen=%d Seal mismatch:\n got=%x\nwant=%x", keyLen, ptLen, aadLen, gotCT, wantCT)
				}

				inPlace := make([]byte, ptLen, ptLen+16)
				copy(inPlace, pt)
				inPlaceCT := fastAEAD.Seal(inPlace[:0], nonce[:], inPlace, aad)
				if !bytes.Equal(inPlaceCT, wantCT) {
					t.Fatalf("keyLen=%d ptLen=%d aadLen=%d in-place Seal mismatch", keyLen, ptLen, aadLen)
				}

				gotPT, err := fastAEAD.Open(nil, nonce[:], wantCT, aad)
				if err != nil || !bytes.Equal(gotPT, pt) {
					t.Fatalf("keyLen=%d ptLen=%d aadLen=%d Open failed: err=%v len=%d", keyLen, ptLen, aadLen, err, len(gotPT))
				}

				inPlaceOpen := append([]byte(nil), wantCT...)
				gotPT2, err := fastAEAD.Open(inPlaceOpen[:0], nonce[:], inPlaceOpen, aad)
				if err != nil || !bytes.Equal(gotPT2, pt) {
					t.Fatalf("keyLen=%d ptLen=%d aadLen=%d in-place Open failed: err=%v", keyLen, ptLen, aadLen, err)
				}

				badCT := append([]byte(nil), wantCT...)
				badCT[len(badCT)-1] ^= 0x01
				dstBuf := make([]byte, 0, ptLen)
				if _, err := fastAEAD.Open(dstBuf, nonce[:], badCT, aad); err == nil {
					t.Fatalf("keyLen=%d ptLen=%d aadLen=%d tampered tag accepted", keyLen, ptLen, aadLen)
				}

				refPT, err := refAEAD.Open(nil, nonce[:], gotCT, aad)
				if err != nil || !bytes.Equal(refPT, pt) {
					t.Fatalf("keyLen=%d ptLen=%d aadLen=%d stdlib rejected vaes ciphertext: %v", keyLen, ptLen, aadLen, err)
				}
			}
		}

		var aad [13]byte
		pt := make([]byte, 1350)
		ctBuf := make([]byte, 0, 1350+16)
		ptBuf := make([]byte, 0, 1350)
		allocs := testing.AllocsPerRun(500, func() {
			ct := fastAEAD.Seal(ctBuf[:0], nonce[:], pt, aad[:])
			if _, err := fastAEAD.Open(ptBuf[:0], nonce[:], ct, aad[:]); err != nil {
				t.Fatal(err)
			}
		})
		if allocs != 0 {
			t.Fatalf("keyLen=%d vaesGCM Seal+Open allocs=%v, want 0", keyLen, allocs)
		}
	}

	var hpKey [32]byte
	for i := range hpKey {
		hpKey[i] = byte(255 - i*3)
	}
	stdBlk, mb, err := newFastAESHP(hpKey[:])
	if err != nil || mb == nil {
		t.Fatalf("newFastAESHP: err=%v mb=%v", err, mb)
	}
	for n := 1; n <= 8; n++ {
		src := make([]byte, n*16)
		dst := make([]byte, n*16)
		for i := range src {
			src[i] = byte(i*7 + n)
		}
		mb.EncryptBlocks(dst, src, n)
		var want [16]byte
		for b := 0; b < n; b++ {
			stdBlk.Encrypt(want[:], src[b*16:b*16+16])
			if !bytes.Equal(dst[b*16:b*16+16], want[:]) {
				t.Fatalf("HP multiblock n=%d block=%d mismatch", n, b)
			}
		}
	}
}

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
