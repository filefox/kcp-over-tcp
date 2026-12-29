//go:build amd64 && !purego && !noasm

package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"sync/atomic"

	"github.com/klauspost/cpuid/v2"
)

var (
	vaesHasGCM = cpuid.CPU.Has(cpuid.AVX2) &&
		cpuid.CPU.Has(cpuid.VAES) &&
		cpuid.CPU.Has(cpuid.VPCLMULQDQ) &&
		cpuid.CPU.Has(cpuid.SSSE3) &&
		cpuid.CPU.Has(cpuid.SSE4)
	aesniHasHP         = cpuid.CPU.Has(cpuid.AESNI)
	vaesForceFallback  atomic.Bool
	aesniForceFallback atomic.Bool
	errAuthOpen        = errors.New("cipher: message authentication failed")
)

//go:noescape
func vaesCTRBlocksAsm(rk256 *[15][32]byte, nr int, nonce *[12]byte, tagMask *[16]byte, dst, src *byte, n int)

//go:noescape
func vaesECBMultiBlocksAsm(rk256 *[15][32]byte, nr int, dst, src *byte, nBlocks int)

//go:noescape
func aesniECBMultiBlocksAsm(rk256 *[15][32]byte, nr int, dst, src *byte, nBlocks int)

//go:noescape
func vpclmulGHASHUpdateAsm(tbl *[8][32]byte, state *[16]byte, data *byte, n int)

// clmul64 performs a 64x64->128-bit carry-less multiplication in GF(2)[x].
func clmul64(a, b uint64) (lo, hi uint64) {
	for i := uint(0); i < 64; i++ {
		if (b>>i)&1 != 0 {
			lo ^= a << i
			if i > 0 {
				hi ^= a >> (64 - i)
			}
		}
	}
	return lo, hi
}

// ghashMulReflected computes a * b in the reflected GF(2^128) field where inputs
// are already multiplied by 2 mod x^128 + x^127 + x^126 + x^121 + 1 (Gueron & Kounavis 2010).
func ghashMulReflected(a, b [2]uint64) [2]uint64 {
	l0, l1 := clmul64(a[0], b[0])
	h0, h1 := clmul64(a[1], b[1])
	m0, m1 := clmul64(a[0]^a[1], b[0]^b[1])
	m0 ^= l0 ^ h0
	m1 ^= l1 ^ h1
	l1 ^= m0
	h0 ^= m1

	const polyHi = uint64(0xc200000000000000)
	t0, t1 := clmul64(l0, polyHi)
	x0 := l1 ^ t0
	x1 := l0 ^ t1
	u0, u1 := clmul64(x0, polyHi)
	return [2]uint64{
		h0 ^ x1 ^ u0,
		h1 ^ x0 ^ u1,
	}
}

// buildGHASHTable8 computes reflected H^1..H^8 (each in the 2*H domain) and packs
// them with Karatsuba mid terms into 8 256-bit YMM table entries:
//
//	tbl[0] = [H^8, H^7], tbl[1] = [H^8.mid, H^7.mid]
//	tbl[2] = [H^6, H^5], tbl[3] = [H^6.mid, H^5.mid]
//	tbl[4] = [H^4, H^3], tbl[5] = [H^4.mid, H^3.mid]
//	tbl[6] = [H^2, H^1], tbl[7] = [H^2.mid, H^1.mid]
func buildGHASHTable8(hRaw [16]byte, tbl *[8][32]byte) {
	// Byte-swap hRaw into little-endian 128-bit polynomial representation.
	var h [2]uint64
	var rev [16]byte
	for i := 0; i < 16; i++ {
		rev[i] = hRaw[15-i]
	}
	h[0] = binary.LittleEndian.Uint64(rev[0:8])
	h[1] = binary.LittleEndian.Uint64(rev[8:16])

	// Multiply by x (<< 1) and reduce modulo reflected poly (hi=0xc200..., lo=1).
	carry := h[1] >> 63
	h[1] = (h[1] << 1) | (h[0] >> 63)
	h[0] <<= 1
	if carry != 0 {
		h[0] ^= 1
		h[1] ^= 0xc200000000000000
	}

	var pow [8][2]uint64
	pow[0] = h
	for i := 1; i < 8; i++ {
		pow[i] = ghashMulReflected(pow[i-1], h)
	}

	putPair := func(slot int, lo, hi [2]uint64) {
		binary.LittleEndian.PutUint64(tbl[slot][0:8], lo[0])
		binary.LittleEndian.PutUint64(tbl[slot][8:16], lo[1])
		binary.LittleEndian.PutUint64(tbl[slot][16:24], hi[0])
		binary.LittleEndian.PutUint64(tbl[slot][24:32], hi[1])

		binary.LittleEndian.PutUint64(tbl[slot+1][0:8], lo[0]^lo[1])
		binary.LittleEndian.PutUint64(tbl[slot+1][8:16], 0)
		binary.LittleEndian.PutUint64(tbl[slot+1][16:24], hi[0]^hi[1])
		binary.LittleEndian.PutUint64(tbl[slot+1][24:32], 0)
	}
	putPair(0, pow[7], pow[6])
	putPair(2, pow[5], pow[4])
	putPair(4, pow[3], pow[2])
	putPair(6, pow[1], pow[0])
}

type vaesGCM struct {
	rk256 [15][32]byte
	nr    int
	tbl   [8][32]byte
}

func newFastAESGCM(key []byte) (cipher.AEAD, error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	if !vaesHasGCM || vaesForceFallback.Load() || (len(key) != 16 && len(key) != 32) {
		return cipher.NewGCM(blk)
	}
	g := &vaesGCM{}
	g.nr = expandAESRoundKeys(key, &g.rk256)

	var zero, wantH, gotH [16]byte
	blk.Encrypt(wantH[:], zero[:])
	vaesECBMultiBlocksAsm(&g.rk256, g.nr, &gotH[0], &zero[0], 1)
	if gotH != wantH {
		// Safety self-test guard: never risk wrong ciphertext on unexpected ISA/expansion mismatch.
		return cipher.NewGCM(blk)
	}
	buildGHASHTable8(gotH, &g.tbl)
	return g, nil
}

func (g *vaesGCM) NonceSize() int { return 12 }
func (g *vaesGCM) Overhead() int  { return 16 }

func (g *vaesGCM) ghashUpdate(state *[16]byte, data []byte) {
	n := len(data)
	if n == 0 {
		return
	}
	full := n &^ 15
	if full > 0 {
		vpclmulGHASHUpdateAsm(&g.tbl, state, &data[0], full)
	}
	if rem := n - full; rem > 0 {
		var padB [16]byte
		copy(padB[:], data[full:])
		vpclmulGHASHUpdateAsm(&g.tbl, state, &padB[0], 16)
	}
}

func (g *vaesGCM) ghashFinalize(state *[16]byte, mask *[16]byte, aadLen, dataLen int, out *[16]byte) {
	var lenB [16]byte
	binary.BigEndian.PutUint64(lenB[0:8], uint64(aadLen)*8)
	binary.BigEndian.PutUint64(lenB[8:16], uint64(dataLen)*8)
	vpclmulGHASHUpdateAsm(&g.tbl, state, &lenB[0], 16)
	// Byte-swap state into big-endian GCM tag order and XOR with tagMask.
	lo := binary.LittleEndian.Uint64(state[0:8])
	hi := binary.LittleEndian.Uint64(state[8:16])
	binary.BigEndian.PutUint64(out[0:8], hi)
	binary.BigEndian.PutUint64(out[8:16], lo)
	binary.LittleEndian.PutUint64(out[0:8], binary.LittleEndian.Uint64(out[0:8])^binary.LittleEndian.Uint64(mask[0:8]))
	binary.LittleEndian.PutUint64(out[8:16], binary.LittleEndian.Uint64(out[8:16])^binary.LittleEndian.Uint64(mask[8:16]))
}

func sliceForAppend(in []byte, n int) (head, tail []byte) {
	if total := len(in) + n; cap(in) >= total {
		head = in[:total]
	} else {
		head = make([]byte, total)
		copy(head, in)
	}
	tail = head[len(in):]
	return
}

func (g *vaesGCM) Seal(dst, nonce, plaintext, additionalData []byte) []byte {
	if len(nonce) != 12 {
		panic("crypto/cipher: incorrect nonce length given to GCM")
	}
	var nonceB [12]byte
	var state, mask, tag [16]byte
	copy(nonceB[:], nonce)
	ret, out := sliceForAppend(dst, len(plaintext)+16)

	if len(plaintext) > 0 {
		vaesCTRBlocksAsm(&g.rk256, g.nr, &nonceB, &mask, &out[0], &plaintext[0], len(plaintext))
	} else {
		vaesCTRBlocksAsm(&g.rk256, g.nr, &nonceB, &mask, nil, nil, 0)
	}

	g.ghashUpdate(&state, additionalData)
	g.ghashUpdate(&state, out[:len(plaintext)])
	g.ghashFinalize(&state, &mask, len(additionalData), len(plaintext), &tag)
	copy(out[len(plaintext):], tag[:])
	return ret
}

func (g *vaesGCM) Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error) {
	if len(nonce) != 12 {
		panic("crypto/cipher: incorrect nonce length given to GCM")
	}
	if len(ciphertext) < 16 {
		return nil, errAuthOpen
	}
	var nonceB [12]byte
	var state, mask, gotTag [16]byte
	copy(nonceB[:], nonce)
	ctLen := len(ciphertext) - 16
	ct := ciphertext[:ctLen]
	wantTag := ciphertext[ctLen:]

	g.ghashUpdate(&state, additionalData)
	g.ghashUpdate(&state, ct)

	ret, out := sliceForAppend(dst, ctLen)
	if ctLen > 0 {
		vaesCTRBlocksAsm(&g.rk256, g.nr, &nonceB, &mask, &out[0], &ct[0], ctLen)
	} else {
		vaesCTRBlocksAsm(&g.rk256, g.nr, &nonceB, &mask, nil, nil, 0)
	}

	g.ghashFinalize(&state, &mask, len(additionalData), ctLen, &gotTag)
	if subtle.ConstantTimeCompare(gotTag[:], wantTag) != 1 {
		clear(out)
		return nil, errAuthOpen
	}
	return ret, nil
}

type vaesBlockCipher struct {
	rk256   [15][32]byte
	nr      int
	useVAES bool
	std     cipher.Block
}

func newFastAESHP(key []byte) (cipher.Block, *vaesBlockCipher, error) {
	std, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, err
	}
	if len(key) != 16 && len(key) != 32 {
		return std, nil, nil
	}
	useVAES := vaesHasGCM && !vaesForceFallback.Load()
	useAESNI := !useVAES && aesniHasHP && !aesniForceFallback.Load()
	if !useVAES && !useAESNI {
		return std, nil, nil
	}
	mb := &vaesBlockCipher{std: std, useVAES: useVAES}
	mb.nr = expandAESRoundKeys(key, &mb.rk256)
	var zero, want, got [16]byte
	std.Encrypt(want[:], zero[:])
	if useVAES {
		vaesECBMultiBlocksAsm(&mb.rk256, mb.nr, &got[0], &zero[0], 1)
	} else {
		aesniECBMultiBlocksAsm(&mb.rk256, mb.nr, &got[0], &zero[0], 1)
	}
	if got != want {
		return std, nil, nil
	}
	return std, mb, nil
}

// EncryptBlocks encrypts n contiguous 16-byte blocks from src into dst using
// 256-bit VAES when available, or 4-way pipelined 128-bit AES-NI on older x86-64 CPUs.
func (m *vaesBlockCipher) EncryptBlocks(dst, src []byte, n int) {
	if n <= 0 {
		return
	}
	if m.useVAES {
		vaesECBMultiBlocksAsm(&m.rk256, m.nr, &dst[0], &src[0], n)
	} else {
		aesniECBMultiBlocksAsm(&m.rk256, m.nr, &dst[0], &src[0], n)
	}
}
