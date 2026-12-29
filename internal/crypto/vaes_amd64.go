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

// FIPS-197 AES forward S-box.
var aesSbox = [256]byte{
	0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
	0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
	0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
	0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
	0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
	0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
	0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
	0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
	0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
	0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
	0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
	0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
	0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
	0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
	0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
	0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
}

var aesRcon = [11]byte{0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36}

func expandAESRoundKeys(key []byte, rk256 *[15][32]byte) int {
	nk := len(key) / 4
	nr := nk + 6
	totalWords := 4 * (nr + 1)
	var w [60][4]byte
	for i := 0; i < nk; i++ {
		copy(w[i][:], key[4*i:4*i+4])
	}
	for i := nk; i < totalWords; i++ {
		t := w[i-1]
		if i%nk == 0 {
			t = [4]byte{
				aesSbox[t[1]] ^ aesRcon[i/nk],
				aesSbox[t[2]],
				aesSbox[t[3]],
				aesSbox[t[0]],
			}
		} else if nk > 6 && i%nk == 4 {
			t = [4]byte{
				aesSbox[t[0]],
				aesSbox[t[1]],
				aesSbox[t[2]],
				aesSbox[t[3]],
			}
		}
		for j := 0; j < 4; j++ {
			w[i][j] = w[i-nk][j] ^ t[j]
		}
	}
	for r := 0; r <= nr; r++ {
		for j := 0; j < 4; j++ {
			copy(rk256[r][4*j:4*j+4], w[4*r+j][:])
			copy(rk256[r][16+4*j:16+4*j+4], w[4*r+j][:])
		}
	}
	return nr
}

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
