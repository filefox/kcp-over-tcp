package kcp

import (
	"bytes"
	"crypto/subtle"
	"math/rand"
	"testing"
)

func TestGF256FieldTables(t *testing.T) {
	var seen [256]bool
	for i := 0; i < 255; i++ {
		v := gfExp[i]
		if v == 0 {
			t.Fatalf("gfExp[%d] == 0", i)
		}
		if seen[v] {
			t.Fatalf("duplicate gfExp value %d at %d", v, i)
		}
		seen[v] = true
		if gfExp[i+255] != v {
			t.Fatalf("gfExp[%d] != gfExp[%d]", i+255, i)
		}
		if gfLog[v] != byte(i) {
			t.Fatalf("gfLog[%d] = %d, want %d", v, gfLog[v], i)
		}
	}
	if gfInv[0] != 0 {
		t.Fatal("gfInv[0] != 0")
	}
	for x := 1; x < 256; x++ {
		if prod := gfMul(byte(x), gfInv[x]); prod != 1 {
			t.Fatalf("gfMul(%d, gfInv[%d]) = %d, want 1", x, x, prod)
		}
	}
}

func TestGF256SliceKernelsAndAliasing(t *testing.T) {
	defer func() {
		gf256ForceScalar.Store(false)
		gf256ForceSSSE3.Store(false)
		gf256ForceAVX2.Store(false)
	}()

	rng := rand.New(rand.NewSource(42))
	lengths := []int{0, 1, 7, 15, 16, 17, 31, 32, 33, 63, 64, 1350, 1499}
	modes := []struct {
		name   string
		scalar bool
		ssse3  bool
		avx2   bool
	}{
		{"scalar", true, false, false},
		{"ssse3", false, true, false},
		{"avx2", false, false, true},
		{"native", false, false, false},
	}

	for _, length := range lengths {
		srcBase := make([]byte, length+15)
		dstBase := make([]byte, length+15)
		rng.Read(srcBase)
		rng.Read(dstBase)

		for _, off := range []int{0, 1, 3, 7} {
			src := srcBase[off : off+length]
			initDst := append([]byte(nil), dstBase[off:off+length]...)

			for c := 0; c < 256; c++ {
				cb := byte(c)
				wantAdd := append([]byte(nil), initDst...)
				gfMulAddSliceGeneric(wantAdd, src, cb)
				wantMul := make([]byte, length)
				gfMulSliceGeneric(wantMul, src, cb)

				for _, m := range modes {
					gf256ForceScalar.Store(m.scalar)
					gf256ForceSSSE3.Store(m.ssse3)
					gf256ForceAVX2.Store(m.avx2)

					gotAdd := append([]byte(nil), initDst...)
					gfMulAddSlice(gotAdd, src, cb)
					if !bytes.Equal(gotAdd, wantAdd) {
						t.Fatalf("gfMulAddSlice mode=%s len=%d off=%d c=%d mismatch", m.name, length, off, c)
					}

					gotMul := make([]byte, length)
					gfMulSlice(gotMul, src, cb)
					if !bytes.Equal(gotMul, wantMul) {
						t.Fatalf("gfMulSlice mode=%s len=%d off=%d c=%d mismatch", m.name, length, off, c)
					}

					// Aliasing test: dst == src in-place scaling
					inplace := append([]byte(nil), src...)
					gfMulSlice(inplace, inplace, cb)
					if !bytes.Equal(inplace, wantMul) {
						t.Fatalf("gfMulSlice inplace mode=%s len=%d off=%d c=%d mismatch", m.name, length, off, c)
					}
				}
			}
		}
	}

	// Verify 2-way fused gfMulAdd2Slice across lengths, offsets, edge coeffs (0, 1), and random pairs.
	coeffPairs := [][2]byte{
		{0, 0}, {0, 1}, {1, 0}, {1, 1}, {0, 0x5a}, {0x5a, 0}, {1, 0xa5}, {0xa5, 1},
		{2, 3}, {0x53, 0xca}, {0xff, 0x80}, {0x7f, 0xfe},
	}
	for range 12 {
		coeffPairs = append(coeffPairs, [2]byte{byte(rng.Intn(256)), byte(rng.Intn(256))})
	}
	for _, length := range lengths {
		srcABase := make([]byte, length+15)
		srcBBase := make([]byte, length+15)
		dstBase := make([]byte, length+15)
		rng.Read(srcABase)
		rng.Read(srcBBase)
		rng.Read(dstBase)
		for _, off := range []int{0, 1, 3, 7} {
			srcA := srcABase[off : off+length]
			srcB := srcBBase[off : off+length]
			initDst := dstBase[off : off+length]
			for _, cp := range coeffPairs {
				want := append([]byte(nil), initDst...)
				gfMulAddSliceGeneric(want, srcA, cp[0])
				gfMulAddSliceGeneric(want, srcB, cp[1])
				for _, m := range modes {
					gf256ForceScalar.Store(m.scalar)
					gf256ForceSSSE3.Store(m.ssse3)
					gf256ForceAVX2.Store(m.avx2)
					got := append([]byte(nil), initDst...)
					gfMulAdd2Slice(got, srcA, srcB, cp[0], cp[1])
					if !bytes.Equal(got, want) {
						t.Fatalf("gfMulAdd2Slice mode=%s len=%d off=%d c=(%d,%d) mismatch",
							m.name, length, off, cp[0], cp[1])
					}
				}
			}
		}
	}

	// Verify dual-destination gfMulAdd1to2Slice across all ISA tiers.
	for _, length := range lengths {
		srcBase := make([]byte, length+15)
		d0Base := make([]byte, length+15)
		d1Base := make([]byte, length+15)
		rng.Read(srcBase)
		rng.Read(d0Base)
		rng.Read(d1Base)
		for _, off := range []int{0, 1, 3, 7} {
			src := srcBase[off : off+length]
			init0 := d0Base[off : off+length]
			init1 := d1Base[off : off+length]
			for _, cp := range coeffPairs {
				want0 := append([]byte(nil), init0...)
				want1 := append([]byte(nil), init1...)
				gfMulAddSliceGeneric(want0, src, cp[0])
				gfMulAddSliceGeneric(want1, src, cp[1])
				for _, m := range modes {
					gf256ForceScalar.Store(m.scalar)
					gf256ForceSSSE3.Store(m.ssse3)
					gf256ForceAVX2.Store(m.avx2)
					got0 := append([]byte(nil), init0...)
					got1 := append([]byte(nil), init1...)
					gfMulAdd1to2Slice(got0, got1, src, cp[0], cp[1])
					if !bytes.Equal(got0, want0) || !bytes.Equal(got1, want1) {
						t.Fatalf("gfMulAdd1to2Slice mode=%s len=%d off=%d c=(%d,%d) mismatch",
							m.name, length, off, cp[0], cp[1])
					}
				}
			}
		}
	}
}

func isMatrixInvertibleGF256(mat [][]byte) bool {
	n := len(mat)
	a := make([][]byte, n)
	for i := range n {
		a[i] = append([]byte(nil), mat[i]...)
	}
	for col := 0; col < n; col++ {
		piv := -1
		for r := col; r < n; r++ {
			if a[r][col] != 0 {
				piv = r
				break
			}
		}
		if piv < 0 {
			return false
		}
		if piv != col {
			a[col], a[piv] = a[piv], a[col]
		}
		inv := gfInv[a[col][col]]
		for j := col; j < n; j++ {
			a[col][j] = gfMul(a[col][j], inv)
		}
		for r := col + 1; r < n; r++ {
			f := a[r][col]
			if f == 0 {
				continue
			}
			for j := col; j < n; j++ {
				a[r][j] ^= gfMul(f, a[col][j])
			}
		}
	}
	return true
}

func TestExtendedCauchyMDS(t *testing.T) {
	rng := rand.New(rand.NewSource(99))
	for trial := 0; trial < 300; trial++ {
		k := 1 + rng.Intn(16)
		baseSeq := rng.Uint32()
		// Pick k distinct column offsets inside a 128-packet window.
		cols := rng.Perm(128)[:k]
		// Pick k distinct repair IDs in [0..126], forcing row 0 (XOR) half the time.
		var rows []uint8
		if trial%2 == 0 {
			rows = append(rows, 0)
			for _, r := range rng.Perm(126)[:k-1] {
				rows = append(rows, uint8(r+1))
			}
		} else {
			for _, r := range rng.Perm(127)[:k] {
				rows = append(rows, uint8(r))
			}
		}
		mat := make([][]byte, k)
		for i := 0; i < k; i++ {
			mat[i] = make([]byte, k)
			for j := 0; j < k; j++ {
				seq := baseSeq + uint32(cols[j])
				if rows[i] == 0 {
					mat[i][j] = 1
				} else {
					mat[i][j] = gfInv[byte(seq&127)^byte(128+rows[i])]
				}
			}
		}
		if !isMatrixInvertibleGF256(mat) {
			t.Fatalf("Extended Cauchy matrix singular on trial=%d k=%d rows=%v cols=%v", trial, k, rows, cols)
		}
	}
}

func BenchmarkGF256MulAdd_1350B(b *testing.B) {
	dst := make([]byte, 1350)
	src := make([]byte, 1350)
	for i := range src {
		src[i] = byte(i*13 + 7)
	}
	defer func() {
		gf256ForceScalar.Store(false)
		gf256ForceSSSE3.Store(false)
	}()

	b.Run("AVX2", func(b *testing.B) {
		if !hasAVX2() {
			b.Skip("no AVX2")
		}
		gf256ForceScalar.Store(false)
		gf256ForceSSSE3.Store(false)
		b.SetBytes(1350)
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			gfMulAddSlice(dst, src, 0x5a)
		}
	})
	b.Run("SSSE3", func(b *testing.B) {
		if !hasSSSE3() {
			b.Skip("no SSSE3")
		}
		gf256ForceScalar.Store(false)
		gf256ForceSSSE3.Store(true)
		b.SetBytes(1350)
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			gfMulAddSlice(dst, src, 0x5a)
		}
	})
	b.Run("Scalar", func(b *testing.B) {
		gf256ForceScalar.Store(true)
		gf256ForceSSSE3.Store(false)
		b.SetBytes(1350)
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			gfMulAddSlice(dst, src, 0x5a)
		}
	})
	b.Run("XOR", func(b *testing.B) {
		b.SetBytes(1350)
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			subtle.XORBytes(dst, dst, src)
		}
	})
}

func BenchmarkGF256Kernels(b *testing.B) {
	dst0 := make([]byte, 1350)
	dst1 := make([]byte, 1350)
	src := make([]byte, 1350)
	for i := range src {
		src[i] = byte(i*17 + 5)
	}
	defer func() {
		gf256ForceScalar.Store(false)
		gf256ForceSSSE3.Store(false)
		gf256ForceAVX2.Store(false)
	}()

	b.Run("MulAdd_GFNI", func(b *testing.B) {
		if !hasGFNI() {
			b.Skip("no GFNI")
		}
		gf256ForceScalar.Store(false)
		gf256ForceSSSE3.Store(false)
		gf256ForceAVX2.Store(false)
		b.SetBytes(1350)
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			gfMulAddSlice(dst0, src, 0x5a)
		}
	})
	b.Run("MulAdd_AVX2", func(b *testing.B) {
		if !hasAVX2() {
			b.Skip("no AVX2")
		}
		gf256ForceScalar.Store(false)
		gf256ForceSSSE3.Store(false)
		gf256ForceAVX2.Store(true)
		b.SetBytes(1350)
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			gfMulAddSlice(dst0, src, 0x5a)
		}
	})
	b.Run("MulAdd_SSSE3", func(b *testing.B) {
		if !hasSSSE3() {
			b.Skip("no SSSE3")
		}
		gf256ForceScalar.Store(false)
		gf256ForceSSSE3.Store(true)
		gf256ForceAVX2.Store(false)
		b.SetBytes(1350)
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			gfMulAddSlice(dst0, src, 0x5a)
		}
	})
	b.Run("MulAdd_Scalar", func(b *testing.B) {
		gf256ForceScalar.Store(true)
		gf256ForceSSSE3.Store(false)
		gf256ForceAVX2.Store(false)
		b.SetBytes(1350)
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			gfMulAddSlice(dst0, src, 0x5a)
		}
	})
	b.Run("MulAdd1to2_Native", func(b *testing.B) {
		gf256ForceScalar.Store(false)
		gf256ForceSSSE3.Store(false)
		gf256ForceAVX2.Store(false)
		b.SetBytes(1350 * 2)
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			gfMulAdd1to2Slice(dst0, dst1, src, 0x5a, 0xa5)
		}
	})
}
