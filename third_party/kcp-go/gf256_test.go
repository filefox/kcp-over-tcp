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

func TestGF256CauchyFusedMatchesReference(t *testing.T) {
	defer func() {
		gf256ForceScalar.Store(false)
		gf256ForceSSSE3.Store(false)
		gf256ForceAVX2.Store(false)
	}()

	const maxSrc = 44
	const maxBytes = 1455
	var srcBufs [maxSrc][maxBytes]byte
	var srcPtrs [maxSrc]*byte
	var c0 [maxSrc]byte
	var c1 [maxSrc]byte
	for i := 0; i < maxSrc; i++ {
		srcPtrs[i] = &srcBufs[i][0]
		c0[i] = streamCoeff(1, uint32(i+1))
		c1[i] = streamCoeff(2, uint32(i+1))
		if i == 5 {
			c0[i] = 1
		}
		if i == 7 {
			c1[i] = 0
		}
		for j := 0; j < maxBytes; j++ {
			srcBufs[i][j] = byte((i*37 + j*13 + 11) ^ (j >> 2))
		}
	}

	modes := []struct {
		name  string
		avail bool
		scal  bool
		ssse3 bool
		avx2  bool
	}{
		{"Scalar", true, true, false, false},
		{"SSSE3", hasSSSE3(), false, true, false},
		{"AVX2", hasAVX2(), false, false, true},
		{"GFNI", hasGFNI(), false, false, false},
	}

	ref1 := make([]byte, maxBytes)
	ref2a := make([]byte, maxBytes)
	ref2b := make([]byte, maxBytes)
	got1 := make([]byte, maxBytes)
	got2a := make([]byte, maxBytes)
	got2b := make([]byte, maxBytes)

	for _, nSrc := range []int{1, 2, 7, 28, 44} {
		for _, nBytes := range []int{16, 32, 64, 128, 1350, 1408, 1455} {
			gfCauchy1SliceGeneric(ref1[:nBytes], srcPtrs[:nSrc], c0[:nSrc], nBytes)
			gfCauchy2SliceGeneric(ref2a[:nBytes], ref2b[:nBytes], srcPtrs[:nSrc], c0[:nSrc], c1[:nSrc], nBytes)
			for _, m := range modes {
				if !m.avail {
					continue
				}
				gf256ForceScalar.Store(m.scal)
				gf256ForceSSSE3.Store(m.ssse3)
				gf256ForceAVX2.Store(m.avx2)

				for j := 0; j < nBytes; j++ {
					got1[j] = 0xAA
					got2a[j] = 0x55
					got2b[j] = 0xCC
				}
				gfCauchy1Slice(got1[:nBytes], srcPtrs[:nSrc], c0[:nSrc], nBytes)
				gfCauchy2Slice(got2a[:nBytes], got2b[:nBytes], srcPtrs[:nSrc], c0[:nSrc], c1[:nSrc], nBytes)
				if !bytes.Equal(got1[:nBytes], ref1[:nBytes]) {
					t.Fatalf("gfCauchy1Slice mismatch mode=%s nSrc=%d nBytes=%d", m.name, nSrc, nBytes)
				}
				if !bytes.Equal(got2a[:nBytes], ref2a[:nBytes]) || !bytes.Equal(got2b[:nBytes], ref2b[:nBytes]) {
					t.Fatalf("gfCauchy2Slice mismatch mode=%s nSrc=%d nBytes=%d", m.name, nSrc, nBytes)
				}
			}
		}
	}

	gf256ForceScalar.Store(false)
	gf256ForceSSSE3.Store(false)
	gf256ForceAVX2.Store(false)
	if allocs := testing.AllocsPerRun(20, func() {
		gfCauchy1Slice(got1[:1408], srcPtrs[:28], c0[:28], 1408)
		gfCauchy2Slice(got2a[:1408], got2b[:1408], srcPtrs[:28], c0[:28], c1[:28], 1408)
	}); allocs != 0 {
		t.Fatalf("expected 0 allocs/op for fused Cauchy kernels, got %.1f", allocs)
	}

	// Verify 1-to-4 fused Cauchy kernel across all SIMD tiers and sizes.
	c2 := make([]byte, maxSrc)
	c3 := make([]byte, maxSrc)
	for i := 0; i < maxSrc; i++ {
		c2[i] = streamCoeff(3, uint32(i+1))
		c3[i] = streamCoeff(4, uint32(i+1))
	}
	ref4 := [4][]byte{make([]byte, maxBytes), make([]byte, maxBytes), make([]byte, maxBytes), make([]byte, maxBytes)}
	got4 := [4][]byte{make([]byte, maxBytes), make([]byte, maxBytes), make([]byte, maxBytes), make([]byte, maxBytes)}
	for _, nSrc := range []int{1, 2, 7, 28, 44} {
		for _, nBytes := range []int{16, 31, 32, 33, 64, 1350, 1408, 1455} {
			gfCauchy4SliceGeneric(ref4[0][:nBytes], ref4[1][:nBytes], ref4[2][:nBytes], ref4[3][:nBytes], srcPtrs[:nSrc], c0[:nSrc], c1[:nSrc], c2[:nSrc], c3[:nSrc], nBytes)
			for _, m := range modes {
				if !m.avail {
					continue
				}
				gf256ForceScalar.Store(m.scal)
				gf256ForceSSSE3.Store(m.ssse3)
				gf256ForceAVX2.Store(m.avx2)
				for o := 0; o < 4; o++ {
					for j := 0; j < nBytes; j++ {
						got4[o][j] = byte(0x33 + o)
					}
				}
				gfCauchy4Slice(got4[0][:nBytes], got4[1][:nBytes], got4[2][:nBytes], got4[3][:nBytes], srcPtrs[:nSrc], c0[:nSrc], c1[:nSrc], c2[:nSrc], c3[:nSrc], nBytes)
				for o := 0; o < 4; o++ {
					if !bytes.Equal(got4[o][:nBytes], ref4[o][:nBytes]) {
						t.Fatalf("gfCauchy4Slice mismatch mode=%s out=%d nSrc=%d nBytes=%d", m.name, o, nSrc, nBytes)
					}
				}
			}
		}
	}
	gf256ForceScalar.Store(false)
	gf256ForceSSSE3.Store(false)
	gf256ForceAVX2.Store(false)
	if allocs := testing.AllocsPerRun(20, func() {
		gfCauchy4Slice(got4[0][:1408], got4[1][:1408], got4[2][:1408], got4[3][:1408], srcPtrs[:28], c0[:28], c1[:28], c2[:28], c3[:28], 1408)
	}); allocs != 0 {
		t.Fatalf("expected 0 allocs/op for gfCauchy4Slice, got %.1f", allocs)
	}
}

func TestSegmentHeapBitmapAndWrap(t *testing.T) {
	h := newSegmentHeap()
	// Wrap-around sequence numbers across uint32 boundary.
	base := uint32(0xFFFFF800)
	order := []uint32{base + 50, base + 10, base + 4096, base + 1, base + 1024, base + 40000, base + 5}
	for _, sn := range order {
		if h.Has(sn) {
			t.Fatalf("unexpected Has(%d) before Push", sn)
		}
		h.Push(segment{sn: sn})
		if !h.Has(sn) {
			t.Fatalf("missing Has(%d) after Push", sn)
		}
	}
	// Duplicate / distant sequence checks.
	if h.Has(base + 32768 + 10) {
		t.Fatalf("false positive modulo 32768 alias for sn+32768")
	}
	want := []uint32{base + 1, base + 5, base + 10, base + 50, base + 1024, base + 4096, base + 40000}
	for _, w := range want {
		got := h.Pop()
		if got.sn != w {
			t.Fatalf("Pop got sn=%d want %d", got.sn, w)
		}
		if h.Has(w) {
			t.Fatalf("Has(%d) still true after Pop", w)
		}
	}
	if h.Len() != 0 {
		t.Fatalf("Len=%d want 0", h.Len())
	}
}

func BenchmarkGF256Cauchy28(b *testing.B) {
	const nSrc = 28
	const nBytes = 1408 // 22 * 64B (typical 1350B KCP packet padded to 64B)
	var srcBufs [nSrc][nBytes]byte
	var srcPtrs [nSrc]*byte
	var c0 [nSrc]byte
	var c1 [nSrc]byte
	for i := 0; i < nSrc; i++ {
		srcPtrs[i] = &srcBufs[i][0]
		c0[i] = streamCoeff(1, uint32(i+1))
		c1[i] = streamCoeff(2, uint32(i+1))
		for j := 0; j < nBytes; j++ {
			srcBufs[i][j] = byte(i*19 + j*7 + 3)
		}
	}
	dst0 := make([]byte, nBytes)
	dst1 := make([]byte, nBytes)
	defer func() {
		gf256ForceScalar.Store(false)
		gf256ForceSSSE3.Store(false)
		gf256ForceAVX2.Store(false)
	}()

	run2 := func(name string, ok bool, scal, ssse3, avx2 bool) {
		b.Run(name, func(b *testing.B) {
			if !ok {
				b.Skip("unsupported ISA")
			}
			gf256ForceScalar.Store(scal)
			gf256ForceSSSE3.Store(ssse3)
			gf256ForceAVX2.Store(avx2)
			b.SetBytes(nBytes * 2)
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				gfCauchy2Slice(dst0, dst1, srcPtrs[:], c0[:], c1[:], nBytes)
			}
		})
	}
	run1 := func(name string, ok bool, scal, ssse3, avx2 bool) {
		b.Run(name, func(b *testing.B) {
			if !ok {
				b.Skip("unsupported ISA")
			}
			gf256ForceScalar.Store(scal)
			gf256ForceSSSE3.Store(ssse3)
			gf256ForceAVX2.Store(avx2)
			b.SetBytes(nBytes)
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				gfCauchy1Slice(dst0, srcPtrs[:], c0[:], nBytes)
			}
		})
	}

	run2("Cauchy2_GFNI", hasGFNI(), false, false, false)
	run2("Cauchy2_AVX2", hasAVX2(), false, false, true)
	run2("Cauchy2_SSSE3", hasSSSE3(), false, true, false)
	run1("Cauchy1_GFNI", hasGFNI(), false, false, false)
	run1("Cauchy1_AVX2", hasAVX2(), false, false, true)

	var c2, c3 [nSrc]byte
	for i := 0; i < nSrc; i++ {
		c2[i] = streamCoeff(3, uint32(i+1))
		c3[i] = streamCoeff(4, uint32(i+1))
	}
	dst2 := make([]byte, nBytes)
	dst3 := make([]byte, nBytes)
	run4 := func(name string, ok bool, scal, ssse3, avx2 bool) {
		b.Run(name, func(b *testing.B) {
			if !ok {
				b.Skip("unsupported ISA")
			}
			gf256ForceScalar.Store(scal)
			gf256ForceSSSE3.Store(ssse3)
			gf256ForceAVX2.Store(avx2)
			b.SetBytes(nBytes * 4)
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				gfCauchy4Slice(dst0, dst1, dst2, dst3, srcPtrs[:], c0[:], c1[:], c2[:], c3[:], nBytes)
			}
		})
	}
	run4("Cauchy4_GFNI", hasGFNI(), false, false, false)
	run4("Cauchy4_AVX2", hasAVX2(), false, false, true)
	run4("Cauchy4_SSSE3", hasSSSE3(), false, true, false)
}
