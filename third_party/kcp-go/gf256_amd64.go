//go:build amd64 && !noasm

package kcp

import "crypto/subtle"

//go:noescape
func gfMulAddAVX2(dst, src *byte, n int, lo, hi *byte)

//go:noescape
func gfMulAVX2(dst, src *byte, n int, lo, hi *byte)

//go:noescape
func gfMulAddSSSE3(dst, src *byte, n int, lo, hi *byte)

//go:noescape
func gfMulSSSE3(dst, src *byte, n int, lo, hi *byte)

//go:noescape
func gfMulAdd2AVX2(dst, srcA, srcB *byte, n int, loA, hiA, loB, hiB *byte)

//go:noescape
func gfMulAdd2SSSE3(dst, srcA, srcB *byte, n int, loA, hiA, loB, hiB *byte)

var (
	amd64HasAVX2  = hasAVX2()
	amd64HasSSSE3 = hasSSSE3()
)

func gf256SIMDLevel() int {
	if gf256ForceScalar.Load() {
		return 0
	}
	if !gf256ForceSSSE3.Load() && amd64HasAVX2 {
		return 2
	}
	if amd64HasSSSE3 {
		return 1
	}
	return 0
}

func gfMulAddSlice(dst, src []byte, c byte) {
	n := len(src)
	if n == 0 || c == 0 {
		return
	}
	if c == 1 {
		subtle.XORBytes(dst[:n], dst[:n], src)
		return
	}
	if !gf256ForceScalar.Load() {
		lo := &gfSplitLow[c][0]
		hi := &gfSplitHigh[c][0]
		if !gf256ForceSSSE3.Load() && amd64HasAVX2 && n >= 32 {
			vn := n &^ 31
			gfMulAddAVX2(&dst[0], &src[0], vn, lo, hi)
			if vn < n {
				gfMulAddSliceGeneric(dst[vn:n], src[vn:n], c)
			}
			return
		}
		if amd64HasSSSE3 && n >= 16 {
			vn := n &^ 15
			gfMulAddSSSE3(&dst[0], &src[0], vn, lo, hi)
			if vn < n {
				gfMulAddSliceGeneric(dst[vn:n], src[vn:n], c)
			}
			return
		}
	}
	gfMulAddSliceGeneric(dst[:n], src, c)
}

func gfMulSlice(dst, src []byte, c byte) {
	n := len(src)
	if n == 0 {
		return
	}
	if c == 0 {
		clear(dst[:n])
		return
	}
	if c == 1 {
		copy(dst[:n], src)
		return
	}
	if !gf256ForceScalar.Load() {
		lo := &gfSplitLow[c][0]
		hi := &gfSplitHigh[c][0]
		if !gf256ForceSSSE3.Load() && amd64HasAVX2 && n >= 32 {
			vn := n &^ 31
			gfMulAVX2(&dst[0], &src[0], vn, lo, hi)
			if vn < n {
				gfMulSliceGeneric(dst[vn:n], src[vn:n], c)
			}
			return
		}
		if amd64HasSSSE3 && n >= 16 {
			vn := n &^ 15
			gfMulSSSE3(&dst[0], &src[0], vn, lo, hi)
			if vn < n {
				gfMulSliceGeneric(dst[vn:n], src[vn:n], c)
			}
			return
		}
	}
	gfMulSliceGeneric(dst[:n], src, c)
}

func gfMulAdd2Slice(dst, srcA, srcB []byte, cA, cB byte) {
	if cA == 0 {
		gfMulAddSlice(dst, srcB, cB)
		return
	}
	if cB == 0 {
		gfMulAddSlice(dst, srcA, cA)
		return
	}
	n := len(srcA)
	if n == 0 {
		return
	}
	if !gf256ForceScalar.Load() {
		loA := &gfSplitLow[cA][0]
		hiA := &gfSplitHigh[cA][0]
		loB := &gfSplitLow[cB][0]
		hiB := &gfSplitHigh[cB][0]
		if !gf256ForceSSSE3.Load() && amd64HasAVX2 && n >= 32 {
			vn := n &^ 31
			gfMulAdd2AVX2(&dst[0], &srcA[0], &srcB[0], vn, loA, hiA, loB, hiB)
			if vn < n {
				gfMulAdd2SliceGeneric(dst[vn:n], srcA[vn:n], srcB[vn:n], cA, cB)
			}
			return
		}
		if amd64HasSSSE3 && n >= 16 {
			vn := n &^ 15
			gfMulAdd2SSSE3(&dst[0], &srcA[0], &srcB[0], vn, loA, hiA, loB, hiB)
			if vn < n {
				gfMulAdd2SliceGeneric(dst[vn:n], srcA[vn:n], srcB[vn:n], cA, cB)
			}
			return
		}
	}
	gfMulAdd2SliceGeneric(dst[:n], srcA, srcB, cA, cB)
}
