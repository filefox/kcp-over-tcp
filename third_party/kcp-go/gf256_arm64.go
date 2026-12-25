//go:build arm64 && !noasm

package kcp

import "crypto/subtle"

//go:noescape
func gfMulAddNEON(dst, src *byte, n int, lo, hi *byte)

//go:noescape
func gfMulNEON(dst, src *byte, n int, lo, hi *byte)

//go:noescape
func gfMulAdd2NEON(dst, srcA, srcB *byte, n int, loA, hiA, loB, hiB *byte)

func gf256SIMDLevel() int {
	if gf256ForceScalar.Load() {
		return 0
	}
	return 2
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
	if !gf256ForceScalar.Load() && n >= 16 {
		vn := n &^ 15
		gfMulAddNEON(&dst[0], &src[0], vn, &gfSplitLow[c][0], &gfSplitHigh[c][0])
		if vn < n {
			gfMulAddSliceGeneric(dst[vn:n], src[vn:n], c)
		}
		return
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
	if !gf256ForceScalar.Load() && n >= 16 {
		vn := n &^ 15
		gfMulNEON(&dst[0], &src[0], vn, &gfSplitLow[c][0], &gfSplitHigh[c][0])
		if vn < n {
			gfMulSliceGeneric(dst[vn:n], src[vn:n], c)
		}
		return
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
	if !gf256ForceScalar.Load() && n >= 16 {
		vn := n &^ 15
		gfMulAdd2NEON(&dst[0], &srcA[0], &srcB[0], vn,
			&gfSplitLow[cA][0], &gfSplitHigh[cA][0],
			&gfSplitLow[cB][0], &gfSplitHigh[cB][0])
		if vn < n {
			gfMulAdd2SliceGeneric(dst[vn:n], srcA[vn:n], srcB[vn:n], cA, cB)
		}
		return
	}
	gfMulAdd2SliceGeneric(dst[:n], srcA, srcB, cA, cB)
}
