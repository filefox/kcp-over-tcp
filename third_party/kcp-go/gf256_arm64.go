//go:build arm64 && !noasm

package kcp

import "crypto/subtle"

//go:noescape
func gfMulAddNEON(dst, src *byte, n int, lo, hi *byte)

//go:noescape
func gfMulNEON(dst, src *byte, n int, lo, hi *byte)

//go:noescape
func gfMulAdd2NEON(dst, srcA, srcB *byte, n int, loA, hiA, loB, hiB *byte)

//go:noescape
func gfMulAdd1to2NEON(dst0, dst1, src *byte, n int, lo0, hi0, lo1, hi1 *byte)

//go:noescape
func gfMulAddEOR3(dst, src *byte, n int, lo, hi *byte)

//go:noescape
func gfMulAdd2EOR3(dst, srcA, srcB *byte, n int, loA, hiA, loB, hiB *byte)

//go:noescape
func gfMulAdd1to2EOR3(dst0, dst1, src *byte, n int, lo0, hi0, lo1, hi1 *byte)

var arm64HasSHA3 = hasARM64SHA3()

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
		if arm64HasSHA3 {
			gfMulAddEOR3(&dst[0], &src[0], vn, &gfSplitLow[c][0], &gfSplitHigh[c][0])
		} else {
			gfMulAddNEON(&dst[0], &src[0], vn, &gfSplitLow[c][0], &gfSplitHigh[c][0])
		}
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
		if arm64HasSHA3 {
			gfMulAdd2EOR3(&dst[0], &srcA[0], &srcB[0], vn,
				&gfSplitLow[cA][0], &gfSplitHigh[cA][0],
				&gfSplitLow[cB][0], &gfSplitHigh[cB][0])
		} else {
			gfMulAdd2NEON(&dst[0], &srcA[0], &srcB[0], vn,
				&gfSplitLow[cA][0], &gfSplitHigh[cA][0],
				&gfSplitLow[cB][0], &gfSplitHigh[cB][0])
		}
		if vn < n {
			gfMulAdd2SliceGeneric(dst[vn:n], srcA[vn:n], srcB[vn:n], cA, cB)
		}
		return
	}
	gfMulAdd2SliceGeneric(dst[:n], srcA, srcB, cA, cB)
}

func gfMulAdd1to2Slice(dst0, dst1, src []byte, c0, c1 byte) {
	if c0 == 0 {
		gfMulAddSlice(dst1, src, c1)
		return
	}
	if c1 == 0 {
		gfMulAddSlice(dst0, src, c0)
		return
	}
	n := len(src)
	if n == 0 {
		return
	}
	if c0 == 1 {
		subtle.XORBytes(dst0[:n], dst0[:n], src)
		gfMulAddSlice(dst1, src, c1)
		return
	}
	if c1 == 1 {
		subtle.XORBytes(dst1[:n], dst1[:n], src)
		gfMulAddSlice(dst0, src, c0)
		return
	}
	if !gf256ForceScalar.Load() && n >= 16 {
		vn := n &^ 15
		if arm64HasSHA3 {
			gfMulAdd1to2EOR3(&dst0[0], &dst1[0], &src[0], vn,
				&gfSplitLow[c0][0], &gfSplitHigh[c0][0],
				&gfSplitLow[c1][0], &gfSplitHigh[c1][0])
		} else {
			gfMulAdd1to2NEON(&dst0[0], &dst1[0], &src[0], vn,
				&gfSplitLow[c0][0], &gfSplitHigh[c0][0],
				&gfSplitLow[c1][0], &gfSplitHigh[c1][0])
		}
		if vn < n {
			gfMulAdd1to2SliceGeneric(dst0[vn:n], dst1[vn:n], src[vn:n], c0, c1)
		}
		return
	}
	gfMulAdd1to2SliceGeneric(dst0[:n], dst1[:n], src, c0, c1)
}
