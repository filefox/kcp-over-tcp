//go:build amd64 && !noasm

package kcp

import (
	"crypto/subtle"
	"unsafe"
)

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

//go:noescape
func gfMulAdd1to2AVX2(dst0, dst1, src *byte, n int, lo0, hi0, lo1, hi1 *byte)

//go:noescape
func gfMulAdd1to2SSSE3(dst0, dst1, src *byte, n int, lo0, hi0, lo1, hi1 *byte)

//go:noescape
func gfMulAddGFNI(dst, src *byte, n int, mat uint64)

//go:noescape
func gfMulGFNI(dst, src *byte, n int, mat uint64)

//go:noescape
func gfMulAdd2GFNI(dst, srcA, srcB *byte, n int, matA, matB uint64)

//go:noescape
func gfMulAdd1to2GFNI(dst0, dst1, src *byte, n int, mat0, mat1 uint64)

//go:noescape
func gfCauchy2GFNI(dst0, dst1 *byte, srcs **byte, c0, c1 *byte, aff *uint64, nSrc, nBytes int)

//go:noescape
func gfCauchy1GFNI(dst *byte, srcs **byte, c0 *byte, aff *uint64, nSrc, nBytes int)

//go:noescape
func gfCauchy2AVX2(dst0, dst1 *byte, srcs **byte, c0, c1 *byte, tbl *byte, nSrc, nBytes int)

//go:noescape
func gfCauchy1AVX2(dst *byte, srcs **byte, c0 *byte, tbl *byte, nSrc, nBytes int)

//go:noescape
func gfCauchy2SSSE3(dst0, dst1 *byte, srcs **byte, c0, c1 *byte, tbl *byte, nSrc, nBytes int)

//go:noescape
func gfCauchy4GFNI(dst0, dst1, dst2, dst3 *byte, srcs **byte, c0, c1, c2, c3 *byte, aff *uint64, nSrc, nBytes int)

//go:noescape
func gfCauchy4AVX2(dst0, dst1, dst2, dst3 *byte, srcs **byte, c0, c1, c2, c3 *byte, tbl *byte, nSrc, nBytes int)

//go:noescape
func gfCauchy4SSSE3(dst0, dst1, dst2, dst3 *byte, srcs **byte, c0, c1, c2, c3 *byte, tbl *byte, nSrc, nBytes int)

//go:noescape
func gfCauchy1SSSE3(dst *byte, srcs **byte, c0 *byte, tbl *byte, nSrc, nBytes int)

var (
	amd64HasGFNI  = hasGFNI()
	amd64HasAVX2  = hasAVX2()
	amd64HasSSSE3 = hasSSSE3()
)

func gf256SIMDLevel() int {
	if gf256ForceScalar.Load() {
		return 0
	}
	if !gf256ForceSSSE3.Load() && (amd64HasGFNI || amd64HasAVX2) {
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
		if !gf256ForceSSSE3.Load() && !gf256ForceAVX2.Load() && amd64HasGFNI && n >= 32 {
			vn := n &^ 31
			gfMulAddGFNI(&dst[0], &src[0], vn, gfAffine[c])
			if vn < n {
				gfMulAddSliceGeneric(dst[vn:n], src[vn:n], c)
			}
			return
		}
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
		if !gf256ForceSSSE3.Load() && !gf256ForceAVX2.Load() && amd64HasGFNI && n >= 32 {
			vn := n &^ 31
			gfMulGFNI(&dst[0], &src[0], vn, gfAffine[c])
			if vn < n {
				gfMulSliceGeneric(dst[vn:n], src[vn:n], c)
			}
			return
		}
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
		if !gf256ForceSSSE3.Load() && !gf256ForceAVX2.Load() && amd64HasGFNI && n >= 32 {
			vn := n &^ 31
			gfMulAdd2GFNI(&dst[0], &srcA[0], &srcB[0], vn, gfAffine[cA], gfAffine[cB])
			if vn < n {
				gfMulAdd2SliceGeneric(dst[vn:n], srcA[vn:n], srcB[vn:n], cA, cB)
			}
			return
		}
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
	if !gf256ForceScalar.Load() {
		if !gf256ForceSSSE3.Load() && !gf256ForceAVX2.Load() && amd64HasGFNI && n >= 32 {
			vn := n &^ 31
			gfMulAdd1to2GFNI(&dst0[0], &dst1[0], &src[0], vn, gfAffine[c0], gfAffine[c1])
			if vn < n {
				gfMulAdd1to2SliceGeneric(dst0[vn:n], dst1[vn:n], src[vn:n], c0, c1)
			}
			return
		}
		lo0 := &gfSplitLow[c0][0]
		hi0 := &gfSplitHigh[c0][0]
		lo1 := &gfSplitLow[c1][0]
		hi1 := &gfSplitHigh[c1][0]
		if !gf256ForceSSSE3.Load() && amd64HasAVX2 && n >= 32 {
			vn := n &^ 31
			gfMulAdd1to2AVX2(&dst0[0], &dst1[0], &src[0], vn, lo0, hi0, lo1, hi1)
			if vn < n {
				gfMulAdd1to2SliceGeneric(dst0[vn:n], dst1[vn:n], src[vn:n], c0, c1)
			}
			return
		}
		if amd64HasSSSE3 && n >= 16 {
			vn := n &^ 15
			gfMulAdd1to2SSSE3(&dst0[0], &dst1[0], &src[0], vn, lo0, hi0, lo1, hi1)
			if vn < n {
				gfMulAdd1to2SliceGeneric(dst0[vn:n], dst1[vn:n], src[vn:n], c0, c1)
			}
			return
		}
	}
	gfMulAdd1to2SliceGeneric(dst0[:n], dst1[:n], src, c0, c1)
}

func gfCauchy1Slice(dst []byte, srcs []*byte, c0 []byte, nBytes int) {
	if nBytes == 0 || len(srcs) == 0 {
		if nBytes > 0 {
			clear(dst[:nBytes])
		}
		return
	}
	if !gf256ForceScalar.Load() {
		if !gf256ForceSSSE3.Load() && !gf256ForceAVX2.Load() && amd64HasGFNI && nBytes >= 64 {
			vn := nBytes &^ 63
			gfCauchy1GFNI(&dst[0], &srcs[0], &c0[0], &gfAffine[0], len(srcs), vn)
			if vn < nBytes {
				tailLen := nBytes - vn
				s0 := unsafe.Slice((*byte)(unsafe.Add(unsafe.Pointer(srcs[0]), vn)), tailLen)
				gfMulSliceGeneric(dst[vn:nBytes], s0, c0[0])
				for i := 1; i < len(srcs); i++ {
					si := unsafe.Slice((*byte)(unsafe.Add(unsafe.Pointer(srcs[i]), vn)), tailLen)
					gfMulAddSliceGeneric(dst[vn:nBytes], si, c0[i])
				}
			}
			return
		}
		if !gf256ForceSSSE3.Load() && amd64HasAVX2 && nBytes >= 64 {
			vn := nBytes &^ 63
			gfCauchy1AVX2(&dst[0], &srcs[0], &c0[0], &gfSplitPair[0][0], len(srcs), vn)
			if vn < nBytes {
				tailLen := nBytes - vn
				s0 := unsafe.Slice((*byte)(unsafe.Add(unsafe.Pointer(srcs[0]), vn)), tailLen)
				gfMulSliceGeneric(dst[vn:nBytes], s0, c0[0])
				for i := 1; i < len(srcs); i++ {
					si := unsafe.Slice((*byte)(unsafe.Add(unsafe.Pointer(srcs[i]), vn)), tailLen)
					gfMulAddSliceGeneric(dst[vn:nBytes], si, c0[i])
				}
			}
			return
		}
		if amd64HasSSSE3 && nBytes >= 32 {
			vn := nBytes &^ 31
			gfCauchy1SSSE3(&dst[0], &srcs[0], &c0[0], &gfSplitPair[0][0], len(srcs), vn)
			if vn < nBytes {
				tailLen := nBytes - vn
				s0 := unsafe.Slice((*byte)(unsafe.Add(unsafe.Pointer(srcs[0]), vn)), tailLen)
				gfMulSliceGeneric(dst[vn:nBytes], s0, c0[0])
				for i := 1; i < len(srcs); i++ {
					si := unsafe.Slice((*byte)(unsafe.Add(unsafe.Pointer(srcs[i]), vn)), tailLen)
					gfMulAddSliceGeneric(dst[vn:nBytes], si, c0[i])
				}
			}
			return
		}
	}
	gfCauchy1SliceGeneric(dst, srcs, c0, nBytes)
}

func gfCauchy2Slice(dst0, dst1 []byte, srcs []*byte, c0, c1 []byte, nBytes int) {
	if nBytes == 0 || len(srcs) == 0 {
		if nBytes > 0 {
			clear(dst0[:nBytes])
			clear(dst1[:nBytes])
		}
		return
	}
	if !gf256ForceScalar.Load() {
		if !gf256ForceSSSE3.Load() && !gf256ForceAVX2.Load() && amd64HasGFNI && nBytes >= 64 {
			vn := nBytes &^ 63
			gfCauchy2GFNI(&dst0[0], &dst1[0], &srcs[0], &c0[0], &c1[0], &gfAffine[0], len(srcs), vn)
			if vn < nBytes {
				tailLen := nBytes - vn
				s0 := unsafe.Slice((*byte)(unsafe.Add(unsafe.Pointer(srcs[0]), vn)), tailLen)
				gfMulSliceGeneric(dst0[vn:nBytes], s0, c0[0])
				gfMulSliceGeneric(dst1[vn:nBytes], s0, c1[0])
				for i := 1; i < len(srcs); i++ {
					si := unsafe.Slice((*byte)(unsafe.Add(unsafe.Pointer(srcs[i]), vn)), tailLen)
					gfMulAdd1to2SliceGeneric(dst0[vn:nBytes], dst1[vn:nBytes], si, c0[i], c1[i])
				}
			}
			return
		}
		if !gf256ForceSSSE3.Load() && amd64HasAVX2 && nBytes >= 64 {
			vn := nBytes &^ 63
			gfCauchy2AVX2(&dst0[0], &dst1[0], &srcs[0], &c0[0], &c1[0], &gfSplitPair[0][0], len(srcs), vn)
			if vn < nBytes {
				tailLen := nBytes - vn
				s0 := unsafe.Slice((*byte)(unsafe.Add(unsafe.Pointer(srcs[0]), vn)), tailLen)
				gfMulSliceGeneric(dst0[vn:nBytes], s0, c0[0])
				gfMulSliceGeneric(dst1[vn:nBytes], s0, c1[0])
				for i := 1; i < len(srcs); i++ {
					si := unsafe.Slice((*byte)(unsafe.Add(unsafe.Pointer(srcs[i]), vn)), tailLen)
					gfMulAdd1to2SliceGeneric(dst0[vn:nBytes], dst1[vn:nBytes], si, c0[i], c1[i])
				}
			}
			return
		}
		if amd64HasSSSE3 && nBytes >= 32 {
			vn := nBytes &^ 31
			gfCauchy2SSSE3(&dst0[0], &dst1[0], &srcs[0], &c0[0], &c1[0], &gfSplitPair[0][0], len(srcs), vn)
			if vn < nBytes {
				tailLen := nBytes - vn
				s0 := unsafe.Slice((*byte)(unsafe.Add(unsafe.Pointer(srcs[0]), vn)), tailLen)
				gfMulSliceGeneric(dst0[vn:nBytes], s0, c0[0])
				gfMulSliceGeneric(dst1[vn:nBytes], s0, c1[0])
				for i := 1; i < len(srcs); i++ {
					si := unsafe.Slice((*byte)(unsafe.Add(unsafe.Pointer(srcs[i]), vn)), tailLen)
					gfMulAdd1to2SliceGeneric(dst0[vn:nBytes], dst1[vn:nBytes], si, c0[i], c1[i])
				}
			}
			return
		}
	}
	gfCauchy2SliceGeneric(dst0, dst1, srcs, c0, c1, nBytes)
}

func gfCauchy4Slice(dst0, dst1, dst2, dst3 []byte, srcs []*byte, c0, c1, c2, c3 []byte, nBytes int) {
	if nBytes == 0 || len(srcs) == 0 {
		if nBytes > 0 {
			clear(dst0[:nBytes])
			clear(dst1[:nBytes])
			clear(dst2[:nBytes])
			clear(dst3[:nBytes])
		}
		return
	}
	if !gf256ForceScalar.Load() {
		if !gf256ForceSSSE3.Load() && !gf256ForceAVX2.Load() && amd64HasGFNI && nBytes >= 32 {
			vn := nBytes &^ 31
			gfCauchy4GFNI(&dst0[0], &dst1[0], &dst2[0], &dst3[0], &srcs[0], &c0[0], &c1[0], &c2[0], &c3[0], &gfAffine[0], len(srcs), vn)
			if vn < nBytes {
				tailLen := nBytes - vn
				s0 := unsafe.Slice((*byte)(unsafe.Add(unsafe.Pointer(srcs[0]), vn)), tailLen)
				gfMulSliceGeneric(dst0[vn:nBytes], s0, c0[0])
				gfMulSliceGeneric(dst1[vn:nBytes], s0, c1[0])
				gfMulSliceGeneric(dst2[vn:nBytes], s0, c2[0])
				gfMulSliceGeneric(dst3[vn:nBytes], s0, c3[0])
				for i := 1; i < len(srcs); i++ {
					si := unsafe.Slice((*byte)(unsafe.Add(unsafe.Pointer(srcs[i]), vn)), tailLen)
					gfMulAdd1to2SliceGeneric(dst0[vn:nBytes], dst1[vn:nBytes], si, c0[i], c1[i])
					gfMulAdd1to2SliceGeneric(dst2[vn:nBytes], dst3[vn:nBytes], si, c2[i], c3[i])
				}
			}
			return
		}
		if !gf256ForceSSSE3.Load() && amd64HasAVX2 && nBytes >= 32 {
			vn := nBytes &^ 31
			gfCauchy4AVX2(&dst0[0], &dst1[0], &dst2[0], &dst3[0], &srcs[0], &c0[0], &c1[0], &c2[0], &c3[0], &gfSplitPair[0][0], len(srcs), vn)
			if vn < nBytes {
				tailLen := nBytes - vn
				s0 := unsafe.Slice((*byte)(unsafe.Add(unsafe.Pointer(srcs[0]), vn)), tailLen)
				gfMulSliceGeneric(dst0[vn:nBytes], s0, c0[0])
				gfMulSliceGeneric(dst1[vn:nBytes], s0, c1[0])
				gfMulSliceGeneric(dst2[vn:nBytes], s0, c2[0])
				gfMulSliceGeneric(dst3[vn:nBytes], s0, c3[0])
				for i := 1; i < len(srcs); i++ {
					si := unsafe.Slice((*byte)(unsafe.Add(unsafe.Pointer(srcs[i]), vn)), tailLen)
					gfMulAdd1to2SliceGeneric(dst0[vn:nBytes], dst1[vn:nBytes], si, c0[i], c1[i])
					gfMulAdd1to2SliceGeneric(dst2[vn:nBytes], dst3[vn:nBytes], si, c2[i], c3[i])
				}
			}
			return
		}
		if amd64HasSSSE3 && nBytes >= 16 {
			vn := nBytes &^ 15
			gfCauchy4SSSE3(&dst0[0], &dst1[0], &dst2[0], &dst3[0], &srcs[0], &c0[0], &c1[0], &c2[0], &c3[0], &gfSplitPair[0][0], len(srcs), vn)
			if vn < nBytes {
				tailLen := nBytes - vn
				s0 := unsafe.Slice((*byte)(unsafe.Add(unsafe.Pointer(srcs[0]), vn)), tailLen)
				gfMulSliceGeneric(dst0[vn:nBytes], s0, c0[0])
				gfMulSliceGeneric(dst1[vn:nBytes], s0, c1[0])
				gfMulSliceGeneric(dst2[vn:nBytes], s0, c2[0])
				gfMulSliceGeneric(dst3[vn:nBytes], s0, c3[0])
				for i := 1; i < len(srcs); i++ {
					si := unsafe.Slice((*byte)(unsafe.Add(unsafe.Pointer(srcs[i]), vn)), tailLen)
					gfMulAdd1to2SliceGeneric(dst0[vn:nBytes], dst1[vn:nBytes], si, c0[i], c1[i])
					gfMulAdd1to2SliceGeneric(dst2[vn:nBytes], dst3[vn:nBytes], si, c2[i], c3[i])
				}
			}
			return
		}
	}
	gfCauchy4SliceGeneric(dst0, dst1, dst2, dst3, srcs, c0, c1, c2, c3, nBytes)
}
