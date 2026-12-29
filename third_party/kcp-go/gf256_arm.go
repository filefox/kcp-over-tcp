//go:build arm && !noasm

package kcp

import (
	"crypto/subtle"
	"unsafe"
)

//go:noescape
func gfMulAddARM(dst, src *byte, n int, tbl *byte)

//go:noescape
func gfMulARM(dst, src *byte, n int, tbl *byte)

//go:noescape
func gfMulAdd2ARM(dst, srcA, srcB *byte, n int, tblA, tblB *byte)

//go:noescape
func gfMulAdd1to2ARM(dst0, dst1, src *byte, n int, tbl0, tbl1 *byte)

func gf256SIMDLevel() int {
	if gf256ForceScalar.Load() {
		return 0
	}
	return 1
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
		gfMulAddARM(&dst[0], &src[0], n, &gfMulTable[c][0])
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
	if !gf256ForceScalar.Load() {
		gfMulARM(&dst[0], &src[0], n, &gfMulTable[c][0])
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
	if !gf256ForceScalar.Load() {
		gfMulAdd2ARM(&dst[0], &srcA[0], &srcB[0], n, &gfMulTable[cA][0], &gfMulTable[cB][0])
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
	if !gf256ForceScalar.Load() {
		gfMulAdd1to2ARM(&dst0[0], &dst1[0], &src[0], n, &gfMulTable[c0][0], &gfMulTable[c1][0])
		return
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
	gfMulSlice(dst[:nBytes], unsafe.Slice(srcs[0], nBytes), c0[0])
	i := 1
	for ; i+1 < len(srcs); i += 2 {
		gfMulAdd2Slice(dst[:nBytes], unsafe.Slice(srcs[i], nBytes), unsafe.Slice(srcs[i+1], nBytes), c0[i], c0[i+1])
	}
	if i < len(srcs) {
		gfMulAddSlice(dst[:nBytes], unsafe.Slice(srcs[i], nBytes), c0[i])
	}
}

func gfCauchy2Slice(dst0, dst1 []byte, srcs []*byte, c0, c1 []byte, nBytes int) {
	if nBytes == 0 || len(srcs) == 0 {
		if nBytes > 0 {
			clear(dst0[:nBytes])
			clear(dst1[:nBytes])
		}
		return
	}
	s0 := unsafe.Slice(srcs[0], nBytes)
	gfMulSlice(dst0[:nBytes], s0, c0[0])
	gfMulSlice(dst1[:nBytes], s0, c1[0])
	for i := 1; i < len(srcs); i++ {
		gfMulAdd1to2Slice(dst0[:nBytes], dst1[:nBytes], unsafe.Slice(srcs[i], nBytes), c0[i], c1[i])
	}
}

func gfCauchy4Slice(dst0, dst1, dst2, dst3 []byte, srcs []*byte, c0, c1, c2, c3 []byte, nBytes int) {
	gfCauchy2Slice(dst0, dst1, srcs, c0, c1, nBytes)
	gfCauchy2Slice(dst2, dst3, srcs, c2, c3, nBytes)
}
