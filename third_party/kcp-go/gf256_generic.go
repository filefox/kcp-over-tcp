//go:build (!amd64 && !arm64 && !arm) || noasm

package kcp

func gf256SIMDLevel() int {
	return 0
}

func gfMulAddSlice(dst, src []byte, c byte) {
	gfMulAddSliceGeneric(dst, src, c)
}

func gfMulSlice(dst, src []byte, c byte) {
	gfMulSliceGeneric(dst, src, c)
}

func gfMulAdd2Slice(dst, srcA, srcB []byte, cA, cB byte) {
	gfMulAdd2SliceGeneric(dst, srcA, srcB, cA, cB)
}

func gfMulAdd1to2Slice(dst0, dst1, src []byte, c0, c1 byte) {
	gfMulAdd1to2SliceGeneric(dst0, dst1, src, c0, c1)
}

func gfCauchy1Slice(dst []byte, srcs []*byte, c0 []byte, nBytes int) {
	gfCauchy1SliceGeneric(dst, srcs, c0, nBytes)
}

func gfCauchy2Slice(dst0, dst1 []byte, srcs []*byte, c0, c1 []byte, nBytes int) {
	gfCauchy2SliceGeneric(dst0, dst1, srcs, c0, c1, nBytes)
}

func gfCauchy4Slice(dst0, dst1, dst2, dst3 []byte, srcs []*byte, c0, c1, c2, c3 []byte, nBytes int) {
	gfCauchy4SliceGeneric(dst0, dst1, dst2, dst3, srcs, c0, c1, c2, c3, nBytes)
}
