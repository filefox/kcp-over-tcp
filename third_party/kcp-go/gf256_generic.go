//go:build (!amd64 && !arm64) || noasm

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
