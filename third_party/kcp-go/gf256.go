package kcp

import (
	"crypto/subtle"
	"runtime"
	"sync/atomic"
	"unsafe"

	"github.com/klauspost/cpuid/v2"
)

// StreamFECProfile controls the window and decoder complexity budget used by
// sliding-window StreamFEC so 0.5C/1C and older CPUs stay well within budget.
type StreamFECProfile uint8

const (
	StreamFECProfileAuto StreamFECProfile = iota
	StreamFECProfileScalar
	StreamFECProfileLowCPU
	StreamFECProfileFast
)

func (p StreamFECProfile) String() string {
	switch p {
	case StreamFECProfileScalar:
		return "scalar"
	case StreamFECProfileLowCPU:
		return "low-cpu"
	case StreamFECProfileFast:
		return "fast"
	default:
		return "auto"
	}
}

type streamFECProfileParams struct {
	maxWindow        int
	maxWindowHighFEC int
	maxEqs           int
	maxSolveUnknowns int
}

func paramsForStreamFECProfile(p StreamFECProfile) streamFECProfileParams {
	if p == StreamFECProfileAuto {
		p = detectStreamFECProfile()
	}
	switch p {
	case StreamFECProfileScalar:
		return streamFECProfileParams{
			maxWindow:        12,
			maxWindowHighFEC: 14,
			maxEqs:           14,
			maxSolveUnknowns: 10,
		}
	case StreamFECProfileLowCPU:
		return streamFECProfileParams{
			maxWindow:        20,
			maxWindowHighFEC: 22,
			maxEqs:           22,
			maxSolveUnknowns: 18,
		}
	default: // StreamFECProfileFast
		return streamFECProfileParams{
			maxWindow:        28,
			maxWindowHighFEC: 28,
			maxEqs:           28,
			maxSolveUnknowns: 28,
		}
	}
}

func detectStreamFECProfile() StreamFECProfile {
	level := gf256SIMDLevel()
	if level == 0 {
		return StreamFECProfileScalar
	}
	if runtime.GOMAXPROCS(0) <= 1 || level == 1 {
		return StreamFECProfileLowCPU
	}
	return StreamFECProfileFast
}

// DetectStreamFECProfile returns the runtime-selected StreamFEC CPU profile.
func DetectStreamFECProfile() StreamFECProfile {
	return detectStreamFECProfile()
}

// StreamFECWindowForProfile returns (maxWindow, maxWindowHighFEC) for profile p.
func StreamFECWindowForProfile(p StreamFECProfile) (maxWindow, maxWindowHighFEC int) {
	pp := paramsForStreamFECProfile(p)
	return pp.maxWindow, pp.maxWindowHighFEC
}

// gf256 tables over primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11d), generator alpha = 2.
var (
	gfExp        [512]byte
	gfLog        [256]byte
	gfInv        [256]byte
	gfMulTable   [256][256]byte
	gfSplitLow   [256][16]byte
	gfSplitHigh  [256][16]byte
	gfSplitPair  [256][32]byte
	gfAffine     [256]uint64
	gf16MaskInit = [16]byte{
		0x0f, 0x0f, 0x0f, 0x0f, 0x0f, 0x0f, 0x0f, 0x0f,
		0x0f, 0x0f, 0x0f, 0x0f, 0x0f, 0x0f, 0x0f, 0x0f,
	}

	// Test/benchmark override knobs to emulate older CPUs on modern hardware.
	gf256ForceScalar atomic.Bool
	gf256ForceSSSE3  atomic.Bool
	gf256ForceAVX2   atomic.Bool
)

func init() {
	x := 1
	for i := 0; i < 255; i++ {
		gfExp[i] = byte(x)
		gfExp[i+255] = byte(x)
		gfLog[x] = byte(i)
		x <<= 1
		if x&0x100 != 0 {
			x ^= 0x11d
		}
	}
	gfExp[510] = gfExp[0]
	gfExp[511] = gfExp[1]

	gfInv[0] = 0
	for i := 1; i < 256; i++ {
		gfInv[i] = gfExp[255-int(gfLog[i])]
	}

	for c := 1; c < 256; c++ {
		lc := int(gfLog[c])
		for v := 1; v < 256; v++ {
			gfMulTable[c][v] = gfExp[lc+int(gfLog[v])]
		}
		for nib := 0; nib < 16; nib++ {
			gfSplitLow[c][nib] = gfMulTable[c][nib]
			gfSplitHigh[c][nib] = gfMulTable[c][nib<<4]
		}
		copy(gfSplitPair[c][0:16], gfSplitLow[c][:])
		copy(gfSplitPair[c][16:32], gfSplitHigh[c][:])
		var mat uint64
		for j := 0; j < 8; j++ {
			prod := gfMulTable[c][1<<uint(j)]
			for b := 0; b < 8; b++ {
				if prod&(1<<uint(b)) != 0 {
					mat |= uint64(1) << uint((7-b)*8+j)
				}
			}
		}
		gfAffine[c] = mat
	}
}

func gfMul(a, b byte) byte {
	if a == 0 || b == 0 {
		return 0
	}
	return gfExp[int(gfLog[a])+int(gfLog[b])]
}

// gfMulAddSliceGeneric computes dst[i] ^= c * src[i] in GF(2^8) for len(src) bytes.
func gfMulAddSliceGeneric(dst, src []byte, c byte) {
	n := len(src)
	if n == 0 || c == 0 {
		return
	}
	if c == 1 {
		subtle.XORBytes(dst[:n], dst[:n], src)
		return
	}
	tbl := &gfMulTable[c]
	i := 0
	for ; i+4 <= n; i += 4 {
		dst[i] ^= tbl[src[i]]
		dst[i+1] ^= tbl[src[i+1]]
		dst[i+2] ^= tbl[src[i+2]]
		dst[i+3] ^= tbl[src[i+3]]
	}
	for ; i < n; i++ {
		dst[i] ^= tbl[src[i]]
	}
}

// gfMulSliceGeneric computes dst[i] = c * src[i] in GF(2^8) for len(src) bytes.
// Safe when dst and src alias identically (in-place scaling).
func gfMulSliceGeneric(dst, src []byte, c byte) {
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
	tbl := &gfMulTable[c]
	i := 0
	for ; i+4 <= n; i += 4 {
		dst[i] = tbl[src[i]]
		dst[i+1] = tbl[src[i+1]]
		dst[i+2] = tbl[src[i+2]]
		dst[i+3] = tbl[src[i+3]]
	}
	for ; i < n; i++ {
		dst[i] = tbl[src[i]]
	}
}

// gfMulAdd2SliceGeneric computes dst[i] ^= cA*srcA[i] ^ cB*srcB[i] in GF(2^8).
func gfMulAdd2SliceGeneric(dst, srcA, srcB []byte, cA, cB byte) {
	if cA == 0 {
		gfMulAddSliceGeneric(dst, srcB, cB)
		return
	}
	if cB == 0 {
		gfMulAddSliceGeneric(dst, srcA, cA)
		return
	}
	n := len(srcA)
	if n == 0 {
		return
	}
	tblA := &gfMulTable[cA]
	tblB := &gfMulTable[cB]
	i := 0
	for ; i+4 <= n; i += 4 {
		dst[i] ^= tblA[srcA[i]] ^ tblB[srcB[i]]
		dst[i+1] ^= tblA[srcA[i+1]] ^ tblB[srcB[i+1]]
		dst[i+2] ^= tblA[srcA[i+2]] ^ tblB[srcB[i+2]]
		dst[i+3] ^= tblA[srcA[i+3]] ^ tblB[srcB[i+3]]
	}
	for ; i < n; i++ {
		dst[i] ^= tblA[srcA[i]] ^ tblB[srcB[i]]
	}
}

// gfMulAdd1to2SliceGeneric computes dst0[i] ^= c0*src[i] and dst1[i] ^= c1*src[i]
// in a single pass over src.
func gfMulAdd1to2SliceGeneric(dst0, dst1, src []byte, c0, c1 byte) {
	if c0 == 0 {
		gfMulAddSliceGeneric(dst1, src, c1)
		return
	}
	if c1 == 0 {
		gfMulAddSliceGeneric(dst0, src, c0)
		return
	}
	n := len(src)
	if n == 0 {
		return
	}
	if c0 == 1 {
		subtle.XORBytes(dst0[:n], dst0[:n], src)
		gfMulAddSliceGeneric(dst1, src, c1)
		return
	}
	if c1 == 1 {
		subtle.XORBytes(dst1[:n], dst1[:n], src)
		gfMulAddSliceGeneric(dst0, src, c0)
		return
	}
	t0 := &gfMulTable[c0]
	t1 := &gfMulTable[c1]
	i := 0
	for ; i+4 <= n; i += 4 {
		v0, v1, v2, v3 := src[i], src[i+1], src[i+2], src[i+3]
		dst0[i] ^= t0[v0]
		dst1[i] ^= t1[v0]
		dst0[i+1] ^= t0[v1]
		dst1[i+1] ^= t1[v1]
		dst0[i+2] ^= t0[v2]
		dst1[i+2] ^= t1[v2]
		dst0[i+3] ^= t0[v3]
		dst1[i+3] ^= t1[v3]
	}
	for ; i < n; i++ {
		v := src[i]
		dst0[i] ^= t0[v]
		dst1[i] ^= t1[v]
	}
}

func gfCauchy1SliceGeneric(dst []byte, srcs []*byte, c0 []byte, nBytes int) {
	if nBytes == 0 || len(srcs) == 0 {
		if nBytes > 0 {
			clear(dst[:nBytes])
		}
		return
	}
	gfMulSliceGeneric(dst[:nBytes], unsafe.Slice(srcs[0], nBytes), c0[0])
	for i := 1; i < len(srcs); i++ {
		gfMulAddSliceGeneric(dst[:nBytes], unsafe.Slice(srcs[i], nBytes), c0[i])
	}
}

func gfCauchy2SliceGeneric(dst0, dst1 []byte, srcs []*byte, c0, c1 []byte, nBytes int) {
	if nBytes == 0 || len(srcs) == 0 {
		if nBytes > 0 {
			clear(dst0[:nBytes])
			clear(dst1[:nBytes])
		}
		return
	}
	s0 := unsafe.Slice(srcs[0], nBytes)
	gfMulSliceGeneric(dst0[:nBytes], s0, c0[0])
	gfMulSliceGeneric(dst1[:nBytes], s0, c1[0])
	for i := 1; i < len(srcs); i++ {
		gfMulAdd1to2SliceGeneric(dst0[:nBytes], dst1[:nBytes], unsafe.Slice(srcs[i], nBytes), c0[i], c1[i])
	}
}

func gfCauchy4SliceGeneric(dst0, dst1, dst2, dst3 []byte, srcs []*byte, c0, c1, c2, c3 []byte, nBytes int) {
	if nBytes == 0 || len(srcs) == 0 {
		if nBytes > 0 {
			clear(dst0[:nBytes])
			clear(dst1[:nBytes])
			clear(dst2[:nBytes])
			clear(dst3[:nBytes])
		}
		return
	}
	s0 := unsafe.Slice(srcs[0], nBytes)
	gfMulSliceGeneric(dst0[:nBytes], s0, c0[0])
	gfMulSliceGeneric(dst1[:nBytes], s0, c1[0])
	gfMulSliceGeneric(dst2[:nBytes], s0, c2[0])
	gfMulSliceGeneric(dst3[:nBytes], s0, c3[0])
	for i := 1; i < len(srcs); i++ {
		si := unsafe.Slice(srcs[i], nBytes)
		gfMulAdd1to2SliceGeneric(dst0[:nBytes], dst1[:nBytes], si, c0[i], c1[i])
		gfMulAdd1to2SliceGeneric(dst2[:nBytes], dst3[:nBytes], si, c2[i], c3[i])
	}
}

func hasAVX2() bool      { return cpuid.CPU.Has(cpuid.AVX2) }
func hasSSSE3() bool     { return cpuid.CPU.Has(cpuid.SSSE3) }
func hasGFNI() bool      { return cpuid.CPU.Has(cpuid.AVX2) && cpuid.CPU.Has(cpuid.GFNI) }
func hasARM64SHA3() bool { return cpuid.CPU.Has(cpuid.SHA3) }
