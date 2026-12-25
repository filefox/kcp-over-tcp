//go:build arm64 && !noasm

#include "textflag.h"

// func gfMulAddNEON(dst, src *byte, n int, lo, hi *byte)
// Processes n bytes (must be a positive multiple of 16).
TEXT ·gfMulAddNEON(SB), NOSPLIT, $0-40
	MOVD dst+0(FP), R0
	MOVD src+8(FP), R1
	MOVD n+16(FP), R2
	MOVD lo+24(FP), R3
	MOVD hi+32(FP), R4

	VLD1 (R3), [V6.B16]
	VLD1 (R4), [V7.B16]
	MOVD $0x0f, R5
	VMOV R5, V8.B[0]
	VDUP V8.B[0], V8.B16

loop_neon_add:
	CMP  $16, R2
	BLT  done_neon_add
	VLD1.P 16(R1), [V0.B16]
	VUSHR  $4, V0.B16, V1.B16
	VAND   V8.B16, V0.B16, V0.B16
	VTBL   V0.B16, [V6.B16], V2.B16
	VTBL   V1.B16, [V7.B16], V3.B16
	VEOR   V3.B16, V2.B16, V2.B16
	VLD1   (R0), [V4.B16]
	VEOR   V4.B16, V2.B16, V2.B16
	VST1.P [V2.B16], 16(R0)
	SUB    $16, R2, R2
	B      loop_neon_add

done_neon_add:
	RET

// func gfMulNEON(dst, src *byte, n int, lo, hi *byte)
// Aliasing-safe (dst == src allowed). Processes n bytes (multiple of 16).
TEXT ·gfMulNEON(SB), NOSPLIT, $0-40
	MOVD dst+0(FP), R0
	MOVD src+8(FP), R1
	MOVD n+16(FP), R2
	MOVD lo+24(FP), R3
	MOVD hi+32(FP), R4

	VLD1 (R3), [V6.B16]
	VLD1 (R4), [V7.B16]
	MOVD $0x0f, R5
	VMOV R5, V8.B[0]
	VDUP V8.B[0], V8.B16

loop_neon_mul:
	CMP  $16, R2
	BLT  done_neon_mul
	VLD1.P 16(R1), [V0.B16]
	VUSHR  $4, V0.B16, V1.B16
	VAND   V8.B16, V0.B16, V0.B16
	VTBL   V0.B16, [V6.B16], V2.B16
	VTBL   V1.B16, [V7.B16], V3.B16
	VEOR   V3.B16, V2.B16, V2.B16
	VST1.P [V2.B16], 16(R0)
	SUB    $16, R2, R2
	B      loop_neon_mul

done_neon_mul:
	RET

// func gfMulAdd2NEON(dst, srcA, srcB *byte, n int, loA, hiA, loB, hiB *byte)
// Computes dst[i] ^= cA*srcA[i] ^ cB*srcB[i] for n bytes (multiple of 16).
TEXT ·gfMulAdd2NEON(SB), NOSPLIT, $0-64
	MOVD dst+0(FP), R0
	MOVD srcA+8(FP), R1
	MOVD srcB+16(FP), R2
	MOVD n+24(FP), R3
	MOVD loA+32(FP), R4
	MOVD hiA+40(FP), R5
	MOVD loB+48(FP), R6
	MOVD hiB+56(FP), R7

	VLD1 (R4), [V6.B16]
	VLD1 (R5), [V7.B16]
	VLD1 (R6), [V9.B16]
	VLD1 (R7), [V10.B16]
	MOVD $0x0f, R8
	VMOV R8, V8.B[0]
	VDUP V8.B[0], V8.B16

loop_neon_add2:
	CMP    $16, R3
	BLT    done_neon_add2
	VLD1.P 16(R1), [V0.B16]
	VUSHR  $4, V0.B16, V1.B16
	VAND   V8.B16, V0.B16, V0.B16
	VTBL   V0.B16, [V6.B16], V2.B16
	VTBL   V1.B16, [V7.B16], V3.B16
	VEOR   V3.B16, V2.B16, V2.B16

	VLD1.P 16(R2), [V0.B16]
	VUSHR  $4, V0.B16, V1.B16
	VAND   V8.B16, V0.B16, V0.B16
	VTBL   V0.B16, [V9.B16], V11.B16
	VTBL   V1.B16, [V10.B16], V12.B16
	VEOR   V12.B16, V11.B16, V11.B16

	VEOR   V11.B16, V2.B16, V2.B16
	VLD1   (R0), [V4.B16]
	VEOR   V4.B16, V2.B16, V2.B16
	VST1.P [V2.B16], 16(R0)
	SUB    $16, R3, R3
	B      loop_neon_add2

done_neon_add2:
	RET

// func gfMulAdd1to2NEON(dst0, dst1, src *byte, n int, lo0, hi0, lo1, hi1 *byte)
// Computes dst0[i] ^= c0*src[i] and dst1[i] ^= c1*src[i] reading src once (multiple of 16).
TEXT ·gfMulAdd1to2NEON(SB), NOSPLIT, $0-64
	MOVD dst0+0(FP), R0
	MOVD dst1+8(FP), R1
	MOVD src+16(FP), R2
	MOVD n+24(FP), R3
	MOVD lo0+32(FP), R4
	MOVD hi0+40(FP), R5
	MOVD lo1+48(FP), R6
	MOVD hi1+56(FP), R7

	VLD1 (R4), [V6.B16]
	VLD1 (R5), [V7.B16]
	VLD1 (R6), [V9.B16]
	VLD1 (R7), [V10.B16]
	MOVD $0x0f, R8
	VMOV R8, V8.B[0]
	VDUP V8.B[0], V8.B16

loop_neon_add1to2:
	CMP    $16, R3
	BLT    done_neon_add1to2
	VLD1.P 16(R2), [V0.B16]
	VUSHR  $4, V0.B16, V1.B16
	VAND   V8.B16, V0.B16, V0.B16

	VTBL   V0.B16, [V6.B16], V2.B16
	VTBL   V1.B16, [V7.B16], V3.B16
	VEOR   V3.B16, V2.B16, V2.B16
	VLD1   (R0), [V4.B16]
	VEOR   V4.B16, V2.B16, V2.B16
	VST1.P [V2.B16], 16(R0)

	VTBL   V0.B16, [V9.B16], V11.B16
	VTBL   V1.B16, [V10.B16], V12.B16
	VEOR   V12.B16, V11.B16, V11.B16
	VLD1   (R1), [V4.B16]
	VEOR   V4.B16, V11.B16, V11.B16
	VST1.P [V11.B16], 16(R1)

	SUB    $16, R3, R3
	B      loop_neon_add1to2

done_neon_add1to2:
	RET

// func gfMulAddEOR3(dst, src *byte, n int, lo, hi *byte)
// ARMv8.2 SHA-3 EOR3 variant: fuses two XORs into one VEOR3 instruction.
TEXT ·gfMulAddEOR3(SB), NOSPLIT, $0-40
	MOVD dst+0(FP), R0
	MOVD src+8(FP), R1
	MOVD n+16(FP), R2
	MOVD lo+24(FP), R3
	MOVD hi+32(FP), R4

	VLD1 (R3), [V6.B16]
	VLD1 (R4), [V7.B16]
	MOVD $0x0f, R5
	VMOV R5, V8.B[0]
	VDUP V8.B[0], V8.B16

loop_eor3_add:
	CMP    $16, R2
	BLT    done_eor3_add
	VLD1.P 16(R1), [V0.B16]
	VUSHR  $4, V0.B16, V1.B16
	VAND   V8.B16, V0.B16, V0.B16
	VTBL   V0.B16, [V6.B16], V2.B16
	VTBL   V1.B16, [V7.B16], V3.B16
	VLD1   (R0), [V4.B16]
	VEOR3  V3.B16, V2.B16, V4.B16, V2.B16
	VST1.P [V2.B16], 16(R0)
	SUB    $16, R2, R2
	B      loop_eor3_add

done_eor3_add:
	RET

// func gfMulAdd2EOR3(dst, srcA, srcB *byte, n int, loA, hiA, loB, hiB *byte)
TEXT ·gfMulAdd2EOR3(SB), NOSPLIT, $0-64
	MOVD dst+0(FP), R0
	MOVD srcA+8(FP), R1
	MOVD srcB+16(FP), R2
	MOVD n+24(FP), R3
	MOVD loA+32(FP), R4
	MOVD hiA+40(FP), R5
	MOVD loB+48(FP), R6
	MOVD hiB+56(FP), R7

	VLD1 (R4), [V6.B16]
	VLD1 (R5), [V7.B16]
	VLD1 (R6), [V9.B16]
	VLD1 (R7), [V10.B16]
	MOVD $0x0f, R8
	VMOV R8, V8.B[0]
	VDUP V8.B[0], V8.B16

loop_eor3_add2:
	CMP    $16, R3
	BLT    done_eor3_add2
	VLD1.P 16(R1), [V0.B16]
	VUSHR  $4, V0.B16, V1.B16
	VAND   V8.B16, V0.B16, V0.B16
	VTBL   V0.B16, [V6.B16], V2.B16
	VTBL   V1.B16, [V7.B16], V3.B16

	VLD1.P 16(R2), [V0.B16]
	VUSHR  $4, V0.B16, V1.B16
	VAND   V8.B16, V0.B16, V0.B16
	VTBL   V0.B16, [V9.B16], V11.B16
	VTBL   V1.B16, [V10.B16], V12.B16

	VLD1   (R0), [V4.B16]
	VEOR3  V3.B16, V2.B16, V4.B16, V2.B16
	VEOR3  V12.B16, V11.B16, V2.B16, V2.B16
	VST1.P [V2.B16], 16(R0)
	SUB    $16, R3, R3
	B      loop_eor3_add2

done_eor3_add2:
	RET

// func gfMulAdd1to2EOR3(dst0, dst1, src *byte, n int, lo0, hi0, lo1, hi1 *byte)
TEXT ·gfMulAdd1to2EOR3(SB), NOSPLIT, $0-64
	MOVD dst0+0(FP), R0
	MOVD dst1+8(FP), R1
	MOVD src+16(FP), R2
	MOVD n+24(FP), R3
	MOVD lo0+32(FP), R4
	MOVD hi0+40(FP), R5
	MOVD lo1+48(FP), R6
	MOVD hi1+56(FP), R7

	VLD1 (R4), [V6.B16]
	VLD1 (R5), [V7.B16]
	VLD1 (R6), [V9.B16]
	VLD1 (R7), [V10.B16]
	MOVD $0x0f, R8
	VMOV R8, V8.B[0]
	VDUP V8.B[0], V8.B16

loop_eor3_add1to2:
	CMP    $16, R3
	BLT    done_eor3_add1to2
	VLD1.P 16(R2), [V0.B16]
	VUSHR  $4, V0.B16, V1.B16
	VAND   V8.B16, V0.B16, V0.B16

	VTBL   V0.B16, [V6.B16], V2.B16
	VTBL   V1.B16, [V7.B16], V3.B16
	VLD1   (R0), [V4.B16]
	VEOR3  V3.B16, V2.B16, V4.B16, V2.B16
	VST1.P [V2.B16], 16(R0)

	VTBL   V0.B16, [V9.B16], V11.B16
	VTBL   V1.B16, [V10.B16], V12.B16
	VLD1   (R1), [V4.B16]
	VEOR3  V12.B16, V11.B16, V4.B16, V11.B16
	VST1.P [V11.B16], 16(R1)

	SUB    $16, R3, R3
	B      loop_eor3_add1to2

done_eor3_add1to2:
	RET
