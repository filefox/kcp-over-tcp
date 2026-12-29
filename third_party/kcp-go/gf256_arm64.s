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

// func gfCauchy1NEON(dst *byte, srcs **byte, c0 *byte, tbl *byte, nSrc, nBytes int)
// ARMv8.0-A baseline NEON fused multi-source Cauchy 1-output kernel (32B tiled).
// Accumulators stay in V0..V1 across all sources, eliminating repeated dst memory RMW.
// nBytes must be a positive multiple of 32.
TEXT ·gfCauchy1NEON(SB), NOSPLIT, $0-48
	MOVD dst+0(FP), R0
	MOVD srcs+8(FP), R1
	MOVD c0+16(FP), R2
	MOVD tbl+24(FP), R3
	MOVD nSrc+32(FP), R4
	MOVD nBytes+40(FP), R5

	CBZ R4, done_cauchy1_neon
	CBZ R5, done_cauchy1_neon

	MOVD $0x0f, R12
	VMOV R12, V8.B[0]
	VDUP V8.B[0], V8.B16
	MOVD $0, R12 // bx = 0

outer_cauchy1_neon:
	VEOR V0.B16, V0.B16, V0.B16
	VEOR V1.B16, V1.B16, V1.B16
	MOVD $0, R13 // cx = 0

inner_cauchy1_neon:
	MOVD  (R1)(R13<<3), R14
	ADD   R12, R14, R14
	VLD1  (R14), [V16.B16, V17.B16]
	VUSHR $4, V16.B16, V18.B16
	VAND  V8.B16, V16.B16, V16.B16
	VUSHR $4, V17.B16, V19.B16
	VAND  V8.B16, V17.B16, V17.B16

	MOVBU (R2)(R13), R15
	ADD   R15<<5, R3, R15
	VLD1  (R15), [V20.B16, V21.B16]
	VTBL  V16.B16, [V20.B16], V22.B16
	VTBL  V18.B16, [V21.B16], V23.B16
	VEOR  V23.B16, V22.B16, V22.B16
	VEOR  V22.B16, V0.B16, V0.B16

	VTBL  V17.B16, [V20.B16], V24.B16
	VTBL  V19.B16, [V21.B16], V25.B16
	VEOR  V25.B16, V24.B16, V24.B16
	VEOR  V24.B16, V1.B16, V1.B16

	ADD  $1, R13, R13
	CMP  R4, R13
	BLT  inner_cauchy1_neon

	ADD  R12, R0, R16
	VST1 [V0.B16, V1.B16], (R16)
	ADD  $32, R12, R12
	CMP  R5, R12
	BLT  outer_cauchy1_neon

done_cauchy1_neon:
	RET

// func gfCauchy2NEON(dst0, dst1 *byte, srcs **byte, c0, c1 *byte, tbl *byte, nSrc, nBytes int)
// ARMv8.0-A baseline NEON fused multi-source Cauchy 2-output kernel (32B tiled).
// Reads each source 32B once and updates dst0 (V0..V1) and dst1 (V2..V3) in registers.
// nBytes must be a positive multiple of 32.
TEXT ·gfCauchy2NEON(SB), NOSPLIT, $0-64
	MOVD dst0+0(FP), R0
	MOVD dst1+8(FP), R1
	MOVD srcs+16(FP), R2
	MOVD c0+24(FP), R3
	MOVD c1+32(FP), R4
	MOVD tbl+40(FP), R5
	MOVD nSrc+48(FP), R6
	MOVD nBytes+56(FP), R7

	CBZ R6, done_cauchy2_neon
	CBZ R7, done_cauchy2_neon

	MOVD $0x0f, R12
	VMOV R12, V8.B[0]
	VDUP V8.B[0], V8.B16
	MOVD $0, R12 // bx = 0

outer_cauchy2_neon:
	VEOR V0.B16, V0.B16, V0.B16
	VEOR V1.B16, V1.B16, V1.B16
	VEOR V2.B16, V2.B16, V2.B16
	VEOR V3.B16, V3.B16, V3.B16
	MOVD $0, R13 // cx = 0

inner_cauchy2_neon:
	MOVD  (R2)(R13<<3), R14
	ADD   R12, R14, R14
	VLD1  (R14), [V16.B16, V17.B16]
	VUSHR $4, V16.B16, V18.B16
	VAND  V8.B16, V16.B16, V16.B16
	VUSHR $4, V17.B16, V19.B16
	VAND  V8.B16, V17.B16, V17.B16

	MOVBU (R3)(R13), R15
	ADD   R15<<5, R5, R15
	VLD1  (R15), [V20.B16, V21.B16]
	VTBL  V16.B16, [V20.B16], V22.B16
	VTBL  V18.B16, [V21.B16], V23.B16
	VEOR  V23.B16, V22.B16, V22.B16
	VEOR  V22.B16, V0.B16, V0.B16
	VTBL  V17.B16, [V20.B16], V24.B16
	VTBL  V19.B16, [V21.B16], V25.B16
	VEOR  V25.B16, V24.B16, V24.B16
	VEOR  V24.B16, V1.B16, V1.B16

	MOVBU (R4)(R13), R15
	ADD   R15<<5, R5, R15
	VLD1  (R15), [V20.B16, V21.B16]
	VTBL  V16.B16, [V20.B16], V22.B16
	VTBL  V18.B16, [V21.B16], V23.B16
	VEOR  V23.B16, V22.B16, V22.B16
	VEOR  V22.B16, V2.B16, V2.B16
	VTBL  V17.B16, [V20.B16], V24.B16
	VTBL  V19.B16, [V21.B16], V25.B16
	VEOR  V25.B16, V24.B16, V24.B16
	VEOR  V24.B16, V3.B16, V3.B16

	ADD  $1, R13, R13
	CMP  R6, R13
	BLT  inner_cauchy2_neon

	ADD  R12, R0, R16
	VST1 [V0.B16, V1.B16], (R16)
	ADD  R12, R1, R16
	VST1 [V2.B16, V3.B16], (R16)
	ADD  $32, R12, R12
	CMP  R7, R12
	BLT  outer_cauchy2_neon

done_cauchy2_neon:
	RET

// func gfCauchy4NEON(dst0, dst1, dst2, dst3 *byte, srcs **byte, c0, c1, c2, c3 *byte, tbl *byte, nSrc, nBytes int)
// ARMv8.0-A baseline NEON fused multi-source Cauchy 1-to-4 output kernel (32B tiled).
// Uses ARM64's 32 NEON registers to keep all 4x32B repair accumulators (V0..V7) live
// across all sources, reading each source byte once and writing each dst byte once.
// nBytes must be a positive multiple of 32.
TEXT ·gfCauchy4NEON(SB), NOSPLIT, $0-96
	MOVD dst0+0(FP), R0
	MOVD dst1+8(FP), R1
	MOVD dst2+16(FP), R2
	MOVD dst3+24(FP), R3
	MOVD srcs+32(FP), R4
	MOVD c0+40(FP), R5
	MOVD c1+48(FP), R6
	MOVD c2+56(FP), R7
	MOVD c3+64(FP), R8
	MOVD tbl+72(FP), R9
	MOVD nSrc+80(FP), R10
	MOVD nBytes+88(FP), R11

	CBZ R10, done_cauchy4_neon
	CBZ R11, done_cauchy4_neon

	MOVD $0x0f, R12
	VMOV R12, V8.B[0]
	VDUP V8.B[0], V8.B16
	MOVD $0, R12 // bx = 0

outer_cauchy4_neon:
	VEOR V0.B16, V0.B16, V0.B16
	VEOR V1.B16, V1.B16, V1.B16
	VEOR V2.B16, V2.B16, V2.B16
	VEOR V3.B16, V3.B16, V3.B16
	VEOR V4.B16, V4.B16, V4.B16
	VEOR V5.B16, V5.B16, V5.B16
	VEOR V6.B16, V6.B16, V6.B16
	VEOR V7.B16, V7.B16, V7.B16
	MOVD $0, R13 // cx = 0

inner_cauchy4_neon:
	MOVD  (R4)(R13<<3), R14
	ADD   R12, R14, R14
	VLD1  (R14), [V16.B16, V17.B16]
	VUSHR $4, V16.B16, V18.B16
	VAND  V8.B16, V16.B16, V16.B16
	VUSHR $4, V17.B16, V19.B16
	VAND  V8.B16, V17.B16, V17.B16

	MOVBU (R5)(R13), R15
	ADD   R15<<5, R9, R15
	VLD1  (R15), [V20.B16, V21.B16]
	VTBL  V16.B16, [V20.B16], V22.B16
	VTBL  V18.B16, [V21.B16], V23.B16
	VEOR  V23.B16, V22.B16, V22.B16
	VEOR  V22.B16, V0.B16, V0.B16
	VTBL  V17.B16, [V20.B16], V24.B16
	VTBL  V19.B16, [V21.B16], V25.B16
	VEOR  V25.B16, V24.B16, V24.B16
	VEOR  V24.B16, V1.B16, V1.B16

	MOVBU (R6)(R13), R15
	ADD   R15<<5, R9, R15
	VLD1  (R15), [V20.B16, V21.B16]
	VTBL  V16.B16, [V20.B16], V22.B16
	VTBL  V18.B16, [V21.B16], V23.B16
	VEOR  V23.B16, V22.B16, V22.B16
	VEOR  V22.B16, V2.B16, V2.B16
	VTBL  V17.B16, [V20.B16], V24.B16
	VTBL  V19.B16, [V21.B16], V25.B16
	VEOR  V25.B16, V24.B16, V24.B16
	VEOR  V24.B16, V3.B16, V3.B16

	MOVBU (R7)(R13), R15
	ADD   R15<<5, R9, R15
	VLD1  (R15), [V20.B16, V21.B16]
	VTBL  V16.B16, [V20.B16], V22.B16
	VTBL  V18.B16, [V21.B16], V23.B16
	VEOR  V23.B16, V22.B16, V22.B16
	VEOR  V22.B16, V4.B16, V4.B16
	VTBL  V17.B16, [V20.B16], V24.B16
	VTBL  V19.B16, [V21.B16], V25.B16
	VEOR  V25.B16, V24.B16, V24.B16
	VEOR  V24.B16, V5.B16, V5.B16

	MOVBU (R8)(R13), R15
	ADD   R15<<5, R9, R15
	VLD1  (R15), [V20.B16, V21.B16]
	VTBL  V16.B16, [V20.B16], V22.B16
	VTBL  V18.B16, [V21.B16], V23.B16
	VEOR  V23.B16, V22.B16, V22.B16
	VEOR  V22.B16, V6.B16, V6.B16
	VTBL  V17.B16, [V20.B16], V24.B16
	VTBL  V19.B16, [V21.B16], V25.B16
	VEOR  V25.B16, V24.B16, V24.B16
	VEOR  V24.B16, V7.B16, V7.B16

	ADD  $1, R13, R13
	CMP  R10, R13
	BLT  inner_cauchy4_neon

	ADD  R12, R0, R16
	VST1 [V0.B16, V1.B16], (R16)
	ADD  R12, R1, R16
	VST1 [V2.B16, V3.B16], (R16)
	ADD  R12, R2, R16
	VST1 [V4.B16, V5.B16], (R16)
	ADD  R12, R3, R16
	VST1 [V6.B16, V7.B16], (R16)
	ADD  $32, R12, R12
	CMP  R11, R12
	BLT  outer_cauchy4_neon

done_cauchy4_neon:
	RET

// func gfCauchy1EOR3(dst *byte, srcs **byte, c0 *byte, tbl *byte, nSrc, nBytes int)
// ARMv8.2 SHA-3 EOR3 variant of gfCauchy1NEON (32B tiled): fuses each double VEOR
// into a single VEOR3 instruction (Apple Silicon M1-M4, Graviton 3+, modern Android).
TEXT ·gfCauchy1EOR3(SB), NOSPLIT, $0-48
	MOVD dst+0(FP), R0
	MOVD srcs+8(FP), R1
	MOVD c0+16(FP), R2
	MOVD tbl+24(FP), R3
	MOVD nSrc+32(FP), R4
	MOVD nBytes+40(FP), R5

	CBZ R4, done_cauchy1_eor3
	CBZ R5, done_cauchy1_eor3

	MOVD $0x0f, R12
	VMOV R12, V8.B[0]
	VDUP V8.B[0], V8.B16
	MOVD $0, R12

outer_cauchy1_eor3:
	VEOR V0.B16, V0.B16, V0.B16
	VEOR V1.B16, V1.B16, V1.B16
	MOVD $0, R13

inner_cauchy1_eor3:
	MOVD  (R1)(R13<<3), R14
	ADD   R12, R14, R14
	VLD1  (R14), [V16.B16, V17.B16]
	VUSHR $4, V16.B16, V18.B16
	VAND  V8.B16, V16.B16, V16.B16
	VUSHR $4, V17.B16, V19.B16
	VAND  V8.B16, V17.B16, V17.B16

	MOVBU (R2)(R13), R15
	ADD   R15<<5, R3, R15
	VLD1  (R15), [V20.B16, V21.B16]
	VTBL  V16.B16, [V20.B16], V22.B16
	VTBL  V18.B16, [V21.B16], V23.B16
	VEOR3 V23.B16, V22.B16, V0.B16, V0.B16

	VTBL  V17.B16, [V20.B16], V24.B16
	VTBL  V19.B16, [V21.B16], V25.B16
	VEOR3 V25.B16, V24.B16, V1.B16, V1.B16

	ADD  $1, R13, R13
	CMP  R4, R13
	BLT  inner_cauchy1_eor3

	ADD  R12, R0, R16
	VST1 [V0.B16, V1.B16], (R16)
	ADD  $32, R12, R12
	CMP  R5, R12
	BLT  outer_cauchy1_eor3

done_cauchy1_eor3:
	RET

// func gfCauchy2EOR3(dst0, dst1 *byte, srcs **byte, c0, c1 *byte, tbl *byte, nSrc, nBytes int)
// ARMv8.2 SHA-3 EOR3 variant of gfCauchy2NEON (32B tiled).
TEXT ·gfCauchy2EOR3(SB), NOSPLIT, $0-64
	MOVD dst0+0(FP), R0
	MOVD dst1+8(FP), R1
	MOVD srcs+16(FP), R2
	MOVD c0+24(FP), R3
	MOVD c1+32(FP), R4
	MOVD tbl+40(FP), R5
	MOVD nSrc+48(FP), R6
	MOVD nBytes+56(FP), R7

	CBZ R6, done_cauchy2_eor3
	CBZ R7, done_cauchy2_eor3

	MOVD $0x0f, R12
	VMOV R12, V8.B[0]
	VDUP V8.B[0], V8.B16
	MOVD $0, R12

outer_cauchy2_eor3:
	VEOR V0.B16, V0.B16, V0.B16
	VEOR V1.B16, V1.B16, V1.B16
	VEOR V2.B16, V2.B16, V2.B16
	VEOR V3.B16, V3.B16, V3.B16
	MOVD $0, R13

inner_cauchy2_eor3:
	MOVD  (R2)(R13<<3), R14
	ADD   R12, R14, R14
	VLD1  (R14), [V16.B16, V17.B16]
	VUSHR $4, V16.B16, V18.B16
	VAND  V8.B16, V16.B16, V16.B16
	VUSHR $4, V17.B16, V19.B16
	VAND  V8.B16, V17.B16, V17.B16

	MOVBU (R3)(R13), R15
	ADD   R15<<5, R5, R15
	VLD1  (R15), [V20.B16, V21.B16]
	VTBL  V16.B16, [V20.B16], V22.B16
	VTBL  V18.B16, [V21.B16], V23.B16
	VEOR3 V23.B16, V22.B16, V0.B16, V0.B16
	VTBL  V17.B16, [V20.B16], V24.B16
	VTBL  V19.B16, [V21.B16], V25.B16
	VEOR3 V25.B16, V24.B16, V1.B16, V1.B16

	MOVBU (R4)(R13), R15
	ADD   R15<<5, R5, R15
	VLD1  (R15), [V20.B16, V21.B16]
	VTBL  V16.B16, [V20.B16], V22.B16
	VTBL  V18.B16, [V21.B16], V23.B16
	VEOR3 V23.B16, V22.B16, V2.B16, V2.B16
	VTBL  V17.B16, [V20.B16], V24.B16
	VTBL  V19.B16, [V21.B16], V25.B16
	VEOR3 V25.B16, V24.B16, V3.B16, V3.B16

	ADD  $1, R13, R13
	CMP  R6, R13
	BLT  inner_cauchy2_eor3

	ADD  R12, R0, R16
	VST1 [V0.B16, V1.B16], (R16)
	ADD  R12, R1, R16
	VST1 [V2.B16, V3.B16], (R16)
	ADD  $32, R12, R12
	CMP  R7, R12
	BLT  outer_cauchy2_eor3

done_cauchy2_eor3:
	RET

// func gfCauchy4EOR3(dst0, dst1, dst2, dst3 *byte, srcs **byte, c0, c1, c2, c3 *byte, tbl *byte, nSrc, nBytes int)
// ARMv8.2 SHA-3 EOR3 variant of gfCauchy4NEON (32B tiled, 4x32B accumulators live in V0..V7).
TEXT ·gfCauchy4EOR3(SB), NOSPLIT, $0-96
	MOVD dst0+0(FP), R0
	MOVD dst1+8(FP), R1
	MOVD dst2+16(FP), R2
	MOVD dst3+24(FP), R3
	MOVD srcs+32(FP), R4
	MOVD c0+40(FP), R5
	MOVD c1+48(FP), R6
	MOVD c2+56(FP), R7
	MOVD c3+64(FP), R8
	MOVD tbl+72(FP), R9
	MOVD nSrc+80(FP), R10
	MOVD nBytes+88(FP), R11

	CBZ R10, done_cauchy4_eor3
	CBZ R11, done_cauchy4_eor3

	MOVD $0x0f, R12
	VMOV R12, V8.B[0]
	VDUP V8.B[0], V8.B16
	MOVD $0, R12

outer_cauchy4_eor3:
	VEOR V0.B16, V0.B16, V0.B16
	VEOR V1.B16, V1.B16, V1.B16
	VEOR V2.B16, V2.B16, V2.B16
	VEOR V3.B16, V3.B16, V3.B16
	VEOR V4.B16, V4.B16, V4.B16
	VEOR V5.B16, V5.B16, V5.B16
	VEOR V6.B16, V6.B16, V6.B16
	VEOR V7.B16, V7.B16, V7.B16
	MOVD $0, R13

inner_cauchy4_eor3:
	MOVD  (R4)(R13<<3), R14
	ADD   R12, R14, R14
	VLD1  (R14), [V16.B16, V17.B16]
	VUSHR $4, V16.B16, V18.B16
	VAND  V8.B16, V16.B16, V16.B16
	VUSHR $4, V17.B16, V19.B16
	VAND  V8.B16, V17.B16, V17.B16

	MOVBU (R5)(R13), R15
	ADD   R15<<5, R9, R15
	VLD1  (R15), [V20.B16, V21.B16]
	VTBL  V16.B16, [V20.B16], V22.B16
	VTBL  V18.B16, [V21.B16], V23.B16
	VEOR3 V23.B16, V22.B16, V0.B16, V0.B16
	VTBL  V17.B16, [V20.B16], V24.B16
	VTBL  V19.B16, [V21.B16], V25.B16
	VEOR3 V25.B16, V24.B16, V1.B16, V1.B16

	MOVBU (R6)(R13), R15
	ADD   R15<<5, R9, R15
	VLD1  (R15), [V20.B16, V21.B16]
	VTBL  V16.B16, [V20.B16], V22.B16
	VTBL  V18.B16, [V21.B16], V23.B16
	VEOR3 V23.B16, V22.B16, V2.B16, V2.B16
	VTBL  V17.B16, [V20.B16], V24.B16
	VTBL  V19.B16, [V21.B16], V25.B16
	VEOR3 V25.B16, V24.B16, V3.B16, V3.B16

	MOVBU (R7)(R13), R15
	ADD   R15<<5, R9, R15
	VLD1  (R15), [V20.B16, V21.B16]
	VTBL  V16.B16, [V20.B16], V22.B16
	VTBL  V18.B16, [V21.B16], V23.B16
	VEOR3 V23.B16, V22.B16, V4.B16, V4.B16
	VTBL  V17.B16, [V20.B16], V24.B16
	VTBL  V19.B16, [V21.B16], V25.B16
	VEOR3 V25.B16, V24.B16, V5.B16, V5.B16

	MOVBU (R8)(R13), R15
	ADD   R15<<5, R9, R15
	VLD1  (R15), [V20.B16, V21.B16]
	VTBL  V16.B16, [V20.B16], V22.B16
	VTBL  V18.B16, [V21.B16], V23.B16
	VEOR3 V23.B16, V22.B16, V6.B16, V6.B16
	VTBL  V17.B16, [V20.B16], V24.B16
	VTBL  V19.B16, [V21.B16], V25.B16
	VEOR3 V25.B16, V24.B16, V7.B16, V7.B16

	ADD  $1, R13, R13
	CMP  R10, R13
	BLT  inner_cauchy4_eor3

	ADD  R12, R0, R16
	VST1 [V0.B16, V1.B16], (R16)
	ADD  R12, R1, R16
	VST1 [V2.B16, V3.B16], (R16)
	ADD  R12, R2, R16
	VST1 [V4.B16, V5.B16], (R16)
	ADD  R12, R3, R16
	VST1 [V6.B16, V7.B16], (R16)
	ADD  $32, R12, R12
	CMP  R11, R12
	BLT  outer_cauchy4_eor3

done_cauchy4_eor3:
	RET
