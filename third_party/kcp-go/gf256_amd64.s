//go:build amd64 && !noasm

#include "textflag.h"

// func gfMulAddAVX2(dst, src *byte, n int, lo, hi *byte)
// Processes n bytes (must be a positive multiple of 32).
TEXT ·gfMulAddAVX2(SB), NOSPLIT, $0-40
	MOVQ dst+0(FP), DI
	MOVQ src+8(FP), SI
	MOVQ n+16(FP), CX
	MOVQ lo+24(FP), AX
	MOVQ hi+32(FP), DX

	VBROADCASTI128 (AX), Y6
	VBROADCASTI128 (DX), Y7
	LEAQ ·gf16MaskInit(SB), R8
	VBROADCASTI128 (R8), Y5

	SHRQ $5, CX
	TESTQ CX, CX
	JZ   done_avx2_add

loop_avx2_add:
	VMOVDQU (SI), Y0
	VPSRLQ  $4, Y0, Y1
	VPAND   Y5, Y0, Y0
	VPAND   Y5, Y1, Y1
	VPSHUFB Y0, Y6, Y2
	VPSHUFB Y1, Y7, Y3
	VPXOR   Y3, Y2, Y2
	VMOVDQU (DI), Y4
	VPXOR   Y4, Y2, Y2
	VMOVDQU Y2, (DI)
	ADDQ    $32, SI
	ADDQ    $32, DI
	DECQ    CX
	JNZ     loop_avx2_add

done_avx2_add:
	VZEROUPPER
	RET

// func gfMulAVX2(dst, src *byte, n int, lo, hi *byte)
// Aliasing-safe (dst == src allowed). Processes n bytes (multiple of 32).
TEXT ·gfMulAVX2(SB), NOSPLIT, $0-40
	MOVQ dst+0(FP), DI
	MOVQ src+8(FP), SI
	MOVQ n+16(FP), CX
	MOVQ lo+24(FP), AX
	MOVQ hi+32(FP), DX

	VBROADCASTI128 (AX), Y6
	VBROADCASTI128 (DX), Y7
	LEAQ ·gf16MaskInit(SB), R8
	VBROADCASTI128 (R8), Y5

	SHRQ $5, CX
	TESTQ CX, CX
	JZ   done_avx2_mul

loop_avx2_mul:
	VMOVDQU (SI), Y0
	VPSRLQ  $4, Y0, Y1
	VPAND   Y5, Y0, Y0
	VPAND   Y5, Y1, Y1
	VPSHUFB Y0, Y6, Y2
	VPSHUFB Y1, Y7, Y3
	VPXOR   Y3, Y2, Y2
	VMOVDQU Y2, (DI)
	ADDQ    $32, SI
	ADDQ    $32, DI
	DECQ    CX
	JNZ     loop_avx2_mul

done_avx2_mul:
	VZEROUPPER
	RET

// func gfMulAddSSSE3(dst, src *byte, n int, lo, hi *byte)
// Processes n bytes (must be a positive multiple of 16).
TEXT ·gfMulAddSSSE3(SB), NOSPLIT, $0-40
	MOVQ dst+0(FP), DI
	MOVQ src+8(FP), SI
	MOVQ n+16(FP), CX
	MOVQ lo+24(FP), AX
	MOVQ hi+32(FP), DX

	MOVOU (AX), X6
	MOVOU (DX), X7
	LEAQ  ·gf16MaskInit(SB), R8
	MOVOU (R8), X5

	SHRQ $4, CX
	TESTQ CX, CX
	JZ   done_ssse3_add

loop_ssse3_add:
	MOVOU  (SI), X0
	MOVO   X0, X1
	PSRLQ  $4, X1
	PAND   X5, X0
	PAND   X5, X1
	MOVO   X6, X2
	MOVO   X7, X3
	PSHUFB X0, X2
	PSHUFB X1, X3
	PXOR   X3, X2
	MOVOU  (DI), X4
	PXOR   X4, X2
	MOVOU  X2, (DI)
	ADDQ   $16, SI
	ADDQ   $16, DI
	DECQ   CX
	JNZ    loop_ssse3_add

done_ssse3_add:
	RET

// func gfMulSSSE3(dst, src *byte, n int, lo, hi *byte)
// Aliasing-safe (dst == src allowed). Processes n bytes (multiple of 16).
TEXT ·gfMulSSSE3(SB), NOSPLIT, $0-40
	MOVQ dst+0(FP), DI
	MOVQ src+8(FP), SI
	MOVQ n+16(FP), CX
	MOVQ lo+24(FP), AX
	MOVQ hi+32(FP), DX

	MOVOU (AX), X6
	MOVOU (DX), X7
	LEAQ  ·gf16MaskInit(SB), R8
	MOVOU (R8), X5

	SHRQ $4, CX
	TESTQ CX, CX
	JZ   done_ssse3_mul

loop_ssse3_mul:
	MOVOU  (SI), X0
	MOVO   X0, X1
	PSRLQ  $4, X1
	PAND   X5, X0
	PAND   X5, X1
	MOVO   X6, X2
	MOVO   X7, X3
	PSHUFB X0, X2
	PSHUFB X1, X3
	PXOR   X3, X2
	MOVOU  X2, (DI)
	ADDQ   $16, SI
	ADDQ   $16, DI
	DECQ   CX
	JNZ    loop_ssse3_mul

done_ssse3_mul:
	RET

// func gfMulAdd2AVX2(dst, srcA, srcB *byte, n int, loA, hiA, loB, hiB *byte)
// Computes dst[i] ^= cA*srcA[i] ^ cB*srcB[i] for n bytes (multiple of 32).
TEXT ·gfMulAdd2AVX2(SB), NOSPLIT, $0-64
	MOVQ dst+0(FP), DI
	MOVQ srcA+8(FP), SI
	MOVQ srcB+16(FP), R9
	MOVQ n+24(FP), CX
	MOVQ loA+32(FP), AX
	MOVQ hiA+40(FP), DX
	MOVQ loB+48(FP), R10
	MOVQ hiB+56(FP), R11

	VBROADCASTI128 (AX), Y6
	VBROADCASTI128 (DX), Y7
	VBROADCASTI128 (R10), Y8
	VBROADCASTI128 (R11), Y9
	LEAQ ·gf16MaskInit(SB), R8
	VBROADCASTI128 (R8), Y5

	SHRQ $5, CX
	TESTQ CX, CX
	JZ   done_avx2_add2

loop_avx2_add2:
	VMOVDQU (SI), Y0
	VPSRLQ  $4, Y0, Y1
	VPAND   Y5, Y0, Y0
	VPAND   Y5, Y1, Y1
	VPSHUFB Y0, Y6, Y2
	VPSHUFB Y1, Y7, Y3
	VPXOR   Y3, Y2, Y2

	VMOVDQU (R9), Y0
	VPSRLQ  $4, Y0, Y1
	VPAND   Y5, Y0, Y0
	VPAND   Y5, Y1, Y1
	VPSHUFB Y0, Y8, Y10
	VPSHUFB Y1, Y9, Y11
	VPXOR   Y11, Y10, Y10

	VPXOR   Y10, Y2, Y2
	VMOVDQU (DI), Y4
	VPXOR   Y4, Y2, Y2
	VMOVDQU Y2, (DI)
	ADDQ    $32, SI
	ADDQ    $32, R9
	ADDQ    $32, DI
	DECQ    CX
	JNZ     loop_avx2_add2

done_avx2_add2:
	VZEROUPPER
	RET

// func gfMulAdd2SSSE3(dst, srcA, srcB *byte, n int, loA, hiA, loB, hiB *byte)
// Computes dst[i] ^= cA*srcA[i] ^ cB*srcB[i] for n bytes (multiple of 16).
TEXT ·gfMulAdd2SSSE3(SB), NOSPLIT, $0-64
	MOVQ dst+0(FP), DI
	MOVQ srcA+8(FP), SI
	MOVQ srcB+16(FP), R9
	MOVQ n+24(FP), CX
	MOVQ loA+32(FP), AX
	MOVQ hiA+40(FP), DX
	MOVQ loB+48(FP), R10
	MOVQ hiB+56(FP), R11

	MOVOU (AX), X6
	MOVOU (DX), X7
	MOVOU (R10), X8
	MOVOU (R11), X9
	LEAQ  ·gf16MaskInit(SB), R8
	MOVOU (R8), X5

	SHRQ $4, CX
	TESTQ CX, CX
	JZ   done_ssse3_add2

loop_ssse3_add2:
	MOVOU  (SI), X0
	MOVO   X0, X1
	PSRLQ  $4, X1
	PAND   X5, X0
	PAND   X5, X1
	MOVO   X6, X2
	MOVO   X7, X3
	PSHUFB X0, X2
	PSHUFB X1, X3
	PXOR   X3, X2

	MOVOU  (R9), X0
	MOVO   X0, X1
	PSRLQ  $4, X1
	PAND   X5, X0
	PAND   X5, X1
	MOVO   X8, X10
	MOVO   X9, X11
	PSHUFB X0, X10
	PSHUFB X1, X11
	PXOR   X11, X10

	PXOR   X10, X2
	MOVOU  (DI), X4
	PXOR   X4, X2
	MOVOU  X2, (DI)
	ADDQ   $16, SI
	ADDQ   $16, R9
	ADDQ   $16, DI
	DECQ   CX
	JNZ    loop_ssse3_add2

done_ssse3_add2:
	RET

// func gfMulAdd1to2AVX2(dst0, dst1, src *byte, n int, lo0, hi0, lo1, hi1 *byte)
// Computes dst0[i] ^= c0*src[i] and dst1[i] ^= c1*src[i] reading src once (multiple of 32).
TEXT ·gfMulAdd1to2AVX2(SB), NOSPLIT, $0-64
	MOVQ dst0+0(FP), DI
	MOVQ dst1+8(FP), SI
	MOVQ src+16(FP), R9
	MOVQ n+24(FP), CX
	MOVQ lo0+32(FP), AX
	MOVQ hi0+40(FP), DX
	MOVQ lo1+48(FP), R10
	MOVQ hi1+56(FP), R11

	VBROADCASTI128 (AX), Y6
	VBROADCASTI128 (DX), Y7
	VBROADCASTI128 (R10), Y8
	VBROADCASTI128 (R11), Y9
	LEAQ ·gf16MaskInit(SB), R8
	VBROADCASTI128 (R8), Y5

	SHRQ $5, CX
	TESTQ CX, CX
	JZ   done_avx2_add1to2

loop_avx2_add1to2:
	VMOVDQU (R9), Y0
	VPSRLQ  $4, Y0, Y1
	VPAND   Y5, Y0, Y0
	VPAND   Y5, Y1, Y1

	VPSHUFB Y0, Y6, Y2
	VPSHUFB Y1, Y7, Y3
	VPXOR   Y3, Y2, Y2
	VMOVDQU (DI), Y4
	VPXOR   Y4, Y2, Y2
	VMOVDQU Y2, (DI)

	VPSHUFB Y0, Y8, Y10
	VPSHUFB Y1, Y9, Y11
	VPXOR   Y11, Y10, Y10
	VMOVDQU (SI), Y4
	VPXOR   Y4, Y10, Y10
	VMOVDQU Y10, (SI)

	ADDQ    $32, R9
	ADDQ    $32, DI
	ADDQ    $32, SI
	DECQ    CX
	JNZ     loop_avx2_add1to2

done_avx2_add1to2:
	VZEROUPPER
	RET

// func gfMulAdd1to2SSSE3(dst0, dst1, src *byte, n int, lo0, hi0, lo1, hi1 *byte)
// Computes dst0[i] ^= c0*src[i] and dst1[i] ^= c1*src[i] reading src once (multiple of 16).
TEXT ·gfMulAdd1to2SSSE3(SB), NOSPLIT, $0-64
	MOVQ dst0+0(FP), DI
	MOVQ dst1+8(FP), SI
	MOVQ src+16(FP), R9
	MOVQ n+24(FP), CX
	MOVQ lo0+32(FP), AX
	MOVQ hi0+40(FP), DX
	MOVQ lo1+48(FP), R10
	MOVQ hi1+56(FP), R11

	MOVOU (AX), X6
	MOVOU (DX), X7
	MOVOU (R10), X8
	MOVOU (R11), X9
	LEAQ  ·gf16MaskInit(SB), R8
	MOVOU (R8), X5

	SHRQ $4, CX
	TESTQ CX, CX
	JZ   done_ssse3_add1to2

loop_ssse3_add1to2:
	MOVOU  (R9), X0
	MOVO   X0, X1
	PSRLQ  $4, X1
	PAND   X5, X0
	PAND   X5, X1

	MOVO   X6, X2
	MOVO   X7, X3
	PSHUFB X0, X2
	PSHUFB X1, X3
	PXOR   X3, X2
	MOVOU  (DI), X4
	PXOR   X4, X2
	MOVOU  X2, (DI)

	MOVO   X8, X10
	MOVO   X9, X11
	PSHUFB X0, X10
	PSHUFB X1, X11
	PXOR   X11, X10
	MOVOU  (SI), X4
	PXOR   X4, X10
	MOVOU  X10, (SI)

	ADDQ   $16, R9
	ADDQ   $16, DI
	ADDQ   $16, SI
	DECQ   CX
	JNZ    loop_ssse3_add1to2

done_ssse3_add1to2:
	RET

// func gfMulAddGFNI(dst, src *byte, n int, mat uint64)
// Computes dst[i] ^= c*src[i] using AVX2+GFNI (multiple of 32 bytes).
TEXT ·gfMulAddGFNI(SB), NOSPLIT, $0-32
	MOVQ dst+0(FP), DI
	MOVQ src+8(FP), SI
	MOVQ n+16(FP), CX
	VPBROADCASTQ mat+24(FP), Y6

	SHRQ $5, CX
	TESTQ CX, CX
	JZ   done_gfni_add

loop_gfni_add:
	VMOVDQU        (SI), Y0
	VGF2P8AFFINEQB $0, Y6, Y0, Y0
	VMOVDQU        (DI), Y1
	VPXOR          Y1, Y0, Y0
	VMOVDQU        Y0, (DI)
	ADDQ           $32, SI
	ADDQ           $32, DI
	DECQ           CX
	JNZ            loop_gfni_add

done_gfni_add:
	VZEROUPPER
	RET

// func gfMulGFNI(dst, src *byte, n int, mat uint64)
// Aliasing-safe (dst == src allowed) AVX2+GFNI multiply (multiple of 32 bytes).
TEXT ·gfMulGFNI(SB), NOSPLIT, $0-32
	MOVQ dst+0(FP), DI
	MOVQ src+8(FP), SI
	MOVQ n+16(FP), CX
	VPBROADCASTQ mat+24(FP), Y6

	SHRQ $5, CX
	TESTQ CX, CX
	JZ   done_gfni_mul

loop_gfni_mul:
	VMOVDQU        (SI), Y0
	VGF2P8AFFINEQB $0, Y6, Y0, Y0
	VMOVDQU        Y0, (DI)
	ADDQ           $32, SI
	ADDQ           $32, DI
	DECQ           CX
	JNZ            loop_gfni_mul

done_gfni_mul:
	VZEROUPPER
	RET

// func gfMulAdd2GFNI(dst, srcA, srcB *byte, n int, matA, matB uint64)
// Computes dst[i] ^= cA*srcA[i] ^ cB*srcB[i] using AVX2+GFNI (multiple of 32 bytes).
TEXT ·gfMulAdd2GFNI(SB), NOSPLIT, $0-48
	MOVQ dst+0(FP), DI
	MOVQ srcA+8(FP), SI
	MOVQ srcB+16(FP), R9
	MOVQ n+24(FP), CX
	VPBROADCASTQ matA+32(FP), Y6
	VPBROADCASTQ matB+40(FP), Y7

	SHRQ $5, CX
	TESTQ CX, CX
	JZ   done_gfni_add2

loop_gfni_add2:
	VMOVDQU        (SI), Y0
	VGF2P8AFFINEQB $0, Y6, Y0, Y0
	VMOVDQU        (R9), Y1
	VGF2P8AFFINEQB $0, Y7, Y1, Y1
	VPXOR          Y1, Y0, Y0
	VMOVDQU        (DI), Y2
	VPXOR          Y2, Y0, Y0
	VMOVDQU        Y0, (DI)
	ADDQ           $32, SI
	ADDQ           $32, R9
	ADDQ           $32, DI
	DECQ           CX
	JNZ            loop_gfni_add2

done_gfni_add2:
	VZEROUPPER
	RET

// func gfMulAdd1to2GFNI(dst0, dst1, src *byte, n int, mat0, mat1 uint64)
// Computes dst0[i] ^= c0*src[i] and dst1[i] ^= c1*src[i] reading src once (multiple of 32 bytes).
TEXT ·gfMulAdd1to2GFNI(SB), NOSPLIT, $0-48
	MOVQ dst0+0(FP), DI
	MOVQ dst1+8(FP), SI
	MOVQ src+16(FP), R9
	MOVQ n+24(FP), CX
	VPBROADCASTQ mat0+32(FP), Y6
	VPBROADCASTQ mat1+40(FP), Y7

	SHRQ $5, CX
	TESTQ CX, CX
	JZ   done_gfni_add1to2

loop_gfni_add1to2:
	VMOVDQU        (R9), Y0
	VGF2P8AFFINEQB $0, Y6, Y0, Y1
	VGF2P8AFFINEQB $0, Y7, Y0, Y2
	VMOVDQU        (DI), Y3
	VPXOR          Y3, Y1, Y1
	VMOVDQU        Y1, (DI)
	VMOVDQU        (SI), Y4
	VPXOR          Y4, Y2, Y2
	VMOVDQU        Y2, (SI)
	ADDQ           $32, R9
	ADDQ           $32, DI
	ADDQ           $32, SI
	DECQ           CX
	JNZ            loop_gfni_add1to2

done_gfni_add1to2:
	VZEROUPPER
	RET

// func gfCauchy2GFNI(dst0, dst1 *byte, srcs **byte, c0, c1 *byte, aff *uint64, nSrc, nBytes int)
// Cache-line-tiled (64B) multi-source Cauchy dual-output kernel using AVX2+GFNI.
// nBytes must be a positive multiple of 64; nSrc must be > 0.
TEXT ·gfCauchy2GFNI(SB), NOSPLIT, $0-64
	MOVQ dst0+0(FP), DI
	MOVQ dst1+8(FP), SI
	MOVQ srcs+16(FP), R8
	MOVQ c0+24(FP), R9
	MOVQ c1+32(FP), R10
	MOVQ aff+40(FP), R11
	MOVQ nSrc+48(FP), R12
	MOVQ nBytes+56(FP), R13

	TESTQ R12, R12
	JZ    done_cauchy2_gfni
	TESTQ R13, R13
	JZ    done_cauchy2_gfni
	XORQ  BX, BX

outer_cauchy2_gfni:
	VPXOR Y0, Y0, Y0
	VPXOR Y1, Y1, Y1
	VPXOR Y2, Y2, Y2
	VPXOR Y3, Y3, Y3
	XORQ  CX, CX

inner_cauchy2_gfni:
	MOVQ           (R8)(CX*8), DX
	VMOVDQU        (DX)(BX*1), Y4
	VMOVDQU        32(DX)(BX*1), Y5
	MOVBLZX        (R9)(CX*1), AX
	VPBROADCASTQ   (R11)(AX*8), Y6
	MOVBLZX        (R10)(CX*1), AX
	VPBROADCASTQ   (R11)(AX*8), Y7
	VGF2P8AFFINEQB $0, Y6, Y4, Y8
	VPXOR          Y8, Y0, Y0
	VGF2P8AFFINEQB $0, Y6, Y5, Y9
	VPXOR          Y9, Y1, Y1
	VGF2P8AFFINEQB $0, Y7, Y4, Y10
	VPXOR          Y10, Y2, Y2
	VGF2P8AFFINEQB $0, Y7, Y5, Y11
	VPXOR          Y11, Y3, Y3
	INCQ           CX
	CMPQ           CX, R12
	JB             inner_cauchy2_gfni

	VMOVDQU Y0, (DI)(BX*1)
	VMOVDQU Y1, 32(DI)(BX*1)
	VMOVDQU Y2, (SI)(BX*1)
	VMOVDQU Y3, 32(SI)(BX*1)
	ADDQ    $64, BX
	CMPQ    BX, R13
	JB      outer_cauchy2_gfni

done_cauchy2_gfni:
	VZEROUPPER
	RET

// func gfCauchy1GFNI(dst *byte, srcs **byte, c0 *byte, aff *uint64, nSrc, nBytes int)
// Cache-line-tiled (64B) multi-source Cauchy single-output kernel using AVX2+GFNI.
TEXT ·gfCauchy1GFNI(SB), NOSPLIT, $0-48
	MOVQ dst+0(FP), DI
	MOVQ srcs+8(FP), R8
	MOVQ c0+16(FP), R9
	MOVQ aff+24(FP), R11
	MOVQ nSrc+32(FP), R12
	MOVQ nBytes+40(FP), R13

	TESTQ R12, R12
	JZ    done_cauchy1_gfni
	TESTQ R13, R13
	JZ    done_cauchy1_gfni
	XORQ  BX, BX

outer_cauchy1_gfni:
	VPXOR Y0, Y0, Y0
	VPXOR Y1, Y1, Y1
	XORQ  CX, CX

inner_cauchy1_gfni:
	MOVQ           (R8)(CX*8), DX
	VMOVDQU        (DX)(BX*1), Y4
	VMOVDQU        32(DX)(BX*1), Y5
	MOVBLZX        (R9)(CX*1), AX
	VPBROADCASTQ   (R11)(AX*8), Y6
	VGF2P8AFFINEQB $0, Y6, Y4, Y8
	VPXOR          Y8, Y0, Y0
	VGF2P8AFFINEQB $0, Y6, Y5, Y9
	VPXOR          Y9, Y1, Y1
	INCQ           CX
	CMPQ           CX, R12
	JB             inner_cauchy1_gfni

	VMOVDQU Y0, (DI)(BX*1)
	VMOVDQU Y1, 32(DI)(BX*1)
	ADDQ    $64, BX
	CMPQ    BX, R13
	JB      outer_cauchy1_gfni

done_cauchy1_gfni:
	VZEROUPPER
	RET

// func gfCauchy2AVX2(dst0, dst1 *byte, srcs **byte, c0, c1 *byte, tbl *byte, nSrc, nBytes int)
// Cache-line-tiled (64B) multi-source Cauchy dual-output kernel using AVX2 VPSHUFB.
// tbl points to gfSplitPair[0][0] (32 bytes per coefficient: 16B low, 16B high).
TEXT ·gfCauchy2AVX2(SB), NOSPLIT, $0-64
	MOVQ dst0+0(FP), DI
	MOVQ dst1+8(FP), SI
	MOVQ srcs+16(FP), R8
	MOVQ c0+24(FP), R9
	MOVQ c1+32(FP), R10
	MOVQ tbl+40(FP), R11
	MOVQ nSrc+48(FP), R12
	MOVQ nBytes+56(FP), R13

	TESTQ R12, R12
	JZ    done_cauchy2_avx2
	TESTQ R13, R13
	JZ    done_cauchy2_avx2
	LEAQ           ·gf16MaskInit(SB), AX
	VBROADCASTI128 (AX), Y15
	XORQ           BX, BX

outer_cauchy2_avx2:
	VPXOR Y0, Y0, Y0
	VPXOR Y1, Y1, Y1
	VPXOR Y2, Y2, Y2
	VPXOR Y3, Y3, Y3
	XORQ  CX, CX

inner_cauchy2_avx2:
	MOVQ           (R8)(CX*8), DX
	VMOVDQU        (DX)(BX*1), Y4
	VPSRLQ         $4, Y4, Y5
	VPAND          Y15, Y4, Y4
	VPAND          Y15, Y5, Y5
	VMOVDQU        32(DX)(BX*1), Y6
	VPSRLQ         $4, Y6, Y7
	VPAND          Y15, Y6, Y6
	VPAND          Y15, Y7, Y7

	MOVBLZX        (R9)(CX*1), AX
	SHLQ           $5, AX
	VBROADCASTI128 (R11)(AX*1), Y8
	VBROADCASTI128 16(R11)(AX*1), Y9
	VPSHUFB        Y4, Y8, Y10
	VPSHUFB        Y5, Y9, Y11
	VPXOR          Y11, Y10, Y10
	VPXOR          Y10, Y0, Y0
	VPSHUFB        Y6, Y8, Y12
	VPSHUFB        Y7, Y9, Y13
	VPXOR          Y13, Y12, Y12
	VPXOR          Y12, Y1, Y1

	MOVBLZX        (R10)(CX*1), AX
	SHLQ           $5, AX
	VBROADCASTI128 (R11)(AX*1), Y8
	VBROADCASTI128 16(R11)(AX*1), Y9
	VPSHUFB        Y4, Y8, Y10
	VPSHUFB        Y5, Y9, Y11
	VPXOR          Y11, Y10, Y10
	VPXOR          Y10, Y2, Y2
	VPSHUFB        Y6, Y8, Y12
	VPSHUFB        Y7, Y9, Y13
	VPXOR          Y13, Y12, Y12
	VPXOR          Y12, Y3, Y3

	INCQ CX
	CMPQ CX, R12
	JB   inner_cauchy2_avx2

	VMOVDQU Y0, (DI)(BX*1)
	VMOVDQU Y1, 32(DI)(BX*1)
	VMOVDQU Y2, (SI)(BX*1)
	VMOVDQU Y3, 32(SI)(BX*1)
	ADDQ    $64, BX
	CMPQ    BX, R13
	JB      outer_cauchy2_avx2

done_cauchy2_avx2:
	VZEROUPPER
	RET

// func gfCauchy1AVX2(dst *byte, srcs **byte, c0 *byte, tbl *byte, nSrc, nBytes int)
// Cache-line-tiled (64B) multi-source Cauchy single-output kernel using AVX2 VPSHUFB.
TEXT ·gfCauchy1AVX2(SB), NOSPLIT, $0-48
	MOVQ dst+0(FP), DI
	MOVQ srcs+8(FP), R8
	MOVQ c0+16(FP), R9
	MOVQ tbl+24(FP), R11
	MOVQ nSrc+32(FP), R12
	MOVQ nBytes+40(FP), R13

	TESTQ R12, R12
	JZ    done_cauchy1_avx2
	TESTQ R13, R13
	JZ    done_cauchy1_avx2
	LEAQ           ·gf16MaskInit(SB), AX
	VBROADCASTI128 (AX), Y15
	XORQ           BX, BX

outer_cauchy1_avx2:
	VPXOR Y0, Y0, Y0
	VPXOR Y1, Y1, Y1
	XORQ  CX, CX

inner_cauchy1_avx2:
	MOVQ           (R8)(CX*8), DX
	VMOVDQU        (DX)(BX*1), Y4
	VPSRLQ         $4, Y4, Y5
	VPAND          Y15, Y4, Y4
	VPAND          Y15, Y5, Y5
	VMOVDQU        32(DX)(BX*1), Y6
	VPSRLQ         $4, Y6, Y7
	VPAND          Y15, Y6, Y6
	VPAND          Y15, Y7, Y7

	MOVBLZX        (R9)(CX*1), AX
	SHLQ           $5, AX
	VBROADCASTI128 (R11)(AX*1), Y8
	VBROADCASTI128 16(R11)(AX*1), Y9
	VPSHUFB        Y4, Y8, Y10
	VPSHUFB        Y5, Y9, Y11
	VPXOR          Y11, Y10, Y10
	VPXOR          Y10, Y0, Y0
	VPSHUFB        Y6, Y8, Y12
	VPSHUFB        Y7, Y9, Y13
	VPXOR          Y13, Y12, Y12
	VPXOR          Y12, Y1, Y1

	INCQ CX
	CMPQ CX, R12
	JB   inner_cauchy1_avx2

	VMOVDQU Y0, (DI)(BX*1)
	VMOVDQU Y1, 32(DI)(BX*1)
	ADDQ    $64, BX
	CMPQ    BX, R13
	JB      outer_cauchy1_avx2

done_cauchy1_avx2:
	VZEROUPPER
	RET

// func gfCauchy2SSSE3(dst0, dst1 *byte, srcs **byte, c0, c1 *byte, tbl *byte, nSrc, nBytes int)
// Tiled (32B) multi-source Cauchy dual-output kernel using SSSE3 PSHUFB.
// nBytes must be a positive multiple of 32.
TEXT ·gfCauchy2SSSE3(SB), NOSPLIT, $0-64
	MOVQ dst0+0(FP), DI
	MOVQ dst1+8(FP), SI
	MOVQ srcs+16(FP), R8
	MOVQ c0+24(FP), R9
	MOVQ c1+32(FP), R10
	MOVQ tbl+40(FP), R11
	MOVQ nSrc+48(FP), R12
	MOVQ nBytes+56(FP), R13

	TESTQ R12, R12
	JZ    done_cauchy2_ssse3
	TESTQ R13, R13
	JZ    done_cauchy2_ssse3
	LEAQ  ·gf16MaskInit(SB), AX
	MOVOU (AX), X15
	XORQ  BX, BX

outer_cauchy2_ssse3:
	PXOR X0, X0
	PXOR X1, X1
	PXOR X2, X2
	PXOR X3, X3
	XORQ CX, CX

inner_cauchy2_ssse3:
	MOVQ   (R8)(CX*8), DX
	MOVOU  (DX)(BX*1), X4
	MOVO   X4, X5
	PSRLQ  $4, X5
	PAND   X15, X4
	PAND   X15, X5
	MOVOU  16(DX)(BX*1), X6
	MOVO   X6, X7
	PSRLQ  $4, X7
	PAND   X15, X6
	PAND   X15, X7

	MOVBLZX (R9)(CX*1), AX
	SHLQ    $5, AX
	MOVOU   (R11)(AX*1), X8
	MOVOU   16(R11)(AX*1), X9
	MOVO    X8, X10
	MOVO    X9, X11
	MOVO    X8, X12
	MOVO    X9, X13
	PSHUFB  X4, X10
	PSHUFB  X5, X11
	PXOR    X11, X10
	PXOR    X10, X0
	PSHUFB  X6, X12
	PSHUFB  X7, X13
	PXOR    X13, X12
	PXOR    X12, X1

	MOVBLZX (R10)(CX*1), AX
	SHLQ    $5, AX
	MOVOU   (R11)(AX*1), X8
	MOVOU   16(R11)(AX*1), X9
	MOVO    X8, X10
	MOVO    X9, X11
	MOVO    X8, X12
	MOVO    X9, X13
	PSHUFB  X4, X10
	PSHUFB  X5, X11
	PXOR    X11, X10
	PXOR    X10, X2
	PSHUFB  X6, X12
	PSHUFB  X7, X13
	PXOR    X13, X12
	PXOR    X12, X3

	INCQ CX
	CMPQ CX, R12
	JB   inner_cauchy2_ssse3

	MOVOU X0, (DI)(BX*1)
	MOVOU X1, 16(DI)(BX*1)
	MOVOU X2, (SI)(BX*1)
	MOVOU X3, 16(SI)(BX*1)
	ADDQ  $32, BX
	CMPQ  BX, R13
	JB    outer_cauchy2_ssse3

done_cauchy2_ssse3:
	RET

// func gfCauchy1SSSE3(dst *byte, srcs **byte, c0 *byte, tbl *byte, nSrc, nBytes int)
// Tiled (32B) multi-source Cauchy single-output kernel using SSSE3 PSHUFB.
TEXT ·gfCauchy1SSSE3(SB), NOSPLIT, $0-48
	MOVQ dst+0(FP), DI
	MOVQ srcs+8(FP), R8
	MOVQ c0+16(FP), R9
	MOVQ tbl+24(FP), R11
	MOVQ nSrc+32(FP), R12
	MOVQ nBytes+40(FP), R13

	TESTQ R12, R12
	JZ    done_cauchy1_ssse3
	TESTQ R13, R13
	JZ    done_cauchy1_ssse3
	LEAQ  ·gf16MaskInit(SB), AX
	MOVOU (AX), X15
	XORQ  BX, BX

outer_cauchy1_ssse3:
	PXOR X0, X0
	PXOR X1, X1
	XORQ CX, CX

inner_cauchy1_ssse3:
	MOVQ   (R8)(CX*8), DX
	MOVOU  (DX)(BX*1), X4
	MOVO   X4, X5
	PSRLQ  $4, X5
	PAND   X15, X4
	PAND   X15, X5
	MOVOU  16(DX)(BX*1), X6
	MOVO   X6, X7
	PSRLQ  $4, X7
	PAND   X15, X6
	PAND   X15, X7

	MOVBLZX (R9)(CX*1), AX
	SHLQ    $5, AX
	MOVOU   (R11)(AX*1), X8
	MOVOU   16(R11)(AX*1), X9
	MOVO    X8, X10
	MOVO    X9, X11
	MOVO    X8, X12
	MOVO    X9, X13
	PSHUFB  X4, X10
	PSHUFB  X5, X11
	PXOR    X11, X10
	PXOR    X10, X0
	PSHUFB  X6, X12
	PSHUFB  X7, X13
	PXOR    X13, X12
	PXOR    X12, X1

	INCQ CX
	CMPQ CX, R12
	JB   inner_cauchy1_ssse3

	MOVOU X0, (DI)(BX*1)
	MOVOU X1, 16(DI)(BX*1)
	ADDQ  $32, BX
	CMPQ  BX, R13
	JB    outer_cauchy1_ssse3

done_cauchy1_ssse3:
	RET

// func gfCauchy4GFNI(dst0, dst1, dst2, dst3 *byte, srcs **byte, c0, c1, c2, c3 *byte, aff *uint64, nSrc, nBytes int)
// Tiled (32B) multi-source Cauchy 1-to-4 fused output kernel using AVX2+GFNI.
// Reads each source 32B vector once and updates all 4 repair accumulators in Y0..Y3.
// nBytes must be a positive multiple of 32.
TEXT ·gfCauchy4GFNI(SB), NOSPLIT, $0-96
	MOVQ dst0+0(FP), DI
	MOVQ dst1+8(FP), SI
	MOVQ dst2+16(FP), R14
	MOVQ dst3+24(FP), R15
	MOVQ srcs+32(FP), R8
	MOVQ c0+40(FP), R9
	MOVQ c1+48(FP), R10
	MOVQ aff+72(FP), R11
	MOVQ nSrc+80(FP), R12
	MOVQ nBytes+88(FP), R13

	TESTQ R12, R12
	JZ    done_cauchy4_gfni
	TESTQ R13, R13
	JZ    done_cauchy4_gfni
	XORQ  BX, BX

outer_cauchy4_gfni:
	VPXOR Y0, Y0, Y0
	VPXOR Y1, Y1, Y1
	VPXOR Y2, Y2, Y2
	VPXOR Y3, Y3, Y3
	XORQ  CX, CX

inner_cauchy4_gfni:
	MOVQ           (R8)(CX*8), DX
	VMOVDQU        (DX)(BX*1), Y4

	MOVBLZX        (R9)(CX*1), AX
	VPBROADCASTQ   (R11)(AX*8), Y5
	VGF2P8AFFINEQB $0, Y5, Y4, Y6
	VPXOR          Y6, Y0, Y0

	MOVBLZX        (R10)(CX*1), AX
	VPBROADCASTQ   (R11)(AX*8), Y5
	VGF2P8AFFINEQB $0, Y5, Y4, Y6
	VPXOR          Y6, Y1, Y1

	MOVQ           c2+56(FP), DX
	MOVBLZX        (DX)(CX*1), AX
	VPBROADCASTQ   (R11)(AX*8), Y5
	VGF2P8AFFINEQB $0, Y5, Y4, Y6
	VPXOR          Y6, Y2, Y2

	MOVQ           c3+64(FP), DX
	MOVBLZX        (DX)(CX*1), AX
	VPBROADCASTQ   (R11)(AX*8), Y5
	VGF2P8AFFINEQB $0, Y5, Y4, Y6
	VPXOR          Y6, Y3, Y3

	INCQ CX
	CMPQ CX, R12
	JB   inner_cauchy4_gfni

	VMOVDQU Y0, (DI)(BX*1)
	VMOVDQU Y1, (SI)(BX*1)
	VMOVDQU Y2, (R14)(BX*1)
	VMOVDQU Y3, (R15)(BX*1)
	ADDQ    $32, BX
	CMPQ    BX, R13
	JB      outer_cauchy4_gfni

done_cauchy4_gfni:
	VZEROUPPER
	RET

// func gfCauchy4AVX2(dst0, dst1, dst2, dst3 *byte, srcs **byte, c0, c1, c2, c3 *byte, tbl *byte, nSrc, nBytes int)
// Tiled (32B) multi-source Cauchy 1-to-4 fused output kernel using AVX2 VPSHUFB.
// Reads each source 32B vector once, splits nibbles once, and updates Y0..Y3.
// nBytes must be a positive multiple of 32.
TEXT ·gfCauchy4AVX2(SB), NOSPLIT, $0-96
	MOVQ dst0+0(FP), DI
	MOVQ dst1+8(FP), SI
	MOVQ dst2+16(FP), R14
	MOVQ dst3+24(FP), R15
	MOVQ srcs+32(FP), R8
	MOVQ c0+40(FP), R9
	MOVQ c1+48(FP), R10
	MOVQ tbl+72(FP), R11
	MOVQ nSrc+80(FP), R12
	MOVQ nBytes+88(FP), R13

	TESTQ R12, R12
	JZ    done_cauchy4_avx2
	TESTQ R13, R13
	JZ    done_cauchy4_avx2
	LEAQ           ·gf16MaskInit(SB), AX
	VBROADCASTI128 (AX), Y15
	XORQ           BX, BX

outer_cauchy4_avx2:
	VPXOR Y0, Y0, Y0
	VPXOR Y1, Y1, Y1
	VPXOR Y2, Y2, Y2
	VPXOR Y3, Y3, Y3
	XORQ  CX, CX

inner_cauchy4_avx2:
	MOVQ    (R8)(CX*8), DX
	VMOVDQU (DX)(BX*1), Y4
	VPSRLQ  $4, Y4, Y5
	VPAND   Y15, Y4, Y4
	VPAND   Y15, Y5, Y5

	MOVBLZX        (R9)(CX*1), AX
	SHLQ           $5, AX
	VBROADCASTI128 (R11)(AX*1), Y6
	VBROADCASTI128 16(R11)(AX*1), Y7
	VPSHUFB        Y4, Y6, Y8
	VPSHUFB        Y5, Y7, Y9
	VPXOR          Y9, Y8, Y8
	VPXOR          Y8, Y0, Y0

	MOVBLZX        (R10)(CX*1), AX
	SHLQ           $5, AX
	VBROADCASTI128 (R11)(AX*1), Y6
	VBROADCASTI128 16(R11)(AX*1), Y7
	VPSHUFB        Y4, Y6, Y8
	VPSHUFB        Y5, Y7, Y9
	VPXOR          Y9, Y8, Y8
	VPXOR          Y8, Y1, Y1

	MOVQ           c2+56(FP), DX
	MOVBLZX        (DX)(CX*1), AX
	SHLQ           $5, AX
	VBROADCASTI128 (R11)(AX*1), Y6
	VBROADCASTI128 16(R11)(AX*1), Y7
	VPSHUFB        Y4, Y6, Y8
	VPSHUFB        Y5, Y7, Y9
	VPXOR          Y9, Y8, Y8
	VPXOR          Y8, Y2, Y2

	MOVQ           c3+64(FP), DX
	MOVBLZX        (DX)(CX*1), AX
	SHLQ           $5, AX
	VBROADCASTI128 (R11)(AX*1), Y6
	VBROADCASTI128 16(R11)(AX*1), Y7
	VPSHUFB        Y4, Y6, Y8
	VPSHUFB        Y5, Y7, Y9
	VPXOR          Y9, Y8, Y8
	VPXOR          Y8, Y3, Y3

	INCQ CX
	CMPQ CX, R12
	JB   inner_cauchy4_avx2

	VMOVDQU Y0, (DI)(BX*1)
	VMOVDQU Y1, (SI)(BX*1)
	VMOVDQU Y2, (R14)(BX*1)
	VMOVDQU Y3, (R15)(BX*1)
	ADDQ    $32, BX
	CMPQ    BX, R13
	JB      outer_cauchy4_avx2

done_cauchy4_avx2:
	VZEROUPPER
	RET

// func gfCauchy4SSSE3(dst0, dst1, dst2, dst3 *byte, srcs **byte, c0, c1, c2, c3 *byte, tbl *byte, nSrc, nBytes int)
// Tiled (16B) multi-source Cauchy 1-to-4 fused output kernel using SSSE3 PSHUFB only (no AVX/AVX2).
// Reads each source 16B vector once and updates all 4 repair accumulators in X0..X3.
// nBytes must be a positive multiple of 16.
TEXT ·gfCauchy4SSSE3(SB), NOSPLIT, $0-96
	MOVQ dst0+0(FP), DI
	MOVQ dst1+8(FP), SI
	MOVQ dst2+16(FP), R14
	MOVQ dst3+24(FP), R15
	MOVQ srcs+32(FP), R8
	MOVQ c0+40(FP), R9
	MOVQ c1+48(FP), R10
	MOVQ tbl+72(FP), R11
	MOVQ nSrc+80(FP), R12
	MOVQ nBytes+88(FP), R13

	TESTQ R12, R12
	JZ    done_cauchy4_ssse3
	TESTQ R13, R13
	JZ    done_cauchy4_ssse3
	LEAQ  ·gf16MaskInit(SB), AX
	MOVOU (AX), X15
	XORQ  BX, BX

outer_cauchy4_ssse3:
	PXOR X0, X0
	PXOR X1, X1
	PXOR X2, X2
	PXOR X3, X3
	XORQ CX, CX

inner_cauchy4_ssse3:
	MOVQ  (R8)(CX*8), DX
	MOVOU (DX)(BX*1), X4
	MOVO  X4, X5
	PSRLQ $4, X5
	PAND  X15, X4
	PAND  X15, X5

	MOVBLZX (R9)(CX*1), AX
	SHLQ    $5, AX
	MOVOU   (R11)(AX*1), X6
	MOVOU   16(R11)(AX*1), X7
	PSHUFB  X4, X6
	PSHUFB  X5, X7
	PXOR    X7, X6
	PXOR    X6, X0

	MOVBLZX (R10)(CX*1), AX
	SHLQ    $5, AX
	MOVOU   (R11)(AX*1), X6
	MOVOU   16(R11)(AX*1), X7
	PSHUFB  X4, X6
	PSHUFB  X5, X7
	PXOR    X7, X6
	PXOR    X6, X1

	MOVQ    c2+56(FP), DX
	MOVBLZX (DX)(CX*1), AX
	SHLQ    $5, AX
	MOVOU   (R11)(AX*1), X6
	MOVOU   16(R11)(AX*1), X7
	PSHUFB  X4, X6
	PSHUFB  X5, X7
	PXOR    X7, X6
	PXOR    X6, X2

	MOVQ    c3+64(FP), DX
	MOVBLZX (DX)(CX*1), AX
	SHLQ    $5, AX
	MOVOU   (R11)(AX*1), X6
	MOVOU   16(R11)(AX*1), X7
	PSHUFB  X4, X6
	PSHUFB  X5, X7
	PXOR    X7, X6
	PXOR    X6, X3

	INCQ CX
	CMPQ CX, R12
	JB   inner_cauchy4_ssse3

	MOVOU X0, (DI)(BX*1)
	MOVOU X1, (SI)(BX*1)
	MOVOU X2, (R14)(BX*1)
	MOVOU X3, (R15)(BX*1)
	ADDQ  $16, BX
	CMPQ  BX, R13
	JB    outer_cauchy4_ssse3

done_cauchy4_ssse3:
	RET
