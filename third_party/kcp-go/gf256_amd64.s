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
