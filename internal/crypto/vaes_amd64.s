//go:build amd64 && !purego && !noasm

#include "textflag.h"

DATA ·vaesBswap128+0(SB)/8, $0x08090a0b0c0d0e0f
DATA ·vaesBswap128+8(SB)/8, $0x0001020304050607
GLOBL ·vaesBswap128(SB), RODATA|NOPTR, $16

DATA ·vaesBswapCtr+0(SB)/8, $0x0706050403020100
DATA ·vaesBswapCtr+8(SB)/8, $0x0c0d0e0f0b0a0908
GLOBL ·vaesBswapCtr(SB), RODATA|NOPTR, $16

DATA ·vaesGcmPoly+0(SB)/8, $0x0000000000000001
DATA ·vaesGcmPoly+8(SB)/8, $0xc200000000000000
GLOBL ·vaesGcmPoly(SB), RODATA|NOPTR, $16

DATA ·vaesCtrAdd2+0(SB)/8, $0x0000000000000000
DATA ·vaesCtrAdd2+8(SB)/8, $0x0000000200000000
DATA ·vaesCtrAdd2+16(SB)/8, $0x0000000000000000
DATA ·vaesCtrAdd2+24(SB)/8, $0x0000000200000000
GLOBL ·vaesCtrAdd2(SB), RODATA|NOPTR, $32

DATA ·vaesCtrAdd8+0(SB)/8, $0x0000000000000000
DATA ·vaesCtrAdd8+8(SB)/8, $0x0000000800000000
DATA ·vaesCtrAdd8+16(SB)/8, $0x0000000000000000
DATA ·vaesCtrAdd8+24(SB)/8, $0x0000000800000000
GLOBL ·vaesCtrAdd8(SB), RODATA|NOPTR, $32

// func vaesCTRBlocksAsm(rk256 *[15][32]byte, nr int, nonce *[12]byte, tagMask *[16]byte, dst, src *byte, n int)
// Computes tagMask = AES_K(nonce || 1) and XORs dst[0:n] = src[0:n] ^ AES_CTR(nonce || 2..).
// Safe when dst == src (in-place). Uses 256-bit VEX VAESENC/VAESENCLAST (8 blocks/iter).
TEXT ·vaesCTRBlocksAsm(SB), NOSPLIT, $0-56
	MOVQ rk256+0(FP), R8
	MOVQ nr+8(FP), R9
	MOVQ nonce+16(FP), AX
	MOVQ tagMask+24(FP), R10
	MOVQ dst+32(FP), DI
	MOVQ src+40(FP), SI
	MOVQ n+48(FP), CX

	// Build ctr=1 and ctr=2 in lane0/lane1 of Y12 using native-LE counter in dword 3.
	MOVQ     (AX), BX
	MOVL     8(AX), DX
	VMOVQ    BX, X12
	VPINSRD  $2, DX, X12, X12
	MOVL     $1, R11
	VPINSRD  $3, R11, X12, X12
	VINSERTI128 $1, X12, Y12, Y12
	// Increment lane 1 to ctr=2 (lane 0 must stay 0, so zero Y1 separately from X2).
	VPXOR       X2, X2, X2
	MOVL        $1, R11
	VPINSRD     $3, R11, X2, X2
	VPXOR       Y1, Y1, Y1
	VINSERTI128 $1, X2, Y1, Y1
	VPADDD      Y1, Y12, Y12

	LEAQ           ·vaesBswapCtr(SB), AX
	VBROADCASTI128 (AX), Y10
	LEAQ           ·vaesCtrAdd8(SB), AX
	VMOVDQU        (AX), Y11

	// Encrypt initial pair Y12 = [ctr=1, ctr=2] -> lane 0 is tagMask!
	VPSHUFB Y10, Y12, Y0
	VPXOR   (R8), Y0, Y0
	LEAQ    32(R8), R12
	MOVQ    R9, R13
	DECQ    R13
tag_round_loop:
	VAESENC (R12), Y0, Y0
	ADDQ    $32, R12
	DECQ    R13
	JNZ     tag_round_loop
	VAESENCLAST (R12), Y0, Y0
	VMOVDQU X0, (R10)

	TESTQ CX, CX
	JLE   ctr_done

	// If n <= 16, lane 1 of Y0 already holds ctr=2 keystream!
	VEXTRACTI128 $1, Y0, X1
	CMPQ CX, $16
	JG   ctr_setup_wide

	// 1..16 bytes fast tail using ctr=2 already in X1.
	MOVQ CX, R14
	JMP  ctr_tail_x1

ctr_setup_wide:
	// First block (ctr=2) is already encrypted in X1; consume 16B if >=16B and advance counters to 3..10.
	VPXOR   (SI), X1, X1
	VMOVDQU X1, (DI)
	ADDQ    $16, SI
	ADDQ    $16, DI
	SUBQ    $16, CX

	// Rebuild Y12 = [ctr=3, ctr=4], Y13 = [ctr=5, ctr=6], Y14 = [ctr=7, ctr=8], Y15 = [ctr=9, ctr=10].
	// Start from previous Y12 = [ctr=1, ctr=2] and add 2 per step using vaesCtrAdd2.
	LEAQ    ·vaesCtrAdd2(SB), AX
	VMOVDQU (AX), Y9
	VPADDD  Y9, Y12, Y12
	VPADDD  Y9, Y12, Y13
	VPADDD  Y9, Y13, Y14
	VPADDD  Y9, Y14, Y15

ctr_loop_8:
	CMPQ CX, $128
	JB   ctr_loop_2

	VPSHUFB Y10, Y12, Y0
	VPSHUFB Y10, Y13, Y1
	VPSHUFB Y10, Y14, Y2
	VPSHUFB Y10, Y15, Y3

	VMOVDQU (R8), Y8
	VPXOR   Y8, Y0, Y0
	VPXOR   Y8, Y1, Y1
	VPXOR   Y8, Y2, Y2
	VPXOR   Y8, Y3, Y3

	LEAQ 32(R8), R12
	MOVQ R9, R13
	DECQ R13
ctr_8_rounds:
	VMOVDQU (R12), Y8
	VAESENC Y8, Y0, Y0
	VAESENC Y8, Y1, Y1
	VAESENC Y8, Y2, Y2
	VAESENC Y8, Y3, Y3
	ADDQ    $32, R12
	DECQ    R13
	JNZ     ctr_8_rounds

	VMOVDQU     (R12), Y8
	VAESENCLAST Y8, Y0, Y0
	VAESENCLAST Y8, Y1, Y1
	VAESENCLAST Y8, Y2, Y2
	VAESENCLAST Y8, Y3, Y3

	VPXOR   (SI), Y0, Y0
	VPXOR   32(SI), Y1, Y1
	VPXOR   64(SI), Y2, Y2
	VPXOR   96(SI), Y3, Y3
	VMOVDQU Y0, (DI)
	VMOVDQU Y1, 32(DI)
	VMOVDQU Y2, 64(DI)
	VMOVDQU Y3, 96(DI)

	VPADDD Y11, Y12, Y12
	VPADDD Y11, Y13, Y13
	VPADDD Y11, Y14, Y14
	VPADDD Y11, Y15, Y15
	ADDQ   $128, SI
	ADDQ   $128, DI
	SUBQ   $128, CX
	JMP    ctr_loop_8

ctr_loop_2:
	CMPQ CX, $32
	JB   ctr_tail_rem

	VPSHUFB Y10, Y12, Y0
	VPXOR   (R8), Y0, Y0
	LEAQ    32(R8), R12
	MOVQ    R9, R13
	DECQ    R13
ctr_2_rounds:
	VAESENC (R12), Y0, Y0
	ADDQ    $32, R12
	DECQ    R13
	JNZ     ctr_2_rounds
	VAESENCLAST (R12), Y0, Y0
	VPXOR   (SI), Y0, Y0
	VMOVDQU Y0, (DI)

	VPADDD Y9, Y12, Y12
	ADDQ   $32, SI
	ADDQ   $32, DI
	SUBQ   $32, CX
	JMP    ctr_loop_2

ctr_tail_rem:
	TESTQ CX, CX
	JZ    ctr_done

	// Encrypt final 1..31 bytes using Y12 pair.
	VPSHUFB Y10, Y12, Y0
	VPXOR   (R8), Y0, Y0
	LEAQ    32(R8), R12
	MOVQ    R9, R13
	DECQ    R13
ctr_tail_rounds:
	VAESENC (R12), Y0, Y0
	ADDQ    $32, R12
	DECQ    R13
	JNZ     ctr_tail_rounds
	VAESENCLAST (R12), Y0, Y0

	CMPQ CX, $16
	JB   ctr_tail_x0
	VPXOR   (SI), X0, X1
	VMOVDQU X1, (DI)
	ADDQ    $16, SI
	ADDQ    $16, DI
	SUBQ    $16, CX
	JZ      ctr_done
	VEXTRACTI128 $1, Y0, X1
	MOVQ    CX, R14
	JMP     ctr_tail_x1

ctr_tail_x0:
	VMOVDQA X0, X1
	MOVQ    CX, R14

ctr_tail_x1:
	// Store keystream X1 into stack-free scratch via GPRs (1..16 bytes).
	VPEXTRQ $0, X1, AX
	VPEXTRQ $1, X1, BX
	XORQ    DX, DX
	CMPQ    R14, $8
	JB      ctr_tail_bytes_lo
	XORQ    (SI), AX
	MOVQ    AX, (DI)
	ADDQ    $8, SI
	ADDQ    $8, DI
	SUBQ    $8, R14
	MOVQ    BX, AX
	TESTQ   R14, R14
	JZ      ctr_done
ctr_tail_bytes_lo:
	MOVQ    AX, DX
	ANDL    $0xFF, DX
	MOVBLZX (SI), R11
	XORL    DX, R11
	MOVB    R11, (DI)
	SHRQ    $8, AX
	INCQ    SI
	INCQ    DI
	DECQ    R14
	JNZ     ctr_tail_bytes_lo

ctr_done:
	VZEROUPPER
	RET

// func vaesECBMultiBlocksAsm(rk256 *[15][32]byte, nr int, dst, src *byte, nBlocks int)
// Encrypts nBlocks contiguous 16-byte blocks in parallel using 256-bit VAES.
TEXT ·vaesECBMultiBlocksAsm(SB), NOSPLIT, $0-40
	MOVQ rk256+0(FP), R8
	MOVQ nr+8(FP), R9
	MOVQ dst+16(FP), DI
	MOVQ src+24(FP), SI
	MOVQ nBlocks+32(FP), CX

	TESTQ CX, CX
	JLE   ecb_done

ecb_loop_8:
	CMPQ CX, $8
	JB   ecb_loop_2
	VMOVDQU (SI), Y0
	VMOVDQU 32(SI), Y1
	VMOVDQU 64(SI), Y2
	VMOVDQU 96(SI), Y3
	VMOVDQU (R8), Y8
	VPXOR   Y8, Y0, Y0
	VPXOR   Y8, Y1, Y1
	VPXOR   Y8, Y2, Y2
	VPXOR   Y8, Y3, Y3
	LEAQ    32(R8), R12
	MOVQ    R9, R13
	DECQ    R13
ecb_8_rounds:
	VMOVDQU (R12), Y8
	VAESENC Y8, Y0, Y0
	VAESENC Y8, Y1, Y1
	VAESENC Y8, Y2, Y2
	VAESENC Y8, Y3, Y3
	ADDQ    $32, R12
	DECQ    R13
	JNZ     ecb_8_rounds
	VMOVDQU     (R12), Y8
	VAESENCLAST Y8, Y0, Y0
	VAESENCLAST Y8, Y1, Y1
	VAESENCLAST Y8, Y2, Y2
	VAESENCLAST Y8, Y3, Y3
	VMOVDQU Y0, (DI)
	VMOVDQU Y1, 32(DI)
	VMOVDQU Y2, 64(DI)
	VMOVDQU Y3, 96(DI)
	ADDQ    $128, SI
	ADDQ    $128, DI
	SUBQ    $8, CX
	JMP     ecb_loop_8

ecb_loop_2:
	CMPQ CX, $2
	JB   ecb_tail_1
	VMOVDQU (SI), Y0
	VPXOR   (R8), Y0, Y0
	LEAQ    32(R8), R12
	MOVQ    R9, R13
	DECQ    R13
ecb_2_rounds:
	VAESENC (R12), Y0, Y0
	ADDQ    $32, R12
	DECQ    R13
	JNZ     ecb_2_rounds
	VAESENCLAST (R12), Y0, Y0
	VMOVDQU Y0, (DI)
	ADDQ    $32, SI
	ADDQ    $32, DI
	SUBQ    $2, CX
	JMP     ecb_loop_2

ecb_tail_1:
	TESTQ CX, CX
	JZ    ecb_done
	VMOVDQU (SI), X0
	VPXOR   (R8), X0, X0
	LEAQ    32(R8), R12
	MOVQ    R9, R13
	DECQ    R13
ecb_1_rounds:
	VAESENC (R12), X0, X0
	ADDQ    $32, R12
	DECQ    R13
	JNZ     ecb_1_rounds
	VAESENCLAST (R12), X0, X0
	VMOVDQU X0, (DI)

ecb_done:
	VZEROUPPER
	RET

// func aesniECBMultiBlocksAsm(rk256 *[15][32]byte, nr int, dst, src *byte, nBlocks int)
// 128-bit AES-NI (SSE2 + AES-NI only, no AVX/AVX2/VAES required) 4-way pipelined
// ECB batch encryption for Header Protection on older x86-64 CPUs (Westmere/Haswell/Skylake/Zen 1-3).
// Reuses the rk256 layout where each 16-byte round key sits at offset r*32.
TEXT ·aesniECBMultiBlocksAsm(SB), NOSPLIT, $0-40
	MOVQ rk256+0(FP), R8
	MOVQ nr+8(FP), R9
	MOVQ dst+16(FP), DI
	MOVQ src+24(FP), SI
	MOVQ nBlocks+32(FP), CX

	TESTQ CX, CX
	JLE   aesni_ecb_done

aesni_ecb_loop_4:
	CMPQ  CX, $4
	JB    aesni_ecb_loop_1
	MOVOU (SI), X0
	MOVOU 16(SI), X1
	MOVOU 32(SI), X2
	MOVOU 48(SI), X3
	MOVOU (R8), X8
	PXOR  X8, X0
	PXOR  X8, X1
	PXOR  X8, X2
	PXOR  X8, X3
	LEAQ  32(R8), R12
	MOVQ  R9, R13
	DECQ  R13
aesni_ecb_4_rounds:
	MOVOU  (R12), X8
	AESENC X8, X0
	AESENC X8, X1
	AESENC X8, X2
	AESENC X8, X3
	ADDQ   $32, R12
	DECQ   R13
	JNZ    aesni_ecb_4_rounds
	MOVOU      (R12), X8
	AESENCLAST X8, X0
	AESENCLAST X8, X1
	AESENCLAST X8, X2
	AESENCLAST X8, X3
	MOVOU X0, (DI)
	MOVOU X1, 16(DI)
	MOVOU X2, 32(DI)
	MOVOU X3, 48(DI)
	ADDQ  $64, SI
	ADDQ  $64, DI
	SUBQ  $4, CX
	JMP   aesni_ecb_loop_4

aesni_ecb_loop_1:
	TESTQ CX, CX
	JZ    aesni_ecb_done
	MOVOU (SI), X0
	MOVOU (R8), X8
	PXOR  X8, X0
	LEAQ  32(R8), R12
	MOVQ  R9, R13
	DECQ  R13
aesni_ecb_1_rounds:
	MOVOU  (R12), X8
	AESENC X8, X0
	ADDQ   $32, R12
	DECQ   R13
	JNZ    aesni_ecb_1_rounds
	MOVOU      (R12), X8
	AESENCLAST X8, X0
	MOVOU X0, (DI)
	ADDQ  $16, SI
	ADDQ  $16, DI
	DECQ  CX
	JMP   aesni_ecb_loop_1

aesni_ecb_done:
	RET

// func vpclmulGHASHUpdateAsm(tbl *[8][32]byte, state *[16]byte, data *byte, n int)
// Updates reflected GHASH state in-place over n bytes (must be a multiple of 16).
// Processes 8 blocks (128B) per iteration using 256-bit VPCLMULQDQ Karatsuba reduction.
TEXT ·vpclmulGHASHUpdateAsm(SB), NOSPLIT, $0-32
	MOVQ tbl+0(FP), DI
	MOVQ state+8(FP), CX
	MOVQ data+16(FP), SI
	MOVQ n+24(FP), DX

	TESTQ DX, DX
	JZ    gh_done

	VMOVDQU        (CX), X8
	LEAQ           ·vaesBswap128(SB), AX
	VBROADCASTI128 (AX), Y15
	LEAQ           ·vaesGcmPoly(SB), AX
	VMOVDQU        (AX), X14

gh_loop_8:
	CMPQ DX, $128
	JB   gh_loop_1

	VMOVDQU (SI), Y0
	VMOVDQU 32(SI), Y1
	VMOVDQU 64(SI), Y2
	VMOVDQU 96(SI), Y3
	ADDQ    $128, SI
	SUBQ    $128, DX

	VPSHUFB Y15, Y0, Y0
	VPSHUFB Y15, Y1, Y1
	VPSHUFB Y15, Y2, Y2
	VPSHUFB Y15, Y3, Y3
	// X8 load above used VEX VMOVDQU so upper 128b lane of Y8 is strictly zero.
	VPXOR   Y8, Y0, Y0

	// 256-bit Karatsuba products across [H8,H7], [H6,H5], [H4,H3], [H2,H1].
	VPSHUFD    $0x4e, Y0, Y4
	VPXOR      Y0, Y4, Y4
	VPCLMULQDQ $0x00, (DI), Y0, Y8
	VPCLMULQDQ $0x11, (DI), Y0, Y9
	VPCLMULQDQ $0x00, 32(DI), Y4, Y10

	VPSHUFD    $0x4e, Y1, Y4
	VPXOR      Y1, Y4, Y4
	VPCLMULQDQ $0x00, 64(DI), Y1, Y11
	VPCLMULQDQ $0x11, 64(DI), Y1, Y12
	VPCLMULQDQ $0x00, 96(DI), Y4, Y13
	VPXOR      Y11, Y8, Y8
	VPXOR      Y12, Y9, Y9
	VPXOR      Y13, Y10, Y10

	VPSHUFD    $0x4e, Y2, Y4
	VPXOR      Y2, Y4, Y4
	VPCLMULQDQ $0x00, 128(DI), Y2, Y11
	VPCLMULQDQ $0x11, 128(DI), Y2, Y12
	VPCLMULQDQ $0x00, 160(DI), Y4, Y13
	VPXOR      Y11, Y8, Y8
	VPXOR      Y12, Y9, Y9
	VPXOR      Y13, Y10, Y10

	VPSHUFD    $0x4e, Y3, Y4
	VPXOR      Y3, Y4, Y4
	VPCLMULQDQ $0x00, 192(DI), Y3, Y11
	VPCLMULQDQ $0x11, 192(DI), Y3, Y12
	VPCLMULQDQ $0x00, 224(DI), Y4, Y13
	VPXOR      Y11, Y8, Y8
	VPXOR      Y12, Y9, Y9
	VPXOR      Y13, Y10, Y10

	// Combine Karatsuba middle term per 128-bit lane.
	VPXOR   Y8, Y10, Y10
	VPXOR   Y9, Y10, Y10
	VPSLLDQ $8, Y10, Y11
	VPSRLDQ $8, Y10, Y10
	VPXOR   Y11, Y8, Y8
	VPXOR   Y10, Y9, Y9

	// Horizontally XOR upper and lower 128-bit lanes.
	VEXTRACTI128 $1, Y8, X11
	VPXOR        X11, X8, X8
	VEXTRACTI128 $1, Y9, X12
	VPXOR        X12, X9, X9

	// 2-step reflected polynomial reduction modulo x^128+x^127+x^126+x^121+1.
	VPCLMULQDQ $0x01, X8, X14, X11
	VPSHUFD    $0x4e, X8, X8
	VPXOR      X11, X8, X8
	VPCLMULQDQ $0x01, X8, X14, X11
	VPSHUFD    $0x4e, X8, X8
	VPXOR      X11, X8, X8
	VPXOR      X9, X8, X8
	JMP        gh_loop_8

gh_loop_1:
	CMPQ DX, $16
	JB   gh_store

	VMOVDQU    (SI), X0
	ADDQ       $16, SI
	SUBQ       $16, DX
	VPSHUFB    X15, X0, X0
	VPXOR      X8, X0, X0

	// H^1*2 sits at tbl[6]+16 (208); H^1_mid sits at tbl[7]+16 (240).
	VPSHUFD    $0x4e, X0, X10
	VPXOR      X0, X10, X10
	VPCLMULQDQ $0x00, 208(DI), X0, X12
	VPCLMULQDQ $0x11, 208(DI), X0, X9
	VPCLMULQDQ $0x00, 240(DI), X10, X13
	VPXOR      X12, X13, X13
	VPXOR      X9, X13, X13
	VPSLLDQ    $8, X13, X10
	VPSRLDQ    $8, X13, X13
	VPXOR      X10, X12, X12
	VPXOR      X13, X9, X9

	VPCLMULQDQ $0x01, X12, X14, X11
	VPSHUFD    $0x4e, X12, X12
	VPXOR      X11, X12, X12
	VPCLMULQDQ $0x01, X12, X14, X11
	VPSHUFD    $0x4e, X12, X12
	VPXOR      X11, X12, X12
	VPXOR      X9, X12, X8
	JMP        gh_loop_1

gh_store:
	VMOVDQU X8, (CX)

gh_done:
	VZEROUPPER
	RET
