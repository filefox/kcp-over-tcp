//go:build amd64 && !purego && !noasm

#include "textflag.h"

DATA ·csumSwap16+0(SB)/8, $0x0607040502030001
DATA ·csumSwap16+8(SB)/8, $0x0e0f0c0d0a0b0809
GLOBL ·csumSwap16(SB), RODATA|NOPTR, $16

// func sumBytesAVX2(b *byte, n int) uint32
// Accumulates big-endian 16-bit words from b[0:n] (n must be a positive multiple of 32,
// and n <= 65536 so 32-bit lane accumulators cannot overflow).
TEXT ·sumBytesAVX2(SB), NOSPLIT, $0-20
	MOVQ b+0(FP), SI
	MOVQ n+8(FP), CX

	VPXOR          Y0, Y0, Y0
	VPXOR          Y1, Y1, Y1
	VPXOR          Y14, Y14, Y14
	LEAQ           ·csumSwap16(SB), AX
	VBROADCASTI128 (AX), Y15

loop_csum_avx2:
	CMPQ CX, $32
	JB   done_csum_avx2

	VMOVDQU (SI), Y2
	ADDQ    $32, SI
	SUBQ    $32, CX
	// Byte-swap each 16-bit big-endian word into little-endian uint16 inside Y2.
	VPSHUFB Y15, Y2, Y2
	// Unpack low and high 16-bit lanes into 32-bit unsigned ints and accumulate.
	VPUNPCKLWD Y14, Y2, Y3
	VPUNPCKHWD Y14, Y2, Y4
	VPADDD     Y3, Y0, Y0
	VPADDD     Y4, Y1, Y1
	JMP        loop_csum_avx2

done_csum_avx2:
	VPADDD       Y1, Y0, Y0
	VEXTRACTI128 $1, Y0, X1
	VPADDD       X1, X0, X0
	VPEXTRQ      $0, X0, AX
	VPEXTRQ      $1, X0, BX

	// Fold four uint32 lanes into a single 64-bit -> 32-bit one's-complement sum.
	MOVL AX, DX
	SHRQ $32, AX
	ADDQ DX, AX
	MOVL BX, DX
	SHRQ $32, BX
	ADDQ BX, DX
	ADDQ DX, AX

	MOVQ AX, DX
	SHRQ $32, DX
	ANDL $0xFFFFFFFF, AX
	ADDQ DX, AX
	MOVQ AX, DX
	SHRQ $32, DX
	ANDL $0xFFFFFFFF, AX
	ADDQ DX, AX

	MOVL AX, ret+16(FP)
	VZEROUPPER
	RET

// func sumBytesBase(b *byte, n int) uint32
// Universal x86-64 baseline (no SSE3/SSSE3/AVX2 required) RFC 1071 one's-complement
// sum over b[0:n]. Accumulates 64-bit little-endian words with ADCQ and swaps the
// folded 16-bit result via ROLW $8 before adding any odd trailing byte.
TEXT ·sumBytesBase(SB), NOSPLIT, $0-20
	MOVQ b+0(FP), SI
	MOVQ n+8(FP), CX

	XORQ AX, AX
	TESTQ CX, CX
	JLE  base_done

	MOVQ CX, DX
	SHRQ $6, DX // n / 64 (modifies CF, so clear CF below via TESTQ)
	TESTQ DX, DX
	JZ   base_rem8

base_loop64:
	ADCQ (SI), AX
	ADCQ 8(SI), AX
	ADCQ 16(SI), AX
	ADCQ 24(SI), AX
	ADCQ 32(SI), AX
	ADCQ 40(SI), AX
	ADCQ 48(SI), AX
	ADCQ 56(SI), AX
	LEAQ 64(SI), SI // LEAQ preserves CF
	DECQ DX         // DECQ preserves CF
	JNZ  base_loop64
	ADCQ $0, AX
	ADCQ $0, AX     // guaranteed CF == 0 even if AX wrapped 0xFFFF...FFFF -> 0

base_rem8:
	ANDQ $63, CX
	MOVQ CX, DX
	SHRQ $3, DX // (n % 64) / 8
	TESTQ DX, DX
	JZ   base_rem4

base_loop8:
	ADCQ (SI), AX
	LEAQ 8(SI), SI
	DECQ DX
	JNZ  base_loop8
	ADCQ $0, AX
	ADCQ $0, AX

base_rem4:
	ANDQ $7, CX
	CMPQ CX, $4
	JB   base_rem2
	MOVL (SI), DX
	ADDQ DX, AX
	ADCQ $0, AX
	ADCQ $0, AX
	ADDQ $4, SI
	SUBQ $4, CX

base_rem2:
	CMPQ CX, $2
	JB   base_fold
	MOVWLZX (SI), DX
	ADDQ    DX, AX
	ADCQ    $0, AX
	ADCQ    $0, AX
	ADDQ    $2, SI
	SUBQ    $2, CX

base_fold:
	// Fold 64-bit little-endian sum -> 32-bit -> 16-bit in [0, 0xFFFF].
	MOVL AX, DX
	SHRQ $32, AX
	ADDQ DX, AX
	MOVQ AX, DX
	SHRQ $16, AX
	ANDL $0xFFFF, DX
	ADDL DX, AX
	MOVL AX, DX
	SHRL $16, AX
	ANDL $0xFFFF, DX
	ADDL DX, AX
	// Convert little-endian 16-bit one's-complement sum to big-endian.
	ROLW $8, AX
	ANDL $0xFFFF, AX

	TESTQ CX, CX
	JZ    base_done
	MOVBLZX (SI), DX
	SHLL    $8, DX
	ADDL    DX, AX
	MOVL    AX, DX
	SHRL    $16, AX
	ANDL    $0xFFFF, DX
	ADDL    DX, AX

base_done:
	MOVL AX, ret+16(FP)
	RET
