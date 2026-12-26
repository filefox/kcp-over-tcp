//go:build amd64 && !purego && !noasm

#include "textflag.h"

DATA ·csumSwap16+0(SB)/8, $0x0607040502030001
DATA ·csumSwap16+8(SB)/8, $0x0e0f0c0d0a0b0809
GLOBL ·csumSwap16(SB), RODATA|NOPTR, $16

// func sumBytesAVX2(b *byte, n int) uint32
// Accumulates big-endian 16-bit words from b[0:n] (n must be a positive multiple of 32,
// and n <= 65536 so 32-bit lane accumulators cannot overflow).
TEXT ·sumBytesAVX2(SB), NOSPLIT, $0-24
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
