//go:build arm && !noasm

#include "textflag.h"

// Universal 32-bit ARM (ARMv5/v6/v7 baseline, no NEON required) bounds-check-free
// 4-byte unrolled GF(256) kernels using the L1-resident 256B gfMulTable[c].
// Only registers R0..R9 are used (never touching R10=g, R11=REGTMP, R13=SP, R14=LR).

// func gfMulAddARM(dst, src *byte, n int, tbl *byte)
TEXT ·gfMulAddARM(SB), NOSPLIT, $0-16
	MOVW dst+0(FP), R0
	MOVW src+4(FP), R1
	MOVW n+8(FP), R2
	MOVW tbl+12(FP), R3

	CMP $4, R2
	BLT arm_add_tail_chk

arm_add_loop4:
	MOVBU.P 1(R1), R4
	MOVBU.P 1(R1), R5
	MOVBU.P 1(R1), R6
	MOVBU.P 1(R1), R7
	MOVBU   (R3)(R4), R4
	MOVBU   (R3)(R5), R5
	MOVBU   (R3)(R6), R6
	MOVBU   (R3)(R7), R7
	MOVBU   0(R0), R8
	MOVBU   1(R0), R9
	EOR     R4, R8, R8
	EOR     R5, R9, R9
	MOVB    R8, 0(R0)
	MOVB    R9, 1(R0)
	MOVBU   2(R0), R8
	MOVBU   3(R0), R9
	EOR     R6, R8, R8
	EOR     R7, R9, R9
	MOVB    R8, 2(R0)
	MOVB    R9, 3(R0)
	ADD     $4, R0, R0
	SUB     $4, R2, R2
	CMP     $4, R2
	BGE     arm_add_loop4

arm_add_tail_chk:
	CMP $0, R2
	BLE arm_add_done

arm_add_tail:
	MOVBU.P 1(R1), R4
	MOVBU   (R3)(R4), R4
	MOVBU   0(R0), R8
	EOR     R4, R8, R8
	MOVB.P  R8, 1(R0)
	SUB.S   $1, R2, R2
	BGT     arm_add_tail

arm_add_done:
	RET

// func gfMulARM(dst, src *byte, n int, tbl *byte)
// Aliasing-safe (dst == src allowed): loads all 4 source bytes before storing.
TEXT ·gfMulARM(SB), NOSPLIT, $0-16
	MOVW dst+0(FP), R0
	MOVW src+4(FP), R1
	MOVW n+8(FP), R2
	MOVW tbl+12(FP), R3

	CMP $4, R2
	BLT arm_mul_tail_chk

arm_mul_loop4:
	MOVBU.P 1(R1), R4
	MOVBU.P 1(R1), R5
	MOVBU.P 1(R1), R6
	MOVBU.P 1(R1), R7
	MOVBU   (R3)(R4), R4
	MOVBU   (R3)(R5), R5
	MOVBU   (R3)(R6), R6
	MOVBU   (R3)(R7), R7
	MOVB    R4, 0(R0)
	MOVB    R5, 1(R0)
	MOVB    R6, 2(R0)
	MOVB    R7, 3(R0)
	ADD     $4, R0, R0
	SUB     $4, R2, R2
	CMP     $4, R2
	BGE     arm_mul_loop4

arm_mul_tail_chk:
	CMP $0, R2
	BLE arm_mul_done

arm_mul_tail:
	MOVBU.P 1(R1), R4
	MOVBU   (R3)(R4), R4
	MOVB.P  R4, 1(R0)
	SUB.S   $1, R2, R2
	BGT     arm_mul_tail

arm_mul_done:
	RET

// func gfMulAdd2ARM(dst, srcA, srcB *byte, n int, tblA, tblB *byte)
// 4-byte unrolled dst[i] ^= tblA[srcA[i]] ^ tblB[srcB[i]] with single dst RMW.
TEXT ·gfMulAdd2ARM(SB), NOSPLIT, $0-24
	MOVW dst+0(FP), R0
	MOVW srcA+4(FP), R1
	MOVW srcB+8(FP), R2
	MOVW n+12(FP), R3
	MOVW tblA+16(FP), R4
	MOVW tblB+20(FP), R5

	CMP $4, R3
	BLT arm_add2_tail_chk

arm_add2_loop4:
	MOVBU.P 1(R1), R6
	MOVBU.P 1(R2), R7
	MOVBU   (R4)(R6), R6
	MOVBU   (R5)(R7), R7
	MOVBU   0(R0), R8
	EOR     R6, R8, R8
	EOR     R7, R8, R8
	MOVB    R8, 0(R0)

	MOVBU.P 1(R1), R6
	MOVBU.P 1(R2), R7
	MOVBU   (R4)(R6), R6
	MOVBU   (R5)(R7), R7
	MOVBU   1(R0), R8
	EOR     R6, R8, R8
	EOR     R7, R8, R8
	MOVB    R8, 1(R0)

	MOVBU.P 1(R1), R6
	MOVBU.P 1(R2), R7
	MOVBU   (R4)(R6), R6
	MOVBU   (R5)(R7), R7
	MOVBU   2(R0), R8
	EOR     R6, R8, R8
	EOR     R7, R8, R8
	MOVB    R8, 2(R0)

	MOVBU.P 1(R1), R6
	MOVBU.P 1(R2), R7
	MOVBU   (R4)(R6), R6
	MOVBU   (R5)(R7), R7
	MOVBU   3(R0), R8
	EOR     R6, R8, R8
	EOR     R7, R8, R8
	MOVB    R8, 3(R0)

	ADD $4, R0, R0
	SUB $4, R3, R3
	CMP $4, R3
	BGE arm_add2_loop4

arm_add2_tail_chk:
	CMP $0, R3
	BLE arm_add2_done

arm_add2_tail:
	MOVBU.P 1(R1), R6
	MOVBU.P 1(R2), R7
	MOVBU   (R4)(R6), R6
	MOVBU   (R5)(R7), R7
	MOVBU   0(R0), R8
	EOR     R6, R8, R8
	EOR     R7, R8, R8
	MOVB.P  R8, 1(R0)
	SUB.S   $1, R3, R3
	BGT     arm_add2_tail

arm_add2_done:
	RET

// func gfMulAdd1to2ARM(dst0, dst1, src *byte, n int, tbl0, tbl1 *byte)
// 4-byte unrolled dst0[i] ^= tbl0[src[i]] and dst1[i] ^= tbl1[src[i]] reading src once.
TEXT ·gfMulAdd1to2ARM(SB), NOSPLIT, $0-24
	MOVW dst0+0(FP), R0
	MOVW dst1+4(FP), R1
	MOVW src+8(FP), R2
	MOVW n+12(FP), R3
	MOVW tbl0+16(FP), R4
	MOVW tbl1+20(FP), R5

	CMP $4, R3
	BLT arm_add1to2_tail_chk

arm_add1to2_loop4:
	MOVBU.P 1(R2), R6
	MOVBU   (R4)(R6), R7
	MOVBU   (R5)(R6), R8
	MOVBU   0(R0), R9
	EOR     R7, R9, R9
	MOVB    R9, 0(R0)
	MOVBU   0(R1), R9
	EOR     R8, R9, R9
	MOVB    R9, 0(R1)

	MOVBU.P 1(R2), R6
	MOVBU   (R4)(R6), R7
	MOVBU   (R5)(R6), R8
	MOVBU   1(R0), R9
	EOR     R7, R9, R9
	MOVB    R9, 1(R0)
	MOVBU   1(R1), R9
	EOR     R8, R9, R9
	MOVB    R9, 1(R1)

	MOVBU.P 1(R2), R6
	MOVBU   (R4)(R6), R7
	MOVBU   (R5)(R6), R8
	MOVBU   2(R0), R9
	EOR     R7, R9, R9
	MOVB    R9, 2(R0)
	MOVBU   2(R1), R9
	EOR     R8, R9, R9
	MOVB    R9, 2(R1)

	MOVBU.P 1(R2), R6
	MOVBU   (R4)(R6), R7
	MOVBU   (R5)(R6), R8
	MOVBU   3(R0), R9
	EOR     R7, R9, R9
	MOVB    R9, 3(R0)
	MOVBU   3(R1), R9
	EOR     R8, R9, R9
	MOVB    R9, 3(R1)

	ADD $4, R0, R0
	ADD $4, R1, R1
	SUB $4, R3, R3
	CMP $4, R3
	BGE arm_add1to2_loop4

arm_add1to2_tail_chk:
	CMP $0, R3
	BLE arm_add1to2_done

arm_add1to2_tail:
	MOVBU.P 1(R2), R6
	MOVBU   (R4)(R6), R7
	MOVBU   (R5)(R6), R8
	MOVBU   0(R0), R9
	EOR     R7, R9, R9
	MOVB.P  R9, 1(R0)
	MOVBU   0(R1), R9
	EOR     R8, R9, R9
	MOVB.P  R9, 1(R1)
	SUB.S   $1, R3, R3
	BGT     arm_add1to2_tail

arm_add1to2_done:
	RET
