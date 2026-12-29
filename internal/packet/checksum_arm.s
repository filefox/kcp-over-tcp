//go:build arm && !purego && !noasm

#include "textflag.h"

// func sumBytesARM(b *byte, n int) uint32
// 32-bit ARM (ARMv5/v6/v7 baseline, no NEON/VFP required) RFC 1071 one's-complement
// checksum. Caller ensures b is at least 2-byte aligned; any leading 2-byte offset
// (e.g. Ethernet 14B header) is consumed first so the 32B-unrolled ADC.S loop is
// strictly 4-byte aligned.
TEXT ·sumBytesARM(SB), NOSPLIT, $0-12
	MOVW b+0(FP), R1
	MOVW n+4(FP), R2

	MOVW $0, R0
	CMP  $0, R2
	BLE  arm_done

	// If b is 2-byte aligned (addr & 2 != 0) and n >= 2, consume leading uint16
	// so R1 becomes 4-byte aligned while preserving even/odd byte parity.
	TST  $2, R1
	BEQ  arm_loop32_chk
	CMP  $2, R2
	BLT  arm_odd
	MOVHU.P 2(R1), R3
	ADD.S   R3, R0, R0
	ADC     $0, R0, R0
	SUB     $2, R2, R2

arm_loop32_chk:
	CMP $32, R2
	BLT arm_loop4_chk

arm_loop32:
	MOVW.P 4(R1), R3
	MOVW.P 4(R1), R4
	MOVW.P 4(R1), R5
	MOVW.P 4(R1), R6
	ADD.S  R3, R0, R0
	ADC.S  R4, R0, R0
	ADC.S  R5, R0, R0
	ADC.S  R6, R0, R0
	ADC.S  $0, R0, R0
	ADC    $0, R0, R0
	MOVW.P 4(R1), R3
	MOVW.P 4(R1), R4
	MOVW.P 4(R1), R5
	MOVW.P 4(R1), R6
	ADD.S  R3, R0, R0
	ADC.S  R4, R0, R0
	ADC.S  R5, R0, R0
	ADC.S  R6, R0, R0
	ADC.S  $0, R0, R0
	ADC    $0, R0, R0
	SUB    $32, R2, R2
	CMP    $32, R2
	BGE    arm_loop32

arm_loop4_chk:
	CMP $4, R2
	BLT arm_rem2

arm_loop4:
	MOVW.P 4(R1), R3
	ADD.S  R3, R0, R0
	ADC.S  $0, R0, R0
	ADC    $0, R0, R0
	SUB    $4, R2, R2
	CMP    $4, R2
	BGE    arm_loop4

arm_rem2:
	CMP $2, R2
	BLT arm_fold
	MOVHU.P 2(R1), R3
	ADD.S   R3, R0, R0
	ADC.S   $0, R0, R0
	ADC     $0, R0, R0
	SUB     $2, R2, R2

arm_fold:
	// Fold 32-bit little-endian sum -> 16-bit in [0, 0xFFFF].
	MOVW $0xFFFF, R4
	AND  R4, R0, R3
	ADD  R0>>16, R3, R0
	AND  R4, R0, R3
	ADD  R0>>16, R3, R0
	// Swap 16-bit bytes (little-endian -> big-endian RFC 1071).
	AND  $0xFF, R0, R3
	MOVW R0>>8, R5
	AND  $0xFF, R5, R5
	ORR  R3<<8, R5, R0

arm_odd:
	CMP   $0, R2
	BEQ   arm_done
	MOVBU (R1), R3
	ADD   R3<<8, R0, R0
	MOVW  $0xFFFF, R4
	AND   R4, R0, R3
	ADD   R0>>16, R3, R0

arm_done:
	MOVW R0, ret+8(FP)
	RET
