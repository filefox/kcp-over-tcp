//go:build arm64 && !purego && !noasm

#include "textflag.h"

// func sumBytesARM64(b *byte, n int) uint32
// ARMv8.0-A baseline one's-complement RFC 1071 checksum using 64-byte unrolled
// LDP.P + ADCS carry accumulation, followed by 16-bit byte-swap for endianness.
TEXT ·sumBytesARM64(SB), NOSPLIT, $0-20
	MOVD b+0(FP), R1
	MOVD n+8(FP), R2

	MOVD $0, R0
	CMP  $0, R2
	BLE  arm64_done

	LSR  $6, R2, R7 // n / 64
	CBZ  R7, arm64_rem8
	ADDS ZR, ZR, R0 // R0 = 0, C = 0

arm64_loop64:
	LDP.P 16(R1), (R3, R4)
	LDP.P 16(R1), (R5, R6)
	ADCS  R3, R0, R0
	ADCS  R4, R0, R0
	ADCS  R5, R0, R0
	ADCS  R6, R0, R0
	LDP.P 16(R1), (R3, R4)
	LDP.P 16(R1), (R5, R6)
	ADCS  R3, R0, R0
	ADCS  R4, R0, R0
	ADCS  R5, R0, R0
	ADCS  R6, R0, R0
	SUB   $1, R7, R7 // SUB (no S) preserves Carry flag
	CBNZ  R7, arm64_loop64
	ADCS  ZR, R0, R0
	ADC   ZR, R0, R0

arm64_rem8:
	AND  $63, R2, R2
	LSR  $3, R2, R7 // (n % 64) / 8
	CBZ  R7, arm64_rem4
	ADDS $0, R0, R0 // clear Carry flag

arm64_loop8:
	MOVD.P 8(R1), R3
	ADCS   R3, R0, R0
	SUB    $1, R7, R7
	CBNZ   R7, arm64_loop8
	ADCS   ZR, R0, R0
	ADC    ZR, R0, R0

arm64_rem4:
	AND  $7, R2, R2
	CMP  $4, R2
	BLT  arm64_rem2
	MOVWU.P 4(R1), R3
	ADDS R3, R0, R0
	ADC  ZR, R0, R0
	SUB  $4, R2, R2

arm64_rem2:
	CMP  $2, R2
	BLT  arm64_fold
	MOVHU.P 2(R1), R3
	ADDS R3, R0, R0
	ADC  ZR, R0, R0
	SUB  $2, R2, R2

arm64_fold:
	// Fold 64-bit little-endian sum -> 32-bit -> 16-bit in [0, 0xFFFF].
	LSR   $32, R0, R3
	MOVWU R0, R0 // zero-extend low 32 bits
	ADD  R3, R0, R0
	LSR  $16, R0, R3
	AND  $0xFFFF, R0, R0
	ADD  R3, R0, R0
	LSR  $16, R0, R3
	AND  $0xFFFF, R0, R0
	ADD  R3, R0, R0
	// Swap 16-bit byte order (little-endian -> big-endian RFC 1071).
	REV16W R0, R0
	AND    $0xFFFF, R0, R0

	CBZ   R2, arm64_done
	MOVBU (R1), R3
	ADD   R3<<8, R0, R0
	LSR   $16, R0, R3
	AND   $0xFFFF, R0, R0
	ADD   R3, R0, R0

arm64_done:
	MOVW R0, ret+16(FP)
	RET
