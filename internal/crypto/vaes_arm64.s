//go:build arm64 && !purego && !noasm

#include "textflag.h"

// func arm64AESECBMultiBlocksAsm(rk128 *[15][16]byte, nr int, dst, src *byte, nBlocks int)
// 4-way pipelined ARMv8-A Crypto AES-ECB batch encryption for Header Protection
// (Apple Silicon M1-M4, Raspberry Pi 5, RK3588, Graviton, Ampere, modern Android).
// Pairs AESE + AESMC on each vector to enable single-uop macro-fusion.
TEXT ·arm64AESECBMultiBlocksAsm(SB), NOSPLIT, $0-40
	MOVD rk128+0(FP), R0
	MOVD nr+8(FP), R1
	MOVD dst+16(FP), R2
	MOVD src+24(FP), R3
	MOVD nBlocks+32(FP), R4

	CMP $0, R4
	BLE arm64_ecb_done

arm64_ecb_loop_4:
	CMP $4, R4
	BLT arm64_ecb_loop_1

	VLD1.P 64(R3), [V0.B16, V1.B16, V2.B16, V3.B16]
	MOVD   R0, R5
	SUB    $1, R1, R6 // nr - 1 rounds of (AESE + AESMC)

arm64_ecb_4_rounds:
	VLD1.P 16(R5), [V16.B16]
	AESE   V16.B16, V0.B16
	AESMC  V0.B16, V0.B16
	AESE   V16.B16, V1.B16
	AESMC  V1.B16, V1.B16
	AESE   V16.B16, V2.B16
	AESMC  V2.B16, V2.B16
	AESE   V16.B16, V3.B16
	AESMC  V3.B16, V3.B16
	SUB    $1, R6, R6
	CBNZ   R6, arm64_ecb_4_rounds

	// Final round: AESE(rk[nr-1]) without MixColumns, then VEOR(rk[nr]).
	VLD1   (R5), [V16.B16, V17.B16]
	AESE   V16.B16, V0.B16
	AESE   V16.B16, V1.B16
	AESE   V16.B16, V2.B16
	AESE   V16.B16, V3.B16
	VEOR   V17.B16, V0.B16, V0.B16
	VEOR   V17.B16, V1.B16, V1.B16
	VEOR   V17.B16, V2.B16, V2.B16
	VEOR   V17.B16, V3.B16, V3.B16
	VST1.P [V0.B16, V1.B16, V2.B16, V3.B16], 64(R2)

	SUB $4, R4, R4
	B   arm64_ecb_loop_4

arm64_ecb_loop_1:
	CBZ R4, arm64_ecb_done

	VLD1.P 16(R3), [V0.B16]
	MOVD   R0, R5
	SUB    $1, R1, R6

arm64_ecb_1_rounds:
	VLD1.P 16(R5), [V16.B16]
	AESE   V16.B16, V0.B16
	AESMC  V0.B16, V0.B16
	SUB    $1, R6, R6
	CBNZ   R6, arm64_ecb_1_rounds

	VLD1   (R5), [V16.B16, V17.B16]
	AESE   V16.B16, V0.B16
	VEOR   V17.B16, V0.B16, V0.B16
	VST1.P [V0.B16], 16(R2)

	SUB $1, R4, R4
	B   arm64_ecb_loop_1

arm64_ecb_done:
	RET
