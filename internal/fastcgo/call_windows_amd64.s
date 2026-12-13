//go:build amd64 && windows

#include "textflag.h"

TEXT ·ensureStack8K(SB), 0, $8192-0
	RET

// Windows x64 ABI:
//   Args: CX, DX, R8, R9 (+ 32 bytes shadow space on 16-byte aligned stack)
//   Return: AX
//   Callee-saved: RBX, RBP, RDI, RSI, R12-R15 (R14 holds Go's g register)
//   Go ABIInternal requires X15 == 0 on return, so we zero X15 after CALL.

TEXT ·rawCall0(SB), NOSPLIT, $0-16
	MOVQ	fn+0(FP), AX
	MOVQ	SP, R12
	ANDQ	$~15, SP
	SUBQ	$32, SP
	CALL	AX
	MOVQ	R12, SP
	PXOR	X15, X15
	MOVQ	AX, ret+8(FP)
	RET

TEXT ·rawCall1(SB), NOSPLIT, $0-24
	MOVQ	fn+0(FP), AX
	MOVQ	a0+8(FP), CX
	MOVQ	SP, R12
	ANDQ	$~15, SP
	SUBQ	$32, SP
	CALL	AX
	MOVQ	R12, SP
	PXOR	X15, X15
	MOVQ	AX, ret+16(FP)
	RET

TEXT ·rawCall2(SB), NOSPLIT, $0-32
	MOVQ	fn+0(FP), AX
	MOVQ	a0+8(FP), CX
	MOVQ	a1+16(FP), DX
	MOVQ	SP, R12
	ANDQ	$~15, SP
	SUBQ	$32, SP
	CALL	AX
	MOVQ	R12, SP
	PXOR	X15, X15
	MOVQ	AX, ret+24(FP)
	RET

TEXT ·rawCall3(SB), NOSPLIT, $0-40
	MOVQ	fn+0(FP), AX
	MOVQ	a0+8(FP), CX
	MOVQ	a1+16(FP), DX
	MOVQ	a2+24(FP), R8
	MOVQ	SP, R12
	ANDQ	$~15, SP
	SUBQ	$32, SP
	CALL	AX
	MOVQ	R12, SP
	PXOR	X15, X15
	MOVQ	AX, ret+32(FP)
	RET

TEXT ·rawCall4(SB), NOSPLIT, $0-48
	MOVQ	fn+0(FP), AX
	MOVQ	a0+8(FP), CX
	MOVQ	a1+16(FP), DX
	MOVQ	a2+24(FP), R8
	MOVQ	a3+32(FP), R9
	MOVQ	SP, R12
	ANDQ	$~15, SP
	SUBQ	$32, SP
	CALL	AX
	MOVQ	R12, SP
	PXOR	X15, X15
	MOVQ	AX, ret+40(FP)
	RET
