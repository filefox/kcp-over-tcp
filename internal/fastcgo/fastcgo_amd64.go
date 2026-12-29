//go:build amd64

// Package fastcgo invokes non-blocking C leaf functions directly on the current
// goroutine stack on amd64 without standard cgo scheduler transitions.
package fastcgo

import "unsafe"

// ensureStack8K uses Go's native stack-split prologue (without zeroing memory)
// to guarantee at least 8 KiB of valid stack space below SP before invoking C code.
func ensureStack8K()

//go:noescape
func rawCall0(fn unsafe.Pointer) uintptr

//go:noescape
func rawCall1(fn unsafe.Pointer, a0 uintptr) uintptr

//go:noescape
func rawCall2(fn unsafe.Pointer, a0, a1 uintptr) uintptr

//go:noescape
func rawCall3(fn unsafe.Pointer, a0, a1, a2 uintptr) uintptr

//go:noescape
func rawCall4(fn unsafe.Pointer, a0, a1, a2, a3 uintptr) uintptr

// UnsafeCall0 invokes a fast, non-blocking C function taking 0 arguments directly
// via an assembly trampoline (inspired by petermattis/fastcgo), bypassing Go's
// standard cgocall/entersyscall/exitsyscall overhead.
//
// WARNING: Only use for short, non-blocking C functions that do not call back into Go.
func UnsafeCall0(fn unsafe.Pointer) uintptr {
	ensureStack8K()
	return rawCall0(fn)
}

func UnsafeCall1(fn unsafe.Pointer, a0 uintptr) uintptr {
	ensureStack8K()
	return rawCall1(fn, a0)
}

func UnsafeCall2(fn unsafe.Pointer, a0, a1 uintptr) uintptr {
	ensureStack8K()
	return rawCall2(fn, a0, a1)
}

func UnsafeCall3(fn unsafe.Pointer, a0, a1, a2 uintptr) uintptr {
	ensureStack8K()
	return rawCall3(fn, a0, a1, a2)
}

func UnsafeCall4(fn unsafe.Pointer, a0, a1, a2, a3 uintptr) uintptr {
	ensureStack8K()
	return rawCall4(fn, a0, a1, a2, a3)
}
