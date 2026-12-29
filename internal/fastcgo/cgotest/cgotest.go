//go:build amd64 && cgo

// Package cgotest provides C leaf test fixtures for verifying fastcgo ABI transitions.
package cgotest

/*
#include <stdint.h>

static uintptr_t c_zero(void) {
    return 42;
}
static uintptr_t c_add1(uintptr_t a) {
    return a + 10;
}
static uintptr_t c_add2(uintptr_t a, uintptr_t b) {
    return a * 3 + b;
}
static uintptr_t c_add3(uintptr_t a, uintptr_t b, uintptr_t c) {
    return a + b * 2 + c * 3;
}
static uintptr_t c_add4(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    return a + b * 10 + c * 100 + d * 1000;
}
static uintptr_t c_stack_and_sum(const uint8_t *buf, uintptr_t n, uintptr_t seed) {
    volatile uint8_t local[1024];
    uintptr_t acc = seed;
    for (uintptr_t i = 0; i < n && i < 1024; i++) {
        local[i] = buf[i] ^ 0x5A;
        acc += local[i];
    }
    return acc;
}
static void* ptr_zero(void)          { return (void*)c_zero; }
static void* ptr_add1(void)          { return (void*)c_add1; }
static void* ptr_add2(void)          { return (void*)c_add2; }
static void* ptr_add3(void)          { return (void*)c_add3; }
static void* ptr_add4(void)          { return (void*)c_add4; }
static void* ptr_stack_and_sum(void) { return (void*)c_stack_and_sum; }
*/
import "C"

import "unsafe"

func FnZero() unsafe.Pointer        { return C.ptr_zero() }
func FnAdd1() unsafe.Pointer        { return C.ptr_add1() }
func FnAdd2() unsafe.Pointer        { return C.ptr_add2() }
func FnAdd3() unsafe.Pointer        { return C.ptr_add3() }
func FnAdd4() unsafe.Pointer        { return C.ptr_add4() }
func FnStackAndSum() unsafe.Pointer { return C.ptr_stack_and_sum() }

func StdAdd3(a, b, c uintptr) uintptr {
	return uintptr(C.c_add3(C.uintptr_t(a), C.uintptr_t(b), C.uintptr_t(c)))
}

func StdStackAndSum(buf []byte, seed uintptr) uintptr {
	return uintptr(C.c_stack_and_sum((*C.uint8_t)(unsafe.Pointer(&buf[0])), C.uintptr_t(len(buf)), C.uintptr_t(seed)))
}
