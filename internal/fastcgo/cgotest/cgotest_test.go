//go:build amd64 && cgo

package cgotest

import (
	"runtime"
	"sync"
	"testing"
	"unsafe"

	"kcp-over-tcp/internal/fastcgo"
)

func TestUnsafeCallCorrectness(t *testing.T) {
	if got := fastcgo.UnsafeCall0(FnZero()); got != 42 {
		t.Fatalf("UnsafeCall0 = %d, want 42", got)
	}
	if got := fastcgo.UnsafeCall1(FnAdd1(), 5); got != 15 {
		t.Fatalf("UnsafeCall1 = %d, want 15", got)
	}
	if got := fastcgo.UnsafeCall2(FnAdd2(), 7, 4); got != 25 {
		t.Fatalf("UnsafeCall2 = %d, want 25", got)
	}
	if got := fastcgo.UnsafeCall3(FnAdd3(), 1, 2, 3); got != 14 {
		t.Fatalf("UnsafeCall3 = %d, want 14", got)
	}
	if got := fastcgo.UnsafeCall4(FnAdd4(), 1, 2, 3, 4); got != 4321 {
		t.Fatalf("UnsafeCall4 = %d, want 4321", got)
	}

	buf := make([]byte, 256)
	for i := range buf {
		buf[i] = byte(i)
	}
	want := StdStackAndSum(buf, 99)
	got := fastcgo.UnsafeCall3(FnStackAndSum(), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), 99)
	runtime.KeepAlive(buf)
	if got != want {
		t.Fatalf("c_stack_and_sum = %d, want %d", got, want)
	}
}

func TestUnsafeCallConcurrentWithGC(t *testing.T) {
	var wg sync.WaitGroup
	done := make(chan struct{})

	go func() {
		for {
			select {
			case <-done:
				return
			default:
				runtime.GC()
			}
		}
	}()

	fn := FnAdd4()
	for g := 0; g < 32; g++ {
		wg.Add(1)
		go func(id uintptr) {
			defer wg.Done()
			for i := uintptr(0); i < 5000; i++ {
				got := fastcgo.UnsafeCall4(fn, id, i, 3, 4)
				want := id + i*10 + 300 + 4000
				if got != want {
					t.Errorf("goroutine %d iter %d: got %d want %d", id, i, got, want)
					return
				}
			}
		}(uintptr(g))
	}
	wg.Wait()
	close(done)
}

func BenchmarkStandardCGO(b *testing.B) {
	var sum uintptr
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		sum += StdAdd3(1, 2, uintptr(i))
	}
	_ = sum
}

func BenchmarkFastCGO(b *testing.B) {
	fn := FnAdd3()
	var sum uintptr
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		sum += fastcgo.UnsafeCall3(fn, 1, 2, uintptr(i))
	}
	_ = sum
}
