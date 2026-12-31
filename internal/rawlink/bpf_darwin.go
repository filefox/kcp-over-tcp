//go:build darwin && !ios

package rawlink

import (
	"errors"
	"fmt"
	"io"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// macOS raw link: pure-Go bpf(4) capture + injection via /dev/bpfN (validated on Apple Silicon).
// No libpcap / CGO required, so the binary cross-compiles with CGO_ENABLED=0.

// Compile-time guard: the record parser offsets must match the kernel struct bpf_hdr.
var _ = [1]struct{}{}[unsafe.Offsetof(syscall.BpfHdr{}.Caplen)-darwinBPFCaplenOff]
var _ = [1]struct{}{}[unsafe.Offsetof(syscall.BpfHdr{}.Hdrlen)-darwinBPFHdrlenOff]

const (
	darwinDLTEN10MB    = 1
	darwinBPFReadTmo   = 100 * time.Millisecond
	darwinBPFMaxDevice = 256
)

var darwinBPFBufSizes = []int{4 << 20, 2 << 20, 1 << 20, 512 << 10}

type bpfLink struct {
	fd      int
	buf     []byte
	off     int
	end     int
	readMu  sync.Mutex
	closeMu sync.RWMutex
	closed  atomic.Bool
}

// CaptureBackend reports the active raw packet capture/injection backend name.
func CaptureBackend() string {
	return "darwin-bpf"
}

// OpenLive opens a /dev/bpfN device bound to ifaceName with an in-kernel
// filter matching only the Fake-TCP flow.
func OpenLive(ifaceName string, spec FilterSpec) (RawLink, error) {
	return openDarwinBPF(ifaceName, buildFlowBPF(spec))
}

func openBPFDevice() (int, error) {
	var lastErr error
	for i := 0; i < darwinBPFMaxDevice; i++ {
		fd, err := unix.Open(fmt.Sprintf("/dev/bpf%d", i), unix.O_RDWR|unix.O_CLOEXEC, 0)
		if err == nil {
			return fd, nil
		}
		lastErr = err
		switch {
		case errors.Is(err, unix.EBUSY):
			continue
		case errors.Is(err, unix.EACCES), errors.Is(err, unix.EPERM):
			return -1, fmt.Errorf("open /dev/bpf%d: %w (raw BPF access requires root: run with sudo)", i, err)
		case errors.Is(err, unix.ENOENT):
			return -1, fmt.Errorf("no free /dev/bpf device (tried %d): %w", i, err)
		default:
			return -1, fmt.Errorf("open /dev/bpf%d: %w", i, err)
		}
	}
	return -1, fmt.Errorf("no free /dev/bpf device: %w", lastErr)
}

func openDarwinBPF(ifaceName string, prog []bpfInsn) (RawLink, error) {
	if ifaceName == "" {
		return nil, errors.New("bpf: interface name is required")
	}
	if len(prog) == 0 {
		return nil, errors.New("bpf: empty filter program")
	}
	fd, err := openBPFDevice()
	if err != nil {
		return nil, err
	}
	fail := func(step string, err error) (RawLink, error) {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("bpf %s on %q: %w", step, ifaceName, err)
	}

	// Buffer length must be set before binding the interface; the kernel clamps
	// it to debug.bpf_maxbufsize, so read back the effective size afterwards.
	for _, sz := range darwinBPFBufSizes {
		if _, err := syscall.SetBpfBuflen(fd, sz); err == nil {
			break
		}
	}
	if err := syscall.SetBpfInterface(fd, ifaceName); err != nil {
		return fail("BIOCSETIF", err)
	}
	dlt, err := syscall.BpfDatalink(fd)
	if err != nil {
		return fail("BIOCGDLT", err)
	}
	if dlt != darwinDLTEN10MB {
		return fail("datalink check", fmt.Errorf("link type %d is not Ethernet (DLT_EN10MB); utun/VPN interfaces are not supported, set `interface` to the physical NIC (e.g. en0)", dlt))
	}
	bufLen, err := syscall.BpfBuflen(fd)
	if err != nil || bufLen <= 0 {
		if err == nil {
			err = fmt.Errorf("invalid buffer length %d", bufLen)
		}
		return fail("BIOCGBLEN", err)
	}
	if err := syscall.SetBpfImmediate(fd, 1); err != nil {
		return fail("BIOCIMMEDIATE", err)
	}
	// Keep our hand-built Ethernet source MAC instead of letting the kernel rewrite it.
	if err := syscall.SetBpfHeadercmpl(fd, 1); err != nil {
		return fail("BIOCSHDRCMPLT", err)
	}
	// Do not loop back our own injected frames.
	if err := unix.IoctlSetPointerInt(fd, unix.BIOCSSEESENT, 0); err != nil {
		return fail("BIOCSSEESENT", err)
	}
	insns := make([]syscall.BpfInsn, len(prog))
	for i, in := range prog {
		insns[i] = syscall.BpfInsn{Code: in.Code, Jt: in.Jt, Jf: in.Jf, K: in.K}
	}
	if err := syscall.SetBpf(fd, insns); err != nil {
		return fail("BIOCSETF", err)
	}
	tv := syscall.NsecToTimeval(int64(darwinBPFReadTmo))
	if err := syscall.SetBpfTimeout(fd, &tv); err != nil {
		return fail("BIOCSRTIMEOUT", err)
	}
	_ = syscall.FlushBpf(fd)

	return &bpfLink{fd: fd, buf: make([]byte, bufLen)}, nil
}

// ZeroCopyReadPacketData returns the next captured frame. The returned slice
// aliases the internal read buffer and is valid until the next call.
func (b *bpfLink) ZeroCopyReadPacketData() ([]byte, error) {
	b.readMu.Lock()
	defer b.readMu.Unlock()
	for {
		if b.closed.Load() {
			return nil, io.EOF
		}
		if b.off < b.end {
			frame, next, ok := nextDarwinBPFRecord(b.buf, b.off, b.end)
			b.off = next
			if ok {
				return frame, nil
			}
			continue
		}
		// read(2) on bpf(4) requires the buffer length to equal BIOCGBLEN exactly.
		n, err := unix.Read(b.fd, b.buf)
		if err != nil {
			if errors.Is(err, unix.EINTR) || errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.ENOBUFS) {
				continue
			}
			if b.closed.Load() {
				return nil, io.EOF
			}
			return nil, err
		}
		b.off, b.end = 0, n
	}
}

func (b *bpfLink) WritePacketData(data []byte) error {
	b.closeMu.RLock()
	defer b.closeMu.RUnlock()
	if b.closed.Load() {
		return ErrLinkClosed
	}
	for attempt := 0; attempt < 4; attempt++ {
		_, err := unix.Write(b.fd, data)
		if err == nil {
			return nil
		}
		if !errors.Is(err, unix.ENOBUFS) && !errors.Is(err, unix.EAGAIN) && !errors.Is(err, unix.EINTR) {
			return err
		}
		if attempt == 0 {
			runtime.Gosched()
		} else {
			time.Sleep(time.Duration(attempt) * 200 * time.Microsecond)
		}
	}
	// Best-effort L2 tail drop under sustained TX saturation; KCP ARQ recovers.
	return nil
}

func (b *bpfLink) Close() error {
	if b.closed.Swap(true) {
		return nil
	}
	b.closeMu.Lock() // wait for in-flight writes
	b.readMu.Lock()  // wait for in-flight read (bounded by the BPF read timeout)
	err := unix.Close(b.fd)
	b.readMu.Unlock()
	b.closeMu.Unlock()
	return err
}
