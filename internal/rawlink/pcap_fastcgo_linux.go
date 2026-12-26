//go:build pcap && cgo && linux && amd64

package rawlink

/*
#cgo linux LDFLAGS: -lpcap
#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <pcap/pcap.h>

static int kcp_pcap_send(pcap_t *h, const unsigned char *buf, int len) {
    errno = 0;
    if (pcap_sendpacket(h, buf, len) == 0) {
        return 0;
    }
    int e = errno;
    return e != 0 ? -e : -1;
}

static int kcp_pcap_next(pcap_t *h, const unsigned char **data_out, uint32_t *caplen_out) {
    struct pcap_pkthdr *hdr = NULL;
    const unsigned char *data = NULL;
    int rc = pcap_next_ex(h, &hdr, &data);
    if (rc == 1) {
        *data_out = data;
        *caplen_out = hdr->caplen;
    }
    return rc;
}

static void* kcp_pcap_send_ptr(void) { return (void*)kcp_pcap_send; }
static void* kcp_pcap_next_ptr(void) { return (void*)kcp_pcap_next; }
*/
import "C"

import (
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"kcp-over-tcp/internal/fastcgo"
)

var (
	fnPcapSend = C.kcp_pcap_send_ptr()
	fnPcapNext = C.kcp_pcap_next_ptr()
)

type fastPcapLink struct {
	handle *C.pcap_t
	pollFD int
	gso    *linuxGSOTX

	// Preallocated heap fields for zero-alloc fastcgo RX out-parameters.
	rxPtr unsafe.Pointer
	rxLen uint32

	readMu  sync.Mutex
	closeMu sync.RWMutex
	closed  atomic.Bool
}

// OpenLive uses fastcgo assembly trampolines over libpcap when built with -tags pcap.
func OpenLive(ifaceName string, spec FilterSpec) (RawLink, error) {
	return OpenPcap(ifaceName, spec.BPFString())
}

// OpenPcap opens a live libpcap handle in non-blocking mode with a 16MB ring buffer
// and 1ms TPACKET_V3 block-retire timeout (matching pure-Go AF_PACKET batching),
// invoking pcap_sendpacket / pcap_next_ex via fastcgo assembly trampolines.
func OpenPcap(ifaceName, bpfFilter string) (RawLink, error) {
	cIface := C.CString(ifaceName)
	defer C.free(unsafe.Pointer(cIface))

	var errBuf [C.PCAP_ERRBUF_SIZE]C.char
	h := C.pcap_create(cIface, &errBuf[0])
	if h == nil {
		return nil, fmt.Errorf("pcap_create(%q): %s", ifaceName, C.GoString(&errBuf[0]))
	}
	ok := false
	defer func() {
		if !ok {
			C.pcap_close(h)
		}
	}()

	if C.pcap_set_snaplen(h, 65535) != 0 {
		return nil, errors.New("pcap_set_snaplen failed")
	}
	if C.pcap_set_promisc(h, 0) != 0 {
		return nil, errors.New("pcap_set_promisc failed")
	}
	if C.pcap_set_immediate_mode(h, 0) != 0 {
		return nil, errors.New("pcap_set_immediate_mode failed")
	}
	if C.pcap_set_buffer_size(h, 16*1024*1024) != 0 {
		return nil, errors.New("pcap_set_buffer_size failed")
	}
	if C.pcap_set_timeout(h, 1) != 0 {
		return nil, errors.New("pcap_set_timeout failed")
	}

	if rc := C.pcap_activate(h); rc < 0 {
		return nil, fmt.Errorf("pcap_activate(%q): %s", ifaceName, C.GoString(C.pcap_geterr(h)))
	}

	if C.pcap_datalink(h) != C.DLT_EN10MB {
		return nil, fmt.Errorf("interface %q datalink %d is not Ethernet (DLT_EN10MB)", ifaceName, int(C.pcap_datalink(h)))
	}

	if bpfFilter != "" {
		cFilter := C.CString(bpfFilter)
		defer C.free(unsafe.Pointer(cFilter))
		var prog C.struct_bpf_program
		if C.pcap_compile(h, &prog, cFilter, 1, C.PCAP_NETMASK_UNKNOWN) != 0 {
			return nil, fmt.Errorf("pcap_compile(%q): %s", bpfFilter, C.GoString(C.pcap_geterr(h)))
		}
		rc := C.pcap_setfilter(h, &prog)
		C.pcap_freecode(&prog)
		if rc != 0 {
			return nil, fmt.Errorf("pcap_setfilter: %s", C.GoString(C.pcap_geterr(h)))
		}
	}

	if C.pcap_setnonblock(h, 1, &errBuf[0]) != 0 {
		return nil, fmt.Errorf("pcap_setnonblock: %s", C.GoString(&errBuf[0]))
	}
	fd := int(C.pcap_get_selectable_fd(h))
	if fd < 0 {
		return nil, errors.New("pcap_get_selectable_fd returned invalid fd")
	}
	configurePacketTXSocket(fd)

	// Warm up PLT bindings for pcap_next_ex on the standard cgo stack before entering fastcgo hot path.
	var warmData *C.uchar
	var warmLen C.uint32_t
	_ = C.kcp_pcap_next(h, &warmData, &warmLen)

	var gso *linuxGSOTX
	if iface, err := net.InterfaceByName(ifaceName); err == nil {
		gso = openLinuxGSOTX(iface.Index)
	}

	ok = true
	return &fastPcapLink{
		handle: h,
		pollFD: fd,
		gso:    gso,
	}, nil
}

func (p *fastPcapLink) ZeroCopyReadPacketData() ([]byte, error) {
	pollFds := [1]unix.PollFd{{Fd: int32(p.pollFD), Events: unix.POLLIN}}
	for {
		if p.closed.Load() {
			return nil, io.EOF
		}

		// Hot path: direct assembly fastcgo call to non-blocking pcap_next_ex (~3ns call overhead).
		p.readMu.Lock()
		if p.closed.Load() || p.handle == nil {
			p.readMu.Unlock()
			return nil, io.EOF
		}
		rc := int(int32(fastcgo.UnsafeCall3(
			fnPcapNext,
			uintptr(unsafe.Pointer(p.handle)),
			uintptr(unsafe.Pointer(&p.rxPtr)),
			uintptr(unsafe.Pointer(&p.rxLen)),
		)))
		if rc == 1 {
			slice := unsafe.Slice((*byte)(p.rxPtr), int(p.rxLen))
			p.readMu.Unlock()
			return slice, nil
		}
		p.readMu.Unlock()
		if rc == 0 {
			// Ring empty: yield cleanly to Go scheduler via unix.Poll (never blocks GC/P).
			_, err := unix.Poll(pollFds[:], 100)
			if err != nil && !errors.Is(err, unix.EINTR) {
				if p.closed.Load() {
					return nil, io.EOF
				}
				return nil, err
			}
			continue
		}
		if p.closed.Load() {
			return nil, io.EOF
		}
		if rc == -2 {
			return nil, io.EOF
		}
		return nil, fmt.Errorf("pcap_next_ex error rc=%d", rc)
	}
}

func (p *fastPcapLink) WritePacketData(data []byte) error {
	if len(data) == 0 {
		return nil
	}
	// Hold RLock so multiple striped KCP TX workers inject packets concurrently
	// directly onto libpcap's bound AF_PACKET fd without serializing on a mutex,
	// while Close() takes the exclusive Lock before calling pcap_close().
	p.closeMu.RLock()
	if p.closed.Load() || p.handle == nil {
		p.closeMu.RUnlock()
		return ErrLinkClosed
	}

	dataPtr := uintptr(unsafe.Pointer(&data[0]))
	dataLen := uintptr(len(data))
	fd := uintptr(p.pollFD)

	for attempt := 0; attempt < 4; attempt++ {
		_, _, errno := syscall.Syscall6(
			unix.SYS_SENDTO,
			fd,
			dataPtr,
			dataLen,
			uintptr(unix.MSG_DONTWAIT),
			0,
			0,
		)
		runtime.KeepAlive(data)
		if errno == 0 {
			p.closeMu.RUnlock()
			return nil
		}
		if errno == syscall.EAGAIN || errno == syscall.EWOULDBLOCK || errno == syscall.ENOBUFS {
			if attempt == 0 {
				runtime.Gosched()
			} else {
				time.Sleep(time.Duration(attempt) * 200 * time.Microsecond)
			}
			continue
		}
		if errno == syscall.EINTR {
			continue
		}
		p.closeMu.RUnlock()
		return fmt.Errorf("pcap sendto failed: %v", errno)
	}
	p.closeMu.RUnlock()
	// Best-effort L2 tail drop under extreme TX ring saturation; KCP ARQ recovers cleanly.
	return nil
}

func (p *fastPcapLink) WritePacketBatch(frames [][]byte) (int, error) {
	if len(frames) == 0 {
		return 0, nil
	}
	p.closeMu.RLock()
	if p.closed.Load() || p.handle == nil {
		p.closeMu.RUnlock()
		return 0, ErrLinkClosed
	}
	n, err := sendPacketBatch(uintptr(p.pollFD), nil, frames, p.closed.Load)
	p.closeMu.RUnlock()
	if err != nil {
		return n, fmt.Errorf("pcap sendmmsg failed: %w", err)
	}
	return n, nil
}

func (p *fastPcapLink) GSOEnabled() bool {
	return !p.closed.Load() && p.gso.GSOEnabled()
}

func (p *fastPcapLink) WriteGSOBatch(items []GSOBatchItem) (int, error) {
	if p.closed.Load() {
		return 0, ErrLinkClosed
	}
	if p.gso == nil {
		return 0, ErrGSOUnsupported
	}
	return p.gso.WriteGSOBatch(items)
}

func (p *fastPcapLink) Close() error {
	p.closeMu.Lock()
	defer p.closeMu.Unlock()
	if p.closed.Swap(true) {
		return nil
	}
	if p.gso != nil {
		_ = p.gso.Close()
		p.gso = nil
	}
	p.readMu.Lock()
	if p.handle != nil {
		C.pcap_close(p.handle)
		p.handle = nil
	}
	p.readMu.Unlock()
	return nil
}
