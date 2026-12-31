//go:build windows

package rawlink

import (
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

const (
	winDLT_EN10MB          = 1
	winPcapNetmaskUnknown  = 0xffffffff
	winPcapErrBufSize      = 256
	winPcapDefaultBufBytes = 8 * 1024 * 1024
)

// Windows x64 LLP64 struct layouts for wpcap.dll (long is 32-bit on Windows!).
type winPcapPkthdr struct {
	TVSec  int32
	TVUsec int32
	Caplen uint32
	Len    uint32
}

type winBPFProgram struct {
	BfLen   uint32
	_       uint32
	BfInsns uintptr
}

type winPcapIf struct {
	Next        *winPcapIf
	Name        *byte
	Description *byte
	Addresses   *winPcapAddr
	Flags       uint32
}

type winPcapAddr struct {
	Next      *winPcapAddr
	Addr      *winSockaddrIn
	Netmask   *winSockaddrIn
	Broadaddr *winSockaddrIn
	Dstaddr   *winSockaddrIn
}

type winSockaddrIn struct {
	Family uint16
	Port   uint16
	Addr   [4]byte
	Zero   [8]byte
}

type winSockaddrIn6 struct {
	Family   uint16
	Port     uint16
	Flowinfo uint32
	Addr     [16]byte
	ScopeID  uint32
}

var (
	wpcapOnce sync.Once
	wpcapErr  error

	procPcapFindAllDevs      *syscall.LazyProc
	procPcapFreeAllDevs      *syscall.LazyProc
	procPcapCreate           *syscall.LazyProc
	procPcapSetSnaplen       *syscall.LazyProc
	procPcapSetPromisc       *syscall.LazyProc
	procPcapSetImmediateMode *syscall.LazyProc
	procPcapSetBufferSize    *syscall.LazyProc
	procPcapSetTimeout       *syscall.LazyProc
	procPcapActivate         *syscall.LazyProc
	procPcapDatalink         *syscall.LazyProc
	procPcapCompile          *syscall.LazyProc
	procPcapSetFilter        *syscall.LazyProc
	procPcapFreeCode         *syscall.LazyProc
	procPcapNextEx           *syscall.LazyProc
	procPcapSendPacket       *syscall.LazyProc
	procPcapBreakLoop        *syscall.LazyProc
	procPcapGetErr           *syscall.LazyProc
	procPcapClose            *syscall.LazyProc
)

func initWpcap() error {
	wpcapOnce.Do(func() {
		// Add %SystemRoot%\System32\Npcap to the DLL search path so wpcap.dll and
		// Packet.dll load cleanly even when Npcap is installed without WinPcap-compat mode.
		sysRoot := os.Getenv("SystemRoot")
		if sysRoot == "" {
			sysRoot = `C:\Windows`
		}
		npcapDir := filepath.Join(sysRoot, "System32", "Npcap")
		if dirPtr, err := syscall.UTF16PtrFromString(npcapDir); err == nil {
			k32 := syscall.NewLazyDLL("kernel32.dll")
			setDllDir := k32.NewProc("SetDllDirectoryW")
			if setDllDir.Find() == nil {
				_, _, _ = setDllDir.Call(uintptr(unsafe.Pointer(dirPtr)))
			}
		}

		dllPath := filepath.Join(npcapDir, "wpcap.dll")
		if _, err := os.Stat(dllPath); err != nil {
			dllPath = "wpcap.dll"
		}
		dll := syscall.NewLazyDLL(dllPath)
		if err := dll.Load(); err != nil {
			wpcapErr = fmt.Errorf("load Npcap wpcap.dll failed (please install Npcap from https://npcap.com): %w", err)
			return
		}

		procPcapFindAllDevs = dll.NewProc("pcap_findalldevs")
		procPcapFreeAllDevs = dll.NewProc("pcap_freealldevs")
		procPcapCreate = dll.NewProc("pcap_create")
		procPcapSetSnaplen = dll.NewProc("pcap_set_snaplen")
		procPcapSetPromisc = dll.NewProc("pcap_set_promisc")
		procPcapSetImmediateMode = dll.NewProc("pcap_set_immediate_mode")
		procPcapSetBufferSize = dll.NewProc("pcap_set_buffer_size")
		procPcapSetTimeout = dll.NewProc("pcap_set_timeout")
		procPcapActivate = dll.NewProc("pcap_activate")
		procPcapDatalink = dll.NewProc("pcap_datalink")
		procPcapCompile = dll.NewProc("pcap_compile")
		procPcapSetFilter = dll.NewProc("pcap_setfilter")
		procPcapFreeCode = dll.NewProc("pcap_freecode")
		procPcapNextEx = dll.NewProc("pcap_next_ex")
		procPcapSendPacket = dll.NewProc("pcap_sendpacket")
		procPcapBreakLoop = dll.NewProc("pcap_breakloop")
		procPcapGetErr = dll.NewProc("pcap_geterr")
		procPcapClose = dll.NewProc("pcap_close")

		for _, p := range []*syscall.LazyProc{
			procPcapFindAllDevs, procPcapFreeAllDevs, procPcapCreate,
			procPcapSetSnaplen, procPcapSetPromisc, procPcapSetBufferSize,
			procPcapSetTimeout, procPcapActivate, procPcapDatalink,
			procPcapCompile, procPcapSetFilter, procPcapFreeCode,
			procPcapNextEx, procPcapSendPacket, procPcapGetErr, procPcapClose,
		} {
			if err := p.Find(); err != nil {
				wpcapErr = fmt.Errorf("wpcap.dll missing symbol %s: %w", p.Name, err)
				return
			}
		}
	})
	return wpcapErr
}

func cStringBytes(s string) []byte {
	b := make([]byte, len(s)+1)
	copy(b, s)
	return b
}

func goStringFromPtr(p *byte) string {
	if p == nil {
		return ""
	}
	var out []byte
	for i := uintptr(0); i < 4096; i++ {
		c := *(*byte)(unsafe.Add(unsafe.Pointer(p), i))
		if c == 0 {
			break
		}
		out = append(out, c)
	}
	return string(out)
}

func winPcapError(handle uintptr) string {
	if handle == 0 || procPcapGetErr == nil {
		return "unknown wpcap error"
	}
	r, _, _ := procPcapGetErr.Call(handle)
	if r == 0 {
		return "unknown wpcap error"
	}
	return goStringFromPtr((*byte)(unsafe.Pointer(r)))
}

// resolveWindowsPcapDeviceByIP maps a local IPv4 or IPv6 address to the corresponding
// Npcap device path (\Device\NPF_{GUID}) via pcap_findalldevs.
func resolveWindowsPcapDeviceByIP(localIP netip.Addr) (string, error) {
	if !localIP.IsValid() {
		return "", errors.New("invalid local IP")
	}
	localIP = localIP.Unmap()
	if err := initWpcap(); err != nil {
		return "", err
	}
	var alldevs *winPcapIf
	errBuf := make([]byte, winPcapErrBufSize)
	r, _, _ := procPcapFindAllDevs.Call(
		uintptr(unsafe.Pointer(&alldevs)),
		uintptr(unsafe.Pointer(&errBuf[0])),
	)
	if int32(r) != 0 {
		return "", fmt.Errorf("pcap_findalldevs: %s", goStringFromPtr(&errBuf[0]))
	}
	defer procPcapFreeAllDevs.Call(uintptr(unsafe.Pointer(alldevs)))

	for dev := alldevs; dev != nil; dev = dev.Next {
		for addr := dev.Addresses; addr != nil; addr = addr.Next {
			if addr.Addr == nil {
				continue
			}
			matched := false
			if localIP.Is4() && addr.Addr.Family == 2 { // AF_INET
				matched = addr.Addr.Addr == localIP.As4()
			} else if localIP.Is6() && addr.Addr.Family == 23 { // AF_INET6 on Windows
				sa6 := (*winSockaddrIn6)(unsafe.Pointer(addr.Addr))
				matched = sa6.Addr == localIP.As16()
			}
			if matched {
				name := goStringFromPtr(dev.Name)
				if name != "" {
					return name, nil
				}
			}
		}
	}
	return "", fmt.Errorf("no Npcap device found with IP %s", localIP)
}

type wpcapLink struct {
	handle  uintptr
	readMu  sync.Mutex
	writeMu sync.Mutex
	closed  atomic.Bool
	closeMu sync.Mutex
}

// CaptureBackend reports the active raw packet capture/injection backend name.
func CaptureBackend() string {
	if activeWinDivertCount.Load() > 0 || isWinDivertAvailable() {
		return "windivert"
	}
	return "npcap-wpcap"
}

// OpenLive prefers zero-dependency WinDivert.dll (eliminating Npcap and Windows
// Firewall dependencies) when available, falling back to Npcap wpcap.dll.
func OpenLive(ifaceName string, spec FilterSpec) (RawLink, error) {
	if isWinDivertAvailable() {
		if ln, err := openWinDivert(ifaceName, spec); err == nil {
			return ln, nil
		}
	}
	devName := ifaceName
	if !strings.HasPrefix(strings.ToUpper(devName), `\DEVICE\NPF_`) && spec.LocalIP.IsValid() && !spec.LocalIP.IsUnspecified() {
		if resolved, err := resolveWindowsPcapDeviceByIP(spec.LocalIP); err == nil {
			devName = resolved
		}
	}
	return OpenPcap(devName, spec.BPFString())
}

// OpenPcap opens a live Npcap handle in immediate mode with kernel BPF filtering.
func OpenPcap(ifaceName, bpfFilter string) (RawLink, error) {
	if err := initWpcap(); err != nil {
		return nil, err
	}

	nameC := cStringBytes(ifaceName)
	errBuf := make([]byte, winPcapErrBufSize)
	handle, _, _ := procPcapCreate.Call(
		uintptr(unsafe.Pointer(&nameC[0])),
		uintptr(unsafe.Pointer(&errBuf[0])),
	)
	if handle == 0 {
		return nil, fmt.Errorf("pcap_create(%q): %s", ifaceName, goStringFromPtr(&errBuf[0]))
	}

	fail := func(step string) (RawLink, error) {
		msg := winPcapError(handle)
		procPcapClose.Call(handle)
		return nil, fmt.Errorf("%s(%q): %s", step, ifaceName, msg)
	}

	if r, _, _ := procPcapSetSnaplen.Call(handle, 65535); int32(r) != 0 {
		return fail("pcap_set_snaplen")
	}
	if r, _, _ := procPcapSetPromisc.Call(handle, 0); int32(r) != 0 {
		return fail("pcap_set_promisc")
	}
	if procPcapSetImmediateMode.Find() == nil {
		if r, _, _ := procPcapSetImmediateMode.Call(handle, 1); int32(r) != 0 {
			return fail("pcap_set_immediate_mode")
		}
	}
	if r, _, _ := procPcapSetBufferSize.Call(handle, winPcapDefaultBufBytes); int32(r) != 0 {
		// Fall back to 4MB if 8MB is rejected on constrained systems.
		_, _, _ = procPcapSetBufferSize.Call(handle, 4*1024*1024)
	}
	if r, _, _ := procPcapSetTimeout.Call(handle, 100); int32(r) != 0 {
		return fail("pcap_set_timeout")
	}
	if r, _, _ := procPcapActivate.Call(handle); int32(r) < 0 {
		return fail("pcap_activate")
	}

	dl, _, _ := procPcapDatalink.Call(handle)
	if int32(dl) != winDLT_EN10MB {
		procPcapClose.Call(handle)
		return nil, fmt.Errorf("interface %q datalink %d is not Ethernet (DLT_EN10MB=1); ensure physical Ethernet/Wi-Fi adapter is selected instead of a TUN adapter", ifaceName, int32(dl))
	}

	if bpfFilter != "" {
		var prog winBPFProgram
		filterC := cStringBytes(bpfFilter)
		if r, _, _ := procPcapCompile.Call(
			handle,
			uintptr(unsafe.Pointer(&prog)),
			uintptr(unsafe.Pointer(&filterC[0])),
			1,
			winPcapNetmaskUnknown,
		); int32(r) != 0 {
			return fail("pcap_compile")
		}
		if r, _, _ := procPcapSetFilter.Call(handle, uintptr(unsafe.Pointer(&prog))); int32(r) != 0 {
			procPcapFreeCode.Call(uintptr(unsafe.Pointer(&prog)))
			return fail("pcap_setfilter")
		}
		procPcapFreeCode.Call(uintptr(unsafe.Pointer(&prog)))
	}

	return &wpcapLink{handle: handle}, nil
}

func (p *wpcapLink) ZeroCopyReadPacketData() ([]byte, error) {
	var hdr *winPcapPkthdr
	var dataPtr *byte
	for {
		p.readMu.Lock()
		if p.closed.Load() || p.handle == 0 {
			p.readMu.Unlock()
			return nil, io.EOF
		}
		r, _, _ := procPcapNextEx.Call(
			p.handle,
			uintptr(unsafe.Pointer(&hdr)),
			uintptr(unsafe.Pointer(&dataPtr)),
		)
		rc := int32(r)
		if rc == 1 {
			if hdr == nil || dataPtr == nil || hdr.Caplen == 0 {
				p.readMu.Unlock()
				continue
			}
			out := unsafe.Slice(dataPtr, hdr.Caplen)
			p.readMu.Unlock()
			return out, nil
		}
		if rc == 0 {
			p.readMu.Unlock()
			continue // read timeout expired
		}
		if rc == -2 || p.closed.Load() {
			p.readMu.Unlock()
			return nil, io.EOF
		}
		errMsg := winPcapError(p.handle)
		p.readMu.Unlock()
		return nil, errors.New(errMsg)
	}
}

func (p *wpcapLink) WritePacketData(data []byte) error {
	if len(data) == 0 {
		return nil
	}
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	if p.closed.Load() {
		return ErrLinkClosed
	}
	for attempt := 0; attempt < 4; attempt++ {
		r, _, _ := procPcapSendPacket.Call(
			p.handle,
			uintptr(unsafe.Pointer(&data[0])),
			uintptr(len(data)),
		)
		if int32(r) == 0 {
			return nil
		}
		msg := strings.ToLower(winPcapError(p.handle))
		if !strings.Contains(msg, "buffer") && !strings.Contains(msg, "temporarily") && !strings.Contains(msg, "would block") {
			return errors.New(winPcapError(p.handle))
		}
		if attempt == 0 {
			runtime.Gosched()
		} else {
			time.Sleep(time.Duration(attempt) * 200 * time.Microsecond)
		}
	}
	return nil
}

func (p *wpcapLink) Close() error {
	p.closeMu.Lock()
	defer p.closeMu.Unlock()
	if p.closed.Swap(true) {
		return nil
	}
	if procPcapBreakLoop != nil && procPcapBreakLoop.Find() == nil {
		procPcapBreakLoop.Call(p.handle)
	}
	p.readMu.Lock()
	p.writeMu.Lock()
	if p.handle != 0 {
		procPcapClose.Call(p.handle)
		p.handle = 0
	}
	p.writeMu.Unlock()
	p.readMu.Unlock()
	return nil
}
