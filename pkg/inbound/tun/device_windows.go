//go:build windows

package tun

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const wintunRingCapacity = 0x400000 // 4 MiB

// Deterministic adapter GUID so Windows reuses the same NLA network profile
// across restarts instead of creating "Unidentified network 2, 3, ...".
var kotWintunGUID = windows.GUID{
	Data1: 0x6b6f7433, // "kot3"
	Data2: 0x5455,     // "TU"
	Data3: 0x4e00,     // "N\0"
	Data4: [8]byte{0x91, 0x4b, 0x6f, 0x74, 0x57, 0x69, 0x6e, 0x01},
}

var (
	modWinIphlpapi                   = windows.NewLazySystemDLL("iphlpapi.dll")
	procConvertInterfaceLuidToIndex  = modWinIphlpapi.NewProc("ConvertInterfaceLuidToIndex")
)

type windowsTUN struct {
	dll      *windows.LazyDLL
	pRecv    *windows.LazyProc
	pRel     *windows.LazyProc
	pAlloc   *windows.LazyProc
	pSend    *windows.LazyProc
	pEnd     *windows.LazyProc
	pClose   *windows.LazyProc
	adapter  uintptr
	session  uintptr
	readEvt  windows.Handle
	closeEvt windows.Handle
	name     string
	ifIndex  int
	mtu      int
	mu       sync.RWMutex
	closed   atomic.Bool
	cleanup  []func()
	once     sync.Once
}

func runHiddenCmd(name string, args ...string) ([]byte, error) {
	cmd := exec.Command(name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	return cmd.CombinedOutput()
}

func loadWintunDLL() (*windows.LazyDLL, string, error) {
	exePath, _ := os.Executable()
	workDir, _ := os.Getwd()
	candidates := wintunSearchCandidates(os.Getenv("KOT_WINTUN_DLL"), exePath, workDir)
	var lastErr error
	for _, cand := range candidates {
		// For explicit paths (not bare "wintun.dll"), skip if file does not exist.
		if cand != "wintun.dll" {
			if fi, err := os.Stat(cand); err != nil || fi.IsDir() {
				continue
			}
		}
		dll := windows.NewLazyDLL(cand)
		if err := dll.Load(); err == nil {
			return dll, cand, nil
		} else {
			lastErr = err
		}
	}
	if lastErr == nil {
		lastErr = windows.ERROR_MOD_NOT_FOUND
	}
	return nil, "", fmt.Errorf("tun(windows): wintun.dll unavailable (place wintun.dll next to kot.exe or set KOT_WINTUN_DLL): %w", lastErr)
}

func adapterLUIDToIndex(dll *windows.LazyDLL, adapter uintptr) (int, error) {
	pGetLUID := dll.NewProc("WintunGetAdapterLUID")
	if err := pGetLUID.Find(); err != nil {
		return 0, err
	}
	var luid uint64
	_, _, _ = pGetLUID.Call(adapter, uintptr(unsafe.Pointer(&luid)))
	if luid == 0 {
		return 0, errors.New("WintunGetAdapterLUID returned zero LUID")
	}
	if err := procConvertInterfaceLuidToIndex.Find(); err != nil {
		return 0, err
	}
	var idx uint32
	r1, _, _ := procConvertInterfaceLuidToIndex.Call(uintptr(unsafe.Pointer(&luid)), uintptr(unsafe.Pointer(&idx)))
	if r1 != 0 || idx == 0 {
		return 0, fmt.Errorf("ConvertInterfaceLuidToIndex failed: code=%d", r1)
	}
	return int(idx), nil
}

// OpenDevice dynamically loads wintun.dll (zero CGO), creates a Wintun adapter,
// and configures its IP, DNS, and anti-loop AutoRoute rules via netsh.
func OpenDevice(cfg DeviceConfig) (PacketDevice, error) {
	if cfg.Name == "" {
		cfg.Name = "kot"
	}
	if cfg.MTU <= 0 {
		cfg.MTU = 1500
	}
	if cfg.Address == "" {
		cfg.Address = "198.18.0.1/30"
	}
	dll, _, err := loadWintunDLL()
	if err != nil {
		return nil, err
	}
	pCreate := dll.NewProc("WintunCreateAdapter")
	pStart := dll.NewProc("WintunStartSession")
	pGetEvt := dll.NewProc("WintunGetReadWaitEvent")
	pEnd := dll.NewProc("WintunEndSession")
	pClose := dll.NewProc("WintunCloseAdapter")

	namePtr, err := syscall.UTF16PtrFromString(cfg.Name)
	if err != nil {
		return nil, err
	}
	typePtr, err := syscall.UTF16PtrFromString("kot")
	if err != nil {
		return nil, err
	}
	guid := kotWintunGUID
	adapter, _, err := pCreate.Call(
		uintptr(unsafe.Pointer(namePtr)),
		uintptr(unsafe.Pointer(typePtr)),
		uintptr(unsafe.Pointer(&guid)),
	)
	if adapter == 0 {
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			return nil, fmt.Errorf("tun(windows): WintunCreateAdapter requires Administrator privileges: %w", err)
		}
		return nil, fmt.Errorf("tun(windows): WintunCreateAdapter failed: %w", err)
	}
	session, _, err := pStart.Call(adapter, wintunRingCapacity)
	if session == 0 {
		_, _, _ = pClose.Call(adapter)
		return nil, fmt.Errorf("tun(windows): WintunStartSession failed: %w", err)
	}
	evt, _, _ := pGetEvt.Call(session)
	closeEvt, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		_, _, _ = pEnd.Call(session)
		_, _, _ = pClose.Call(adapter)
		return nil, fmt.Errorf("tun(windows): CreateEvent failed: %w", err)
	}

	ifIndex, _ := adapterLUIDToIndex(dll, adapter)
	ifRef := cfg.Name
	if ifIndex > 0 {
		ifRef = strconv.Itoa(ifIndex)
	}

	d := &windowsTUN{
		dll:      dll,
		pRecv:    dll.NewProc("WintunReceivePacket"),
		pRel:     dll.NewProc("WintunReleaseReceivePacket"),
		pAlloc:   dll.NewProc("WintunAllocateSendPacket"),
		pSend:    dll.NewProc("WintunSendPacket"),
		pEnd:     pEnd,
		pClose:   pClose,
		adapter:  adapter,
		session:  session,
		readEvt:  windows.Handle(evt),
		closeEvt: closeEvt,
		name:     cfg.Name,
		ifIndex:  ifIndex,
		mtu:      cfg.MTU,
	}

	pfx, err := netip.ParsePrefix(cfg.Address)
	if err != nil || !pfx.Addr().Is4() {
		_ = d.Close()
		return nil, fmt.Errorf("tun(windows): invalid IPv4 address %q", cfg.Address)
	}
	mask := maskStringV4(pfx.Bits())
	if out, cerr := runHiddenCmd("netsh", "interface", "ipv4", "set", "address",
		"name="+ifRef, "source=static", "address="+pfx.Addr().String(), "mask="+mask, "gateway=none", "store=active"); cerr != nil {
		// Retry once by adapter name in case numeric ifRef was not yet visible to netsh.
		if _, cerr2 := runHiddenCmd("netsh", "interface", "ipv4", "set", "address",
			"name="+cfg.Name, "source=static", "address="+pfx.Addr().String(), "mask="+mask, "gateway=none", "store=active"); cerr2 != nil {
			_ = d.Close()
			return nil, fmt.Errorf("tun(windows): set IPv4 address failed: %v (%s)", cerr, strings.TrimSpace(string(out)))
		}
		ifRef = cfg.Name
	}
	_, _ = runHiddenCmd("netsh", "interface", "ipv4", "set", "subinterface", ifRef, "mtu="+strconv.Itoa(cfg.MTU), "store=active")
	if cfg.AutoRoute {
		_, _ = runHiddenCmd("netsh", "interface", "ipv4", "set", "interface", ifRef, "metric=5", "store=active")
	}
	if cfg.HijackDNS {
		dnsIP := tunPeerDNSAddress(pfx)
		_, _ = runHiddenCmd("netsh", "interface", "ipv4", "set", "dnsservers",
			"name="+ifRef, "source=static", "address="+dnsIP, "register=none", "validate=no")
	}

	var hasV6 bool
	if strings.TrimSpace(cfg.Address6) != "" {
		if pfx6, err6 := netip.ParsePrefix(strings.TrimSpace(cfg.Address6)); err6 == nil && pfx6.Addr().Is6() {
			if _, cerr := runHiddenCmd("netsh", "interface", "ipv6", "add", "address",
				"interface="+ifRef, "address="+pfx6.String(), "store=active"); cerr == nil {
				hasV6 = true
				_, _ = runHiddenCmd("netsh", "interface", "ipv6", "set", "subinterface", ifRef, "mtu="+strconv.Itoa(cfg.MTU), "store=active")
				if cfg.AutoRoute {
					_, _ = runHiddenCmd("netsh", "interface", "ipv6", "set", "interface", ifRef, "metric=5", "store=active")
				}
			}
		}
	}

	if cfg.AutoRoute {
		// 1. Keep proxy server IPs and excluded CIDRs pinned to the physical gateway.
		var bypassIfIdx int
		if ifaceName := strings.TrimSpace(cfg.BypassInterface); ifaceName != "" {
			if iface, ierr := net.InterfaceByName(ifaceName); ierr == nil && iface != nil {
				bypassIfIdx = iface.Index
			}
		}
		if bypassIfIdx > 0 && cfg.BypassGateway.IsValid() && cfg.BypassGateway.Unmap().Is4() {
			gwStr := cfg.BypassGateway.Unmap().String()
			bypassRef := strconv.Itoa(bypassIfIdx)
			for _, cidr := range collectWindowsBypassPrefixes(cfg.ServerIPs, cfg.ExcludedCIDRs) {
				if _, rerr := runHiddenCmd("netsh", "interface", "ipv4", "add", "route",
					"prefix="+cidr, "interface="+bypassRef, "nexthop="+gwStr, "metric=1", "store=active"); rerr == nil {
					c := cidr
					d.cleanup = append(d.cleanup, func() {
						_, _ = runHiddenCmd("netsh", "interface", "ipv4", "delete", "route",
							"prefix="+c, "interface="+bypassRef, "nexthop="+gwStr, "store=active")
					})
				}
			}
		}

		// 2. Capture all non-LAN IPv4 traffic via split default routes (0.0.0.0/1 + 128.0.0.0/1)
		//    plus a low-metric 0.0.0.0/0 so Windows DNS Client (Dnscache) prefers the TUN DNS.
		tunRoutesV4 := []string{"0.0.0.0/0", "0.0.0.0/1", "128.0.0.0/1"}
		for _, cidr := range tunRoutesV4 {
			if out, rerr := runHiddenCmd("netsh", "interface", "ipv4", "add", "route",
				"prefix="+cidr, "interface="+ifRef, "nexthop=0.0.0.0", "metric=5", "store=active"); rerr != nil {
				// 0.0.0.0/0 is optional if split routes succeed; fail only if split routes fail.
				if cidr != "0.0.0.0/0" {
					_ = d.Close()
					return nil, fmt.Errorf("tun(windows): add route %s failed: %v (%s)", cidr, rerr, strings.TrimSpace(string(out)))
				}
				continue
			}
			c := cidr
			d.cleanup = append(d.cleanup, func() {
				_, _ = runHiddenCmd("netsh", "interface", "ipv4", "delete", "route",
					"prefix="+c, "interface="+ifRef, "store=active")
			})
		}

		if hasV6 {
			for _, cidr := range []string{"::/1", "8000::/1"} {
				if _, rerr := runHiddenCmd("netsh", "interface", "ipv6", "add", "route",
					"prefix="+cidr, "interface="+ifRef, "metric=5", "store=active"); rerr == nil {
					c := cidr
					d.cleanup = append(d.cleanup, func() {
						_, _ = runHiddenCmd("netsh", "interface", "ipv6", "delete", "route",
							"prefix="+c, "interface="+ifRef, "store=active")
					})
				}
			}
		}

		_, _ = runHiddenCmd("ipconfig", "/flushdns")
		d.cleanup = append(d.cleanup, func() {
			_, _ = runHiddenCmd("ipconfig", "/flushdns")
		})
	}

	return d, nil
}

func (d *windowsTUN) Name() string { return d.name }
func (d *windowsTUN) MTU() int     { return d.mtu }

func (d *windowsTUN) ReadPacket(buf []byte) (int, error) {
	for {
		if d.closed.Load() {
			return 0, net.ErrClosed
		}
		d.mu.RLock()
		if d.closed.Load() || d.session == 0 {
			d.mu.RUnlock()
			return 0, net.ErrClosed
		}
		var sz uint32
		pktPtr, _, err := d.pRecv.Call(d.session, uintptr(unsafe.Pointer(&sz)))
		if pktPtr != 0 {
			src := unsafe.Slice((*byte)(unsafe.Pointer(pktPtr)), sz)
			n := copy(buf, src)
			_, _, _ = d.pRel.Call(d.session, pktPtr)
			d.mu.RUnlock()
			return n, nil
		}
		d.mu.RUnlock()

		if errors.Is(err, windows.ERROR_NO_MORE_ITEMS) {
			handles := []windows.Handle{d.readEvt, d.closeEvt}
			ev, werr := windows.WaitForMultipleObjects(handles, false, windows.INFINITE)
			if werr != nil || ev == windows.WAIT_OBJECT_0+1 || d.closed.Load() {
				return 0, net.ErrClosed
			}
			continue
		}
		if errors.Is(err, windows.ERROR_HANDLE_EOF) {
			return 0, net.ErrClosed
		}
		return 0, err
	}
}

func (d *windowsTUN) WritePacket(pkt []byte) error {
	if len(pkt) == 0 {
		return nil
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.closed.Load() || d.session == 0 {
		return net.ErrClosed
	}
	dstPtr, _, err := d.pAlloc.Call(d.session, uintptr(len(pkt)))
	if dstPtr == 0 {
		if errors.Is(err, windows.ERROR_BUFFER_OVERFLOW) {
			return nil
		}
		if errors.Is(err, windows.ERROR_HANDLE_EOF) {
			return net.ErrClosed
		}
		return err
	}
	dst := unsafe.Slice((*byte)(unsafe.Pointer(dstPtr)), len(pkt))
	copy(dst, pkt)
	_, _, _ = d.pSend.Call(d.session, dstPtr)
	return nil
}

func (d *windowsTUN) Close() error {
	d.once.Do(func() {
		d.closed.Store(true)
		if d.closeEvt != 0 {
			_ = windows.SetEvent(d.closeEvt)
		}
		d.mu.Lock()
		if d.session != 0 {
			_, _, _ = d.pEnd.Call(d.session)
			d.session = 0
		}
		if d.adapter != 0 {
			_, _, _ = d.pClose.Call(d.adapter)
			d.adapter = 0
		}
		d.mu.Unlock()
		if d.closeEvt != 0 {
			_ = windows.CloseHandle(d.closeEvt)
			d.closeEvt = 0
		}
		for i := len(d.cleanup) - 1; i >= 0; i-- {
			d.cleanup[i]()
		}
	})
	return nil
}
