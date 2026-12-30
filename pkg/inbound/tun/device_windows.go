//go:build windows

package tun

import (
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"strconv"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const wintunRingCapacity = 0x400000 // 4 MiB

type windowsTUN struct {
	dll     *windows.LazyDLL
	adapter uintptr
	session uintptr
	readEvt windows.Handle
	name    string
	mtu     int
	once    sync.Once
}

// OpenDevice dynamically loads wintun.dll (zero CGO), creates a Wintun adapter,
// and configures its IP/routes via netsh.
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
	dll := windows.NewLazyDLL("wintun.dll")
	if err := dll.Load(); err != nil {
		return nil, fmt.Errorf("tun(windows): wintun.dll unavailable (place wintun.dll next to binary): %w", err)
	}
	pCreate := dll.NewProc("WintunCreateAdapter")
	pStart := dll.NewProc("WintunStartSession")
	pGetEvt := dll.NewProc("WintunGetReadWaitEvent")
	pClose := dll.NewProc("WintunCloseAdapter")

	namePtr, err := syscall.UTF16PtrFromString(cfg.Name)
	if err != nil {
		return nil, err
	}
	typePtr, err := syscall.UTF16PtrFromString("kot")
	if err != nil {
		return nil, err
	}
	adapter, _, err := pCreate.Call(uintptr(unsafe.Pointer(namePtr)), uintptr(unsafe.Pointer(typePtr)), 0)
	if adapter == 0 {
		return nil, fmt.Errorf("tun(windows): WintunCreateAdapter failed: %w", err)
	}
	session, _, err := pStart.Call(adapter, wintunRingCapacity)
	if session == 0 {
		_, _, _ = pClose.Call(adapter)
		return nil, fmt.Errorf("tun(windows): WintunStartSession failed: %w", err)
	}
	evt, _, _ := pGetEvt.Call(session)

	pfx, err := netip.ParsePrefix(cfg.Address)
	if err == nil {
		mask := maskStringV4(pfx.Bits())
		_ = exec.Command("netsh", "interface", "ip", "set", "address", "name="+cfg.Name, "static", pfx.Addr().String(), mask).Run()
		_ = exec.Command("netsh", "interface", "ipv4", "set", "subinterface", cfg.Name, "mtu="+strconv.Itoa(cfg.MTU), "store=active").Run()
	}
	return &windowsTUN{
		dll:     dll,
		adapter: adapter,
		session: session,
		readEvt: windows.Handle(evt),
		name:    cfg.Name,
		mtu:     cfg.MTU,
	}, nil
}

func maskStringV4(bits int) string {
	var m uint32
	if bits > 0 {
		m = ^uint32(0) << (32 - bits)
	}
	return fmt.Sprintf("%d.%d.%d.%d", byte(m>>24), byte(m>>16), byte(m>>8), byte(m))
}

func (d *windowsTUN) Name() string { return d.name }
func (d *windowsTUN) MTU() int     { return d.mtu }

func (d *windowsTUN) ReadPacket(buf []byte) (int, error) {
	pRecv := d.dll.NewProc("WintunReceivePacket")
	pRel := d.dll.NewProc("WintunReleaseReceivePacket")
	for {
		var sz uint32
		pktPtr, _, err := pRecv.Call(d.session, uintptr(unsafe.Pointer(&sz)))
		if pktPtr != 0 {
			src := unsafe.Slice((*byte)(unsafe.Pointer(pktPtr)), sz)
			n := copy(buf, src)
			_, _, _ = pRel.Call(d.session, pktPtr)
			return n, nil
		}
		if errors.Is(err, windows.ERROR_NO_MORE_ITEMS) {
			_, _ = windows.WaitForSingleObject(d.readEvt, windows.INFINITE)
			continue
		}
		return 0, err
	}
}

func (d *windowsTUN) WritePacket(pkt []byte) error {
	if len(pkt) == 0 {
		return nil
	}
	pAlloc := d.dll.NewProc("WintunAllocateSendPacket")
	pSend := d.dll.NewProc("WintunSendPacket")
	dstPtr, _, err := pAlloc.Call(d.session, uintptr(len(pkt)))
	if dstPtr == 0 {
		return err
	}
	dst := unsafe.Slice((*byte)(unsafe.Pointer(dstPtr)), len(pkt))
	copy(dst, pkt)
	_, _, _ = pSend.Call(d.session, dstPtr)
	return nil
}

func (d *windowsTUN) Close() error {
	d.once.Do(func() {
		if d.session != 0 {
			_, _, _ = d.dll.NewProc("WintunEndSession").Call(d.session)
		}
		if d.adapter != 0 {
			_, _, _ = d.dll.NewProc("WintunCloseAdapter").Call(d.adapter)
		}
	})
	return nil
}
