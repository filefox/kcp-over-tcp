//go:build windows

package rawlink

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"
)

// Pure-Go zero-CGO dynamic loader for WinDivert 2.x (WinDivert.dll + WinDivert64.sys).
// When present alongside the executable or on PATH, WinDivert intercepts inbound
// Fake-TCP packets before tcpip.sys so neither Npcap nor Windows Firewall (mpssvc)
// is required. When absent, OpenLive transparently falls back to Npcap (wpcap.dll).

const (
	winDivertLayerNetwork    = 0
	winDivertAddrLen         = 80 // sizeof(WINDIVERT_ADDRESS) in WinDivert 2.2
	winDivertFlagOutbound    = uint32(1 << 17)
	winDivertFlagIPv6        = uint32(1 << 20)
	winDivertFlagIPChecksum  = uint32(1 << 21)
	winDivertFlagTCPChecksum = uint32(1 << 22)
)

var (
	winDivertOnce        sync.Once
	winDivertLoadErr     error
	modWinDivert         *syscall.LazyDLL
	procWDOpen           *syscall.LazyProc
	procWDRecv           *syscall.LazyProc
	procWDSend           *syscall.LazyProc
	procWDClose          *syscall.LazyProc
	activeWinDivertCount atomic.Int32
)

func initWinDivert() error {
	winDivertOnce.Do(func() {
		modWinDivert = syscall.NewLazyDLL("WinDivert.dll")
		if err := modWinDivert.Load(); err != nil {
			winDivertLoadErr = err
			return
		}
		procWDOpen = modWinDivert.NewProc("WinDivertOpen")
		procWDRecv = modWinDivert.NewProc("WinDivertRecv")
		procWDSend = modWinDivert.NewProc("WinDivertSend")
		procWDClose = modWinDivert.NewProc("WinDivertClose")
		if err := procWDOpen.Find(); err != nil {
			winDivertLoadErr = err
		}
	})
	return winDivertLoadErr
}

func isWinDivertAvailable() bool {
	return initWinDivert() == nil
}

type winDivertLink struct {
	handle   uintptr
	ifIdx    atomic.Uint32
	subIfIdx atomic.Uint32
	rxBuf    [65536]byte
	readMu   sync.Mutex
	writeMu  sync.Mutex
	closeMu  sync.Mutex
	closed   atomic.Bool
}

func openWinDivert(ifaceName string, spec FilterSpec) (RawLink, error) {
	if err := initWinDivert(); err != nil {
		return nil, err
	}
	filter := buildWinDivertFilter(spec)
	fBytes := cStringBytes(filter)
	// priority=0, flags=0 (intercept & drop matched inbound packets from tcpip.sys)
	h, _, callErr := procWDOpen.Call(
		uintptr(unsafe.Pointer(&fBytes[0])),
		winDivertLayerNetwork,
		0,
		0,
	)
	if h == uintptr(^uintptr(0)) || h == 0 {
		return nil, fmt.Errorf("WinDivertOpen(%q): %v", filter, callErr)
	}
	ln := &winDivertLink{handle: h}
	if ifaceName != "" {
		if ifc, err := net.InterfaceByName(ifaceName); err == nil && ifc.Index > 0 {
			ln.ifIdx.Store(uint32(ifc.Index))
		}
	}
	activeWinDivertCount.Add(1)
	return ln, nil
}

func (w *winDivertLink) ZeroCopyReadPacketData() ([]byte, error) {
	w.readMu.Lock()
	defer w.readMu.Unlock()
	if w.closed.Load() {
		return nil, io.EOF
	}
	var recvLen uint32
	var addr [winDivertAddrLen]byte
	r1, _, err := procWDRecv.Call(
		w.handle,
		uintptr(unsafe.Pointer(&w.rxBuf[14])),
		uintptr(len(w.rxBuf)-14),
		uintptr(unsafe.Pointer(&recvLen)),
		uintptr(unsafe.Pointer(&addr[0])),
	)
	if r1 == 0 {
		if w.closed.Load() {
			return nil, io.EOF
		}
		return nil, err
	}
	if recvLen < 20 {
		return nil, nil
	}
	// Cache Network.IfIdx/SubIfIdx (offsets 16..24 in WINDIVERT_ADDRESS 2.x union) for outbound injection.
	w.ifIdx.Store(binary.LittleEndian.Uint32(addr[16:20]))
	w.subIfIdx.Store(binary.LittleEndian.Uint32(addr[20:24]))
	clear(w.rxBuf[0:12])
	ver := w.rxBuf[14] >> 4
	switch ver {
	case 4:
		binary.BigEndian.PutUint16(w.rxBuf[12:14], 0x0800)
	case 6:
		binary.BigEndian.PutUint16(w.rxBuf[12:14], 0x86DD)
	default:
		return nil, nil
	}
	return w.rxBuf[:14+int(recvLen)], nil
}

func (w *winDivertLink) WritePacketData(data []byte) error {
	if w.closed.Load() {
		return io.EOF
	}
	if len(data) < 14+20 {
		return errors.New("windivert: frame too short")
	}
	ipPkt := data[14:]
	var addr [winDivertAddrLen]byte
	flags := winDivertFlagOutbound | winDivertFlagIPChecksum | winDivertFlagTCPChecksum
	if (ipPkt[0] >> 4) == 6 {
		flags |= winDivertFlagIPv6
	}
	// Flags bitfield sits at offset 8..12 in WINDIVERT_ADDRESS 2.x.
	binary.LittleEndian.PutUint32(addr[8:12], flags)
	binary.LittleEndian.PutUint32(addr[16:20], w.ifIdx.Load())
	binary.LittleEndian.PutUint32(addr[20:24], w.subIfIdx.Load())

	var sendLen uint32
	w.writeMu.Lock()
	if w.closed.Load() {
		w.writeMu.Unlock()
		return io.EOF
	}
	r1, _, err := procWDSend.Call(
		w.handle,
		uintptr(unsafe.Pointer(&ipPkt[0])),
		uintptr(len(ipPkt)),
		uintptr(unsafe.Pointer(&sendLen)),
		uintptr(unsafe.Pointer(&addr[0])),
	)
	w.writeMu.Unlock()
	if r1 == 0 {
		if w.closed.Load() {
			return io.EOF
		}
		return err
	}
	return nil
}

func (w *winDivertLink) Close() error {
	w.closeMu.Lock()
	defer w.closeMu.Unlock()
	if w.closed.Swap(true) {
		return nil
	}
	activeWinDivertCount.Add(-1)
	w.writeMu.Lock()
	_, _, _ = procWDClose.Call(w.handle)
	w.writeMu.Unlock()
	return nil
}
