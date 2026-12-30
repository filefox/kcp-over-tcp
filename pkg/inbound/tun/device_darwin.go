//go:build darwin && !ios

package tun

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	utunControlName = "com.apple.net.utun_control"
	utunOptIfname   = 2
	ctliocginfo     = 0xc0644e03
)

type ctlInfo struct {
	id   uint32
	name [96]byte
}

type sockaddrCtl struct {
	scLen      uint8
	scFamily   uint8
	ssSysaddr  uint16
	scID       uint32
	scUnit     uint32
	scReserved [5]uint32
}

type darwinTUN struct {
	f       *os.File
	name    string
	mtu     int
	cleanup []func()
	once    sync.Once
}

func OpenDevice(cfg DeviceConfig) (PacketDevice, error) {
	if cfg.MTU <= 0 {
		cfg.MTU = 1500
	}
	if cfg.Address == "" {
		cfg.Address = "198.18.0.1/30"
	}
	fd, err := unix.Socket(unix.AF_SYSTEM, unix.SOCK_DGRAM, 2 /* SYSPROTO_CONTROL */)
	if err != nil {
		return nil, fmt.Errorf("tun(darwin): socket: %w", err)
	}
	var info ctlInfo
	copy(info.name[:], utunControlName)
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), ctliocginfo, uintptr(unsafe.Pointer(&info))); errno != 0 {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("tun(darwin): CTLIOCGINFO: %w", syscall.Errno(errno))
	}
	sc := sockaddrCtl{
		scLen:     uint8(unsafe.Sizeof(sockaddrCtl{})),
		scFamily:  unix.AF_SYSTEM,
		ssSysaddr: 2, // AF_SYS_CONTROL
		scID:      info.id,
		scUnit:    0, // auto-assign utunN
	}
	if _, _, errno := unix.Syscall(unix.SYS_CONNECT, uintptr(fd), uintptr(unsafe.Pointer(&sc)), unsafe.Sizeof(sc)); errno != 0 {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("tun(darwin): connect utun: %w", syscall.Errno(errno))
	}
	var ifname [32]byte
	ifnameLen := uint32(len(ifname))
	if _, _, errno := unix.Syscall6(unix.SYS_GETSOCKOPT, uintptr(fd), 2, utunOptIfname, uintptr(unsafe.Pointer(&ifname[0])), uintptr(unsafe.Pointer(&ifnameLen)), 0); errno != 0 {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("tun(darwin): getsockopt ifname: %w", syscall.Errno(errno))
	}
	name := strings.TrimRight(string(ifname[:ifnameLen]), "\x00")
	pfx, err := netip.ParsePrefix(cfg.Address)
	if err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	gw := pfx.Addr().String()
	_ = exec.Command("ifconfig", name, gw, gw, "mtu", strconv.Itoa(cfg.MTU), "up").Run()
	d := &darwinTUN{f: os.NewFile(uintptr(fd), name), name: name, mtu: cfg.MTU}
	if cfg.AutoRoute {
		_ = exec.Command("route", "-n", "add", "-net", "0.0.0.0/1", gw).Run()
		_ = exec.Command("route", "-n", "add", "-net", "128.0.0.0/1", gw).Run()
		d.cleanup = append(d.cleanup, func() {
			_ = exec.Command("route", "-n", "delete", "-net", "0.0.0.0/1").Run()
			_ = exec.Command("route", "-n", "delete", "-net", "128.0.0.0/1").Run()
		})
	}
	return d, nil
}

func (d *darwinTUN) Name() string { return d.name }
func (d *darwinTUN) MTU() int     { return d.mtu }

func (d *darwinTUN) ReadPacket(buf []byte) (int, error) {
	tmp := make([]byte, len(buf)+4)
	n, err := d.f.Read(tmp)
	if err != nil || n <= 4 {
		return 0, err
	}
	return copy(buf, tmp[4:n]), nil
}

func (d *darwinTUN) WritePacket(pkt []byte) error {
	if len(pkt) == 0 {
		return nil
	}
	out := make([]byte, 4+len(pkt))
	af := uint32(unix.AF_INET)
	if (pkt[0] >> 4) == 6 {
		af = unix.AF_INET6
	}
	binary.BigEndian.PutUint32(out[0:4], af)
	copy(out[4:], pkt)
	_, err := d.f.Write(out)
	return err
}

func (d *darwinTUN) Close() error {
	var err error
	d.once.Do(func() {
		for i := len(d.cleanup) - 1; i >= 0; i-- {
			d.cleanup[i]()
		}
		if d.f != nil {
			err = d.f.Close()
		}
	})
	return err
}
