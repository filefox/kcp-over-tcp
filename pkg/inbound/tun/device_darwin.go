//go:build darwin && !ios

package tun

import (
	"encoding/binary"
	"errors"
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

func runDarwinCmd(name string, args ...string) ([]byte, error) {
	return exec.Command(name, args...).CombinedOutput()
}

func flushDarwinDNS() {
	_, _ = runDarwinCmd("dscacheutil", "-flushcache")
	_, _ = runDarwinCmd("killall", "-HUP", "mDNSResponder")
}

func configureDarwinHijackDNS(dnsIP string) func() {
	out, err := runDarwinCmd("networksetup", "-listallnetworkservices")
	if err != nil {
		return nil
	}
	svcs := parseDarwinNetworkServices(string(out))
	if len(svcs) == 0 {
		return nil
	}
	type savedDNS struct {
		service string
		servers []string
	}
	var saved []savedDNS
	for _, svc := range svcs {
		curOut, curErr := runDarwinCmd("networksetup", "-getdnsservers", svc)
		if curErr != nil {
			continue
		}
		prev := parseDarwinDNSServers(string(curOut))
		if _, setErr := runDarwinCmd("networksetup", "-setdnsservers", svc, dnsIP); setErr == nil {
			saved = append(saved, savedDNS{service: svc, servers: prev})
		}
	}
	if len(saved) == 0 {
		return nil
	}
	flushDarwinDNS()
	return func() {
		for _, item := range saved {
			args := append([]string{"-setdnsservers", item.service}, item.servers...)
			_, _ = runDarwinCmd("networksetup", args...)
		}
		flushDarwinDNS()
	}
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
		if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
			return nil, fmt.Errorf("tun(darwin): opening utun requires root privileges: %w", err)
		}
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
		if errno == syscall.EPERM || errno == syscall.EACCES {
			return nil, fmt.Errorf("tun(darwin): connect utun requires root privileges: %w", syscall.Errno(errno))
		}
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
	if err != nil || !pfx.Addr().Is4() {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("tun(darwin): invalid IPv4 address %q", cfg.Address)
	}
	localIP := pfx.Addr().String()
	peerIP := tunPeerDNSAddress(pfx)
	if out, cerr := runDarwinCmd("ifconfig", name, "inet", localIP, peerIP, "mtu", strconv.Itoa(cfg.MTU), "up"); cerr != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("tun(darwin): ifconfig %s failed: %w (%s)", name, cerr, strings.TrimSpace(string(out)))
	}

	d := &darwinTUN{f: os.NewFile(uintptr(fd), name), name: name, mtu: cfg.MTU}

	var hasV6 bool
	if strings.TrimSpace(cfg.Address6) != "" {
		if pfx6, err6 := netip.ParsePrefix(strings.TrimSpace(cfg.Address6)); err6 == nil && pfx6.Addr().Is6() {
			if _, cerr := runDarwinCmd("ifconfig", name, "inet6", pfx6.Addr().String(), "prefixlen", strconv.Itoa(pfx6.Bits()), "up"); cerr == nil {
				hasV6 = true
			}
		}
	}

	if cfg.AutoRoute {
		// 1. Pin proxy server IPs and excluded CIDRs to the physical gateway.
		if cfg.BypassGateway.IsValid() && cfg.BypassGateway.Unmap().Is4() {
			gwStr := cfg.BypassGateway.Unmap().String()
			for _, cidr := range collectWindowsBypassPrefixes(cfg.ServerIPs, cfg.ExcludedCIDRs) {
				if _, rerr := runDarwinCmd("route", "-n", "add", "-net", cidr, gwStr); rerr == nil {
					c := cidr
					d.cleanup = append(d.cleanup, func() {
						_, _ = runDarwinCmd("route", "-n", "delete", "-net", c, gwStr)
					})
				}
			}
		}

		// 2. Capture all non-LAN IPv4 traffic via split default routes on utun.
		for _, cidr := range []string{"0.0.0.0/1", "128.0.0.0/1"} {
			if out, rerr := runDarwinCmd("route", "-n", "add", "-net", cidr, "-interface", name); rerr != nil {
				_ = d.Close()
				return nil, fmt.Errorf("tun(darwin): route add %s failed: %w (%s)", cidr, rerr, strings.TrimSpace(string(out)))
			}
			c := cidr
			d.cleanup = append(d.cleanup, func() {
				_, _ = runDarwinCmd("route", "-n", "delete", "-net", c, "-interface", name)
			})
		}

		// 3. Optional IPv6 split default routes.
		if hasV6 {
			for _, cidr := range []string{"::/1", "8000::/1"} {
				if _, rerr := runDarwinCmd("route", "-n", "add", "-inet6", cidr, "-interface", name); rerr == nil {
					c := cidr
					d.cleanup = append(d.cleanup, func() {
						_, _ = runDarwinCmd("route", "-n", "delete", "-inet6", c, "-interface", name)
					})
				}
			}
		}

		// 4. Point active macOS network services' DNS at the TUN peer DNS IP and restore on Close.
		if cfg.HijackDNS {
			if restoreDNS := configureDarwinHijackDNS(peerIP); restoreDNS != nil {
				d.cleanup = append(d.cleanup, restoreDNS)
			}
		}
	}
	return d, nil
}

func (d *darwinTUN) Name() string { return d.name }
func (d *darwinTUN) MTU() int     { return d.mtu }

func (d *darwinTUN) ReadPacket(buf []byte) (int, error) {
	tmp := make([]byte, len(buf)+4)
	for {
		n, err := d.f.Read(tmp)
		if err != nil {
			if errors.Is(err, syscall.EINTR) {
				continue
			}
			return 0, err
		}
		if n <= 4 {
			continue
		}
		return copy(buf, tmp[4:n]), nil
	}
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
	if errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.ENOBUFS) {
		return nil
	}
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
