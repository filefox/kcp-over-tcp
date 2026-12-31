//go:build linux

package tun

import (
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
	tunDevicePath = "/dev/net/tun"
	cIFFTun       = 0x0001
	cIFFNoPI      = 0x1000
	cTUNSetIFF    = 0x400454ca
)

type ifReq struct {
	name  [unix.IFNAMSIZ]byte
	flags uint16
	pad   [22]byte
}

type linuxTUN struct {
	f       *os.File
	name    string
	mtu     int
	cleanup []func()
	once    sync.Once
}

func runIP(args ...string) error {
	out, err := exec.Command("ip", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("ip %s: %w (%s)", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// OpenDevice creates and configures a Linux /dev/net/tun interface with fwmark
// policy routing and automatic teardown on Close.
func OpenDevice(cfg DeviceConfig) (PacketDevice, error) {
	if cfg.Name == "" {
		cfg.Name = "kot0"
	}
	if cfg.MTU <= 0 {
		cfg.MTU = 1500
	}
	if cfg.Address == "" {
		cfg.Address = "198.18.0.1/30"
	}
	if cfg.FWMark == 0 {
		cfg.FWMark = 0x16a8
	}
	if cfg.RouteTable == 0 {
		cfg.RouteTable = 2022
	}

	fd, err := unix.Open(tunDevicePath, unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("tun: open %s: %w", tunDevicePath, err)
	}
	var ifr ifReq
	copy(ifr.name[:], cfg.Name)
	ifr.flags = cIFFTun | cIFFNoPI
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), cTUNSetIFF, uintptr(unsafe.Pointer(&ifr)))
	if errno != 0 {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("tun: TUNSETIFF %s: %w", cfg.Name, syscall.Errno(errno))
	}
	name := strings.TrimRight(string(ifr.name[:]), "\x00")
	f := os.NewFile(uintptr(fd), tunDevicePath)
	d := &linuxTUN{f: f, name: name, mtu: cfg.MTU}

	if err := runIP("addr", "replace", cfg.Address, "dev", name); err != nil {
		_ = d.Close()
		return nil, err
	}
	if cfg.Address6 != "" {
		if err := runIP("-6", "addr", "replace", cfg.Address6, "dev", name); err != nil {
			_ = d.Close()
			return nil, err
		}
	}
	if err := runIP("link", "set", "dev", name, "mtu", strconv.Itoa(cfg.MTU), "up"); err != nil {
		_ = d.Close()
		return nil, err
	}

	if cfg.AutoRoute {
		markStr := fmt.Sprintf("0x%x", cfg.FWMark)
		tableStr := strconv.Itoa(cfg.RouteTable)

		// Route all unmarked non-local traffic through the TUN policy table.
		if err := runIP("route", "replace", "default", "dev", name, "table", tableStr); err != nil {
			_ = d.Close()
			return nil, err
		}
		d.cleanup = append(d.cleanup, func() {
			_ = runIP("route", "del", "default", "dev", name, "table", tableStr)
		})

		// Keep loopback and explicitly excluded CIDRs + proxy server IPs on main table.
		bypassPrefixes := []string{"127.0.0.0/8"}
		bypassPrefixes = append(bypassPrefixes, cfg.ExcludedCIDRs...)
		for _, sip := range cfg.ServerIPs {
			sip = sip.Unmap()
			if !sip.IsValid() {
				continue
			}
			if sip.Is4() {
				bypassPrefixes = append(bypassPrefixes, sip.String()+"/32")
			} else {
				bypassPrefixes = append(bypassPrefixes, sip.String()+"/128")
			}
		}
		for _, raw := range bypassPrefixes {
			pfx, perr := netip.ParsePrefix(strings.TrimSpace(raw))
			if perr != nil {
				continue
			}
			if pfx.Addr().Is4() {
				pStr := pfx.String()
				if runIP("rule", "add", "to", pStr, "lookup", "main", "pref", "8900") == nil {
					d.cleanup = append(d.cleanup, func() {
						_ = runIP("rule", "del", "to", pStr, "lookup", "main", "pref", "8900")
					})
				}
			}
		}

		// Suppress-prefixlen 0 keeps specific LAN/connected routes in main unless strict_route is true.
		if !cfg.StrictRoute {
			if runIP("rule", "add", "lookup", "main", "suppress_prefixlength", "0", "pref", "8950") == nil {
				d.cleanup = append(d.cleanup, func() {
					_ = runIP("rule", "del", "lookup", "main", "suppress_prefixlength", "0", "pref", "8950")
				})
			}
		}
		if err := runIP("rule", "add", "not", "fwmark", markStr, "lookup", tableStr, "pref", "9000"); err != nil {
			_ = d.Close()
			return nil, err
		}
		d.cleanup = append(d.cleanup, func() {
			_ = runIP("rule", "del", "not", "fwmark", markStr, "lookup", tableStr, "pref", "9000")
		})

		if cfg.Address6 != "" {
			if runIP("-6", "route", "replace", "default", "dev", name, "table", tableStr) == nil {
				d.cleanup = append(d.cleanup, func() {
					_ = runIP("-6", "route", "del", "default", "dev", name, "table", tableStr)
				})
				if !cfg.StrictRoute {
					if runIP("-6", "rule", "add", "lookup", "main", "suppress_prefixlength", "0", "pref", "8950") == nil {
						d.cleanup = append(d.cleanup, func() {
							_ = runIP("-6", "rule", "del", "lookup", "main", "suppress_prefixlength", "0", "pref", "8950")
						})
					}
				}
				if runIP("-6", "rule", "add", "not", "fwmark", markStr, "lookup", tableStr, "pref", "9000") == nil {
					d.cleanup = append(d.cleanup, func() {
						_ = runIP("-6", "rule", "del", "not", "fwmark", markStr, "lookup", tableStr, "pref", "9000")
					})
				}
			}
		}
	}
	return d, nil
}

func (d *linuxTUN) Name() string                      { return d.name }
func (d *linuxTUN) MTU() int                          { return d.mtu }
func (d *linuxTUN) ReadPacket(buf []byte) (int, error) { return d.f.Read(buf) }
func (d *linuxTUN) WritePacket(pkt []byte) error {
	_, err := d.f.Write(pkt)
	if errors.Is(err, unix.EAGAIN) {
		return nil
	}
	return err
}

func (d *linuxTUN) Close() error {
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
