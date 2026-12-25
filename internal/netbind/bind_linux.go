//go:build linux

package netbind

import (
	"errors"
	"syscall"

	"golang.org/x/sys/unix"
)

func dialerControl(ifaceName string) func(network, address string, c syscall.RawConn) error {
	return func(network, address string, c syscall.RawConn) error {
		if isLoopbackAddress(address) {
			return nil
		}
		dstIP, hasDst := parseAddressIP(address)
		skipSrcBind := hasDst && dstIP.IsLinkLocalUnicast()

		var bindErr error
		ctrlErr := c.Control(func(fd uintptr) {
			if err := unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, ifaceName); err != nil {
				bindErr = err
				return
			}
			if skipSrcBind {
				return
			}
			bindSourceIP(int(fd), network, ifaceName, false)
		})
		if ctrlErr != nil {
			return ctrlErr
		}
		return bindErr
	}
}

func bindSourceIP(fd int, network, ifaceName string, retried bool) {
	ip4, ip6, hasV4, hasV6, err := lookupInterfaceAddrs(ifaceName)
	if err != nil {
		return
	}
	var berr error
	switch network {
	case "tcp4", "udp4":
		if !hasV4 {
			return
		}
		berr = unix.Bind(fd, &unix.SockaddrInet4{Addr: ip4.As4()})
	case "tcp6", "udp6":
		if !hasV6 {
			return
		}
		berr = unix.Bind(fd, &unix.SockaddrInet6{Addr: ip6.As16()})
	default:
		return
	}
	if errors.Is(berr, unix.EADDRNOTAVAIL) && !retried {
		InvalidateInterfaceCache(ifaceName)
		bindSourceIP(fd, network, ifaceName, true)
	}
}

func listenControl(ifaceName string) func(network, address string, c syscall.RawConn) error {
	return func(network, address string, c syscall.RawConn) error {
		var sockErr error
		ctrlErr := c.Control(func(fd uintptr) {
			sockErr = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, ifaceName)
		})
		if ctrlErr != nil {
			return ctrlErr
		}
		return sockErr
	}
}
