//go:build darwin

package netbind

import (
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

func bindIfaceDarwin(ifaceName, network, address string, c syscall.RawConn) error {
	if isLoopbackAddress(address) {
		return nil
	}
	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return err
	}
	var sockErr error
	ctrlErr := c.Control(func(fd uintptr) {
		switch network {
		case "tcp4", "udp4":
			sockErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_BOUND_IF, iface.Index)
		case "tcp6", "udp6":
			sockErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF, iface.Index)
		default:
			sockErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_BOUND_IF, iface.Index)
			if sockErr != nil {
				sockErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF, iface.Index)
			}
		}
	})
	if ctrlErr != nil {
		return ctrlErr
	}
	return sockErr
}

func dialerControl(ifaceName string) func(network, address string, c syscall.RawConn) error {
	return func(network, address string, c syscall.RawConn) error {
		return bindIfaceDarwin(ifaceName, network, address, c)
	}
}

func listenControl(ifaceName string) func(network, address string, c syscall.RawConn) error {
	return func(network, address string, c syscall.RawConn) error {
		return bindIfaceDarwin(ifaceName, network, address, c)
	}
}
