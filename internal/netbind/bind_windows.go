//go:build windows

package netbind

import (
	"encoding/binary"
	"net"
	"strings"
	"syscall"
)

const (
	// Ws2ipdef.h: IP_UNICAST_IF = 31 (network byte order), IPV6_UNICAST_IF = 31 (host byte order).
	ipUnicastIF   = 31
	ipv6UnicastIF = 31
)

func indexToBEInt(idx int) int {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], uint32(idx))
	return int(binary.NativeEndian.Uint32(b[:]))
}

func bindIfaceWindows(ifaceName, network, address string, c syscall.RawConn) error {
	if isLoopbackAddress(address) {
		return nil
	}
	if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(ifaceName)), `\DEVICE\NPF_`) {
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
			sockErr = syscall.SetsockoptInt(syscall.Handle(fd), syscall.IPPROTO_IP, ipUnicastIF, indexToBEInt(iface.Index))
		case "tcp6", "udp6":
			sockErr = syscall.SetsockoptInt(syscall.Handle(fd), syscall.IPPROTO_IPV6, ipv6UnicastIF, iface.Index)
		default:
			sockErr = syscall.SetsockoptInt(syscall.Handle(fd), syscall.IPPROTO_IP, ipUnicastIF, indexToBEInt(iface.Index))
			if sockErr != nil {
				sockErr = syscall.SetsockoptInt(syscall.Handle(fd), syscall.IPPROTO_IPV6, ipv6UnicastIF, iface.Index)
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
		return bindIfaceWindows(ifaceName, network, address, c)
	}
}

func listenControl(ifaceName string) func(network, address string, c syscall.RawConn) error {
	return func(network, address string, c syscall.RawConn) error {
		return bindIfaceWindows(ifaceName, network, address, c)
	}
}
