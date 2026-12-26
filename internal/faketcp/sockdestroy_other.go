//go:build !linux

package faketcp

import "net/netip"

func destroyKernelTCPSocket(_ netip.Addr, _ uint16, _ netip.Addr, _ uint16) error {
	return nil
}
