//go:build linux

package rawlink

import (
	"fmt"

	"golang.org/x/sys/unix"

	"kot/pkg/transport"
)

func htons(v uint16) uint16 {
	return (v << 8) | (v >> 8)
}

// ProbeRawPrivilege checks whether this process can open a Linux raw packet
// socket (CAP_NET_RAW / root) without modifying host state.
func ProbeRawPrivilege() error {
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, int(htons(unix.ETH_P_ALL)))
	if err == nil {
		_ = unix.Close(fd)
		return nil
	}
	return fmt.Errorf("%w: AF_PACKET raw socket denied (%v)", transport.ErrPrivilegeUnavailable, err)
}

// NeedsHostFirewall reports whether Linux Fake-TCP requires host RST-suppression rules.
func NeedsHostFirewall() bool {
	return true
}
