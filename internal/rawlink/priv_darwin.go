//go:build darwin && !ios

package rawlink

import (
	"fmt"

	"golang.org/x/sys/unix"

	"kot/pkg/transport"
)

// ProbeRawPrivilege checks whether opening /dev/bpfN is permitted on macOS.
func ProbeRawPrivilege() error {
	fd, err := openBPFDevice()
	if err != nil {
		return fmt.Errorf("%w: %v", transport.ErrPrivilegeUnavailable, err)
	}
	_ = unix.Close(fd)
	return nil
}

// NeedsHostFirewall reports whether macOS Fake-TCP requires pf RST-suppression rules.
func NeedsHostFirewall() bool {
	return true
}
