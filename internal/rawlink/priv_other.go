//go:build !linux && !windows && !(darwin && !ios)

package rawlink

import "kot/pkg/transport"

// ProbeRawPrivilege always reports privilege unavailable on unsupported platforms.
func ProbeRawPrivilege() error {
	return transport.ErrPrivilegeUnavailable
}

// NeedsHostFirewall returns false on platforms without rawlink support.
func NeedsHostFirewall() bool {
	return false
}
