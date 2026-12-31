//go:build !linux && !windows && !(darwin && !ios)

package rawlink

import (
	"fmt"
	"runtime"

	"kot/pkg/transport"
)

// OpenLive returns ErrPrivilegeUnavailable on platforms without a pure-Go raw packet backend (such as iOS).
func OpenLive(_ string, _ FilterSpec) (RawLink, error) {
	return nil, fmt.Errorf("%w: rawlink capture unsupported on %s", transport.ErrPrivilegeUnavailable, runtime.GOOS)
}

// CaptureBackend reports the active raw packet capture/injection backend name.
func CaptureBackend() string {
	return "unsupported"
}
