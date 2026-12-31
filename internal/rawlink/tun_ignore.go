package rawlink

import (
	"strings"
	"sync/atomic"
)

var ignoredTunIface atomic.Value

// SetIgnoredTunInterface registers our own active TUN interface name (e.g. "kot0")
// so DiscoverNetEnv skips it when resolving the physical uplink interface.
func SetIgnoredTunInterface(name string) {
	ignoredTunIface.Store(strings.TrimSpace(name))
}

func isIgnoredTunInterface(name string) bool {
	if name == "" {
		return false
	}
	v, _ := ignoredTunIface.Load().(string)
	return v != "" && strings.EqualFold(v, name)
}
