// Package sysproxy manages OS-level HTTP/SOCKS system proxy settings with
// snapshot-based restoration on exit.
package sysproxy

import (
	"net"
	"strings"
)

// DefaultBypass lists standard loopback and RFC1918 local destinations bypassed
// when enabling the OS system proxy.
var DefaultBypass = []string{
	"localhost",
	"127.*",
	"10.*",
	"172.16.*",
	"192.168.*",
	"<local>",
}

// Manager tracks enabled system proxy state and restores the previous snapshot on Close.
type Manager struct {
	restoreFn func() error
}

// Enable configures the OS system proxy to point at addr (host:port).
// On headless or unsupported environments it returns a non-nil no-op Manager
// along with a nil error or descriptive warning error depending on platform.
func Enable(addr string, bypass []string) (*Manager, error) {
	host, port, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return &Manager{}, err
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	if len(bypass) == 0 {
		bypass = DefaultBypass
	}
	restore, err := enablePlatform(host, port, bypass)
	if err != nil {
		return &Manager{}, err
	}
	return &Manager{restoreFn: restore}, nil
}

// Restore reverts system proxy settings captured during Enable.
func (m *Manager) Restore() error {
	if m == nil || m.restoreFn == nil {
		return nil
	}
	fn := m.restoreFn
	m.restoreFn = nil
	return fn()
}
