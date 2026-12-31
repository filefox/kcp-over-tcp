package netbind

import (
	"context"
	"net"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

// BypassConfig configures global loop-prevention socket controls applied to
// outbound tunnel dials, DIRECT egress dials, and direct DNS queries whenever
// autonomous TUN or TProxy capture is active.
type BypassConfig struct {
	FWMark    uint32
	Interface string
	ProtectFD func(uintptr) error
}

var globalBypass atomic.Pointer[BypassConfig]

// SetGlobalBypass updates the process-wide loop-prevention bypass configuration.
func SetGlobalBypass(cfg BypassConfig) {
	cfg.Interface = strings.TrimSpace(cfg.Interface)
	if cfg.FWMark == 0 && cfg.Interface == "" && cfg.ProtectFD == nil {
		globalBypass.Store(nil)
		return
	}
	cp := cfg
	globalBypass.Store(&cp)
}

// GlobalBypass returns the current global bypass configuration (zero value if unset).
func GlobalBypass() BypassConfig {
	p := globalBypass.Load()
	if p == nil {
		return BypassConfig{}
	}
	return *p
}

// BypassDialControl returns a net.Dialer / net.ListenConfig Control hook that
// applies global loop-prevention marks/protect hooks and optional interface binding.
// If extraIface is non-empty, it takes precedence over GlobalBypass().Interface.
func BypassDialControl(extraIface string) func(network, address string, c syscall.RawConn) error {
	extraIface = strings.TrimSpace(extraIface)
	return func(network, address string, c syscall.RawConn) error {
		if isLoopbackAddress(address) {
			return nil
		}
		cfg := GlobalBypass()
		iface := extraIface
		if iface == "" {
			iface = cfg.Interface
		}
		if cfg.FWMark == 0 && iface == "" && cfg.ProtectFD == nil {
			return nil
		}
		return applyBypassControl(cfg, iface, network, address, c)
	}
}

// DialBypassContext dials network/address using the active loop-prevention bypass controls.
func DialBypassContext(ctx context.Context, network, address string, timeout time.Duration) (net.Conn, error) {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	d := &net.Dialer{
		Timeout: timeout,
		Control: BypassDialControl(""),
	}
	return d.DialContext(ctx, network, address)
}

// ListenPacketBypass binds a UDP socket using the active loop-prevention bypass controls.
func ListenPacketBypass(ctx context.Context, network, address string) (net.PacketConn, error) {
	lc := net.ListenConfig{
		Control: BypassDialControl(""),
	}
	return lc.ListenPacket(ctx, network, address)
}
