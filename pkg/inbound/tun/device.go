// Package tun provides a cross-platform TUN virtual NIC with local user-space
// TCP termination, DNS hijack, and zero-HoL UDP forwarding backed by gVisor netstack.
package tun

import (
	"context"
	"net/netip"

	"kot/pkg/routing"
)

// PacketDevice abstracts an OS Layer-3 TUN interface (or an in-memory pipe in tests).
type PacketDevice interface {
	Name() string
	MTU() int
	ReadPacket(buf []byte) (int, error)
	WritePacket(pkt []byte) error
	Close() error
}

// DeviceConfig configures OS TUN interface creation and policy routing.
type DeviceConfig struct {
	Name            string
	Address         string
	Address6        string
	MTU             int
	AutoRoute       bool
	FWMark          uint32
	RouteTable      int
	HijackDNS       bool
	StrictRoute     bool
	ExcludedCIDRs   []string
	ServerIPs       []netip.Addr
	BypassInterface string
	BypassGateway   netip.Addr
}

// StackConfig connects the TUN stack to the unified Dispatcher.
type StackConfig struct {
	Dispatcher *routing.Dispatcher
	DNSServer  string // optional DNS server address inside TUN (default 198.18.0.2)
	Logger     func(format string, args ...any)
}

// Start opens the OS TUN device, configures routes, and starts the packet stack.
func Start(ctx context.Context, devCfg DeviceConfig, stackCfg StackConfig) (*Stack, error) {
	dev, err := OpenDevice(devCfg)
	if err != nil {
		return nil, err
	}
	st, err := NewStackWithDevice(ctx, dev, stackCfg)
	if err != nil {
		_ = dev.Close()
		return nil, err
	}
	return st, nil
}
