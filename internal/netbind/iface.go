package netbind

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

const ifaceAddrCacheTTL = 5 * time.Second

var (
	cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

	addrCacheMu sync.Mutex
	addrCache   = make(map[string]cachedIfaceAddrs)
)

type cachedIfaceAddrs struct {
	ip4       netip.Addr
	ip6       netip.Addr
	hasV4     bool
	hasV6     bool
	expiresAt time.Time
}

// ValidateInterface verifies that name (if non-empty) refers to an existing,
// UP network interface (supporting both Ethernet NICs and L3 TUN/WireGuard devices).
func ValidateInterface(name string) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil
	}
	if strings.ContainsRune(name, 0) {
		return fmt.Errorf("invalid interface name %q: contains NUL byte", name)
	}
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return fmt.Errorf("outbound_interface %q: %w", name, err)
	}
	if iface.Flags&net.FlagUp == 0 {
		return fmt.Errorf("outbound_interface %q is down", name)
	}
	return nil
}

// InvalidateInterfaceCache removes cached addresses for name (or all entries if empty).
func InvalidateInterfaceCache(name string) {
	addrCacheMu.Lock()
	if name == "" {
		addrCache = make(map[string]cachedIfaceAddrs)
	} else {
		delete(addrCache, name)
	}
	addrCacheMu.Unlock()
}

func lookupInterfaceAddrs(name string) (ip4, ip6 netip.Addr, hasV4, hasV6 bool, err error) {
	now := time.Now()
	addrCacheMu.Lock()
	if ent, ok := addrCache[name]; ok && now.Before(ent.expiresAt) {
		addrCacheMu.Unlock()
		return ent.ip4, ent.ip6, ent.hasV4, ent.hasV6, nil
	}
	addrCacheMu.Unlock()

	iface, err := net.InterfaceByName(name)
	if err != nil {
		return netip.Addr{}, netip.Addr{}, false, false, err
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return netip.Addr{}, netip.Addr{}, false, false, err
	}

	var ulaV6 netip.Addr
	for _, a := range addrs {
		var ip netip.Addr
		switch v := a.(type) {
		case *net.IPNet:
			if parsed, ok := netip.AddrFromSlice(v.IP); ok {
				ip = parsed.Unmap()
			}
		case *net.IPAddr:
			if parsed, ok := netip.AddrFromSlice(v.IP); ok {
				ip = parsed.Unmap()
			}
		}
		if !ip.IsValid() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
			continue
		}
		if ip.Is4() && !hasV4 {
			ip4 = ip
			hasV4 = true
		} else if ip.Is6() {
			if ip.IsGlobalUnicast() && !ip.IsPrivate() && !hasV6 {
				ip6 = ip
				hasV6 = true
			} else if ip.IsPrivate() && !ulaV6.IsValid() {
				ulaV6 = ip
			}
		}
	}
	if !hasV6 && ulaV6.IsValid() {
		ip6 = ulaV6
		hasV6 = true
	}

	addrCacheMu.Lock()
	addrCache[name] = cachedIfaceAddrs{
		ip4:       ip4,
		ip6:       ip6,
		hasV4:     hasV4,
		hasV6:     hasV6,
		expiresAt: now.Add(ifaceAddrCacheTTL),
	}
	addrCacheMu.Unlock()
	return ip4, ip6, hasV4, hasV6, nil
}

func parseAddressIP(address string) (netip.Addr, bool) {
	host := strings.TrimSpace(address)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, false
	}
	return ip.Unmap(), true
}

func isLoopbackAddress(address string) bool {
	ip, ok := parseAddressIP(address)
	return ok && ip.IsLoopback()
}

func isLocalOrPrivateDNS(address string) bool {
	ip, ok := parseAddressIP(address)
	if !ok {
		return false
	}
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || cgnatPrefix.Contains(ip)
}

// NewResolver returns a DNS resolver bound to ifaceName for public DNS servers while
// leaving loopback, RFC1918, link-local, and VPC CGNAT (100.64.0.0/10) DNS unbound.
func NewResolver(ifaceName string) *net.Resolver {
	ifaceName = strings.TrimSpace(ifaceName)
	if ifaceName == "" {
		return net.DefaultResolver
	}
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			d := &net.Dialer{Timeout: 5 * time.Second}
			if !isLocalOrPrivateDNS(address) {
				d.Control = dialerControl(ifaceName)
			}
			return d.DialContext(ctx, network, address)
		},
	}
}

// NewDialer returns a net.Dialer configured with timeout and, when ifaceName is non-empty,
// bound to that egress interface (plus an interface-aware DNS resolver).
func NewDialer(timeout time.Duration, ifaceName string) *net.Dialer {
	ifaceName = strings.TrimSpace(ifaceName)
	if ifaceName == "" {
		return &net.Dialer{Timeout: timeout}
	}
	return &net.Dialer{
		Timeout:  timeout,
		Control:  dialerControl(ifaceName),
		Resolver: NewResolver(ifaceName),
	}
}

// ListenPacket opens a UDP PacketConn bound to ifaceName (if non-empty) and returns
// the matching DNS lookup network family ("ip", "ip4", or "ip6").
func ListenPacket(ctx context.Context, ifaceName string) (net.PacketConn, string, error) {
	ifaceName = strings.TrimSpace(ifaceName)
	if ifaceName == "" {
		conn, err := net.ListenPacket("udp", ":0")
		return conn, "ip", err
	}
	lc := net.ListenConfig{
		Control: listenControl(ifaceName),
	}
	ip4, ip6, hasV4, hasV6, err := lookupInterfaceAddrs(ifaceName)
	if err == nil {
		if hasV4 && !hasV6 {
			conn, lerr := lc.ListenPacket(ctx, "udp4", net.JoinHostPort(ip4.String(), "0"))
			return conn, "ip4", lerr
		}
		if !hasV4 && hasV6 {
			conn, lerr := lc.ListenPacket(ctx, "udp6", net.JoinHostPort(ip6.String(), "0"))
			return conn, "ip6", lerr
		}
	}
	conn, lerr := lc.ListenPacket(ctx, "udp", ":0")
	return conn, "ip", lerr
}

// ResolveUDPAddr resolves target (host:port) using the interface-aware DNS resolver.
func ResolveUDPAddr(ctx context.Context, target, ifaceName, family string) (*net.UDPAddr, error) {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return nil, err
	}
	port, err := net.LookupPort("udp", portStr)
	if err != nil {
		return nil, err
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		return &net.UDPAddr{IP: net.IP(ip.AsSlice()), Port: port, Zone: ip.Zone()}, nil
	}
	if family == "" {
		family = "ip"
	}
	ips, err := NewResolver(ifaceName).LookupIP(ctx, family, host)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, errors.New("no IP address found for UDP target")
	}
	chosen := ips[0]
	if family == "ip" && len(ips) > 1 {
		chosen = getDualStackHealth(ifaceName).preferHealthyIP(ips, time.Now())
	}
	return &net.UDPAddr{IP: chosen, Port: port}, nil
}
