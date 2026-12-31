//go:build darwin && !ios

package rawlink

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"time"
)

const darwinCmdTimeout = 3 * time.Second

func runDarwinCmd(name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), darwinCmdTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	return string(out), err
}

func lookupRouteDarwin(targetIP netip.Addr) (string, netip.Addr, error) {
	targetIP = targetIP.Unmap()
	args := []string{"-n", "get"}
	if targetIP.Is6() {
		args = append(args, "-inet6")
	}
	args = append(args, targetIP.String())
	out, err := runDarwinCmd("/sbin/route", args...)
	if err != nil {
		return "", netip.Addr{}, fmt.Errorf("route -n get %s: %v: %s", targetIP, err, out)
	}
	iface, gw, hasGW, err := parseDarwinRouteGet(out)
	if err != nil {
		return "", netip.Addr{}, fmt.Errorf("route -n get %s: %w", targetIP, err)
	}
	if hasGW {
		return iface, gw, nil
	}
	return iface, targetIP, nil
}

func isEthernetIface(name string) bool {
	ifc, err := net.InterfaceByName(name)
	return err == nil && len(ifc.HardwareAddr) == 6 && ifc.Flags&net.FlagUp != 0
}

// physicalDefaultRouteDarwin finds a default route via a physical Ethernet/Wi-Fi
// interface, used when the kernel route points at utun (Clash TUN / VPN).
// Raw BPF frames bypass the routing table, so egressing en0 directly is fine.
func physicalDefaultRouteDarwin(isV6 bool) (string, netip.Addr, error) {
	family := "inet"
	if isV6 {
		family = "inet6"
	}
	out, err := runDarwinCmd("/usr/sbin/netstat", "-rn", "-f", family)
	if err != nil {
		return "", netip.Addr{}, fmt.Errorf("netstat -rn -f %s: %v", family, err)
	}
	for _, r := range parseDarwinNetstatDefaults(out) {
		if r.gateway.Is6() == isV6 && isEthernetIface(r.iface) {
			return r.iface, r.gateway, nil
		}
	}
	return "", netip.Addr{}, errors.New("no default route via a physical Ethernet/Wi-Fi interface")
}

func lookupNeighborDarwin(ip netip.Addr, ifaceName string) ([6]byte, bool) {
	ip = ip.Unmap()
	if ip.Is6() {
		out, _ := runDarwinCmd("/usr/sbin/ndp", "-an")
		return parseDarwinNDP(out, ip, ifaceName)
	}
	out, _ := runDarwinCmd("/usr/sbin/arp", "-n", ip.String())
	return parseDarwinARP(out, ip, ifaceName)
}

func warmNeighborDarwin(ip netip.Addr, ifaceName string) {
	ip = ip.Unmap()
	if ip.Is6() {
		target := ip.String()
		if ip.IsLinkLocalUnicast() && ifaceName != "" {
			target = ip.WithZone(ifaceName).String()
		}
		if ifaceName != "" {
			_, _ = runDarwinCmd("/sbin/ping6", "-c", "1", "-I", ifaceName, target)
		}
		conn, err := net.DialTimeout("udp6", net.JoinHostPort(target, "9"), 200*time.Millisecond)
		if err == nil {
			_, _ = conn.Write([]byte{0})
			_ = conn.Close()
		}
		return
	}
	// Bind the probe to the physical interface so ARP is triggered even when the
	// default route points at a utun device.
	if ifaceName != "" {
		_, _ = runDarwinCmd("/sbin/ping", "-c", "1", "-t", "1", "-b", ifaceName, ip.String())
	}
	conn, err := net.DialTimeout("udp4", net.JoinHostPort(ip.String(), "9"), 200*time.Millisecond)
	if err == nil {
		_, _ = conn.Write([]byte{0})
		_ = conn.Close()
	}
}

func discoverRouteDarwin(q netEnvQuery, ifaceOverride, gatewayMACOverride string) (routeIface string, nextHop netip.Addr, err error) {
	if !q.needGateway && (ifaceOverride != "" || (q.hasLocalIP && !q.localIP.IsUnspecified())) {
		return "", netip.Addr{}, nil
	}
	probe := q.targetIP
	if !q.needGateway {
		if q.isV6 {
			probe = netip.MustParseAddr("2001:4860:4860::8888")
		} else {
			probe = netip.AddrFrom4([4]byte{8, 8, 8, 8})
		}
	}
	ri, nh, rErr := lookupRouteDarwin(probe)
	if rErr == nil && !isEthernetIface(ri) {
		// utun / VPN / Clash TUN default route: fall back to the physical NIC.
		if pi, pgw, perr := physicalDefaultRouteDarwin(q.isV6); perr == nil {
			ri, nh = pi, pgw
		} else {
			rErr = fmt.Errorf("route to %s uses non-Ethernet interface %q and %v", probe, ri, perr)
		}
	}
	if rErr != nil {
		if q.needGateway && (ifaceOverride == "" || gatewayMACOverride == "") {
			return "", netip.Addr{}, fmt.Errorf("route discovery failed: %w (set interface/gateway_mac manually)", rErr)
		}
		return "", netip.Addr{}, nil
	}
	return ri, nh, nil
}

func selectInterfaceDarwin(q netEnvQuery, ifaceOverride, routeIface string) (*net.Interface, error) {
	switch {
	case ifaceOverride != "":
		iface, err := net.InterfaceByName(ifaceOverride)
		if err != nil {
			return nil, fmt.Errorf("interface %q: %w", ifaceOverride, err)
		}
		return iface, nil
	case q.hasLocalIP && !q.localIP.IsUnspecified():
		iface, err := findInterfaceByIP(q.localIP)
		if err != nil && routeIface != "" {
			iface, err = net.InterfaceByName(routeIface)
		}
		return iface, err
	case routeIface != "":
		iface, err := net.InterfaceByName(routeIface)
		if err != nil {
			return nil, fmt.Errorf("interface %q: %w", routeIface, err)
		}
		return iface, nil
	default:
		return nil, errors.New("could not determine network interface; specify interface in config (e.g. en0)")
	}
}

func resolveLocalIPDarwin(q netEnvQuery, iface *net.Interface) (netip.Addr, error) {
	if q.hasLocalIP && !q.localIP.IsUnspecified() {
		return q.localIP, nil
	}
	if q.isV6 {
		if probed, ok := probeLocalIPv6(q.targetIP, iface); ok {
			return probed, nil
		}
		return interfaceIPv6(iface, q.targetIP.IsLinkLocalUnicast())
	}
	return interfaceIPv4(iface)
}

// DiscoverNetEnv resolves local interface, IPv4/IPv6 & MAC and next-hop gateway MAC on
// macOS (DEMO), honoring manual overrides from the config.
func DiscoverNetEnv(targetIP netip.Addr, ifaceOverride, localIPOverride, gatewayMACOverride string) (*NetEnv, error) {
	q, err := parseNetEnvQuery(targetIP, localIPOverride)
	if err != nil {
		return nil, err
	}
	routeIface, nextHop, err := discoverRouteDarwin(q, ifaceOverride, gatewayMACOverride)
	if err != nil {
		return nil, err
	}
	iface, err := selectInterfaceDarwin(q, ifaceOverride, routeIface)
	if err != nil {
		return nil, err
	}
	localIP, err := resolveLocalIPDarwin(q, iface)
	if err != nil {
		return nil, err
	}

	env := &NetEnv{
		InterfaceName: iface.Name,
		LocalIP:       localIP,
	}
	if q.needGateway {
		env.GatewayIP = nextHop
	}
	if len(iface.HardwareAddr) == 6 {
		copy(env.LocalMAC[:], iface.HardwareAddr)
	}
	if gatewayMACOverride != "" {
		mac, err := parseOverrideMAC(gatewayMACOverride)
		if err != nil {
			return nil, err
		}
		env.GatewayMAC = mac
		return env, nil
	}
	if !q.needGateway {
		return env, nil
	}
	if !env.GatewayIP.IsValid() || env.GatewayIP.IsUnspecified() {
		env.GatewayIP = q.targetIP
	}
	mac, ok, _ := pollNeighborMAC(10, 100*time.Millisecond,
		func() { warmNeighborDarwin(env.GatewayIP, env.InterfaceName) },
		func() ([6]byte, bool, error) {
			m, found := lookupNeighborDarwin(env.GatewayIP, env.InterfaceName)
			return m, found, nil
		},
	)
	if !ok {
		return nil, fmt.Errorf("could not resolve MAC for next hop %s on %s; set gateway_mac manually", env.GatewayIP, env.InterfaceName)
	}
	env.GatewayMAC = mac
	return env, nil
}
