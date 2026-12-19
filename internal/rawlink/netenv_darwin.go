//go:build darwin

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

func findInterfaceByIPDarwin(want netip.Addr) (*net.Interface, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	for i := range ifaces {
		if interfaceHasIP(&ifaces[i], want) {
			return &ifaces[i], nil
		}
	}
	return nil, fmt.Errorf("no interface has IP %s", want)
}

// DiscoverNetEnv resolves local interface, IPv4/IPv6 & MAC and next-hop gateway MAC on
// macOS (DEMO), honoring manual overrides from the config.
func DiscoverNetEnv(targetIP netip.Addr, ifaceOverride, localIPOverride, gatewayMACOverride string) (*NetEnv, error) {
	env := &NetEnv{}

	var localIPVal netip.Addr
	hasLocalIP := false
	if localIPOverride != "" {
		ip, err := parseOverrideIP(localIPOverride)
		if err != nil {
			return nil, err
		}
		localIPVal, hasLocalIP = ip, true
	}

	if targetIP.IsValid() {
		targetIP = targetIP.Unmap()
	}
	isV6 := (targetIP.IsValid() && targetIP.Is6()) || (hasLocalIP && localIPVal.Is6())
	needGateway := targetIP.IsValid() && !targetIP.IsUnspecified()

	var routeIface string
	var nextHop netip.Addr
	if needGateway || (ifaceOverride == "" && (!hasLocalIP || localIPVal.IsUnspecified())) {
		probe := targetIP
		if !needGateway {
			if isV6 {
				probe = netip.MustParseAddr("2001:4860:4860::8888")
			} else {
				probe = netip.AddrFrom4([4]byte{8, 8, 8, 8})
			}
		}
		ri, nh, err := lookupRouteDarwin(probe)
		if err == nil && !isEthernetIface(ri) {
			// utun / VPN / Clash TUN default route: fall back to the physical NIC.
			if pi, pgw, perr := physicalDefaultRouteDarwin(isV6); perr == nil {
				ri, nh = pi, pgw
			} else {
				err = fmt.Errorf("route to %s uses non-Ethernet interface %q and %v", probe, ri, perr)
			}
		}
		if err != nil {
			if needGateway && (ifaceOverride == "" || gatewayMACOverride == "") {
				return nil, fmt.Errorf("route discovery failed: %w (set interface/gateway_mac manually)", err)
			}
		} else {
			routeIface, nextHop = ri, nh
		}
	}
	if needGateway {
		env.GatewayIP = nextHop
	}

	var iface *net.Interface
	var err error
	switch {
	case ifaceOverride != "":
		iface, err = net.InterfaceByName(ifaceOverride)
		if err != nil {
			return nil, fmt.Errorf("interface %q: %w", ifaceOverride, err)
		}
	case hasLocalIP && !localIPVal.IsUnspecified():
		iface, err = findInterfaceByIPDarwin(localIPVal)
		if err != nil && routeIface != "" {
			iface, err = net.InterfaceByName(routeIface)
		}
		if err != nil {
			return nil, err
		}
	case routeIface != "":
		iface, err = net.InterfaceByName(routeIface)
		if err != nil {
			return nil, fmt.Errorf("interface %q: %w", routeIface, err)
		}
	default:
		return nil, errors.New("could not determine network interface; specify interface in config (e.g. en0)")
	}

	env.InterfaceName = iface.Name
	if len(iface.HardwareAddr) == 6 {
		copy(env.LocalMAC[:], iface.HardwareAddr)
	}
	if hasLocalIP && !localIPVal.IsUnspecified() {
		env.LocalIP = localIPVal
	} else if isV6 {
		if probed, ok := probeLocalIPv6(targetIP, iface); ok {
			env.LocalIP = probed
		} else if ip, err := interfaceIPv6(iface, targetIP.IsLinkLocalUnicast()); err == nil {
			env.LocalIP = ip
		} else {
			return nil, err
		}
	} else {
		ip, err := interfaceIPv4(iface)
		if err != nil {
			return nil, err
		}
		env.LocalIP = ip
	}

	if gatewayMACOverride != "" {
		mac, err := parseOverrideMAC(gatewayMACOverride)
		if err != nil {
			return nil, err
		}
		env.GatewayMAC = mac
		return env, nil
	}
	if !needGateway {
		return env, nil
	}
	if !env.GatewayIP.IsValid() || env.GatewayIP.IsUnspecified() {
		env.GatewayIP = targetIP
	}
	if mac, ok := lookupNeighborDarwin(env.GatewayIP, env.InterfaceName); ok {
		env.GatewayMAC = mac
		return env, nil
	}
	warmNeighborDarwin(env.GatewayIP, env.InterfaceName)
	for i := 0; i < 10; i++ {
		time.Sleep(100 * time.Millisecond)
		if mac, ok := lookupNeighborDarwin(env.GatewayIP, env.InterfaceName); ok {
			env.GatewayMAC = mac
			return env, nil
		}
	}
	return nil, fmt.Errorf("could not resolve MAC for next hop %s on %s; set gateway_mac manually", env.GatewayIP, env.InterfaceName)
}
