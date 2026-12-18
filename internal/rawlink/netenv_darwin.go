//go:build darwin

package rawlink

import (
	"context"
	"errors"
	"fmt"
	"net"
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

func lookupRouteDarwin(targetIP [4]byte) (string, [4]byte, error) {
	var nextHop [4]byte
	out, err := runDarwinCmd("/sbin/route", "-n", "get", formatIPv4(targetIP))
	if err != nil {
		return "", nextHop, fmt.Errorf("route -n get %s: %v: %s", formatIPv4(targetIP), err, out)
	}
	iface, gw, hasGW, err := parseDarwinRouteGet(out)
	if err != nil {
		return "", nextHop, fmt.Errorf("route -n get %s: %w", formatIPv4(targetIP), err)
	}
	if hasGW {
		nextHop = gw
	} else {
		nextHop = targetIP
	}
	return iface, nextHop, nil
}

func isEthernetIface(name string) bool {
	ifc, err := net.InterfaceByName(name)
	return err == nil && len(ifc.HardwareAddr) == 6 && ifc.Flags&net.FlagUp != 0
}

// physicalDefaultRouteDarwin finds a default route via a physical Ethernet/Wi-Fi
// interface, used when the kernel route points at utun (Clash TUN / VPN).
// Raw BPF frames bypass the routing table, so egressing en0 directly is fine.
func physicalDefaultRouteDarwin() (string, [4]byte, error) {
	out, err := runDarwinCmd("/usr/sbin/netstat", "-rn", "-f", "inet")
	if err != nil {
		return "", [4]byte{}, fmt.Errorf("netstat -rn: %v", err)
	}
	for _, r := range parseDarwinNetstatDefaults(out) {
		if isEthernetIface(r.iface) {
			return r.iface, r.gateway, nil
		}
	}
	return "", [4]byte{}, errors.New("no default route via a physical Ethernet/Wi-Fi interface")
}

func lookupARPDarwin(ip [4]byte, ifaceName string) ([6]byte, bool) {
	out, _ := runDarwinCmd("/usr/sbin/arp", "-n", formatIPv4(ip))
	return parseDarwinARP(out, ip, ifaceName)
}

func warmARPDarwin(ip [4]byte, ifaceName string) {
	// Bind the probe to the physical interface so ARP is triggered even when the
	// default route points at a utun device.
	if ifaceName != "" {
		_, _ = runDarwinCmd("/sbin/ping", "-c", "1", "-t", "1", "-b", ifaceName, formatIPv4(ip))
	}
	conn, err := net.DialTimeout("udp4", fmt.Sprintf("%s:9", formatIPv4(ip)), 200*time.Millisecond)
	if err == nil {
		_, _ = conn.Write([]byte{0})
		_ = conn.Close()
	}
}

func findInterfaceByIPv4Darwin(want [4]byte) (*net.Interface, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	for i := range ifaces {
		ip, err := interfaceIPv4(&ifaces[i])
		if err == nil && ip == want {
			return &ifaces[i], nil
		}
	}
	return nil, fmt.Errorf("no interface has IPv4 %s", formatIPv4(want))
}

// DiscoverNetEnv resolves local interface, IPv4/MAC and next-hop gateway MAC on
// macOS (DEMO), honoring manual overrides from the config.
func DiscoverNetEnv(targetIP [4]byte, ifaceOverride, localIPOverride, gatewayMACOverride string) (*NetEnv, error) {
	env := &NetEnv{}
	needGateway := targetIP != ([4]byte{})

	var routeIface string
	var nextHop [4]byte
	if needGateway || (ifaceOverride == "" && localIPOverride == "") {
		probe := targetIP
		if !needGateway {
			probe = [4]byte{8, 8, 8, 8}
		}
		ri, nh, err := lookupRouteDarwin(probe)
		if err == nil && !isEthernetIface(ri) {
			// utun / VPN / Clash TUN default route: fall back to the physical NIC.
			if pi, pgw, perr := physicalDefaultRouteDarwin(); perr == nil {
				ri, nh = pi, pgw
			} else {
				err = fmt.Errorf("route to %s uses non-Ethernet interface %q and %v", formatIPv4(probe), ri, perr)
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

	var localIPVal [4]byte
	hasLocalIP := false
	if localIPOverride != "" {
		ip, err := parseOverrideIPv4(localIPOverride)
		if err != nil {
			return nil, err
		}
		localIPVal, hasLocalIP = ip, true
	}

	var iface *net.Interface
	var err error
	switch {
	case ifaceOverride != "":
		iface, err = net.InterfaceByName(ifaceOverride)
		if err != nil {
			return nil, fmt.Errorf("interface %q: %w", ifaceOverride, err)
		}
	case hasLocalIP && localIPVal != ([4]byte{}):
		iface, err = findInterfaceByIPv4Darwin(localIPVal)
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
	if hasLocalIP && localIPVal != ([4]byte{}) {
		env.LocalIP = localIPVal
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
	if env.GatewayIP == ([4]byte{}) {
		env.GatewayIP = targetIP
	}
	if mac, ok := lookupARPDarwin(env.GatewayIP, env.InterfaceName); ok {
		env.GatewayMAC = mac
		return env, nil
	}
	warmARPDarwin(env.GatewayIP, env.InterfaceName)
	for i := 0; i < 10; i++ {
		time.Sleep(100 * time.Millisecond)
		if mac, ok := lookupARPDarwin(env.GatewayIP, env.InterfaceName); ok {
			env.GatewayMAC = mac
			return env, nil
		}
	}
	return nil, fmt.Errorf("could not resolve MAC for next hop %s on %s (arp -n); set gateway_mac manually", formatIPv4(env.GatewayIP), env.InterfaceName)
}
