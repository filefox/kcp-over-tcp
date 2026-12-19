//go:build windows

package rawlink

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

var (
	modIphlpapi = syscall.NewLazyDLL("iphlpapi.dll")
	procSendARP = modIphlpapi.NewProc("SendARP")
)

func sendARP(dstIP, srcIP [4]byte) ([6]byte, error) {
	var mac [6]byte
	// SendARP expects IPv4 in network byte order (little-endian uint32 representing network bytes).
	dst := binary.LittleEndian.Uint32(dstIP[:])
	src := binary.LittleEndian.Uint32(srcIP[:])
	macLen := uint32(len(mac))
	r1, _, _ := procSendARP.Call(
		uintptr(dst),
		uintptr(src),
		uintptr(unsafe.Pointer(&mac[0])),
		uintptr(unsafe.Pointer(&macLen)),
	)
	if r1 != 0 || macLen != 6 {
		return mac, fmt.Errorf("SendARP(%s) failed with code %d", netip.AddrFrom4(dstIP), r1)
	}
	return mac, nil
}

func discoverWindowsRoutes() ([]winDefaultRoute, error) {
	out, err := exec.Command("route", "print", "-4", "0.0.0.0").CombinedOutput()
	if err != nil {
		return nil, err
	}
	routes := parseWindowsDefaultRoutes(string(out))
	if len(routes) == 0 {
		return nil, errors.New("default physical IPv4 gateway not found in route print")
	}
	return routes, nil
}

func discoverWindowsRoutesV6() ([]winDefaultRouteV6, error) {
	out, err := exec.Command("route", "print", "-6", "::/0").CombinedOutput()
	if err != nil {
		return nil, err
	}
	routes := parseWindowsDefaultRoutesV6(string(out))
	if len(routes) == 0 {
		return nil, errors.New("default IPv6 gateway not found in route print -6")
	}
	return routes, nil
}

func lookupWindowsNDP(ip netip.Addr, ifIndex int) ([6]byte, bool) {
	if ifIndex > 0 {
		out, err := exec.Command("netsh", "interface", "ipv6", "show", "neighbors", "interface="+strconv.Itoa(ifIndex)).CombinedOutput()
		if err == nil {
			if mac, ok := parseWindowsIPv6Neighbors(string(out), ip); ok {
				return mac, true
			}
		}
	}
	out, err := exec.Command("netsh", "interface", "ipv6", "show", "neighbors").CombinedOutput()
	if err != nil {
		return [6]byte{}, false
	}
	return parseWindowsIPv6Neighbors(string(out), ip)
}

func warmWindowsNDP(ip netip.Addr, ifIndex int, ifName string) {
	dialIP := ip.Unmap()
	if dialIP.IsLinkLocalUnicast() {
		if ifIndex > 0 {
			dialIP = dialIP.WithZone(strconv.Itoa(ifIndex))
		} else if ifName != "" {
			dialIP = dialIP.WithZone(ifName)
		}
	}
	conn, err := net.DialTimeout("udp6", net.JoinHostPort(dialIP.String(), "9"), 200*time.Millisecond)
	if err == nil {
		_, _ = conn.Write([]byte{0})
		_ = conn.Close()
	}
}

func findPhysicalInterfaceByIP(ifaces []net.Interface, ip netip.Addr) *net.Interface {
	for i := range ifaces {
		if ifaces[i].Flags&net.FlagUp == 0 || ifaces[i].Flags&net.FlagLoopback != 0 {
			continue
		}
		if len(ifaces[i].HardwareAddr) != 6 {
			continue
		}
		if isVirtualAdapterName(ifaces[i].Name) {
			continue
		}
		if interfaceHasIP(&ifaces[i], ip) {
			return &ifaces[i]
		}
	}
	return nil
}

func findPhysicalInterfaceByIndex(ifaces []net.Interface, idx int) *net.Interface {
	for i := range ifaces {
		if ifaces[i].Index != idx {
			continue
		}
		if ifaces[i].Flags&net.FlagUp == 0 || ifaces[i].Flags&net.FlagLoopback != 0 {
			continue
		}
		if len(ifaces[i].HardwareAddr) != 6 || isVirtualAdapterName(ifaces[i].Name) {
			continue
		}
		return &ifaces[i]
	}
	return nil
}

func DiscoverNetEnv(targetIP netip.Addr, ifaceOverride, localIPOverride, gatewayMACOverride string) (*NetEnv, error) {
	env := &NetEnv{}
	ifaces, _ := net.Interfaces()

	var localIPOverrideVal netip.Addr
	hasLocalIPOverride := false
	if localIPOverride != "" {
		ip, err := parseOverrideIP(localIPOverride)
		if err != nil {
			return nil, err
		}
		localIPOverrideVal = ip
		hasLocalIPOverride = true
	}

	if targetIP.IsValid() {
		targetIP = targetIP.Unmap()
	}
	isV6 := (targetIP.IsValid() && targetIP.Is6()) || (hasLocalIPOverride && localIPOverrideVal.Is6())
	needGateway := targetIP.IsValid() && !targetIP.IsUnspecified()

	if isV6 {
		return discoverNetEnvWindowsV6(env, ifaces, targetIP, needGateway, ifaceOverride, localIPOverrideVal, hasLocalIPOverride, gatewayMACOverride)
	}
	return discoverNetEnvWindowsV4(env, ifaces, targetIP, needGateway, ifaceOverride, localIPOverrideVal, hasLocalIPOverride, gatewayMACOverride)
}

func discoverNetEnvWindowsV4(env *NetEnv, ifaces []net.Interface, targetIP netip.Addr, needGateway bool, ifaceOverride string, localIPOverrideVal netip.Addr, hasLocalIPOverride bool, gatewayMACOverride string) (*NetEnv, error) {
	var localIP [4]byte
	var discoveredGW [4]byte

	if hasLocalIPOverride && !localIPOverrideVal.IsUnspecified() {
		localIP = localIPOverrideVal.As4()
	} else {
		// Prefer parsing physical default routes first so Clash/Mihomo TUN mode
		// (which installs a virtual Wintun default route) cannot hijack local IP discovery.
		if routes, err := discoverWindowsRoutes(); err == nil {
			for _, r := range routes {
				if findPhysicalInterfaceByIP(ifaces, netip.AddrFrom4(r.LocalIP)) != nil {
					localIP = r.LocalIP
					discoveredGW = r.Gateway
					break
				}
			}
			if localIP == ([4]byte{}) {
				localIP = routes[0].LocalIP
				discoveredGW = routes[0].Gateway
			}
		}
		if localIP == ([4]byte{}) {
			probeTarget := [4]byte{8, 8, 8, 8}
			if needGateway {
				probeTarget = targetIP.As4()
			}
			conn, err := net.Dial("udp4", fmt.Sprintf("%s:9", netip.AddrFrom4(probeTarget)))
			if err != nil {
				return nil, fmt.Errorf("discover local IP: %w", err)
			}
			ua := conn.LocalAddr().(*net.UDPAddr)
			_ = conn.Close()
			copy(localIP[:], ua.IP.To4())
		}
	}
	env.LocalIP = netip.AddrFrom4(localIP)

	var iface *net.Interface
	if ifaceOverride != "" {
		var err error
		iface, err = net.InterfaceByName(ifaceOverride)
		if err != nil {
			// On Windows users may pass an Npcap device path (\Device\NPF_{GUID}).
			env.InterfaceName = ifaceOverride
		}
	}
	if iface == nil {
		iface = findPhysicalInterfaceByIP(ifaces, env.LocalIP)
	}
	if iface == nil {
		for i := range ifaces {
			if interfaceHasIP(&ifaces[i], env.LocalIP) {
				iface = &ifaces[i]
				break
			}
		}
	}
	if iface != nil {
		if env.InterfaceName == "" {
			env.InterfaceName = iface.Name
		}
		if len(iface.HardwareAddr) == 6 {
			copy(env.LocalMAC[:], iface.HardwareAddr)
		}
	}
	// Resolve the Npcap device path (\Device\NPF_{GUID}) automatically when possible.
	if !strings.HasPrefix(strings.ToUpper(env.InterfaceName), `\DEVICE\NPF_`) {
		if npcapDev, err := resolveWindowsPcapDeviceByIP(env.LocalIP); err == nil {
			env.InterfaceName = npcapDev
		}
	}
	if env.InterfaceName == "" {
		return nil, errors.New("unable to resolve Windows interface; specify interface in config")
	}

	if gatewayMACOverride != "" {
		mac, err := parseOverrideMAC(gatewayMACOverride)
		if err != nil {
			return nil, err
		}
		env.GatewayMAC = mac
		return env, nil
	}

	if needGateway {
		t4 := targetIP.As4()
		// Try direct ARP first (same subnet), otherwise resolve physical default gateway MAC.
		if mac, err := sendARP(t4, localIP); err == nil {
			env.GatewayIP = targetIP
			env.GatewayMAC = mac
			return env, nil
		}
		gw := discoveredGW
		if gw == ([4]byte{}) {
			routes, err := discoverWindowsRoutes()
			if err != nil {
				return nil, fmt.Errorf("gateway discovery failed: %w", err)
			}
			for _, r := range routes {
				if r.LocalIP == localIP {
					gw = r.Gateway
					break
				}
			}
			if gw == ([4]byte{}) {
				gw = routes[0].Gateway
			}
		}
		mac, err := sendARP(gw, localIP)
		if err != nil {
			return nil, fmt.Errorf("gateway ARP failed for %s: %w", netip.AddrFrom4(gw), err)
		}
		env.GatewayIP = netip.AddrFrom4(gw)
		env.GatewayMAC = mac
	}
	return env, nil
}

func discoverNetEnvWindowsV6(env *NetEnv, ifaces []net.Interface, targetIP netip.Addr, needGateway bool, ifaceOverride string, localIPOverrideVal netip.Addr, hasLocalIPOverride bool, gatewayMACOverride string) (*NetEnv, error) {
	var iface *net.Interface
	var discoveredGW netip.Addr

	if routes, err := discoverWindowsRoutesV6(); err == nil {
		for _, r := range routes {
			if cand := findPhysicalInterfaceByIndex(ifaces, r.IfIndex); cand != nil {
				iface = cand
				discoveredGW = r.Gateway
				break
			}
		}
		if iface == nil && len(routes) > 0 {
			if cand, err := net.InterfaceByIndex(routes[0].IfIndex); err == nil {
				iface = cand
				discoveredGW = routes[0].Gateway
			}
		}
	}

	if ifaceOverride != "" {
		if cand, err := net.InterfaceByName(ifaceOverride); err == nil {
			iface = cand
		} else {
			env.InterfaceName = ifaceOverride
		}
	}

	if hasLocalIPOverride && !localIPOverrideVal.IsUnspecified() {
		env.LocalIP = localIPOverrideVal
		if iface == nil {
			iface = findPhysicalInterfaceByIP(ifaces, env.LocalIP)
		}
	} else {
		if probed, ok := probeLocalIPv6(targetIP, iface); ok {
			env.LocalIP = probed
		} else if iface != nil {
			ip, err := interfaceIPv6(iface, targetIP.IsLinkLocalUnicast())
			if err != nil {
				return nil, err
			}
			env.LocalIP = ip
		} else if probed, ok := probeLocalIPv6(targetIP, nil); ok {
			env.LocalIP = probed
			iface = findPhysicalInterfaceByIP(ifaces, probed)
		} else {
			return nil, errors.New("could not discover local IPv6 address on Windows; specify local_ip and interface")
		}
	}

	if iface == nil && env.LocalIP.IsValid() {
		for i := range ifaces {
			if interfaceHasIP(&ifaces[i], env.LocalIP) {
				iface = &ifaces[i]
				break
			}
		}
	}
	if iface != nil {
		if env.InterfaceName == "" {
			env.InterfaceName = iface.Name
		}
		if len(iface.HardwareAddr) == 6 {
			copy(env.LocalMAC[:], iface.HardwareAddr)
		}
	}
	if !strings.HasPrefix(strings.ToUpper(env.InterfaceName), `\DEVICE\NPF_`) && env.LocalIP.IsValid() {
		if npcapDev, err := resolveWindowsPcapDeviceByIP(env.LocalIP); err == nil {
			env.InterfaceName = npcapDev
		}
	}
	if env.InterfaceName == "" {
		return nil, errors.New("unable to resolve Windows interface; specify interface in config")
	}

	if gatewayMACOverride != "" {
		mac, err := parseOverrideMAC(gatewayMACOverride)
		if err != nil {
			return nil, err
		}
		env.GatewayMAC = mac
		return env, nil
	}

	if needGateway {
		gw := discoveredGW
		if !gw.IsValid() || gw.IsUnspecified() {
			gw = targetIP
		}
		env.GatewayIP = gw
		ifIdx := 0
		ifName := ""
		if iface != nil {
			ifIdx = iface.Index
			ifName = iface.Name
		}
		if mac, ok := lookupWindowsNDP(gw, ifIdx); ok {
			env.GatewayMAC = mac
			return env, nil
		}
		warmWindowsNDP(gw, ifIdx, ifName)
		for i := 0; i < 6; i++ {
			time.Sleep(100 * time.Millisecond)
			if mac, ok := lookupWindowsNDP(gw, ifIdx); ok {
				env.GatewayMAC = mac
				return env, nil
			}
		}
		return nil, fmt.Errorf("could not resolve IPv6 NDP MAC for next-hop %s; set gateway_mac manually", gw)
	}
	return env, nil
}
