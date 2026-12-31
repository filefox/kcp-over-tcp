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
	"sync"
	"syscall"
	"time"
	"unsafe"
)

var (
	modIphlpapi = syscall.NewLazyDLL("iphlpapi.dll")
	procSendARP = modIphlpapi.NewProc("SendARP")

	winNetEnvCacheMu sync.Mutex
	winRoutesV4Cache []winDefaultRoute
	winRoutesV4At    time.Time
	winPcapDevCache  = map[netip.Addr]winCachedPcapDev{}
	winARPCache      = map[[8]byte]winCachedARP{}
)

type winCachedPcapDev struct {
	dev string
	at  time.Time
}

type winCachedARP struct {
	mac [6]byte
	at  time.Time
}

const winDiscoveryCacheTTL = 5 * time.Second

func hiddenExecOutput(name string, args ...string) ([]byte, error) {
	cmd := exec.Command(name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	return cmd.CombinedOutput()
}

func sendARP(dstIP, srcIP [4]byte) ([6]byte, error) {
	var cacheKey [8]byte
	copy(cacheKey[0:4], dstIP[:])
	copy(cacheKey[4:8], srcIP[:])
	winNetEnvCacheMu.Lock()
	if ent, ok := winARPCache[cacheKey]; ok && time.Since(ent.at) < winDiscoveryCacheTTL {
		winNetEnvCacheMu.Unlock()
		return ent.mac, nil
	}
	winNetEnvCacheMu.Unlock()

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
	winNetEnvCacheMu.Lock()
	winARPCache[cacheKey] = winCachedARP{mac: mac, at: time.Now()}
	winNetEnvCacheMu.Unlock()
	return mac, nil
}

func discoverWindowsRoutes() ([]winDefaultRoute, error) {
	winNetEnvCacheMu.Lock()
	if len(winRoutesV4Cache) > 0 && time.Since(winRoutesV4At) < winDiscoveryCacheTTL {
		cached := append([]winDefaultRoute(nil), winRoutesV4Cache...)
		winNetEnvCacheMu.Unlock()
		return cached, nil
	}
	winNetEnvCacheMu.Unlock()

	out, err := hiddenExecOutput("route", "print", "-4", "0.0.0.0")
	if err != nil {
		return nil, err
	}
	routes := parseWindowsDefaultRoutes(string(out))
	if len(routes) == 0 {
		return nil, errors.New("default physical IPv4 gateway not found in route print")
	}
	winNetEnvCacheMu.Lock()
	winRoutesV4Cache = append([]winDefaultRoute(nil), routes...)
	winRoutesV4At = time.Now()
	winNetEnvCacheMu.Unlock()
	return routes, nil
}

func discoverWindowsRoutesV6() ([]winDefaultRouteV6, error) {
	out, err := hiddenExecOutput("route", "print", "-6", "::/0")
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
		out, err := hiddenExecOutput("netsh", "interface", "ipv6", "show", "neighbors", "interface="+strconv.Itoa(ifIndex))
		if err == nil {
			if mac, ok := parseWindowsIPv6Neighbors(string(out), ip); ok {
				return mac, true
			}
		}
	}
	out, err := hiddenExecOutput("netsh", "interface", "ipv6", "show", "neighbors")
	if err != nil {
		return [6]byte{}, false
	}
	return parseWindowsIPv6Neighbors(string(out), ip)
}

// isOnLinkIPv4 reports whether target falls within any IPv4 subnet configured on iface.
// Avoiding SendARP on off-subnet public IPs eliminates ~3s per-endpoint Windows ARP timeouts.
func isOnLinkIPv4(iface *net.Interface, target netip.Addr) bool {
	if iface == nil || !target.IsValid() || !target.Is4() {
		return false
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return false
	}
	t4 := target.As4()
	tip := net.IP(t4[:])
	for _, a := range addrs {
		ipNet, ok := a.(*net.IPNet)
		if !ok || ipNet.IP == nil || ipNet.IP.To4() == nil {
			continue
		}
		ones, bits := ipNet.Mask.Size()
		if bits != 32 || ones == 0 {
			continue
		}
		if ipNet.Contains(tip) {
			return true
		}
	}
	return false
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

// DiscoverNetEnv resolves local interface, IPv4/IPv6 & MAC, and next-hop gateway MAC
// on Windows, honoring manual overrides and resolving Npcap device paths automatically.
func DiscoverNetEnv(targetIP netip.Addr, ifaceOverride, localIPOverride, gatewayMACOverride string) (*NetEnv, error) {
	q, err := parseNetEnvQuery(targetIP, localIPOverride)
	if err != nil {
		return nil, err
	}
	env := &NetEnv{}
	ifaces, _ := net.Interfaces()
	if q.isV6 {
		return discoverNetEnvWindowsV6(env, ifaces, q, ifaceOverride, gatewayMACOverride)
	}
	return discoverNetEnvWindowsV4(env, ifaces, q, ifaceOverride, gatewayMACOverride)
}

func bindWindowsInterfaceAndNpcap(env *NetEnv, ifaces []net.Interface, iface *net.Interface, ifaceOverride string) (*net.Interface, error) {
	if ifaceOverride != "" && iface == nil {
		if cand, err := net.InterfaceByName(ifaceOverride); err == nil {
			iface = cand
		} else {
			// On Windows users may pass an Npcap device path (\Device\NPF_{GUID}).
			env.InterfaceName = ifaceOverride
		}
	}
	if iface == nil && env.LocalIP.IsValid() {
		iface = findPhysicalInterfaceByIP(ifaces, env.LocalIP)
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
		env.OSInterface = iface.Name
		if env.InterfaceName == "" {
			env.InterfaceName = iface.Name
		}
		if len(iface.HardwareAddr) == 6 {
			copy(env.LocalMAC[:], iface.HardwareAddr)
		}
	}
	if !strings.HasPrefix(strings.ToUpper(env.InterfaceName), `\DEVICE\NPF_`) && env.LocalIP.IsValid() {
		winNetEnvCacheMu.Lock()
		ent, ok := winPcapDevCache[env.LocalIP]
		winNetEnvCacheMu.Unlock()
		if ok && time.Since(ent.at) < winDiscoveryCacheTTL && ent.dev != "" {
			env.InterfaceName = ent.dev
		} else if npcapDev, err := resolveWindowsPcapDeviceByIP(env.LocalIP); err == nil {
			env.InterfaceName = npcapDev
			winNetEnvCacheMu.Lock()
			winPcapDevCache[env.LocalIP] = winCachedPcapDev{dev: npcapDev, at: time.Now()}
			winNetEnvCacheMu.Unlock()
		}
	}
	if env.InterfaceName == "" {
		return nil, errors.New("unable to resolve Windows interface; specify interface in config")
	}
	return iface, nil
}

func discoverLocalIPv4Windows(ifaces []net.Interface, q netEnvQuery) (localIP, discoveredGW [4]byte, err error) {
	if q.hasLocalIP && !q.localIP.IsUnspecified() {
		return q.localIP.As4(), discoveredGW, nil
	}
	// Prefer parsing physical default routes first so Clash/Mihomo TUN mode
	// (which installs a virtual Wintun default route) cannot hijack local IP discovery.
	if routes, rErr := discoverWindowsRoutes(); rErr == nil {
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
		if q.needGateway {
			probeTarget = q.targetIP.As4()
		}
		conn, dErr := net.Dial("udp4", fmt.Sprintf("%s:9", netip.AddrFrom4(probeTarget)))
		if dErr != nil {
			return localIP, discoveredGW, fmt.Errorf("discover local IP: %w", dErr)
		}
		ua := conn.LocalAddr().(*net.UDPAddr)
		_ = conn.Close()
		copy(localIP[:], ua.IP.To4())
	}
	return localIP, discoveredGW, nil
}

func discoverNetEnvWindowsV4(env *NetEnv, ifaces []net.Interface, q netEnvQuery, ifaceOverride, gatewayMACOverride string) (*NetEnv, error) {
	localIP, discoveredGW, err := discoverLocalIPv4Windows(ifaces, q)
	if err != nil {
		return nil, err
	}
	env.LocalIP = netip.AddrFrom4(localIP)
	iface, err := bindWindowsInterfaceAndNpcap(env, ifaces, nil, ifaceOverride)
	if err != nil {
		return nil, err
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

	// Only ARP the target IP directly when it is on-link in the interface's local
	// subnet; calling SendARP on off-subnet public VPS IPs blocks for ~3s per host.
	t4 := q.targetIP.As4()
	if isOnLinkIPv4(iface, q.targetIP) {
		if mac, err := sendARP(t4, localIP); err == nil {
			env.GatewayIP = q.targetIP
			env.GatewayMAC = mac
			return env, nil
		}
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
	return env, nil
}

func discoverNetEnvWindowsV6(env *NetEnv, ifaces []net.Interface, q netEnvQuery, ifaceOverride, gatewayMACOverride string) (*NetEnv, error) {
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

	if q.hasLocalIP && !q.localIP.IsUnspecified() {
		env.LocalIP = q.localIP
	} else if probed, ok := probeLocalIPv6(q.targetIP, iface); ok {
		env.LocalIP = probed
	} else if iface != nil {
		ip, err := interfaceIPv6(iface, q.targetIP.IsLinkLocalUnicast())
		if err != nil {
			return nil, err
		}
		env.LocalIP = ip
	} else if probed, ok := probeLocalIPv6(q.targetIP, nil); ok {
		env.LocalIP = probed
		iface = findPhysicalInterfaceByIP(ifaces, probed)
	} else {
		return nil, errors.New("could not discover local IPv6 address on Windows; specify local_ip and interface")
	}

	var err error
	iface, err = bindWindowsInterfaceAndNpcap(env, ifaces, iface, "")
	if err != nil {
		return nil, err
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

	gw := discoveredGW
	if !gw.IsValid() || gw.IsUnspecified() {
		gw = q.targetIP
	}
	env.GatewayIP = gw
	ifIdx, ifName := 0, ""
	if iface != nil {
		ifIdx, ifName = iface.Index, iface.Name
	}
	mac, ok, _ := pollNeighborMAC(6, 100*time.Millisecond,
		func() { warmWindowsNDP(gw, ifIdx, ifName) },
		func() ([6]byte, bool, error) {
			m, found := lookupWindowsNDP(gw, ifIdx)
			return m, found, nil
		},
	)
	if !ok {
		return nil, fmt.Errorf("could not resolve IPv6 NDP MAC for next-hop %s; set gateway_mac manually", gw)
	}
	env.GatewayMAC = mac
	return env, nil
}
