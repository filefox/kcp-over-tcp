//go:build windows

package rawlink

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"strings"
	"syscall"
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
		return mac, fmt.Errorf("SendARP(%s) failed with code %d", formatIPv4(dstIP), r1)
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

func findPhysicalInterfaceByIP(ifaces []net.Interface, ip [4]byte) *net.Interface {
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
		if ifIP, err := interfaceIPv4(&ifaces[i]); err == nil && ifIP == ip {
			return &ifaces[i]
		}
	}
	return nil
}

func DiscoverNetEnv(targetIP [4]byte, ifaceOverride, localIPOverride, gatewayMACOverride string) (*NetEnv, error) {
	env := &NetEnv{}
	ifaces, _ := net.Interfaces()

	var localIP [4]byte
	var discoveredGW [4]byte

	if localIPOverride != "" {
		ip, err := parseOverrideIPv4(localIPOverride)
		if err != nil {
			return nil, err
		}
		localIP = ip
	} else {
		// Prefer parsing physical default routes first so Clash/Mihomo TUN mode
		// (which installs a virtual Wintun default route) cannot hijack local IP discovery.
		if routes, err := discoverWindowsRoutes(); err == nil {
			for _, r := range routes {
				if findPhysicalInterfaceByIP(ifaces, r.LocalIP) != nil {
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
			probeTarget := targetIP
			if probeTarget == ([4]byte{}) {
				probeTarget = [4]byte{8, 8, 8, 8}
			}
			conn, err := net.Dial("udp4", fmt.Sprintf("%s:9", formatIPv4(probeTarget)))
			if err != nil {
				return nil, fmt.Errorf("discover local IP: %w", err)
			}
			ua := conn.LocalAddr().(*net.UDPAddr)
			_ = conn.Close()
			copy(localIP[:], ua.IP.To4())
		}
	}
	env.LocalIP = localIP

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
		iface = findPhysicalInterfaceByIP(ifaces, localIP)
	}
	if iface == nil {
		for i := range ifaces {
			if ip, err := interfaceIPv4(&ifaces[i]); err == nil && ip == localIP {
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
		if npcapDev, err := resolveWindowsPcapDeviceByIP(localIP); err == nil {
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

	if targetIP != ([4]byte{}) {
		// Try direct ARP first (same subnet), otherwise resolve physical default gateway MAC.
		if mac, err := sendARP(targetIP, localIP); err == nil {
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
			return nil, fmt.Errorf("gateway ARP failed for %s: %w", formatIPv4(gw), err)
		}
		env.GatewayIP = gw
		env.GatewayMAC = mac
	}
	return env, nil
}
