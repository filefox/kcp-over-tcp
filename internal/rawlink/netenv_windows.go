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

func discoverWindowsGateway(localIP [4]byte) ([4]byte, error) {
	var gw [4]byte
	out, err := exec.Command("route", "print", "-4", "0.0.0.0").CombinedOutput()
	if err != nil {
		return gw, err
	}
	wantLocal := formatIPv4(localIP)
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 5 && fields[0] == "0.0.0.0" && fields[1] == "0.0.0.0" {
			if fields[3] == wantLocal || gw == ([4]byte{}) {
				ip := net.ParseIP(fields[2])
				if ip != nil && ip.To4() != nil {
					copy(gw[:], ip.To4())
					if fields[3] == wantLocal {
						return gw, nil
					}
				}
			}
		}
	}
	if gw == ([4]byte{}) {
		return gw, errors.New("default IPv4 gateway not found in route print")
	}
	return gw, nil
}

func DiscoverNetEnv(targetIP [4]byte, ifaceOverride, localIPOverride, gatewayMACOverride string) (*NetEnv, error) {
	env := &NetEnv{}

	var localIP [4]byte
	if localIPOverride != "" {
		ip, err := parseOverrideIPv4(localIPOverride)
		if err != nil {
			return nil, err
		}
		localIP = ip
	} else {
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
		ifaces, err := net.Interfaces()
		if err == nil {
			for i := range ifaces {
				ip, err := interfaceIPv4(&ifaces[i])
				if err == nil && ip == localIP {
					iface = &ifaces[i]
					break
				}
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
		// Try direct ARP first (same subnet), otherwise resolve default gateway MAC.
		if mac, err := sendARP(targetIP, localIP); err == nil {
			env.GatewayIP = targetIP
			env.GatewayMAC = mac
			return env, nil
		}
		gw, err := discoverWindowsGateway(localIP)
		if err != nil {
			return nil, fmt.Errorf("gateway discovery failed: %w", err)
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
