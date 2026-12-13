//go:build linux

package rawlink

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"math/bits"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

func parseProcHexIPv4(hexStr string) ([4]byte, error) {
	var out [4]byte
	v, err := strconv.ParseUint(hexStr, 16, 32)
	if err != nil {
		return out, err
	}
	binary.NativeEndian.PutUint32(out[:], uint32(v))
	return out, nil
}

type routeEntry struct {
	iface   string
	dest    uint32
	gateway [4]byte
	mask    uint32
	metric  int
}

func readLinuxRoutes() ([]routeEntry, error) {
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var routes []routeEntry
	sc := bufio.NewScanner(f)
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue
		}
		fields := strings.Fields(sc.Text())
		if len(fields) < 8 {
			continue
		}
		flags, err := strconv.ParseUint(fields[3], 16, 32)
		if err != nil || (flags&0x1) == 0 {
			continue
		}
		destIP, err := parseProcHexIPv4(fields[1])
		if err != nil {
			continue
		}
		gwIP, err := parseProcHexIPv4(fields[2])
		if err != nil {
			continue
		}
		maskIP, err := parseProcHexIPv4(fields[7])
		if err != nil {
			continue
		}
		metric, _ := strconv.Atoi(fields[6])
		routes = append(routes, routeEntry{
			iface:   fields[0],
			dest:    binary.BigEndian.Uint32(destIP[:]),
			gateway: gwIP,
			mask:    binary.BigEndian.Uint32(maskIP[:]),
			metric:  metric,
		})
	}
	return routes, sc.Err()
}

func lookupRouteLinux(targetIP [4]byte) (ifaceName string, nextHop [4]byte, err error) {
	routes, err := readLinuxRoutes()
	if err != nil {
		return "", nextHop, err
	}
	target := binary.BigEndian.Uint32(targetIP[:])
	bestIdx := -1
	bestPrefix := -1
	for i, r := range routes {
		if (target & r.mask) != (r.dest & r.mask) {
			continue
		}
		prefix := bits.OnesCount32(r.mask)
		if bestIdx == -1 || prefix > bestPrefix || (prefix == bestPrefix && r.metric < routes[bestIdx].metric) {
			bestIdx = i
			bestPrefix = prefix
		}
	}
	if bestIdx == -1 {
		return "", nextHop, fmt.Errorf("no route to %s in /proc/net/route", formatIPv4(targetIP))
	}
	best := routes[bestIdx]
	if best.gateway == ([4]byte{}) {
		nextHop = targetIP
	} else {
		nextHop = best.gateway
	}
	return best.iface, nextHop, nil
}

func lookupARPLinux(ip [4]byte, ifaceName string) ([6]byte, bool, error) {
	var mac [6]byte
	f, err := os.Open("/proc/net/arp")
	if err != nil {
		return mac, false, err
	}
	defer f.Close()

	wantIP := formatIPv4(ip)
	sc := bufio.NewScanner(f)
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue
		}
		fields := strings.Fields(sc.Text())
		if len(fields) < 6 {
			continue
		}
		if fields[0] != wantIP {
			continue
		}
		if ifaceName != "" && fields[5] != ifaceName {
			continue
		}
		if fields[3] == "00:00:00:00:00:00" {
			continue
		}
		parsed, err := net.ParseMAC(fields[3])
		if err != nil || len(parsed) != 6 {
			continue
		}
		copy(mac[:], parsed)
		return mac, true, nil
	}
	return mac, false, sc.Err()
}

func warmARP(ip [4]byte) {
	conn, err := net.DialTimeout("udp4", fmt.Sprintf("%s:9", formatIPv4(ip)), 200*time.Millisecond)
	if err == nil {
		_, _ = conn.Write([]byte{0})
		_ = conn.Close()
	}
}

func findInterfaceByIPv4(want [4]byte) (*net.Interface, error) {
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

// DiscoverNetEnv resolves local interface, local IP/MAC, and (when targetIP != 0)
// next-hop gateway IP and MAC on Linux, honoring manual overrides.
func DiscoverNetEnv(targetIP [4]byte, ifaceOverride, localIPOverride, gatewayMACOverride string) (*NetEnv, error) {
	env := &NetEnv{}

	var routeIface string
	var nextHop [4]byte
	needGateway := targetIP != ([4]byte{})
	if needGateway {
		var err error
		routeIface, nextHop, err = lookupRouteLinux(targetIP)
		if err != nil && (ifaceOverride == "" || gatewayMACOverride == "") {
			return nil, fmt.Errorf("route discovery failed: %w", err)
		}
		env.GatewayIP = nextHop
	} else if ifaceOverride == "" && localIPOverride == "" {
		// Server mode: pick default route interface.
		if rIface, _, err := lookupRouteLinux([4]byte{8, 8, 8, 8}); err == nil {
			routeIface = rIface
		}
	}

	var localIPOverrideVal [4]byte
	hasLocalIPOverride := false
	if localIPOverride != "" {
		ip, err := parseOverrideIPv4(localIPOverride)
		if err != nil {
			return nil, err
		}
		localIPOverrideVal = ip
		hasLocalIPOverride = true
	}

	var iface *net.Interface
	var err error
	switch {
	case ifaceOverride != "":
		iface, err = net.InterfaceByName(ifaceOverride)
		if err != nil {
			return nil, fmt.Errorf("interface %q: %w", ifaceOverride, err)
		}
	case hasLocalIPOverride && localIPOverrideVal != ([4]byte{}):
		iface, err = findInterfaceByIPv4(localIPOverrideVal)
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
		return nil, errors.New("could not determine network interface; specify interface in config")
	}

	env.InterfaceName = iface.Name
	if len(iface.HardwareAddr) == 6 {
		copy(env.LocalMAC[:], iface.HardwareAddr)
	}
	if hasLocalIPOverride && localIPOverrideVal != ([4]byte{}) {
		env.LocalIP = localIPOverrideVal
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

	if needGateway {
		if env.GatewayIP == ([4]byte{}) {
			env.GatewayIP = targetIP
		}
		mac, ok, err := lookupARPLinux(env.GatewayIP, env.InterfaceName)
		if err != nil {
			return nil, fmt.Errorf("read /proc/net/arp: %w", err)
		}
		if !ok {
			warmARP(env.GatewayIP)
			for i := 0; i < 5; i++ {
				time.Sleep(50 * time.Millisecond)
				mac, ok, err = lookupARPLinux(env.GatewayIP, env.InterfaceName)
				if err == nil && ok {
					break
				}
			}
		}
		if !ok {
			return nil, fmt.Errorf("could not resolve MAC for next-hop %s on %s; set gateway_mac manually", formatIPv4(env.GatewayIP), env.InterfaceName)
		}
		env.GatewayMAC = mac
	}
	return env, nil
}
