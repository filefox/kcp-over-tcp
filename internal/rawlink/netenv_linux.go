//go:build linux

package rawlink

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/bits"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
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

func parseProcHexIPv6(hexStr string) (netip.Addr, error) {
	if len(hexStr) != 32 {
		return netip.Addr{}, fmt.Errorf("invalid hex IPv6 length %d", len(hexStr))
	}
	var b [16]byte
	if _, err := hex.Decode(b[:], []byte(hexStr)); err != nil {
		return netip.Addr{}, err
	}
	return netip.AddrFrom16(b), nil
}

type routeEntryV4 struct {
	iface   string
	dest    uint32
	gateway [4]byte
	mask    uint32
	metric  int
}

func readLinuxRoutesV4() ([]routeEntryV4, error) {
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var routes []routeEntryV4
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
		routes = append(routes, routeEntryV4{
			iface:   fields[0],
			dest:    binary.BigEndian.Uint32(destIP[:]),
			gateway: gwIP,
			mask:    binary.BigEndian.Uint32(maskIP[:]),
			metric:  metric,
		})
	}
	return routes, sc.Err()
}

func lookupRouteLinuxV4(targetIP [4]byte) (ifaceName string, nextHop netip.Addr, err error) {
	routes, err := readLinuxRoutesV4()
	if err != nil {
		return "", netip.Addr{}, err
	}
	target := binary.BigEndian.Uint32(targetIP[:])
	bestIdx := -1
	bestPrefix := -1
	for i, r := range routes {
		if isIgnoredTunInterface(r.iface) {
			continue
		}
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
		return "", netip.Addr{}, fmt.Errorf("no route to %s in /proc/net/route", netip.AddrFrom4(targetIP))
	}
	best := routes[bestIdx]
	if best.gateway == ([4]byte{}) {
		nextHop = netip.AddrFrom4(targetIP)
	} else {
		nextHop = netip.AddrFrom4(best.gateway)
	}
	return best.iface, nextHop, nil
}

type routeEntryV6 struct {
	iface   string
	prefix  netip.Prefix
	gateway netip.Addr
	metric  uint64
}

func readLinuxRoutesV6() ([]routeEntryV6, error) {
	f, err := os.Open("/proc/net/ipv6_route")
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var routes []routeEntryV6
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 10 {
			continue
		}
		flags, err := strconv.ParseUint(fields[8], 16, 32)
		if err != nil || (flags&0x1) == 0 { // RTF_UP
			continue
		}
		if (flags & 0x00200000) != 0 { // RTF_REJECT
			continue
		}
		iface := fields[9]
		if iface == "lo" || isIgnoredTunInterface(iface) {
			continue
		}
		destIP, err := parseProcHexIPv6(fields[0])
		if err != nil {
			continue
		}
		prefixLen, err := strconv.ParseUint(fields[1], 16, 8)
		if err != nil || prefixLen > 128 {
			continue
		}
		gwIP, err := parseProcHexIPv6(fields[4])
		if err != nil {
			continue
		}
		metric, _ := strconv.ParseUint(fields[5], 16, 64)
		routes = append(routes, routeEntryV6{
			iface:   iface,
			prefix:  netip.PrefixFrom(destIP, int(prefixLen)).Masked(),
			gateway: gwIP,
			metric:  metric,
		})
	}
	return routes, sc.Err()
}

func lookupRouteLinuxV6(targetIP netip.Addr) (ifaceName string, nextHop netip.Addr, err error) {
	routes, err := readLinuxRoutesV6()
	if err != nil {
		return "", netip.Addr{}, err
	}
	bestIdx := -1
	bestBits := -1
	for i, r := range routes {
		if !r.prefix.Contains(targetIP) {
			continue
		}
		bits := r.prefix.Bits()
		if bestIdx == -1 || bits > bestBits || (bits == bestBits && r.metric < routes[bestIdx].metric) {
			bestIdx = i
			bestBits = bits
		}
	}
	if bestIdx == -1 {
		return "", netip.Addr{}, fmt.Errorf("no route to %s in /proc/net/ipv6_route", targetIP)
	}
	best := routes[bestIdx]
	if best.gateway.IsUnspecified() {
		nextHop = targetIP
	} else {
		nextHop = best.gateway
	}
	return best.iface, nextHop, nil
}

func lookupARPLinux(ip netip.Addr, ifaceName string) ([6]byte, bool, error) {
	var mac [6]byte
	f, err := os.Open("/proc/net/arp")
	if err != nil {
		return mac, false, err
	}
	defer f.Close()

	wantIP := ip.Unmap().String()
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

// lookupNDPLinux queries the Linux IPv6 neighbor table via Netlink RTM_GETNEIGH (AF_INET6).
func lookupNDPLinux(ip netip.Addr, ifindex int) ([6]byte, bool, error) {
	var zero [6]byte
	want := ip.Unmap().As16()

	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return zero, false, err
	}
	defer unix.Close(fd)

	tv := unix.Timeval{Sec: 1, Usec: 0}
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)

	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return zero, false, err
	}

	// Build NLMSG_HDR (16B) + ndmsg (12B) = 28 bytes.
	var req [28]byte
	binary.NativeEndian.PutUint32(req[0:4], 28)
	binary.NativeEndian.PutUint16(req[4:6], unix.RTM_GETNEIGH)
	binary.NativeEndian.PutUint16(req[6:8], unix.NLM_F_REQUEST|unix.NLM_F_DUMP)
	binary.NativeEndian.PutUint32(req[8:12], 1)
	req[16] = unix.AF_INET6 // ndm_family

	if err := unix.Sendto(fd, req[:], 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return zero, false, err
	}

	const validNUD = unix.NUD_REACHABLE | unix.NUD_STALE | unix.NUD_DELAY | unix.NUD_PROBE | unix.NUD_PERMANENT
	buf := make([]byte, 64*1024)
	for {
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			return zero, false, err
		}
		msgs, err := syscall.ParseNetlinkMessage(buf[:n])
		if err != nil {
			return zero, false, err
		}
		for _, msg := range msgs {
			if msg.Header.Type == unix.NLMSG_DONE {
				return zero, false, nil
			}
			if msg.Header.Type == unix.NLMSG_ERROR {
				return zero, false, errors.New("netlink RTM_GETNEIGH error")
			}
			if msg.Header.Type != unix.RTM_NEWNEIGH || len(msg.Data) < 12 {
				continue
			}
			if msg.Data[0] != unix.AF_INET6 {
				continue
			}
			msgIfindex := int(int32(binary.NativeEndian.Uint32(msg.Data[4:8])))
			if ifindex > 0 && msgIfindex != ifindex {
				continue
			}
			state := binary.NativeEndian.Uint16(msg.Data[8:10])
			if (state & validNUD) == 0 {
				continue
			}
			var matchedIP bool
			var lladdr [6]byte
			var hasLL bool
			b := msg.Data[12:]
			for len(b) >= 4 {
				rtaLen := int(binary.NativeEndian.Uint16(b[0:2]))
				rtaType := binary.NativeEndian.Uint16(b[2:4])
				if rtaLen < 4 || rtaLen > len(b) {
					break
				}
				val := b[4:rtaLen]
				switch rtaType {
				case unix.NDA_DST:
					if len(val) == 16 && [16]byte(val) == want {
						matchedIP = true
					}
				case unix.NDA_LLADDR:
					if len(val) == 6 {
						copy(lladdr[:], val)
						hasLL = true
					}
				}
				aligned := (rtaLen + 3) &^ 3
				if aligned > len(b) {
					break
				}
				b = b[aligned:]
			}
			if matchedIP && hasLL && lladdr != zero {
				return lladdr, true, nil
			}
		}
	}
}

func warmNeighbor(ip netip.Addr, ifaceName string) {
	ip = ip.Unmap()
	if ip.Is6() {
		dialIP := ip
		if dialIP.IsLinkLocalUnicast() && ifaceName != "" {
			dialIP = dialIP.WithZone(ifaceName)
		}
		conn, err := net.DialTimeout("udp6", net.JoinHostPort(dialIP.String(), "9"), 200*time.Millisecond)
		if err == nil {
			_, _ = conn.Write([]byte{0})
			_ = conn.Close()
		}
		return
	}
	conn, err := net.DialTimeout("udp4", net.JoinHostPort(ip.String(), "9"), 200*time.Millisecond)
	if err == nil {
		_, _ = conn.Write([]byte{0})
		_ = conn.Close()
	}
}

func discoverRouteLinux(q netEnvQuery, ifaceOverride, gatewayMACOverride string) (routeIface string, nextHop netip.Addr, err error) {
	if q.needGateway {
		if q.isV6 {
			routeIface, nextHop, err = lookupRouteLinuxV6(q.targetIP)
		} else {
			routeIface, nextHop, err = lookupRouteLinuxV4(q.targetIP.As4())
		}
		if err != nil && (ifaceOverride == "" || gatewayMACOverride == "") {
			return "", netip.Addr{}, fmt.Errorf("route discovery failed: %w", err)
		}
		return routeIface, nextHop, nil
	}
	if ifaceOverride != "" || (q.hasLocalIP && !q.localIP.IsUnspecified()) {
		return "", netip.Addr{}, nil
	}
	// Server mode: pick default route interface (try requested family first,
	// then fall back to the other family so dual-stack [::] works on IPv4-only hosts too).
	if q.isV6 {
		if rIface, _, rErr := lookupRouteLinuxV6(netip.MustParseAddr("2001:4860:4860::8888")); rErr == nil {
			return rIface, netip.Addr{}, nil
		}
		if rIface, _, rErr := lookupRouteLinuxV4([4]byte{8, 8, 8, 8}); rErr == nil {
			return rIface, netip.Addr{}, nil
		}
		return "", netip.Addr{}, nil
	}
	if rIface, _, rErr := lookupRouteLinuxV4([4]byte{8, 8, 8, 8}); rErr == nil {
		return rIface, netip.Addr{}, nil
	}
	if rIface, _, rErr := lookupRouteLinuxV6(netip.MustParseAddr("2001:4860:4860::8888")); rErr == nil {
		return rIface, netip.Addr{}, nil
	}
	return "", netip.Addr{}, nil
}

func selectInterfaceLinux(q netEnvQuery, ifaceOverride, routeIface string) (*net.Interface, error) {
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
		if !q.needGateway {
			if ifaces, err := net.Interfaces(); err == nil {
				for i := range ifaces {
					if (ifaces[i].Flags&net.FlagUp) != 0 && (ifaces[i].Flags&net.FlagLoopback) == 0 && len(ifaces[i].HardwareAddr) == 6 {
						return &ifaces[i], nil
					}
				}
			}
		}
		return nil, errors.New("could not determine network interface; specify interface in config")
	}
}

func resolveLocalIPLinux(q netEnvQuery, iface *net.Interface) (netip.Addr, error) {
	if q.hasLocalIP && !q.localIP.IsUnspecified() {
		return q.localIP, nil
	}
	if q.isV6 {
		if probed, ok := probeLocalIPv6(q.targetIP, iface); ok {
			return probed, nil
		}
		if ip, err := interfaceIPv6(iface, q.targetIP.IsLinkLocalUnicast()); err == nil {
			return ip, nil
		} else if !q.needGateway {
			return netip.IPv6Unspecified(), nil
		} else {
			return netip.Addr{}, err
		}
	}
	return interfaceIPv4(iface)
}

func resolveGatewayMACLinux(env *NetEnv, iface *net.Interface, isV6 bool) ([6]byte, error) {
	if isV6 {
		mac, ok, err := pollNeighborMAC(6, 50*time.Millisecond,
			func() { warmNeighbor(env.GatewayIP, env.InterfaceName) },
			func() ([6]byte, bool, error) { return lookupNDPLinux(env.GatewayIP, iface.Index) },
		)
		if err != nil {
			return [6]byte{}, fmt.Errorf("query IPv6 neighbor table: %w", err)
		}
		if !ok {
			return [6]byte{}, fmt.Errorf("could not resolve IPv6 NDP MAC for next-hop %s on %s; set gateway_mac manually", env.GatewayIP, env.InterfaceName)
		}
		return mac, nil
	}
	mac, ok, err := pollNeighborMAC(5, 50*time.Millisecond,
		func() { warmNeighbor(env.GatewayIP, env.InterfaceName) },
		func() ([6]byte, bool, error) { return lookupARPLinux(env.GatewayIP, env.InterfaceName) },
	)
	if err != nil {
		return [6]byte{}, fmt.Errorf("read /proc/net/arp: %w", err)
	}
	if !ok {
		return [6]byte{}, fmt.Errorf("could not resolve MAC for next-hop %s on %s; set gateway_mac manually", env.GatewayIP, env.InterfaceName)
	}
	return mac, nil
}

// DiscoverNetEnv resolves local interface, local IP/MAC, and (when targetIP is
// valid & non-unspecified) next-hop gateway IP and MAC on Linux, honoring manual overrides.
// Pass netip.IPv4Unspecified() (or zero Addr) for IPv4 server discovery, or
// netip.IPv6Unspecified() for IPv6 server discovery.
func DiscoverNetEnv(targetIP netip.Addr, ifaceOverride, localIPOverride, gatewayMACOverride string) (*NetEnv, error) {
	q, err := parseNetEnvQuery(targetIP, localIPOverride)
	if err != nil {
		return nil, err
	}
	routeIface, nextHop, err := discoverRouteLinux(q, ifaceOverride, gatewayMACOverride)
	if err != nil {
		return nil, err
	}
	iface, err := selectInterfaceLinux(q, ifaceOverride, routeIface)
	if err != nil {
		return nil, err
	}
	localIP, err := resolveLocalIPLinux(q, iface)
	if err != nil {
		return nil, err
	}

	env := &NetEnv{
		InterfaceName: iface.Name,
		LocalIP:       localIP,
		IsLayer3:      isLayer3Interface(iface),
	}
	if q.needGateway {
		env.GatewayIP = nextHop
	}
	if gatewayMACOverride != "" {
		mac, err := parseOverrideMAC(gatewayMACOverride)
		if err != nil {
			return nil, err
		}
		env.GatewayMAC = mac
	}
	if env.IsLayer3 {
		return env, nil
	}
	if len(iface.HardwareAddr) == 6 {
		copy(env.LocalMAC[:], iface.HardwareAddr)
	}
	if gatewayMACOverride != "" {
		return env, nil
	}
	if q.needGateway {
		if !env.GatewayIP.IsValid() || env.GatewayIP.IsUnspecified() {
			env.GatewayIP = q.targetIP
		}
		mac, err := resolveGatewayMACLinux(env, iface, q.isV6)
		if err != nil {
			return nil, err
		}
		env.GatewayMAC = mac
	}
	return env, nil
}
