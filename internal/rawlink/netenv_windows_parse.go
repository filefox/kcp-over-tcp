package rawlink

import (
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
)

type winDefaultRoute struct {
	Gateway [4]byte
	LocalIP [4]byte
	Metric  int
}

type winDefaultRouteV6 struct {
	IfIndex int
	Gateway netip.Addr
	Metric  int
}

func isVirtualAdapterName(name string) bool {
	lower := strings.ToLower(name)
	for _, kw := range []string{
		"wintun", "clash", "mihomo", "meta", "sing-box", "singbox",
		"tailscale", "wireguard", "zerotier", "utun", "tun", "tap-",
		"openvpn", "loopback", "vethernet (wsl)", "hyper-v virtual",
		"vmware", "virtualbox", "nordlynx", "cloudflare", "warp",
	} {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

func isVirtualOrFakeIPv4(ip [4]byte) bool {
	// Loopback 127.0.0.0/8
	if ip[0] == 127 {
		return true
	}
	// Link-local 169.254.0.0/16
	if ip[0] == 169 && ip[1] == 254 {
		return true
	}
	// Benchmarking / Clash TUN Fake-IP range 198.18.0.0/15
	if ip[0] == 198 && (ip[1] == 18 || ip[1] == 19) {
		return true
	}
	// CGNAT / Tailscale 100.64.0.0/10 is sometimes used by VPNs, keep allowed if gateway is physical.
	return false
}

// parseWindowsDefaultRoutes parses `route print -4 0.0.0.0` output and returns
// physical default IPv4 routes sorted by ascending metric, filtering out
// On-link virtual/TUN routes (e.g. Clash/Mihomo Wintun).
func parseWindowsDefaultRoutes(out string) []winDefaultRoute {
	var routes []winDefaultRoute
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 || fields[0] != "0.0.0.0" || fields[1] != "0.0.0.0" {
			continue
		}
		gwIP := net.ParseIP(fields[2])
		locIP := net.ParseIP(fields[3])
		if gwIP == nil || gwIP.To4() == nil || locIP == nil || locIP.To4() == nil {
			// Skips "On-link" virtual TUN routes (e.g. Wintun default routes).
			continue
		}
		var r winDefaultRoute
		copy(r.Gateway[:], gwIP.To4())
		copy(r.LocalIP[:], locIP.To4())
		if isVirtualOrFakeIPv4(r.LocalIP) || isVirtualOrFakeIPv4(r.Gateway) {
			continue
		}
		metric, err := strconv.Atoi(fields[4])
		if err != nil {
			metric = 9999
		}
		r.Metric = metric
		routes = append(routes, r)
	}
	sort.SliceStable(routes, func(i, j int) bool {
		return routes[i].Metric < routes[j].Metric
	})
	return routes
}

// parseWindowsDefaultRoutesV6 parses `route print -6 ::/0` output, e.g.:
// "  12    281 ::/0                     fe80::1"
func parseWindowsDefaultRoutesV6(out string) []winDefaultRouteV6 {
	var routes []winDefaultRouteV6
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 || fields[2] != "::/0" {
			continue
		}
		ifIdx, err := strconv.Atoi(fields[0])
		if err != nil || ifIdx <= 0 {
			continue
		}
		metric, err := strconv.Atoi(fields[1])
		if err != nil {
			metric = 9999
		}
		gw, err := netip.ParseAddr(fields[3])
		if err != nil || !gw.Is6() || gw.IsUnspecified() {
			continue
		}
		routes = append(routes, winDefaultRouteV6{
			IfIndex: ifIdx,
			Gateway: gw.Unmap(),
			Metric:  metric,
		})
	}
	sort.SliceStable(routes, func(i, j int) bool {
		return routes[i].Metric < routes[j].Metric
	})
	return routes
}

// parseWindowsIPv6Neighbors parses `netsh interface ipv6 show neighbors` output
// to locate the 6-byte Ethernet MAC for wantIP.
func parseWindowsIPv6Neighbors(out string, wantIP netip.Addr) ([6]byte, bool) {
	var zero [6]byte
	want := wantIP.Unmap()
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		ip, err := netip.ParseAddr(fields[0])
		if err != nil || ip.Unmap() != want {
			continue
		}
		macStr := strings.ReplaceAll(fields[1], "-", ":")
		mac, err := parseOverrideMAC(macStr)
		if err != nil || mac == zero || mac == [6]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff} {
			continue
		}
		return mac, true
	}
	return zero, false
}
