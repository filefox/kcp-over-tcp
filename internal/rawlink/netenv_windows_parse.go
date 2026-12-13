package rawlink

import (
	"net"
	"sort"
	"strconv"
	"strings"
)

type winDefaultRoute struct {
	Gateway [4]byte
	LocalIP [4]byte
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
