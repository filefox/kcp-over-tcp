package rawlink

import (
	"fmt"
	"net/netip"
	"strings"
)

// Parsers for macOS routing/ARP/NDP command output. They are platform-neutral so
// they can be unit-tested on any build host.

func parseDarwinIPStripZone(s string) (netip.Addr, bool) {
	if idx := strings.IndexByte(s, '%'); idx >= 0 {
		s = s[:idx]
	}
	ip, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, false
	}
	return ip.Unmap(), true
}

// parseDarwinRouteGet parses `route -n get [-inet6] <ip>` output and returns the egress
// interface and IPv4/IPv6 gateway (invalid Addr when the destination is on-link).
func parseDarwinRouteGet(out string) (iface string, gateway netip.Addr, hasGateway bool, err error) {
	for _, line := range strings.Split(out, "\n") {
		key, val, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok {
			continue
		}
		val = strings.TrimSpace(val)
		switch strings.TrimSpace(key) {
		case "interface":
			iface = val
		case "gateway":
			if ip, ok := parseDarwinIPStripZone(val); ok {
				gateway = ip
				hasGateway = true
			}
		}
	}
	if iface == "" {
		return "", netip.Addr{}, false, fmt.Errorf("no interface in route output")
	}
	return iface, gateway, hasGateway, nil
}

// normalizeDarwinMAC pads macOS short-form MACs (e.g. "0:1c:42:a:0:18").
func normalizeDarwinMAC(s string) ([6]byte, error) {
	var out [6]byte
	parts := strings.Split(s, ":")
	if len(parts) != 6 {
		return out, fmt.Errorf("invalid MAC %q", s)
	}
	for i, p := range parts {
		if len(p) == 1 {
			parts[i] = "0" + p
		}
	}
	return parseOverrideMAC(strings.Join(parts, ":"))
}

// parseDarwinARP parses `arp -n <ip>` output, e.g.
// "? (192.168.1.1) at 0:11:22:a:b:c on en0 ifscope [ethernet]".
func parseDarwinARP(out string, ip netip.Addr, ifaceName string) ([6]byte, bool) {
	var zero [6]byte
	want := "(" + formatIP(ip) + ")"
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		for i := 0; i+3 < len(fields); i++ {
			if fields[i] != want || fields[i+1] != "at" {
				continue
			}
			if ifaceName != "" {
				onIdx := -1
				for j := i + 2; j+1 < len(fields); j++ {
					if fields[j] == "on" {
						onIdx = j
						break
					}
				}
				if onIdx >= 0 && fields[onIdx+1] != ifaceName {
					continue
				}
			}
			mac, err := normalizeDarwinMAC(fields[i+2])
			if err != nil || mac == zero || mac == [6]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff} {
				continue
			}
			return mac, true
		}
	}
	return zero, false
}

// parseDarwinNDP parses `ndp -an` output, e.g.
// "fe80::1%en0  0:1c:42:a:0:18  en0  23h59m  S R".
func parseDarwinNDP(out string, ip netip.Addr, ifaceName string) ([6]byte, bool) {
	var zero [6]byte
	want := ip.Unmap()
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		entryIP, ok := parseDarwinIPStripZone(fields[0])
		if !ok || entryIP != want {
			continue
		}
		if ifaceName != "" && fields[2] != ifaceName {
			continue
		}
		mac, err := normalizeDarwinMAC(fields[1])
		if err != nil || mac == zero || mac == [6]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff} {
			continue
		}
		return mac, true
	}
	return zero, false
}

type darwinDefaultRoute struct {
	gateway netip.Addr
	iface   string
}

// parseDarwinNetstatDefaults parses `netstat -rn -f inet` / `netstat -rn -f inet6`
// and returns default routes that have an IP next hop (skipping link#N utun/VPN defaults).
func parseDarwinNetstatDefaults(out string) []darwinDefaultRoute {
	var res []darwinDefaultRoute
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 || fields[0] != "default" {
			continue
		}
		ip, ok := parseDarwinIPStripZone(fields[1])
		if !ok {
			continue
		}
		r := darwinDefaultRoute{gateway: ip}
		// Columns: Destination Gateway Flags [Refs Use] Netif [Expire]
		// (older macOS releases include numeric Refs/Use columns).
		for _, f := range fields[3:] {
			if !isAllDigits(f) {
				r.iface = f
				break
			}
		}
		if r.iface == "" {
			continue
		}
		res = append(res, r)
	}
	return res
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}
