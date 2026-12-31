package tun

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"
)

func maskStringV4(bits int) string {
	var m uint32
	if bits > 0 {
		m = ^uint32(0) << (32 - bits)
	}
	return fmt.Sprintf("%d.%d.%d.%d", byte(m>>24), byte(m>>16), byte(m>>8), byte(m))
}

// tunPeerDNSAddress derives the DNS server IP inside the TUN IPv4 prefix
// (e.g. 198.18.0.1/30 -> 198.18.0.2). Falls back to 198.18.0.2.
func tunPeerDNSAddress(pfx netip.Prefix) string {
	if !pfx.IsValid() || !pfx.Addr().Is4() {
		return "198.18.0.2"
	}
	a := pfx.Addr().As4()
	v := binary.BigEndian.Uint32(a[:])
	var next [4]byte
	binary.BigEndian.PutUint32(next[:], v+1)
	cand := netip.AddrFrom4(next)
	if pfx.Contains(cand) && cand != pfx.Masked().Addr() {
		return cand.String()
	}
	return "198.18.0.2"
}

// collectWindowsBypassPrefixes gathers deduplicated IPv4 CIDR routes that must
// stay on the physical gateway (proxy server IPs + user excluded_cidrs),
// skipping loopback/link-local/unspecified/multicast addresses.
func collectWindowsBypassPrefixes(serverIPs []netip.Addr, excludedCIDRs []string) []string {
	seen := make(map[string]struct{}, len(serverIPs)+len(excludedCIDRs))
	var out []string
	add := func(pfx netip.Prefix) {
		if !pfx.IsValid() {
			return
		}
		addr := pfx.Addr().Unmap()
		if !addr.Is4() || addr.IsLoopback() || addr.IsUnspecified() || addr.IsLinkLocalUnicast() || addr.IsMulticast() {
			return
		}
		norm := netip.PrefixFrom(addr, pfx.Bits()).Masked()
		if norm.Bits() == 0 {
			return
		}
		s := norm.String()
		if _, ok := seen[s]; ok {
			return
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	for _, sip := range serverIPs {
		sip = sip.Unmap()
		if sip.IsValid() && sip.Is4() {
			add(netip.PrefixFrom(sip, 32))
		}
	}
	for _, raw := range excludedCIDRs {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if pfx, err := netip.ParsePrefix(raw); err == nil {
			add(pfx)
		} else if ip, err := netip.ParseAddr(raw); err == nil && ip.Unmap().Is4() {
			add(netip.PrefixFrom(ip.Unmap(), 32))
		}
	}
	return out
}

// wintunSearchCandidates returns the ordered list of wintun.dll paths to probe.
func wintunSearchCandidates(envPath, exePath, workDir string) []string {
	seen := make(map[string]struct{}, 4)
	var out []string
	add := func(p string) {
		p = strings.TrimSpace(p)
		if p == "" {
			return
		}
		k := strings.ToLower(p)
		if _, ok := seen[k]; ok {
			return
		}
		seen[k] = struct{}{}
		out = append(out, p)
	}
	if envPath != "" {
		add(envPath)
	}
	if exePath != "" {
		add(filepath.Join(filepath.Dir(exePath), "wintun.dll"))
	}
	if workDir != "" {
		add(filepath.Join(workDir, "wintun.dll"))
	}
	add("wintun.dll")
	return out
}
