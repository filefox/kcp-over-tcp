package firewall

import (
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"sort"
	"strings"
)

const (
	winRuleInName  = "kot-in"
	winRuleOutName = "kot-out"
	nftTableName   = "kot"
	nftShareTable  = "kot_share"
	iptShareChain  = "KCP_SHARE_IN"
	// Distinct fwmark / conntrack mark values for kernel-native port sharing (share_port: true).
	// Unauthenticated flows receive MarkSharePass and continue natively to the existing service (e.g. Caddy).
	// Authenticated kot flows receive MarkShareHijack and are dropped from kernel TCP input/output.
	MarkSharePass   uint32 = 0x4b430100
	MarkShareHijack uint32 = 0x4b430200
	// pfAnchor lives under the stock macOS `anchor "com.apple/*"` hook in
	// /etc/pf.conf, so loading it never touches the user's main ruleset.
	pfAnchor = "com.apple/kot"
)

// PortRange represents an inclusive TCP/UDP port interval [Start, End].
type PortRange struct {
	Start uint16
	End   uint16
}

type Target struct {
	IP      string
	Port    uint16
	PortEnd uint16 // optional inclusive end port (> Port for range rules)
}

func (t Target) portRange() PortRange {
	if t.PortEnd > t.Port {
		return PortRange{Start: t.Port, End: t.PortEnd}
	}
	return PortRange{Start: t.Port, End: t.Port}
}

func normalizePortRanges(ranges []PortRange) ([]PortRange, error) {
	if len(ranges) == 0 {
		return nil, errors.New("at least one port range is required")
	}
	valid := make([]PortRange, 0, len(ranges))
	for _, r := range ranges {
		if r.Start == 0 || r.End == 0 || r.Start > r.End {
			return nil, fmt.Errorf("invalid port range %d-%d", r.Start, r.End)
		}
		valid = append(valid, r)
	}
	sort.Slice(valid, func(i, j int) bool {
		if valid[i].Start != valid[j].Start {
			return valid[i].Start < valid[j].Start
		}
		return valid[i].End < valid[j].End
	})
	out := make([]PortRange, 0, len(valid))
	cur := valid[0]
	for _, next := range valid[1:] {
		if uint32(next.Start) <= uint32(cur.End)+1 {
			if next.End > cur.End {
				cur.End = next.End
			}
			continue
		}
		out = append(out, cur)
		cur = next
	}
	out = append(out, cur)
	return out, nil
}

func coalescePortsToRanges(ports []uint16) ([]PortRange, error) {
	norm, err := normalizePorts(ports)
	if err != nil {
		return nil, err
	}
	raw := make([]PortRange, len(norm))
	for i, p := range norm {
		raw[i] = PortRange{Start: p, End: p}
	}
	return normalizePortRanges(raw)
}

type listenIPInfo struct {
	ipStr       string // empty when unspecified or blank
	isV6        bool
	isDualStack bool
}

func parseFirewallIP(s string) (netip.Addr, error) {
	ip, err := netip.ParseAddr(s)
	if err != nil || ip.Zone() != "" {
		return netip.Addr{}, fmt.Errorf("invalid IP address %q", s)
	}
	return ip.Unmap(), nil
}

func parseListenIP(listenIP string) (listenIPInfo, error) {
	if listenIP == "" {
		return listenIPInfo{}, nil
	}
	ip, err := parseFirewallIP(listenIP)
	if err != nil {
		return listenIPInfo{}, fmt.Errorf("invalid listen IP %q: %w", listenIP, err)
	}
	info := listenIPInfo{
		isV6:        ip.Is6(),
		isDualStack: ip.Is6() && ip.IsUnspecified(),
	}
	if !ip.IsUnspecified() {
		info.ipStr = ip.String()
	}
	return info, nil
}

func isDualStackIPT(backend, listenIP string) bool {
	if backend != "iptables" || listenIP == "" {
		return false
	}
	info, err := parseListenIP(listenIP)
	return err == nil && info.isDualStack
}

func normalizePorts(ports []uint16) ([]uint16, error) {
	if len(ports) == 0 {
		return nil, errors.New("at least one port is required")
	}
	seen := make(map[uint16]struct{}, len(ports))
	out := make([]uint16, 0, len(ports))
	for _, p := range ports {
		if p == 0 {
			return nil, errors.New("port must be > 0")
		}
		if _, ok := seen[p]; !ok {
			seen[p] = struct{}{}
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out, nil
}

// DefaultBackend returns the default deterministic firewall backend for an OS.
func DefaultBackend(osName string) string {
	switch strings.ToLower(osName) {
	case "windows":
		return "netsh"
	case "darwin":
		return "pf"
	default:
		return "iptables"
	}
}

func lookPathWithSbin(bin string) (string, error) {
	if p, err := exec.LookPath(bin); err == nil {
		return p, nil
	}
	for _, dir := range []string{"/usr/sbin", "/sbin"} {
		if p, err := exec.LookPath(dir + "/" + bin); err == nil {
			return p, nil
		}
	}
	return "", exec.ErrNotFound
}

func detectLinuxCandidates(lookPath func(string) (string, error)) ([]string, error) {
	var out []string
	if _, err := lookPath("nft"); err == nil {
		out = append(out, "nftables")
	}
	if _, err := lookPath("iptables"); err == nil {
		out = append(out, "iptables")
	} else if _, err := lookPath("ip6tables"); err == nil {
		out = append(out, "iptables")
	}
	if len(out) == 0 {
		return nil, errors.New("neither nftables (nft) nor iptables/ip6tables found")
	}
	return out, nil
}

// DetectBackend detects the preferred firewall backend available on the host OS.
// On Linux it prefers nftables when `nft` is installed, falling back to iptables.
func DetectBackend(osName string) (string, error) {
	switch strings.ToLower(osName) {
	case "windows":
		return "netsh", nil
	case "darwin":
		return "pf", nil
	case "linux":
		cands, err := detectLinuxCandidates(lookPathWithSbin)
		if err != nil {
			return "", err
		}
		return cands[0], nil
	default:
		return "", fmt.Errorf("unsupported os %q", osName)
	}
}

func resolveBackend(osName, backend string) (string, error) {
	b := strings.ToLower(backend)
	if b == "" {
		return DefaultBackend(osName), nil
	}
	if b == "auto" {
		return DetectBackend(osName)
	}
	return b, nil
}

func iptablesIdempotentCmd(cmdStr string) string {
	if (strings.HasPrefix(cmdStr, "iptables ") || strings.HasPrefix(cmdStr, "ip6tables ")) && strings.Contains(cmdStr, " -I ") {
		checkCmd := strings.Replace(cmdStr, " -I ", " -C ", 1)
		return checkCmd + " >/dev/null 2>&1 || " + cmdStr
	}
	return cmdStr
}
