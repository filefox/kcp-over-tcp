package firewall

import (
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"sort"
	"strconv"
	"strings"
)

func parseFirewallIP(s string) (netip.Addr, error) {
	ip, err := netip.ParseAddr(s)
	if err != nil || ip.Zone() != "" {
		return netip.Addr{}, fmt.Errorf("invalid IP address %q", s)
	}
	return ip.Unmap(), nil
}

const (
	winRuleInName    = "kcp-over-tcp-in"
	winRuleOutName   = "kcp-over-tcp-out"
	nftTableName     = "kcp_over_tcp"
	nftShareTable    = "kcp_over_tcp_share"
	iptShareChain    = "KCP_SHARE_IN"
	// Distinct fwmark / conntrack mark values for kernel-native port sharing (share_port: true).
	// Unauthenticated flows receive MarkSharePass and continue natively to the existing service (e.g. Caddy).
	// Authenticated kcp-over-tcp flows receive MarkShareHijack and are dropped from kernel TCP input/output.
	MarkSharePass   uint32 = 0x4b430100
	MarkShareHijack uint32 = 0x4b430200
	// pfAnchor lives under the stock macOS `anchor "com.apple/*"` hook in
	// /etc/pf.conf, so loading it never touches the user's main ruleset.
	pfAnchor = "com.apple/kcp-over-tcp"
)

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

// renderPFRules returns commands that (re)load the kcp-over-tcp pf anchor with
// RST-suppression rules for all targets and make sure pf is enabled.
// BPF taps frames before pf, and BPF-injected frames bypass pf, so blocking the
// flow at pf only hides it from the macOS TCP stack (no kernel RSTs).
func renderPFRules(targets []Target) []string {
	var lines []string
	for _, t := range targets {
		ip, err := parseFirewallIP(t.IP)
		if err == nil && ip.Is6() {
			lines = append(lines,
				fmt.Sprintf("'block drop in quick inet6 proto tcp from %s port %d to any'", ip.String(), t.Port),
				fmt.Sprintf("'block drop out quick inet6 proto tcp from any to %s port %d'", ip.String(), t.Port),
			)
		} else {
			lines = append(lines,
				fmt.Sprintf("'block drop in quick proto tcp from %s port %d to any'", t.IP, t.Port),
				fmt.Sprintf("'block drop out quick proto tcp from any to %s port %d'", t.IP, t.Port),
			)
		}
	}
	return []string{
		fmt.Sprintf("printf '%%s\\n' %s | pfctl -a %s -f -", strings.Join(lines, " "), pfAnchor),
		`pfctl -s rules 2>/dev/null | grep -q 'anchor "com.apple/\*"' || pfctl -f /etc/pf.conf`,
		`pfctl -s info 2>/dev/null | grep -q 'Status: Enabled' || pfctl -e`,
	}
}

func pfCleanupRules() []string {
	return []string{fmt.Sprintf("pfctl -a %s -F all", pfAnchor)}
}

// RenderRules returns shell commands to install RST-suppression firewall rules.
func RenderRules(osName, mode, serverIP string, serverPort uint16, backend string) ([]string, error) {
	if mode != "client" && mode != "server" {
		return nil, fmt.Errorf("unsupported mode %q", mode)
	}
	if serverPort == 0 {
		return nil, errors.New("serverPort must be > 0")
	}
	if mode == "client" {
		ip, err := parseFirewallIP(serverIP)
		if err != nil {
			return nil, fmt.Errorf("client mode requires valid IPv4 or IPv6 serverIP, got %q", serverIP)
		}
		serverIP = ip.String()
	} else if serverIP != "" {
		ip, err := parseFirewallIP(serverIP)
		if err != nil {
			return nil, fmt.Errorf("server mode invalid listen IP %q: %w", serverIP, err)
		}
		serverIP = ip.String()
	}

	osName = strings.ToLower(osName)
	resolvedBackend, err := resolveBackend(osName, backend)
	if err != nil {
		return nil, err
	}
	backend = resolvedBackend

	switch osName {
	case "linux":
		return renderLinuxRules(mode, serverIP, serverPort, backend)
	case "windows":
		if mode != "client" {
			return nil, errors.New("windows firewall rules are only supported for client mode")
		}
		if backend != "netsh" {
			return nil, fmt.Errorf("unsupported windows backend %q (expected netsh)", backend)
		}
		return []string{
			fmt.Sprintf(`netsh advfirewall firewall add rule name="%s" dir=in action=block protocol=TCP remoteip=%s remoteport=%d`, winRuleInName, serverIP, serverPort),
			fmt.Sprintf(`netsh advfirewall firewall add rule name="%s" dir=out action=block protocol=TCP remoteip=%s remoteport=%d`, winRuleOutName, serverIP, serverPort),
		}, nil
	case "darwin":
		if mode != "client" {
			return nil, errors.New("macOS (darwin) firewall rules are only supported for client mode")
		}
		if backend != "pf" {
			return nil, fmt.Errorf("unsupported darwin backend %q (expected pf)", backend)
		}
		return renderPFRules([]Target{{IP: serverIP, Port: serverPort}}), nil
	default:
		return nil, fmt.Errorf("unsupported os %q", osName)
	}
}

func renderLinuxRules(mode, serverIP string, serverPort uint16, backend string) ([]string, error) {
	isV6 := false
	isDualStackServer := false
	if serverIP != "" {
		if ip, err := parseFirewallIP(serverIP); err == nil {
			isV6 = ip.Is6()
			isDualStackServer = mode == "server" && ip.Is6() && ip.IsUnspecified()
			serverIP = ip.String()
		}
	}
	switch backend {
	case "iptables":
		if mode == "server" {
			if isDualStackServer {
				return []string{
					fmt.Sprintf("iptables -t raw -I PREROUTING -p tcp --dport %d -j CT --notrack", serverPort),
					fmt.Sprintf("iptables -t raw -I OUTPUT -p tcp --sport %d -j CT --notrack", serverPort),
					fmt.Sprintf("iptables -I INPUT -p tcp --dport %d -j DROP", serverPort),
					fmt.Sprintf("iptables -I OUTPUT -p tcp --sport %d --tcp-flags RST RST -j DROP", serverPort),
					fmt.Sprintf("ip6tables -t raw -I PREROUTING -p tcp --dport %d -j CT --notrack", serverPort),
					fmt.Sprintf("ip6tables -t raw -I OUTPUT -p tcp --sport %d -j CT --notrack", serverPort),
					fmt.Sprintf("ip6tables -I INPUT -p tcp --dport %d -j DROP", serverPort),
					fmt.Sprintf("ip6tables -I OUTPUT -p tcp --sport %d --tcp-flags RST RST -j DROP", serverPort),
				}, nil
			}
			bin := "iptables"
			if isV6 {
				bin = "ip6tables"
			}
			return []string{
				fmt.Sprintf("%s -t raw -I PREROUTING -p tcp --dport %d -j CT --notrack", bin, serverPort),
				fmt.Sprintf("%s -t raw -I OUTPUT -p tcp --sport %d -j CT --notrack", bin, serverPort),
				fmt.Sprintf("%s -I INPUT -p tcp --dport %d -j DROP", bin, serverPort),
				fmt.Sprintf("%s -I OUTPUT -p tcp --sport %d --tcp-flags RST RST -j DROP", bin, serverPort),
			}, nil
		}
		bin := "iptables"
		if isV6 {
			bin = "ip6tables"
		}
		return []string{
			fmt.Sprintf("%s -t raw -I PREROUTING -s %s -p tcp --sport %d -j CT --notrack", bin, serverIP, serverPort),
			fmt.Sprintf("%s -t raw -I OUTPUT -d %s -p tcp --dport %d -j CT --notrack", bin, serverIP, serverPort),
			fmt.Sprintf("%s -I INPUT -s %s -p tcp --sport %d -j DROP", bin, serverIP, serverPort),
			fmt.Sprintf("%s -I OUTPUT -d %s -p tcp --dport %d --tcp-flags RST RST -j DROP", bin, serverIP, serverPort),
		}, nil

	case "nftables":
		if mode == "server" {
			return []string{
				fmt.Sprintf("nft add table inet %s", nftTableName),
				fmt.Sprintf("nft add chain inet %s raw_prerouting '{ type filter hook prerouting priority raw; policy accept; }'", nftTableName),
				fmt.Sprintf("nft add chain inet %s raw_output '{ type filter hook output priority raw; policy accept; }'", nftTableName),
				fmt.Sprintf("nft add chain inet %s filter_input '{ type filter hook input priority filter; policy accept; }'", nftTableName),
				fmt.Sprintf("nft add chain inet %s filter_output '{ type filter hook output priority filter; policy accept; }'", nftTableName),
				fmt.Sprintf("nft add rule inet %s raw_prerouting tcp dport %d notrack", nftTableName, serverPort),
				fmt.Sprintf("nft add rule inet %s raw_output tcp sport %d notrack", nftTableName, serverPort),
				fmt.Sprintf("nft add rule inet %s filter_input tcp dport %d drop", nftTableName, serverPort),
				fmt.Sprintf("nft add rule inet %s filter_output tcp sport %d tcp flags '&' rst == rst drop", nftTableName, serverPort),
			}, nil
		}
		ipFam := "ip"
		if isV6 {
			ipFam = "ip6"
		}
		return []string{
			fmt.Sprintf("nft add table inet %s", nftTableName),
			fmt.Sprintf("nft add chain inet %s raw_prerouting '{ type filter hook prerouting priority raw; policy accept; }'", nftTableName),
			fmt.Sprintf("nft add chain inet %s raw_output '{ type filter hook output priority raw; policy accept; }'", nftTableName),
			fmt.Sprintf("nft add chain inet %s filter_input '{ type filter hook input priority filter; policy accept; }'", nftTableName),
			fmt.Sprintf("nft add chain inet %s filter_output '{ type filter hook output priority filter; policy accept; }'", nftTableName),
			fmt.Sprintf("nft add rule inet %s raw_prerouting %s saddr %s tcp sport %d notrack", nftTableName, ipFam, serverIP, serverPort),
			fmt.Sprintf("nft add rule inet %s raw_output %s daddr %s tcp dport %d notrack", nftTableName, ipFam, serverIP, serverPort),
			fmt.Sprintf("nft add rule inet %s filter_input %s saddr %s tcp sport %d drop", nftTableName, ipFam, serverIP, serverPort),
			fmt.Sprintf("nft add rule inet %s filter_output %s daddr %s tcp dport %d tcp flags '&' rst == rst drop", nftTableName, ipFam, serverIP, serverPort),
		}, nil

	default:
		return nil, fmt.Errorf("unsupported linux backend %q (expected iptables or nftables)", backend)
	}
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

func nftPortExpr(ports []uint16) string {
	if len(ports) == 1 {
		return strconv.Itoa(int(ports[0]))
	}
	parts := make([]string, len(ports))
	for i, p := range ports {
		parts[i] = strconv.Itoa(int(p))
	}
	return "{ " + strings.Join(parts, ", ") + " }"
}

// iptPortMatchChunks splits ports into iptables-compatible match flags
// (using plain --dport/--sport for 1 port, or -m multiport in chunks of 15).
func iptPortMatchChunks(dir string, ports []uint16) []string {
	if len(ports) == 1 {
		return []string{fmt.Sprintf("--%s %d", dir, ports[0])}
	}
	const maxPerMultiport = 15
	var out []string
	for i := 0; i < len(ports); i += maxPerMultiport {
		end := i + maxPerMultiport
		if end > len(ports) {
			end = len(ports)
		}
		chunk := ports[i:end]
		if len(chunk) == 1 {
			out = append(out, fmt.Sprintf("--%s %d", dir, chunk[0]))
			continue
		}
		parts := make([]string, len(chunk))
		for j, p := range chunk {
			parts[j] = strconv.Itoa(int(p))
		}
		out = append(out, fmt.Sprintf("-m multiport --%ss %s", dir, strings.Join(parts, ",")))
	}
	return out
}

// RenderServerMultiPortRules returns standalone RST-suppression firewall commands
// for one or more server listen ports sharing a single table/chain.
func RenderServerMultiPortRules(osName, listenIP string, ports []uint16, backend string) ([]string, error) {
	normPorts, err := normalizePorts(ports)
	if err != nil {
		return nil, err
	}
	if len(normPorts) == 1 {
		return RenderRules(osName, "server", listenIP, normPorts[0], backend)
	}
	if !strings.EqualFold(osName, "linux") {
		return nil, fmt.Errorf("multi-port server firewall rules are only supported on linux, got %q", osName)
	}
	if listenIP != "" {
		ip, err := parseFirewallIP(listenIP)
		if err != nil {
			return nil, fmt.Errorf("server mode invalid listen IP %q: %w", listenIP, err)
		}
		listenIP = ip.String()
	}
	resolved, err := resolveBackend("linux", backend)
	if err != nil {
		return nil, err
	}
	isV6 := false
	isDualStack := false
	if listenIP != "" {
		if ip, err := parseFirewallIP(listenIP); err == nil {
			isV6 = ip.Is6()
			isDualStack = ip.Is6() && ip.IsUnspecified()
		}
	}
	switch resolved {
	case "nftables":
		pExpr := nftPortExpr(normPorts)
		return []string{
			fmt.Sprintf("nft add table inet %s", nftTableName),
			fmt.Sprintf("nft add chain inet %s raw_prerouting '{ type filter hook prerouting priority raw; policy accept; }'", nftTableName),
			fmt.Sprintf("nft add chain inet %s raw_output '{ type filter hook output priority raw; policy accept; }'", nftTableName),
			fmt.Sprintf("nft add chain inet %s filter_input '{ type filter hook input priority filter; policy accept; }'", nftTableName),
			fmt.Sprintf("nft add chain inet %s filter_output '{ type filter hook output priority filter; policy accept; }'", nftTableName),
			fmt.Sprintf("nft add rule inet %s raw_prerouting tcp dport %s notrack", nftTableName, pExpr),
			fmt.Sprintf("nft add rule inet %s raw_output tcp sport %s notrack", nftTableName, pExpr),
			fmt.Sprintf("nft add rule inet %s filter_input tcp dport %s drop", nftTableName, pExpr),
			fmt.Sprintf("nft add rule inet %s filter_output tcp sport %s tcp flags '&' rst == rst drop", nftTableName, pExpr),
		}, nil
	case "iptables":
		dChunks := iptPortMatchChunks("dport", normPorts)
		sChunks := iptPortMatchChunks("sport", normPorts)
		buildBin := func(bin string) []string {
			var out []string
			for _, dc := range dChunks {
				out = append(out, fmt.Sprintf("%s -t raw -I PREROUTING -p tcp %s -j CT --notrack", bin, dc))
			}
			for _, sc := range sChunks {
				out = append(out, fmt.Sprintf("%s -t raw -I OUTPUT -p tcp %s -j CT --notrack", bin, sc))
			}
			for _, dc := range dChunks {
				out = append(out, fmt.Sprintf("%s -I INPUT -p tcp %s -j DROP", bin, dc))
			}
			for _, sc := range sChunks {
				out = append(out, fmt.Sprintf("%s -I OUTPUT -p tcp %s --tcp-flags RST RST -j DROP", bin, sc))
			}
			return out
		}
		if isDualStack {
			return append(buildBin("iptables"), buildBin("ip6tables")...), nil
		}
		bin := "iptables"
		if isV6 {
			bin = "ip6tables"
		}
		return buildBin(bin), nil
	default:
		return nil, fmt.Errorf("unsupported linux backend %q (expected iptables or nftables)", resolved)
	}
}

// NewServerMultiPortManager creates a standalone RST-suppression firewall Manager
// covering one or more server listen ports.
func NewServerMultiPortManager(osName, listenIP string, ports []uint16, backend string, execFn func(cmd string) error) (*Manager, error) {
	normPorts, err := normalizePorts(ports)
	if err != nil {
		return nil, err
	}
	if len(normPorts) == 1 {
		return NewManager(osName, "server", listenIP, normPorts[0], backend, execFn)
	}
	osNameLower := strings.ToLower(osName)
	if strings.EqualFold(backend, "auto") {
		if osNameLower != "linux" {
			return nil, fmt.Errorf("multi-port server firewall rules are only supported on linux, got %q", osNameLower)
		}
		cands, err := detectLinuxCandidates(lookPathWithSbin)
		if err != nil {
			return nil, err
		}
		primary, err := NewServerMultiPortManager(osNameLower, listenIP, normPorts, cands[0], execFn)
		if err != nil {
			return nil, err
		}
		if len(cands) > 1 {
			if fb, err := NewServerMultiPortManager(osNameLower, listenIP, normPorts, cands[1], execFn); err == nil {
				primary.fallback = fb
			}
		}
		return primary, nil
	}
	resolved, err := resolveBackend(osNameLower, backend)
	if err != nil {
		return nil, err
	}
	applyRules, err := RenderServerMultiPortRules(osNameLower, listenIP, normPorts, resolved)
	if err != nil {
		return nil, err
	}
	var cleanupRules []string
	switch resolved {
	case "nftables":
		cleanupRules = []string{fmt.Sprintf("nft delete table inet %s", nftTableName)}
	case "iptables":
		cleanupRules = make([]string, len(applyRules))
		for i, r := range applyRules {
			cleanupRules[i] = strings.Replace(r, " -I ", " -D ", 1)
		}
	default:
		return nil, fmt.Errorf("unsupported linux backend %q (expected iptables or nftables)", resolved)
	}
	if execFn == nil {
		execFn = defaultExec(osNameLower)
	}
	bestEffort := false
	if resolved == "iptables" && listenIP != "" {
		if ip, err := parseFirewallIP(listenIP); err == nil && ip.Is6() && ip.IsUnspecified() {
			bestEffort = true
		}
	}
	return &Manager{
		osName:       osNameLower,
		backend:      resolved,
		bestEffortV4: bestEffort,
		applySplit:   len(applyRules) / 2,
		cleanSplit:   len(cleanupRules) / 2,
		applyRules:   applyRules,
		cleanupRules: cleanupRules,
		execFn:       execFn,
	}, nil
}

// RenderSharePortRules returns Linux firewall commands for kernel-native port sharing
// (share_port: true), allowing an existing TCP service on port (e.g. Caddy on :443) to
// keep handling all unauthenticated traffic natively in the kernel while diverting only
// authenticated kcp-over-tcp flows to rawlink. Uses --queue-bypass / `queue ... bypass`
// so the existing service stays reachable even if kcp-over-tcp stops unexpectedly.
func RenderSharePortRules(osName, listenIP string, port, queueNum uint16, backend string) ([]string, error) {
	return RenderSharePortMultiRules(osName, listenIP, []uint16{port}, queueNum, backend)
}

// RenderSharePortMultiRules returns Linux firewall commands for kernel-native port
// sharing across one or more server ports sharing a single NFQUEUE number.
func RenderSharePortMultiRules(osName, listenIP string, ports []uint16, queueNum uint16, backend string) ([]string, error) {
	if !strings.EqualFold(osName, "linux") {
		return nil, fmt.Errorf("share_port firewall rules are only supported on linux, got %q", osName)
	}
	normPorts, err := normalizePorts(ports)
	if err != nil {
		return nil, err
	}
	if queueNum == 0 {
		queueNum = 4430
	}
	resolved, err := resolveBackend("linux", backend)
	if err != nil {
		return nil, err
	}
	isV6 := false
	isDualStack := false
	ipStr := ""
	if listenIP != "" {
		ip, err := parseFirewallIP(listenIP)
		if err != nil {
			return nil, fmt.Errorf("invalid listen IP %q: %w", listenIP, err)
		}
		isV6 = ip.Is6()
		isDualStack = ip.Is6() && ip.IsUnspecified()
		if !ip.IsUnspecified() {
			ipStr = ip.String()
		}
	}
	switch resolved {
	case "nftables":
		pExpr := nftPortExpr(normPorts)
		wantV4 := ipStr == "" || !isV6
		wantV6 := ipStr == "" || isV6
		inMatch := ""
		outMatch := ""
		if ipStr != "" {
			fam := "ip"
			if isV6 {
				fam = "ip6"
			}
			inMatch = fmt.Sprintf("%s daddr %s ", fam, ipStr)
			outMatch = fmt.Sprintf("%s saddr %s ", fam, ipStr)
		}
		rules := []string{
			fmt.Sprintf("nft add table inet %s", nftShareTable),
			fmt.Sprintf("nft add chain inet %s filter_input '{ type filter hook input priority filter; policy accept; }'", nftShareTable),
			fmt.Sprintf("nft add chain inet %s filter_output '{ type filter hook output priority filter; policy accept; }'", nftShareTable),
		}
		if wantV4 {
			rules = append(rules, fmt.Sprintf("nft add set inet %s hijack_v4 '{ type ipv4_addr . inet_service . inet_service; size 65535; flags dynamic,timeout; timeout 5m; }'", nftShareTable))
		}
		if wantV6 {
			rules = append(rules, fmt.Sprintf("nft add set inet %s hijack_v6 '{ type ipv6_addr . inet_service . inet_service; size 65535; flags dynamic,timeout; timeout 5m; }'", nftShareTable))
		}
		rules = append(rules,
			fmt.Sprintf(`nft add rule inet %s filter_input iifname "lo" return`, nftShareTable),
			fmt.Sprintf("nft add rule inet %s filter_input %stcp dport %s meta mark 0x%x ct mark set 0x%x accept", nftShareTable, inMatch, pExpr, MarkSharePass, MarkSharePass),
		)
		if wantV4 {
			rules = append(rules, fmt.Sprintf("nft 'add rule inet %s filter_input %stcp dport %s meta mark 0x%x update @hijack_v4 { ip saddr . tcp sport . tcp dport timeout 5m } ct mark set 0x%x drop'", nftShareTable, inMatch, pExpr, MarkShareHijack, MarkShareHijack))
		}
		if wantV6 {
			rules = append(rules, fmt.Sprintf("nft 'add rule inet %s filter_input %stcp dport %s meta mark 0x%x update @hijack_v6 { ip6 saddr . tcp sport . tcp dport timeout 5m } ct mark set 0x%x drop'", nftShareTable, inMatch, pExpr, MarkShareHijack, MarkShareHijack))
		}
		rules = append(rules,
			fmt.Sprintf("nft add rule inet %s filter_input %stcp dport %s meta mark 0x%x ct mark set 0x%x drop", nftShareTable, inMatch, pExpr, MarkShareHijack, MarkShareHijack),
		)
		// Separate SYN delete rules BEFORE @hijack drop and SYN accept so NFT_BREAK
		// on a non-existent set element never skips accepting the new SYN.
		if wantV4 {
			rules = append(rules, fmt.Sprintf("nft 'add rule inet %s filter_input %stcp dport %s tcp flags & (fin|syn|rst|ack) == syn delete @hijack_v4 { ip saddr . tcp sport . tcp dport }'", nftShareTable, inMatch, pExpr))
		}
		if wantV6 {
			rules = append(rules, fmt.Sprintf("nft 'add rule inet %s filter_input %stcp dport %s tcp flags & (fin|syn|rst|ack) == syn delete @hijack_v6 { ip6 saddr . tcp sport . tcp dport }'", nftShareTable, inMatch, pExpr))
		}
		rules = append(rules,
			fmt.Sprintf("nft 'add rule inet %s filter_input %stcp dport %s tcp flags & (fin|syn|rst|ack) == syn ct mark set 0 accept'", nftShareTable, inMatch, pExpr),
		)
		// Fast-path @hijack kernel drop + 5m refresh before ct mark, fin|rst, and queue.
		if wantV4 {
			rules = append(rules, fmt.Sprintf("nft 'add rule inet %s filter_input %stcp dport %s ip saddr . tcp sport . tcp dport @hijack_v4 update @hijack_v4 { ip saddr . tcp sport . tcp dport timeout 5m } drop'", nftShareTable, inMatch, pExpr))
		}
		if wantV6 {
			rules = append(rules, fmt.Sprintf("nft 'add rule inet %s filter_input %stcp dport %s ip6 saddr . tcp sport . tcp dport @hijack_v6 update @hijack_v6 { ip6 saddr . tcp sport . tcp dport timeout 5m } drop'", nftShareTable, inMatch, pExpr))
		}
		rules = append(rules,
			fmt.Sprintf("nft add rule inet %s filter_input %stcp dport %s ct mark 0x%x accept", nftShareTable, inMatch, pExpr, MarkSharePass),
			fmt.Sprintf("nft add rule inet %s filter_input %stcp dport %s ct mark 0x%x drop", nftShareTable, inMatch, pExpr, MarkShareHijack),
			fmt.Sprintf("nft 'add rule inet %s filter_input %stcp dport %s tcp flags & (fin|rst) != 0 accept'", nftShareTable, inMatch, pExpr),
			fmt.Sprintf("nft add rule inet %s filter_input %stcp dport %s meta mark 0 queue num %d bypass", nftShareTable, inMatch, pExpr, queueNum),
			fmt.Sprintf(`nft add rule inet %s filter_output oifname "lo" return`, nftShareTable),
		)
		if wantV4 {
			rules = append(rules, fmt.Sprintf("nft 'add rule inet %s filter_output %stcp sport %s ip daddr . tcp dport . tcp sport @hijack_v4 drop'", nftShareTable, outMatch, pExpr))
		}
		if wantV6 {
			rules = append(rules, fmt.Sprintf("nft 'add rule inet %s filter_output %stcp sport %s ip6 daddr . tcp dport . tcp sport @hijack_v6 drop'", nftShareTable, outMatch, pExpr))
		}
		rules = append(rules,
			fmt.Sprintf("nft add rule inet %s filter_output %stcp sport %s ct mark 0x%x drop", nftShareTable, outMatch, pExpr, MarkShareHijack),
		)
		return rules, nil
	case "iptables":
		dChunks := iptPortMatchChunks("dport", normPorts)
		sChunks := iptPortMatchChunks("sport", normPorts)
		buildBin := func(bin string) []string {
			dMatch := ""
			sMatch := ""
			if ipStr != "" {
				dMatch = fmt.Sprintf("-d %s ", ipStr)
				sMatch = fmt.Sprintf("-s %s ", ipStr)
			}
			rules := []string{
				fmt.Sprintf("%s -N %s 2>/dev/null || %s -F %s", bin, iptShareChain, bin, iptShareChain),
				fmt.Sprintf("%s -A %s -m mark --mark 0x%x -j CONNMARK --set-mark 0x%x", bin, iptShareChain, MarkSharePass, MarkSharePass),
				fmt.Sprintf("%s -A %s -m mark --mark 0x%x -j ACCEPT", bin, iptShareChain, MarkSharePass),
				fmt.Sprintf("%s -A %s -m mark --mark 0x%x -j CONNMARK --set-mark 0x%x", bin, iptShareChain, MarkShareHijack, MarkShareHijack),
				fmt.Sprintf("%s -A %s -m mark --mark 0x%x -j DROP", bin, iptShareChain, MarkShareHijack),
				fmt.Sprintf("%s -A %s -m connmark --mark 0x%x -j ACCEPT", bin, iptShareChain, MarkSharePass),
				fmt.Sprintf("%s -A %s -m connmark --mark 0x%x -j DROP", bin, iptShareChain, MarkShareHijack),
				fmt.Sprintf("%s -A %s -p tcp --tcp-flags FIN,SYN,RST,ACK SYN -j CONNMARK --set-mark 0", bin, iptShareChain),
				fmt.Sprintf("%s -A %s -p tcp --tcp-flags FIN,SYN,RST,ACK SYN -j ACCEPT", bin, iptShareChain),
				fmt.Sprintf("%s -A %s -p tcp --tcp-flags FIN FIN -j ACCEPT", bin, iptShareChain),
				fmt.Sprintf("%s -A %s -p tcp --tcp-flags RST RST -j ACCEPT", bin, iptShareChain),
				fmt.Sprintf("%s -A %s -m mark --mark 0 -j NFQUEUE --queue-num %d --queue-bypass", bin, iptShareChain, queueNum),
			}
			for _, dc := range dChunks {
				rules = append(rules, fmt.Sprintf("%s -I INPUT ! -i lo %s-p tcp %s -j %s", bin, dMatch, dc, iptShareChain))
			}
			for _, sc := range sChunks {
				rules = append(rules, fmt.Sprintf("%s -I OUTPUT ! -o lo %s-p tcp %s -m connmark --mark 0x%x -j DROP", bin, sMatch, sc, MarkShareHijack))
			}
			return rules
		}
		if isDualStack {
			return append(buildBin("iptables"), buildBin("ip6tables")...), nil
		}
		bin := "iptables"
		if isV6 {
			bin = "ip6tables"
		}
		return buildBin(bin), nil
	default:
		return nil, fmt.Errorf("unsupported linux backend %q (expected iptables or nftables)", resolved)
	}
}

// RenderSharePortCleanupRules returns shell commands to remove share_port firewall rules.
func RenderSharePortCleanupRules(osName, listenIP string, port, queueNum uint16, backend string) ([]string, error) {
	return RenderSharePortMultiCleanupRules(osName, listenIP, []uint16{port}, queueNum, backend)
}

// RenderSharePortMultiCleanupRules returns shell commands to remove multi-port share_port rules.
func RenderSharePortMultiCleanupRules(osName, listenIP string, ports []uint16, queueNum uint16, backend string) ([]string, error) {
	if !strings.EqualFold(osName, "linux") {
		return nil, fmt.Errorf("share_port firewall rules are only supported on linux, got %q", osName)
	}
	normPorts, err := normalizePorts(ports)
	if err != nil {
		return nil, err
	}
	resolved, err := resolveBackend("linux", backend)
	if err != nil {
		return nil, err
	}
	isV6 := false
	isDualStack := false
	ipStr := ""
	if listenIP != "" {
		ip, err := parseFirewallIP(listenIP)
		if err != nil {
			return nil, fmt.Errorf("invalid listen IP %q: %w", listenIP, err)
		}
		isV6 = ip.Is6()
		isDualStack = ip.Is6() && ip.IsUnspecified()
		if !ip.IsUnspecified() {
			ipStr = ip.String()
		}
	}
	switch resolved {
	case "nftables":
		return []string{fmt.Sprintf("nft delete table inet %s", nftShareTable)}, nil
	case "iptables":
		dChunks := iptPortMatchChunks("dport", normPorts)
		sChunks := iptPortMatchChunks("sport", normPorts)
		cleanBin := func(bin string) []string {
			dMatch := ""
			sMatch := ""
			if ipStr != "" {
				dMatch = fmt.Sprintf("-d %s ", ipStr)
				sMatch = fmt.Sprintf("-s %s ", ipStr)
			}
			var rules []string
			for _, dc := range dChunks {
				rules = append(rules, fmt.Sprintf("%s -D INPUT ! -i lo %s-p tcp %s -j %s", bin, dMatch, dc, iptShareChain))
			}
			for _, sc := range sChunks {
				rules = append(rules, fmt.Sprintf("%s -D OUTPUT ! -o lo %s-p tcp %s -m connmark --mark 0x%x -j DROP", bin, sMatch, sc, MarkShareHijack))
			}
			rules = append(rules,
				fmt.Sprintf("%s -F %s", bin, iptShareChain),
				fmt.Sprintf("%s -X %s", bin, iptShareChain),
			)
			return rules
		}
		if isDualStack {
			return append(cleanBin("iptables"), cleanBin("ip6tables")...), nil
		}
		bin := "iptables"
		if isV6 {
			bin = "ip6tables"
		}
		return cleanBin(bin), nil
	default:
		return nil, fmt.Errorf("unsupported linux backend %q (expected iptables or nftables)", resolved)
	}
}

// NewSharePortManager creates a firewall Manager for kernel-native port sharing (share_port: true).
func NewSharePortManager(osName, listenIP string, port, queueNum uint16, backend string, execFn func(cmd string) error) (*Manager, error) {
	return NewSharePortMultiManager(osName, listenIP, []uint16{port}, queueNum, backend, execFn)
}

// renderSharePortMultiNFTLegacyRules emits a ct-mark-only nftables ruleset
// compatible with older Linux kernels (< 5.3) lacking dynamic timeout sets or
// packet-path `delete @set`.
func renderSharePortMultiNFTLegacyRules(listenIP string, normPorts []uint16, queueNum uint16) ([]string, error) {
	if queueNum == 0 {
		queueNum = 4430
	}
	isV6 := false
	ipStr := ""
	if listenIP != "" {
		ip, err := parseFirewallIP(listenIP)
		if err != nil {
			return nil, fmt.Errorf("invalid listen IP %q: %w", listenIP, err)
		}
		isV6 = ip.Is6()
		if !ip.IsUnspecified() {
			ipStr = ip.String()
		}
	}
	pExpr := nftPortExpr(normPorts)
	inMatch := ""
	outMatch := ""
	if ipStr != "" {
		fam := "ip"
		if isV6 {
			fam = "ip6"
		}
		inMatch = fmt.Sprintf("%s daddr %s ", fam, ipStr)
		outMatch = fmt.Sprintf("%s saddr %s ", fam, ipStr)
	}
	return []string{
		fmt.Sprintf("nft add table inet %s", nftShareTable),
		fmt.Sprintf("nft add chain inet %s filter_input '{ type filter hook input priority filter; policy accept; }'", nftShareTable),
		fmt.Sprintf("nft add chain inet %s filter_output '{ type filter hook output priority filter; policy accept; }'", nftShareTable),
		fmt.Sprintf(`nft add rule inet %s filter_input iifname "lo" return`, nftShareTable),
		fmt.Sprintf("nft add rule inet %s filter_input %stcp dport %s meta mark 0x%x ct mark set 0x%x accept", nftShareTable, inMatch, pExpr, MarkSharePass, MarkSharePass),
		fmt.Sprintf("nft add rule inet %s filter_input %stcp dport %s meta mark 0x%x ct mark set 0x%x drop", nftShareTable, inMatch, pExpr, MarkShareHijack, MarkShareHijack),
		fmt.Sprintf("nft add rule inet %s filter_input %stcp dport %s ct mark 0x%x accept", nftShareTable, inMatch, pExpr, MarkSharePass),
		fmt.Sprintf("nft add rule inet %s filter_input %stcp dport %s ct mark 0x%x drop", nftShareTable, inMatch, pExpr, MarkShareHijack),
		fmt.Sprintf("nft 'add rule inet %s filter_input %stcp dport %s tcp flags & (fin|syn|rst|ack) == syn ct mark set 0 accept'", nftShareTable, inMatch, pExpr),
		fmt.Sprintf("nft 'add rule inet %s filter_input %stcp dport %s tcp flags & (fin|rst) != 0 accept'", nftShareTable, inMatch, pExpr),
		fmt.Sprintf("nft add rule inet %s filter_input %stcp dport %s meta mark 0 queue num %d bypass", nftShareTable, inMatch, pExpr, queueNum),
		fmt.Sprintf(`nft add rule inet %s filter_output oifname "lo" return`, nftShareTable),
		fmt.Sprintf("nft add rule inet %s filter_output %stcp sport %s ct mark 0x%x drop", nftShareTable, outMatch, pExpr, MarkShareHijack),
	}, nil
}

func appendFallback(head, next *Manager) {
	if head == nil || next == nil {
		return
	}
	cur := head
	for cur.fallback != nil {
		cur = cur.fallback
	}
	cur.fallback = next
}

func newAutoSharePortMultiManager(osName, listenIP string, ports []uint16, queueNum uint16, execFn func(cmd string) error, lookPath func(string) (string, error)) (*Manager, error) {
	osNameLower := strings.ToLower(osName)
	if osNameLower != "linux" {
		return nil, fmt.Errorf("share_port firewall rules are only supported on linux, got %q", osNameLower)
	}
	cands, err := detectLinuxCandidates(lookPath)
	if err != nil {
		return nil, err
	}
	primary, err := NewSharePortMultiManager(osNameLower, listenIP, ports, queueNum, cands[0], execFn)
	if err != nil {
		return nil, err
	}
	if len(cands) > 1 {
		if fb, err := NewSharePortMultiManager(osNameLower, listenIP, ports, queueNum, cands[1], execFn); err == nil {
			appendFallback(primary, fb)
		}
	}
	return primary, nil
}

// NewSharePortMultiManager creates a firewall Manager for multi-port kernel-native port sharing.
func NewSharePortMultiManager(osName, listenIP string, ports []uint16, queueNum uint16, backend string, execFn func(cmd string) error) (*Manager, error) {
	osNameLower := strings.ToLower(osName)
	if strings.EqualFold(backend, "auto") {
		return newAutoSharePortMultiManager(osNameLower, listenIP, ports, queueNum, execFn, lookPathWithSbin)
	}
	applyRules, err := RenderSharePortMultiRules(osNameLower, listenIP, ports, queueNum, backend)
	if err != nil {
		return nil, err
	}
	cleanupRules, err := RenderSharePortMultiCleanupRules(osNameLower, listenIP, ports, queueNum, backend)
	if err != nil {
		return nil, err
	}
	if backend == "" {
		backend = DefaultBackend(osNameLower)
	}
	if execFn == nil {
		execFn = defaultExec(osNameLower)
	}
	resolvedBackend := strings.ToLower(backend)
	bestEffort := false
	if resolvedBackend == "iptables" && listenIP != "" {
		if ip, err := parseFirewallIP(listenIP); err == nil && ip.Is6() && ip.IsUnspecified() {
			bestEffort = true
		}
	}
	mgr := &Manager{
		osName:           osNameLower,
		backend:          resolvedBackend,
		bestEffortV4:     bestEffort,
		dynamicHijackSet: resolvedBackend == "nftables",
		applySplit:       len(applyRules) / 2,
		cleanSplit:       len(cleanupRules) / 2,
		applyRules:       applyRules,
		cleanupRules:     cleanupRules,
		execFn:           execFn,
	}
	if resolvedBackend == "nftables" {
		if normPorts, err := normalizePorts(ports); err == nil {
			if legacyRules, err := renderSharePortMultiNFTLegacyRules(listenIP, normPorts, queueNum); err == nil {
				appendFallback(mgr, &Manager{
					osName:       osNameLower,
					backend:      "nftables",
					applyRules:   legacyRules,
					cleanupRules: cleanupRules,
					execFn:       execFn,
				})
			}
		}
	}
	return mgr, nil
}

// RenderCleanupRules returns shell commands to remove previously installed rules.
func RenderCleanupRules(osName, mode, serverIP string, serverPort uint16, backend string) ([]string, error) {
	osName = strings.ToLower(osName)
	resolvedBackend, err := resolveBackend(osName, backend)
	if err != nil {
		return nil, err
	}
	backend = resolvedBackend

	rules, err := RenderRules(osName, mode, serverIP, serverPort, backend)
	if err != nil {
		return nil, err
	}

	switch backend {
	case "iptables":
		out := make([]string, len(rules))
		for i, r := range rules {
			out[i] = strings.Replace(r, " -I ", " -D ", 1)
		}
		return out, nil
	case "nftables":
		return []string{
			fmt.Sprintf("nft delete table inet %s", nftTableName),
		}, nil
	case "pf":
		return pfCleanupRules(), nil
	case "netsh":
		return []string{
			fmt.Sprintf(`netsh advfirewall firewall delete rule name="%s"`, winRuleInName),
			fmt.Sprintf(`netsh advfirewall firewall delete rule name="%s"`, winRuleOutName),
		}, nil
	default:
		return nil, fmt.Errorf("unsupported backend %q", backend)
	}
}

type Manager struct {
	osName           string
	backend          string
	bestEffortV4     bool // dual-stack iptables: tolerate IPv4-only or IPv6-only hosts
	dynamicHijackSet bool // true only when nftables dynamic @hijack_v4/@hijack_v6 sets are active
	applySplit       int  // number of IPv4 rules in applyRules when bestEffortV4 is true
	cleanSplit       int  // number of IPv4 rules in cleanupRules when bestEffortV4 is true
	applyRules       []string
	cleanupRules     []string
	appliedClean     []string
	execFn           func(cmd string) error
	fallback         *Manager
}

// Backend returns the active firewall backend name (updated if auto-fallback occurs during Apply).
func (m *Manager) Backend() string {
	return m.backend
}

// HasDynamicHijackSet reports whether dynamic nftables @hijack_v4/@hijack_v6 drop sets are active.
func (m *Manager) HasDynamicHijackSet() bool {
	return m != nil && m.dynamicHijackSet
}

func newAutoManager(osName, mode, serverIP string, serverPort uint16, execFn func(cmd string) error, lookPath func(string) (string, error)) (*Manager, error) {
	osNameLower := strings.ToLower(osName)
	if osNameLower != "linux" {
		b, err := DetectBackend(osNameLower)
		if err != nil {
			return nil, err
		}
		return NewManager(osNameLower, mode, serverIP, serverPort, b, execFn)
	}
	cands, err := detectLinuxCandidates(lookPath)
	if err != nil {
		return nil, err
	}
	primary, err := NewManager(osNameLower, mode, serverIP, serverPort, cands[0], execFn)
	if err != nil {
		return nil, err
	}
	if len(cands) > 1 {
		if fb, err := NewManager(osNameLower, mode, serverIP, serverPort, cands[1], execFn); err == nil {
			primary.fallback = fb
		}
	}
	return primary, nil
}

func NewManager(osName, mode, serverIP string, serverPort uint16, backend string, execFn func(cmd string) error) (*Manager, error) {
	if strings.EqualFold(backend, "auto") {
		return newAutoManager(osName, mode, serverIP, serverPort, execFn, lookPathWithSbin)
	}
	applyRules, err := RenderRules(osName, mode, serverIP, serverPort, backend)
	if err != nil {
		return nil, err
	}
	cleanupRules, err := RenderCleanupRules(osName, mode, serverIP, serverPort, backend)
	if err != nil {
		return nil, err
	}
	if backend == "" {
		backend = DefaultBackend(osName)
	}
	if execFn == nil {
		execFn = defaultExec(osName)
	}
	bestEffort := false
	if strings.ToLower(backend) == "iptables" && mode == "server" && serverIP != "" {
		if ip, err := parseFirewallIP(serverIP); err == nil && ip.Is6() && ip.IsUnspecified() {
			bestEffort = true
		}
	}
	return &Manager{
		osName:       strings.ToLower(osName),
		backend:      strings.ToLower(backend),
		bestEffortV4: bestEffort,
		applyRules:   applyRules,
		cleanupRules: cleanupRules,
		execFn:       execFn,
	}, nil
}

type Target struct {
	IP   string
	Port uint16
}

// RenderMultiClientRules returns shell commands to install RST-suppression rules
// covering one or more client endpoints without clobbering shared tables/anchors.
func RenderMultiClientRules(osName string, targets []Target, backend string) ([]string, error) {
	mgr, err := NewMultiClientManager(osName, targets, backend, nil)
	if err != nil {
		return nil, err
	}
	return append([]string(nil), mgr.applyRules...), nil
}

func newAutoMultiClientManager(osName string, targets []Target, execFn func(cmd string) error, lookPath func(string) (string, error)) (*Manager, error) {
	osNameLower := strings.ToLower(osName)
	if osNameLower != "linux" {
		b, err := DetectBackend(osNameLower)
		if err != nil {
			return nil, err
		}
		return NewMultiClientManager(osNameLower, targets, b, execFn)
	}
	cands, err := detectLinuxCandidates(lookPath)
	if err != nil {
		return nil, err
	}
	primary, err := NewMultiClientManager(osNameLower, targets, cands[0], execFn)
	if err != nil {
		return nil, err
	}
	if len(cands) > 1 {
		if fb, err := NewMultiClientManager(osNameLower, targets, cands[1], execFn); err == nil {
			primary.fallback = fb
		}
	}
	return primary, nil
}

// NewMultiClientManager creates a firewall Manager covering one or more client server endpoints
// without clobbering shared nftables tables across endpoints.
func NewMultiClientManager(osName string, targets []Target, backend string, execFn func(cmd string) error) (*Manager, error) {
	if len(targets) == 0 {
		return nil, errors.New("at least one target is required")
	}
	if strings.EqualFold(backend, "auto") {
		return newAutoMultiClientManager(osName, targets, execFn, lookPathWithSbin)
	}
	if len(targets) == 1 {
		return NewManager(osName, "client", targets[0].IP, targets[0].Port, backend, execFn)
	}

	osNameLower := strings.ToLower(osName)
	backendLower := strings.ToLower(backend)
	if backendLower == "" {
		backendLower = DefaultBackend(osNameLower)
	}
	if execFn == nil {
		execFn = defaultExec(osNameLower)
	}

	var applyRules, cleanupRules []string
	switch backendLower {
	case "pf":
		if osNameLower != "darwin" {
			return nil, fmt.Errorf("pf backend is only supported on darwin, got %q", osNameLower)
		}
		for _, t := range targets {
			if _, err := parseFirewallIP(t.IP); err != nil || t.Port == 0 {
				return nil, fmt.Errorf("invalid pf target %s:%d", t.IP, t.Port)
			}
		}
		// A single anchor load must carry every endpoint (each -f replaces the anchor).
		applyRules = renderPFRules(targets)
		cleanupRules = pfCleanupRules()
	case "nftables":
		applyRules = append(applyRules,
			fmt.Sprintf("nft add table inet %s", nftTableName),
			fmt.Sprintf("nft add chain inet %s raw_prerouting '{ type filter hook prerouting priority raw; policy accept; }'", nftTableName),
			fmt.Sprintf("nft add chain inet %s raw_output '{ type filter hook output priority raw; policy accept; }'", nftTableName),
			fmt.Sprintf("nft add chain inet %s filter_input '{ type filter hook input priority filter; policy accept; }'", nftTableName),
			fmt.Sprintf("nft add chain inet %s filter_output '{ type filter hook output priority filter; policy accept; }'", nftTableName),
		)
		for _, t := range targets {
			ip, err := parseFirewallIP(t.IP)
			if err != nil || t.Port == 0 {
				return nil, fmt.Errorf("invalid nftables target %s:%d", t.IP, t.Port)
			}
			ipFam := "ip"
			if ip.Is6() {
				ipFam = "ip6"
			}
			applyRules = append(applyRules,
				fmt.Sprintf("nft add rule inet %s raw_prerouting %s saddr %s tcp sport %d notrack", nftTableName, ipFam, ip.String(), t.Port),
				fmt.Sprintf("nft add rule inet %s raw_output %s daddr %s tcp dport %d notrack", nftTableName, ipFam, ip.String(), t.Port),
				fmt.Sprintf("nft add rule inet %s filter_input %s saddr %s tcp sport %d drop", nftTableName, ipFam, ip.String(), t.Port),
				fmt.Sprintf("nft add rule inet %s filter_output %s daddr %s tcp dport %d tcp flags '&' rst == rst drop", nftTableName, ipFam, ip.String(), t.Port),
			)
		}
		cleanupRules = []string{fmt.Sprintf("nft delete table inet %s", nftTableName)}
	default:
		for i, t := range targets {
			r, err := RenderRules(osNameLower, "client", t.IP, t.Port, backendLower)
			if err != nil {
				return nil, err
			}
			c, err := RenderCleanupRules(osNameLower, "client", t.IP, t.Port, backendLower)
			if err != nil {
				return nil, err
			}
			if backendLower == "netsh" {
				suffix := fmt.Sprintf("-%d", i+1)
				for j := range r {
					r[j] = strings.Replace(r[j], winRuleInName, winRuleInName+suffix, 1)
					r[j] = strings.Replace(r[j], winRuleOutName, winRuleOutName+suffix, 1)
				}
				for j := range c {
					c[j] = strings.Replace(c[j], winRuleInName, winRuleInName+suffix, 1)
					c[j] = strings.Replace(c[j], winRuleOutName, winRuleOutName+suffix, 1)
				}
			}
			applyRules = append(applyRules, r...)
			cleanupRules = append(cleanupRules, c...)
		}
	}

	return &Manager{
		osName:       osNameLower,
		backend:      backendLower,
		applyRules:   applyRules,
		cleanupRules: cleanupRules,
		execFn:       execFn,
	}, nil
}

func (m *Manager) applyOnce() error {
	// Dual-stack iptables server mode: apply IPv4 (iptables) and IPv6 (ip6tables)
	// rule groups independently so IPv4-only hosts (without ip6tables/IPv6) and
	// IPv6-only hosts (without iptables) both succeed cleanly.
	if m.bestEffortV4 && len(m.applyRules) > 0 {
		aSplit := m.applySplit
		cSplit := m.cleanSplit
		if aSplit <= 0 {
			aSplit = len(m.applyRules) / 2
		}
		if cSplit <= 0 {
			cSplit = len(m.cleanupRules) / 2
		}
		var v4Err, v6Err error
		v4Applied := make([]string, 0, cSplit)
		for i := 0; i < aSplit; i++ {
			if err := m.execFn(m.applyRules[i]); err != nil {
				v4Err = err
				for _, c := range v4Applied {
					_ = m.execFn(c)
				}
				v4Applied = nil
				break
			}
		}
		if v4Err == nil {
			v4Applied = append(v4Applied, m.cleanupRules[:cSplit]...)
		}
		v6Applied := make([]string, 0, len(m.cleanupRules)-cSplit)
		for i := aSplit; i < len(m.applyRules); i++ {
			if err := m.execFn(m.applyRules[i]); err != nil {
				v6Err = err
				break
			}
		}
		if v6Err == nil {
			v6Applied = append(v6Applied, m.cleanupRules[cSplit:]...)
		}
		m.appliedClean = append(v4Applied, v6Applied...)
		if v4Err != nil && v6Err != nil {
			return fmt.Errorf("apply dual-stack firewall failed (iptables: %v; ip6tables: %v)", v4Err, v6Err)
		}
		return nil
	}

	// Pre-clean stale rules on Windows/nftables for idempotency.
	if m.backend == "netsh" || m.backend == "nftables" {
		for _, cmd := range m.cleanupRules {
			_ = m.execFn(cmd)
		}
	}
	for _, cmd := range m.applyRules {
		if err := m.execFn(cmd); err != nil {
			return fmt.Errorf("apply firewall rule %q: %w", cmd, err)
		}
	}
	return nil
}

func (m *Manager) Apply() error {
	if m.fallback == nil {
		return m.applyOnce()
	}
	var errs []string
	for cur := m; cur != nil; cur = cur.fallback {
		err := cur.applyOnce()
		if err == nil {
			if cur != m {
				m.backend = cur.backend
				m.bestEffortV4 = cur.bestEffortV4
				m.dynamicHijackSet = cur.dynamicHijackSet
				m.applySplit = cur.applySplit
				m.cleanSplit = cur.cleanSplit
				m.applyRules = cur.applyRules
				m.cleanupRules = cur.cleanupRules
				m.appliedClean = cur.appliedClean
			}
			m.fallback = nil
			return nil
		}
		errs = append(errs, fmt.Sprintf("%s: %v", cur.backend, err))
		if cur.backend == "nftables" {
			_ = cur.Cleanup()
		}
	}
	return fmt.Errorf("apply firewall failed (%s)", strings.Join(errs, "; "))
}

func (m *Manager) Cleanup() error {
	rules := m.cleanupRules
	if m.bestEffortV4 && len(m.appliedClean) > 0 {
		rules = m.appliedClean
	}
	var errs []string
	for _, cmd := range rules {
		if err := m.execFn(cmd); err != nil {
			errs = append(errs, fmt.Sprintf("%s (%v)", cmd, err))
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("cleanup firewall rules failed: %s", strings.Join(errs, "; "))
	}
	return nil
}

func defaultExec(osName string) func(string) error {
	return func(cmdStr string) error {
		var c *exec.Cmd
		if strings.EqualFold(osName, "windows") {
			c = exec.Command("cmd", "/C", cmdStr)
		} else {
			wrapped := iptablesIdempotentCmd(cmdStr)
			c = exec.Command("sh", "-c", `export PATH="/usr/sbin:/sbin:$PATH"; `+wrapped)
		}
		out, err := c.CombinedOutput()
		if err != nil {
			return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
		}
		return nil
	}
}
