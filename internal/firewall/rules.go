package firewall

import (
	"errors"
	"fmt"
	"net"
	"os/exec"
	"strings"
)

const (
	winRuleInName  = "kcp-over-tcp-in"
	winRuleOutName = "kcp-over-tcp-out"
	nftTableName   = "kcp_over_tcp"
	// pfAnchor lives under the stock macOS `anchor "com.apple/*"` hook in
	// /etc/pf.conf, so loading it never touches the user's main ruleset.
	pfAnchor = "com.apple/kcp-over-tcp"
)

// DefaultBackend returns the default firewall backend for an OS.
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

// renderPFRules returns commands that (re)load the kcp-over-tcp pf anchor with
// RST-suppression rules for all targets and make sure pf is enabled.
// BPF taps frames before pf, and BPF-injected frames bypass pf, so blocking the
// flow at pf only hides it from the macOS TCP stack (no kernel RSTs).
func renderPFRules(targets []Target) []string {
	var lines []string
	for _, t := range targets {
		lines = append(lines,
			fmt.Sprintf("'block drop in quick proto tcp from %s port %d to any'", t.IP, t.Port),
			fmt.Sprintf("'block drop out quick proto tcp from any to %s port %d'", t.IP, t.Port),
		)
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
		ip := net.ParseIP(serverIP)
		if ip == nil || ip.To4() == nil {
			return nil, fmt.Errorf("client mode requires valid IPv4 serverIP, got %q", serverIP)
		}
	}

	osName = strings.ToLower(osName)
	backend = strings.ToLower(backend)
	if backend == "" {
		backend = DefaultBackend(osName)
	}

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
	switch backend {
	case "iptables":
		if mode == "server" {
			return []string{
				fmt.Sprintf("iptables -t raw -I PREROUTING -p tcp --dport %d -j CT --notrack", serverPort),
				fmt.Sprintf("iptables -t raw -I OUTPUT -p tcp --sport %d -j CT --notrack", serverPort),
				fmt.Sprintf("iptables -I INPUT -p tcp --dport %d -j DROP", serverPort),
				fmt.Sprintf("iptables -I OUTPUT -p tcp --sport %d --tcp-flags RST RST -j DROP", serverPort),
			}, nil
		}
		return []string{
			fmt.Sprintf("iptables -t raw -I PREROUTING -s %s -p tcp --sport %d -j CT --notrack", serverIP, serverPort),
			fmt.Sprintf("iptables -t raw -I OUTPUT -d %s -p tcp --dport %d -j CT --notrack", serverIP, serverPort),
			fmt.Sprintf("iptables -I INPUT -s %s -p tcp --sport %d -j DROP", serverIP, serverPort),
			fmt.Sprintf("iptables -I OUTPUT -d %s -p tcp --dport %d --tcp-flags RST RST -j DROP", serverIP, serverPort),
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
		return []string{
			fmt.Sprintf("nft add table inet %s", nftTableName),
			fmt.Sprintf("nft add chain inet %s raw_prerouting '{ type filter hook prerouting priority raw; policy accept; }'", nftTableName),
			fmt.Sprintf("nft add chain inet %s raw_output '{ type filter hook output priority raw; policy accept; }'", nftTableName),
			fmt.Sprintf("nft add chain inet %s filter_input '{ type filter hook input priority filter; policy accept; }'", nftTableName),
			fmt.Sprintf("nft add chain inet %s filter_output '{ type filter hook output priority filter; policy accept; }'", nftTableName),
			fmt.Sprintf("nft add rule inet %s raw_prerouting ip saddr %s tcp sport %d notrack", nftTableName, serverIP, serverPort),
			fmt.Sprintf("nft add rule inet %s raw_output ip daddr %s tcp dport %d notrack", nftTableName, serverIP, serverPort),
			fmt.Sprintf("nft add rule inet %s filter_input ip saddr %s tcp sport %d drop", nftTableName, serverIP, serverPort),
			fmt.Sprintf("nft add rule inet %s filter_output ip daddr %s tcp dport %d tcp flags '&' rst == rst drop", nftTableName, serverIP, serverPort),
		}, nil

	default:
		return nil, fmt.Errorf("unsupported linux backend %q (expected iptables or nftables)", backend)
	}
}

// RenderCleanupRules returns shell commands to remove previously installed rules.
func RenderCleanupRules(osName, mode, serverIP string, serverPort uint16, backend string) ([]string, error) {
	osName = strings.ToLower(osName)
	backend = strings.ToLower(backend)
	if backend == "" {
		backend = DefaultBackend(osName)
	}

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
	osName       string
	backend      string
	applyRules   []string
	cleanupRules []string
	execFn       func(cmd string) error
}

func NewManager(osName, mode, serverIP string, serverPort uint16, backend string, execFn func(cmd string) error) (*Manager, error) {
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
	return &Manager{
		osName:       strings.ToLower(osName),
		backend:      strings.ToLower(backend),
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

// NewMultiClientManager creates a firewall Manager covering one or more client server endpoints
// without clobbering shared nftables tables across endpoints.
func NewMultiClientManager(osName string, targets []Target, backend string, execFn func(cmd string) error) (*Manager, error) {
	if len(targets) == 0 {
		return nil, errors.New("at least one target is required")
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
			ip := net.ParseIP(t.IP)
			if ip == nil || ip.To4() == nil || t.Port == 0 {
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
			applyRules = append(applyRules,
				fmt.Sprintf("nft add rule inet %s raw_prerouting ip saddr %s tcp sport %d notrack", nftTableName, t.IP, t.Port),
				fmt.Sprintf("nft add rule inet %s raw_output ip daddr %s tcp dport %d notrack", nftTableName, t.IP, t.Port),
				fmt.Sprintf("nft add rule inet %s filter_input ip saddr %s tcp sport %d drop", nftTableName, t.IP, t.Port),
				fmt.Sprintf("nft add rule inet %s filter_output ip daddr %s tcp dport %d tcp flags '&' rst == rst drop", nftTableName, t.IP, t.Port),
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

func (m *Manager) Apply() error {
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

func (m *Manager) Cleanup() error {
	var errs []string
	for _, cmd := range m.cleanupRules {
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
			c = exec.Command("sh", "-c", `PATH="/usr/sbin:/sbin:$PATH" `+cmdStr)
		}
		out, err := c.CombinedOutput()
		if err != nil {
			return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
		}
		return nil
	}
}
