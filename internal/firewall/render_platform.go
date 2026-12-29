package firewall

import (
	"errors"
	"fmt"
	"strings"
)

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
	resolved, err := resolveBackend("linux", backend)
	if err != nil {
		return nil, err
	}
	return renderLinuxServerRules(listenIP, normPorts, resolved)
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
		return []string{fmt.Sprintf("nft delete table inet %s", nftTableName)}, nil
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

// RenderMultiClientRules returns shell commands to install RST-suppression rules
// covering one or more client endpoints without clobbering shared tables/anchors.
func RenderMultiClientRules(osName string, targets []Target, backend string) ([]string, error) {
	mgr, err := NewMultiClientManager(osName, targets, backend, nil)
	if err != nil {
		return nil, err
	}
	return append([]string(nil), mgr.applyRules...), nil
}
