package firewall

import (
	"errors"
	"strings"
	"testing"
)

func TestRenderRulesLinuxServerAndClient(t *testing.T) {
	srvRules, err := RenderRules("linux", "server", "", 443, "iptables")
	if err != nil {
		t.Fatalf("RenderRules linux server iptables: %v", err)
	}
	if len(srvRules) != 4 {
		t.Fatalf("got %d rules, want 4: %v", len(srvRules), srvRules)
	}
	expectedSubstrings := []string{
		"-t raw -I PREROUTING -p tcp --dport 443 -j CT --notrack",
		"-t raw -I OUTPUT -p tcp --sport 443 -j CT --notrack",
		"-I INPUT -p tcp --dport 443 -j DROP",
		"-I OUTPUT -p tcp --sport 443 --tcp-flags RST RST -j DROP",
	}
	for i, want := range expectedSubstrings {
		if !strings.Contains(srvRules[i], want) {
			t.Errorf("rule[%d] = %q, want substring %q", i, srvRules[i], want)
		}
	}

	cliRules, err := RenderRules("linux", "client", "203.0.113.10", 443, "iptables")
	if err != nil {
		t.Fatalf("RenderRules linux client iptables: %v", err)
	}
	if len(cliRules) != 4 {
		t.Fatalf("got %d client rules, want 4", len(cliRules))
	}
	if !strings.Contains(cliRules[0], "-s 203.0.113.10 -p tcp --sport 443") ||
		!strings.Contains(cliRules[3], "-d 203.0.113.10 -p tcp --dport 443 --tcp-flags RST RST -j DROP") {
		t.Errorf("unexpected client iptables rules: %v", cliRules)
	}

	nftRules, err := RenderRules("linux", "server", "", 443, "nftables")
	if err != nil {
		t.Fatalf("RenderRules linux server nftables: %v", err)
	}
	joined := strings.Join(nftRules, "\n")
	if !strings.Contains(joined, "notrack") || !strings.Contains(joined, "drop") || !strings.Contains(joined, "tcp dport 443") {
		t.Errorf("unexpected nftables rules:\n%s", joined)
	}
}

func TestRenderRulesWindowsClient(t *testing.T) {
	rules, err := RenderRules("windows", "client", "203.0.113.10", 443, "netsh")
	if err != nil {
		t.Fatalf("RenderRules windows client netsh: %v", err)
	}
	if len(rules) != 2 {
		t.Fatalf("got %d rules, want 2", len(rules))
	}
	wantIn := `netsh advfirewall firewall add rule name="kcp-over-tcp-in" dir=in action=block protocol=TCP remoteip=203.0.113.10 remoteport=443`
	wantOut := `netsh advfirewall firewall add rule name="kcp-over-tcp-out" dir=out action=block protocol=TCP remoteip=203.0.113.10 remoteport=443`
	if rules[0] != wantIn {
		t.Errorf("rules[0] = %q, want %q", rules[0], wantIn)
	}
	if rules[1] != wantOut {
		t.Errorf("rules[1] = %q, want %q", rules[1], wantOut)
	}
}

func TestManagerApplyAndCleanup(t *testing.T) {
	var executed []string
	mgr, err := NewManager("linux", "client", "203.0.113.10", 443, "iptables", func(cmd string) error {
		executed = append(executed, cmd)
		return nil
	})
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}
	if err := mgr.Apply(); err != nil {
		t.Fatalf("Apply failed: %v", err)
	}
	if len(executed) != 4 {
		t.Fatalf("Apply executed %d commands, want 4", len(executed))
	}
	executed = nil
	if err := mgr.Cleanup(); err != nil {
		t.Fatalf("Cleanup failed: %v", err)
	}
	if len(executed) != 4 {
		t.Fatalf("Cleanup executed %d commands, want 4", len(executed))
	}
	for _, cmd := range executed {
		if !strings.Contains(cmd, " -D ") {
			t.Errorf("expected delete command (-D), got %q", cmd)
		}
	}

	// Windows netsh manager cleans stale rules before adding
	executed = nil
	winMgr, err := NewManager("windows", "client", "203.0.113.10", 443, "netsh", func(cmd string) error {
		executed = append(executed, cmd)
		return nil
	})
	if err != nil {
		t.Fatalf("NewManager windows failed: %v", err)
	}
	if err := winMgr.Apply(); err != nil {
		t.Fatalf("Windows Apply failed: %v", err)
	}
	if len(executed) != 4 {
		t.Fatalf("Windows Apply should pre-clean 2 + add 2 = 4 cmds, got %d: %v", len(executed), executed)
	}
}

func TestRenderRulesAndMultiClientDarwinPF(t *testing.T) {
	if got := DefaultBackend("darwin"); got != "pf" {
		t.Fatalf("DefaultBackend(darwin) = %q, want pf", got)
	}
	if _, err := RenderRules("darwin", "server", "", 40443, ""); err == nil {
		t.Fatal("expected error for darwin server mode, got nil")
	}

	rules, err := RenderRules("darwin", "client", "203.0.113.10", 40443, "")
	if err != nil {
		t.Fatalf("RenderRules darwin client: %v", err)
	}
	joined := strings.Join(rules, "\n")
	if !strings.Contains(joined, "pfctl -a com.apple/kcp-over-tcp -f -") ||
		!strings.Contains(joined, "from 203.0.113.10 port 40443 to any") ||
		!strings.Contains(joined, "from any to 203.0.113.10 port 40443") {
		t.Fatalf("unexpected darwin pf rules:\n%s", joined)
	}

	multi, err := RenderMultiClientRules("darwin", []Target{
		{IP: "203.0.113.10", Port: 40443},
		{IP: "203.0.113.20", Port: 443},
	}, "")
	if err != nil {
		t.Fatalf("RenderMultiClientRules darwin: %v", err)
	}
	if len(multi) != 3 {
		t.Fatalf("got %d pf commands, want 3: %v", len(multi), multi)
	}
	if !strings.Contains(multi[0], "203.0.113.10 port 40443") || !strings.Contains(multi[0], "203.0.113.20 port 443") {
		t.Fatalf("multi-client pf command missing targets: %q", multi[0])
	}

	var executed []string
	mgr, err := NewMultiClientManager("darwin", []Target{
		{IP: "203.0.113.10", Port: 40443},
		{IP: "203.0.113.20", Port: 443},
	}, "pf", func(cmd string) error {
		executed = append(executed, cmd)
		return nil
	})
	if err != nil {
		t.Fatalf("NewMultiClientManager darwin: %v", err)
	}
	if err := mgr.Apply(); err != nil {
		t.Fatalf("Apply failed: %v", err)
	}
	if len(executed) != 3 {
		t.Fatalf("Apply executed %d cmds, want 3", len(executed))
	}
	executed = nil
	if err := mgr.Cleanup(); err != nil {
		t.Fatalf("Cleanup failed: %v", err)
	}
	if len(executed) != 1 || executed[0] != "pfctl -a com.apple/kcp-over-tcp -F all" {
		t.Fatalf("unexpected pf cleanup: %v", executed)
	}
}

func TestRenderRulesIPv6AllBackends(t *testing.T) {
	// Linux dual-stack server [::] emits both iptables + ip6tables (8 rules)
	srvDual, err := RenderRules("linux", "server", "::", 443, "iptables")
	if err != nil {
		t.Fatalf("RenderRules linux server dual-stack: %v", err)
	}
	if len(srvDual) != 8 || !strings.HasPrefix(srvDual[0], "iptables -t raw -I PREROUTING") || !strings.HasPrefix(srvDual[4], "ip6tables -t raw -I PREROUTING") {
		t.Fatalf("unexpected dual-stack iptables/ip6tables server rules: %v", srvDual)
	}

	// Specific IPv6 server emits 4 ip6tables rules only
	srv6, err := RenderRules("linux", "server", "2001:db8::1", 443, "iptables")
	if err != nil {
		t.Fatalf("RenderRules linux server v6: %v", err)
	}
	if len(srv6) != 4 || !strings.HasPrefix(srv6[0], "ip6tables -t raw -I PREROUTING") {
		t.Fatalf("unexpected ip6tables server rules: %v", srv6)
	}
	cli6, err := RenderRules("linux", "client", "2001:db8::10", 443, "iptables")
	if err != nil {
		t.Fatalf("RenderRules linux client v6: %v", err)
	}
	if len(cli6) != 4 || !strings.Contains(cli6[0], "ip6tables -t raw -I PREROUTING -s 2001:db8::10 -p tcp --sport 443") {
		t.Fatalf("unexpected ip6tables client rules: %v", cli6)
	}

	// Linux nftables mixed IPv4 + IPv6 multi-client
	nftMulti, err := RenderMultiClientRules("linux", []Target{
		{IP: "203.0.113.10", Port: 443},
		{IP: "2001:db8::10", Port: 40443},
	}, "nftables")
	if err != nil {
		t.Fatalf("RenderMultiClientRules nftables mixed: %v", err)
	}
	joined := strings.Join(nftMulti, "\n")
	if !strings.Contains(joined, "ip saddr 203.0.113.10 tcp sport 443") ||
		!strings.Contains(joined, "ip6 saddr 2001:db8::10 tcp sport 40443") {
		t.Fatalf("mixed nftables rules missing v4/v6:\n%s", joined)
	}

	// macOS pf IPv6
	pf6, err := RenderRules("darwin", "client", "2001:db8::10", 40443, "pf")
	if err != nil {
		t.Fatalf("RenderRules darwin v6: %v", err)
	}
	if !strings.Contains(pf6[0], "inet6 proto tcp from 2001:db8::10 port 40443") {
		t.Fatalf("unexpected pf v6 rules: %v", pf6)
	}

	// Windows netsh IPv6
	win6, err := RenderRules("windows", "client", "2001:db8::10", 443, "netsh")
	if err != nil {
		t.Fatalf("RenderRules windows v6: %v", err)
	}
	if !strings.Contains(win6[0], "remoteip=2001:db8::10 remoteport=443") {
		t.Fatalf("unexpected windows netsh v6 rules: %v", win6)
	}

	// Dual-stack iptables Manager tolerates IPv4-only hosts (ip6tables unavailable)
	// and IPv6-only hosts (iptables unavailable), cleaning up only the applied stack.
	for _, failPrefix := range []string{"ip6tables ", "iptables "} {
		var applied, cleaned []string
		mgr, err := NewManager("linux", "server", "::", 40443, "iptables", func(cmd string) error {
			if strings.HasPrefix(cmd, failPrefix) {
				return errors.New("not supported")
			}
			if strings.Contains(cmd, " -I ") {
				applied = append(applied, cmd)
			} else if strings.Contains(cmd, " -D ") {
				cleaned = append(cleaned, cmd)
			}
			return nil
		})
		if err != nil {
			t.Fatalf("NewManager dual-stack: %v", err)
		}
		if err := mgr.Apply(); err != nil {
			t.Fatalf("dual-stack Apply with %q failing should succeed: %v", failPrefix, err)
		}
		if len(applied) != 4 {
			t.Fatalf("expected 4 rules applied when %q fails, got %d", failPrefix, len(applied))
		}
		if err := mgr.Cleanup(); err != nil {
			t.Fatalf("dual-stack Cleanup failed: %v", err)
		}
		if len(cleaned) != 4 {
			t.Fatalf("expected 4 rules cleaned when %q fails, got %d", failPrefix, len(cleaned))
		}
	}
}
