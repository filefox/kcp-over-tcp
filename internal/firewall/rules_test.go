package firewall

import (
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
