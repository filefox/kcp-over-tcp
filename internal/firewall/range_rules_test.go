package firewall

import (
	"strings"
	"testing"
)

func TestO1PortRangeFirewallRules(t *testing.T) {
	ranges := []PortRange{{Start: 443, End: 443}, {Start: 40000, End: 45000}}

	nftRules, err := RenderServerPortRangeRules("linux", "::", ranges, "nftables")
	if err != nil {
		t.Fatalf("nftables server ranges: %v", err)
	}
	nftJoin := strings.Join(nftRules, "\n")
	if !strings.Contains(nftJoin, "tcp dport { 443, 40000-45000 }") {
		t.Fatalf("unexpected nftables range rules:\n%s", nftJoin)
	}

	iptRules, err := RenderServerPortRangeRules("linux", "::", ranges, "iptables")
	if err != nil {
		t.Fatalf("iptables server ranges: %v", err)
	}
	iptJoin := strings.Join(iptRules, "\n")
	if !strings.Contains(iptJoin, "-m multiport --dports 443,40000:45000") {
		t.Fatalf("unexpected iptables range rules:\n%s", iptJoin)
	}

	shareNFT, err := RenderSharePortRangeRules("linux", "::", ranges, 4430, "nftables")
	if err != nil {
		t.Fatalf("nftables share ranges: %v", err)
	}
	if !strings.Contains(strings.Join(shareNFT, "\n"), "tcp dport { 443, 40000-45000 }") {
		t.Fatalf("unexpected nftables share range rules")
	}

	targets := []Target{{IP: "203.0.113.10", Port: 40000, PortEnd: 45000}}
	pfRules, err := RenderMultiClientRules("darwin", targets, "pf")
	if err != nil {
		t.Fatalf("pf client ranges: %v", err)
	}
	if !strings.Contains(strings.Join(pfRules, "\n"), "port 40000:45000") {
		t.Fatalf("unexpected pf range rules: %v", pfRules)
	}

	netshRules, err := RenderMultiClientRules("windows", targets, "netsh")
	if err != nil {
		t.Fatalf("netsh client ranges: %v", err)
	}
	if !strings.Contains(strings.Join(netshRules, "\n"), "remoteport=40000-45000") {
		t.Fatalf("unexpected netsh range rules: %v", netshRules)
	}

	// Verify multiport 15-slot chunking with 9 ranges (each takes 2 slots = 18 slots > 15).
	var many []PortRange
	for i := 0; i < 9; i++ {
		lo := uint16(30000 + i*100)
		many = append(many, PortRange{Start: lo, End: lo + 10})
	}
	chunks := iptPortRangeMatchChunks("dport", many)
	if len(chunks) != 2 {
		t.Fatalf("expected 2 multiport chunks for 9 ranges (18 slots), got %d: %v", len(chunks), chunks)
	}
}
