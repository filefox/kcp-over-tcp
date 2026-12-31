//go:build linux

package tproxy

import (
	"net/netip"
	"strings"
	"testing"
)

func TestRenderNFTablesRulesIsolationAndExclusions(t *testing.T) {
	rules, err := RenderNFTablesRules(Config{
		Listen:        "0.0.0.0:12345",
		TProxyMark:    0x1,
		BypassMark:    0x16a8,
		ExcludedCIDRs: []string{"198.51.100.0/24"},
		ServerIPs:     []netip.Addr{netip.MustParseAddr("203.0.113.10")},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"table inet kot_tproxy",
		"meta mark 0x16a8 return",
		"198.51.100.0/24",
		"203.0.113.10/32",
		"tproxy ip to :12345 meta mark set 0x1 accept",
		"chain output",
	} {
		if !strings.Contains(rules, want) {
			t.Fatalf("missing %q in rules:\n%s", want, rules)
		}
	}
	// Verify LAN-only omits output chain.
	lanRules, err := RenderNFTablesRules(Config{
		Listen:     "0.0.0.0:12345",
		LanOnly:    true,
		BypassMark: 0x16a8,
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(lanRules, "chain output") {
		t.Fatalf("lan_only should omit output chain:\n%s", lanRules)
	}
}
