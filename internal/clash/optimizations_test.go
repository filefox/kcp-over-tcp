package clash

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"kcp-over-tcp/internal/config"
)

func TestDomainDirectRulesPreservedWithResolvedIPsAndStatusJSON(t *testing.T) {
	cfg, err := config.Parse([]byte(`
psk: test-psk
server_addr: "node.example.com:443"
socks5:
  listen: "127.0.0.1:1080"
`))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	profile, err := RenderFullProfileYAMLWithIPs(cfg, "", []string{"203.0.113.10:443", "2001:db8::10"})
	if err != nil {
		t.Fatalf("RenderFullProfileYAMLWithIPs: %v", err)
	}
	for _, want := range []string{
		"DOMAIN,node.example.com,DIRECT",
		"IP-CIDR,203.0.113.10/32,DIRECT,no-resolve",
		"IP-CIDR6,2001:db8::10/128,DIRECT,no-resolve",
	} {
		if !strings.Contains(profile, want) {
			t.Fatalf("profile missing %q:\n%s", want, profile)
		}
	}

	merge, err := RenderMergeYAMLWithIPs(cfg, "", []string{"203.0.113.10"})
	if err != nil {
		t.Fatalf("RenderMergeYAMLWithIPs: %v", err)
	}
	for _, want := range []string{
		"DOMAIN,node.example.com,DIRECT",
		"IP-CIDR,203.0.113.10/32,DIRECT,no-resolve",
	} {
		if !strings.Contains(merge, want) {
			t.Fatalf("merge missing %q:\n%s", want, merge)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ps, err := StartProviderHTTP(ctx, "127.0.0.1:0", cfg, "")
	if err != nil {
		t.Fatalf("StartProviderHTTP: %v", err)
	}
	ps.SetStatusProvider(func() any {
		return map[string]any{"active_streams": 3, "ok": true}
	})

	resp, err := http.Get("http://" + ps.Addr().String() + "/status.json")
	if err != nil {
		t.Fatalf("GET /status.json: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status code = %d, want 200", resp.StatusCode)
	}
	var got map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
		t.Fatalf("decode status.json: %v", err)
	}
	if got["active_streams"] != float64(3) || got["ok"] != true {
		t.Fatalf("unexpected status.json payload: %+v", got)
	}
}
