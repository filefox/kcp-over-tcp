package clash

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"kcp-over-tcp/internal/config"
)

func TestRenderProviderYAMLAndHTTP(t *testing.T) {
	raw := []byte(`
psk: secret
clash_provider:
  public_host: 127.0.0.1
endpoints:
  - name: vm-faketcp-vless
    server_addr: 203.0.113.10:40443
    vless:
      listen: 127.0.0.1:10811
      uuid: 11111111-2222-3333-4444-555555555555
  - name: sb-faketcp-vless
    server_addr: 203.0.113.20:40443
    vless:
      listen: 127.0.0.1:10812
      uuid: 11111111-2222-3333-4444-555555555555
    socks5:
      listen: 127.0.0.1:10802
`)
	cfg, err := config.Parse(raw)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	yml, err := RenderProviderYAML(cfg, "")
	if err != nil {
		t.Fatalf("RenderProviderYAML: %v", err)
	}

	var doc ProviderDoc
	if err := yaml.Unmarshal([]byte(yml), &doc); err != nil {
		t.Fatalf("unmarshal rendered YAML: %v\n%s", err, yml)
	}
	if len(doc.Proxies) != 3 {
		t.Fatalf("got %d proxies, want 3:\n%s", len(doc.Proxies), yml)
	}
	if doc.Proxies[0].Type != "vless" || doc.Proxies[0].Server != "127.0.0.1" || doc.Proxies[0].Port != 10811 || !doc.Proxies[0].UDP {
		t.Errorf("unexpected proxy[0]: %+v", doc.Proxies[0])
	}
	if doc.Proxies[2].Type != "socks5" || doc.Proxies[2].Name != "sb-faketcp-vless-socks5" {
		t.Errorf("unexpected proxy[2]: %+v", doc.Proxies[2])
	}

	// Verify full Clash profile includes proxy-groups and server IP DIRECT anti-loop rules.
	profileYML, err := RenderFullProfileYAML(cfg, "")
	if err != nil {
		t.Fatalf("RenderFullProfileYAML: %v", err)
	}
	var prof FullProfileDoc
	if err := yaml.Unmarshal([]byte(profileYML), &prof); err != nil {
		t.Fatalf("unmarshal full profile YAML: %v\n%s", err, profileYML)
	}
	if len(prof.Proxies) != 3 || len(prof.ProxyGroups) != 2 {
		t.Fatalf("unexpected profile counts: proxies=%d groups=%d", len(prof.Proxies), len(prof.ProxyGroups))
	}
	if !strings.Contains(profileYML, "IP-CIDR,203.0.113.10/32,DIRECT,no-resolve") ||
		!strings.Contains(profileYML, "IP-CIDR,203.0.113.20/32,DIRECT,no-resolve") {
		t.Fatalf("missing loop-prevention DIRECT rules in full profile:\n%s", profileYML)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_, addr, err := ServeProviderHTTP(ctx, "127.0.0.1:0", cfg, "")
	if err != nil {
		t.Fatalf("ServeProviderHTTP: %v", err)
	}

	for _, tc := range []struct {
		path string
		want string
	}{
		{"/proxies.yaml", "vm-faketcp-vless"},
		{"/clash.yaml", "proxy-groups:"},
		{"/profile.yaml", "IP-CIDR,203.0.113.10/32,DIRECT,no-resolve"},
		{"/merge.yaml", "prepend-rules:"},
	} {
		resp, err := http.Get("http://" + addr.String() + tc.path)
		if err != nil {
			t.Fatalf("GET %s: %v", tc.path, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 || !strings.Contains(string(body), tc.want) {
			t.Fatalf("GET %s: status=%d want %q in:\n%s", tc.path, resp.StatusCode, tc.want, body)
		}
	}
}

func TestRenderProviderYAMLHTTPInboundBehavior(t *testing.T) {
	raw := []byte(`
psk: secret
clash_provider:
  public_host: 127.0.0.1
endpoints:
  - name: node-vless-and-http
    server_addr: 203.0.113.10:40443
    vless:
      listen: 127.0.0.1:10811
      uuid: 11111111-2222-3333-4444-555555555555
    http:
      listen: 127.0.0.1:10821
  - name: node-http-only
    server_addr: 203.0.113.20:40443
    http:
      listen: 127.0.0.1:10822
      username: u1
      password: p1
`)
	cfg, err := config.Parse(raw)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	yml, err := RenderProviderYAML(cfg, "")
	if err != nil {
		t.Fatalf("RenderProviderYAML: %v", err)
	}
	var doc ProviderDoc
	if err := yaml.Unmarshal([]byte(yml), &doc); err != nil {
		t.Fatalf("unmarshal: %v\n%s", err, yml)
	}
	if len(doc.Proxies) != 2 {
		t.Fatalf("got %d proxies, want 2 (vless+http should not duplicate):\n%s", len(doc.Proxies), yml)
	}
	if doc.Proxies[0].Name != "node-vless-and-http" || doc.Proxies[0].Type != "vless" || doc.Proxies[0].Port != 10811 {
		t.Errorf("unexpected proxy[0]: %+v", doc.Proxies[0])
	}
	if doc.Proxies[1].Name != "node-http-only" || doc.Proxies[1].Type != "http" || doc.Proxies[1].Port != 10822 || doc.Proxies[1].Username != "u1" || doc.Proxies[1].Password != "p1" || doc.Proxies[1].UDP {
		t.Errorf("unexpected proxy[1]: %+v", doc.Proxies[1])
	}
}

func TestRenderFullProfileAndMergeIPv6Server(t *testing.T) {
	raw := []byte(`
psk: secret
endpoints:
  - name: v6-node
    server_addr: "[2001:db8::10]:40443"
    vless:
      listen: 127.0.0.1:10811
      uuid: 11111111-2222-3333-4444-555555555555
`)
	cfg, err := config.Parse(raw)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	profYML, err := RenderFullProfileYAML(cfg, "")
	if err != nil {
		t.Fatalf("RenderFullProfileYAML: %v", err)
	}
	if !strings.Contains(profYML, "ipv6: true") || !strings.Contains(profYML, "IP-CIDR6,2001:db8::10/128,DIRECT,no-resolve") {
		t.Fatalf("expected IPv6 anti-loop rule and ipv6: true in profile:\n%s", profYML)
	}
	mergeYML, err := RenderMergeYAML(cfg, "")
	if err != nil {
		t.Fatalf("RenderMergeYAML: %v", err)
	}
	if !strings.Contains(mergeYML, "IP-CIDR6,2001:db8::10/128,DIRECT,no-resolve") {
		t.Fatalf("expected IP-CIDR6 rule in merge:\n%s", mergeYML)
	}
}

func TestRenderFullProfileAndMergeDomainAndBareIP(t *testing.T) {
	raw := []byte(`
psk: secret
endpoints:
  - name: domain-node
    server_addr: "node.example.com:40443"
    vless:
      listen: 127.0.0.1:10811
      uuid: 11111111-2222-3333-4444-555555555555
  - name: bare-domain-node
    server_addr: "edge.example.com"
    socks5:
      listen: 127.0.0.1:10812
  - name: bare-ip-node
    server_addr: "203.0.113.30"
    socks5:
      listen: 127.0.0.1:10813
`)
	cfg, err := config.Parse(raw)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	profYML, err := RenderFullProfileYAML(cfg, "")
	if err != nil {
		t.Fatalf("RenderFullProfileYAML: %v", err)
	}
	for _, want := range []string{
		"IP-CIDR,203.0.113.30/32,DIRECT,no-resolve",
		"DOMAIN,node.example.com,DIRECT",
		"DOMAIN,edge.example.com,DIRECT",
	} {
		if !strings.Contains(profYML, want) {
			t.Fatalf("expected %q in profile:\n%s", want, profYML)
		}
	}
	mergeYML, err := RenderMergeYAML(cfg, "")
	if err != nil {
		t.Fatalf("RenderMergeYAML: %v", err)
	}
	for _, want := range []string{
		"IP-CIDR,203.0.113.30/32,DIRECT,no-resolve",
		"DOMAIN,node.example.com,DIRECT",
		"DOMAIN,edge.example.com,DIRECT",
	} {
		if !strings.Contains(mergeYML, want) {
			t.Fatalf("expected %q in merge:\n%s", want, mergeYML)
		}
	}
}

func TestProviderServerUpdateConfig(t *testing.T) {
	cfg1, err := config.Parse([]byte(`
psk: secret
endpoints:
  - name: dyn-node
    server_addr: "203.0.113.10:443"
    socks5: { listen: "127.0.0.1:10811" }
`))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ps, err := StartProviderHTTP(ctx, "127.0.0.1:0", cfg1, "127.0.0.1")
	if err != nil {
		t.Fatalf("StartProviderHTTP: %v", err)
	}
	resp, err := http.Get("http://" + ps.Addr().String() + "/clash.yaml")
	if err != nil {
		t.Fatal(err)
	}
	body1, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(body1), "IP-CIDR,203.0.113.10/32,DIRECT,no-resolve") {
		t.Fatalf("initial clash.yaml missing old IP:\n%s", body1)
	}

	cfg2, err := config.Parse([]byte(`
psk: secret
endpoints:
  - name: dyn-node
    server_addr: "198.51.100.20:443"
    socks5: { listen: "127.0.0.1:10811" }
`))
	if err != nil {
		t.Fatal(err)
	}
	if err := ps.UpdateConfig(cfg2); err != nil {
		t.Fatalf("UpdateConfig: %v", err)
	}
	for _, path := range []string{"/clash.yaml", "/merge.yaml"} {
		resp, err := http.Get("http://" + ps.Addr().String() + path)
		if err != nil {
			t.Fatal(err)
		}
		body2, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if !strings.Contains(string(body2), "IP-CIDR,198.51.100.20/32,DIRECT,no-resolve") || strings.Contains(string(body2), "203.0.113.10") {
			t.Fatalf("updated %s did not swap IP:\n%s", path, body2)
		}
	}
}
