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
  public_host: 192.168.1.4
endpoints:
  - name: vm-faketcp-vless
    server_addr: 203.0.113.10:40443
    vless:
      listen: 0.0.0.0:10811
      uuid: 11111111-2222-3333-4444-555555555555
  - name: sb-faketcp-vless
    server_addr: 203.0.113.20:40443
    vless:
      listen: 0.0.0.0:10812
      uuid: 11111111-2222-3333-4444-555555555555
    socks5:
      listen: 0.0.0.0:10802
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
	if doc.Proxies[0].Type != "vless" || doc.Proxies[0].Server != "192.168.1.4" || doc.Proxies[0].Port != 10811 || !doc.Proxies[0].UDP {
		t.Errorf("unexpected proxy[0]: %+v", doc.Proxies[0])
	}
	if doc.Proxies[2].Type != "socks5" || doc.Proxies[2].Name != "sb-faketcp-vless-socks5" {
		t.Errorf("unexpected proxy[2]: %+v", doc.Proxies[2])
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_, addr, err := ServeProviderHTTP(ctx, "127.0.0.1:0", cfg, "")
	if err != nil {
		t.Fatalf("ServeProviderHTTP: %v", err)
	}
	resp, err := http.Get("http://" + addr.String() + "/proxies.yaml")
	if err != nil {
		t.Fatalf("GET /proxies.yaml: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || !strings.Contains(string(body), "vm-faketcp-vless") {
		t.Fatalf("unexpected HTTP provider response: status=%d body=%s", resp.StatusCode, body)
	}
}
