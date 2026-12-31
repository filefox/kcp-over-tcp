package uri

import (
	"testing"

	"kot/internal/config"
)

func TestURIMinimalRoundTripAndOptimalDefaults(t *testing.T) {
	raw := "kot://my-secret-psk@node.example.com:443#Tokyo-01"
	ep, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse minimal URI: %v", err)
	}
	if ep.PSK != "my-secret-psk" || ep.Host != "node.example.com" || ep.Port != 443 || ep.Name != "Tokyo-01" {
		t.Fatalf("unexpected parsed fields: %+v", ep)
	}
	if got := ep.String(); got != raw {
		t.Fatalf("canonical String() = %q, want %q", got, raw)
	}

	cfg, err := ep.ToClientConfig()
	if err != nil {
		t.Fatalf("ToClientConfig: %v", err)
	}
	if !cfg.TLS.Enabled || cfg.KCP.Mode != "brutal" || cfg.KCP.DataShards != 10 || cfg.KCP.ParityShards != 3 || !cfg.KCP.AutoFECEnabled() || !cfg.KCP.AutoTuneEnabled() || !cfg.AutoStripeEnabled() {
		t.Fatalf("minimal kot:// did not apply v2.2 optimal defaults: tls=%v kcp=%+v stripe=%d", cfg.TLS.Enabled, cfg.KCP, cfg.StripeConns)
	}
}

func TestURIFullRoundTripIPv6AndSpecialPSK(t *testing.T) {
	tlsOff := false
	autoFECOff := false
	autoTuneOff := false
	d, p := 0, 0
	stripe := 3
	orig := &Endpoint{
		Name:                 "HK-Edge",
		PSK:                  "p@ss:word/with+chars=123",
		Host:                 "2001:db8::10",
		Port:                 8443,
		ServerPorts:          []string{"40443-40445", "40500"},
		Cipher:               "chacha20-poly1305",
		TLSEnabled:           &tlsOff,
		SNI:                  "www.apple.com",
		ALPN:                 []string{"h2"},
		Fingerprint:          "firefox",
		KCPMode:              "fast3",
		MTU:                  1300,
		DataShards:           &d,
		ParityShards:         &p,
		AutoFEC:              &autoFECOff,
		BandwidthMbps:        300,
		MaxBandwidthMbps:     800,
		MaxDownBandwidthMbps: 700,
		MaxUpBandwidthMbps:   100,
		AutoTune:             &autoTuneOff,
		StripeConns:          &stripe,
		PublicKey:            "reserved-pbk",
		Transport:            "faketcp",
		Via:                  "relay.example.com:15300",
	}
	encoded := orig.String()
	parsed, err := Parse(encoded)
	if err != nil {
		t.Fatalf("Parse(%q): %v", encoded, err)
	}
	if parsed.PSK != orig.PSK || parsed.Host != orig.Host || parsed.Port != orig.Port || parsed.Name != orig.Name {
		t.Fatalf("basic mismatch: got %+v want %+v", parsed, orig)
	}
	if parsed.PublicKey != orig.PublicKey || parsed.Transport != orig.Transport || parsed.Via != orig.Via {
		t.Fatalf("reserved fields mismatch: got %+v", parsed)
	}
	cfg, err := parsed.ToClientConfig()
	if err != nil {
		t.Fatalf("ToClientConfig: %v", err)
	}
	if cfg.TLS.Enabled || cfg.KCP.Mode != "fast3" || cfg.KCP.DataShards != 0 || cfg.KCP.ParityShards != 0 || cfg.KCP.MTU != 1300 || cfg.StripeConns != 3 || cfg.Cipher != "chacha20-poly1305" {
		t.Fatalf("converted Config mismatch: tls=%v cipher=%s stripe=%d kcp=%+v", cfg.TLS.Enabled, cfg.Cipher, cfg.StripeConns, cfg.KCP)
	}
}

func TestFromServerAndClientConfig(t *testing.T) {
	srvCfg, err := config.Parse([]byte(`
mode: server
psk: server-share-secret
listen_addr: "[::]:443"
listen_ports: ["40443", "40444", "40445", "40500"]
tls:
  server_names: ["www.apple.com", "www.microsoft.com"]
kcp:
  max_bandwidth_mbps: 1000
`))
	if err != nil {
		t.Fatalf("Parse server: %v", err)
	}
	ep, err := FromServerConfig(srvCfg, "203.0.113.10", "JP-1")
	if err != nil {
		t.Fatalf("FromServerConfig: %v", err)
	}
	if len(ep.ServerPorts) != 2 || ep.ServerPorts[0] != "40443-40445" || ep.ServerPorts[1] != "40500" {
		t.Fatalf("ServerPorts = %v, want [40443-40445 40500]", ep.ServerPorts)
	}
	if ep.SNI != "www.apple.com" || ep.MaxBandwidthMbps != 1000 {
		t.Fatalf("unexpected server endpoint: %+v", ep)
	}
	cliCfg, err := ep.ToClientConfig()
	if err != nil {
		t.Fatalf("ToClientConfig from server URI: %v", err)
	}
	eps, err := FromClientConfig(cliCfg)
	if err != nil || len(eps) != 1 {
		t.Fatalf("FromClientConfig: %v len=%d", err, len(eps))
	}
	if eps[0].String() != ep.String() {
		t.Fatalf("round-trip URI mismatch: %q vs %q", eps[0].String(), ep.String())
	}
}

func TestParseInvalidURIs(t *testing.T) {
	cases := []string{
		"",
		"https://psk@example.com:443",
		"kot://example.com:443",
		"kot://@example.com:443",
		"kot://psk@:443",
		"kot://psk@example.com:99999",
		"kot://psk@example.com:443?fec=10/0",
		"kot://psk@example.com:443?tls=maybe",
		"kot://psk@example.com:443?stripe=99",
		"kot://psk@example.com:443?mtu=100",
	}
	for _, raw := range cases {
		if _, err := Parse(raw); err == nil {
			t.Errorf("expected Parse(%q) error, got nil", raw)
		}
	}
}
