package config

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"
)

func TestLoadAppliesDefaultsAndValidates(t *testing.T) {
	raw := []byte(`
psk: "secret-psk"
server_addr: "203.0.113.10:443"
`)
	cfg, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if err := cfg.Validate("client"); err != nil {
		t.Fatalf("Validate(client) failed: %v", err)
	}
	if cfg.Cipher != "auto" {
		t.Errorf("Cipher = %q, want auto", cfg.Cipher)
	}
	if !cfg.TLS.Enabled {
		t.Errorf("TLS.Enabled = false, want true by default (v2.2 optimal baseline)")
	}
	if cfg.KCP.Mode != "brutal" {
		t.Errorf("KCP.Mode = %q, want brutal", cfg.KCP.Mode)
	}
	if cfg.KCP.MTU != 1350 {
		t.Errorf("KCP.MTU = %d, want 1350", cfg.KCP.MTU)
	}
	if cfg.KCP.DataShards != 10 || cfg.KCP.ParityShards != 3 {
		t.Errorf("FEC shards = %d/%d, want 10/3", cfg.KCP.DataShards, cfg.KCP.ParityShards)
	}
	if !cfg.KCP.AutoFECEnabled() {
		t.Errorf("AutoFECEnabled = false, want true by default")
	}
	if cfg.KCP.SndWnd != 8192 || cfg.KCP.RcvWnd != 8192 {
		t.Errorf("KCP windows = %d/%d, want 8192/8192", cfg.KCP.SndWnd, cfg.KCP.RcvWnd)
	}
	if cfg.ConnNum != 1 {
		t.Errorf("ConnNum = %d, want 1", cfg.ConnNum)
	}
	if cfg.KeepaliveInterval != 20*time.Second {
		t.Errorf("KeepaliveInterval = %v, want 20s", cfg.KeepaliveInterval)
	}
	if cfg.SessionTimeout != 90*time.Second {
		t.Errorf("SessionTimeout = %v, want 90s", cfg.SessionTimeout)
	}
	if cfg.PendingLimit != 4096 {
		t.Errorf("PendingLimit = %d, want 4096", cfg.PendingLimit)
	}
	if cfg.PendingTimeout != 5*time.Second {
		t.Errorf("PendingTimeout = %v, want 5s", cfg.PendingTimeout)
	}
	if cfg.DNSRefreshInterval != 60*time.Second {
		t.Errorf("DNSRefreshInterval = %v, want 60s", cfg.DNSRefreshInterval)
	}
	if cfg.SOCKS5.Listen != "127.0.0.1:1080" {
		t.Errorf("SOCKS5.Listen = %q, want 127.0.0.1:1080", cfg.SOCKS5.Listen)
	}
	if !cfg.VerifyChecksumEnabled() {
		t.Errorf("VerifyChecksumEnabled = false, want true")
	}
	if !cfg.KCP.AutoTuneEnabled() {
		t.Errorf("AutoTuneEnabled = false, want true for default brutal mode")
	}
	if !cfg.AutoStripeEnabled() {
		t.Errorf("AutoStripeEnabled = false, want true by default")
	}
}

func TestValidateRejectsInvalidConfig(t *testing.T) {
	cases := []struct {
		name string
		mode string
		yaml string
	}{
		{
			name: "missing psk",
			mode: "client",
			yaml: `server_addr: "203.0.113.10:443"`,
		},
		{
			name: "invalid cipher",
			mode: "client",
			yaml: "psk: s\nserver_addr: 203.0.113.10:443\ncipher: rc4\n",
		},
		{
			name: "mtu too large",
			mode: "client",
			yaml: "psk: s\nserver_addr: 203.0.113.10:443\nkcp:\n  mtu: 1436\n",
		},
		{
			name: "mtu too small",
			mode: "client",
			yaml: "psk: s\nserver_addr: 203.0.113.10:443\nkcp:\n  mtu: 200\n",
		},
		{
			name: "mtu too large with fec",
			mode: "client",
			yaml: "psk: s\nserver_addr: 203.0.113.10:443\nkcp:\n  mtu: 1435\n  data_shards: 4\n  parity_shards: 2\n",
		},
		{
			name: "empty host server addr",
			mode: "client",
			yaml: "psk: s\nserver_addr: \":443\"\n",
		},
		{
			name: "hostname server addr with empty port",
			mode: "client",
			yaml: "psk: s\nserver_addr: \"example.com:\"\n",
		},
		{
			name: "hostname server addr with invalid port",
			mode: "client",
			yaml: "psk: s\nserver_addr: \"example.com:70000\"\n",
		},
		{
			name: "bracketed hostname server addr",
			mode: "client",
			yaml: "psk: s\nserver_addr: \"[example.com]:443\"\n",
		},
		{
			name: "invalid ipv4 server addr",
			mode: "client",
			yaml: "psk: s\nserver_addr: \"999.999.999.999\"\n",
		},
		{
			name: "scheme in server addr",
			mode: "client",
			yaml: "psk: s\nserver_addr: \"https://example.com\"\n",
		},
		{
			name: "underscore in hostname server addr",
			mode: "client",
			yaml: "psk: s\nserver_addr: \"bad_host.example.com:443\"\n",
		},
		{
			name: "hostname listen addr rejected for server",
			mode: "server",
			yaml: "psk: s\nlisten_addr: \"example.com:443\"\n",
		},
		{
			name: "ipv6 mtu too large",
			mode: "client",
			yaml: "psk: s\nserver_addr: \"[2001:db8::1]:443\"\nkcp:\n  mtu: 1416\n",
		},
		{
			name: "ipv6 mtu too large with tls and fec",
			mode: "client",
			yaml: "psk: s\nserver_addr: \"[2001:db8::1]:443\"\ntls:\n  enabled: true\nkcp:\n  mtu: 1404\n  data_shards: 4\n  parity_shards: 2\n",
		},
		{
			name: "mismatched local_ip family",
			mode: "client",
			yaml: "psk: s\nserver_addr: \"[2001:db8::1]:443\"\nlocal_ip: \"192.168.1.10\"\n",
		},
		{
			name: "partial fec",
			mode: "client",
			yaml: "psk: s\nserver_addr: 203.0.113.10:443\nkcp:\n  data_shards: 10\n  parity_shards: 0\n",
		},
		{
			name: "invalid kcp mode",
			mode: "server",
			yaml: "psk: s\nlisten_addr: 0.0.0.0:443\nkcp:\n  mode: turbo\n",
		},
		{
			name: "missing listen_addr for server",
			mode: "server",
			yaml: "psk: s\n",
		},
		{
			name: "invalid gateway mac",
			mode: "client",
			yaml: "psk: s\nserver_addr: 203.0.113.10:443\ngateway_mac: not-a-mac\n",
		},
		{
			name: "invalid tls fingerprint",
			mode: "client",
			yaml: "psk: s\nserver_addr: 203.0.113.10:443\ntls:\n  enabled: true\n  fingerprint: ie6\n",
		},
		{
			name: "mtu too large with tls",
			mode: "client",
			yaml: "psk: s\nserver_addr: 203.0.113.10:443\ntls:\n  enabled: true\nkcp:\n  mtu: 1432\n",
		},
		{
			name: "mtu too large with tls and fec",
			mode: "client",
			yaml: "psk: s\nserver_addr: 203.0.113.10:443\ntls:\n  enabled: true\nkcp:\n  mtu: 1424\n  data_shards: 4\n  parity_shards: 2\n",
		},
		{
			name: "invalid vless uuid",
			mode: "client",
			yaml: "psk: s\nserver_addr: 203.0.113.10:443\nvless:\n  listen: 0.0.0.0:10811\n  uuid: not-a-uuid\n",
		},
		{
			name: "duplicate endpoint inbound port",
			mode: "client",
			yaml: `
psk: shared-psk
endpoints:
  - name: a
    server_addr: 203.0.113.10:443
    vless: { listen: "0.0.0.0:10811", uuid: "11111111-2222-3333-4444-555555555555" }
  - name: b
    server_addr: 203.0.113.11:443
    vless: { listen: "0.0.0.0:10811", uuid: "11111111-2222-3333-4444-555555555555" }
`,
		},
		{
			name: "invalid http listen",
			mode: "client",
			yaml: "psk: s\nserver_addr: 203.0.113.10:443\nhttp:\n  listen: not-a-host-port\n",
		},
		{
			name: "partial http auth",
			mode: "client",
			yaml: "psk: s\nserver_addr: 203.0.113.10:443\nhttp:\n  listen: 127.0.0.1:10821\n  username: only-user\n",
		},
		{
			name: "duplicate http port across endpoints",
			mode: "client",
			yaml: `
psk: shared-psk
endpoints:
  - name: a
    server_addr: 203.0.113.10:443
    http: { listen: "127.0.0.1:10821" }
  - name: b
    server_addr: 203.0.113.11:443
    http: { listen: "127.0.0.1:10821" }
`,
		},
		{
			name: "duplicate http and socks5 port on single endpoint",
			mode: "client",
			yaml: `
psk: s
server_addr: 203.0.113.10:443
socks5: { listen: "127.0.0.1:1080" }
http: { listen: "127.0.0.1:1080" }
`,
		},
		{
			name: "max_bandwidth_mbps out of range",
			mode: "client",
			yaml: "psk: s\nserver_addr: 203.0.113.10:443\nkcp:\n  mode: brutal\n  max_bandwidth_mbps: 10001\n",
		},
		{
			name: "negative max_bandwidth_mbps",
			mode: "client",
			yaml: "psk: s\nserver_addr: 203.0.113.10:443\nkcp:\n  mode: brutal\n  max_bandwidth_mbps: -5\n",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := Parse([]byte(tc.yaml))
			if err != nil {
				t.Fatalf("unexpected Parse error: %v", err)
			}
			if err := cfg.Validate(tc.mode); err == nil {
				t.Errorf("expected Validate(%q) error for case %q, got nil", tc.mode, tc.name)
			}
		})
	}
}

func TestMultiEndpointInheritanceAndValidation(t *testing.T) {
	raw := []byte(`
psk: shared-psk
cipher: aes-256-gcm
tls:
  enabled: true
  sni: www.microsoft.com
kcp:
  mode: fast2
  mtu: 1350
  data_shards: 10
  parity_shards: 3
clash_provider:
  listen: 0.0.0.0:18080
  public_host: 192.168.1.4
endpoints:
  - name: vm-vless
    server_addr: 203.0.113.10:40443
    vless:
      listen: 0.0.0.0:10811
      uuid: 11111111-2222-3333-4444-555555555555
  - name: sb-vless
    server_addr: 203.0.113.20:40443
    vless:
      listen: 0.0.0.0:10812
      uuid: 11111111-2222-3333-4444-555555555555
    forward:
      listen: 127.0.0.1:10443
      target: 127.0.0.1:443
`)
	cfg, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if err := cfg.Validate("client"); err != nil {
		t.Fatalf("Validate(client) failed: %v", err)
	}
	eps := cfg.ResolvedEndpoints()
	if len(eps) != 2 {
		t.Fatalf("len(ResolvedEndpoints) = %d, want 2", len(eps))
	}
	if eps[0].PSK != "shared-psk" || !eps[0].TLS.Enabled || eps[0].KCP.DataShards != 10 {
		t.Errorf("endpoint 0 did not inherit top-level defaults: %+v", eps[0])
	}
	if eps[0].SOCKS5.Listen != "" {
		t.Errorf("endpoint 0 should not force default socks5 listen, got %q", eps[0].SOCKS5.Listen)
	}
}

func TestHTTPInboundSingleAndMultiEndpoint(t *testing.T) {
	singleRaw := []byte(`
psk: secret-psk
server_addr: 203.0.113.10:40443
http:
  listen: 127.0.0.1:10821
`)
	scfg, err := Parse(singleRaw)
	if err != nil {
		t.Fatalf("Parse single http: %v", err)
	}
	if err := scfg.Validate("client"); err != nil {
		t.Fatalf("Validate single http: %v", err)
	}
	if scfg.SOCKS5.Listen != "" {
		t.Errorf("single http-only config should not default socks5.listen, got %q", scfg.SOCKS5.Listen)
	}
	if scfg.HTTP.Listen != "127.0.0.1:10821" {
		t.Errorf("HTTP.Listen = %q, want 127.0.0.1:10821", scfg.HTTP.Listen)
	}

	multiRaw := []byte(`
psk: shared-psk
http:
  username: shared-user
  password: shared-pass
endpoints:
  - name: node-a
    server_addr: 203.0.113.10:40443
    vless:
      listen: 127.0.0.1:10811
      uuid: 11111111-2222-3333-4444-555555555555
    http:
      listen: 127.0.0.1:10821
  - name: node-b
    server_addr: 203.0.113.20:40443
    http:
      listen: 127.0.0.1:10822
      username: custom-user
      password: custom-pass
  - name: node-c
    server_addr: 203.0.113.30:40443
    vless:
      listen: 127.0.0.1:10813
      uuid: 11111111-2222-3333-4444-555555555555
`)
	mcfg, err := Parse(multiRaw)
	if err != nil {
		t.Fatalf("Parse multi http: %v", err)
	}
	if err := mcfg.Validate("client"); err != nil {
		t.Fatalf("Validate multi http: %v", err)
	}
	eps := mcfg.ResolvedEndpoints()
	if len(eps) != 3 {
		t.Fatalf("len(eps) = %d, want 3", len(eps))
	}
	if eps[0].HTTP.Listen != "127.0.0.1:10821" || eps[0].HTTP.Username != "shared-user" || eps[0].HTTP.Password != "shared-pass" {
		t.Errorf("node-a HTTP mismatch: %+v", eps[0].HTTP)
	}
	if eps[1].HTTP.Listen != "127.0.0.1:10822" || eps[1].HTTP.Username != "custom-user" || eps[1].HTTP.Password != "custom-pass" {
		t.Errorf("node-b HTTP mismatch: %+v", eps[1].HTTP)
	}
	if eps[2].HTTP.Listen != "" {
		t.Errorf("node-c should not enable http inbound, got %+v", eps[2].HTTP)
	}
}

func TestAutoTuneDefaultsValidationAndInheritance(t *testing.T) {
	// 1. Brutal mode defaults auto_tune=true and selects 8192 window when bandwidth_mbps=0.
	brutalZeroRaw := []byte(`
psk: shared-psk
server_addr: 203.0.113.10:40443
kcp:
  mode: brutal
`)
	cfg, err := Parse(brutalZeroRaw)
	if err != nil {
		t.Fatalf("Parse brutalZero: %v", err)
	}
	if err := cfg.Validate("client"); err != nil {
		t.Fatalf("Validate brutalZero: %v", err)
	}
	if !cfg.KCP.AutoTuneEnabled() {
		t.Fatalf("expected brutal mode to default AutoTuneEnabled() = true")
	}
	if cfg.KCP.SndWnd != 8192 || cfg.KCP.RcvWnd != 8192 {
		t.Fatalf("brutal auto_tune with bandwidth=0 should default window to 8192, got %d/%d", cfg.KCP.SndWnd, cfg.KCP.RcvWnd)
	}

	// 2. Multi-endpoint inheritance of auto_tune, max_bandwidth_mbps, and window re-evaluation.
	multiRaw := []byte(`
psk: shared-psk
kcp:
  mode: brutal
  bandwidth_mbps: 200
  max_bandwidth_mbps: 1200
  auto_tune: true
endpoints:
  - name: inherit-ep
    server_addr: 203.0.113.10:40443
    socks5: { listen: "127.0.0.1:1081" }
    kcp:
      data_shards: 10
      parity_shards: 3
  - name: fast-ep
    server_addr: 203.0.113.20:40443
    socks5: { listen: "127.0.0.1:1082" }
    kcp:
      bandwidth_mbps: 600
  - name: disabled-ep
    server_addr: 203.0.113.30:40443
    socks5: { listen: "127.0.0.1:1083" }
    kcp:
      auto_tune: false
      max_bandwidth_mbps: 900
`)
	mcfg, err := Parse(multiRaw)
	if err != nil {
		t.Fatalf("Parse multiRaw: %v", err)
	}
	if err := mcfg.Validate("client"); err != nil {
		t.Fatalf("Validate multiRaw: %v", err)
	}
	eps := mcfg.ResolvedEndpoints()
	if len(eps) != 3 {
		t.Fatalf("len(eps) = %d, want 3", len(eps))
	}
	if !eps[0].KCP.AutoTuneEnabled() || eps[0].KCP.MaxBandwidthMbps != 1200 || eps[0].KCP.SndWnd != 4096 || eps[0].KCP.RcvWnd != 4096 {
		t.Fatalf("inherit-ep mismatch: %+v", eps[0].KCP)
	}
	if !eps[1].KCP.AutoTuneEnabled() || eps[1].KCP.MaxBandwidthMbps != 1200 || eps[1].KCP.SndWnd != 8192 || eps[1].KCP.RcvWnd != 8192 {
		t.Fatalf("fast-ep mismatch (expected 8192 window for 600M override): %+v", eps[1].KCP)
	}
	if eps[2].KCP.AutoTuneEnabled() || eps[2].KCP.MaxBandwidthMbps != 900 {
		t.Fatalf("disabled-ep mismatch: %+v", eps[2].KCP)
	}
}

func TestGlobalAndAsymmetricMaxBandwidthCeilings(t *testing.T) {
	raw := []byte(`
psk: shared-psk
kcp:
  mode: brutal
  bandwidth_mbps: 600
  max_bandwidth_mbps: 1000
  max_down_bandwidth_mbps: 1000
  max_up_bandwidth_mbps: 50
endpoints:
  - name: high-cap
    server_addr: 203.0.113.10:443
    socks5: { listen: "127.0.0.1:1081" }
    kcp:
      max_bandwidth_mbps: 2500
  - name: low-cap
    server_addr: 203.0.113.20:443
    socks5: { listen: "127.0.0.1:1082" }
    kcp:
      max_bandwidth_mbps: 200
      max_up_bandwidth_mbps: 120
  - name: unset-cap
    server_addr: 203.0.113.30:443
    socks5: { listen: "127.0.0.1:1083" }
`)
	cfg, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if err := cfg.Validate("client"); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	eps := cfg.ResolvedEndpoints()
	if len(eps) != 3 {
		t.Fatalf("len(eps)=%d, want 3", len(eps))
	}
	if eps[0].KCP.MaxBandwidthMbps != 1000 || eps[0].KCP.EffectiveMaxDownBandwidthMbps() != 1000 || eps[0].KCP.EffectiveMaxUpBandwidthMbps() != 50 {
		t.Fatalf("high-cap mismatch: %+v", eps[0].KCP)
	}
	if eps[1].KCP.MaxBandwidthMbps != 200 || eps[1].KCP.EffectiveMaxDownBandwidthMbps() != 200 || eps[1].KCP.EffectiveMaxUpBandwidthMbps() != 50 {
		t.Fatalf("low-cap mismatch: %+v", eps[1].KCP)
	}
	if eps[2].KCP.MaxBandwidthMbps != 1000 || eps[2].KCP.EffectiveMaxDownBandwidthMbps() != 1000 || eps[2].KCP.EffectiveMaxUpBandwidthMbps() != 50 {
		t.Fatalf("unset-cap mismatch: %+v", eps[2].KCP)
	}

	for _, bad := range []string{
		"psk: s\nserver_addr: 203.0.113.10:443\nkcp:\n  mode: brutal\n  max_down_bandwidth_mbps: 10001\n",
		"psk: s\nserver_addr: 203.0.113.10:443\nkcp:\n  mode: brutal\n  max_up_bandwidth_mbps: -1\n",
	} {
		bc, err := Parse([]byte(bad))
		if err != nil {
			continue
		}
		if err := bc.Validate("client"); err == nil {
			t.Fatalf("expected Validate error for %q", bad)
		}
	}
}

func TestValidateIPv6Configs(t *testing.T) {
	cli, err := Parse([]byte(`
psk: secret
server_addr: "[2001:db8::10]:443"
local_ip: "2001:db8::2"
tls:
  enabled: true
kcp:
  mtu: 1403
  data_shards: 4
  parity_shards: 2
`))
	if err != nil {
		t.Fatalf("Parse IPv6 client: %v", err)
	}
	if err := cli.Validate("client"); err != nil {
		t.Fatalf("Validate IPv6 client failed: %v", err)
	}

	srvPlain, err := Parse([]byte(`
psk: secret
listen_addr: "[::]:443"
tls:
  enabled: false
kcp:
  mtu: 1415
  data_shards: 0
  parity_shards: 0
`))
	if err != nil {
		t.Fatalf("Parse plaintext IPv6 server: %v", err)
	}
	if err := srvPlain.Validate("server"); err != nil {
		t.Fatalf("Validate plaintext IPv6 server failed: %v", err)
	}

	srvDefaultOK, err := Parse([]byte(`
psk: secret
listen_addr: "[::]:443"
kcp:
  mtu: 1403
`))
	if err != nil {
		t.Fatalf("Parse default v2.2 IPv6 server (1403): %v", err)
	}
	if err := srvDefaultOK.Validate("server"); err != nil {
		t.Fatalf("Validate default v2.2 IPv6 server (1403) failed: %v", err)
	}

	srvDefaultBad, err := Parse([]byte(`
psk: secret
listen_addr: "[::]:443"
kcp:
  mtu: 1404
`))
	if err != nil {
		t.Fatalf("Parse default v2.2 IPv6 server (1404): %v", err)
	}
	if err := srvDefaultBad.Validate("server"); err == nil {
		t.Fatalf("expected Validate default v2.2 IPv6 server (mtu=1404 with TLS+FEC defaults) to fail")
	}
}

func TestStripeConnsSettingAutoAndOverrides(t *testing.T) {
	// Omitted, 0, and "auto" all enable AutoStripeEnabled() with ConnNum defaulting to 1.
	for _, snippet := range []string{
		"",
		"stripe_conns: 0\n",
		"stripe_conns: auto\n",
		"stripe_conns: \"AUTO\"\n",
	} {
		cfg, err := Parse([]byte("psk: s\nserver_addr: 203.0.113.10:443\n" + snippet))
		if err != nil {
			t.Fatalf("Parse(%q): %v", snippet, err)
		}
		if err := cfg.Validate("client"); err != nil {
			t.Fatalf("Validate(%q): %v", snippet, err)
		}
		if !cfg.AutoStripeEnabled() || cfg.StripeConns != 0 || cfg.ConnNum != 1 {
			t.Fatalf("snippet %q got Auto=%v Stripe=%d ConnNum=%d, want (true, 0, 1)",
				snippet, cfg.AutoStripeEnabled(), cfg.StripeConns, cfg.ConnNum)
		}
	}

	// Explicit pinned counts.
	cfgPin, err := Parse([]byte("psk: s\nserver_addr: 203.0.113.10:443\nstripe_conns: 3\n"))
	if err != nil {
		t.Fatalf("Parse pinned: %v", err)
	}
	if cfgPin.AutoStripeEnabled() || cfgPin.StripeConns != 3 || cfgPin.ConnNum != 3 {
		t.Fatalf("pinned got Auto=%v Stripe=%d ConnNum=%d, want (false, 3, 3)",
			cfgPin.AutoStripeEnabled(), cfgPin.StripeConns, cfgPin.ConnNum)
	}

	// Multi-endpoint overrides from top-level stripe_conns: 3 to auto and 1.
	multi, err := Parse([]byte(`
psk: shared
stripe_conns: 3
endpoints:
  - name: inherit
    server_addr: 203.0.113.10:443
    socks5: { listen: "127.0.0.1:1081" }
  - name: opt-auto
    server_addr: 203.0.113.11:443
    stripe_conns: auto
    socks5: { listen: "127.0.0.1:1082" }
  - name: opt-one
    server_addr: 203.0.113.12:443
    stripe_conns: 1
    socks5: { listen: "127.0.0.1:1083" }
`))
	if err != nil {
		t.Fatalf("Parse multi: %v", err)
	}
	if err := multi.Validate("client"); err != nil {
		t.Fatalf("Validate multi: %v", err)
	}
	eps := multi.ResolvedEndpoints()
	if eps[0].AutoStripeEnabled() || eps[0].StripeConns != 3 {
		t.Fatalf("inherit expected pinned 3, got Auto=%v Stripe=%d", eps[0].AutoStripeEnabled(), eps[0].StripeConns)
	}
	if !eps[1].AutoStripeEnabled() || eps[1].StripeConns != 0 {
		t.Fatalf("opt-auto expected auto (0), got Auto=%v Stripe=%d", eps[1].AutoStripeEnabled(), eps[1].StripeConns)
	}
	if eps[2].AutoStripeEnabled() || eps[2].StripeConns != 1 {
		t.Fatalf("opt-one expected pinned 1, got Auto=%v Stripe=%d", eps[2].AutoStripeEnabled(), eps[2].StripeConns)
	}

	// Invalid values rejected.
	for _, bad := range []string{"stripe_conns: bogus\n", "stripe_conns: 9\n", "stripe_conns: -1\n"} {
		cfg, err := Parse([]byte("psk: s\nserver_addr: 203.0.113.10:443\n" + bad))
		if err == nil {
			err = cfg.Validate("client")
		}
		if err == nil {
			t.Fatalf("expected error for %q, got nil", bad)
		}
	}
}

func TestSharePortDefaultsTrueAndRespectsExplicitFalse(t *testing.T) {
	srvDefault, err := Parse([]byte("mode: server\npsk: s\nlisten_addr: \"[::]:443\"\n"))
	if err != nil {
		t.Fatalf("Parse default server: %v", err)
	}
	if err := srvDefault.Validate("server"); err != nil {
		t.Fatalf("Validate default server: %v", err)
	}
	if !srvDefault.SharePortEnabled() {
		t.Fatalf("SharePortEnabled() = false, want true by default")
	}

	srvOff, err := Parse([]byte("mode: server\npsk: s\nlisten_addr: \"[::]:40443\"\nshare_port: false\n"))
	if err != nil {
		t.Fatalf("Parse share_port=false server: %v", err)
	}
	if srvOff.SharePortEnabled() {
		t.Fatalf("SharePortEnabled() = true, want false when explicitly disabled")
	}

	cliReject, err := Parse([]byte("mode: client\npsk: s\nserver_addr: 203.0.113.10:443\nshare_port: true\n"))
	if err != nil {
		t.Fatalf("Parse client share_port=true: %v", err)
	}
	if err := cliReject.Validate("client"); err == nil {
		t.Fatalf("expected error for share_port: true in client mode")
	}
}

func TestParseAndResolveServerAddr(t *testing.T) {
	validCases := []struct {
		input    string
		wantHost string
		wantPort uint16
		wantIP   string
	}{
		{"example.com:40443", "example.com", 40443, ""},
		{"example.com", "example.com", 443, ""},
		{"sub.node-1.example.com.", "sub.node-1.example.com.", 443, ""},
		{"localhost", "localhost", 443, ""},
		{"localhost:8443", "localhost", 8443, ""},
		{"203.0.113.10:40443", "203.0.113.10", 40443, "203.0.113.10"},
		{"203.0.113.10", "203.0.113.10", 443, "203.0.113.10"},
		{"[2001:db8::10]:40443", "2001:db8::10", 40443, "2001:db8::10"},
		{"[2001:db8::10]", "2001:db8::10", 443, "2001:db8::10"},
		{"2001:db8::10", "2001:db8::10", 443, "2001:db8::10"},
	}

	for _, tc := range validCases {
		t.Run("parse/"+tc.input, func(t *testing.T) {
			host, port, ip, err := ParseServerAddr(tc.input)
			if err != nil {
				t.Fatalf("ParseServerAddr(%q) failed: %v", tc.input, err)
			}
			if host != tc.wantHost || port != tc.wantPort {
				t.Fatalf("ParseServerAddr(%q) = (%q, %d), want (%q, %d)", tc.input, host, port, tc.wantHost, tc.wantPort)
			}
			gotIP := ""
			if ip.IsValid() {
				gotIP = ip.String()
			}
			if gotIP != tc.wantIP {
				t.Fatalf("ParseServerAddr(%q) ip = %q, want %q", tc.input, gotIP, tc.wantIP)
			}

			cfg, err := Parse([]byte("psk: secret\nserver_addr: \"" + tc.input + "\"\n"))
			if err != nil {
				t.Fatalf("Parse config failed: %v", err)
			}
			if err := cfg.Validate("client"); err != nil {
				t.Fatalf("Validate(client) failed for %q: %v", tc.input, err)
			}
		})
	}

	invalidCases := []string{
		"",
		"   ",
		":443",
		"example.com:",
		"example.com:0",
		"example.com:65536",
		"example.com:abc",
		"[example.com]:443",
		"[not-an-ip]",
		"[fe80::1%eth0]:443",
		"fe80::1%eth0",
		"999.999.999.999",
		"999.999.999.999:443",
		"12345",
		"https://example.com",
		"example.com/path",
		"bad host:443",
		"-bad.example.com",
		"bad-.example.com",
	}
	for _, input := range invalidCases {
		if _, _, _, err := ParseServerAddr(input); err == nil {
			t.Errorf("ParseServerAddr(%q) expected error, got nil", input)
		}
	}

	origLookup := lookupNetIP
	t.Cleanup(func() { lookupNetIP = origLookup })

	lookupCalls := 0
	lookupNetIP = func(ctx context.Context, network, host string) ([]netip.Addr, error) {
		lookupCalls++
		switch host {
		case "dual.example.com":
			return []netip.Addr{
				netip.MustParseAddr("2001:db8::10"),
				netip.MustParseAddr("203.0.113.10"),
			}, nil
		case "v6only.example.com":
			return []netip.Addr{
				netip.MustParseAddr("2001:db8::20"),
			}, nil
		case "empty.example.com":
			return nil, nil
		default:
			return nil, errors.New("nxdomain")
		}
	}

	// Literal IP skips DNS.
	ip, port, err := ResolveServerAddr(context.Background(), "203.0.113.99", "")
	if err != nil || ip != netip.MustParseAddr("203.0.113.99") || port != 443 || lookupCalls != 0 {
		t.Fatalf("literal resolve got (%v, %d, %v, calls=%d)", ip, port, err, lookupCalls)
	}

	// Dual-stack domain prefers IPv4 when local_ip is empty, defaults port to 443.
	ip, port, err = ResolveServerAddr(context.Background(), "dual.example.com", "")
	if err != nil || ip != netip.MustParseAddr("203.0.113.10") || port != 443 {
		t.Fatalf("dual default resolve got (%v, %d, %v)", ip, port, err)
	}

	// Dual-stack domain matches IPv6 local_ip and preserves explicit port.
	ip, port, err = ResolveServerAddr(context.Background(), "dual.example.com:8443", "2001:db8::1")
	if err != nil || ip != netip.MustParseAddr("2001:db8::10") || port != 8443 {
		t.Fatalf("dual v6 local_ip resolve got (%v, %d, %v)", ip, port, err)
	}

	// IPv6-only domain falls back to IPv6 when local_ip is empty.
	ip, port, err = ResolveServerAddr(context.Background(), "v6only.example.com", "")
	if err != nil || ip != netip.MustParseAddr("2001:db8::20") || port != 443 {
		t.Fatalf("v6only resolve got (%v, %d, %v)", ip, port, err)
	}

	// IPv6-only domain fails when local_ip is IPv4.
	if _, _, err := ResolveServerAddr(context.Background(), "v6only.example.com", "192.0.2.1"); err == nil {
		t.Fatalf("expected error for v6only domain with IPv4 local_ip")
	}

	// Empty / error lookup fails.
	if _, _, err := ResolveServerAddr(context.Background(), "empty.example.com", ""); err == nil {
		t.Fatalf("expected error for empty DNS result")
	}
	if _, _, err := ResolveServerAddr(context.Background(), "missing.example.com:443", ""); err == nil {
		t.Fatalf("expected error for DNS lookup failure")
	}

	// ResolveServerAddrPrefer keeps preferIP when still present (anti-flap for round-robin DNS).
	ip, port, err = ResolveServerAddrPrefer(context.Background(), "dual.example.com:443", "", netip.MustParseAddr("2001:db8::10"))
	if err != nil || ip != netip.MustParseAddr("2001:db8::10") || port != 443 {
		t.Fatalf("prefer present IP got (%v, %d, %v), want 2001:db8::10:443", ip, port, err)
	}

	// ResolveServerAddrPrefer switches when preferIP is no longer in DNS answer.
	ip, port, err = ResolveServerAddrPrefer(context.Background(), "dual.example.com", "", netip.MustParseAddr("198.51.100.1"))
	if err != nil || ip != netip.MustParseAddr("203.0.113.10") || port != 443 {
		t.Fatalf("prefer removed IP got (%v, %d, %v), want 203.0.113.10:443", ip, port, err)
	}

	// ResolveServerAddrPrefer respects local_ip family even if preferIP has opposite family.
	ip, port, err = ResolveServerAddrPrefer(context.Background(), "dual.example.com", "192.0.2.1", netip.MustParseAddr("2001:db8::10"))
	if err != nil || ip != netip.MustParseAddr("203.0.113.10") || port != 443 {
		t.Fatalf("prefer mismatched family got (%v, %d, %v), want 203.0.113.10:443", ip, port, err)
	}

	// ValidateResolvedMTU rejects MTU exceeding IPv6 limit (explicit plaintext to test 1430 vs 1415 boundary).
	cfgMTU, err := Parse([]byte("psk: s\nserver_addr: v6only.example.com\ntls:\n  enabled: false\nkcp:\n  mtu: 1430\n  data_shards: 0\n  parity_shards: 0\n"))
	if err != nil {
		t.Fatal(err)
	}
	if err := cfgMTU.Validate("client"); err != nil {
		t.Fatalf("static Validate(client) for hostname should pass: %v", err)
	}
	if err := cfgMTU.ValidateResolvedMTU(netip.MustParseAddr("2001:db8::20")); err == nil {
		t.Fatalf("expected ValidateResolvedMTU to reject mtu=1430 for IPv6")
	}
	if err := cfgMTU.ValidateResolvedMTU(netip.MustParseAddr("203.0.113.10")); err != nil {
		t.Fatalf("unexpected ValidateResolvedMTU error for IPv4: %v", err)
	}

	// Custom and invalid dns_refresh_interval.
	cfgDNS, err := Parse([]byte("psk: s\nserver_addr: dual.example.com\ndns_refresh_interval: 15s\n"))
	if err != nil || cfgDNS.DNSRefreshInterval != 15*time.Second || cfgDNS.Validate("client") != nil {
		t.Fatalf("custom dns_refresh_interval failed: cfg=%+v err=%v", cfgDNS, err)
	}
	cfgBadDNS, err := Parse([]byte("psk: s\nserver_addr: dual.example.com\ndns_refresh_interval: -5s\n"))
	if err != nil {
		t.Fatal(err)
	}
	if err := cfgBadDNS.Validate("client"); err == nil {
		t.Fatalf("expected error for negative dns_refresh_interval")
	}
}

func TestResolvedListenAddrPorts(t *testing.T) {
	// 1. listen_addr only
	cfg1, err := Parse([]byte("mode: server\npsk: s\nlisten_addr: \"[::]:443\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg1.Validate("server"); err != nil {
		t.Fatalf("Validate cfg1: %v", err)
	}
	ip, ports, err := cfg1.ResolvedListenAddrPorts()
	if err != nil || ip != netip.IPv6Unspecified() || len(ports) != 1 || ports[0] != 443 {
		t.Fatalf("cfg1 got (%v, %v, %v)", ip, ports, err)
	}

	// 2. listen_ports only (defaults to ::, supports ints, strings, comma-separated, ranges, dedup & sort)
	cfg2, err := Parse([]byte(`
mode: server
psk: s
listen_ports:
  - 8443
  - "443, 8443"
  - "40000-40002"
`))
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg2.Validate("server"); err != nil {
		t.Fatalf("Validate cfg2: %v", err)
	}
	ip, ports, err = cfg2.ResolvedListenAddrPorts()
	want := []uint16{443, 8443, 40000, 40001, 40002}
	if err != nil || ip != netip.IPv6Unspecified() || len(ports) != len(want) {
		t.Fatalf("cfg2 got (%v, %v, %v), want (::, %v)", ip, ports, err, want)
	}
	for i := range want {
		if ports[i] != want[i] {
			t.Fatalf("cfg2 ports[%d]=%d, want %d", i, ports[i], want[i])
		}
	}

	// 3. listen_addr + listen_ports merged & deduplicated
	cfg3, err := Parse([]byte(`
mode: server
psk: s
listen_addr: "203.0.113.10:443"
listen_ports: [443, 9443]
`))
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg3.Validate("server"); err != nil {
		t.Fatalf("Validate cfg3: %v", err)
	}
	ip, ports, err = cfg3.ResolvedListenAddrPorts()
	if err != nil || ip != netip.MustParseAddr("203.0.113.10") || len(ports) != 2 || ports[0] != 443 || ports[1] != 9443 {
		t.Fatalf("cfg3 got (%v, %v, %v)", ip, ports, err)
	}

	// 4. Invalid multi-port configs rejected
	for _, tc := range []struct {
		name string
		yaml string
	}{
		{"port zero", "mode: server\npsk: s\nlisten_ports: [0]\n"},
		{"port too high", "mode: server\npsk: s\nlisten_ports: [70000]\n"},
		{"reversed range", "mode: server\npsk: s\nlisten_ports: [\"9000-8000\"]\n"},
		{"non-numeric", "mode: server\npsk: s\nlisten_ports: [\"https\"]\n"},
		{"too many intervals", "mode: server\npsk: s\nlisten_ports: [\"1000,1002,1004,1006,1008,1010,1012,1014,1016,1018,1020,1022,1024,1026,1028,1030,1032,1034,1036,1038,1040,1042,1044,1046,1048,1050,1052,1054,1056,1058,1060,1062,1064,1066,1068,1070,1072,1074,1076,1078,1080,1082,1084,1086,1088,1090,1092,1094,1096,1098,1100,1102,1104,1106,1108,1110,1112,1114,1116,1118,1120,1122,1124,1126,1128\"]\n"},
	} {
		cfg, err := Parse([]byte(tc.yaml))
		if err != nil {
			t.Fatalf("%s: unexpected parse err: %v", tc.name, err)
		}
		if err := cfg.Validate("server"); err == nil {
			t.Errorf("%s: expected validation error, got nil", tc.name)
		}
	}
}

func TestOutboundInterfaceValidation(t *testing.T) {
	// Valid in server mode (trimmed).
	cfgSrv, err := Parse([]byte("mode: server\npsk: s\nlisten_addr: \"[::]:443\"\noutbound_interface: \" eth1 \"\n"))
	if err != nil {
		t.Fatalf("Parse server: %v", err)
	}
	if cfgSrv.OutboundInterface != "eth1" {
		t.Fatalf("OutboundInterface = %q, want eth1", cfgSrv.OutboundInterface)
	}
	if err := cfgSrv.Validate("server"); err != nil {
		t.Fatalf("Validate(server) failed: %v", err)
	}

	// Rejected in client mode.
	cfgCli, err := Parse([]byte("mode: client\npsk: s\nserver_addr: 203.0.113.10:443\noutbound_interface: eth1\n"))
	if err != nil {
		t.Fatalf("Parse client: %v", err)
	}
	if err := cfgCli.Validate("client"); err == nil {
		t.Fatal("expected Validate(client) to reject outbound_interface")
	}

	// Rejected with NUL byte.
	cfgNul := &Config{
		Mode:              "server",
		PSK:               "s",
		ListenAddr:        "[::]:443",
		OutboundInterface: "eth1\x00bad",
	}
	cfgNul.applyDefaults()
	if err := cfgNul.Validate("server"); err == nil {
		t.Fatal("expected Validate(server) to reject NUL byte in outbound_interface")
	}
}

func TestResolvedServerPorts(t *testing.T) {
	cfg, err := Parse([]byte(`
mode: client
psk: test-secret
server_addr: 203.0.113.10:443
server_ports: ["40443-40445", "443,40444"]
`))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if err := cfg.Validate("client"); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	ports, err := cfg.ResolvedServerPorts(443)
	if err != nil {
		t.Fatalf("ResolvedServerPorts: %v", err)
	}
	want := []uint16{443, 40443, 40444, 40445}
	if len(ports) != len(want) {
		t.Fatalf("ports=%v want=%v", ports, want)
	}
	for i := range want {
		if ports[i] != want[i] {
			t.Fatalf("ports[%d]=%d want=%d (full=%v)", i, ports[i], want[i], ports)
		}
	}

	// Endpoint inheritance and per-endpoint override.
	cfgMulti, err := Parse([]byte(`
mode: client
psk: test-secret
server_ports: ["40443"]
endpoints:
  - name: inherit
    server_addr: 203.0.113.10:443
    http: { listen: "127.0.0.1:20801" }
  - name: override
    server_addr: 203.0.113.11:443
    server_ports: ["40445-40446"]
    http: { listen: "127.0.0.1:20802" }
`))
	if err != nil {
		t.Fatalf("Parse multi: %v", err)
	}
	if err := cfgMulti.Validate("client"); err != nil {
		t.Fatalf("Validate multi: %v", err)
	}
	eps := cfgMulti.ResolvedEndpoints()
	p0, _ := eps[0].ResolvedServerPorts(443)
	p1, _ := eps[1].ResolvedServerPorts(443)
	if len(p0) != 2 || p0[0] != 443 || p0[1] != 40443 {
		t.Fatalf("inherit ports=%v want [443 40443]", p0)
	}
	if len(p1) != 3 || p1[0] != 443 || p1[1] != 40445 || p1[2] != 40446 {
		t.Fatalf("override ports=%v want [443 40445 40446]", p1)
	}

	// Invalid range rejected.
	cfgBad, err := Parse([]byte("mode: client\npsk: s\nserver_addr: 203.0.113.10:443\nserver_ports: [\"40445-40443\"]\n"))
	if err != nil {
		t.Fatalf("Parse bad: %v", err)
	}
	if err := cfgBad.Validate("client"); err == nil {
		t.Fatal("expected Validate(client) to reject inverted server_ports range")
	}
}

func TestExplicitOptOutsOverrideOptimalDefaults(t *testing.T) {
	raw := []byte(`
mode: client
psk: secret
server_addr: 203.0.113.10:443
stripe_conns: 1
tls:
  enabled: false
kcp:
  mode: fast2
  data_shards: 0
  parity_shards: 0
  auto_fec: false
  auto_tune: false
`)
	cfg, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse opt-out: %v", err)
	}
	if err := cfg.Validate("client"); err != nil {
		t.Fatalf("Validate opt-out: %v", err)
	}
	if cfg.TLS.Enabled {
		t.Errorf("TLS.Enabled = true, want false")
	}
	if cfg.KCP.Mode != "fast2" {
		t.Errorf("KCP.Mode = %q, want fast2", cfg.KCP.Mode)
	}
	if cfg.KCP.DataShards != 0 || cfg.KCP.ParityShards != 0 {
		t.Errorf("FEC shards = %d/%d, want 0/0", cfg.KCP.DataShards, cfg.KCP.ParityShards)
	}
	if cfg.KCP.AutoFECEnabled() {
		t.Errorf("AutoFECEnabled = true, want false")
	}
	if cfg.KCP.AutoTuneEnabled() {
		t.Errorf("AutoTuneEnabled = true, want false")
	}
	if cfg.AutoStripeEnabled() || cfg.StripeConns != 1 {
		t.Errorf("StripeConns = %d (auto=%v), want pinned 1", cfg.StripeConns, cfg.AutoStripeEnabled())
	}

	// Explicit auto_fec: false without shards also keeps shards 0/0.
	noAutoFEC, err := Parse([]byte("psk: s\nserver_addr: 203.0.113.10:443\nkcp:\n  auto_fec: false\n"))
	if err != nil {
		t.Fatalf("Parse noAutoFEC: %v", err)
	}
	if noAutoFEC.KCP.DataShards != 0 || noAutoFEC.KCP.ParityShards != 0 || noAutoFEC.KCP.AutoFECEnabled() {
		t.Errorf("auto_fec=false got shards %d/%d auto=%v, want 0/0 false",
			noAutoFEC.KCP.DataShards, noAutoFEC.KCP.ParityShards, noAutoFEC.KCP.AutoFECEnabled())
	}

	// Multi-endpoint inheritance and per-endpoint opt-out from optimal defaults.
	multi, err := Parse([]byte(`
psk: shared
endpoints:
  - name: default-optimal
    server_addr: 203.0.113.10:443
    socks5: { listen: "127.0.0.1:1081" }
  - name: opt-out-ep
    server_addr: 203.0.113.11:443
    socks5: { listen: "127.0.0.1:1082" }
    stripe_conns: 1
    tls:
      enabled: false
    kcp:
      mode: fast2
      data_shards: 0
      parity_shards: 0
      auto_tune: false
`))
	if err != nil {
		t.Fatalf("Parse multi: %v", err)
	}
	if err := multi.Validate("client"); err != nil {
		t.Fatalf("Validate multi: %v", err)
	}
	eps := multi.ResolvedEndpoints()
	if !eps[0].TLS.Enabled || eps[0].KCP.Mode != "brutal" || eps[0].KCP.DataShards != 10 || eps[0].KCP.ParityShards != 3 || !eps[0].KCP.AutoFECEnabled() || !eps[0].KCP.AutoTuneEnabled() {
		t.Errorf("default-optimal endpoint mismatch: tls=%v kcp=%+v", eps[0].TLS.Enabled, eps[0].KCP)
	}
	if eps[1].TLS.Enabled || eps[1].KCP.Mode != "fast2" || eps[1].KCP.DataShards != 0 || eps[1].KCP.ParityShards != 0 || eps[1].KCP.AutoFECEnabled() || eps[1].KCP.AutoTuneEnabled() || eps[1].AutoStripeEnabled() {
		t.Errorf("opt-out-ep endpoint mismatch: tls=%v stripe=%d kcp=%+v", eps[1].TLS.Enabled, eps[1].StripeConns, eps[1].KCP)
	}

	var defaultHop PortHopConfig
	if defaultHop.EffectiveEnabled(2) {
		t.Errorf("default PortHopConfig.EffectiveEnabled(2) = true, want false")
	}
	if !defaultHop.EffectiveEnabled(4) {
		t.Errorf("default PortHopConfig.EffectiveEnabled(4) = false, want true")
	}
	on := true
	if !(PortHopConfig{Enabled: &on}).EffectiveEnabled(2) {
		t.Errorf("explicit enabled=true PortHopConfig.EffectiveEnabled(2) = false, want true")
	}
	off := false
	if (PortHopConfig{Enabled: &off}).EffectiveEnabled(10) {
		t.Errorf("explicit enabled=false PortHopConfig.EffectiveEnabled(10) = true, want false")
	}
}
