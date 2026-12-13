package config

import (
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
	if cfg.Cipher != "aes-256-gcm" {
		t.Errorf("Cipher = %q, want aes-256-gcm", cfg.Cipher)
	}
	if cfg.KCP.Mode != "fast2" {
		t.Errorf("KCP.Mode = %q, want fast2", cfg.KCP.Mode)
	}
	if cfg.KCP.MTU != 1350 {
		t.Errorf("KCP.MTU = %d, want 1350", cfg.KCP.MTU)
	}
	if cfg.KCP.DataShards != 0 || cfg.KCP.ParityShards != 0 {
		t.Errorf("FEC shards = %d/%d, want 0/0", cfg.KCP.DataShards, cfg.KCP.ParityShards)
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
	if cfg.SOCKS5.Listen != "127.0.0.1:1080" {
		t.Errorf("SOCKS5.Listen = %q, want 127.0.0.1:1080", cfg.SOCKS5.Listen)
	}
	if !cfg.VerifyChecksumEnabled() {
		t.Errorf("VerifyChecksumEnabled = false, want true")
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
			name: "ipv6 server addr",
			mode: "client",
			yaml: "psk: s\nserver_addr: \"[::1]:443\"\n",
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
