package config

import "testing"

func TestEndpointInheritancePreservesTLSEnabledAndFECShards(t *testing.T) {
	raw := []byte(`
psk: shared-psk
tls:
  enabled: true
  sni: www.microsoft.com
kcp:
  mode: brutal
  bandwidth_mbps: 200
  data_shards: 20
  parity_shards: 6
endpoints:
  - name: inherit-both
    server_addr: 203.0.113.10:443
    socks5: { listen: "127.0.0.1:1081" }
    tls:
      sni: www.apple.com
    kcp:
      bandwidth_mbps: 100
  - name: disable-tls-and-fec
    server_addr: 203.0.113.11:443
    socks5: { listen: "127.0.0.1:1082" }
    tls:
      enabled: false
    kcp:
      data_shards: 0
      parity_shards: 0
`)
	cfg, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if err := cfg.Validate("client"); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	eps := cfg.ResolvedEndpoints()
	if len(eps) != 2 {
		t.Fatalf("len(eps) = %d, want 2", len(eps))
	}
	if !eps[0].TLS.Enabled || eps[0].TLS.SNI != "www.apple.com" {
		t.Fatalf("inherit-both TLS = %+v, want enabled=true sni=www.apple.com", eps[0].TLS)
	}
	if eps[0].KCP.DataShards != 20 || eps[0].KCP.ParityShards != 6 || eps[0].KCP.BandwidthMbps != 100 {
		t.Fatalf("inherit-both KCP = %+v, want 20/6 bw=100", eps[0].KCP)
	}
	if eps[1].TLS.Enabled {
		t.Fatalf("disable-tls-and-fec TLS.Enabled = true, want false")
	}
	if eps[1].KCP.DataShards != 0 || eps[1].KCP.ParityShards != 0 {
		t.Fatalf("disable-tls-and-fec KCP shards = %d/%d, want 0/0", eps[1].KCP.DataShards, eps[1].KCP.ParityShards)
	}
}
