package config

import (
	"testing"
)

func FuzzConfigParseAndValidate(f *testing.F) {
	f.Add([]byte("psk: test-psk\nserver_addr: 203.0.113.10:443\nstripe_conns: auto\ntls:\n  enabled: true\n  sni: www.example.com\n  fingerprint: chrome\nkcp:\n  mode: brutal\n  bandwidth_mbps: 200\n  max_bandwidth_mbps: 1000\n  data_shards: 10\n  parity_shards: 3\n  auto_fec: true\nsocks5:\n  listen: 127.0.0.1:1080\n"))
	f.Add([]byte("psk: srv-psk\nlisten_addr: \"[::]:443\"\nlisten_ports:\n  - \"443,40443\"\n  - \"50000-50002\"\nshare_port: true\ntls:\n  enabled: true\n  server_names:\n    - www.example.com\nkcp:\n  mode: brutal\n  data_shards: 10\n  parity_shards: 3\n"))
	f.Add([]byte("psk: multi-psk\nendpoints:\n  - name: a\n    server_addr: example.com:443\n    stripe_conns: 3\n    vless:\n      listen: 127.0.0.1:10811\n      uuid: 00112233-4455-6677-8899-aabbccddeeff\n  - name: b\n    server_addr: \"[2001:db8::1]:443\"\n    http:\n      listen: 127.0.0.1:20811\n"))
	f.Add([]byte("stripe_conns: invalid\n"))
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 16384 {
			return
		}
		cfg, err := Parse(data)
		if err != nil {
			return
		}
		_ = cfg.ResolvedEndpoints()
		_ = cfg.Validate("client")
		_ = cfg.Validate("server")
		if _, ranges, err := cfg.ResolvedListenAddrPortRanges(); err == nil {
			if len(ranges) > MaxPortRanges {
				t.Fatalf("ranges count %d > MaxPortRanges %d", len(ranges), MaxPortRanges)
			}
			for _, r := range ranges {
				if r.Start == 0 || r.End == 0 || r.Start > r.End {
					t.Fatalf("ResolvedListenAddrPortRanges returned invalid range %+v", r)
				}
			}
		}
	})
}

func FuzzConfigAddrPortUUIDParsers(f *testing.F) {
	f.Add("example.com:443")
	f.Add("[2001:db8::1]:8443")
	f.Add("[::]:443")
	f.Add(":443")
	f.Add("203.0.113.10")
	f.Add("443,8080-8085")
	f.Add("00112233-4455-6677-8899-aabbccddeeff")
	f.Add("1-65535")
	f.Add("999.999.999.999")
	f.Add("")

	f.Fuzz(func(t *testing.T, s string) {
		if len(s) > 512 {
			return
		}
		if _, port, _, err := ParseServerAddr(s); err == nil && port == 0 {
			t.Fatalf("ParseServerAddr(%q) returned port 0", s)
		}
		if _, port, err := ParseIPHostPort(s); err == nil && port == 0 {
			t.Fatalf("ParseIPHostPort(%q) returned port 0", s)
		}
		if _, port, err := ParseIPv4HostPort(s); err == nil && port == 0 {
			t.Fatalf("ParseIPv4HostPort(%q) returned port 0", s)
		}
		_, _ = ParseUUID(s)
		cfg := Config{ListenPorts: []string{s}}
		if _, ranges, err := cfg.ResolvedListenAddrPortRanges(); err == nil {
			if len(ranges) > MaxPortRanges {
				t.Fatalf("ListenPorts %q produced %d > %d ranges", s, len(ranges), MaxPortRanges)
			}
			for _, r := range ranges {
				if r.Start == 0 || r.End == 0 || r.Start > r.End {
					t.Fatalf("ListenPorts %q returned invalid range %+v", s, r)
				}
			}
		}
	})
}
