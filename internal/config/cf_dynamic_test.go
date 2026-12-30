package config

import (
	"testing"
)

func TestXHTTPCFDynamicConfigDefaultsValidationAndInheritance(t *testing.T) {
	t.Run("default disabled even when domain set", func(t *testing.T) {
		cfg, err := Parse([]byte(`
psk: "secret-psk"
server_addr: "203.0.113.10:443"
xhttp:
  cf_dynamic:
    domain: "  *.XX.COM. "
    auth_token: "  tok-123  "
`))
		if err != nil {
			t.Fatalf("Parse: %v", err)
		}
		if err := cfg.Validate("client"); err != nil {
			t.Fatalf("Validate: %v", err)
		}
		if cfg.XHTTP.CFDynamic.IsEnabled() {
			t.Fatal("expected cf_dynamic disabled by default")
		}
		if got := cfg.XHTTP.CFDynamic.Domain; got != "xx.com" {
			t.Fatalf("normalized Domain = %q, want %q", got, "xx.com")
		}
		if got := cfg.XHTTP.CFDynamic.AuthToken; got != "tok-123" {
			t.Fatalf("trimmed AuthToken = %q, want %q", got, "tok-123")
		}
	})

	t.Run("enabled requires valid domain and auth_token", func(t *testing.T) {
		badCases := []struct {
			name string
			yaml string
		}{
			{
				name: "missing domain",
				yaml: "psk: s\nserver_addr: 203.0.113.10:443\nxhttp:\n  cf_dynamic:\n    enabled: true\n    auth_token: secret\n",
			},
			{
				name: "missing auth_token",
				yaml: "psk: s\nserver_addr: 203.0.113.10:443\nxhttp:\n  cf_dynamic:\n    enabled: true\n    domain: xx.com\n",
			},
			{
				name: "blank auth_token",
				yaml: "psk: s\nserver_addr: 203.0.113.10:443\nxhttp:\n  cf_dynamic:\n    enabled: true\n    domain: xx.com\n    auth_token: \"   \"\n",
			},
			{
				name: "single label",
				yaml: "psk: s\nserver_addr: 203.0.113.10:443\nxhttp:\n  cf_dynamic:\n    enabled: true\n    domain: localhost\n    auth_token: secret\n",
			},
			{
				name: "scheme included",
				yaml: "psk: s\nserver_addr: 203.0.113.10:443\nxhttp:\n  cf_dynamic:\n    enabled: true\n    domain: https://xx.com\n    auth_token: secret\n",
			},
			{
				name: "port included",
				yaml: "psk: s\nserver_addr: 203.0.113.10:443\nxhttp:\n  cf_dynamic:\n    enabled: true\n    domain: xx.com:443\n    auth_token: secret\n",
			},
			{
				name: "leading hyphen label",
				yaml: "psk: s\nserver_addr: 203.0.113.10:443\nxhttp:\n  cf_dynamic:\n    enabled: true\n    domain: -bad.xx.com\n    auth_token: secret\n",
			},
			{
				name: "inner wildcard",
				yaml: "psk: s\nserver_addr: 203.0.113.10:443\nxhttp:\n  cf_dynamic:\n    enabled: true\n    domain: a.*.xx.com\n    auth_token: secret\n",
			},
			{
				name: "invalid host_format",
				yaml: "psk: s\nserver_addr: 203.0.113.10:443\nxhttp:\n  cf_dynamic:\n    enabled: true\n    domain: xx.com\n    auth_token: secret\n    host_format: base32\n",
			},
			{
				name: "invalid auth_header",
				yaml: "psk: s\nserver_addr: 203.0.113.10:443\nxhttp:\n  cf_dynamic:\n    enabled: true\n    domain: xx.com\n    auth_token: secret\n    auth_header: \"Bad Header:\"\n",
			},
			{
				name: "invalid preferred_ips entry",
				yaml: "psk: s\nserver_addr: 203.0.113.10:443\nxhttp:\n  cf_dynamic:\n    enabled: true\n    domain: xx.com\n    auth_token: secret\n    preferred_ips: [\"104.16.132.229:99999\"]\n",
			},
		}
		for _, tc := range badCases {
			t.Run(tc.name, func(t *testing.T) {
				cfg, err := Parse([]byte(tc.yaml))
				if err != nil {
					t.Fatalf("Parse: %v", err)
				}
				if err := cfg.Validate("client"); err == nil {
					t.Fatalf("expected validation error for %s", tc.name)
				}
			})
		}
	})

	t.Run("multi-endpoint inheritance and explicit disable", func(t *testing.T) {
		cfg, err := Parse([]byte(`
psk: "secret-psk"
xhttp:
  cf_dynamic:
    enabled: true
    domain: "*.Example.COM"
    auth_token: "global-worker-secret"
endpoints:
  - name: inherit-all
    server_addr: "203.0.113.10:443"
    socks5:
      listen: "127.0.0.1:10801"
  - name: inherit-domain-override-off
    server_addr: "203.0.113.11:443"
    xhttp:
      cf_dynamic:
        enabled: false
    socks5:
      listen: "127.0.0.1:10802"
  - name: custom-domain-and-token
    server_addr: "203.0.113.12:443"
    xhttp:
      cf_dynamic:
        domain: "p.other.example"
        auth_token: "ep-worker-secret"
    socks5:
      listen: "127.0.0.1:10803"
`))
		if err != nil {
			t.Fatalf("Parse: %v", err)
		}
		if err := cfg.Validate("client"); err != nil {
			t.Fatalf("Validate: %v", err)
		}
		eps := cfg.ResolvedEndpoints()
		if len(eps) != 3 {
			t.Fatalf("len(eps) = %d, want 3", len(eps))
		}
		if !eps[0].XHTTP.CFDynamic.IsEnabled() || eps[0].XHTTP.CFDynamic.Domain != "example.com" || eps[0].XHTTP.CFDynamic.AuthToken != "global-worker-secret" {
			t.Fatalf("ep0 cf_dynamic = %+v, want enabled=true domain=example.com token=global-worker-secret", eps[0].XHTTP.CFDynamic)
		}
		if eps[1].XHTTP.CFDynamic.IsEnabled() || eps[1].XHTTP.CFDynamic.Domain != "example.com" || eps[1].XHTTP.CFDynamic.AuthToken != "global-worker-secret" {
			t.Fatalf("ep1 cf_dynamic = %+v, want enabled=false domain=example.com token=global-worker-secret", eps[1].XHTTP.CFDynamic)
		}
		if !eps[2].XHTTP.CFDynamic.IsEnabled() || eps[2].XHTTP.CFDynamic.Domain != "p.other.example" || eps[2].XHTTP.CFDynamic.AuthToken != "ep-worker-secret" {
			t.Fatalf("ep2 cf_dynamic = %+v, want enabled=true domain=p.other.example token=ep-worker-secret", eps[2].XHTTP.CFDynamic)
		}
	})

	t.Run("preferred_ips dedup and inheritance", func(t *testing.T) {
		cfg, err := Parse([]byte(`
psk: "secret-psk"
xhttp:
  cf_dynamic:
    enabled: true
    domain: "xx.com"
    auth_token: "tok"
    preferred_ips: [" 104.16.132.229 ", "104.16.132.229", "[2606:4700::6810:84e5]:443", "cf.example.com"]
endpoints:
  - name: ep1
    server_addr: "203.0.113.10:443"
    xhttp:
      path: "/custom"
    socks5:
      listen: "127.0.0.1:10811"
`))
		if err != nil {
			t.Fatalf("Parse: %v", err)
		}
		if err := cfg.Validate("client"); err != nil {
			t.Fatalf("Validate: %v", err)
		}
		eps := cfg.ResolvedEndpoints()
		got := eps[0].XHTTP.CFDynamic.PreferredIPs
		if len(got) != 3 || got[0] != "104.16.132.229" || got[1] != "[2606:4700::6810:84e5]:443" || got[2] != "cf.example.com" {
			t.Fatalf("PreferredIPs = %v, want 3 deduplicated entries", got)
		}
		if !eps[0].XHTTP.CFDynamic.AutoSelectIPEnabled() {
			t.Fatal("expected AutoSelectIPEnabled=true by default")
		}
	})

	t.Run("multi-domain pool supports shorthand overrides and dedup", func(t *testing.T) {
		cfg, err := Parse([]byte(`
psk: "secret-psk"
server_addr: "203.0.113.10:443"
xhttp:
  cf_dynamic:
    enabled: true
    auth_token: "default-tok"
    auth_header: "X-Shared-Sig"
    preferred_ips: ["saas.sin.fan"]
    domains:
      - "*.ACCT1.COM."
      - domain: "acct2.com"
        auth_token: "tok-2"
        auth_header: "X-Acct2-Sig"
        host_format: "dashed"
      - domain: "acct1.com"
`))
		if err != nil {
			t.Fatalf("Parse: %v", err)
		}
		if err := cfg.Validate("client"); err != nil {
			t.Fatalf("Validate: %v", err)
		}
		ds := cfg.XHTTP.CFDynamic.ResolvedDomains()
		if len(ds) != 2 {
			t.Fatalf("len(ResolvedDomains) = %d, want 2", len(ds))
		}
		if ds[0].Domain != "acct1.com" || ds[0].AuthToken != "default-tok" || ds[0].AuthHeader != "X-Shared-Sig" || len(ds[0].PreferredIPs) != 1 {
			t.Fatalf("ds[0] = %+v", ds[0])
		}
		if ds[1].Domain != "acct2.com" || ds[1].AuthToken != "tok-2" || ds[1].AuthHeader != "X-Acct2-Sig" || ds[1].HostFormat != "dashed" {
			t.Fatalf("ds[1] = %+v", ds[1])
		}
	})

	t.Run("multi-domain pool rejects missing token", func(t *testing.T) {
		cfg, err := Parse([]byte(`
psk: "secret-psk"
server_addr: "203.0.113.10:443"
xhttp:
  cf_dynamic:
    enabled: true
    domains:
      - "acct1.com"
`))
		if err != nil {
			t.Fatalf("Parse: %v", err)
		}
		if err := cfg.Validate("client"); err == nil {
			t.Fatal("expected error when no auth_token is provided for domains[]")
		}
	})
}
