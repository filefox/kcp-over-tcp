package uri

import (
	"strings"
	"testing"

	"kot/internal/config"
)

func TestCFOverrideParseAndStringRoundTrip(t *testing.T) {
	t.Run("minimal omits defaults", func(t *testing.T) {
		ov, err := ParseCF("kot-cf://tok_abc-123@*.example.com")
		if err != nil {
			t.Fatalf("ParseCF: %v", err)
		}
		if ov.Domain != "example.com" || ov.AuthToken != "tok_abc-123" {
			t.Fatalf("unexpected parsed fields: %+v", ov)
		}
		if got := ov.String(); got != "kot-cf://tok_abc-123@example.com" {
			t.Fatalf("String() = %q, want %q", got, "kot-cf://tok_abc-123@example.com")
		}
	})

	t.Run("full options round trip", func(t *testing.T) {
		autoOff := false
		plainOn := true
		insecOff := false
		orig := &CFOverride{
			Name:               "acct-1",
			Domain:             "Example.COM.",
			AuthToken:          "sec:ret@key/1",
			AuthHeader:         "X-Edge-Sig-1A2B",
			HostFormat:         "dashed",
			OriginPort:         18080,
			Path:               "/assets/sync-9f",
			PreferredIPs:       []string{"saas.sin.fan", "1.1.1.1:443"},
			AutoSelectIP:       &autoOff,
			PlainHTTP:          &plainOn,
			InsecureSkipVerify: &insecOff,
		}
		encoded := orig.String()
		got, err := ParseCF(encoded)
		if err != nil {
			t.Fatalf("ParseCF(%q): %v", encoded, err)
		}
		if got.Domain != "example.com" || got.AuthToken != orig.AuthToken || got.AuthHeader != orig.AuthHeader ||
			got.HostFormat != "dashed" || got.OriginPort != 18080 || got.Path != orig.Path || got.Name != orig.Name {
			t.Fatalf("round-trip mismatch: got=%+v orig=%+v", got, orig)
		}
		if len(got.PreferredIPs) != 2 || got.PreferredIPs[0] != "saas.sin.fan" {
			t.Fatalf("preferred_ips mismatch: %v", got.PreferredIPs)
		}
		if got.AutoSelectIP == nil || *got.AutoSelectIP || got.PlainHTTP == nil || !*got.PlainHTTP || got.InsecureSkipVerify == nil || *got.InsecureSkipVerify {
			t.Fatalf("boolean flags mismatch: %+v", got)
		}
	})

	t.Run("invalid inputs rejected", func(t *testing.T) {
		bad := []string{
			"",
			"kot://psk@example.com:443",
			"kot-cf://example.com",
			"kot-cf://@example.com",
			"kot-cf://tok@:443",
			"kot-cf://tok@example.com?fmt=hex",
			"kot-cf://tok@example.com?hdr=Bad Header!",
			"kot-cf://tok@example.com?auto_ip=maybe",
		}
		for _, s := range bad {
			if _, err := ParseCF(s); err == nil {
				t.Errorf("expected ParseCF(%q) to fail", s)
			}
		}
	})
}

func TestApplyCFOverridesToYAML(t *testing.T) {
	baseYAML := []byte(`# keep this comment
mode: client
psk: "my-secret-psk"
server_addr: "203.0.113.10:40443"
socks5:
  listen: "127.0.0.1:1080"
`)

	ov1, err := ParseCF("kot-cf://token-one@acct1.example?ips=saas.sin.fan")
	if err != nil {
		t.Fatal(err)
	}
	patched1, err := ApplyCFOverridesToYAML(baseYAML, []*CFOverride{ov1}, CFImportOptions{})
	if err != nil {
		t.Fatalf("ApplyCFOverridesToYAML single: %v", err)
	}
	if !strings.Contains(string(patched1), "# keep this comment") {
		t.Fatalf("expected comment to be preserved:\n%s", patched1)
	}
	cfg1, err := config.Parse(patched1)
	if err != nil {
		t.Fatalf("config.Parse patched1: %v", err)
	}
	if !cfg1.XHTTP.CFDynamic.IsEnabled() || cfg1.XHTTP.CFDynamic.Domain != "acct1.example" || cfg1.XHTTP.CFDynamic.AuthToken != "token-one" {
		t.Fatalf("unexpected cfg1 cf_dynamic: %+v", cfg1.XHTTP.CFDynamic)
	}
	if len(cfg1.XHTTP.CFDynamic.PreferredIPs) != 1 || cfg1.XHTTP.CFDynamic.PreferredIPs[0] != "saas.sin.fan" {
		t.Fatalf("unexpected cfg1 preferred_ips: %v", cfg1.XHTTP.CFDynamic.PreferredIPs)
	}

	// Import second domain -> promotes existing acct1.example into domains[]
	ov2, err := ParseCF("kot-cf://token-two@acct2.example?hdr=X-Alt-Sig&fmt=dashed")
	if err != nil {
		t.Fatal(err)
	}
	patched2, err := ApplyCFOverridesToYAML(patched1, []*CFOverride{ov2}, CFImportOptions{})
	if err != nil {
		t.Fatalf("ApplyCFOverridesToYAML second domain: %v", err)
	}
	cfg2, err := config.Parse(patched2)
	if err != nil {
		t.Fatalf("config.Parse patched2: %v", err)
	}
	if cfg2.XHTTP.CFDynamic.Domain != "" || cfg2.XHTTP.CFDynamic.AuthToken != "" {
		t.Fatalf("expected single-domain fields cleared after promotion, got %+v", cfg2.XHTTP.CFDynamic)
	}
	doms := cfg2.XHTTP.CFDynamic.ResolvedDomains()
	if len(doms) != 2 {
		t.Fatalf("expected 2 resolved domains, got %+v", doms)
	}
	if doms[0].Domain != "acct1.example" || doms[0].AuthToken != "token-one" {
		t.Fatalf("first domain lost or altered: %+v", doms[0])
	}
	if doms[1].Domain != "acct2.example" || doms[1].AuthToken != "token-two" || doms[1].AuthHeader != "X-Alt-Sig" || doms[1].HostFormat != "dashed" {
		t.Fatalf("second domain mismatch: %+v", doms[1])
	}

	// Replace with single domain resets cleanly
	ov3, err := ParseCF("kot-cf://token-three@acct3.example")
	if err != nil {
		t.Fatal(err)
	}
	patched3, err := ApplyCFOverridesToYAML(patched2, []*CFOverride{ov3}, CFImportOptions{
		Replace:      true,
		PreferredIPs: []string{"1.0.0.1:443"},
	})
	if err != nil {
		t.Fatalf("ApplyCFOverridesToYAML replace: %v", err)
	}
	cfg3, err := config.Parse(patched3)
	if err != nil {
		t.Fatalf("config.Parse patched3: %v", err)
	}
	if len(cfg3.XHTTP.CFDynamic.Domains) != 0 || cfg3.XHTTP.CFDynamic.Domain != "acct3.example" || cfg3.XHTTP.CFDynamic.AuthToken != "token-three" {
		t.Fatalf("expected replace to produce clean single domain, got %+v", cfg3.XHTTP.CFDynamic)
	}
	if len(cfg3.XHTTP.CFDynamic.PreferredIPs) != 1 || cfg3.XHTTP.CFDynamic.PreferredIPs[0] != "1.0.0.1:443" {
		t.Fatalf("expected preferred_ips override, got %v", cfg3.XHTTP.CFDynamic.PreferredIPs)
	}
}
