package xhttp

import (
	"net/netip"
	"strings"
	"testing"
)

func TestFormatCFDynamicTargetWithPort(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.10")
	tok := "test-cf-secret-token"

	// Port 0 stays backward-compatible 8-hex / a-b-c-d.
	m8, err := FormatCFDynamicTargetWithMode(ip, 0, "example.com", tok, "masked")
	if err != nil {
		t.Fatal(err)
	}
	label8 := strings.Split(m8, ".")[0]
	if len(label8) != 8 {
		t.Fatalf("expected 8-hex label for port=0, got %q", m8)
	}

	// Explicit port 8080 produces 12-hex sharing the exact same 8-hex IP prefix!
	m12, err := FormatCFDynamicTargetWithMode(ip, 8080, "example.com", tok, "masked")
	if err != nil {
		t.Fatal(err)
	}
	label12 := strings.Split(m12, ".")[0]
	if len(label12) != 12 || !strings.HasPrefix(label12, label8) {
		t.Fatalf("expected 12-hex sharing prefix %q, got %q", label8, m12)
	}

	dNoPort, err := FormatCFDynamicTargetWithMode(ip, 0, "example.com", tok, "dashed")
	if err != nil || dNoPort != "203-0-113-10.example.com" {
		t.Fatalf("unexpected dashed no-port host: %q err=%v", dNoPort, err)
	}
	dPort, err := FormatCFDynamicTargetWithMode(ip, 18080, "example.com", tok, "dashed")
	if err != nil || dPort != "203-0-113-10-18080.example.com" {
		t.Fatalf("unexpected dashed port host: %q err=%v", dPort, err)
	}
}
