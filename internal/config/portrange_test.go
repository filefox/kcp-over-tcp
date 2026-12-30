package config

import (
	"reflect"
	"testing"
	"time"
)

func TestPortRangeOperationsAndLargeRanges(t *testing.T) {
	ranges, err := ParsePortRangeSpecs([]string{"40000-45000", "45001", "443,444"}, 443, MaxPortRanges, "listen_ports")
	if err != nil {
		t.Fatalf("ParsePortRangeSpecs: %v", err)
	}
	want := []PortRange{{Start: 443, End: 444}, {Start: 40000, End: 45001}}
	if !reflect.DeepEqual(ranges, want) {
		t.Fatalf("ranges=%v, want %v", ranges, want)
	}
	if total := TotalPortsInRanges(ranges); total != 5004 {
		t.Fatalf("total=%d, want 5004", total)
	}

	kept, removed := SubtractPortRanges(ranges, map[uint16]bool{443: true, 42500: true})
	wantKept := []PortRange{{Start: 444, End: 444}, {Start: 40000, End: 42499}, {Start: 42501, End: 45001}}
	wantRem := []PortRange{{Start: 443, End: 443}, {Start: 42500, End: 42500}}
	if !reflect.DeepEqual(kept, wantKept) || !reflect.DeepEqual(removed, wantRem) {
		t.Fatalf("SubtractPortRanges got kept=%v removed=%v", kept, removed)
	}

	s1 := SamplePortsFromRanges(ranges, 443, 64)
	s2 := SamplePortsFromRanges(ranges, 443, 64)
	if len(s1) != 64 || s1[0] != 443 || !reflect.DeepEqual(s1, s2) {
		t.Fatalf("SamplePortsFromRanges non-deterministic or wrong len: len=%d first=%d", len(s1), s1[0])
	}
	if got := FormatPortRanges(ranges, 443); !reflect.DeepEqual(got, []string{"444", "40000-45001"}) {
		t.Fatalf("FormatPortRanges=%v", got)
	}
}

func TestV24V26ConfigDefaultsAndValidation(t *testing.T) {
	cfg, err := Parse([]byte(`
mode: client
psk: secret
server_addr: node.example.com:443
server_ports: ["40000-45000"]
`))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if err := cfg.Validate("client"); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if cfg.Transport != "auto" {
		t.Fatalf("Transport=%q, want auto", cfg.Transport)
	}
	if !cfg.PortHop.EnabledOrDefault() || cfg.PortHop.MinInterval != 20*time.Second || cfg.PortHop.MaxInterval != 45*time.Second {
		t.Fatalf("unexpected PortHop defaults: %+v", cfg.PortHop)
	}
	if !cfg.Datagram.EnabledOrDefault() || cfg.Datagram.FEC != "auto" || cfg.Datagram.NATTimeout != 120*time.Second {
		t.Fatalf("unexpected Datagram defaults: %+v", cfg.Datagram)
	}
	if !cfg.DropWindow.EnabledOrDefault() {
		t.Fatalf("expected DropWindow enabled by default")
	}
	if cfg.UDP.MaxBindPorts != 64 || cfg.XHTTP.Path != "/api/v2/stream" || !cfg.XHTTP.SkipVerifyEnabled() {
		t.Fatalf("unexpected UDP/XHTTP defaults: udp=%+v xhttp=%+v", cfg.UDP, cfg.XHTTP)
	}
	if _, err := cfg.ResolvedServerPortRanges(443); err != nil {
		t.Fatalf("ResolvedServerPortRanges: %v", err)
	}
}
