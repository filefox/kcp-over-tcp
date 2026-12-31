package main

import (
	"testing"

	"kot/internal/config"
)

func TestPlanXHTTPPortCoexistenceSharesPortWithFakeTCPOnLinux(t *testing.T) {
	cfg, err := config.Parse([]byte(`
mode: server
psk: "test-psk"
listen_addr: "[::]:443"
listen_ports: [8443, 2087, 2083, 2096]
share_port: true
`))
	if err != nil {
		t.Fatal(err)
	}
	_, listenRanges, err := cfg.ResolvedListenAddrPortRanges()
	if err != nil {
		t.Fatal(err)
	}

	// Simulate Caddy on :443 -> shared=[443], dedicated=[2083, 2087, 2096, 8443]
	sharedIn := []config.PortRange{{Start: 443, End: 443}}
	dedIn := []config.PortRange{
		{Start: 2083, End: 2083},
		{Start: 2087, End: 2087},
		{Start: 2096, End: 2096},
		{Start: 8443, End: 8443},
	}

	xp, useShare, sharedOut, dedOut, fakeOut, addedShareOnly := planXHTTPPortCoexistence(
		cfg, 443, true, sharedIn, dedIn, listenRanges, true, nil,
	)
	if xp != 8443 {
		t.Fatalf("expected XHTTP port 8443, got %d", xp)
	}
	if !useShare || addedShareOnly {
		t.Fatalf("expected useShare=true addedShareOnly=false, got useShare=%v addedShareOnly=%v", useShare, addedShareOnly)
	}
	if !rangesContainPort(sharedOut, 443) || !rangesContainPort(sharedOut, 8443) {
		t.Fatalf("expected both 443 and 8443 in sharedRanges, got %v", sharedOut)
	}
	if rangesContainPort(dedOut, 8443) {
		t.Fatalf("expected 8443 removed from dedicatedRanges (no RST-drop), got %v", dedOut)
	}
	for _, p := range []uint16{443, 2083, 2087, 2096, 8443} {
		if !rangesContainPort(fakeOut, p) {
			t.Fatalf("expected port %d to remain Fake-TCP compatible, got fakeTCPRanges=%v", p, fakeOut)
		}
	}
}

func TestPlanXHTTPPortCoexistenceWithoutCaddyEnablesSharePortFor8443(t *testing.T) {
	cfg, err := config.Parse([]byte(`
mode: server
psk: "test-psk"
listen_addr: "[::]:443"
listen_ports: [8443, 2087, 2083, 2096]
`))
	if err != nil {
		t.Fatal(err)
	}
	_, listenRanges, err := cfg.ResolvedListenAddrPortRanges()
	if err != nil {
		t.Fatal(err)
	}

	// No external service on :443 -> initially useSharePort=false, all ports dedicated.
	xp, useShare, sharedOut, dedOut, fakeOut, addedShareOnly := planXHTTPPortCoexistence(
		cfg, 443, false, nil, listenRanges, listenRanges, true, nil,
	)
	if xp != 8443 || !useShare || !addedShareOnly {
		t.Fatalf("expected xp=8443 useShare=true addedShareOnly=true, got xp=%d useShare=%v addedShareOnly=%v", xp, useShare, addedShareOnly)
	}
	if len(sharedOut) != 1 || sharedOut[0].Start != 8443 || sharedOut[0].End != 8443 {
		t.Fatalf("expected sharedRanges=[8443], got %v", sharedOut)
	}
	if rangesContainPort(dedOut, 8443) || !rangesContainPort(dedOut, 443) {
		t.Fatalf("unexpected dedicatedRanges=%v", dedOut)
	}
	for _, p := range []uint16{443, 2083, 2087, 2096, 8443} {
		if !rangesContainPort(fakeOut, p) {
			t.Fatalf("expected port %d to remain Fake-TCP compatible, got fakeTCPRanges=%v", p, fakeOut)
		}
	}
}

func TestPlanXHTTPPortCoexistenceFallbackWhenSharePortDisabled(t *testing.T) {
	cfg, err := config.Parse([]byte(`
mode: server
psk: "test-psk"
listen_addr: "[::]:443"
listen_ports: [8443, 2087, 2083, 2096]
share_port: false
`))
	if err != nil {
		t.Fatal(err)
	}
	_, listenRanges, err := cfg.ResolvedListenAddrPortRanges()
	if err != nil {
		t.Fatal(err)
	}

	xp, useShare, sharedOut, dedOut, fakeOut, _ := planXHTTPPortCoexistence(
		cfg, 443, false, nil, listenRanges, listenRanges, true, nil,
	)
	if xp != 8443 || useShare || len(sharedOut) != 0 {
		t.Fatalf("expected exclusive fallback when share_port=false, got xp=%d useShare=%v shared=%v", xp, useShare, sharedOut)
	}
	if rangesContainPort(dedOut, 8443) || rangesContainPort(fakeOut, 8443) {
		t.Fatalf("expected 8443 excluded when share_port=false, ded=%v fake=%v", dedOut, fakeOut)
	}
}
