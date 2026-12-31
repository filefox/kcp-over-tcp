//go:build linux

package main

import (
	"encoding/binary"
	"io"
	"log"
	"net/netip"
	"testing"

	"kot/internal/config"
)

func TestSelectAutoXHTTPPort(t *testing.T) {
	logger := log.New(io.Discard, "", 0)
	cfg := &config.Config{}
	// Shared :443 with 8443 listed after 40443 -> must prefer 8443 (never 40443 or 8080).
	ded := []config.PortRange{{Start: 40443, End: 40443}, {Start: 8443, End: 8443}, {Start: 2087, End: 2087}}
	listen := []config.PortRange{{Start: 443, End: 443}, {Start: 40443, End: 40443}, {Start: 8443, End: 8443}}
	if got := selectAutoXHTTPPort(443, true, ded, listen, cfg, logger); got != 8443 {
		t.Fatalf("expected preferred XHTTP port 8443, got %d", got)
	}
	// Shared :443 without 8443 -> falls back to first dedicated port.
	dedNo8443 := []config.PortRange{{Start: 2087, End: 2087}, {Start: 2083, End: 2083}}
	if got := selectAutoXHTTPPort(443, true, dedNo8443, listen, cfg, logger); got != 2087 {
		t.Fatalf("expected fallback dedicated port 2087, got %d", got)
	}
	// Unshared :443 without 8443 in listen_ports -> stays 443.
	only443 := []config.PortRange{{Start: 443, End: 443}}
	if got := selectAutoXHTTPPort(443, false, nil, only443, cfg, logger); got != 443 {
		t.Fatalf("expected primary port 443, got %d", got)
	}
}

func TestParseIPUDPPacket(t *testing.T) {
	// IPv4 (20B) + UDP (8B) + payload ("hello")
	v4 := make([]byte, 20+8+5)
	v4[0] = 0x45
	binary.BigEndian.PutUint16(v4[2:4], uint16(len(v4)))
	v4[9] = 17
	copy(v4[12:16], []byte{198, 51, 100, 10})
	copy(v4[16:20], []byte{203, 0, 113, 10})
	binary.BigEndian.PutUint16(v4[20:22], 51234)
	binary.BigEndian.PutUint16(v4[22:24], 443)
	binary.BigEndian.PutUint16(v4[24:26], 13)
	copy(v4[28:], "hello")

	src, dstIP, dstPort, pl, ok := parseIPUDPPacket(v4)
	if !ok || src.Port != 51234 || dstPort != 443 || dstIP != netip.MustParseAddr("203.0.113.10") || string(pl) != "hello" {
		t.Fatalf("IPv4 parse mismatch: ok=%v src=%v dst=%v:%d pl=%q", ok, src, dstIP, dstPort, string(pl))
	}

	// IPv6 (40B) + UDP (8B) + payload ("world")
	v6 := make([]byte, 40+8+5)
	v6[0] = 0x60
	binary.BigEndian.PutUint16(v6[4:6], 13)
	v6[6] = 17
	src6 := netip.MustParseAddr("2001:db8::1").As16()
	dst6 := netip.MustParseAddr("2001:db8::2").As16()
	copy(v6[8:24], src6[:])
	copy(v6[24:40], dst6[:])
	binary.BigEndian.PutUint16(v6[40:42], 60000)
	binary.BigEndian.PutUint16(v6[42:44], 443)
	binary.BigEndian.PutUint16(v6[44:46], 13)
	copy(v6[48:], "world")

	src, dstIP, dstPort, pl, ok = parseIPUDPPacket(v6)
	if !ok || src.Port != 60000 || dstPort != 443 || dstIP != netip.MustParseAddr("2001:db8::2") || string(pl) != "world" {
		t.Fatalf("IPv6 parse mismatch: ok=%v src=%v dst=%v:%d pl=%q", ok, src, dstIP, dstPort, string(pl))
	}
}
