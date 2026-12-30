package rawlink

import (
	"net/netip"
	"strings"
	"testing"
)

func makeRawIPTCP(srcIP, dstIP netip.Addr, srcPort, dstPort uint16) []byte {
	if srcIP.Is6() || dstIP.Is6() {
		pkt := make([]byte, 60)
		pkt[0] = 0x60
		pkt[6] = 6 // NextHeader TCP
		s16 := srcIP.As16()
		d16 := dstIP.As16()
		copy(pkt[8:24], s16[:])
		copy(pkt[24:40], d16[:])
		pkt[40], pkt[41] = byte(srcPort>>8), byte(srcPort)
		pkt[42], pkt[43] = byte(dstPort>>8), byte(dstPort)
		return pkt
	}
	pkt := make([]byte, 40)
	pkt[0] = 0x45
	pkt[9] = 6
	s4 := srcIP.As4()
	d4 := dstIP.As4()
	copy(pkt[12:16], s4[:])
	copy(pkt[16:20], d4[:])
	pkt[20], pkt[21] = byte(srcPort>>8), byte(srcPort)
	pkt[22], pkt[23] = byte(dstPort>>8), byte(dstPort)
	return pkt
}

func TestBuildFlowBPFL3AndRanges(t *testing.T) {
	cliV4 := netip.MustParseAddr("10.0.0.2")
	srvV4 := netip.MustParseAddr("203.0.113.10")
	cliV6 := netip.MustParseAddr("2001:db8::2")
	srvV6 := netip.MustParseAddr("2001:db8::1")

	cliProg4 := buildFlowBPFL3(FilterSpec{LocalIP: cliV4, Peers: []RemotePeer{{RemoteIP: srvV4, Port: 40000, PortEnd: 45000}}})
	if !evalBPF(cliProg4, makeRawIPTCP(srvV4, cliV4, 42500, 51234)) {
		t.Fatal("L3 IPv4 client rejected matching range packet")
	}
	if evalBPF(cliProg4, makeRawIPTCP(srvV4, cliV4, 39999, 51234)) {
		t.Fatal("L3 IPv4 client accepted out-of-range packet")
	}

	srvProg4 := buildFlowBPFL3(FilterSpec{IsServer: true, LocalIP: srvV4, PortRanges: []PortRange{{Start: 443, End: 443}, {Start: 40000, End: 45000}}})
	if !evalBPF(srvProg4, makeRawIPTCP(cliV4, srvV4, 51234, 443)) || !evalBPF(srvProg4, makeRawIPTCP(cliV4, srvV4, 51234, 44000)) {
		t.Fatal("L3 IPv4 server rejected matching packet")
	}
	if evalBPF(srvProg4, makeRawIPTCP(cliV4, srvV4, 51234, 444)) {
		t.Fatal("L3 IPv4 server accepted port 444")
	}

	cliProg6 := buildFlowBPFL3(FilterSpec{LocalIP: cliV6, Peers: []RemotePeer{{RemoteIP: srvV6, Port: 40000, PortEnd: 45000}}})
	if !evalBPF(cliProg6, makeRawIPTCP(srvV6, cliV6, 40000, 51234)) || !evalBPF(cliProg6, makeRawIPTCP(srvV6, cliV6, 45000, 51234)) {
		t.Fatal("L3 IPv6 client rejected matching range packet")
	}
	if evalBPF(cliProg6, makeRawIPTCP(srvV6, cliV6, 45001, 51234)) {
		t.Fatal("L3 IPv6 client accepted out-of-range packet")
	}
}

func TestWinDivertFilterExpressions(t *testing.T) {
	cliV4 := netip.MustParseAddr("192.0.2.5")
	srvV4 := netip.MustParseAddr("203.0.113.10")
	f4 := buildWinDivertFilter(FilterSpec{
		LocalIP: cliV4,
		Peers:   []RemotePeer{{RemoteIP: srvV4, Port: 40000, PortEnd: 45000}},
	})
	if !strings.Contains(f4, "ip.DstAddr == 192.0.2.5") ||
		!strings.Contains(f4, "ip.SrcAddr == 203.0.113.10") ||
		!strings.Contains(f4, "tcp.SrcPort >= 40000 and tcp.SrcPort <= 45000") {
		t.Fatalf("unexpected IPv4 WinDivert filter: %s", f4)
	}

	srvF := buildWinDivertFilter(FilterSpec{
		IsServer:   true,
		DualStack:  true,
		PortRanges: []PortRange{{Start: 443, End: 443}, {Start: 40000, End: 45000}},
	})
	if !strings.Contains(srvF, "tcp.DstPort == 443") || !strings.Contains(srvF, "tcp.DstPort >= 40000 and tcp.DstPort <= 45000") {
		t.Fatalf("unexpected server WinDivert filter: %s", srvF)
	}
}
