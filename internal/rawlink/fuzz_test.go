package rawlink

import (
	"net/netip"
	"testing"
)

func FuzzNetEnvAndDarwinBPFParsers(f *testing.F) {
	f.Add("interface: en0\ngateway: 192.168.1.1\n", "0:1c:42:a:0:18", "? (192.168.1.1) at 0:11:22:a:b:c on en0 ifscope [ethernet]\n", "fe80::1%en0  0:1c:42:a:0:18  en0  23h59m  S R\n", "default 192.168.1.1 UGScg 12 34 en0\n", "0.0.0.0 0.0.0.0 192.168.1.1 192.168.1.10 25\n", "12 281 ::/0 fe80::1\n", "fe80::1 00-11-22-33-44-55 Reachable\n", []byte{0, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 4, 0, 0, 0, 18, 0, 0xde, 0xad, 0xbe, 0xef})
	f.Add("", "", "", "", "", "", "", "", []byte{})
	f.Add("gateway: fe80::1%en0\n", "ff:ff:ff:ff:ff:ff", "", "", "default link#10 UCSI utun0\n", "0.0.0.0 0.0.0.0 On-link 198.18.0.1 1\n", "", "", []byte{0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0, 0, 0})

	ip4 := netip.MustParseAddr("192.168.1.1")
	ip6 := netip.MustParseAddr("fe80::1")

	f.Fuzz(func(t *testing.T, routeOut, macStr, arpOut, ndpOut, netstatOut, win4Out, win6Out, winNdpOut string, bpfBuf []byte) {
		_, _, _, _ = parseDarwinRouteGet(routeOut)
		_, _ = normalizeDarwinMAC(macStr)
		_, _ = parseDarwinARP(arpOut, ip4, "en0")
		_, _ = parseDarwinNDP(ndpOut, ip6, "en0")
		_ = parseDarwinNetstatDefaults(netstatOut)
		_ = parseWindowsDefaultRoutes(win4Out)
		_ = parseWindowsDefaultRoutesV6(win6Out)
		_, _ = parseWindowsIPv6Neighbors(winNdpOut, ip6)

		off := 0
		for steps := 0; steps < 64 && off < len(bpfBuf); steps++ {
			frame, next, ok := nextDarwinBPFRecord(bpfBuf, off, len(bpfBuf))
			if !ok {
				break
			}
			if next <= off || next > len(bpfBuf) {
				t.Fatalf("nextDarwinBPFRecord failed strict progress: off=%d next=%d len=%d", off, next, len(bpfBuf))
			}
			if len(frame) > len(bpfBuf) {
				t.Fatalf("frame len %d > buf len %d", len(frame), len(bpfBuf))
			}
			off = next
		}
	})
}

func FuzzBuildFlowBPF(f *testing.F) {
	f.Add(uint8(0), uint8(1), uint16(443), uint8(1), false)
	f.Add(uint8(1), uint8(4), uint16(40000), uint8(2), true)
	f.Add(uint8(2), uint8(12), uint16(8443), uint8(1), false)
	f.Add(uint8(3), uint8(55), uint16(443), uint8(0), false)
	f.Add(uint8(4), uint8(25), uint16(443), uint8(1), true)

	local4 := netip.MustParseAddr("192.0.2.10")
	local6 := netip.MustParseAddr("2001:db8:1::10")
	remote4 := netip.MustParseAddr("198.51.100.1")
	remote6 := netip.MustParseAddr("2001:db8:2::1")

	f.Fuzz(func(t *testing.T, mode uint8, count uint8, basePort uint16, v6Flag uint8, share bool) {
		if basePort == 0 {
			basePort = 443
		}
		n := int(count%60) + 1
		var spec FilterSpec
		switch mode % 5 {
		case 0: // server IPv4
			spec = FilterSpec{IsServer: true, SharePort: share, LocalIP: local4, Port: basePort}
		case 1: // server multi-port dual-stack (cap at 24 to stay within cBPF uint8 jump limit)
			if n > 24 {
				n = 24
			}
			ports := make([]uint16, n)
			for i := 0; i < n; i++ {
				p := basePort + uint16(i)
				if p == 0 {
					p = 1
				}
				ports[i] = p
			}
			spec = FilterSpec{IsServer: true, DualStack: true, SharePort: share, LocalIP: netip.IPv6Unspecified(), Ports: ports}
		case 2: // server IPv6
			spec = FilterSpec{IsServer: true, SharePort: share, LocalIP: local6, Port: basePort}
		case 3: // client IPv4 with multiple peers
			peers := make([]RemotePeer, n)
			for i := range peers {
				p := basePort + uint16(i)
				if p == 0 {
					p = 1
				}
				peers[i] = RemotePeer{RemoteIP: remote4, Port: p}
			}
			spec = FilterSpec{LocalIP: local4, Peers: peers}
		case 4: // client IPv6 with multiple peers
			peers := make([]RemotePeer, n)
			for i := range peers {
				p := basePort + uint16(i)
				if p == 0 {
					p = 1
				}
				rip := remote6
				if v6Flag == 0 {
					rip = netip.MustParseAddr("2001:db8:3::1")
				}
				peers[i] = RemotePeer{RemoteIP: rip, Port: p}
			}
			spec = FilterSpec{LocalIP: local6, Peers: peers}
		}

		prog := buildFlowBPF(spec)
		if len(prog) == 0 {
			t.Fatal("buildFlowBPF returned empty program")
		}
		if prog[len(prog)-1].Code != (bpfRET | bpfK) {
			t.Fatalf("last insn is not RET: 0x%04x", prog[len(prog)-1].Code)
		}
		for i, insn := range prog {
			if (insn.Code & 0x07) == bpfJMP {
				if i+1+int(insn.Jt) >= len(prog) {
					t.Fatalf("mode=%d n=%d insn[%d] Jt=%d out of bounds (len=%d)", mode%5, n, i, insn.Jt, len(prog))
				}
				if i+1+int(insn.Jf) >= len(prog) {
					t.Fatalf("mode=%d n=%d insn[%d] Jf=%d out of bounds (len=%d)", mode%5, n, i, insn.Jf, len(prog))
				}
			}
		}
	})
}
