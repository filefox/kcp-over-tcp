package packet

import (
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
)

func TestBuildGSOSuperHeaderWithTS(t *testing.T) {
	srcMAC := net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x01}
	dstMAC := net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x02}
	for _, tc := range []struct {
		name  string
		srcIP netip.Addr
		dstIP netip.Addr
		hdr   int
		gso   uint8
		tcp   int
	}{
		{"v4", netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("203.0.113.10"), FixedHeaderLenV4 + 12, virtioNetHdrGSOTCPv4, EthHeaderLen + IPv4HeaderLen},
		{"v6", netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2"), FixedHeaderLenV6 + 12, virtioNetHdrGSOTCPv6, EthHeaderLen + IPv6HeaderLen},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tpl := NewHeaderTemplate(srcMAC, dstMAC, tc.srcIP, tc.dstIP, 40000, 443)
			var hdrBuf [FixedHeaderLenV6 + 12]byte
			var vnet [10]byte
			n, err := tpl.BuildGSOSuperHeaderWithTS(hdrBuf[:], &vnet, 1300, 3900, 1000, 2000, FlagPSH|FlagACK, 4096, 123456, 654321, 7)
			if err != nil {
				t.Fatalf("BuildGSOSuperHeaderWithTS: %v", err)
			}
			if n != tc.hdr {
				t.Fatalf("hdrLen = %d, want %d", n, tc.hdr)
			}
			if vnet[0] != virtioNetHdrFNeedsCsum || vnet[1] != tc.gso {
				t.Fatalf("vnet = %v, want flags=%d gso=%d", vnet, virtioNetHdrFNeedsCsum, tc.gso)
			}
			if got := int(binary.LittleEndian.Uint16(vnet[2:4])); got != tc.hdr {
				t.Fatalf("vnet.hdr_len = %d, want %d", got, tc.hdr)
			}
			if got := int(binary.LittleEndian.Uint16(vnet[4:6])); got != 1300 {
				t.Fatalf("vnet.gso_size = %d, want 1300", got)
			}
			if got := int(binary.LittleEndian.Uint16(vnet[6:8])); got != tc.tcp {
				t.Fatalf("vnet.csum_start = %d, want %d", got, tc.tcp)
			}
			if got := hdrBuf[tc.tcp+12] >> 4; got != 8 {
				t.Fatalf("TCP data offset = %d words, want 8 (32B)", got)
			}
			opts := ParseTCPOptions(hdrBuf[tc.tcp+TCPHeaderLen : tc.hdr])
			if !opts.TS || opts.TSVal != 123456 || opts.TSEcr != 654321 {
				t.Fatalf("parsed TS options = %+v, want TSVal=123456 TSEcr=654321", opts)
			}
		})
	}
}
