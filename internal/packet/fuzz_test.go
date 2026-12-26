package packet

import (
	"bytes"
	"net"
	"net/netip"
	"testing"
)

func FuzzParseFrameDataFast(f *testing.F) {
	// Seed valid IPv4, IPv6, SYN-with-options, and VLAN frames.
	srcMAC := net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x01}
	dstMAC := net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x02}
	tpl4 := NewHeaderTemplate(srcMAC, dstMAC, netip.MustParseAddr("192.168.1.10"), netip.MustParseAddr("203.0.113.10"), 45000, 443)
	tpl6 := NewHeaderTemplate(srcMAC, dstMAC, netip.MustParseAddr("2001:db8:1::10"), netip.MustParseAddr("2001:db8:2::20"), 45000, 443)

	var buf [MaxFrameSize]byte
	n := tpl4.BuildSYN(buf[:], 1000, 1)
	f.Add(append([]byte(nil), buf[:n]...))

	copy(buf[FixedHeaderLenV4:], []byte("fuzz-ipv4-payload"))
	if n, err := tpl4.BuildDataFrame(buf[:], 17, 1001, 2001, 2); err == nil {
		f.Add(append([]byte(nil), buf[:n]...))
	}

	n = tpl6.BuildSYN(buf[:], 3000, 0)
	f.Add(append([]byte(nil), buf[:n]...))

	copy(buf[FixedHeaderLenV6:], []byte("fuzz-ipv6-payload"))
	if n, err := tpl6.BuildDataFrame(buf[:], 17, 3001, 4001, 0); err == nil {
		f.Add(append([]byte(nil), buf[:n]...))
	}

	// Edge-case truncated seeds
	f.Add([]byte{})
	f.Add([]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0x81, 0x00})
	f.Add([]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0x86, 0xDD})

	f.Fuzz(func(t *testing.T, data []byte) {
		var pf ParsedFrame
		if err := ParseFrameDataFast(data, true, &pf); err == nil {
			_ = ParseTCPOptions(pf.Options)
		}
		_ = ParseFrame(data, true, &pf)
		_ = ParseFrame(data, false, &pf)
	})
}

func FuzzParseTCPOptions(f *testing.F) {
	f.Add(synTCPOptionsV4[:])
	f.Add(synTCPOptionsV6[:])
	f.Add([]byte{0x02, 0x04, 0x05, 0xB4, 0x01, 0x01, 0x04, 0x02, 0x01, 0x03, 0x03, 0x07})
	f.Add([]byte{0x08, 0x0a, 1, 2, 3, 4, 5, 6, 7, 8})
	f.Add([]byte{0x02, 0x00}) // malformed zero length
	f.Add([]byte{0x03, 0x03, 0xff})

	f.Fuzz(func(t *testing.T, opts []byte) {
		offer := ParseTCPOptions(opts)
		if offer.Scale > 14 || offer.Scale < -1 {
			t.Fatalf("out-of-range WScale %d", offer.Scale)
		}
	})
}

func FuzzChecksumParity(f *testing.F) {
	f.Add([]byte{}, uint32(0xC0000201), uint32(0xCB007102))
	f.Add([]byte{0x01}, uint32(0x0A000001), uint32(0x0A000002))
	f.Add(bytes.Repeat([]byte{0xFF}, 63), uint32(0xFFFFFFFF), uint32(0xFFFFFFFF))
	f.Add(bytes.Repeat([]byte{0xA5, 0x5A}, 64), uint32(0x01020304), uint32(0x05060708))
	f.Add(bytes.Repeat([]byte{0x12, 0x34, 0x56}, 500), uint32(0xC6336401), uint32(0xC6336402))

	f.Fuzz(func(t *testing.T, data []byte, srcIP, dstIP uint32) {
		if len(data) > 2048 {
			data = data[:2048]
		}
		fast := foldChecksum(sumBytesFast(data))
		gen := foldChecksum(sumBytesGeneric(data))
		if fast != gen {
			t.Fatalf("checksum parity mismatch len=%d: fast=0x%04x generic=0x%04x", len(data), fast, gen)
		}
		var s4, d4 [4]byte
		s4[0], s4[1], s4[2], s4[3] = byte(srcIP>>24), byte(srcIP>>16), byte(srcIP>>8), byte(srcIP)
		d4[0], d4[1], d4[2], d4[3] = byte(dstIP>>24), byte(dstIP>>16), byte(dstIP>>8), byte(dstIP)
		psum := PseudoHeaderSum(s4, d4, ProtoTCP)
		gotTCP := TCPChecksum(psum, data)
		wantTCP := foldChecksum(psum + uint32(len(data)) + sumBytesGeneric(data))
		if gotTCP != wantTCP {
			t.Fatalf("TCPChecksum mismatch len=%d: got=0x%04x want=0x%04x", len(data), gotTCP, wantTCP)
		}
	})
}

func FuzzFrameBuildParseRoundTrip(f *testing.F) {
	f.Add(false, uint8(FlagPSH|FlagACK), uint32(1001), uint32(2001), uint16(32768), uint16(42), []byte("hello-v4"))
	f.Add(true, uint8(FlagPSH|FlagACK), uint32(0xFFFFFFF0), uint32(42), uint16(64800), uint16(0), bytes.Repeat([]byte("6"), 1440))
	f.Add(false, uint8(FlagSYN), uint32(1), uint32(0), uint16(64240), uint16(7), []byte{})
	f.Add(false, uint8(FlagSYN|FlagACK), uint32(2), uint32(3), uint16(64240), uint16(0), []byte{})
	f.Add(false, uint8(FlagFIN|FlagACK), uint32(55), uint32(66), uint16(1024), uint16(99), []byte{})
	f.Add(true, uint8(FlagRST|FlagACK), uint32(77), uint32(88), uint16(0), uint16(0), []byte{})

	srcMAC := net.HardwareAddr{0x02, 0x11, 0x22, 0x33, 0x44, 0x55}
	dstMAC := net.HardwareAddr{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee}
	srcV4, dstV4 := netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("198.51.100.20")
	srcV6, dstV6 := netip.MustParseAddr("2001:db8:1::10"), netip.MustParseAddr("2001:db8:2::20")
	tpl4 := NewHeaderTemplate(srcMAC, dstMAC, srcV4, dstV4, 51234, 443)
	tpl6 := NewHeaderTemplate(srcMAC, dstMAC, srcV6, dstV6, 51234, 443)

	f.Fuzz(func(t *testing.T, isV6 bool, flags uint8, seq, ack uint32, win, ipID uint16, payload []byte) {
		tpl := &tpl4
		hdrLen := FixedHeaderLenV4
		maxPay := MaxTCPPayload
		wantSrcIP, wantDstIP := srcV4, dstV4
		if isV6 {
			tpl = &tpl6
			hdrLen = FixedHeaderLenV6
			maxPay = MaxTCPPayloadV6
			wantSrcIP, wantDstIP = srcV6, dstV6
		}
		if len(payload) > maxPay {
			payload = payload[:maxPay]
		}
		maskedFlags := flags & (FlagFIN | FlagSYN | FlagRST | FlagPSH | FlagACK)

		var buf [MaxFrameSize]byte
		copy(buf[hdrLen:], payload)
		n, err := tpl.BuildDataFrameWithOpts(buf[:], len(payload), seq, ack, maskedFlags, win, ipID)
		if err != nil {
			t.Fatalf("BuildDataFrameWithOpts(v6=%v, len=%d): %v", isV6, len(payload), err)
		}
		var pf ParsedFrame
		if err := ParseFrame(buf[:n], true, &pf); err != nil {
			t.Fatalf("ParseFrame failed: %v", err)
		}
		if pf.SrcIP != wantSrcIP || pf.DstIP != wantDstIP || pf.SrcPort != 51234 || pf.DstPort != 443 {
			t.Fatalf("tuple mismatch: got (%s:%d -> %s:%d)", pf.SrcIP, pf.SrcPort, pf.DstIP, pf.DstPort)
		}
		if pf.Seq != seq || pf.Ack != ack || pf.Flags != maskedFlags || pf.Window != win || !bytes.Equal(pf.Payload, payload) {
			t.Fatalf("field mismatch seq=%d/%d ack=%d/%d flags=0x%x/0x%x win=%d/%d payLen=%d/%d",
				pf.Seq, seq, pf.Ack, ack, pf.Flags, maskedFlags, pf.Window, win, len(pf.Payload), len(payload))
		}
		var pfFast ParsedFrame
		if err := ParseFrameDataFast(buf[:n], true, &pfFast); err != nil {
			t.Fatalf("ParseFrameDataFast failed: %v", err)
		}
		if pfFast.Seq != seq || pfFast.Ack != ack || pfFast.Flags != maskedFlags || !bytes.Equal(pfFast.Payload, payload) {
			t.Fatalf("fast parse mismatch")
		}
	})
}
