package socks5

import (
	"bytes"
	"net"
	"testing"
)

func FuzzSOCKS5WireParsers(f *testing.F) {
	var b bytes.Buffer
	_ = WriteStreamHeader(&b, CmdTCP, "192.0.2.1:443")
	f.Add(b.Bytes())
	b.Reset()
	_ = WriteStreamHeader(&b, CmdUDP, "[2001:db8::1]:53")
	f.Add(b.Bytes())
	b.Reset()
	_ = WriteStreamHeader(&b, CmdTCP, "example.com:8080")
	f.Add(b.Bytes())
	b.Reset()
	_ = WriteUDPFrame(&b, "192.0.2.9:53", []byte("dns-query"))
	f.Add(b.Bytes())
	if dg, err := BuildSOCKS5UDPDatagram(nil, "example.com:443", []byte("payload")); err == nil {
		f.Add(dg)
	}
	if dg6, err := BuildSOCKS5UDPDatagram(nil, "[2001:db8::9]:443", []byte("v6")); err == nil {
		f.Add(dg6)
	}
	f.Add([]byte{})
	f.Add([]byte{0x00, 0x00, 0x01, 0x01, 1, 2, 3, 4, 0, 80}) // fragmented
	f.Add([]byte{ProtoVer, CmdTCP, AddrDomain, 0xFF, 'a'})

	var scratch [2048]byte
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _, _ = ReadStreamHeader(bytes.NewReader(data))
		_, _, _ = ReadUDPFrame(bytes.NewReader(data), scratch[:])
		target, payload, err := ParseSOCKS5UDPDatagram(data)
		if err == nil {
			if _, _, serr := net.SplitHostPort(target); serr != nil {
				t.Fatalf("ParseSOCKS5UDPDatagram returned invalid target %q: %v", target, serr)
			}
			// Only round-trip non-empty valid domain/IP targets when payload fits.
			if len(payload) <= MaxUDPPayload {
				if re, berr := BuildSOCKS5UDPDatagram(nil, target, payload); berr == nil {
					t2, p2, perr := ParseSOCKS5UDPDatagram(re)
					if perr != nil || t2 != target || !bytes.Equal(p2, payload) {
						t.Fatalf("UDP datagram round-trip mismatch: err=%v got=(%q,%d) want=(%q,%d)",
							perr, t2, len(p2), target, len(payload))
					}
				}
			}
		}
	})
}

func FuzzSOCKS5AddressRoundTrip(f *testing.F) {
	f.Add("192.0.2.1:443")
	f.Add("[2001:db8::1]:8443")
	f.Add("example.com:80")
	f.Add("")
	f.Add("invalid")
	f.Add("example.com:99999")

	f.Fuzz(func(t *testing.T, addr string) {
		enc, err := encodeAddress(nil, addr)
		if err != nil {
			return
		}
		dec, err := readAddress(bytes.NewReader(enc))
		if err != nil {
			t.Fatalf("readAddress failed for encoded %q: %v", addr, err)
		}
		if addr == "" {
			if dec != "0.0.0.0:0" {
				t.Fatalf("empty addr decoded as %q, want 0.0.0.0:0", dec)
			}
			return
		}
		h, p, err := net.SplitHostPort(dec)
		if err != nil || p == "" {
			t.Fatalf("decoded invalid host:port %q (src=%q): %v", dec, addr, err)
		}
		_ = h
	})
}
