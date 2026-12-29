package tunnelproto

import (
	"bytes"
	"net/netip"
	"testing"
)

func TestStreamHeaderAndUDPFrameAddrPortRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteStreamHeader(&buf, CmdTCP, "example.com:443"); err != nil {
		t.Fatalf("WriteStreamHeader: %v", err)
	}
	cmd, addr, err := ReadStreamHeader(&buf)
	if err != nil || cmd != CmdTCP || addr != "example.com:443" {
		t.Fatalf("ReadStreamHeader = (%d, %q, %v)", cmd, addr, err)
	}

	for _, ap := range []netip.AddrPort{
		netip.MustParseAddrPort("1.1.1.1:53"),
		netip.MustParseAddrPort("[2001:4860:4860::8888]:443"),
	} {
		buf.Reset()
		want := []byte("hello-quic-payload")
		if err := WriteUDPFrameAddrPort(&buf, ap, want); err != nil {
			t.Fatalf("WriteUDPFrameAddrPort(%s): %v", ap, err)
		}
		readBuf := make([]byte, MaxUDPPayload)
		gotAP, dom, gotPay, err := ReadUDPFrameAddrPort(&buf, readBuf)
		if err != nil || gotAP != ap || dom != "" || !bytes.Equal(gotPay, want) {
			t.Fatalf("ReadUDPFrameAddrPort(%s) = (%s, %q, %q, %v)", ap, gotAP, dom, gotPay, err)
		}
	}

	buf.Reset()
	want := []byte("dns-query")
	if err := WriteUDPFrame(&buf, "dns.google:53", want); err != nil {
		t.Fatalf("WriteUDPFrame(domain): %v", err)
	}
	readBuf := make([]byte, MaxUDPPayload)
	gotAddr, gotPay, err := ReadUDPFrame(&buf, readBuf)
	if err != nil || gotAddr != "dns.google:53" || !bytes.Equal(gotPay, want) {
		t.Fatalf("ReadUDPFrame(domain) = (%q, %q, %v)", gotAddr, gotPay, err)
	}
}
