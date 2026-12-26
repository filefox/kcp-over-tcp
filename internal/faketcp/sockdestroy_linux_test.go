//go:build linux

package faketcp

import (
	"encoding/binary"
	"net/netip"
	"syscall"
	"testing"
)

func TestEncodeSockDestroyReqLayout(t *testing.T) {
	l4 := netip.MustParseAddr("192.0.2.1")
	r4 := netip.MustParseAddr("198.51.100.2")
	req4 := encodeSockDestroyReq(l4, 443, r4, 54321, false)
	if binary.NativeEndian.Uint32(req4[0:4]) != 72 {
		t.Fatalf("nlmsg_len = %d, want 72", binary.NativeEndian.Uint32(req4[0:4]))
	}
	if binary.NativeEndian.Uint16(req4[4:6]) != 21 {
		t.Fatalf("nlmsg_type = %d, want 21 (SOCK_DESTROY)", binary.NativeEndian.Uint16(req4[4:6]))
	}
	if req4[16] != syscall.AF_INET || req4[17] != syscall.IPPROTO_TCP {
		t.Fatalf("family=%d proto=%d, want AF_INET/TCP", req4[16], req4[17])
	}
	if got := binary.NativeEndian.Uint32(req4[20:24]); got != sockDestroyTCPStates {
		t.Fatalf("idiag_states = 0x%x, want 0x%x", got, sockDestroyTCPStates)
	}
	if binary.BigEndian.Uint16(req4[24:26]) != 443 || binary.BigEndian.Uint16(req4[26:28]) != 54321 {
		t.Fatalf("ports mismatch")
	}
	if netip.AddrFrom4([4]byte(req4[28:32])) != l4 || netip.AddrFrom4([4]byte(req4[44:48])) != r4 {
		t.Fatalf("IPv4 addresses mismatch")
	}
	for i := 64; i < 72; i++ {
		if req4[i] != 0xFF {
			t.Fatalf("cookie[%d] = 0x%02x, want 0xFF", i, req4[i])
		}
	}

	reqMapped := encodeSockDestroyReq(l4, 443, r4, 54321, true)
	if reqMapped[16] != syscall.AF_INET6 {
		t.Fatalf("mapped family = %d, want AF_INET6", reqMapped[16])
	}
	if netip.AddrFrom16([16]byte(reqMapped[28:44])) != netip.AddrFrom16(l4.As16()) {
		t.Fatalf("mapped local addr mismatch")
	}
}
