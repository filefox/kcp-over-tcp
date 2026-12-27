//go:build linux

package faketcp

import (
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"syscall"
	"testing"
	"time"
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

	cookie := [8]byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}
	reqMapped := encodeSockDestroyReqWithCookie(l4, 443, r4, 54321, true, cookie)
	if reqMapped[16] != syscall.AF_INET6 {
		t.Fatalf("mapped family = %d, want AF_INET6", reqMapped[16])
	}
	if netip.AddrFrom16([16]byte(reqMapped[28:44])) != netip.AddrFrom16(l4.As16()) {
		t.Fatalf("mapped local addr mismatch")
	}
	if [8]byte(reqMapped[64:72]) != cookie {
		t.Fatalf("cookie mismatch: got %x, want %x", reqMapped[64:72], cookie)
	}
	if isDestroyableTCPState(10) {
		t.Fatalf("TCP_LISTEN (10) must never be destroyable")
	}
	if !isDestroyableTCPState(1) {
		t.Fatalf("TCP_ESTABLISHED (1) must be destroyable")
	}
}

func TestDestroyKernelTCPSocketNeverKillsListener(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root/CAP_NET_ADMIN for SOCK_DESTROY verification")
	}
	// Dual-stack wildcard listener identical to Caddy/Go ":443".
	ln, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	port := uint16(ln.Addr().(*net.TCPAddr).Port)

	// 1. Calling destroyKernelTCPSocket for a non-existent peer MUST NOT kill the listener.
	_ = destroyKernelTCPSocket(netip.MustParseAddr("127.0.0.1"), port, netip.MustParseAddr("198.51.100.2"), 54321)
	_ = destroyKernelTCPSocket(netip.MustParseAddr("::1"), port, netip.MustParseAddr("2001:db8::2"), 54321)

	// Verify listener still accepts new connections.
	acceptCh := make(chan net.Conn, 2)
	errCh := make(chan error, 2)
	go func() {
		for i := 0; i < 2; i++ {
			c, aerr := ln.Accept()
			if aerr != nil {
				errCh <- aerr
				return
			}
			acceptCh <- c
		}
	}()

	c1, err := net.DialTimeout("tcp4", (&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)}).String(), time.Second)
	if err != nil {
		t.Fatalf("listener killed by non-existent peer SOCK_DESTROY: %v", err)
	}
	defer c1.Close()
	var s1 net.Conn
	select {
	case s1 = <-acceptCh:
		defer s1.Close()
	case aerr := <-errCh:
		t.Fatalf("listener accept failed: %v", aerr)
	case <-time.After(time.Second):
		t.Fatalf("listener accept timed out")
	}

	// 2. Destroy ONLY the established server-side socket for c1, and verify listener STILL survives.
	c1Addr := c1.LocalAddr().(*net.TCPAddr)
	_ = destroyKernelTCPSocket(netip.MustParseAddr("127.0.0.1"), port, netip.MustParseAddr("127.0.0.1"), uint16(c1Addr.Port))

	// Dial a second connection to prove the dual-stack listener is still healthy.
	c2, err := net.DialTimeout("tcp4", (&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)}).String(), time.Second)
	if err != nil {
		t.Fatalf("listener killed after destroying established peer socket: %v", err)
	}
	defer c2.Close()
	select {
	case s2 := <-acceptCh:
		_ = s2.Close()
	case aerr := <-errCh:
		t.Fatalf("listener accept #2 failed: %v", aerr)
	case <-time.After(time.Second):
		t.Fatalf("listener accept #2 timed out")
	}
}
