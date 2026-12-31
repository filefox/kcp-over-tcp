//go:build linux

package udpmasq

import (
	"encoding/binary"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

func TestParseUDPGROSegmentSizeZeroAlloc(t *testing.T) {
	hdrLen := unix.CmsgLen(0)
	// Build a multi-cmsg OOB buffer: a dummy IP_TTL cmsg followed by a UDP_GRO cmsg.
	space1 := unix.CmsgSpace(4)
	space2 := unix.CmsgSpace(2)
	oob := make([]byte, space1+space2)

	h1 := (*unix.Cmsghdr)(unsafe.Pointer(&oob[0]))
	h1.Level = unix.IPPROTO_IP
	h1.Type = unix.IP_TTL
	h1.SetLen(unix.CmsgLen(4))
	binary.NativeEndian.PutUint32(oob[hdrLen:hdrLen+4], 64)

	h2 := (*unix.Cmsghdr)(unsafe.Pointer(&oob[space1]))
	h2.Level = unix.SOL_UDP
	h2.Type = unix.UDP_GRO
	h2.SetLen(unix.CmsgLen(2))
	binary.NativeEndian.PutUint16(oob[space1+hdrLen:space1+hdrLen+2], 1342)

	if got := parseUDPGROSegmentSize(oob); got != 1342 {
		t.Fatalf("parseUDPGROSegmentSize = %d, want 1342", got)
	}
	if got := parseUDPGROSegmentSize(oob[:space1]); got != 0 {
		t.Fatalf("expected 0 when UDP_GRO absent, got %d", got)
	}
	if got := parseUDPGROSegmentSize(oob[:3]); got != 0 {
		t.Fatalf("expected 0 on truncated oob, got %d", got)
	}

	allocs := testing.AllocsPerRun(100, func() {
		if parseUDPGROSegmentSize(oob) != 1342 {
			t.Fatal("unexpected mismatch")
		}
	})
	if allocs != 0 {
		t.Fatalf("expected 0 allocs/op, got %.1f", allocs)
	}
}
