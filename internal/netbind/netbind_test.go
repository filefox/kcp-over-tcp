package netbind

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestValidateInterface(t *testing.T) {
	if err := ValidateInterface(""); err != nil {
		t.Fatalf("empty interface should be valid: %v", err)
	}
	if err := ValidateInterface("lo"); err != nil {
		t.Fatalf("loopback interface lo should be valid: %v", err)
	}
	if err := ValidateInterface("nonexistent_nic_xyz0"); err == nil {
		t.Fatal("expected error for missing interface")
	}
	if err := ValidateInterface("eth0\x00bad"); err == nil {
		t.Fatal("expected error for NUL byte in interface name")
	}
}

func TestLoopbackAndPrivateDNSHelpers(t *testing.T) {
	for _, addr := range []string{"127.0.0.1:443", "127.0.0.53:53", "[::1]:8080", "127.0.0.1"} {
		if !isLoopbackAddress(addr) {
			t.Errorf("isLoopbackAddress(%q) = false, want true", addr)
		}
		if !isLocalOrPrivateDNS(addr) {
			t.Errorf("isLocalOrPrivateDNS(%q) = false, want true", addr)
		}
	}
	for _, addr := range []string{"10.0.0.2:53", "172.16.0.1:53", "192.168.1.1:53", "100.100.2.136:53", "fe80::1:53"} {
		if isLoopbackAddress(addr) {
			t.Errorf("isLoopbackAddress(%q) = true, want false", addr)
		}
		if !isLocalOrPrivateDNS(addr) {
			t.Errorf("isLocalOrPrivateDNS(%q) = false, want true", addr)
		}
	}
	for _, addr := range []string{"1.1.1.1:53", "8.8.8.8:53", "[2606:4700:4700::1111]:53"} {
		if isLoopbackAddress(addr) {
			t.Errorf("isLoopbackAddress(%q) = true, want false", addr)
		}
		if isLocalOrPrivateDNS(addr) {
			t.Errorf("isLocalOrPrivateDNS(%q) = true, want false", addr)
		}
	}
}

func TestNewDialerSkipsBindForLoopback(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer ln.Close()

	go func() {
		conn, err := ln.Accept()
		if err == nil {
			_ = conn.Close()
		}
	}()

	// Even with a bogus interface name, loopback dials must bypass SO_BINDTODEVICE.
	d := NewDialer(2*time.Second, "nonexistent_nic_xyz0")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	conn, err := d.DialContext(ctx, "tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("expected loopback dial to bypass bind, got: %v", err)
	}
	_ = conn.Close()
}
