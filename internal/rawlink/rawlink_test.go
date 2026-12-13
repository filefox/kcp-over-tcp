package rawlink

import (
	"bytes"
	"io"
	"net"
	"testing"
)

func TestBuildBPFFilters(t *testing.T) {
	srv := BuildServerBPF([4]byte{10, 0, 0, 1}, 443)
	wantSrv := "tcp and dst host 10.0.0.1 and dst port 443"
	if srv != wantSrv {
		t.Errorf("BuildServerBPF = %q, want %q", srv, wantSrv)
	}

	cli := BuildClientBPF([4]byte{192, 168, 1, 5}, [4]byte{203, 0, 113, 10}, 443)
	wantCli := "tcp and src host 203.0.113.10 and src port 443 and dst host 192.168.1.5"
	if cli != wantCli {
		t.Errorf("BuildClientBPF = %q, want %q", cli, wantCli)
	}
}

func TestMockPairTransferDropReorderAndClose(t *testing.T) {
	a, b := NewMockPair()
	defer a.Close()
	defer b.Close()

	// Normal transfer
	if err := a.WritePacketData([]byte("pkt1")); err != nil {
		t.Fatalf("WritePacketData: %v", err)
	}
	got, err := b.ZeroCopyReadPacketData()
	if err != nil || string(got) != "pkt1" {
		t.Fatalf("got (%q, %v), want (pkt1, nil)", got, err)
	}

	// Drop function
	a.SetDropFunc(func(raw []byte) bool {
		return bytes.Equal(raw, []byte("dropme"))
	})
	_ = a.WritePacketData([]byte("dropme"))
	_ = a.WritePacketData([]byte("keepme"))
	got, err = b.ZeroCopyReadPacketData()
	if err != nil || string(got) != "keepme" {
		t.Fatalf("after drop got (%q, %v), want (keepme, nil)", got, err)
	}

	// Reorder 2 packets
	a.SetDropFunc(nil)
	a.SetReorder(2)
	_ = a.WritePacketData([]byte("first"))
	_ = a.WritePacketData([]byte("second"))
	g1, _ := b.ZeroCopyReadPacketData()
	g2, _ := b.ZeroCopyReadPacketData()
	if string(g1) != "second" || string(g2) != "first" {
		t.Errorf("reorder got (%q, %q), want (second, first)", g1, g2)
	}

	// Close unblocks reader
	done := make(chan error, 1)
	go func() {
		_, err := b.ZeroCopyReadPacketData()
		done <- err
	}()
	_ = b.Close()
	if err := <-done; err != io.EOF {
		t.Errorf("Close reader err = %v, want io.EOF", err)
	}
}

func TestDiscoverNetEnvManualOverride(t *testing.T) {
	ifaces, err := net.Interfaces()
	if err != nil || len(ifaces) == 0 {
		t.Skip("no network interfaces found")
	}
	var chosen string
	for _, iface := range ifaces {
		if (iface.Flags & net.FlagUp) != 0 {
			chosen = iface.Name
			break
		}
	}
	if chosen == "" {
		t.Skip("no active network interface")
	}

	env, err := DiscoverNetEnv([4]byte{203, 0, 113, 10}, chosen, "192.0.2.10", "aa:bb:cc:dd:ee:ff")
	if err != nil {
		t.Fatalf("DiscoverNetEnv with overrides failed: %v", err)
	}
	if env.InterfaceName != chosen {
		t.Errorf("InterfaceName = %q, want %q", env.InterfaceName, chosen)
	}
	if env.LocalIP != ([4]byte{192, 0, 2, 10}) {
		t.Errorf("LocalIP = %v", env.LocalIP)
	}
	if env.GatewayMAC != ([6]byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}) {
		t.Errorf("GatewayMAC = %v", env.GatewayMAC)
	}
}
