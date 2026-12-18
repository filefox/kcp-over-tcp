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

	multi := FilterSpec{
		IsServer: false,
		LocalIP:  [4]byte{192, 168, 1, 5},
		Peers: []RemotePeer{
			{RemoteIP: [4]byte{203, 0, 113, 10}, Port: 443},
			{RemoteIP: [4]byte{203, 0, 113, 11}, Port: 40443},
			{RemoteIP: [4]byte{203, 0, 113, 10}, Port: 443}, // duplicate ignored
		},
	}
	wantMulti := "tcp and dst host 192.168.1.5 and ((src host 203.0.113.10 and src port 443) or (src host 203.0.113.11 and src port 40443))"
	if got := multi.BPFString(); got != wantMulti {
		t.Errorf("multi.BPFString() = %q, want %q", got, wantMulti)
	}
}

func evalBPF(prog []bpfInsn, pkt []byte) bool {
	var a, x uint32
	pc := 0
	for pc < len(prog) {
		ins := prog[pc]
		switch ins.Code {
		case bpfLD | bpfW | bpfABS:
			a = uint32(pkt[ins.K])<<24 | uint32(pkt[ins.K+1])<<16 | uint32(pkt[ins.K+2])<<8 | uint32(pkt[ins.K+3])
		case bpfLD | bpfH | bpfABS:
			a = uint32(pkt[ins.K])<<8 | uint32(pkt[ins.K+1])
		case bpfLD | bpfB | bpfABS:
			a = uint32(pkt[ins.K])
		case bpfLD | bpfH | bpfIND:
			off := x + ins.K
			a = uint32(pkt[off])<<8 | uint32(pkt[off+1])
		case bpfLDX | bpfB | bpfMSH:
			x = uint32(pkt[ins.K]&0x0f) * 4
		case bpfJMP | bpfJEQ | bpfK:
			if a == ins.K {
				pc += int(ins.Jt)
			} else {
				pc += int(ins.Jf)
			}
		case bpfJMP | bpfJSET | bpfK:
			if (a & ins.K) != 0 {
				pc += int(ins.Jt)
			} else {
				pc += int(ins.Jf)
			}
		case bpfRET | bpfK:
			return ins.K > 0
		default:
			return false
		}
		pc++
	}
	return false
}

func makeFakeEthTCP(srcIP, dstIP [4]byte, srcPort, dstPort uint16) []byte {
	pkt := make([]byte, 54)
	pkt[12], pkt[13] = 0x08, 0x00 // IPv4
	pkt[14] = 0x45                // IHL=5 (20B)
	pkt[23] = 6                   // TCP
	copy(pkt[26:30], srcIP[:])
	copy(pkt[30:34], dstIP[:])
	pkt[34], pkt[35] = byte(srcPort>>8), byte(srcPort)
	pkt[36], pkt[37] = byte(dstPort>>8), byte(dstPort)
	return pkt
}

func TestBuildFlowBPFMultiPeer(t *testing.T) {
	localIP := [4]byte{192, 168, 1, 4}
	peers := []RemotePeer{
		{RemoteIP: [4]byte{45, 66, 218, 3}, Port: 40443},
		{RemoteIP: [4]byte{45, 129, 9, 105}, Port: 40443},
		{RemoteIP: [4]byte{38, 147, 188, 182}, Port: 40443},
		{RemoteIP: [4]byte{154, 81, 164, 147}, Port: 40443},
	}
	prog := buildFlowBPF(FilterSpec{IsServer: false, LocalIP: localIP, Peers: peers})

	for _, p := range peers {
		if !evalBPF(prog, makeFakeEthTCP(p.RemoteIP, localIP, p.Port, 51234)) {
			t.Fatalf("expected match for peer %v:%d", p.RemoteIP, p.Port)
		}
	}
	if evalBPF(prog, makeFakeEthTCP([4]byte{1, 2, 3, 4}, localIP, 40443, 51234)) {
		t.Fatalf("unexpected match for unknown src IP")
	}
	if evalBPF(prog, makeFakeEthTCP(peers[1].RemoteIP, localIP, 443, 51234)) {
		t.Fatalf("unexpected match for wrong src port")
	}
	if evalBPF(prog, makeFakeEthTCP(peers[0].RemoteIP, [4]byte{192, 168, 1, 99}, 40443, 51234)) {
		t.Fatalf("unexpected match for wrong dst IP")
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
