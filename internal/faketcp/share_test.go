package faketcp

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"kcp-over-tcp/internal/crypto"
	"kcp-over-tcp/internal/firewall"
	"kcp-over-tcp/internal/nfqueue"
	"kcp-over-tcp/internal/packet"
	"kcp-over-tcp/internal/rawlink"
)

type shareVerdictRec struct {
	id      uint32
	verdict uint32
	mark    uint32
}

func TestSharePortKernelPassthroughAndHijack(t *testing.T) {
	cliLink, srvLink := rawlink.NewMockPair()
	defer cliLink.Close()
	defer srvLink.Close()
	cliEnv, srvEnv := testEnvs()
	psk := []byte("share-port-test-psk")

	verdicts := make(chan shareVerdictRec, 16)
	srv, err := ListenServer(srvLink, ServerConfig{
		Env:        srvEnv,
		ListenPort: 443,
		SharePort:  true,
		ShareVerdict: func(id, verdict, mark uint32) {
			verdicts <- shareVerdictRec{id: id, verdict: verdict, mark: mark}
		},
		PSK:            psk,
		Cipher:         "aes-128-gcm",
		TLS:            crypto.TLSOptions{Enabled: true, ServerNames: []string{"www.microsoft.com"}},
		VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("ListenServer: %v", err)
	}
	defer srv.Close()

	// Helper: feed SYN -> kernel SYN-ACK through srvLink so readLoop() itself is exercised.
	doKernel3WHS := func(cliPort uint16, isnC, isnS uint32, partialChecksum bool) (packet.HeaderTemplate, packet.HeaderTemplate) {
		cliTpl := packet.NewHeaderTemplate(cliEnv.LocalMAC[:], srvEnv.LocalMAC[:], cliEnv.LocalIP, srvEnv.LocalIP, cliPort, 443)
		srvTpl := packet.NewHeaderTemplate(srvEnv.LocalMAC[:], cliEnv.LocalMAC[:], srvEnv.LocalIP, cliEnv.LocalIP, 443, cliPort)
		var buf [packet.MaxFrameSize]byte
		synN := cliTpl.BuildSYN(buf[:], isnC, 1)
		_ = cliLink.WritePacketData(buf[:synN])
		time.Sleep(20 * time.Millisecond)

		// Simulate kernel-emitted outgoing SYN-ACK captured on srvLink by readLoop().
		saN := srvTpl.BuildSYNACKWithOpts(buf[:], isnS, isnC+1, 64240, nil, 0)
		if partialChecksum {
			// Corrupt TCP checksum (keeping valid IPv4 header checksum) to simulate
			// Linux TX checksum offload (CHECKSUM_PARTIAL) on AF_PACKET egress tap.
			buf[packet.EthHeaderLen+packet.IPv4HeaderLen+16] ^= 0xFF
		}
		_ = cliLink.WritePacketData(buf[:saN])
		time.Sleep(25 * time.Millisecond)
		return cliTpl, srvTpl
	}

	// 1. Unauthenticated browser / Caddy GET request -> MarkSharePass.
	cliTpl1, _ := doKernel3WHS(51001, 1000, 2000, false)
	var buf1 [packet.MaxFrameSize]byte
	// Empty ACK first -> NF_ACCEPT with mark 0 (keep inspecting).
	ackN := cliTpl1.BuildACKWithWindow(buf1[:], 1001, 2001, 32768, 2)
	srv.HandleSharePacket(10, buf1[packet.EthHeaderLen:ackN])
	v := <-verdicts
	if v.id != 10 || v.verdict != nfqueue.NFAccept || v.mark != 0 {
		t.Fatalf("empty ACK verdict = %+v, want NFAccept mark=0", v)
	}
	httpGet := []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
	copy(buf1[packet.FixedHeaderLen:], httpGet)
	n1, err := cliTpl1.BuildDataFrame(buf1[:], len(httpGet), 1001, 2001, 3)
	if err != nil {
		t.Fatalf("BuildDataFrame httpGet: %v", err)
	}
	srv.HandleSharePacket(11, buf1[packet.EthHeaderLen:n1])
	v = <-verdicts
	if v.id != 11 || v.verdict != nfqueue.NFRepeat || v.mark != firewall.MarkSharePass {
		t.Fatalf("unauthenticated HTTP verdict = %+v, want NFRepeat MarkSharePass", v)
	}
	if srv.ActiveCount() != 0 {
		t.Fatalf("unauthenticated flow must not create active peer, got %d", srv.ActiveCount())
	}

	// 2. Authenticated multi-segment kcp-over-tcp ClientHello -> held until complete, then MarkShareHijack.
	cliTpl2, _ := doKernel3WHS(51002, 3000, 4000, true)
	cliHS, chBytes, err := crypto.NewTLSClientHandshake(psk, 3000, 4000, crypto.TLSOptions{
		Enabled:     true,
		SNI:         "www.microsoft.com",
		ALPN:        []string{"h2", "http/1.1"},
		Fingerprint: "chrome",
		Cipher:      crypto.CipherAES128GCM,
	})
	if err != nil {
		t.Fatalf("NewTLSClientHandshake: %v", err)
	}
	if len(chBytes) <= 1360 {
		t.Fatalf("expected multi-segment ClientHello, got %d bytes", len(chBytes))
	}
	seg1 := chBytes[:1360]
	seg2 := chBytes[1360:]
	var b1, b2 [packet.MaxFrameSize]byte
	copy(b1[packet.FixedHeaderLen:], seg1)
	f1, err := cliTpl2.BuildDataFrame(b1[:], len(seg1), 3001, 4001, 4)
	if err != nil {
		t.Fatalf("BuildDataFrame seg1: %v", err)
	}
	copy(b2[packet.FixedHeaderLen:], seg2)
	f2, err := cliTpl2.BuildDataFrame(b2[:], len(seg2), 3001+uint32(len(seg1)), 4001, 5)
	if err != nil {
		t.Fatalf("BuildDataFrame seg2: %v", err)
	}

	// Send seg1 -> must be held (no verdict yet).
	srv.HandleSharePacket(21, b1[packet.EthHeaderLen:f1])
	select {
	case got := <-verdicts:
		t.Fatalf("seg1 should be held until ClientHello completes, got %+v", got)
	default:
	}

	// Send seg2 -> both seg1 and seg2 must receive MarkShareHijack, and server replies ServerHello.
	srv.HandleSharePacket(22, b2[packet.EthHeaderLen:f2])
	gotIDs := map[uint32]bool{}
	for i := 0; i < 2; i++ {
		gv := <-verdicts
		if gv.verdict != nfqueue.NFRepeat || gv.mark != firewall.MarkShareHijack {
			t.Fatalf("auth seg verdict = %+v, want NFRepeat MarkShareHijack", gv)
		}
		gotIDs[gv.id] = true
	}
	if !gotIDs[21] || !gotIDs[22] {
		t.Fatalf("expected verdicts for IDs 21 and 22, got %v", gotIDs)
	}
	if srv.ActiveCount() != 1 {
		t.Fatalf("ActiveCount after auth = %d, want 1", srv.ActiveCount())
	}

	// 3. Unauthenticated multi-segment TLS ClientHello (wrong PSK / real browser)
	// arrives out of order (seg2 then seg1) -> both held until complete, then passed in seq order!
	cliTpl3, _ := doKernel3WHS(51003, 5000, 6000, false)
	_, badCH, err := crypto.NewTLSClientHandshake([]byte("wrong-psk-browser"), 5000, 6000, crypto.TLSOptions{
		Enabled:     true,
		SNI:         "www.microsoft.com",
		ALPN:        []string{"h2", "http/1.1"},
		Fingerprint: "chrome",
		Cipher:      crypto.CipherAES128GCM,
	})
	if err != nil {
		t.Fatalf("NewTLSClientHandshake bad: %v", err)
	}
	bseg1 := badCH[:1360]
	bseg2 := badCH[1360:]
	var bb1, bb2 [packet.MaxFrameSize]byte
	copy(bb1[packet.FixedHeaderLen:], bseg1)
	bf1, err := cliTpl3.BuildDataFrame(bb1[:], len(bseg1), 5001, 6001, 6)
	if err != nil {
		t.Fatalf("BuildDataFrame bseg1: %v", err)
	}
	copy(bb2[packet.FixedHeaderLen:], bseg2)
	bf2, err := cliTpl3.BuildDataFrame(bb2[:], len(bseg2), 5001+uint32(len(bseg1)), 6001, 7)
	if err != nil {
		t.Fatalf("BuildDataFrame bseg2: %v", err)
	}
	// seg2 first, then seg1 -> passed in seq order (31 then 32)!
	srv.HandleSharePacket(32, bb2[packet.EthHeaderLen:bf2])
	select {
	case got := <-verdicts:
		t.Fatalf("bad seg2 should be held until bad seg1 arrives, got %+v", got)
	default:
	}
	srv.HandleSharePacket(31, bb1[packet.EthHeaderLen:bf1])
	v1 := <-verdicts
	v2 := <-verdicts
	if v1.id != 31 || v1.verdict != nfqueue.NFRepeat || v1.mark != firewall.MarkSharePass ||
		v2.id != 32 || v2.verdict != nfqueue.NFRepeat || v2.mark != firewall.MarkSharePass {
		t.Fatalf("expected ordered MarkSharePass (31, 32), got %+v and %+v", v1, v2)
	}

	// Verify server emitted ServerHello flight using kernel's isnS=4000.
	raw, err := cliLink.ZeroCopyReadPacketData()
	if err != nil {
		t.Fatalf("read ServerHello: %v", err)
	}
	var shPkt packet.ParsedFrame
	if err := packet.ParseFrame(raw, true, &shPkt); err != nil {
		t.Fatalf("ParseFrame ServerHello: %v", err)
	}
	if shPkt.Seq != 4001 || shPkt.SrcPort != 443 || shPkt.DstPort != 51002 {
		t.Fatalf("unexpected ServerHello tuple seq=%d %d->%d", shPkt.Seq, shPkt.SrcPort, shPkt.DstPort)
	}
	if _, err := cliHS.Complete(shPkt.Payload, "aes-128-gcm"); err != nil {
		t.Fatalf("cliHS.Complete failed on share_port ServerHello: %v", err)
	}
	_ = net.IPv4zero
}

func TestSharePortMultiPort(t *testing.T) {
	cliLink, srvLink := rawlink.NewMockPair()
	defer cliLink.Close()
	defer srvLink.Close()

	srvIP := netip.MustParseAddr("203.0.113.10")
	cliIP := netip.MustParseAddr("198.51.100.20")
	srvEnv := rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       srvIP,
		LocalMAC:      [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
	}
	cliMAC := [6]byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x55}
	type verdict struct {
		id      uint32
		verdict uint32
		mark    uint32
	}
	verdicts := make(chan verdict, 16)

	srv, err := ListenServer(srvLink, ServerConfig{
		Env:         srvEnv,
		ListenPorts: []uint16{443, 8443},
		SharePort:   true,
		ShareVerdict: func(id, v, mark uint32) {
			verdicts <- verdict{id: id, verdict: v, mark: mark}
		},
		PSK:            []byte("multi-share-psk"),
		Cipher:         "aes-128-gcm",
		VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("ListenServer share multi-port: %v", err)
	}
	defer srv.Close()

	authOnPort := func(id uint32, cliPort, srvPort uint16, isnC, isnS uint32) {
		cliTpl := packet.NewHeaderTemplate(net.HardwareAddr(cliMAC[:]), net.HardwareAddr(srvEnv.LocalMAC[:]), cliIP, srvIP, cliPort, srvPort)
		srvTpl := packet.NewHeaderTemplate(net.HardwareAddr(srvEnv.LocalMAC[:]), net.HardwareAddr(cliMAC[:]), srvIP, cliIP, srvPort, cliPort)

		var synBuf, saBuf, authBuf [packet.MaxFrameSize]byte
		synLen := cliTpl.BuildSYN(synBuf[:], isnC, 1)
		_ = cliLink.WritePacketData(synBuf[:synLen])
		saLen := srvTpl.BuildSYNACKWithOpts(saBuf[:], isnS, isnC+1, 65535, nil, 0)
		_ = cliLink.WritePacketData(saBuf[:saLen])

		for i := 0; i < 50; i++ {
			srv.mu.RLock()
			pe := srv.pending[srv.peerKey(cliIP, cliPort, srvPort)]
			ready := pe != nil && pe.synAckSeen
			srv.mu.RUnlock()
			if ready {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}

		_, authPayload, err := crypto.NewClientHandshake([]byte("multi-share-psk"), isnC, isnS)
		if err != nil {
			t.Fatalf("NewClientHandshake: %v", err)
		}
		copy(authBuf[packet.FixedHeaderLen:], authPayload)
		fLen, err := cliTpl.BuildDataFrame(authBuf[:], len(authPayload), isnC+1, isnS+1, 2)
		if err != nil {
			t.Fatalf("BuildDataFrame: %v", err)
		}
		srv.HandleSharePacket(id, authBuf[packet.EthHeaderLen:fLen])
	}

	// Same client ephemeral port 52000 authenticating simultaneously on both 443 and 8443!
	authOnPort(101, 52000, 443, 1000, 2000)
	v1 := <-verdicts
	if v1.id != 101 || v1.verdict != nfqueue.NFRepeat || v1.mark != firewall.MarkShareHijack {
		t.Fatalf("port 443 unexpected verdict: %+v", v1)
	}
	authOnPort(102, 52000, 8443, 3000, 4000)
	v2 := <-verdicts
	if v2.id != 102 || v2.verdict != nfqueue.NFRepeat || v2.mark != firewall.MarkShareHijack {
		t.Fatalf("port 8443 unexpected verdict: %+v", v2)
	}
	if srv.ActiveCount() != 2 {
		t.Fatalf("ActiveCount = %d, want 2 (isolated by LocalPort)", srv.ActiveCount())
	}

	// Unlisted port 9999 must NFAccept with mark 0 (untouched).
	cliTpl := packet.NewHeaderTemplate(net.HardwareAddr(cliMAC[:]), net.HardwareAddr(srvEnv.LocalMAC[:]), cliIP, srvIP, 52001, 9999)
	var b [packet.MaxFrameSize]byte
	copy(b[packet.FixedHeaderLen:], []byte("hi"))
	n, _ := cliTpl.BuildDataFrame(b[:], 2, 10, 20, 1)
	srv.HandleSharePacket(103, b[packet.EthHeaderLen:n])
	v3 := <-verdicts
	if v3.id != 103 || v3.verdict != nfqueue.NFAccept || v3.mark != 0 {
		t.Fatalf("unlisted port 9999 unexpected verdict: %+v", v3)
	}
}

func TestSharePortMixedSharedAndDedicated(t *testing.T) {
	cliLink, srvLink := rawlink.NewMockPair()
	defer cliLink.Close()
	defer srvLink.Close()

	srvIP := netip.MustParseAddr("203.0.113.10")
	cliIP := netip.MustParseAddr("198.51.100.20")
	srvEnv := rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       srvIP,
		LocalMAC:      [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
	}
	cliEnv := rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       cliIP,
		LocalMAC:      [6]byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x55},
		GatewayMAC:    [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
	}
	verdicts := make(chan shareVerdictRec, 8)

	srv, err := ListenServer(srvLink, ServerConfig{
		Env:         srvEnv,
		ListenPorts: []uint16{443, 40443},
		SharePort:   true,
		SharePorts:  []uint16{443}, // 443 shared with Caddy; 40443 standalone Fake-TCP
		ShareVerdict: func(id, v, mark uint32) {
			verdicts <- shareVerdictRec{id: id, verdict: v, mark: mark}
		},
		PSK:            []byte("mixed-psk"),
		Cipher:         "aes-128-gcm",
		VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("ListenServer mixed: %v", err)
	}
	defer srv.Close()

	// 1. Dedicated port 40443 accepts a direct DialClient handshake without NFQUEUE/kernel SYN-ACK.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	mux := NewClientMux(cliLink, true)
	defer mux.Close()
	cDed, err := DialClientOnMux(ctx, mux, ClientConfig{
		Env: cliEnv, ServerIP: srvIP, ServerPort: 40443,
		PSK: []byte("mixed-psk"), Cipher: "aes-128-gcm", VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("DialClient dedicated 40443 failed: %v", err)
	}
	defer cDed.Close()

	// 2. Shared port 443 still uses NFQUEUE + kernel SYN-ACK learning.
	cliTpl := packet.NewHeaderTemplate(net.HardwareAddr(cliEnv.LocalMAC[:]), net.HardwareAddr(srvEnv.LocalMAC[:]), cliIP, srvIP, 53000, 443)
	srvTpl := packet.NewHeaderTemplate(net.HardwareAddr(srvEnv.LocalMAC[:]), net.HardwareAddr(cliEnv.LocalMAC[:]), srvIP, cliIP, 443, 53000)
	var synBuf, saBuf, authBuf [packet.MaxFrameSize]byte
	synLen := cliTpl.BuildSYN(synBuf[:], 7000, 1)
	_ = cliLink.WritePacketData(synBuf[:synLen])
	saLen := srvTpl.BuildSYNACKWithOpts(saBuf[:], 8000, 7001, 65535, nil, 0)
	_ = cliLink.WritePacketData(saBuf[:saLen])
	for i := 0; i < 50; i++ {
		srv.mu.RLock()
		pe := srv.pending[srv.peerKey(cliIP, 53000, 443)]
		ok := pe != nil && pe.synAckSeen
		srv.mu.RUnlock()
		if ok {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	_, authPayload, err := crypto.NewClientHandshake([]byte("mixed-psk"), 7000, 8000)
	if err != nil {
		t.Fatal(err)
	}
	copy(authBuf[packet.FixedHeaderLen:], authPayload)
	fLen, _ := cliTpl.BuildDataFrame(authBuf[:], len(authPayload), 7001, 8001, 2)
	srv.HandleSharePacket(201, authBuf[packet.EthHeaderLen:fLen])
	v := <-verdicts
	if v.id != 201 || v.verdict != nfqueue.NFRepeat || v.mark != firewall.MarkShareHijack {
		t.Fatalf("shared port 443 unexpected verdict: %+v", v)
	}
	if srv.ActiveCount() != 2 {
		t.Fatalf("ActiveCount = %d, want 2 (1 dedicated + 1 shared)", srv.ActiveCount())
	}
}

func TestSharePortInheritsKernelWScale(t *testing.T) {
	cliLink, srvLink := rawlink.NewMockPair()
	defer cliLink.Close()
	defer srvLink.Close()
	cliEnv, srvEnv := testEnvs()
	psk := []byte("share-wscale-psk")

	verdicts := make(chan shareVerdictRec, 8)
	srv, err := ListenServer(srvLink, ServerConfig{
		Env:        srvEnv,
		ListenPort: 443,
		SharePort:  true,
		ShareVerdict: func(id, verdict, mark uint32) {
			verdicts <- shareVerdictRec{id: id, verdict: verdict, mark: mark}
		},
		PSK:            psk,
		Cipher:         "aes-128-gcm",
		VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("ListenServer: %v", err)
	}
	defer srv.Close()

	const cliPort = uint16(54321)
	const isnC, isnS = uint32(1111), uint32(2222)
	cliTpl := packet.NewHeaderTemplate(cliEnv.LocalMAC[:], srvEnv.LocalMAC[:], cliEnv.LocalIP, srvEnv.LocalIP, cliPort, 443)
	srvTpl := packet.NewHeaderTemplate(srvEnv.LocalMAC[:], cliEnv.LocalMAC[:], srvEnv.LocalIP, cliEnv.LocalIP, 443, cliPort)

	var synBuf, saBuf, authBuf [packet.MaxFrameSize]byte
	// Client offers WScale=8, kernel SYN-ACK advertises non-default WScale=9.
	cliOpts := []byte{0x02, 0x04, 0x05, 0xB4, 0x01, 0x03, 0x03, 0x08, 0x01, 0x01, 0x04, 0x02}
	synN := cliTpl.BuildSYNWithOpts(synBuf[:], isnC, 64240, cliOpts, 1)
	_ = cliLink.WritePacketData(synBuf[:synN])

	kernelOpts := []byte{0x02, 0x04, 0x05, 0xB4, 0x01, 0x01, 0x04, 0x02, 0x01, 0x03, 0x03, 0x09}
	saN := srvTpl.BuildSYNACKWithOpts(saBuf[:], isnS, isnC+1, 64240, kernelOpts, 0)
	_ = cliLink.WritePacketData(saBuf[:saN])

	key := srv.peerKey(cliEnv.LocalIP, cliPort, 443)
	for i := 0; i < 50; i++ {
		srv.mu.RLock()
		pe := srv.pending[key]
		ready := pe != nil && pe.synAckSeen
		srv.mu.RUnlock()
		if ready {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	_, authPayload, err := crypto.NewClientHandshake(psk, isnC, isnS)
	if err != nil {
		t.Fatalf("NewClientHandshake: %v", err)
	}
	copy(authBuf[packet.FixedHeaderLen:], authPayload)
	fLen, err := cliTpl.BuildDataFrame(authBuf[:], len(authPayload), isnC+1, isnS+1, 2)
	if err != nil {
		t.Fatalf("BuildDataFrame: %v", err)
	}
	srv.HandleSharePacket(99, authBuf[packet.EthHeaderLen:fLen])
	v := <-verdicts
	if v.id != 99 || v.verdict != nfqueue.NFRepeat || v.mark != firewall.MarkShareHijack {
		t.Fatalf("unexpected verdict: %+v", v)
	}

	srv.mu.RLock()
	peer := srv.active[key]
	srv.mu.RUnlock()
	if peer == nil {
		t.Fatal("expected promoted active peer")
	}
	if got := peer.winTrack.scale.Load(); got != 9 {
		t.Fatalf("inherited kernel WScale = %d, want 9", got)
	}
}
