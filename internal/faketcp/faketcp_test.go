package faketcp

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/ipv4"

	"kcp-over-tcp/internal/crypto"
	"kcp-over-tcp/internal/packet"
	"kcp-over-tcp/internal/rawlink"
)

func testEnvs() (cliEnv, srvEnv rawlink.NetEnv) {
	cliEnv = rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       netip.MustParseAddr("192.168.100.10"),
		LocalMAC:      [6]byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x55},
		GatewayIP:     netip.MustParseAddr("192.168.100.1"),
		GatewayMAC:    [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
	}
	srvEnv = rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       netip.MustParseAddr("203.0.113.10"),
		LocalMAC:      [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
	}
	return cliEnv, srvEnv
}

func testEnvsV6() (cliEnv, srvEnv rawlink.NetEnv) {
	cliEnv = rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       netip.MustParseAddr("2001:db8:1::10"),
		LocalMAC:      [6]byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x55},
		GatewayIP:     netip.MustParseAddr("fe80::1"),
		GatewayMAC:    [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
	}
	srvEnv = rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       netip.MustParseAddr("2001:db8:2::20"),
		LocalMAC:      [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
	}
	return cliEnv, srvEnv
}

func TestClientServerHandshakeAndBidirectionalData(t *testing.T) {
	cliLink, srvLink := rawlink.NewMockPair()
	defer cliLink.Close()
	defer srvLink.Close()
	cliEnv, srvEnv := testEnvs()

	srv, err := ListenServer(srvLink, ServerConfig{
		Env:            srvEnv,
		ListenPort:     443,
		PSK:            []byte("test-psk"),
		Cipher:         "aes-256-gcm",
		VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("ListenServer: %v", err)
	}
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cli, err := DialClient(ctx, cliLink, ClientConfig{
		Env:            cliEnv,
		ServerIP:       srvEnv.LocalIP,
		ServerPort:     443,
		PSK:            []byte("test-psk"),
		Cipher:         "aes-256-gcm",
		VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("DialClient: %v", err)
	}
	defer cli.Close()

	// Verify server learned client's source MAC from SYN frame.
	mac, ok := srv.PeerMAC(cli.LocalAddr().(*PeerAddr).Key())
	if !ok || mac != cliEnv.LocalMAC {
		t.Fatalf("server learned MAC = (%x, %v), want (%x, true)", mac, ok, cliEnv.LocalMAC)
	}

	// Bidirectional 1350B transfer
	payload := bytes.Repeat([]byte{0x5A}, 1350)
	if _, err := cli.WriteTo(payload, cli.RemoteAddr()); err != nil {
		t.Fatalf("cli.WriteTo: %v", err)
	}

	buf := make([]byte, 1600)
	n, from, err := srv.ReadFrom(buf)
	if err != nil {
		t.Fatalf("srv.ReadFrom: %v", err)
	}
	if !bytes.Equal(buf[:n], payload) {
		t.Fatalf("server got mismatched payload len=%d", n)
	}

	reply := bytes.Repeat([]byte{0xA5}, 1350)
	if _, err := srv.WriteTo(reply, from); err != nil {
		t.Fatalf("srv.WriteTo: %v", err)
	}
	n, _, err = cli.ReadFrom(buf)
	if err != nil {
		t.Fatalf("cli.ReadFrom: %v", err)
	}
	if !bytes.Equal(buf[:n], reply) {
		t.Fatalf("client got mismatched reply len=%d", n)
	}
}

func TestOutOfOrderAndLossDeliveredWithoutRetransmit(t *testing.T) {
	cliLink, srvLink := rawlink.NewMockPair()
	defer cliLink.Close()
	defer srvLink.Close()
	cliEnv, srvEnv := testEnvs()

	srv, _ := ListenServer(srvLink, ServerConfig{
		Env: srvEnv, ListenPort: 443, PSK: []byte("psk"), VerifyChecksum: true,
	})
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cli, err := DialClient(ctx, cliLink, ClientConfig{
		Env: cliEnv, ServerIP: srvEnv.LocalIP, ServerPort: 443, PSK: []byte("psk"), VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("DialClient: %v", err)
	}
	defer cli.Close()

	// Drop 1st data packet, reorder next 2 packets.
	var dataSeq atomic.Int32
	cliLink.SetDropFunc(func(raw []byte) bool {
		var pf packet.ParsedFrame
		if packet.ParseFrame(raw, false, &pf) == nil && len(pf.Payload) > 0 && pf.Payload[0] == crypto.FrameData {
			return dataSeq.Add(1) == 1
		}
		return false
	})
	cliLink.SetReorder(2)

	_, _ = cli.WriteTo([]byte("pkt-1-dropped"), cli.RemoteAddr())
	_, _ = cli.WriteTo([]byte("pkt-2"), cli.RemoteAddr())
	_, _ = cli.WriteTo([]byte("pkt-3"), cli.RemoteAddr())

	buf := make([]byte, 1600)
	_ = srv.SetReadDeadline(time.Now().Add(time.Second))
	n1, _, err := srv.ReadFrom(buf)
	if err != nil {
		t.Fatalf("ReadFrom 1: %v", err)
	}
	got1 := string(buf[:n1])
	n2, _, err := srv.ReadFrom(buf)
	if err != nil {
		t.Fatalf("ReadFrom 2: %v", err)
	}
	got2 := string(buf[:n2])
	if got1 != "pkt-3" || got2 != "pkt-2" {
		t.Fatalf("got (%q, %q), want (pkt-3, pkt-2) without HoL blocking", got1, got2)
	}
}

func TestServerDropsReplayedClientAuth(t *testing.T) {
	cliLink, srvLink := rawlink.NewMockPair()
	defer cliLink.Close()
	defer srvLink.Close()
	cliEnv, srvEnv := testEnvs()

	var authDrops atomic.Int32
	srv, _ := ListenServer(srvLink, ServerConfig{
		Env: srvEnv, ListenPort: 443, PSK: []byte("psk"), VerifyChecksum: true,
		Hooks: Hooks{OnAuthDrop: func() { authDrops.Add(1) }},
	})
	defer srv.Close()

	var capturedAuth []byte
	var mu sync.Mutex
	cliLink.SetOnWrite(func(raw []byte) {
		var pf packet.ParsedFrame
		if packet.ParseFrame(raw, false, &pf) == nil && len(pf.Payload) == crypto.AuthFrameLen && pf.Payload[0] == crypto.FrameClientAuth {
			mu.Lock()
			capturedAuth = append([]byte(nil), pf.Payload...)
			mu.Unlock()
		}
	})

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cli, err := DialClient(ctx, cliLink, ClientConfig{
		Env: cliEnv, ServerIP: srvEnv.LocalIP, ServerPort: 443, PSK: []byte("psk"), VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("DialClient: %v", err)
	}
	defer cli.Close()

	mu.Lock()
	replayed := append([]byte(nil), capturedAuth...)
	mu.Unlock()
	if len(replayed) != crypto.AuthFrameLen {
		t.Fatalf("failed to capture ClientAuth")
	}

	// Open a fresh SYN from a different port (server picks a different ISN_s) and inject captured ClientAuth.
	attackerPort := uint16(54321)
	tpl := packet.NewHeaderTemplate(net.HardwareAddr(cliEnv.LocalMAC[:]), net.HardwareAddr(srvEnv.LocalMAC[:]), cliEnv.LocalIP, srvEnv.LocalIP, attackerPort, 443)
	var frame [packet.MaxFrameSize]byte
	synLen := tpl.BuildSYN(frame[:], 9999, 1)
	srvLink.Inject(frame[:synLen])
	time.Sleep(30 * time.Millisecond)

	copy(frame[packet.FixedHeaderLen:], replayed)
	n, _ := tpl.BuildDataFrame(frame[:], len(replayed), 10000, 1, 2)
	srvLink.Inject(frame[:n])
	time.Sleep(50 * time.Millisecond)

	if srv.ActiveCount() != 1 {
		t.Fatalf("ActiveCount = %d, want 1 (replayed ClientAuth must not promote session)", srv.ActiveCount())
	}
	if authDrops.Load() == 0 {
		t.Errorf("expected OnAuthDrop to be incremented")
	}
}

func TestIdleClientNotEvictedAfterPendingTimeout(t *testing.T) {
	cliLink, srvLink := rawlink.NewMockPair()
	defer cliLink.Close()
	defer srvLink.Close()
	cliEnv, srvEnv := testEnvs()

	srv, _ := ListenServer(srvLink, ServerConfig{
		Env: srvEnv, ListenPort: 443, PSK: []byte("psk"), VerifyChecksum: true,
		PendingTimeout: 100 * time.Millisecond,
		SessionTimeout: 2 * time.Second,
	})
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cli, err := DialClient(ctx, cliLink, ClientConfig{
		Env: cliEnv, ServerIP: srvEnv.LocalIP, ServerPort: 443, PSK: []byte("psk"), VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("DialClient: %v", err)
	}
	defer cli.Close()

	// Stay idle past PendingTimeout
	time.Sleep(250 * time.Millisecond)
	if _, err := cli.WriteTo([]byte("after-pending"), cli.RemoteAddr()); err != nil {
		t.Fatalf("WriteTo: %v", err)
	}
	buf := make([]byte, 1600)
	_ = srv.SetReadDeadline(time.Now().Add(time.Second))
	n, _, err := srv.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "after-pending" {
		t.Fatalf("got (%q, %v), want (after-pending, nil)", buf[:n], err)
	}
}

func TestHandshakeLossRetryAndPendingLimit(t *testing.T) {
	cliLink, srvLink := rawlink.NewMockPair()
	defer cliLink.Close()
	defer srvLink.Close()
	cliEnv, srvEnv := testEnvs()

	srv, _ := ListenServer(srvLink, ServerConfig{
		Env: srvEnv, ListenPort: 443, PSK: []byte("psk"), VerifyChecksum: true,
		PendingLimit: 4, PendingTimeout: 5 * time.Second,
	})
	defer srv.Close()

	// 1. Drop first ClientAuth -> client retries -> handshake succeeds
	var authSent atomic.Int32
	cliLink.SetDropFunc(func(raw []byte) bool {
		var pf packet.ParsedFrame
		if packet.ParseFrame(raw, false, &pf) == nil && len(pf.Payload) == crypto.AuthFrameLen && pf.Payload[0] == crypto.FrameClientAuth {
			return authSent.Add(1) == 1
		}
		return false
	})

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cli, err := DialClient(ctx, cliLink, ClientConfig{
		Env: cliEnv, ServerIP: srvEnv.LocalIP, ServerPort: 443, PSK: []byte("psk"), VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("DialClient with 1st ClientAuth drop failed: %v", err)
	}
	defer cli.Close()
	if authSent.Load() < 2 {
		t.Errorf("expected ClientAuth retry, sent=%d", authSent.Load())
	}

	// 2. Flood 10 SYN packets from distinct ports -> pending count must stay <= 4
	var frame [packet.MaxFrameSize]byte
	for p := uint16(40000); p < 40010; p++ {
		tpl := packet.NewHeaderTemplate(net.HardwareAddr(cliEnv.LocalMAC[:]), net.HardwareAddr(srvEnv.LocalMAC[:]), cliEnv.LocalIP, srvEnv.LocalIP, p, 443)
		n := tpl.BuildSYN(frame[:], uint32(p), p)
		srvLink.Inject(frame[:n])
	}
	time.Sleep(50 * time.Millisecond)
	if cnt := srv.PendingCount(); cnt > 4 {
		t.Fatalf("PendingCount = %d, want <= 4", cnt)
	}
}

func TestSeqWrapAroundAndRSTValidation(t *testing.T) {
	cliLink, srvLink := rawlink.NewMockPair()
	defer cliLink.Close()
	defer srvLink.Close()
	cliEnv, srvEnv := testEnvs()

	initC := uint32(0xFFFFFFE0)
	initS := uint32(0xFFFFFFE0)

	srv, _ := ListenServer(srvLink, ServerConfig{
		Env: srvEnv, ListenPort: 443, PSK: []byte("psk"), VerifyChecksum: true,
		InitialSeq: &initS,
	})
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cli, err := DialClient(ctx, cliLink, ClientConfig{
		Env: cliEnv, ServerIP: srvEnv.LocalIP, ServerPort: 443, PSK: []byte("psk"), VerifyChecksum: true,
		InitialSeq: &initC,
	})
	if err != nil {
		t.Fatalf("DialClient: %v", err)
	}
	defer cli.Close()

	// 1. Exchange 500B packets crossing 0xFFFFFFFF -> 0x00000000
	msg := bytes.Repeat([]byte{0x42}, 500)
	if _, err := cli.WriteTo(msg, cli.RemoteAddr()); err != nil {
		t.Fatalf("cli.WriteTo: %v", err)
	}
	buf := make([]byte, 1600)
	n, from, err := srv.ReadFrom(buf)
	if err != nil || n != 500 {
		t.Fatalf("srv.ReadFrom: n=%d err=%v", n, err)
	}
	if _, err := srv.WriteTo(msg, from); err != nil {
		t.Fatalf("srv.WriteTo: %v", err)
	}
	n, _, err = cli.ReadFrom(buf)
	if err != nil || n != 500 {
		t.Fatalf("cli.ReadFrom: n=%d err=%v", n, err)
	}

	// 2. Inject out-of-window RST -> must be ignored
	curRcvNxt := cli.rcvNxtAtomic.Load()

	srvTpl := packet.NewHeaderTemplate(net.HardwareAddr(srvEnv.LocalMAC[:]), net.HardwareAddr(cliEnv.LocalMAC[:]), srvEnv.LocalIP, cliEnv.LocalIP, 443, cli.localPort)
	var rstFrame [packet.MaxFrameSize]byte
	// seq far outside window (rcvNxt + DefaultWindowSize + 1000)
	badSeq := curRcvNxt + packet.DefaultWindowSize + 1000
	rn := srvTpl.BuildRST(rstFrame[:], badSeq, 0, 99)
	cliLink.Inject(rstFrame[:rn])
	time.Sleep(30 * time.Millisecond)

	select {
	case <-cli.Done():
		t.Fatalf("out-of-window RST must be ignored")
	default:
	}

	// Verify traffic still flows after ignored RST
	if _, err := cli.WriteTo([]byte("still-alive"), cli.RemoteAddr()); err != nil {
		t.Fatalf("WriteTo after spoofed RST: %v", err)
	}
	n, _, err = srv.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "still-alive" {
		t.Fatalf("expected still-alive, got (%q, %v)", buf[:n], err)
	}

	// 3. Inject valid in-window RST (seq == rcvNxt) -> closes Done() and ReadFrom errors
	rn = srvTpl.BuildRST(rstFrame[:], curRcvNxt, 0, 100)
	cliLink.Inject(rstFrame[:rn])

	select {
	case <-cli.Done():
	case <-time.After(time.Second):
		t.Fatalf("valid in-window RST did not close ClientConn.Done()")
	}
	if _, _, err := cli.ReadFrom(buf); err == nil {
		t.Errorf("expected ReadFrom error after valid RST")
	}
}

func TestServerIdleSessionGC(t *testing.T) {
	cliLink, srvLink := rawlink.NewMockPair()
	defer cliLink.Close()
	defer srvLink.Close()
	cliEnv, srvEnv := testEnvs()

	srv, _ := ListenServer(srvLink, ServerConfig{
		Env: srvEnv, ListenPort: 443, PSK: []byte("psk"), VerifyChecksum: true,
		PendingTimeout: 50 * time.Millisecond,
		SessionTimeout: 150 * time.Millisecond,
	})
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cli, err := DialClient(ctx, cliLink, ClientConfig{
		Env: cliEnv, ServerIP: srvEnv.LocalIP, ServerPort: 443, PSK: []byte("psk"), VerifyChecksum: true,
		KeepaliveInterval: 10 * time.Second,
	})
	if err != nil {
		t.Fatalf("DialClient: %v", err)
	}
	defer cli.Close()

	if srv.ActiveCount() != 1 {
		t.Fatalf("ActiveCount = %d, want 1", srv.ActiveCount())
	}
	time.Sleep(300 * time.Millisecond)
	if srv.ActiveCount() != 0 {
		t.Fatalf("ActiveCount after idle GC = %d, want 0", srv.ActiveCount())
	}
}

func TestClientMuxMultiConn(t *testing.T) {
	cliLink, srvLink := rawlink.NewMockPair()
	defer cliLink.Close()
	defer srvLink.Close()
	cliEnv, srvEnv := testEnvs()

	srv, _ := ListenServer(srvLink, ServerConfig{
		Env: srvEnv, ListenPort: 443, PSK: []byte("psk"), VerifyChecksum: true,
	})
	defer srv.Close()

	mux := NewClientMux(cliLink, true)
	defer mux.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	c1, err := DialClientOnMux(ctx, mux, ClientConfig{
		Env: cliEnv, ServerIP: srvEnv.LocalIP, ServerPort: 443, PSK: []byte("psk"), VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("DialClientOnMux c1: %v", err)
	}
	defer c1.Close()

	c2, err := DialClientOnMux(ctx, mux, ClientConfig{
		Env: cliEnv, ServerIP: srvEnv.LocalIP, ServerPort: 443, PSK: []byte("psk"), VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("DialClientOnMux c2: %v", err)
	}
	defer c2.Close()

	if srv.ActiveCount() != 2 {
		t.Fatalf("ActiveCount = %d, want 2", srv.ActiveCount())
	}

	_, _ = c1.WriteTo([]byte("from-c1"), c1.RemoteAddr())
	_, _ = c2.WriteTo([]byte("from-c2"), c2.RemoteAddr())

	buf := make([]byte, 1600)
	got := map[string]bool{}
	for i := 0; i < 2; i++ {
		n, from, err := srv.ReadFrom(buf)
		if err != nil {
			t.Fatalf("srv.ReadFrom %d: %v", i, err)
		}
		got[string(buf[:n])] = true
		_, _ = srv.WriteTo([]byte("ack-"+string(buf[:n])), from)
	}
	if !got["from-c1"] || !got["from-c2"] {
		t.Fatalf("unexpected received map: %v", got)
	}

	n1, _, err := c1.ReadFrom(buf)
	if err != nil || string(buf[:n1]) != "ack-from-c1" {
		t.Fatalf("c1 got (%q, %v)", buf[:n1], err)
	}
	n2, _, err := c2.ReadFrom(buf)
	if err != nil || string(buf[:n2]) != "ack-from-c2" {
		t.Fatalf("c2 got (%q, %v)", buf[:n2], err)
	}
}

func TestTLSCamouflageHandshakeDataAndSNIEnforcement(t *testing.T) {
	cliLink, srvLink := rawlink.NewMockPair()
	defer cliLink.Close()
	defer srvLink.Close()
	cliEnv, srvEnv := testEnvs()

	srv, err := ListenServer(srvLink, ServerConfig{
		Env:        srvEnv,
		ListenPort: 443,
		PSK:        []byte("tls-faketcp-psk"),
		Cipher:     "aes-256-gcm",
		TLS: crypto.TLSOptions{
			Enabled:     true,
			ServerNames: []string{"www.microsoft.com"},
		},
		VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("ListenServer: %v", err)
	}
	defer srv.Close()

	// Inspect wire TCP payloads leaving the client: expect ClientHello (0x16),
	// client CCS+Finished (0x14), TLS AppData record heads (0x17), and virtual continuation segments.
	var sawClientHello, sawCCS, sawAppData atomic.Int32
	cliLink.SetOnWrite(func(raw []byte) {
		var pf packet.ParsedFrame
		if packet.ParseFrame(raw, false, &pf) == nil && len(pf.Payload) > 5 {
			switch pf.Payload[0] {
			case crypto.TLSRecordHandshake:
				sawClientHello.Add(1)
			case crypto.TLSRecordChangeCipherSpec:
				sawCCS.Add(1)
			case crypto.TLSRecordAppData:
				sawAppData.Add(1)
			}
		}
	})

	mux := NewClientMux(cliLink, true)
	defer mux.Close()

	// 1. Client with disallowed SNI times out (silently dropped by server)
	badCtx, badCancel := context.WithTimeout(context.Background(), 350*time.Millisecond)
	defer badCancel()
	if _, err := DialClientOnMux(badCtx, mux, ClientConfig{
		Env:        cliEnv,
		ServerIP:   srvEnv.LocalIP,
		ServerPort: 443,
		PSK:        []byte("tls-faketcp-psk"),
		Cipher:     "aes-256-gcm",
		TLS: crypto.TLSOptions{
			Enabled:     true,
			SNI:         "evil.example.com",
			Fingerprint: "firefox",
		},
		VerifyChecksum:   true,
		HandshakeTimeout: 350 * time.Millisecond,
	}); err == nil {
		t.Fatalf("expected DialClient with disallowed SNI to fail")
	}

	// 2. Client with allowed SNI succeeds and transfers 1350B bidirectionally inside TLS AppData records
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cli, err := DialClientOnMux(ctx, mux, ClientConfig{
		Env:        cliEnv,
		ServerIP:   srvEnv.LocalIP,
		ServerPort: 443,
		PSK:        []byte("tls-faketcp-psk"),
		Cipher:     "aes-256-gcm",
		TLS: crypto.TLSOptions{
			Enabled:     true,
			SNI:         "www.microsoft.com",
			ALPN:        []string{"h2", "http/1.1"},
			Fingerprint: "chrome",
		},
		VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("DialClientOnMux(TLS): %v", err)
	}
	defer cli.Close()

	payload := bytes.Repeat([]byte{0x7C}, 1350)
	if _, err := cli.WriteTo(payload, cli.RemoteAddr()); err != nil {
		t.Fatalf("cli.WriteTo: %v", err)
	}
	buf := make([]byte, 1600)
	n, from, err := srv.ReadFrom(buf)
	if err != nil || !bytes.Equal(buf[:n], payload) {
		t.Fatalf("srv.ReadFrom mismatch: n=%d err=%v", n, err)
	}
	reply := bytes.Repeat([]byte{0xC7}, 1350)
	if _, err := srv.WriteTo(reply, from); err != nil {
		t.Fatalf("srv.WriteTo: %v", err)
	}
	n, _, err = cli.ReadFrom(buf)
	if err != nil || !bytes.Equal(buf[:n], reply) {
		t.Fatalf("cli.ReadFrom mismatch: n=%d err=%v", n, err)
	}

	if sawClientHello.Load() == 0 || sawCCS.Load() == 0 || sawAppData.Load() == 0 {
		t.Errorf("expected ClientHello (%d), CCS+Finished (%d), and TLS AppData (%d) frames on wire",
			sawClientHello.Load(), sawCCS.Load(), sawAppData.Load())
	}
}

func TestActiveProbeREALITYFallback(t *testing.T) {
	// Start a local fallback TCP server simulating a real HTTPS/HTTP origin.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	defer ln.Close()
	const wantResp = "HTTP/1.1 200 OK\r\nContent-Length: 13\r\nConnection: close\r\n\r\nREAL-FALLBACK"
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		var req [256]byte
		_, _ = conn.Read(req[:])
		_, _ = conn.Write([]byte(wantResp))
	}()

	cliLink, srvLink := rawlink.NewMockPair()
	defer cliLink.Close()
	defer srvLink.Close()
	cliEnv, srvEnv := testEnvs()

	srv, err := ListenServer(srvLink, ServerConfig{
		Env:        srvEnv,
		ListenPort: 443,
		PSK:        []byte("real-secret-psk"),
		Cipher:     "aes-256-gcm",
		TLS: crypto.TLSOptions{
			Enabled:     true,
			ServerNames: []string{"www.microsoft.com"},
		},
		FallbackAddr:   ln.Addr().String(),
		VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("ListenServer: %v", err)
	}
	defer srv.Close()

	// Simulate an unauthenticated active prober performing TCP 3WHS + HTTP GET /.
	proberPort := uint16(54321)
	tpl := packet.NewHeaderTemplate(cliEnv.LocalMAC[:], srvEnv.LocalMAC[:], cliEnv.LocalIP, srvEnv.LocalIP, proberPort, 443)
	var synBuf [packet.MaxFrameSize]byte
	synN := tpl.BuildSYN(synBuf[:], 1000, 10)
	if err := cliLink.WritePacketData(synBuf[:synN]); err != nil {
		t.Fatalf("write SYN: %v", err)
	}

	// Read SYN-ACK
	var parsed packet.ParsedFrame
	var srvISN uint32
	for {
		raw, err := cliLink.ZeroCopyReadPacketData()
		if err != nil {
			t.Fatalf("read SYN-ACK: %v", err)
		}
		if packet.ParseFrame(raw, true, &parsed) == nil && (parsed.Flags&(packet.FlagSYN|packet.FlagACK)) == (packet.FlagSYN|packet.FlagACK) {
			srvISN = parsed.Seq
			break
		}
	}

	// Send unauthenticated HTTP GET / probe
	probeReq := []byte("GET / HTTP/1.1\r\nHost: www.microsoft.com\r\n\r\n")
	var reqBuf [packet.MaxFrameSize]byte
	copy(reqBuf[packet.FixedHeaderLen:], probeReq)
	reqN, err := tpl.BuildDataFrame(reqBuf[:], len(probeReq), 1001, srvISN+1, 11)
	if err != nil {
		t.Fatalf("BuildDataFrame: %v", err)
	}
	if err := cliLink.WritePacketData(reqBuf[:reqN]); err != nil {
		t.Fatalf("write probe: %v", err)
	}

	// Expect fallback response payload + graceful FIN|ACK from server!
	var gotBody bytes.Buffer
	gotFIN := false
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && (!gotFIN || gotBody.Len() < len(wantResp)) {
		raw, err := cliLink.ZeroCopyReadPacketData()
		if err != nil {
			break
		}
		if packet.ParseFrame(raw, true, &parsed) != nil {
			continue
		}
		if len(parsed.Payload) > 0 {
			gotBody.Write(parsed.Payload)
		}
		if (parsed.Flags & packet.FlagFIN) != 0 {
			gotFIN = true
			break
		}
	}

	if gotBody.String() != wantResp {
		t.Fatalf("fallback response mismatch: got %q want %q", gotBody.String(), wantResp)
	}
	if !gotFIN {
		t.Errorf("expected graceful FIN|ACK at end of fallback response")
	}
	if srv.ActiveCount() != 0 {
		t.Errorf("prober must not be promoted to active peer (ActiveCount=%d)", srv.ActiveCount())
	}
}

func TestActiveProbeOutOfOrderMultiSegment(t *testing.T) {
	// Verify that a multi-segment probe (>1500B PQ ClientHello style) where segment 2
	// arrives BEFORE segment 1 is reassembled in strict TCP sequence order before
	// being forwarded to the real fallback origin.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	defer ln.Close()

	fullProbe := "GET /pq-hello-" + string(bytes.Repeat([]byte("A"), 1480)) + " HTTP/1.1\r\nHost: www.microsoft.com\r\n\r\n"
	const wantResp = "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nIN-ORDER!!"
	gotReqCh := make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, len(fullProbe))
		n := 0
		for n < len(fullProbe) {
			k, err := conn.Read(buf[n:])
			if k > 0 {
				n += k
			}
			if err != nil {
				break
			}
		}
		gotReqCh <- string(buf[:n])
		_, _ = conn.Write([]byte(wantResp))
	}()

	cliLink, srvLink := rawlink.NewMockPair()
	defer cliLink.Close()
	defer srvLink.Close()
	cliEnv, srvEnv := testEnvs()

	srv, err := ListenServer(srvLink, ServerConfig{
		Env:            srvEnv,
		ListenPort:     443,
		PSK:            []byte("real-secret-psk"),
		Cipher:         "aes-256-gcm",
		TLS:            crypto.TLSOptions{Enabled: true, ServerNames: []string{"www.microsoft.com"}},
		FallbackAddr:   ln.Addr().String(),
		VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("ListenServer: %v", err)
	}
	defer srv.Close()

	tpl := packet.NewHeaderTemplate(cliEnv.LocalMAC[:], srvEnv.LocalMAC[:], cliEnv.LocalIP, srvEnv.LocalIP, 54322, 443)
	var buf [packet.MaxFrameSize]byte
	synN := tpl.BuildSYN(buf[:], 5000, 1)
	_ = cliLink.WritePacketData(buf[:synN])

	var parsed packet.ParsedFrame
	var srvISN uint32
	for {
		raw, err := cliLink.ZeroCopyReadPacketData()
		if err != nil {
			t.Fatalf("read SYN-ACK: %v", err)
		}
		if packet.ParseFrame(raw, true, &parsed) == nil && (parsed.Flags&(packet.FlagSYN|packet.FlagACK)) == (packet.FlagSYN|packet.FlagACK) {
			srvISN = parsed.Seq
			break
		}
	}

	// Split probe into seg1 (1400B) and seg2 (remaining), send seg2 FIRST (out-of-order)!
	seg1 := []byte(fullProbe[:1400])
	seg2 := []byte(fullProbe[1400:])

	copy(buf[packet.FixedHeaderLen:], seg2)
	n2, err := tpl.BuildDataFrame(buf[:], len(seg2), 5001+uint32(len(seg1)), srvISN+1, 2)
	if err != nil {
		t.Fatalf("BuildDataFrame seg2: %v", err)
	}
	_ = cliLink.WritePacketData(buf[:n2])

	time.Sleep(15 * time.Millisecond)

	copy(buf[packet.FixedHeaderLen:], seg1)
	n1, err := tpl.BuildDataFrame(buf[:], len(seg1), 5001, srvISN+1, 3)
	if err != nil {
		t.Fatalf("BuildDataFrame seg1: %v", err)
	}
	_ = cliLink.WritePacketData(buf[:n1])

	var gotBody bytes.Buffer
	gotFIN := false
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && (!gotFIN || gotBody.Len() < len(wantResp)) {
		raw, err := cliLink.ZeroCopyReadPacketData()
		if err != nil {
			break
		}
		if packet.ParseFrame(raw, true, &parsed) != nil {
			continue
		}
		if len(parsed.Payload) > 0 {
			gotBody.Write(parsed.Payload)
		}
		if (parsed.Flags & packet.FlagFIN) != 0 {
			gotFIN = true
			break
		}
	}

	if gotBody.String() != wantResp {
		t.Fatalf("out-of-order fallback resp mismatch: got %q want %q", gotBody.String(), wantResp)
	}
	if !gotFIN {
		t.Errorf("expected graceful FIN|ACK")
	}
	select {
	case req := <-gotReqCh:
		if req != fullProbe {
			t.Fatalf("reassembled probe mismatch: got len=%d want len=%d", len(req), len(fullProbe))
		}
	case <-time.After(time.Second):
		t.Fatal("fallback origin never received reassembled probe")
	}
}

func runMultiSegmentOutOfOrderAuth(t *testing.T, fp string) {
	t.Helper()
	cliLink, srvLink := rawlink.NewMockPair()
	defer cliLink.Close()
	defer srvLink.Close()
	cliEnv, srvEnv := testEnvs()
	psk := []byte(fp + "-ooo-psk")

	srv, err := ListenServer(srvLink, ServerConfig{
		Env:            srvEnv,
		ListenPort:     443,
		PSK:            psk,
		Cipher:         "aes-128-gcm",
		TLS:            crypto.TLSOptions{Enabled: true, ServerNames: []string{"www.microsoft.com"}},
		VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("ListenServer: %v", err)
	}
	defer srv.Close()

	tpl := packet.NewHeaderTemplate(cliEnv.LocalMAC[:], srvEnv.LocalMAC[:], cliEnv.LocalIP, srvEnv.LocalIP, 54399, 443)
	var buf [packet.MaxFrameSize]byte
	synN := tpl.BuildSYN(buf[:], 7000, 1)
	_ = cliLink.WritePacketData(buf[:synN])

	var parsed packet.ParsedFrame
	var srvISN uint32
	for {
		raw, err := cliLink.ZeroCopyReadPacketData()
		if err != nil {
			t.Fatalf("read SYN-ACK: %v", err)
		}
		if packet.ParseFrame(raw, true, &parsed) == nil && (parsed.Flags&(packet.FlagSYN|packet.FlagACK)) == (packet.FlagSYN|packet.FlagACK) {
			srvISN = parsed.Seq
			break
		}
	}

	cliHS, chBytes, err := crypto.NewTLSClientHandshake(psk, 7000, srvISN, crypto.TLSOptions{
		Enabled:     true,
		SNI:         "www.microsoft.com",
		ALPN:        []string{"h2", "http/1.1"},
		Fingerprint: fp,
		Cipher:      crypto.CipherAES128GCM,
	})
	if err != nil {
		t.Fatalf("NewTLSClientHandshake(%s): %v", fp, err)
	}
	if len(chBytes) <= 1360 {
		t.Fatalf("expected multi-segment %s ClientHello, got %d bytes", fp, len(chBytes))
	}

	// Send segment 2 BEFORE segment 1 (WAN reordering).
	seg1 := chBytes[:1360]
	seg2 := chBytes[1360:]
	copy(buf[packet.FixedHeaderLen:], seg2)
	n2, err := tpl.BuildDataFrame(buf[:], len(seg2), 7001+uint32(len(seg1)), srvISN+1, 2)
	if err != nil {
		t.Fatalf("BuildDataFrame seg2: %v", err)
	}
	_ = cliLink.WritePacketData(buf[:n2])

	time.Sleep(10 * time.Millisecond)

	copy(buf[packet.FixedHeaderLen:], seg1)
	n1, err := tpl.BuildDataFrame(buf[:], len(seg1), 7001, srvISN+1, 3)
	if err != nil {
		t.Fatalf("BuildDataFrame seg1: %v", err)
	}
	_ = cliLink.WritePacketData(buf[:n1])

	// Server must reassemble both segments and return a valid ServerHello flight.
	deadline := time.Now().Add(2 * time.Second)
	var cliCipher *crypto.SessionCipher
	for time.Now().Before(deadline) {
		raw, err := cliLink.ZeroCopyReadPacketData()
		if err != nil {
			t.Fatalf("read ServerHello: %v", err)
		}
		if packet.ParseFrame(raw, true, &parsed) != nil || len(parsed.Payload) == 0 {
			continue
		}
		if c, err := cliHS.Complete(parsed.Payload, crypto.CipherAES128GCM); err == nil {
			cliCipher = c
			break
		}
	}
	if cliCipher == nil {
		t.Fatalf("server failed to authenticate out-of-order multi-segment %s ClientHello", fp)
	}

	// Verify encrypted application data flows cleanly after promotion.
	want := []byte("post-" + fp + "-handshake-payload")
	nSeal, err := cliCipher.SealInto(buf[packet.FixedHeaderLen:], want)
	if err != nil {
		t.Fatalf("SealInto: %v", err)
	}
	nFrame, err := tpl.BuildDataFrame(buf[:], nSeal, 7001+uint32(len(chBytes)), srvISN+1, 4)
	if err != nil {
		t.Fatalf("BuildDataFrame data: %v", err)
	}
	_ = cliLink.WritePacketData(buf[:nFrame])

	_ = srv.SetReadDeadline(time.Now().Add(2 * time.Second))
	got := make([]byte, 256)
	gn, _, err := srv.ReadFrom(got)
	if err != nil {
		t.Fatalf("srv.ReadFrom: %v", err)
	}
	if !bytes.Equal(got[:gn], want) {
		t.Fatalf("got %q, want %q", got[:gn], want)
	}
}

func TestChrome155MultiSegmentOutOfOrderAuth(t *testing.T) {
	runMultiSegmentOutOfOrderAuth(t, "chrome")
}

func TestPQFingerprintsMultiSegmentOutOfOrderAuth(t *testing.T) {
	for _, fp := range []string{"chrome", "firefox", "safari"} {
		t.Run(fp, func(t *testing.T) {
			runMultiSegmentOutOfOrderAuth(t, fp)
		})
	}
}

func TestFakeTCPReadWriteBatch(t *testing.T) {
	cliLink, srvLink := rawlink.NewMockPair()
	defer cliLink.Close()
	defer srvLink.Close()
	cliEnv, srvEnv := testEnvs()

	srv, err := ListenServer(srvLink, ServerConfig{
		Env:            srvEnv,
		ListenPort:     443,
		PSK:            []byte("batch-secret-psk"),
		Cipher:         "aes-256-gcm",
		TLS:            crypto.TLSOptions{Enabled: true, ServerNames: []string{"www.microsoft.com"}},
		VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("ListenServer: %v", err)
	}
	defer srv.Close()

	mux := NewClientMux(cliLink, true)
	defer mux.Close()
	cli, err := DialClientOnMux(context.Background(), mux, ClientConfig{
		Env:            cliEnv,
		ServerIP:       srvEnv.LocalIP,
		ServerPort:     443,
		PSK:            []byte("batch-secret-psk"),
		Cipher:         "aes-256-gcm",
		TLS:            crypto.TLSOptions{Enabled: true, SNI: "www.microsoft.com", Fingerprint: "chrome"},
		VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("DialClientOnMux: %v", err)
	}
	defer cli.Close()

	const batchN = 20
	txMsgs := make([]ipv4.Message, batchN)
	for i := 0; i < batchN; i++ {
		if i%2 == 0 {
			txMsgs[i].Buffers = [][]byte{[]byte(fmt.Sprintf("c2s-single-%02d", i))}
		} else {
			txMsgs[i].Buffers = [][]byte{[]byte("c2s-"), []byte(fmt.Sprintf("sg-%02d", i))}
		}
	}
	if n, err := cli.WriteBatch(txMsgs, 0); err != nil || n != batchN {
		t.Fatalf("cli.WriteBatch = (%d, %v), want (%d, nil)", n, err, batchN)
	}

	rxMsgs := make([]ipv4.Message, batchN)
	for i := range rxMsgs {
		rxMsgs[i].Buffers = [][]byte{make([]byte, 1600)}
	}
	var peerAddr net.Addr
	received := 0
	_ = srv.SetReadDeadline(time.Now().Add(2 * time.Second))
	for received < batchN {
		n, err := srv.ReadBatch(rxMsgs[received:], 0)
		if err != nil {
			t.Fatalf("srv.ReadBatch: %v", err)
		}
		for i := 0; i < n; i++ {
			idx := received + i
			if peerAddr == nil {
				peerAddr = rxMsgs[idx].Addr
			}
			got := string(rxMsgs[idx].Buffers[0][:rxMsgs[idx].N])
			want := fmt.Sprintf("c2s-single-%02d", idx)
			if idx%2 == 1 {
				want = fmt.Sprintf("c2s-sg-%02d", idx)
			}
			if got != want {
				t.Fatalf("c2s[%d] = %q, want %q", idx, got, want)
			}
		}
		received += n
	}

	// Now test ServerConn.WriteBatch -> ClientConn.ReadBatch
	s2cMsgs := make([]ipv4.Message, batchN)
	for i := 0; i < batchN; i++ {
		s2cMsgs[i].Addr = peerAddr
		s2cMsgs[i].Buffers = [][]byte{[]byte(fmt.Sprintf("s2c-pkt-%02d", i))}
	}
	if n, err := srv.WriteBatch(s2cMsgs, 0); err != nil || n != batchN {
		t.Fatalf("srv.WriteBatch = (%d, %v), want (%d, nil)", n, err, batchN)
	}
	received = 0
	_ = cli.SetReadDeadline(time.Now().Add(2 * time.Second))
	for received < batchN {
		n, err := cli.ReadBatch(rxMsgs[received:], 0)
		if err != nil {
			t.Fatalf("cli.ReadBatch: %v", err)
		}
		for i := 0; i < n; i++ {
			idx := received + i
			got := string(rxMsgs[idx].Buffers[0][:rxMsgs[idx].N])
			want := fmt.Sprintf("s2c-pkt-%02d", idx)
			if got != want {
				t.Fatalf("s2c[%d] = %q, want %q", idx, got, want)
			}
		}
		received += n
	}
}

func TestIPv6ClientServerTLSAndBatch(t *testing.T) {
	cliLink, srvLink := rawlink.NewMockPair()
	defer cliLink.Close()
	defer srvLink.Close()
	cliEnv, srvEnv := testEnvsV6()

	// Listen on [::]:443 to also verify wildcard IPv6 server replies using pkt.DstIP.
	srvListenEnv := srvEnv
	srvListenEnv.LocalIP = netip.IPv6Unspecified()

	srv, err := ListenServer(srvLink, ServerConfig{
		Env:            srvListenEnv,
		ListenPort:     443,
		PSK:            []byte("ipv6-secret-psk"),
		Cipher:         "aes-256-gcm",
		TLS:            crypto.TLSOptions{Enabled: true, ServerNames: []string{"www.microsoft.com"}},
		VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("ListenServer(v6): %v", err)
	}
	defer srv.Close()

	mux := NewClientMux(cliLink, true)
	defer mux.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cli, err := DialClientOnMux(ctx, mux, ClientConfig{
		Env:            cliEnv,
		ServerIP:       srvEnv.LocalIP,
		ServerPort:     443,
		PSK:            []byte("ipv6-secret-psk"),
		Cipher:         "aes-256-gcm",
		TLS:            crypto.TLSOptions{Enabled: true, SNI: "www.microsoft.com", Fingerprint: "chrome"},
		VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("DialClientOnMux(v6): %v", err)
	}
	defer cli.Close()

	if cli.RemoteAddr().String() != "[2001:db8:2::20]:443" {
		t.Errorf("RemoteAddr = %q, want [2001:db8:2::20]:443", cli.RemoteAddr().String())
	}

	// Single-packet WriteTo/ReadFrom up to v2 MaxTLSPlaintextV6 - 1 (1410B)
	maxV2V6 := packet.MaxTLSPlaintextV6 - 1
	payload := bytes.Repeat([]byte{0x6B}, maxV2V6)
	if _, err := cli.WriteTo(payload, cli.RemoteAddr()); err != nil {
		t.Fatalf("cli.WriteTo(v6 %dB): %v", maxV2V6, err)
	}
	// Oversized IPv6 TLS v2 plaintext (1411B) must be rejected cleanly.
	if _, err := cli.WriteTo(make([]byte, maxV2V6+1), cli.RemoteAddr()); err == nil {
		t.Fatalf("expected error for oversized IPv6 TLS plaintext")
	}

	buf := make([]byte, 1600)
	_ = srv.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, from, err := srv.ReadFrom(buf)
	if err != nil {
		t.Fatalf("srv.ReadFrom(v6): %v", err)
	}
	if !bytes.Equal(buf[:n], payload) {
		t.Fatalf("srv got mismatched v6 payload len=%d", n)
	}

	// Batch round-trip over IPv6
	const batchN = 12
	s2c := make([]ipv4.Message, batchN)
	for i := 0; i < batchN; i++ {
		s2c[i].Addr = from
		s2c[i].Buffers = [][]byte{[]byte(fmt.Sprintf("v6-s2c-%02d", i))}
	}
	if sent, err := srv.WriteBatch(s2c, 0); err != nil || sent != batchN {
		t.Fatalf("srv.WriteBatch(v6) = (%d, %v)", sent, err)
	}
	rx := make([]ipv4.Message, batchN)
	for i := range rx {
		rx[i].Buffers = [][]byte{make([]byte, 1600)}
	}
	received := 0
	_ = cli.SetReadDeadline(time.Now().Add(2 * time.Second))
	for received < batchN {
		k, err := cli.ReadBatch(rx[received:], 0)
		if err != nil {
			t.Fatalf("cli.ReadBatch(v6): %v", err)
		}
		for i := 0; i < k; i++ {
			idx := received + i
			if got := string(rx[idx].Buffers[0][:rx[idx].N]); got != fmt.Sprintf("v6-s2c-%02d", idx) {
				t.Fatalf("v6 s2c[%d] = %q", idx, got)
			}
		}
		received += k
	}
}

func TestDualStackServerSimultaneousIPv4AndIPv6(t *testing.T) {
	cliLink, srvLink := rawlink.NewMockPair()
	defer cliLink.Close()
	defer srvLink.Close()
	cliEnv4, srvEnv4 := testEnvs()
	cliEnv6, srvEnv6 := testEnvsV6()

	dualEnv := rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       netip.IPv6Unspecified(),
		LocalMAC:      srvEnv4.LocalMAC,
	}
	srv, err := ListenServer(srvLink, ServerConfig{
		Env:            dualEnv,
		ListenPort:     443,
		DualStack:      true,
		PSK:            []byte("dual-stack-psk"),
		Cipher:         "aes-128-gcm",
		TLS:            crypto.TLSOptions{Enabled: true, ServerNames: []string{"www.microsoft.com"}},
		VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("ListenServer(dual): %v", err)
	}
	defer srv.Close()

	mux := NewClientMux(cliLink, true)
	defer mux.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()

	cli4, err := DialClientOnMux(ctx, mux, ClientConfig{
		Env: cliEnv4, ServerIP: srvEnv4.LocalIP, ServerPort: 443,
		PSK: []byte("dual-stack-psk"), Cipher: "aes-128-gcm",
		TLS: crypto.TLSOptions{Enabled: true, SNI: "www.microsoft.com", Fingerprint: "chrome"}, VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("DialClientOnMux(v4): %v", err)
	}
	defer cli4.Close()

	cli6, err := DialClientOnMux(ctx, mux, ClientConfig{
		Env: cliEnv6, ServerIP: srvEnv6.LocalIP, ServerPort: 443,
		PSK: []byte("dual-stack-psk"), Cipher: "aes-128-gcm",
		TLS: crypto.TLSOptions{Enabled: true, SNI: "www.microsoft.com", Fingerprint: "chrome"}, VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("DialClientOnMux(v6): %v", err)
	}
	defer cli6.Close()

	if _, err := cli4.WriteTo([]byte("hello-from-v4"), cli4.RemoteAddr()); err != nil {
		t.Fatalf("cli4.WriteTo: %v", err)
	}
	if _, err := cli6.WriteTo([]byte("hello-from-v6"), cli6.RemoteAddr()); err != nil {
		t.Fatalf("cli6.WriteTo: %v", err)
	}

	got := make(map[string]net.Addr)
	buf := make([]byte, 1600)
	_ = srv.SetReadDeadline(time.Now().Add(2 * time.Second))
	for len(got) < 2 {
		n, from, err := srv.ReadFrom(buf)
		if err != nil {
			t.Fatalf("srv.ReadFrom: %v", err)
		}
		got[string(buf[:n])] = from
	}
	if got["hello-from-v4"] == nil || got["hello-from-v6"] == nil {
		t.Fatalf("missing dual-stack messages: %+v", got)
	}
	if _, err := srv.WriteTo([]byte("reply-to-v4"), got["hello-from-v4"]); err != nil {
		t.Fatalf("srv.WriteTo(v4): %v", err)
	}
	if _, err := srv.WriteTo([]byte("reply-to-v6"), got["hello-from-v6"]); err != nil {
		t.Fatalf("srv.WriteTo(v6): %v", err)
	}
	_ = cli4.SetReadDeadline(time.Now().Add(2 * time.Second))
	n4, _, err := cli4.ReadFrom(buf)
	if err != nil || string(buf[:n4]) != "reply-to-v4" {
		t.Fatalf("cli4 got (%q, %v)", buf[:n4], err)
	}
	_ = cli6.SetReadDeadline(time.Now().Add(2 * time.Second))
	n6, _, err := cli6.ReadFrom(buf)
	if err != nil || string(buf[:n6]) != "reply-to-v6" {
		t.Fatalf("cli6 got (%q, %v)", buf[:n6], err)
	}
}

func TestFakeTCPTLSCipherAutoNegotiation(t *testing.T) {
	cliLink, srvLink := rawlink.NewMockPair()
	defer cliLink.Close()
	defer srvLink.Close()
	cliEnv, srvEnv := testEnvs()

	srv, err := ListenServer(srvLink, ServerConfig{
		Env:            srvEnv,
		ListenPort:     443,
		PSK:            []byte("cipher-auto-psk"),
		Cipher:         "aes-128-gcm",
		TLS:            crypto.TLSOptions{Enabled: true, ServerNames: []string{"www.microsoft.com"}},
		VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("ListenServer: %v", err)
	}
	defer srv.Close()

	mux := NewClientMux(cliLink, true)
	defer mux.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	var hookLocal, hookNeg string
	// Reproduce the exact mismatch scenario: client configured aes-256-gcm, server aes-128-gcm.
	cli, err := DialClientOnMux(ctx, mux, ClientConfig{
		Env:            cliEnv,
		ServerIP:       srvEnv.LocalIP,
		ServerPort:     443,
		PSK:            []byte("cipher-auto-psk"),
		Cipher:         "aes-256-gcm",
		TLS:            crypto.TLSOptions{Enabled: true, SNI: "www.microsoft.com", Fingerprint: "chrome"},
		VerifyChecksum: true,
		Hooks: Hooks{
			OnCipher: func(local, negotiated string) {
				hookLocal = local
				hookNeg = negotiated
			},
		},
	})
	if err != nil {
		t.Fatalf("DialClientOnMux: %v", err)
	}
	defer cli.Close()

	if cli.NegotiatedCipher() != "aes-128-gcm" {
		t.Fatalf("NegotiatedCipher = %q, want aes-128-gcm", cli.NegotiatedCipher())
	}
	if hookLocal != "aes-256-gcm" || hookNeg != "aes-128-gcm" {
		t.Fatalf("OnCipher = (%q, %q), want (aes-256-gcm, aes-128-gcm)", hookLocal, hookNeg)
	}

	msg := []byte("auto-negotiated-ok")
	if _, err := cli.WriteTo(msg, cli.RemoteAddr()); err != nil {
		t.Fatalf("cli.WriteTo: %v", err)
	}
	buf := make([]byte, 1600)
	_ = srv.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, from, err := srv.ReadFrom(buf)
	if err != nil || !bytes.Equal(buf[:n], msg) {
		t.Fatalf("srv.ReadFrom = (%q, %v), want %q", buf[:n], err, msg)
	}
	if _, err := srv.WriteTo([]byte("pong"), from); err != nil {
		t.Fatalf("srv.WriteTo: %v", err)
	}
	_ = cli.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err = cli.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "pong" {
		t.Fatalf("cli.ReadFrom = (%q, %v), want pong", buf[:n], err)
	}
}

func TestAuthenticatedCloseNoticeAndSpoofedFINIgnored(t *testing.T) {
	cliLink, srvLink := rawlink.NewMockPair()
	defer cliLink.Close()
	defer srvLink.Close()
	cliEnv, srvEnv := testEnvs()
	psk := []byte("auth-close-psk")

	closedCh := make(chan net.Addr, 4)
	srv, err := ListenServer(srvLink, ServerConfig{
		Env:            srvEnv,
		ListenPort:     443,
		PSK:            psk,
		Cipher:         "aes-128-gcm",
		TLS:            crypto.TLSOptions{Enabled: true, ServerNames: []string{"www.microsoft.com"}},
		VerifyChecksum: true,
		SessionTimeout: 30 * time.Second,
	})
	if err != nil {
		t.Fatalf("ListenServer: %v", err)
	}
	defer srv.Close()
	srv.SetPeerCloseHandler(func(addr net.Addr) {
		closedCh <- addr
	})

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cli, err := DialClient(ctx, cliLink, ClientConfig{
		Env:            cliEnv,
		ServerIP:       srvEnv.LocalIP,
		ServerPort:     443,
		PSK:            psk,
		Cipher:         "aes-128-gcm",
		TLS:            crypto.TLSOptions{Enabled: true, SNI: "www.microsoft.com", Fingerprint: "chrome"},
		VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("DialClient: %v", err)
	}

	// Verify data path establishes the active peer.
	if _, err := cli.WriteTo([]byte("hello"), cli.RemoteAddr()); err != nil {
		t.Fatalf("WriteTo: %v", err)
	}
	buf := make([]byte, 1600)
	_ = srv.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, _, err := srv.ReadFrom(buf); err != nil {
		t.Fatalf("ReadFrom: %v", err)
	}
	if srv.ActiveCount() != 1 {
		t.Fatalf("ActiveCount = %d, want 1", srv.ActiveCount())
	}

	// Capture server TX frames so we can assert:
	//  - unauthenticated FIN emits zero reply
	//  - non-clientAuthSeq 0x16 injection emits zero cachedServerAuth resend
	//  - authenticated KFIN emits a standard FIN|ACK reply
	var srvTxMu sync.Mutex
	var srvTxFlags []uint8
	var srvTxDataAfterPromo int
	var trackResend bool
	srvLink.SetOnWrite(func(raw []byte) {
		var pf packet.ParsedFrame
		if packet.ParseFrame(raw, false, &pf) == nil {
			srvTxMu.Lock()
			srvTxFlags = append(srvTxFlags, pf.Flags)
			if trackResend && len(pf.Payload) > 0 {
				srvTxDataAfterPromo++
			}
			srvTxMu.Unlock()
		}
	})

	// Unauthenticated plain TCP FIN|ACK must be ignored (no spoofed teardown, no reply).
	cli.sendFIN()
	time.Sleep(80 * time.Millisecond)
	if srv.ActiveCount() != 1 {
		t.Fatalf("unauthenticated FIN must not evict active peer, got ActiveCount=%d", srv.ActiveCount())
	}
	select {
	case addr := <-closedCh:
		t.Fatalf("unexpected OnPeerClose after unauthenticated FIN: %v", addr)
	default:
	}

	// Inject a spoofed 0x16 TLS Handshake frame at a wrong seq (not clientAuthSeq);
	// server must NOT resend cachedServerAuth.
	srvTxMu.Lock()
	trackResend = true
	srvTxMu.Unlock()
	cliTpl := packet.NewHeaderTemplate(cliEnv.LocalMAC[:], srvEnv.LocalMAC[:], cliEnv.LocalIP, srvEnv.LocalIP, cli.localPort, 443)
	var spoofBuf [packet.MaxFrameSize]byte
	spoofPayload := []byte{crypto.TLSRecordHandshake, 0x03, 0x01, 0x00, 0x05, 0x01, 0x00, 0x00, 0x01, 0x00}
	copy(spoofBuf[packet.FixedHeaderLen:], spoofPayload)
	spoofN, err := cliTpl.BuildDataFrame(spoofBuf[:], len(spoofPayload), cli.isnC+9999, cli.rcvNxtAtomic.Load(), 7)
	if err != nil {
		t.Fatalf("BuildDataFrame spoof: %v", err)
	}
	_ = cliLink.WritePacketData(spoofBuf[:spoofN])
	time.Sleep(60 * time.Millisecond)
	srvTxMu.Lock()
	resends := srvTxDataAfterPromo
	txBeforeClose := len(srvTxFlags)
	trackResend = false
	srvTxMu.Unlock()
	if resends != 0 {
		t.Fatalf("spoofed 0x16 at wrong seq triggered %d server data frame(s), want 0", resends)
	}

	// Authenticated ClientConn.Close() must immediately remove the peer, emit FIN|ACK, and invoke the handler.
	_ = cli.Close()
	select {
	case addr := <-closedCh:
		if addr.String() != cli.LocalAddr().String() {
			t.Fatalf("OnPeerClose addr = %s, want %s", addr, cli.LocalAddr())
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for authenticated close notice")
	}
	if srv.ActiveCount() != 0 {
		t.Fatalf("ActiveCount after authenticated close = %d, want 0", srv.ActiveCount())
	}
	srvTxMu.Lock()
	gotFINACK := false
	for _, f := range srvTxFlags[txBeforeClose:] {
		if f == (packet.FlagFIN | packet.FlagACK) {
			gotFINACK = true
			break
		}
	}
	srvTxMu.Unlock()
	if !gotFINACK {
		t.Fatal("expected server to reply with FIN|ACK after authenticated KFIN")
	}
}

func TestServerMultiPortSimultaneous(t *testing.T) {
	cliLink, srvLink := rawlink.NewMockPair()
	defer cliLink.Close()
	defer srvLink.Close()

	srvEnv := rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       netip.MustParseAddr("203.0.113.10"),
		LocalMAC:      [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
	}
	cliEnv := rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       netip.MustParseAddr("192.0.2.20"),
		LocalMAC:      [6]byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x55},
		GatewayMAC:    [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
	}

	srv, err := ListenServer(srvLink, ServerConfig{
		Env:            srvEnv,
		ListenPorts:    []uint16{443, 8443},
		PSK:            []byte("multiport-psk"),
		Cipher:         "aes-128-gcm",
		VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("ListenServer multi-port: %v", err)
	}
	defer srv.Close()

	// Echo server replying back to the exact PeerAddr (preserving LocalPort).
	go func() {
		buf := make([]byte, 1600)
		for {
			n, addr, err := srv.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = srv.WriteTo(append([]byte("echo:"), buf[:n]...), addr)
		}
	}()

	mux := NewClientMux(cliLink, true)
	defer mux.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	c1, err := DialClientOnMux(ctx, mux, ClientConfig{
		Env: cliEnv, ServerIP: srvEnv.LocalIP, ServerPort: 443,
		PSK: []byte("multiport-psk"), Cipher: "aes-128-gcm", VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("DialClient 443: %v", err)
	}
	defer c1.Close()

	c2, err := DialClientOnMux(ctx, mux, ClientConfig{
		Env: cliEnv, ServerIP: srvEnv.LocalIP, ServerPort: 8443,
		PSK: []byte("multiport-psk"), Cipher: "aes-128-gcm", VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("DialClient 8443: %v", err)
	}
	defer c2.Close()

	if srv.ActiveCount() != 2 {
		t.Fatalf("ActiveCount = %d, want 2", srv.ActiveCount())
	}

	buf := make([]byte, 1600)
	for _, tc := range []struct {
		conn *ClientConn
		msg  string
	}{
		{c1, "via-443"},
		{c2, "via-8443"},
	} {
		if _, err := tc.conn.WriteTo([]byte(tc.msg), tc.conn.RemoteAddr()); err != nil {
			t.Fatalf("WriteTo %s: %v", tc.msg, err)
		}
		_ = tc.conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, _, err := tc.conn.ReadFrom(buf)
		if err != nil || string(buf[:n]) != "echo:"+tc.msg {
			t.Fatalf("ReadFrom %s got (%q, %v)", tc.msg, buf[:n], err)
		}
	}

	// Unlisted port 9999 must fail handshake.
	badCtx, badCancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer badCancel()
	if c3, err := DialClientOnMux(badCtx, mux, ClientConfig{
		Env: cliEnv, ServerIP: srvEnv.LocalIP, ServerPort: 9999,
		PSK: []byte("multiport-psk"), Cipher: "aes-128-gcm", VerifyChecksum: true,
		HandshakeTimeout: 350 * time.Millisecond,
	}); err == nil {
		_ = c3.Close()
		t.Fatalf("expected handshake timeout on unlisted port 9999")
	}

	// Same client ephemeral port hitting two different server ports must stay isolated via LocalPort.
	k443 := srv.peerKey(cliEnv.LocalIP, 55000, 443)
	k8443 := srv.peerKey(cliEnv.LocalIP, 55000, 8443)
	if k443 == k8443 {
		t.Fatalf("multi-port PeerKey collided for same client port: %+v", k443)
	}
	a443 := srv.peerAddr(cliEnv.LocalIP, 55000, 443)
	a8443 := srv.peerAddr(cliEnv.LocalIP, 55000, 8443)
	if a443.String() == a8443.String() {
		t.Fatalf("multi-port PeerAddr.String() collided: %q", a443.String())
	}
}

func TestDualModeServerAutoDetectAndGROSplit(t *testing.T) {
	cliLink, srvLink := rawlink.NewMockPair()
	defer cliLink.Close()
	defer srvLink.Close()
	cliEnv, srvEnv := testEnvs()
	psk := []byte("dual-mode-gro-psk")

	var authDrops atomic.Int64
	srv, err := ListenServer(srvLink, ServerConfig{
		Env:            srvEnv,
		ListenPort:     443,
		PSK:            psk,
		Cipher:         "auto",
		TLS:            crypto.TLSOptions{Enabled: false, ServerNames: []string{"www.microsoft.com"}},
		VerifyChecksum: true,
		Hooks:          Hooks{OnAuthDrop: func() { authDrops.Add(1) }},
	})
	if err != nil {
		t.Fatalf("ListenServer: %v", err)
	}
	defer srv.Close()

	mux := NewClientMux(cliLink, true)
	defer mux.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	// 1. Both TLS 1.3 client AND Native client connect concurrently to the SAME ServerConn.
	cliTLS, err := DialClientOnMux(ctx, mux, ClientConfig{
		Env: cliEnv, ServerIP: srvEnv.LocalIP, ServerPort: 443,
		PSK: psk, Cipher: "auto",
		TLS:            crypto.TLSOptions{Enabled: true, SNI: "www.microsoft.com", Fingerprint: "chrome"},
		VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("TLS client failed against dual-mode server: %v", err)
	}
	defer cliTLS.Close()

	cliNative, err := DialClientOnMux(ctx, mux, ClientConfig{
		Env: cliEnv, ServerIP: srvEnv.LocalIP, ServerPort: 443,
		PSK: psk, Cipher: "aes-256-gcm",
		TLS:            crypto.TLSOptions{Enabled: false},
		VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("Native client failed against dual-mode server: %v", err)
	}
	defer cliNative.Close()

	// Echo loop
	go func() {
		buf := make([]byte, 1600)
		for {
			n, addr, err := srv.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = srv.WriteTo(buf[:n], addr)
		}
	}()

	// Verify normal bidirectional traffic on both modes.
	rxBuf := make([]byte, 1600)
	for _, tc := range []struct {
		c   *ClientConn
		msg string
	}{
		{cliTLS, "hello-tls"},
		{cliNative, "hello-native"},
	} {
		if _, err := tc.c.WriteTo([]byte(tc.msg), tc.c.RemoteAddr()); err != nil {
			t.Fatalf("WriteTo %s: %v", tc.msg, err)
		}
		_ = tc.c.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, _, err := tc.c.ReadFrom(rxBuf)
		if err != nil || string(rxBuf[:n]) != tc.msg {
			t.Fatalf("echo %s got (%q, %v)", tc.msg, rxBuf[:n], err)
		}
	}

	// 2. Simulate NIC GRO coalescing 10 encrypted full-MTU segments (>13 KiB single Ethernet frame)
	//    on the TLS client and inject directly into ServerConn.
	key := cliTLS.LocalAddr().(*PeerAddr).Key()
	srv.mu.RLock()
	peer := srv.active[key]
	srv.mu.RUnlock()
	if peer == nil {
		t.Fatalf("missing active TLS peer")
	}

	const numSegs = 10
	const plainSz = 1320
	plains := make([][]byte, numSegs)
	wires := make([][]byte, numSegs)
	outLens := make([]int, numSegs)
	for i := 0; i < numSegs; i++ {
		p := make([]byte, plainSz)
		for j := range p {
			p[j] = byte((i*37 + j) & 0xFF)
		}
		plains[i] = p
		wires[i] = make([]byte, 1600)
	}
	cliCipher := cliTLS.cipherAtomic.Load()
	if _, err := cliCipher.SealBatchInto(wires, plains, outLens); err != nil {
		t.Fatalf("SealBatchInto GRO test: %v", err)
	}
	var coalesced []byte
	for i := 0; i < numSegs; i++ {
		coalesced = append(coalesced, wires[i][:outLens[i]]...)
	}
	if len(coalesced) <= packet.MaxTCPPayload {
		t.Fatalf("expected coalesced GRO frame > %d, got %d", packet.MaxTCPPayload, len(coalesced))
	}
	pkt := &packet.ParsedFrame{
		SrcIP:   cliEnv.LocalIP,
		DstIP:   srvEnv.LocalIP,
		SrcPort: cliTLS.LocalAddr().(*PeerAddr).Port,
		DstPort: 443,
		Seq:     peer.rcvNxtAtomic.Load(),
		Flags:   packet.FlagPSH | packet.FlagACK,
		Payload: coalesced,
	}
	srv.handleDataPeer(key, peer, pkt, time.Now().UnixNano())

	for i := 0; i < numSegs; i++ {
		_ = cliTLS.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, _, err := cliTLS.ReadFrom(rxBuf)
		if err != nil {
			t.Fatalf("GRO echo %d failed: %v (authDrops=%d)", i, err, authDrops.Load())
		}
		if !bytes.Equal(rxBuf[:n], plains[i]) {
			t.Fatalf("GRO echo %d payload mismatch (got len=%d want len=%d)", i, n, plainSz)
		}
	}
	if authDrops.Load() != 0 {
		t.Fatalf("expected 0 authDrops after GRO de-coalescing, got %d", authDrops.Load())
	}
}
