package faketcp

import (
	"bytes"
	"context"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"kcp-over-tcp/internal/crypto"
	"kcp-over-tcp/internal/packet"
	"kcp-over-tcp/internal/rawlink"
)

func TestV2LowMSSPQServerHelloReassemblyAndCloseNotify(t *testing.T) {
	cliLinkRaw, srvLinkRaw := rawlink.NewMockPair()
	defer cliLinkRaw.Close()
	defer srvLinkRaw.Close()
	cliLink := &mssClampLink{RawLink: cliLinkRaw, clampMSS: 1200}
	srvLink := &mssClampLink{RawLink: srvLinkRaw, clampMSS: 1200}
	cliEnv, srvEnv := testEnvs()

	var authDrops atomic.Int32
	var srvFIN atomic.Bool
	srvLinkRaw.SetOnWrite(func(raw []byte) {
		var pf packet.ParsedFrame
		if packet.ParseFrame(raw, false, &pf) == nil && (pf.Flags&packet.FlagFIN) != 0 {
			srvFIN.Store(true)
		}
	})

	var cliCloseLen atomic.Int32
	cliLinkRaw.SetOnWrite(func(raw []byte) {
		var pf packet.ParsedFrame
		if packet.ParseFrame(raw, false, &pf) == nil && len(pf.Payload) == crypto.V2CloseNotifyLen {
			cliCloseLen.Store(int32(len(pf.Payload)))
		}
	})

	srv, err := ListenServer(srvLink, ServerConfig{
		Env: srvEnv, ListenPort: 443, PSK: []byte("v2-low-mss-psk"), Cipher: "auto",
		TLS:            crypto.TLSOptions{Enabled: true, ServerNames: []string{"www.microsoft.com"}},
		VerifyChecksum: true,
		Hooks:          Hooks{OnAuthDrop: func() { authDrops.Add(1) }},
	})
	if err != nil {
		t.Fatalf("ListenServer: %v", err)
	}
	defer srv.Close()

	closedCh := make(chan struct{}, 1)
	srv.SetPeerCloseHandler(func(_ net.Addr) {
		select {
		case closedCh <- struct{}{}:
		default:
		}
	})

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	cli, err := DialClient(ctx, cliLink, ClientConfig{
		Env: cliEnv, ServerIP: srvEnv.LocalIP, ServerPort: 443, PSK: []byte("v2-low-mss-psk"), Cipher: "auto",
		TLS:            crypto.TLSOptions{Enabled: true, SNI: "www.microsoft.com", Fingerprint: "chrome"},
		VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("DialClient v2 low-MSS failed: %v", err)
	}
	if cli.ProtocolVersion() != 2 || !cli.UsedPQ() {
		t.Fatalf("client protoVer=%d usedPQ=%v, want 2, true", cli.ProtocolVersion(), cli.UsedPQ())
	}
	if srv.PeerProtocolVersion(cli.LocalAddr()) != 2 {
		t.Fatalf("server PeerProtocolVersion = %d, want 2", srv.PeerProtocolVersion(cli.LocalAddr()))
	}

	// Bidirectional data transfer + keepalive Ping/Pong check.
	msg := bytes.Repeat([]byte("V"), 512)
	if _, err := cli.WriteTo(msg, cli.RemoteAddr()); err != nil {
		t.Fatalf("cli.WriteTo: %v", err)
	}
	buf := make([]byte, 1600)
	_ = srv.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, from, err := srv.ReadFrom(buf)
	if err != nil || !bytes.Equal(buf[:n], msg) {
		t.Fatalf("srv.ReadFrom: n=%d err=%v", n, err)
	}
	if _, err := srv.WriteTo(msg, from); err != nil {
		t.Fatalf("srv.WriteTo: %v", err)
	}
	_ = cli.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err = cli.ReadFrom(buf)
	if err != nil || !bytes.Equal(buf[:n], msg) {
		t.Fatalf("cli.ReadFrom: n=%d err=%v", n, err)
	}

	// Keepalive Ping must be answered with Pong without dropping or polluting rxCh.
	cli.sendV2Keepalive(false)
	time.Sleep(100 * time.Millisecond)
	if authDrops.Load() != 0 {
		t.Fatalf("authDrops after v2 keepalive = %d, want 0", authDrops.Load())
	}

	// Tampered 24B close_notify must be ignored.
	peer := srv.activePeerByAddr(cli.LocalAddr())
	if peer == nil {
		t.Fatal("missing active peer")
	}
	var badCN [crypto.V2CloseNotifyLen]byte
	badCN[0], badCN[1], badCN[2], badCN[3], badCN[4] = crypto.TLSRecordAppData, 0x03, 0x03, 0x00, 0x13
	badPkt := &packet.ParsedFrame{
		SrcIP:   cliEnv.LocalIP,
		DstIP:   srvEnv.LocalIP,
		SrcPort: cli.LocalAddr().(*PeerAddr).Port,
		DstPort: 443,
		Seq:     peer.rcvNxtAtomic.Load(),
		Flags:   packet.FlagPSH | packet.FlagACK,
		Payload: badCN[:],
	}
	srv.handleDataPeer(peer.key, peer, badPkt, time.Now().UnixNano())
	if srv.ActiveCount() != 1 {
		t.Fatalf("tampered 24B close_notify evicted active peer")
	}

	// Genuine Close() sends 24B close_notify; server deletes peer and sends FIN|ACK.
	_ = cli.Close()
	select {
	case <-closedCh:
	case <-time.After(2 * time.Second):
		t.Fatal("server did not evict peer after genuine v2 close_notify")
	}
	if cliCloseLen.Load() != crypto.V2CloseNotifyLen {
		t.Fatalf("client close_notify len = %d, want %d", cliCloseLen.Load(), crypto.V2CloseNotifyLen)
	}
	if !srvFIN.Load() {
		t.Fatal("server did not reply FIN|ACK after v2 close_notify")
	}
}

func TestV2LowMSSKeepaliveConcurrentlySafe(t *testing.T) {
	cliLink, srvLink := rawlink.NewMockPair()
	defer cliLink.Close()
	defer srvLink.Close()
	cliEnv, srvEnv := testEnvs()

	srv, err := ListenServer(srvLink, ServerConfig{
		Env: srvEnv, ListenPort: 443, PSK: []byte("v2-ka-psk"), Cipher: "auto",
		TLS:            crypto.TLSOptions{Enabled: true, ServerNames: []string{"www.microsoft.com"}},
		VerifyChecksum: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cli, err := DialClient(ctx, cliLink, ClientConfig{
		Env: cliEnv, ServerIP: srvEnv.LocalIP, ServerPort: 443, PSK: []byte("v2-ka-psk"), Cipher: "auto",
		TLS:            crypto.TLSOptions{Enabled: true, SNI: "www.microsoft.com", Fingerprint: "safari"},
		VerifyChecksum: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cli.sendV2Keepalive(false)
		}()
	}
	wg.Wait()
	time.Sleep(80 * time.Millisecond)
	if cli.ProtocolVersion() != 2 {
		t.Fatalf("protoVer = %d, want 2", cli.ProtocolVersion())
	}
}

func TestV2ServerHelloOutOfOrderAndCorruptedRetry(t *testing.T) {
	psk := []byte("v2-sh-ooo-psk")
	opts := crypto.TLSOptions{
		Enabled:     true,
		SNI:         "www.example.com",
		ServerNames: []string{"www.example.com"},
		Fingerprint: "chrome",
	}
	const isnC, isnS = uint32(10000), uint32(20000)
	tlsHS, chBytes, err := crypto.NewTLSClientHandshake(psk, isnC, isnS, opts)
	if err != nil {
		t.Fatal(err)
	}
	shFlight, _, err := crypto.ServerHandleTLSClientHello(psk, isnC, isnS, chBytes, crypto.CipherAuto, opts)
	if err != nil {
		t.Fatal(err)
	}
	shRecLen := 5 + int(shFlight[3])<<8 + int(shFlight[4])
	if shRecLen <= 600 {
		t.Fatalf("expected PQ ServerHello > 600B, got %d", shRecLen)
	}
	seg1 := shFlight[:600]
	seg2 := shFlight[600:shRecLen]

	cli := &ClientConn{
		isnC: isnC,
		isnS: isnS,
	}

	// 1. Out-of-order: seg2 arrives before seg1 -> buffered with ACK=isnS+1.
	full, _, needACK, ackNum := cli.ingestServerHelloLocked(isnS+1+uint32(len(seg1)), seg2)
	if full != nil || !needACK || ackNum != isnS+1 {
		t.Fatalf("seg2 first: full=%v needACK=%v ack=%d, want nil/true/%d", len(full), needACK, ackNum, isnS+1)
	}
	// seg1 arrives -> drains seg2 immediately and returns complete ServerHello.
	full, endSeq, needACK, _ := cli.ingestServerHelloLocked(isnS+1, seg1)
	if !bytes.Equal(full, shFlight[:shRecLen]) || endSeq != isnS+1+uint32(shRecLen) || needACK {
		t.Fatalf("seg1 drain failed: len=%d want=%d endSeq=%d needACK=%v", len(full), shRecLen, endSeq, needACK)
	}
	if _, err := tlsHS.Complete(full, crypto.CipherAuto); err != nil {
		t.Fatalf("Complete on OOO PQ ServerHello failed: %v", err)
	}

	// 2. Corrupted first attempt followed by reset and clean retry.
	badSeg2 := append([]byte(nil), seg2...)
	badSeg2[len(badSeg2)-10] ^= 0xFF
	cli.resetServerHelloReasmLocked()
	_, _, _, _ = cli.ingestServerHelloLocked(isnS+1, seg1)
	fullBad, _, _, _ := cli.ingestServerHelloLocked(isnS+1+uint32(len(seg1)), badSeg2)
	if _, err := tlsHS.Complete(fullBad, crypto.CipherAuto); err == nil {
		t.Fatal("expected Complete to fail on corrupted ServerHello")
	}
	cli.resetServerHelloReasmLocked()
	_, _, _, _ = cli.ingestServerHelloLocked(isnS+1, seg1)
	fullGood, _, _, _ := cli.ingestServerHelloLocked(isnS+1+uint32(len(seg1)), seg2)
	if !bytes.Equal(fullGood, shFlight[:shRecLen]) {
		t.Fatal("retry after reset failed to reassemble clean ServerHello")
	}
	if _, err := tlsHS.Complete(fullGood, crypto.CipherAuto); err != nil {
		t.Fatalf("Complete after reset retry failed: %v", err)
	}
}
