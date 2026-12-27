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
	if !cli.UsedPQ() {
		t.Fatalf("client usedPQ=%v, want true", cli.UsedPQ())
	}
	if !srv.PeerIsTLSMode(cli.LocalAddr()) {
		t.Fatalf("server PeerIsTLSMode = false, want true")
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

	// Encrypted v1 KFIN sentinel sent over a TLS session must NOT evict the active peer.
	var kfinBuf [packet.MaxFrameSize]byte
	kfinLen, err := cli.cipher.SealInto(kfinBuf[:], closeNoticePayload)
	if err != nil {
		t.Fatalf("SealInto KFIN: %v", err)
	}
	kfinPkt := &packet.ParsedFrame{
		SrcIP:   cliEnv.LocalIP,
		DstIP:   srvEnv.LocalIP,
		SrcPort: cli.LocalAddr().(*PeerAddr).Port,
		DstPort: 443,
		Seq:     peer.rcvNxtAtomic.Load(),
		Flags:   packet.FlagPSH | packet.FlagACK,
		Payload: kfinBuf[:kfinLen],
	}
	srv.handleDataPeer(peer.key, peer, kfinPkt, time.Now().UnixNano())
	time.Sleep(50 * time.Millisecond)
	if srv.ActiveCount() != 1 {
		t.Fatalf("legacy KFIN over TLS session evicted active peer")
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
	if !cli.IsTLSMode() {
		t.Fatalf("IsTLSMode = false, want true")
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
	if _, err := tlsHS.Complete(full); err != nil {
		t.Fatalf("Complete on OOO PQ ServerHello failed: %v", err)
	}

	// 2. Corrupted first attempt followed by reset and clean retry.
	badSeg2 := append([]byte(nil), seg2...)
	badSeg2[len(badSeg2)-10] ^= 0xFF
	cli.resetServerHelloReasmLocked()
	_, _, _, _ = cli.ingestServerHelloLocked(isnS+1, seg1)
	fullBad, _, _, _ := cli.ingestServerHelloLocked(isnS+1+uint32(len(seg1)), badSeg2)
	if _, err := tlsHS.Complete(fullBad); err == nil {
		t.Fatal("expected Complete to fail on corrupted ServerHello")
	}
	cli.resetServerHelloReasmLocked()
	_, _, _, _ = cli.ingestServerHelloLocked(isnS+1, seg1)
	fullGood, _, _, _ := cli.ingestServerHelloLocked(isnS+1+uint32(len(seg1)), seg2)
	if !bytes.Equal(fullGood, shFlight[:shRecLen]) {
		t.Fatal("retry after reset failed to reassemble clean ServerHello")
	}
	if _, err := tlsHS.Complete(fullGood); err != nil {
		t.Fatalf("Complete after reset retry failed: %v", err)
	}
}

func TestV2SharePortLowKernelMSSAndCachedServerHelloRetry(t *testing.T) {
	cliLink, srvLink := rawlink.NewMockPair()
	defer cliLink.Close()
	defer srvLink.Close()
	cliEnv, srvEnv := testEnvs()
	psk := []byte("v2-share-low-mss-psk")

	var mu sync.Mutex
	var verdicts []struct {
		id, verdict, mark uint32
	}
	txCh := make(chan []byte, 32)
	srvLink.SetOnWrite(func(raw []byte) {
		txCh <- append([]byte(nil), raw...)
	})
	srv, err := ListenServer(srvLink, ServerConfig{
		Env:            srvEnv,
		ListenPort:     443,
		SharePort:      true,
		PSK:            psk,
		Cipher:         "auto",
		TLS:            crypto.TLSOptions{Enabled: true, ServerNames: []string{"www.example.com"}},
		VerifyChecksum: true,
		PendingTimeout: 5 * time.Second,
		ShareVerdict: func(id, verdict, mark uint32) {
			mu.Lock()
			verdicts = append(verdicts, struct{ id, verdict, mark uint32 }{id, verdict, mark})
			mu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("ListenServer: %v", err)
	}
	defer srv.Close()

	// Client SYN advertises MSS=1452; kernel SYN-ACK advertises MSS=1410 (e.g. ens7 MTU=1450).
	const cliPort, isnC, isnS = uint16(54321), uint32(10000), uint32(20000)
	cliTpl := packet.NewHeaderTemplate(cliEnv.LocalMAC[:], srvEnv.LocalMAC[:], cliEnv.LocalIP, srvEnv.LocalIP, cliPort, 443)
	srvTpl := packet.NewHeaderTemplate(srvEnv.LocalMAC[:], cliEnv.LocalMAC[:], srvEnv.LocalIP, cliEnv.LocalIP, 443, cliPort)
	var buf [packet.MaxFrameSize]byte
	cliSYNOpts := []byte{0x02, 0x04, 0x05, 0xAC, 0x01, 0x03, 0x03, 0x08, 0x01, 0x01, 0x04, 0x02} // MSS=1452, WS=8
	srvSYNOpts := []byte{0x02, 0x04, 0x05, 0x82, 0x01, 0x01, 0x04, 0x02, 0x01, 0x03, 0x03, 0x09} // MSS=1410, WS=9
	nSYN := cliTpl.BuildSYNWithOpts(buf[:], isnC, 64240, cliSYNOpts, 1)
	_ = cliLink.WritePacketData(buf[:nSYN])
	time.Sleep(15 * time.Millisecond)

	// Inject kernel-emitted SYN-ACK into server rawlink.
	var kbuf [packet.MaxFrameSize]byte
	nSA := srvTpl.BuildSYNACKWithOpts(kbuf[:], isnS, isnC+1, 32430, srvSYNOpts, 0)
	var parsedSA packet.ParsedFrame
	if err := packet.ParseFrame(kbuf[:nSA], true, &parsedSA); err != nil {
		t.Fatal(err)
	}
	srv.recordKernelSYNACK(&parsedSA)

	// Build v2 PQ ClientHello and feed through HandleSharePacket (seg2 out-of-order first).
	cliHS, chBytes, err := crypto.NewTLSClientHandshake(psk, isnC, isnS, crypto.TLSOptions{
		Enabled: true, SNI: "www.example.com", Fingerprint: "chrome", Cipher: crypto.CipherAuto,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(chBytes) <= 1410 {
		t.Fatalf("expected ClientHello > 1410B, got %d", len(chBytes))
	}
	seg1 := chBytes[:1410]
	seg2 := chBytes[1410:]
	copy(buf[packet.FixedHeaderLenV4:], seg2)
	n2, err := cliTpl.BuildDataFrameWithOpts(buf[:], len(seg2), isnC+1+1410, isnS+1, packet.FlagPSH|packet.FlagACK, 32768, 2)
	if err != nil {
		t.Fatal(err)
	}
	srv.HandleSharePacket(101, buf[packet.EthHeaderLen:n2])
	copy(buf[packet.FixedHeaderLenV4:], seg1)
	n1, err := cliTpl.BuildDataFrameWithOpts(buf[:], len(seg1), isnC+1, isnS+1, packet.FlagACK, 32768, 3)
	if err != nil {
		t.Fatal(err)
	}
	srv.HandleSharePacket(102, buf[packet.EthHeaderLen:n1])

	// Drain initial ServerHello flight and verify every segment <= kernel MSS (1410).
	var shInit []byte
	dl := time.After(time.Second)
	for {
		var raw []byte
		select {
		case raw = <-txCh:
		case <-dl:
			t.Fatal("timed out waiting for initial ServerHello flight")
		}
		var pf packet.ParsedFrame
		if packet.ParseFrame(raw, true, &pf) != nil || len(pf.Payload) == 0 {
			continue
		}
		if len(pf.Payload) > 1410 {
			t.Fatalf("share_port ServerHello segment len=%d exceeds kernel MSS 1410", len(pf.Payload))
		}
		shInit = append(shInit, pf.Payload...)
		if pf.Flags&packet.FlagPSH != 0 {
			break
		}
	}
	if len(shInit) == 0 {
		t.Fatal("expected initial ServerHello flight")
	}

	// Simulate immediate rawlink/NFQUEUE race duplicate: MUST be suppressed (no double ServerHello).
	var retryPkt packet.ParsedFrame
	retryPkt.SrcIP = cliEnv.LocalIP
	retryPkt.DstIP = srvEnv.LocalIP
	retryPkt.SrcPort = cliPort
	retryPkt.DstPort = 443
	retryPkt.Seq = isnC + 1
	retryPkt.Ack = isnS + 1
	retryPkt.Flags = packet.FlagACK
	retryPkt.Payload = seg1[:1200]
	srv.handleFrame(&retryPkt, time.Now().UnixNano())
	select {
	case raw := <-txCh:
		var pf packet.ParsedFrame
		if packet.ParseFrame(raw, true, &pf) == nil && len(pf.Payload) > 0 {
			t.Fatalf("expected immediate duplicate ClientHello to be suppressed, got %dB payload", len(pf.Payload))
		}
	case <-time.After(30 * time.Millisecond):
	}

	// Simulate dropped initial ServerHello: client retransmits ClientHello seg1 after retry cooldown.
	time.Sleep(cachedAuthRetryMinInterval + 20*time.Millisecond)
	srv.handleFrame(&retryPkt, time.Now().UnixNano())

	// Assert cached ServerHello was retransmitted in share_port mode with every segment <= 1200B.
	var shRetry []byte
	dl2 := time.After(time.Second)
	for {
		var raw []byte
		select {
		case raw = <-txCh:
		case <-dl2:
			t.Fatal("timed out waiting for cached ServerHello retry")
		}
		var pf packet.ParsedFrame
		if packet.ParseFrame(raw, true, &pf) != nil || len(pf.Payload) == 0 {
			continue
		}
		if len(pf.Payload) > 1200 {
			t.Fatalf("cached ServerHello retry segment len=%d exceeds backoff cap 1200", len(pf.Payload))
		}
		shRetry = append(shRetry, pf.Payload...)
		if pf.Flags&packet.FlagPSH != 0 {
			break
		}
	}
	if !bytes.Equal(shRetry, shInit) {
		t.Fatalf("cached ServerHello retry mismatch: got %dB want %dB", len(shRetry), len(shInit))
	}
	if _, err := cliHS.Complete(shRetry); err != nil {
		t.Fatalf("cliHS.Complete on cached share_port retry failed: %v", err)
	}
}
