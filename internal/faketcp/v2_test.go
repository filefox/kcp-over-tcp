package faketcp

import (
	"bytes"
	"context"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/ipv4"

	"kcp-over-tcp/internal/crypto"
	"kcp-over-tcp/internal/firewall"
	"kcp-over-tcp/internal/nfqueue"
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
	var srvCloseNotify atomic.Bool
	var srvFINAck atomic.Uint32
	var srvFirstWin atomic.Uint32
	srvLinkRaw.SetOnWrite(func(raw []byte) {
		var pf packet.ParsedFrame
		if packet.ParseFrame(raw, false, &pf) != nil {
			return
		}
		if (pf.Flags&packet.FlagSYN) == 0 && len(pf.Payload) > 0 {
			srvFirstWin.CompareAndSwap(0, uint32(pf.Window))
		}
		if len(pf.Payload) == crypto.V2CloseNotifyLen &&
			pf.Payload[0] == crypto.TLSRecordAppData && pf.Payload[3] == 0x00 && pf.Payload[4] == 0x13 {
			srvCloseNotify.Store(true)
		}
		if (pf.Flags & packet.FlagFIN) != 0 {
			srvFIN.Store(true)
			srvFINAck.Store(pf.Ack)
		}
	})

	var cliCloseLen atomic.Int32
	var cliCloseEnd atomic.Uint32
	var cliFirstWin atomic.Uint32
	cliLinkRaw.SetOnWrite(func(raw []byte) {
		var pf packet.ParsedFrame
		if packet.ParseFrame(raw, false, &pf) != nil {
			return
		}
		if (pf.Flags & packet.FlagSYN) == 0 {
			cliFirstWin.CompareAndSwap(0, uint32(pf.Window))
		}
		if len(pf.Payload) == crypto.V2CloseNotifyLen {
			cliCloseLen.Store(int32(len(pf.Payload)))
			cliCloseEnd.Store(pf.Seq + uint32(len(pf.Payload)))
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
	if !srvCloseNotify.Load() {
		t.Fatal("server did not emit 24B close_notify before FIN|ACK")
	}
	if wantAck := cliCloseEnd.Load() + 1; srvFINAck.Load() != wantAck {
		t.Fatalf("server FIN|ACK ack=%d, want %d (client close_notify end + 1 for FIN)", srvFINAck.Load(), wantAck)
	}
	if cw := cliFirstWin.Load(); cw == 0 || cw > 2048 {
		t.Fatalf("client initial post-SYN window=%d, want realistic OS value in (0, 2048]", cw)
	}
	if sw := srvFirstWin.Load(); sw == 0 || sw > 2048 {
		t.Fatalf("server initial post-SYN-ACK window=%d, want realistic OS value in (0, 2048]", sw)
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

func TestV2NoFallbackAuthFailureNoBackwardACK(t *testing.T) {
	cliLink, srvLink := rawlink.NewMockPair()
	defer cliLink.Close()
	defer srvLink.Close()
	cliEnv, srvEnv := testEnvs()

	txCh := make(chan packet.ParsedFrame, 16)
	srvLink.SetOnWrite(func(raw []byte) {
		var pf packet.ParsedFrame
		if packet.ParseFrame(raw, true, &pf) == nil {
			txCh <- pf
		}
	})

	srv, err := ListenServer(srvLink, ServerConfig{
		Env:            srvEnv,
		ListenPort:     40443,
		PSK:            []byte("server-secret-psk"),
		Cipher:         "auto",
		TLS:            crypto.TLSOptions{Enabled: true, ServerNames: []string{"www.example.com"}},
		FallbackAddr:   "",
		VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("ListenServer: %v", err)
	}
	defer srv.Close()

	const cliPort, isnC = uint16(54322), uint32(10000)
	cliTpl := packet.NewHeaderTemplate(cliEnv.LocalMAC[:], srvEnv.LocalMAC[:], cliEnv.LocalIP, srvEnv.LocalIP, cliPort, 40443)
	var buf [packet.MaxFrameSize]byte
	nSYN := cliTpl.BuildSYN(buf[:], isnC, 1)
	_ = cliLink.WritePacketData(buf[:nSYN])

	var synAck packet.ParsedFrame
	select {
	case synAck = <-txCh:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for SYN-ACK")
	}
	isnS := synAck.Seq

	// Send an unauthenticated 2-segment ClientHello (wrong PSK).
	_, badCH, err := crypto.NewTLSClientHandshake([]byte("wrong-psk"), isnC, isnS, crypto.TLSOptions{
		Enabled: true, SNI: "www.example.com", Fingerprint: "chrome",
	})
	if err != nil {
		t.Fatal(err)
	}
	seg1, seg2 := badCH[:1400], badCH[1400:]
	copy(buf[packet.FixedHeaderLen:], seg1)
	n1, _ := cliTpl.BuildDataFrameWithOpts(buf[:], len(seg1), isnC+1, isnS+1, packet.FlagACK, 1024, 2)
	_ = cliLink.WritePacketData(buf[:n1])

	// Server ACKs seg1 while reassembling.
	select {
	case ack1 := <-txCh:
		if ack1.Ack != isnC+1+uint32(len(seg1)) {
			t.Fatalf("seg1 ACK = %d, want %d", ack1.Ack, isnC+1+uint32(len(seg1)))
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for seg1 ACK")
	}

	copy(buf[packet.FixedHeaderLen:], seg2)
	n2, _ := cliTpl.BuildDataFrameWithOpts(buf[:], len(seg2), isnC+1+uint32(len(seg1)), isnS+1, packet.FlagPSH|packet.FlagACK, 1024, 3)
	_ = cliLink.WritePacketData(buf[:n2])
	time.Sleep(30 * time.Millisecond)

	// Retransmit seg2: server must NOT emit a backward ACK (ack == isnC+1).
	_ = cliLink.WritePacketData(buf[:n2])
	select {
	case p := <-txCh:
		t.Fatalf("unexpected server reply on retransmitted failed seg2: flags=0x%x ack=%d", p.Flags, p.Ack)
	case <-time.After(60 * time.Millisecond):
	}
	if srv.PendingCount() != 0 {
		t.Fatalf("failed pending entry not evicted: PendingCount=%d", srv.PendingCount())
	}
}

func TestV2SharePortTinySplitProbeFastPass(t *testing.T) {
	cliLink, srvLink := rawlink.NewMockPair()
	defer cliLink.Close()
	defer srvLink.Close()
	cliEnv, srvEnv := testEnvs()

	verdicts := make(chan struct{ id, verdict, mark uint32 }, 4)
	srv, err := ListenServer(srvLink, ServerConfig{
		Env:        srvEnv,
		ListenPort: 443,
		SharePort:  true,
		ShareVerdict: func(id, verdict, mark uint32) {
			verdicts <- struct{ id, verdict, mark uint32 }{id, verdict, mark}
		},
		PSK:            []byte("share-fastpass-psk"),
		Cipher:         "auto",
		TLS:            crypto.TLSOptions{Enabled: true, ServerNames: []string{"www.example.com"}},
		VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("ListenServer: %v", err)
	}
	defer srv.Close()

	const cliPort, isnC, isnS = uint16(54323), uint32(7000), uint32(8000)
	cliTpl := packet.NewHeaderTemplate(cliEnv.LocalMAC[:], srvEnv.LocalMAC[:], cliEnv.LocalIP, srvEnv.LocalIP, cliPort, 443)
	srvTpl := packet.NewHeaderTemplate(srvEnv.LocalMAC[:], cliEnv.LocalMAC[:], srvEnv.LocalIP, cliEnv.LocalIP, 443, cliPort)
	var buf [packet.MaxFrameSize]byte
	nSYN := cliTpl.BuildSYN(buf[:], isnC, 1)
	_ = cliLink.WritePacketData(buf[:nSYN])
	time.Sleep(15 * time.Millisecond)
	nSA := srvTpl.BuildSYNACKWithOpts(buf[:], isnS, isnC+1, 64240, nil, 0)
	var parsedSA packet.ParsedFrame
	if err := packet.ParseFrame(buf[:nSA], true, &parsedSA); err != nil {
		t.Fatal(err)
	}
	srv.recordKernelSYNACK(&parsedSA)

	// Send a 20-byte partial ClientHello declaring a 1900B TLS record (slow-split probe).
	tinyProbe := append([]byte{0x16, 0x03, 0x01, 0x07, 0x6c, 0x01, 0x00, 0x07, 0x68, 0x03, 0x03}, make([]byte, 9)...)
	copy(buf[packet.FixedHeaderLen:], tinyProbe)
	nf, err := cliTpl.BuildDataFrame(buf[:], len(tinyProbe), isnC+1, isnS+1, 2)
	if err != nil {
		t.Fatal(err)
	}
	srv.HandleSharePacket(99, buf[packet.EthHeaderLen:nf])

	// Must be passed immediately without holding in NFQUEUE.
	select {
	case v := <-verdicts:
		if v.id != 99 || v.verdict != nfqueue.NFRepeat || v.mark != firewall.MarkSharePass {
			t.Fatalf("tiny split probe verdict = %+v, want id=99 NFRepeat MarkSharePass", v)
		}
	case <-time.After(100 * time.Millisecond):
		t.Fatal("tiny split TLS probe was held in NFQUEUE instead of fast-passed")
	}
}

func TestRxSeqTrackerNoGhostACKAndWrapAround(t *testing.T) {
	var tr tcpRxSeqTracker
	start := uint32(0xFFFF_F800) // near 32-bit wrap-around
	tr.init(start)
	now := int64(1_000_000_000)

	// 1. In-order segment advances contiguous ACK cleanly.
	ack, sc, _, _, _, _, changed := tr.onData(start, 1000, now, 1<<20)
	if ack != start+1000 || sc != 0 || changed {
		t.Fatalf("in-order: ack=%d sc=%d changed=%v, want %d/0/false", ack, sc, changed, start+1000)
	}

	// 2. Out-of-order segment across wrap-around creates gap [start+1000, start+2000);
	// ACK MUST stay at start+1000 (zero Ghost ACK) and report SACK block.
	ack, sc, s1L, s1R, _, _, changed := tr.onData(start+2000, 1000, now+1_000_000, 1<<20)
	if ack != start+1000 || sc != 1 || s1L != start+2000 || s1R != start+3000 || !changed {
		t.Fatalf("ooo1: ack=%d sc=%d sack=[%d,%d) changed=%v", ack, sc, s1L, s1R, changed)
	}
	tr.markSACKSent(ack, s1L, s1R)

	// Duplicate arrival with identical SACK state must suppress re-advertising (changed=false).
	ack, sc, s1L, s1R, _, _, changed = tr.onData(start+2000, 1000, now+1_500_000, 1<<20)
	if ack != start+1000 || sc != 1 || changed {
		t.Fatalf("dup ooo1: ack=%d sc=%d changed=%v, want changed=false", ack, sc, changed)
	}

	// Second disjoint OOO block: RFC 2018 puts newest block first, oldest second.
	ack, sc, s1L, s1R, s2L, s2R, changed := tr.onData(start+4000, 1000, now+1_800_000, 1<<20)
	if ack != start+1000 || sc != 2 || s1L != start+4000 || s1R != start+5000 || s2L != start+2000 || s2R != start+3000 || !changed {
		t.Fatalf("ooo2: ack=%d sc=%d s1=[%d,%d) s2=[%d,%d) changed=%v", ack, sc, s1L, s1R, s2L, s2R, changed)
	}

	// 3. Missing segments arrive -> fill gaps and collapse OOO spans seamlessly.
	ack, sc, _, _, _, _, _ = tr.onData(start+1000, 1000, now+2_000_000, 1<<20)
	if ack != start+3000 || sc != 1 {
		t.Fatalf("fill1: ack=%d sc=%d, want %d/1", ack, sc, start+3000)
	}
	ack, sc, _, _, _, _, _ = tr.onData(start+3000, 1000, now+2_500_000, 1<<20)
	if ack != start+5000 || sc != 0 {
		t.Fatalf("fill2: ack=%d sc=%d, want %d/0", ack, sc, start+5000)
	}

	// 4. Permanent gap ages out after rxSeqGapHoldMaxNs so middlebox window never stalls.
	ack, sc, _, _, _, _, _ = tr.onData(start+6000, 1000, now+10_000_000, 1<<20)
	if ack != start+5000 || sc != 1 {
		t.Fatalf("perm gap initial: ack=%d sc=%d", ack, sc)
	}
	ack, sc, _, _, _, _, _ = tr.onData(start+7000, 1000, now+10_000_000+rxSeqGapHoldMaxNs+1, 1<<20)
	if ack != start+8000 || sc != 0 {
		t.Fatalf("perm gap skip: ack=%d sc=%d, want %d/0", ack, sc, start+8000)
	}
}

func TestV2SmallBatchCoalescingAndMultiRecordDelivery(t *testing.T) {
	cliLink, srvLink := rawlink.NewMockPair()
	defer cliLink.Close()
	defer srvLink.Close()
	cliEnv, srvEnv := testEnvs()

	var cliTxSegs atomic.Int32
	cliLink.SetOnWrite(func(raw []byte) {
		var pf packet.ParsedFrame
		if packet.ParseFrame(raw, false, &pf) == nil && len(pf.Payload) > 0 && crypto.IsMultiTLSAppData(pf.Payload) {
			cliTxSegs.Add(1)
		}
	})

	srv, err := ListenServer(srvLink, ServerConfig{
		Env: srvEnv, ListenPort: 443, PSK: []byte("v2-coalesce-psk"), Cipher: "auto",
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
		Env: cliEnv, ServerIP: srvEnv.LocalIP, ServerPort: 443, PSK: []byte("v2-coalesce-psk"), Cipher: "auto",
		TLS:            crypto.TLSOptions{Enabled: true, SNI: "www.microsoft.com", Fingerprint: "chrome"},
		VerifyChecksum: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	// Send 3 distinct small payloads + 2 identical duplicate ACKs in one WriteBatch:
	// the 3 distinct small records should coalesce into 1 multi-record TCP segment,
	// while the duplicate 4th/5th must NOT be merged into the same segment.
	msgs := []ipv4.Message{
		{Buffers: [][]byte{[]byte("small-ack-packet-number-0001")}},
		{Buffers: [][]byte{[]byte("small-ack-packet-number-0002")}},
		{Buffers: [][]byte{[]byte("small-ack-packet-number-0003")}},
		{Buffers: [][]byte{[]byte("dup-ack-same-bytes-000000004")}},
		{Buffers: [][]byte{[]byte("dup-ack-same-bytes-000000004")}},
	}
	nSent, err := cli.WriteBatch(msgs, 0)
	if err != nil || nSent != len(msgs) {
		t.Fatalf("cli.WriteBatch: n=%d err=%v", nSent, err)
	}
	if cliTxSegs.Load() == 0 {
		t.Fatal("expected at least one coalesced multi-record TLS TCP segment")
	}

	// Verify server receives all 5 plaintexts intact in exact order.
	buf := make([]byte, 1600)
	_ = srv.SetReadDeadline(time.Now().Add(2 * time.Second))
	var from net.Addr
	for i, want := range msgs {
		n, addr, err := srv.ReadFrom(buf)
		if err != nil {
			t.Fatalf("srv.ReadFrom[%d]: %v", i, err)
		}
		from = addr
		if !bytes.Equal(buf[:n], want.Buffers[0]) {
			t.Fatalf("srv.ReadFrom[%d] = %q, want %q", i, buf[:n], want.Buffers[0])
		}
	}

	// Reverse direction: Server WriteBatch -> Client RX multi-record delivery.
	srvMsgs := []ipv4.Message{
		{Buffers: [][]byte{[]byte("srv-small-01-aaaaaaaaaaaa")}, Addr: from},
		{Buffers: [][]byte{[]byte("srv-small-02-bbbbbbbbbbbb")}, Addr: from},
		{Buffers: [][]byte{[]byte("srv-small-03-cccccccccccc")}, Addr: from},
	}
	if nSent, err := srv.WriteBatch(srvMsgs, 0); err != nil || nSent != len(srvMsgs) {
		t.Fatalf("srv.WriteBatch: n=%d err=%v", nSent, err)
	}
	_ = cli.SetReadDeadline(time.Now().Add(2 * time.Second))
	for i, want := range srvMsgs {
		n, _, err := cli.ReadFrom(buf)
		if err != nil {
			t.Fatalf("cli.ReadFrom[%d]: %v", i, err)
		}
		if !bytes.Equal(buf[:n], want.Buffers[0]) {
			t.Fatalf("cli.ReadFrom[%d] = %q, want %q", i, buf[:n], want.Buffers[0])
		}
	}
}

func TestIdleCoarseClockStaysFreshOnClientMuxAndServer(t *testing.T) {
	cliLink, srvLink := rawlink.NewMockPair()
	defer srvLink.Close()
	cliEnv, srvEnv := testEnvs()

	srv, err := ListenServer(srvLink, ServerConfig{
		Env: srvEnv, ListenPort: 443, PSK: []byte("v2-idle-clk-psk"), Cipher: "auto",
		TLS:            crypto.TLSOptions{Enabled: true, ServerNames: []string{"www.microsoft.com"}},
		VerifyChecksum: true,
		SessionTimeout: 10 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	mux := NewClientMux(cliLink, true)
	defer mux.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cli, err := DialClientOnMux(ctx, mux, ClientConfig{
		Env: cliEnv, ServerIP: srvEnv.LocalIP, ServerPort: 443, PSK: []byte("v2-idle-clk-psk"), Cipher: "auto",
		TLS:            crypto.TLSOptions{Enabled: true, SNI: "www.microsoft.com", Fingerprint: "chrome"},
		VerifyChecksum: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	// Wait >600ms with zero packets (far fewer than 32/64 packet refresh threshold).
	time.Sleep(650 * time.Millisecond)
	cli.sendV2Keepalive(false)
	time.Sleep(100 * time.Millisecond)

	nowNs := time.Now().UnixNano()
	cliAge := time.Duration(nowNs - cli.LastRxNano())
	srvAge := time.Duration(nowNs - srv.PeerLastAuthRxNano(cli.LocalAddr()))
	if cliAge > 400*time.Millisecond {
		t.Fatalf("cli.LastRxNano() stale after idle keepalive: age=%v (want <400ms)", cliAge)
	}
	if srvAge > 400*time.Millisecond {
		t.Fatalf("srv.PeerLastAuthRxNano() stale after idle keepalive: age=%v (want <400ms)", srvAge)
	}
}

func TestV2TrailingCertMultiRecordNoAuthDrop(t *testing.T) {
	cliLink, srvLink := rawlink.NewMockPair()
	defer cliLink.Close()
	defer srvLink.Close()
	cliEnv, srvEnv := testEnvs()

	var authDrops atomic.Int32
	srv, err := ListenServer(srvLink, ServerConfig{
		Env: srvEnv, ListenPort: 443, PSK: []byte("v2-trail-psk"), Cipher: "auto",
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
		Env: cliEnv, ServerIP: srvEnv.LocalIP, ServerPort: 443, PSK: []byte("v2-trail-psk"), Cipher: "auto",
		TLS:            crypto.TLSOptions{Enabled: true, SNI: "www.microsoft.com", Fingerprint: "chrome"},
		VerifyChecksum: true,
		Hooks:          Hooks{OnAuthDrop: func() { authDrops.Add(1) }},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	// Build a coalesced multi-record TLS 1.3 Application Data tail (281B + 69B, matching sampled cert tail).
	rec1 := make([]byte, 5+276)
	rec1[0], rec1[1], rec1[2], rec1[3], rec1[4] = crypto.TLSRecordAppData, 0x03, 0x03, 0x01, 0x14 // 276
	rec2 := make([]byte, 5+64)
	rec2[0], rec2[1], rec2[2], rec2[3], rec2[4] = crypto.TLSRecordAppData, 0x03, 0x03, 0x00, 0x40 // 64
	tail := append(rec1, rec2...)
	if !crypto.IsMultiTLSAppData(tail) {
		t.Fatal("expected IsMultiTLSAppData=true for constructed trailing cert flight")
	}

	cli.stateMu.Lock()
	tailSeq := cli.serverAuthEndSeq
	cli.stateMu.Unlock()
	pkt := &packet.ParsedFrame{
		SrcIP:   srvEnv.LocalIP,
		DstIP:   cliEnv.LocalIP,
		SrcPort: 443,
		DstPort: cli.localPort,
		Seq:     tailSeq,
		Flags:   packet.FlagPSH | packet.FlagACK,
		Payload: tail,
	}
	cli.handleEstablishedData(pkt, nil)
	if authDrops.Load() != 0 {
		t.Fatalf("expected 0 authDrops for trailing multi-record TLS cert, got %d", authDrops.Load())
	}
	select {
	case <-cli.shFlightDoneCh:
	default:
		t.Fatal("expected shFlightDoneCh to close on FlagPSH trailing cert flight")
	}

	// Duplicate retransmitted ServerHello Seg 1 (seq = isnS+1 < serverAuthEndSeq) must not increment authDrops.
	cli.stateMu.Lock()
	dupSeq := cli.isnS + 1
	cli.stateMu.Unlock()
	dupPay := make([]byte, 1200)
	dupPay[0], dupPay[1], dupPay[2], dupPay[3], dupPay[4] = crypto.TLSRecordHandshake, 0x03, 0x03, 0x04, 0xab
	dupSH := &packet.ParsedFrame{
		SrcIP:   srvEnv.LocalIP,
		DstIP:   cliEnv.LocalIP,
		SrcPort: 443,
		DstPort: cli.localPort,
		Seq:     dupSeq,
		Flags:   packet.FlagACK,
		Payload: dupPay,
	}
	cli.handleEstablishedData(dupSH, nil)
	if authDrops.Load() != 0 {
		t.Fatalf("expected 0 authDrops for retransmitted ServerHello Seg 1, got %d", authDrops.Load())
	}
}

func buildGROIPv4TCPFrame(baseFrame []byte, seq uint32, flags uint8, payload []byte) []byte {
	ihl := int(baseFrame[14]&0x0f) * 4
	tcpOff := 14 + ihl
	tcphLen := int((baseFrame[tcpOff+12]>>4)&0x0f) * 4
	hdrLen := tcpOff + tcphLen
	out := make([]byte, hdrLen+len(payload))
	copy(out[:hdrLen], baseFrame[:hdrLen])
	copy(out[hdrLen:], payload)

	ipTotal := ihl + tcphLen + len(payload)
	out[16] = byte(ipTotal >> 8)
	out[17] = byte(ipTotal)
	out[24], out[25] = 0, 0
	var ipSum uint32
	for i := 14; i < 14+ihl; i += 2 {
		ipSum += uint32(out[i])<<8 | uint32(out[i+1])
	}
	for ipSum>>16 != 0 {
		ipSum = (ipSum & 0xffff) + (ipSum >> 16)
	}
	ipCS := ^uint16(ipSum)
	out[24] = byte(ipCS >> 8)
	out[25] = byte(ipCS)

	out[tcpOff+4] = byte(seq >> 24)
	out[tcpOff+5] = byte(seq >> 16)
	out[tcpOff+6] = byte(seq >> 8)
	out[tcpOff+7] = byte(seq)
	out[tcpOff+13] = flags
	out[tcpOff+16], out[tcpOff+17] = 0, 0
	tcpLen := tcphLen + len(payload)
	var tcpSum uint32
	for i := 26; i < 34; i += 2 {
		tcpSum += uint32(out[i])<<8 | uint32(out[i+1])
	}
	tcpSum += 6 + uint32(tcpLen)
	for i := tcpOff; i+1 < len(out); i += 2 {
		tcpSum += uint32(out[i])<<8 | uint32(out[i+1])
	}
	if len(out)%2 == 1 {
		tcpSum += uint32(out[len(out)-1]) << 8
	}
	for tcpSum>>16 != 0 {
		tcpSum = (tcpSum & 0xffff) + (tcpSum >> 16)
	}
	tcpCS := ^uint16(tcpSum)
	out[tcpOff+16] = byte(tcpCS >> 8)
	out[tcpOff+17] = byte(tcpCS)
	return out
}

type groAuthCoalesceLink struct {
	rawlink.RawLink
	mu         sync.Mutex
	shHdr      []byte
	shSeq      uint32
	shNeed     int
	shBuf      []byte
	shEmitted  bool
	savedFrame []byte
}

func (l *groAuthCoalesceLink) WritePacketData(data []byte) error {
	if len(data) >= 54 && data[12] == 0x08 && data[13] == 0x00 && data[23] == 6 {
		ihl := int(data[14]&0x0f) * 4
		tcpOff := 14 + ihl
		tcphLen := int((data[tcpOff+12]>>4)&0x0f) * 4
		payOff := tcpOff + tcphLen
		ipTotal := int(data[16])<<8 | int(data[17])
		end := 14 + ipTotal
		if end > len(data) {
			end = len(data)
		}
		if end > payOff {
			pay := data[payOff:end]
			seq := uint32(data[tcpOff+4])<<24 | uint32(data[tcpOff+5])<<16 | uint32(data[tcpOff+6])<<8 | uint32(data[tcpOff+7])
			l.mu.Lock()
			if !l.shEmitted {
				if l.shNeed == 0 && len(pay) > 5 && pay[0] == crypto.TLSRecordHandshake {
					recLen := int(pay[3])<<8 | int(pay[4])
					l.shNeed = 5 + recLen
					l.shSeq = seq
					l.shHdr = append([]byte(nil), data[:payOff]...)
					l.shBuf = append(l.shBuf[:0], pay...)
				} else if l.shNeed > 0 {
					l.shBuf = append(l.shBuf, pay...)
				}
				if l.shNeed > 0 && len(l.shBuf) >= l.shNeed {
					l.shEmitted = true
					// Append a dummy trailing cert chunk so the single frame exceeds maxSeg (1460B)
					// and fails SplitCoalescedFrames (leading byte is 0x16, not 0x17).
					cert := make([]byte, 1600)
					for i := range cert {
						cert[i] = 0x55
					}
					coalesced := append(append([]byte(nil), l.shBuf...), cert...)
					frame := buildGROIPv4TCPFrame(l.shHdr, l.shSeq, packet.FlagACK, coalesced)
					l.savedFrame = append([]byte(nil), frame...)
					l.mu.Unlock()
					return l.RawLink.WritePacketData(frame)
				}
				if l.shNeed > 0 {
					l.mu.Unlock()
					return nil
				}
			} else {
				l.mu.Unlock()
				return nil
			}
			l.mu.Unlock()
		}
	}
	return l.RawLink.WritePacketData(data)
}

func TestV2GROCoalescedServerHelloAndTrailingCertNoAuthDrop(t *testing.T) {
	cliLink, srvLinkRaw := rawlink.NewMockPair()
	defer srvLinkRaw.Close()
	srvLink := &groAuthCoalesceLink{RawLink: srvLinkRaw}
	cliEnv, srvEnv := testEnvs()

	var authDrops atomic.Int32
	srv, err := ListenServer(srvLink, ServerConfig{
		Env: srvEnv, ListenPort: 443, PSK: []byte("v2-gro-psk"), Cipher: "auto",
		TLS:            crypto.TLSOptions{Enabled: true, ServerNames: []string{"www.microsoft.com"}},
		VerifyChecksum: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	mux := NewClientMux(cliLink, true)
	defer mux.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cli, err := DialClientOnMux(ctx, mux, ClientConfig{
		Env: cliEnv, ServerIP: srvEnv.LocalIP, ServerPort: 443, PSK: []byte("v2-gro-psk"), Cipher: "auto",
		TLS:            crypto.TLSOptions{Enabled: true, SNI: "www.microsoft.com", Fingerprint: "chrome"},
		VerifyChecksum: true,
		Hooks:          Hooks{OnAuthDrop: func() { authDrops.Add(1) }},
	})
	if err != nil {
		t.Fatalf("DialClientOnMux with GRO-coalesced ServerHello failed: %v", err)
	}
	defer cli.Close()

	srvLink.mu.Lock()
	baseFrame := append([]byte(nil), srvLink.savedFrame...)
	srvLink.mu.Unlock()
	if len(baseFrame) == 0 {
		t.Fatal("expected groAuthCoalesceLink to capture and coalesce ServerHello")
	}
	if got := authDrops.Load(); got != 0 {
		t.Fatalf("expected 0 authDrops after GRO ServerHello handshake, got %d", got)
	}

	// Inject a >1460B GRO-coalesced www.microsoft.com Certificate record (recLen=8268) + continuation bytes with FlagPSH.
	cli.stateMu.Lock()
	tailSeq := cli.serverAuthEndSeq
	cli.stateMu.Unlock()
	midCert := make([]byte, 2400)
	midCert[0], midCert[1], midCert[2], midCert[3], midCert[4] = crypto.TLSRecordAppData, 0x03, 0x03, 0x20, 0x4c
	for i := 5; i < len(midCert); i++ {
		midCert[i] = 0xbb
	}
	if _, ok := crypto.SplitCoalescedFrames(midCert, true, 0, make([][]byte, 8)); ok {
		t.Fatal("expected SplitCoalescedFrames to return ok=false for partial 8268B cert record")
	}
	groTail := buildGROIPv4TCPFrame(baseFrame, tailSeq, packet.FlagPSH|packet.FlagACK, midCert)
	if err := srvLinkRaw.WritePacketData(groTail); err != nil {
		t.Fatalf("write groTail: %v", err)
	}

	select {
	case <-cli.shFlightDoneCh:
	case <-time.After(2 * time.Second):
		t.Fatal("expected shFlightDoneCh to close on GRO-coalesced mid-cert FlagPSH frame")
	}
	wantSeq := tailSeq + uint32(len(midCert))
	if gotSeq := cli.rcvNxtAtomic.Load(); gotSeq != wantSeq {
		t.Fatalf("rcvNxt=%d, want %d after GRO mid-cert continuation", gotSeq, wantSeq)
	}
	if got := authDrops.Load(); got != 0 {
		t.Fatalf("expected 0 authDrops after GRO mid-cert continuation, got %d", got)
	}
}
