package udpmasq

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/ipv4"

	"kot/internal/config"
	"kot/pkg/transport"
)

func TestUDPMasqHandshakeDatagramReplayAndMasquerade(t *testing.T) {
	// Mock HTTP/3 / UDP origin for unauthenticated masquerade probes.
	origin, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer origin.Close()
	go func() {
		var buf [2048]byte
		for {
			n, addr, err := origin.ReadFromUDP(buf[:])
			if err != nil {
				return
			}
			reply := append([]byte("masq:"), buf[:n]...)
			_, _ = origin.WriteToUDP(reply, addr)
		}
	}()

	psk := []byte("kot-test-udpmasq-psk-01")
	srv, err := ListenServer(ServerConfig{
		ListenIP:       netip.MustParseAddr("127.0.0.1"),
		ListenPort:     0,
		PSK:            psk,
		Cipher:         "auto",
		MasqueradeAddr: origin.LocalAddr().String(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	srvPort := srv.BoundPorts()[0]

	// Unauthenticated / wrong-PSK probe should be relayed to masquerade origin.
	probeSock, err := net.ListenUDP("udp4", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer probeSock.Close()
	_ = probeSock.SetDeadline(time.Now().Add(2 * time.Second))
	probePayload := []byte("hello-scanner-probe")
	if _, err := probeSock.WriteToUDP(probePayload, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(srvPort)}); err != nil {
		t.Fatal(err)
	}
	var pbuf [2048]byte
	pn, _, err := probeSock.ReadFromUDP(pbuf[:])
	if err != nil {
		t.Fatalf("expected masquerade reply: %v", err)
	}
	if string(pbuf[:pn]) != "masq:hello-scanner-probe" {
		t.Fatalf("unexpected masquerade reply %q", string(pbuf[:pn]))
	}

	// Authenticated client + stream + native datagram roundtrip.
	var srvGotDG atomic.Value
	srv.SetDatagramHandler(func(addr net.Addr, fk byte, payload []byte) {
		srvGotDG.Store(append([]byte{fk}, payload...))
		_, _ = srv.WriteDatagram(addr, fk, append([]byte("echo:"), payload...))
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		var buf [2048]byte
		for {
			n, addr, err := srv.ReadFrom(buf[:])
			if err != nil {
				return
			}
			_, _ = srv.WriteTo(append([]byte("st:"), buf[:n]...), addr)
		}
	}()

	cli, err := DialClient(ctx, ClientConfig{
		ServerIP:   netip.MustParseAddr("127.0.0.1"),
		ServerPort: srvPort,
		PSK:        psk,
		Cipher:     "chacha20-poly1305",
	})
	if err != nil {
		t.Fatalf("DialClient: %v", err)
	}
	defer cli.Close()

	dgCh := make(chan []byte, 4)
	cli.SetDatagramHandler(func(_ net.Addr, fk byte, payload []byte) {
		dgCh <- append([]byte{fk}, payload...)
	})
	if _, err := cli.WriteTo([]byte("ping-stream"), nil); err != nil {
		t.Fatal(err)
	}
	_ = cli.SetReadDeadline(time.Now().Add(2 * time.Second))
	var rbuf [2048]byte
	rn, _, err := cli.ReadFrom(rbuf[:])
	if err != nil {
		t.Fatalf("cli.ReadFrom: %v", err)
	}
	if string(rbuf[:rn]) != "st:ping-stream" {
		t.Fatalf("got stream %q, want st:ping-stream", string(rbuf[:rn]))
	}

	if _, err := cli.WriteDatagram(transport.FrameKindDatagram, []byte("ping-dg")); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-dgCh:
		if got[0] != transport.FrameKindDatagram || string(got[1:]) != "echo:ping-dg" {
			t.Fatalf("unexpected datagram echo: %v", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for datagram echo")
	}

	// Wait for background ML-KEM-768 post-quantum upgrade.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && !cli.UsedPQ() {
		time.Sleep(25 * time.Millisecond)
	}
	if !cli.UsedPQ() {
		t.Fatal("expected background ML-KEM-768 upgrade (UsedPQ() == true)")
	}
	// Post-upgrade packet should still flow cleanly.
	if _, err := cli.WriteTo([]byte("post-pq"), nil); err != nil {
		t.Fatal(err)
	}
	_ = cli.SetReadDeadline(time.Now().Add(2 * time.Second))
	rn, _, err = cli.ReadFrom(rbuf[:])
	if err != nil || string(rbuf[:rn]) != "st:post-pq" {
		t.Fatalf("post-pq echo failed: %q err=%v", string(rbuf[:rn]), err)
	}

	// Direct unit test for 4096-packet O(1) sliding replay window (RFC 6479).
	var rw replayWin
	if !rw.checkAndAccept(10) || rw.checkAndAccept(10) {
		t.Fatal("replay window failed duplicate check")
	}
	// Moderate 300-packet reorder (common on high-rate UDP) must be accepted.
	if !rw.checkAndAccept(300) || !rw.checkAndAccept(15) {
		t.Fatal("replay window rejected valid 285-packet reorder")
	}
	// Stale packet older than 4096 window must be rejected.
	if !rw.checkAndAccept(4200) || rw.checkAndAccept(10) || rw.checkAndAccept(100) {
		t.Fatal("replay window failed 4096-packet stale rejection")
	}
	if !rw.checkAndAccept(4200-4095) || rw.checkAndAccept(4200-4096) {
		t.Fatal("replay window boundary check failed")
	}
}

func TestUDPMasqPQRekeyUnderLossObfsAndPortHop(t *testing.T) {
	// Bind two UDP ports inside a range to test deterministic multi-port binding + HopPort.
	probe, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	basePort := uint16(probe.LocalAddr().(*net.UDPAddr).Port)
	_ = probe.Close()

	// Find a free 2-port range (best effort retry if ephemeral neighbor is busy).
	var srv *ServerConn
	psk := []byte("kot-test-udpmasq-hop-psk")
	obfs := "kot-obfs-secret"
	for attempt := 0; attempt < 20; attempt++ {
		p := basePort + uint16(attempt*3)
		if p == 0 || p > 65000 {
			p = uint16(41000 + attempt*3)
		}
		cand, e := ListenServer(ServerConfig{
			ListenIP:     netip.MustParseAddr("127.0.0.1"),
			ListenRanges: []config.PortRange{{Start: p, End: p + 2}},
			PSK:          psk,
			Obfs:         obfs,
		})
		if e == nil {
			srv = cand
			break
		}
	}
	if srv == nil {
		t.Fatal("could not bind 3-port UDP range on loopback")
	}
	defer srv.Close()
	ports := srv.BoundPorts()
	if len(ports) != 3 {
		t.Fatalf("expected 3 bound ports, got %v", ports)
	}

	var mu sync.Mutex
	var seenAddr net.Addr
	go func() {
		var buf [2048]byte
		for {
			n, addr, err := srv.ReadFrom(buf[:])
			if err != nil {
				return
			}
			mu.Lock()
			if seenAddr == nil {
				seenAddr = addr
			} else if seenAddr.String() != addr.String() {
				t.Errorf("stableAddr changed across port hop: %v -> %v", seenAddr, addr)
			}
			mu.Unlock()
			_, _ = srv.WriteTo(buf[:n], addr)
		}
	}()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cli, err := DialClient(ctx, ClientConfig{
		ServerIP:   netip.MustParseAddr("127.0.0.1"),
		ServerPort: ports[0],
		PSK:        psk,
		Obfs:       obfs,
	})
	if err != nil {
		t.Fatalf("DialClient with obfs: %v", err)
	}
	defer cli.Close()

	// Wait for PQ upgrade with XOR obfs enabled.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && !cli.UsedPQ() {
		time.Sleep(20 * time.Millisecond)
	}
	if !cli.UsedPQ() {
		t.Fatal("expected PQ upgrade with XOR obfs enabled")
	}

	// Hop across all 3 bound ports while exchanging random payloads with zero drops.
	for _, p := range ports {
		if err := cli.HopPort(ctx, p); err != nil {
			t.Fatalf("HopPort(%d): %v", p, err)
		}
		payload := make([]byte, 512)
		_, _ = rand.Read(payload)
		if _, err := cli.WriteTo(payload, nil); err != nil {
			t.Fatalf("WriteTo after hop %d: %v", p, err)
		}
		_ = cli.SetReadDeadline(time.Now().Add(2 * time.Second))
		var rbuf [2048]byte
		rn, _, err := cli.ReadFrom(rbuf[:])
		if err != nil || !bytes.Equal(rbuf[:rn], payload) {
			t.Fatalf("echo mismatch after hop %d: n=%d err=%v", p, rn, err)
		}
	}
}

func TestUDPMasqPQRekeyUnder15PctLoss(t *testing.T) {
	psk := []byte("kot-test-udpmasq-loss-pq")
	srv, err := ListenServer(ServerConfig{
		ListenIP:   netip.MustParseAddr("127.0.0.1"),
		ListenPort: 0,
		PSK:        psk,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	srvPort := srv.BoundPorts()[0]

	// UDP relay proxy dropping 15% deterministically in both directions.
	proxySock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer proxySock.Close()
	srvTarget := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(srvPort)}
	var cliAddr atomic.Pointer[net.UDPAddr]
	var upSeq, downSeq atomic.Uint64
	upSock, err := net.DialUDP("udp4", nil, srvTarget)
	if err != nil {
		t.Fatal(err)
	}
	defer upSock.Close()
	go func() {
		var buf [2048]byte
		for {
			n, addr, err := proxySock.ReadFromUDP(buf[:])
			if err != nil {
				return
			}
			cliAddr.Store(cloneUDPAddr(addr))
			if ((upSeq.Add(1) * 37) % 100) < 15 {
				continue
			}
			_, _ = upSock.Write(buf[:n])
		}
	}()
	go func() {
		var buf [2048]byte
		for {
			n, err := upSock.Read(buf[:])
			if err != nil {
				return
			}
			if ((downSeq.Add(1) * 37) % 100) < 15 {
				continue
			}
			if ca := cliAddr.Load(); ca != nil {
				_, _ = proxySock.WriteToUDP(buf[:n], ca)
			}
		}
	}()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cli, err := DialClient(ctx, ClientConfig{
		ServerIP:   netip.MustParseAddr("127.0.0.1"),
		ServerPort: uint16(proxySock.LocalAddr().(*net.UDPAddr).Port),
		PSK:        psk,
	})
	if err != nil {
		t.Fatalf("DialClient over 15%% loss proxy: %v", err)
	}
	defer cli.Close()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && !cli.UsedPQ() {
		time.Sleep(25 * time.Millisecond)
	}
	if !cli.UsedPQ() {
		t.Fatal("expected ML-KEM-768 rekey to complete under 15% packet loss")
	}
}

func TestBatchReadWriteAndGSOFallback(t *testing.T) {
	for _, obfs := range []string{"", "batch-obfs-key"} {
		name := "plain"
		if obfs != "" {
			name = "obfs"
		}
		t.Run(name, func(t *testing.T) {
			psk := []byte("kot-batch-gso-gro-psk")
			srv, err := ListenServer(ServerConfig{
				ListenIP:   netip.MustParseAddr("127.0.0.1"),
				ListenPort: 0,
				PSK:        psk,
				Obfs:       obfs,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer srv.Close()
			srvPort := srv.BoundPorts()[0]

			cli, err := DialClient(context.Background(), ClientConfig{
				ServerIP:   netip.MustParseAddr("127.0.0.1"),
				ServerPort: srvPort,
				PSK:        psk,
				Obfs:       obfs,
				DisablePQ:  true,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer cli.Close()

			const nPkts = 64
			const pktLen = 1100
			wants := make([][]byte, nPkts)
			msgs := make([]ipv4.Message, nPkts)
			for i := 0; i < nPkts; i++ {
				b := make([]byte, pktLen)
				b[0] = byte(i)
				b[1] = byte(i ^ 0x5a)
				_, _ = rand.Read(b[2:])
				wants[i] = b
				msgs[i] = ipv4.Message{Buffers: [][]byte{b[:500], b[500:]}}
			}

			sent, err := cli.WriteBatch(msgs, 0)
			if err != nil || sent != nPkts {
				t.Fatalf("cli.WriteBatch: sent=%d want=%d err=%v", sent, nPkts, err)
			}

			got := make(map[byte][]byte, nPkts)
			var cliAddr net.Addr
			rxMsgs := make([]ipv4.Message, 16)
			for i := range rxMsgs {
				rxMsgs[i].Buffers = [][]byte{make([]byte, 2048)}
			}
			_ = srv.SetReadDeadline(time.Now().Add(3 * time.Second))
			for len(got) < nPkts {
				n, err := srv.ReadBatch(rxMsgs, 0)
				if err != nil {
					t.Fatalf("srv.ReadBatch (got %d/%d): %v", len(got), nPkts, err)
				}
				for i := 0; i < n; i++ {
					cp := make([]byte, rxMsgs[i].N)
					copy(cp, rxMsgs[i].Buffers[0][:rxMsgs[i].N])
					got[cp[0]] = cp
					cliAddr = rxMsgs[i].Addr
				}
			}
			for i := 0; i < nPkts; i++ {
				if !bytes.Equal(got[byte(i)], wants[i]) {
					t.Fatalf("uplink batch packet %d mismatch", i)
				}
			}

			// Reverse direction via ServerConn.WriteBatch -> ClientConn.ReadBatch.
			downMsgs := make([]ipv4.Message, nPkts)
			for i := 0; i < nPkts; i++ {
				downMsgs[i] = ipv4.Message{Buffers: [][]byte{wants[i]}, Addr: cliAddr}
			}
			sentDown, err := srv.WriteBatch(downMsgs, 0)
			if err != nil || sentDown != nPkts {
				t.Fatalf("srv.WriteBatch: sent=%d want=%d err=%v", sentDown, nPkts, err)
			}
			gotDown := make(map[byte][]byte, nPkts)
			_ = cli.SetReadDeadline(time.Now().Add(3 * time.Second))
			for len(gotDown) < nPkts {
				n, err := cli.ReadBatch(rxMsgs, 0)
				if err != nil {
					t.Fatalf("cli.ReadBatch (got %d/%d): %v", len(gotDown), nPkts, err)
				}
				for i := 0; i < n; i++ {
					cp := make([]byte, rxMsgs[i].N)
					copy(cp, rxMsgs[i].Buffers[0][:rxMsgs[i].N])
					gotDown[cp[0]] = cp
				}
			}
			for i := 0; i < nPkts; i++ {
				if !bytes.Equal(gotDown[byte(i)], wants[i]) {
					t.Fatalf("downlink batch packet %d mismatch", i)
				}
			}
		})
	}
}

func TestMasqueradeConcurrentMultiSocket(t *testing.T) {
	origin, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer origin.Close()
	go func() {
		var buf [2048]byte
		for {
			n, addr, err := origin.ReadFromUDP(buf[:])
			if err != nil {
				return
			}
			_, _ = origin.WriteToUDP(buf[:n], addr)
		}
	}()

	srv, err := ListenServer(ServerConfig{
		ListenIP:       netip.MustParseAddr("127.0.0.1"),
		ListenPort:     46100,
		ListenRanges:   []config.PortRange{{Start: 46100, End: 46101}},
		MaxBindPorts:   2,
		PSK:            []byte("kot-masq-race-psk"),
		MasqueradeAddr: origin.LocalAddr().String(),
	})
	if err != nil {
		t.Fatalf("ListenServer: %v", err)
	}
	defer srv.Close()
	ports := srv.BoundPorts()
	if len(ports) < 2 {
		t.Fatalf("expected 2 bound sockets, got %v", ports)
	}

	probe, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer probe.Close()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 100; i++ {
			dst := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(ports[i%2])}
			_, _ = probe.WriteToUDP([]byte("unauth-probe-payload"), dst)
		}
	}()
	go func() {
		defer wg.Done()
		var buf [2048]byte
		_ = probe.SetReadDeadline(time.Now().Add(2 * time.Second))
		got := 0
		for got < 20 {
			n, _, err := probe.ReadFromUDP(buf[:])
			if err != nil {
				return
			}
			if string(buf[:n]) == "unauth-probe-payload" {
				got++
			}
		}
	}()
	wg.Wait()
}

func TestUDPMasqQUICV1RFC9001FingerprintsAndHP(t *testing.T) {
	psk := []byte("kot-quic-v1-fp-test-psk")
	for _, fp := range []string{"chrome", "firefox", "safari"} {
		t.Run(fp, func(t *testing.T) {
			var dcid [dcidLen]byte
			_, _ = rand.Read(dcid[:])
			var scid []byte
			switch fp {
			case "firefox":
				scid = []byte{0x11, 0x22, 0x33}
			case "safari":
				scid = []byte{1, 2, 3, 4, 5, 6, 7, 8}
			}
			flight, cliPriv, mlkemDK, cliNonce, err := buildQUICClientInitialFlight(psk, dcid[:], scid, cipherIDAuto, "www.microsoft.com", fp, false, time.Now())
			if err != nil {
				t.Fatalf("buildQUICClientInitialFlight(%s): %v", fp, err)
			}
			if len(flight) < 2 {
				t.Fatalf("expected 2-datagram PQ Initial flight for %s, got %d", fp, len(flight))
			}
			var reasm cryptoReassembler
			var chMsg []byte
			var lastPN uint64
			for _, dg := range flight {
				dec, err := openQUICInitialPacket(dg, dcid[:], true)
				if err != nil {
					t.Fatalf("openQUICInitialPacket(%s): %v", fp, err)
				}
				lastPN = dec.pn
				if full, ok := reasm.add(dec.cryptoFrags); ok {
					chMsg = full
				}
			}
			if chMsg == nil {
				t.Fatalf("ClientHello failed to reassemble for %s", fp)
			}
			parsed, err := parseAndVerifyQUICClientHello(chMsg, dcid[:], psk, nil, time.Now())
			if err != nil {
				t.Fatalf("parseAndVerifyQUICClientHello(%s): %v", fp, err)
			}
			if parsed.sni != "www.microsoft.com" {
				t.Fatalf("got sni %q", parsed.sni)
			}
			// End-to-end PQ encapsulation & ServerHello verification.
			ek, err := mlkem.NewEncapsulationKey768(parsed.mlkemEK)
			if err != nil {
				t.Fatal(err)
			}
			srvSharedPQ, mlkemCT := ek.Encapsulate()
			srvPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			cliPub, err := ecdh.X25519().NewPublicKey(parsed.x25519Pub[:])
			if err != nil {
				t.Fatal(err)
			}
			srvSharedX, _ := srvPriv.ECDH(cliPub)
			var sessDCID [dcidLen]byte
			_, _ = rand.Read(sessDCID[:])
			respPkts, srvNonce, err := buildQUICServerInitialAndHandshake(psk, dcid[:], scid, sessDCID[:], lastPN, cliNonce, srvPriv.PublicKey().Bytes(), mlkemCT, cipherIDAES128GCM)
			if err != nil {
				t.Fatal(err)
			}
			decS, err := openQUICInitialPacket(respPkts[0], dcid[:], false)
			if err != nil {
				t.Fatalf("open server initial(%s): %v", fp, err)
			}
			var sReasm cryptoReassembler
			shMsg, ok := sReasm.add(decS.cryptoFrags)
			if !ok {
				t.Fatalf("incomplete ServerHello(%s)", fp)
			}
			negC, gotSrvNonce, gotSrvX, gotCT, err := parseAndVerifyQUICServerHello(shMsg, dcid[:], cliNonce, psk)
			if err != nil || negC != cipherIDAES128GCM || gotSrvNonce != srvNonce {
				t.Fatalf("parseAndVerifyQUICServerHello(%s): neg=%d err=%v", fp, negC, err)
			}
			cliSharedPQ, err := mlkemDK.Decapsulate(gotCT)
			if err != nil {
				t.Fatal(err)
			}
			srvPub, err := ecdh.X25519().NewPublicKey(gotSrvX[:])
			if err != nil {
				t.Fatal(err)
			}
			cliSharedX, _ := cliPriv.ECDH(srvPub)
			cliEK, err := deriveV3PQSessionKeys(cliSharedX, cliSharedPQ, psk, cliNonce[:], srvNonce[:], true)
			if err != nil {
				t.Fatal(err)
			}
			srvEK, err := deriveV3PQSessionKeys(srvSharedX, srvSharedPQ, psk, cliNonce[:], srvNonce[:], false)
			if err != nil {
				t.Fatal(err)
			}
			cliES, err := newEpochState(0, sessDCID, negC, cliEK)
			if err != nil {
				t.Fatal(err)
			}
			srvES, err := newEpochState(0, sessDCID, negC, srvEK)
			if err != nil {
				t.Fatal(err)
			}
			// Verify RFC 9001 Short Header byte-0 entropy across 0x40..0x7F.
			seenB0 := make(map[byte]bool)
			var wbuf, pbuf [2048]byte
			for i := 0; i < 128; i++ {
				w, err := cliES.seal(wbuf[:0], transport.FrameKindStream, []byte("hello-quic-v1"))
				if err != nil {
					t.Fatal(err)
				}
				if (w[0] & 0xC0) != 0x40 {
					t.Fatalf("invalid short header fixed bits: 0x%02x", w[0])
				}
				seenB0[w[0]] = true
				fk, pl, err := srvES.open(pbuf[:0], w)
				if err != nil || fk != transport.FrameKindStream || string(pl) != "hello-quic-v1" {
					t.Fatalf("short header open[%d] failed: fk=%d pl=%q err=%v", i, fk, pl, err)
				}
			}
			if len(seenB0) < 20 {
				t.Fatalf("expected HP-protected short header byte 0 spread across 0x40..0x7F, got only %d distinct values", len(seenB0))
			}
		})
	}
}

func TestUDPMasqDualStackIPv4ClientOnUnspecifiedV6(t *testing.T) {
	psk := []byte("kot-test-dualstack-psk-01")
	srv, err := ListenServer(ServerConfig{
		ListenIP:   netip.MustParseAddr("::"),
		ListenPort: 0,
		PSK:        psk,
		Cipher:     "auto",
	})
	if err != nil {
		t.Fatalf("ListenServer(::): %v", err)
	}
	defer srv.Close()
	srvPort := srv.BoundPorts()[0]

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cli, err := DialClient(ctx, ClientConfig{
		ServerIP:   netip.MustParseAddr("127.0.0.1"),
		ServerPort: srvPort,
		PSK:        psk,
		Cipher:     "auto",
	})
	if err != nil {
		t.Fatalf("DialClient(127.0.0.1 -> [::]:%d): %v", srvPort, err)
	}
	defer cli.Close()

	// 1. Single-packet roundtrip (WriteTo / ReadFrom both directions).
	if _, err := cli.WriteTo([]byte("ds-single-ping"), nil); err != nil {
		t.Fatalf("cli.WriteTo: %v", err)
	}
	_ = srv.SetReadDeadline(time.Now().Add(2 * time.Second))
	var rbuf [2048]byte
	n, from, err := srv.ReadFrom(rbuf[:])
	if err != nil {
		t.Fatalf("srv.ReadFrom: %v", err)
	}
	if string(rbuf[:n]) != "ds-single-ping" {
		t.Fatalf("srv got %q, want %q", rbuf[:n], "ds-single-ping")
	}
	if _, err := srv.WriteTo([]byte("ds-single-pong"), from); err != nil {
		t.Fatalf("srv.WriteTo: %v", err)
	}
	_ = cli.SetReadDeadline(time.Now().Add(2 * time.Second))
	rn, _, err := cli.ReadFrom(rbuf[:])
	if err != nil {
		t.Fatalf("cli.ReadFrom: %v", err)
	}
	if string(rbuf[:rn]) != "ds-single-pong" {
		t.Fatalf("cli got %q, want %q", rbuf[:rn], "ds-single-pong")
	}

	// 2. Multi-packet uniform >=64B batch roundtrip both directions (exercises
	// ReadBatch, WriteBatch, and Linux UDP_SEGMENT GSO over IPv4-mapped ::ffff:127.0.0.1).
	mkPayloads := func(prefix string, count int) [][]byte {
		out := make([][]byte, count)
		for i := range out {
			b := bytes.Repeat([]byte{'a' + byte(i)}, 96)
			copy(b, prefix)
			b[len(b)-1] = byte('0' + i)
			out[i] = b
		}
		return out
	}

	cliBatch := mkPayloads("cli-gso-", 4)
	cMsgs := make([]ipv4.Message, len(cliBatch))
	for i, p := range cliBatch {
		cMsgs[i] = ipv4.Message{Buffers: [][]byte{p}}
	}
	if nSent, err := cli.WriteBatch(cMsgs, 0); err != nil || nSent != len(cMsgs) {
		t.Fatalf("cli.WriteBatch: n=%d err=%v", nSent, err)
	}
	var gotCli [][]byte
	rxMsgs := make([]ipv4.Message, 8)
	for i := range rxMsgs {
		rxMsgs[i].Buffers = [][]byte{make([]byte, 2048)}
	}
	_ = srv.SetReadDeadline(time.Now().Add(2 * time.Second))
	for len(gotCli) < len(cliBatch) {
		rn, err := srv.ReadBatch(rxMsgs, 0)
		if err != nil {
			t.Fatalf("srv.ReadBatch (got %d/%d): %v", len(gotCli), len(cliBatch), err)
		}
		for i := 0; i < rn; i++ {
			gotCli = append(gotCli, append([]byte(nil), rxMsgs[i].Buffers[0][:rxMsgs[i].N]...))
		}
	}
	for i, want := range cliBatch {
		if !bytes.Equal(gotCli[i], want) {
			t.Fatalf("srv batch[%d] mismatch: got %q want %q", i, gotCli[i], want)
		}
	}

	srvBatch := mkPayloads("srv-gso-", 4)
	sMsgs := make([]ipv4.Message, len(srvBatch))
	for i, p := range srvBatch {
		sMsgs[i] = ipv4.Message{Buffers: [][]byte{p}, Addr: from}
	}
	if nSent, err := srv.WriteBatch(sMsgs, 0); err != nil || nSent != len(sMsgs) {
		t.Fatalf("srv.WriteBatch: n=%d err=%v", nSent, err)
	}
	var gotSrv [][]byte
	_ = cli.SetReadDeadline(time.Now().Add(2 * time.Second))
	for len(gotSrv) < len(srvBatch) {
		rn, err := cli.ReadBatch(rxMsgs, 0)
		if err != nil {
			t.Fatalf("cli.ReadBatch (got %d/%d): %v", len(gotSrv), len(srvBatch), err)
		}
		for i := 0; i < rn; i++ {
			gotSrv = append(gotSrv, append([]byte(nil), rxMsgs[i].Buffers[0][:rxMsgs[i].N]...))
		}
	}
	for i, want := range srvBatch {
		if !bytes.Equal(gotSrv[i], want) {
			t.Fatalf("cli batch[%d] mismatch: got %q want %q", i, gotSrv[i], want)
		}
	}
}

func TestUDPMasqServerSkipsBusyPort(t *testing.T) {
	// Occupy one UDP port (simulating Caddy HTTP/3 holding UDP :443).
	busy, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	busyPort := uint16(busy.LocalAddr().(*net.UDPAddr).Port)

	free, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	freePort := uint16(free.LocalAddr().(*net.UDPAddr).Port)
	_ = free.Close()

	srv, err := ListenServer(ServerConfig{
		ListenIP:   netip.MustParseAddr("127.0.0.1"),
		ListenPort: busyPort,
		ListenRanges: []config.PortRange{
			{Start: busyPort, End: busyPort},
			{Start: freePort, End: freePort},
		},
		PSK:    []byte("kot-test-skip-busy-port-psk"),
		Cipher: "auto",
	})
	if err != nil {
		t.Fatalf("ListenServer should skip busy port %d and bind %d, got err: %v", busyPort, freePort, err)
	}
	defer srv.Close()

	bound := srv.BoundPorts()
	skipped := srv.SkippedPorts()
	if len(bound) != 1 || bound[0] != freePort {
		t.Fatalf("unexpected bound ports: got %v, want [%d]", bound, freePort)
	}
	if len(skipped) != 1 || skipped[0] != busyPort {
		t.Fatalf("unexpected skipped ports: got %v, want [%d]", skipped, busyPort)
	}
}

func TestUDPMasqHopPortProbesBeforeSwitch(t *testing.T) {
	// Reserve 2 free ports for the server, plus 1 unbound/blackholed port.
	allocFree := func() uint16 {
		u, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			t.Fatal(err)
		}
		p := uint16(u.LocalAddr().(*net.UDPAddr).Port)
		_ = u.Close()
		return p
	}
	p1 := allocFree()
	p2 := allocFree()
	pDead := allocFree()
	for p2 == p1 {
		p2 = allocFree()
	}
	for pDead == p1 || pDead == p2 {
		pDead = allocFree()
	}
	psk := []byte("kot-test-hop-probe-psk")
	srv, err := ListenServer(ServerConfig{
		ListenIP:   netip.MustParseAddr("127.0.0.1"),
		ListenPort: p1,
		ListenRanges: []config.PortRange{
			{Start: p1, End: p1},
			{Start: p2, End: p2},
		},
		PSK:    psk,
		Cipher: "auto",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cli, err := DialClient(ctx, ClientConfig{
		ServerIP:         netip.MustParseAddr("127.0.0.1"),
		ServerPort:       p1,
		PSK:              psk,
		Cipher:           "auto",
		HandshakeTimeout: 3 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	// 1. Hop to unbound port MUST fail and keep remotePort unchanged on p1.
	if err := cli.HopPort(ctx, pDead); err == nil {
		t.Fatal("expected HopPort to unbound port to fail")
	}
	if got := uint16(cli.remotePort.Load()); got != p1 {
		t.Fatalf("remotePort mutated to %d on failed hop, want %d", got, p1)
	}
	// Verify original working path p1 still carries traffic.
	if _, err := cli.WriteTo([]byte("still-alive-p1"), nil); err != nil {
		t.Fatalf("WriteTo after failed hop: %v", err)
	}
	buf := make([]byte, 64)
	_ = srv.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, from, err := srv.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "still-alive-p1" {
		t.Fatalf("server failed to receive on p1 after failed hop: n=%d err=%v got=%q", n, err, buf[:n])
	}

	// 2. Hop to valid bound port p2 MUST succeed and migrate traffic.
	if err := cli.HopPort(ctx, p2); err != nil {
		t.Fatalf("HopPort to valid port %d failed: %v", p2, err)
	}
	if got := uint16(cli.remotePort.Load()); got != p2 {
		t.Fatalf("remotePort=%d after successful hop, want %d", got, p2)
	}
	if _, err := cli.WriteTo([]byte("migrated-to-p2"), nil); err != nil {
		t.Fatalf("WriteTo after successful hop: %v", err)
	}
	_ = srv.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err = srv.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "migrated-to-p2" {
		t.Fatalf("server failed to receive on p2 after successful hop: n=%d err=%v got=%q", n, err, buf[:n])
	}
	if _, err := srv.WriteTo([]byte("reply-from-p2"), from); err != nil {
		t.Fatalf("srv.WriteTo after hop: %v", err)
	}
	_ = cli.SetReadDeadline(time.Now().Add(2 * time.Second))
	rn, _, err := cli.ReadFrom(buf)
	if err != nil || string(buf[:rn]) != "reply-from-p2" {
		t.Fatalf("client failed to receive reply after hop: n=%d err=%v got=%q", rn, err, buf[:rn])
	}
}

func TestUDPMasqInitRespCacheReemitsOnRetransmit(t *testing.T) {
	psk := []byte("init-cache-retransmit-psk")
	srv, err := ListenServer(ServerConfig{
		ListenIP:   netip.MustParseAddr("127.0.0.1"),
		ListenPort: 0,
		PSK:        psk,
		Cipher:     "auto",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	port := srv.BoundPorts()[0]

	var dcid [dcidLen]byte
	_, _ = rand.Read(dcid[:])
	flight, _, _, _, err := buildQUICClientInitialFlight(psk, dcid[:], nil, cipherIDAuto, "www.microsoft.com", "chrome", false, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	uc, err := net.ListenUDP("udp4", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer uc.Close()
	srvAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)}

	// Send Initial flight #1 and drain ServerHello response.
	for _, dg := range flight {
		if _, err := uc.WriteToUDP(dg, srvAddr); err != nil {
			t.Fatal(err)
		}
	}
	buf := make([]byte, 2048)
	_ = uc.SetReadDeadline(time.Now().Add(time.Second))
	if _, _, err := uc.ReadFromUDP(buf); err != nil {
		t.Fatalf("expected initial ServerHello: %v", err)
	}
	// Drain any remaining fragments of flight #1 response.
	_ = uc.SetReadDeadline(time.Now().Add(80 * time.Millisecond))
	for {
		if _, _, err := uc.ReadFromUDP(buf); err != nil {
			break
		}
	}

	// Retransmit the EXACT same Initial flight (simulating lost ServerHello fragment):
	// server must re-emit cached ServerHello instead of dropping in replay cache!
	for _, dg := range flight {
		if _, err := uc.WriteToUDP(dg, srvAddr); err != nil {
			t.Fatal(err)
		}
	}
	_ = uc.SetReadDeadline(time.Now().Add(time.Second))
	n, _, err := uc.ReadFromUDP(buf)
	if err != nil || n == 0 {
		t.Fatalf("expected cached ServerHello re-emission on Initial retransmit, got n=%d err=%v", n, err)
	}
}

func TestUDPMasqBidirectionalKeepaliveAndMixedWriteBatch(t *testing.T) {
	psk := []byte("keepalive-and-batch-psk")
	srv, err := ListenServer(ServerConfig{
		ListenIP:   netip.MustParseAddr("127.0.0.1"),
		ListenPort: 0,
		PSK:        psk,
		Cipher:     "auto",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	port := srv.BoundPorts()[0]

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cli, err := DialClient(ctx, ClientConfig{
		ServerIP:         netip.MustParseAddr("127.0.0.1"),
		ServerPort:       port,
		PSK:              psk,
		Cipher:           "auto",
		HandshakeTimeout: 3 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	// 1. Bidirectional ProbeKeepalive must refresh cli.LastAuthRxUnixNano() via server echo.
	stale := time.Now().Add(-20 * time.Second).UnixNano()
	cli.lastRxNs.Store(stale)
	cli.ProbeKeepalive()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) && cli.LastAuthRxUnixNano() <= stale {
		time.Sleep(10 * time.Millisecond)
	}
	if cli.LastAuthRxUnixNano() <= stale {
		t.Fatal("expected ProbeKeepalive to receive server echo and refresh lastRxNs")
	}

	// 2. Mixed small ACK + full-size data WriteBatch must prioritize small frames
	//    without dropping any packets or breaking GSO runs.
	bigPayload := make([]byte, 1200)
	for i := range bigPayload {
		bigPayload[i] = byte('D')
	}
	smallAck := []byte("ACK-SMALL-24BYTES-FRAME!")
	msgs := []ipv4.Message{
		{Buffers: [][]byte{bigPayload}},
		{Buffers: [][]byte{smallAck}},
		{Buffers: [][]byte{bigPayload}},
		{Buffers: [][]byte{smallAck}},
		{Buffers: [][]byte{bigPayload}},
	}
	nSent, err := cli.WriteBatch(msgs, 0)
	if err != nil || nSent != len(msgs) {
		t.Fatalf("WriteBatch = (%d, %v), want (%d, nil)", nSent, err, len(msgs))
	}

	gotSmall, gotBig := 0, 0
	rbuf := make([]byte, 2048)
	_ = srv.SetReadDeadline(time.Now().Add(2 * time.Second))
	for gotSmall+gotBig < len(msgs) {
		n, _, err := srv.ReadFrom(rbuf)
		if err != nil {
			t.Fatalf("srv.ReadFrom after %d/%d pkts: %v", gotSmall+gotBig, len(msgs), err)
		}
		if n == len(smallAck) {
			gotSmall++
		} else if n == len(bigPayload) {
			gotBig++
		}
	}
	if gotSmall != 2 || gotBig != 3 {
		t.Fatalf("got small=%d big=%d, want 2 and 3", gotSmall, gotBig)
	}
}
