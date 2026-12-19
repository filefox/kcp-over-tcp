package tunnel

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"kcp-over-tcp/internal/config"
	"kcp-over-tcp/internal/faketcp"
	"kcp-over-tcp/internal/rawlink"
)

type delayedWriteConn struct {
	net.Conn
	delay time.Duration
}

func (d *delayedWriteConn) Write(p []byte) (int, error) {
	if d.delay > 0 {
		time.Sleep(d.delay)
	}
	return d.Conn.Write(p)
}

func TestStripedConnOutOfOrderAndHalfClose(t *testing.T) {
	const numPipes = 3
	aPipes := make([]net.Conn, numPipes)
	bPipes := make([]net.Conn, numPipes)
	for i := 0; i < numPipes; i++ {
		c1, c2 := net.Pipe()
		if i == 0 {
			// Slow pipe 0 forces heavy out-of-order reassembly while pipes 1 & 2 race ahead.
			aPipes[i] = &delayedWriteConn{Conn: c1, delay: 8 * time.Millisecond}
		} else {
			aPipes[i] = c1
		}
		bPipes[i] = c2
	}

	scA := NewStripedConn(aPipes)
	scB := NewStripedConn(bPipes)
	defer scA.Close()
	defer scB.Close()

	// 4 MiB random payload
	payload := make([]byte, 4*1024*1024)
	if _, err := rand.Read(payload); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	wantSum := sha256.Sum256(payload)

	// Echo server on scB: read until EOF, then echo back and CloseWrite.
	var srvErr error
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		data, err := io.ReadAll(scB)
		if err != nil {
			srvErr = err
			return
		}
		if _, err := scB.Write(data); err != nil {
			srvErr = err
			return
		}
		if err := scB.CloseWrite(); err != nil {
			srvErr = err
			return
		}
	}()

	// Write payload from A in irregular chunk sizes, then half-close.
	var writeErr error
	wg.Add(1)
	go func() {
		defer wg.Done()
		pos := 0
		step := 17777
		for pos < len(payload) {
			end := pos + step
			if end > len(payload) {
				end = len(payload)
			}
			if _, err := scA.Write(payload[pos:end]); err != nil {
				writeErr = err
				return
			}
			pos = end
		}
		if err := scA.CloseWrite(); err != nil {
			writeErr = err
		}
	}()

	got, err := io.ReadAll(scA)
	wg.Wait()
	if err != nil {
		t.Fatalf("client ReadAll: %v", err)
	}
	if writeErr != nil {
		t.Fatalf("client Write/CloseWrite: %v", writeErr)
	}
	if srvErr != nil {
		t.Fatalf("server echo: %v", srvErr)
	}
	if len(got) != len(payload) {
		t.Fatalf("len mismatch: got %d want %d", len(got), len(payload))
	}
	gotSum := sha256.Sum256(got)
	if gotSum != wantSum {
		t.Fatalf("SHA-256 mismatch across out-of-order striped pipes")
	}
}

func TestStripedConnPartialPipeEOF(t *testing.T) {
	c1a, c1b := net.Pipe()
	c2a, c2b := net.Pipe()

	scRecv := NewStripedConn([]net.Conn{c1b, c2b})
	defer scRecv.Close()

	// Manually push seq 1 on pipe 1 and close pipe 1 immediately (EOF),
	// then delay 30ms before pushing seq 0 and FIN (seq 2) on pipe 0.
	go func() {
		f1 := getStripeFrame(5)
		clear(f1[:8])
		copy(f1[8:], "world")
		f1[3] = 1
		f1[7] = 5
		_, _ = c2a.Write(f1)
		_ = c2a.Close() // Pipe 1 hits EOF before seq 0 arrives on pipe 0!

		time.Sleep(30 * time.Millisecond)
		f0 := getStripeFrame(6)
		clear(f0[:8])
		copy(f0[8:], "hello ")
		f0[3] = 0
		f0[7] = 6
		_, _ = c1a.Write(f0)

		fin := getStripeFrame(0)
		clear(fin[:8])
		fin[3] = 2
		_, _ = c1a.Write(fin)
		_ = c1a.Close()
	}()

	got, err := io.ReadAll(scRecv)
	if err != nil {
		t.Fatalf("ReadAll failed on partial pipe EOF: %v", err)
	}
	if string(got) != "hello world" {
		t.Fatalf("got %q want %q", string(got), "hello world")
	}
}

func TestStripedTunnelE2EAndBackwardsCompat(t *testing.T) {
	cliLink, srvLink := rawlink.NewMockPair()

	cliEnv := rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       netip.MustParseAddr("192.168.100.10"),
		LocalMAC:      [6]byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x55},
		GatewayMAC:    [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
	}
	srvEnv := rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       netip.MustParseAddr("203.0.113.10"),
		LocalMAC:      [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
	}

	srvCfg, err := config.Parse([]byte("psk: stripe-e2e-psk\nserver_addr: 203.0.113.10:443\nlisten_addr: 203.0.113.10:443\n"))
	if err != nil {
		t.Fatalf("config.Parse server: %v", err)
	}
	srvCfg.KCP.Mode = "brutal"
	srvCfg.KCP.DataShards = 10
	srvCfg.KCP.ParityShards = 3

	srvConn, err := faketcp.ListenServer(srvLink, faketcp.ServerConfig{
		Env:            srvEnv,
		ListenPort:     443,
		PSK:            []byte(srvCfg.PSK),
		Cipher:         srvCfg.Cipher,
		VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("ListenServer: %v", err)
	}

	srv, err := NewServer(srvConn, srvCfg, func(stream net.Conn) {
		defer stream.Close()
		_, _ = io.Copy(stream, stream)
		if cw, ok := stream.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.Serve(ctx) }()
	defer srv.Close()

	mux := faketcp.NewClientMux(cliLink, true)
	defer mux.Close()
	defer srvLink.Close()

	dialFn := func(dctx context.Context) (*faketcp.ClientConn, error) {
		return faketcp.DialClientOnMux(dctx, mux, faketcp.ClientConfig{
			Env:              cliEnv,
			ServerIP:         srvEnv.LocalIP,
			ServerPort:       443,
			PSK:              []byte(srvCfg.PSK),
			Cipher:           srvCfg.Cipher,
			VerifyChecksum:   true,
			HandshakeTimeout: 4 * time.Second,
		})
	}

	// 1. Striped client (stripe_conns: 3)
	stripedCfg, err := config.Parse([]byte("psk: stripe-e2e-psk\nserver_addr: 203.0.113.10:443\nstripe_conns: 3\n"))
	if err != nil {
		t.Fatalf("config.Parse striped: %v", err)
	}
	stripedCfg.KCP = srvCfg.KCP
	stripedPool, err := NewClientPool(dialFn, stripedCfg, nil)
	if err != nil {
		t.Fatalf("NewClientPool striped: %v", err)
	}
	defer stripedPool.Close()

	// 2. Legacy un-striped client (stripe_conns: 0) hitting the exact same server
	legacyCfg, err := config.Parse([]byte("psk: stripe-e2e-psk\nserver_addr: 203.0.113.10:443\nconn_num: 1\n"))
	if err != nil {
		t.Fatalf("config.Parse legacy: %v", err)
	}
	legacyCfg.KCP = srvCfg.KCP
	legacyPool, err := NewClientPool(dialFn, legacyCfg, nil)
	if err != nil {
		t.Fatalf("NewClientPool legacy: %v", err)
	}
	defer legacyPool.Close()

	// Verify striped 1 MiB echo (starts with 0x01 like SOCKS5/VLESS header byte).
	stStriped, err := stripedPool.OpenStream(ctx)
	if err != nil {
		t.Fatalf("striped OpenStream: %v", err)
	}
	payload := make([]byte, 1024*1024)
	payload[0] = 0x01
	_, _ = rand.Read(payload[1:])

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, _ = stStriped.Write(payload)
		if cw, ok := stStriped.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	echoed, err := io.ReadAll(stStriped)
	wg.Wait()
	_ = stStriped.Close()
	if err != nil {
		t.Fatalf("striped ReadAll: %v", err)
	}
	if !bytes.Equal(echoed, payload) {
		t.Fatalf("striped payload mismatch: got %d want %d", len(echoed), len(payload))
	}

	// Verify legacy un-striped stream (starts with 0x01, handled by prefixConn on server).
	stLegacy, err := legacyPool.OpenStream(ctx)
	if err != nil {
		t.Fatalf("legacy OpenStream: %v", err)
	}
	legacyMsg := append([]byte{0x01}, []byte("legacy-unstriped-stream-payload")...)
	if _, err := stLegacy.Write(legacyMsg); err != nil {
		t.Fatalf("legacy Write: %v", err)
	}
	gotLegacy := make([]byte, len(legacyMsg))
	if _, err := io.ReadFull(stLegacy, gotLegacy); err != nil {
		t.Fatalf("legacy ReadFull: %v", err)
	}
	_ = stLegacy.Close()
	if !bytes.Equal(gotLegacy, legacyMsg) {
		t.Fatalf("legacy payload mismatch: got %q want %q", gotLegacy, legacyMsg)
	}
}

func TestStripedConnOpportunisticReinjectAndStaleDuplicateDiscard(t *testing.T) {
	// Pipe 0 simulates a stalled KCP pipe (high inFlight + delayed delivery),
	// Pipe 1 is a clean fast sibling pipe.
	a0, b0 := net.Pipe()
	a1, b1 := net.Pipe()
	p0Delay := &delayedWriteConn{Conn: a0, delay: 220 * time.Millisecond}
	p1Fast := &delayedWriteConn{Conn: a1, delay: 1 * time.Millisecond}

	inFlight0 := 0
	inFlight1 := 0
	var loadMu sync.Mutex
	loadFns := []func() int{
		func() int { loadMu.Lock(); defer loadMu.Unlock(); return inFlight0 },
		func() int { loadMu.Lock(); defer loadMu.Unlock(); return inFlight1 },
	}

	scSend := NewStripedConnWithLoad([]net.Conn{p0Delay, p1Fast}, loadFns)
	scSend.SetReinject(true)
	scRecv := NewStripedConn([]net.Conn{b0, b1})
	defer scSend.Close()
	defer scRecv.Close()

	// Write chunk 0 -> lands on pipe 0 (delayed 220ms).
	chunk0 := bytes.Repeat([]byte("CHUNK-ZERO-STALLED-"), 1024)
	if _, err := scSend.Write(chunk0); err != nil {
		t.Fatalf("write chunk0: %v", err)
	}

	// Simulate pipe 0 stalling (inFlight spikes to 500) after >120ms while pipe 1 is healthy (0).
	time.Sleep(140 * time.Millisecond)
	loadMu.Lock()
	inFlight0 = 500
	loadMu.Unlock()

	// Write chunk 1 -> triggers pickLeastLoadedPipe + opportunistic reinject of chunk 0 onto pipe 1!
	chunk1 := bytes.Repeat([]byte("CHUNK-ONE-HEALTHY--"), 1024)
	if _, err := scSend.Write(chunk1); err != nil {
		t.Fatalf("write chunk1: %v", err)
	}
	go func() { _ = scSend.CloseWrite() }()

	got, err := io.ReadAll(scRecv)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	want := append(append([]byte(nil), chunk0...), chunk1...)
	if !bytes.Equal(got, want) {
		t.Fatalf("payload mismatch: got %d bytes, want %d bytes", len(got), len(want))
	}
	if scSend.ReinjectCount() == 0 {
		t.Fatalf("expected opportunistic reinject to fire on stalled pipe, got ReinjectCount=0")
	}

	// Allow late duplicate from pipe 0 to arrive and verify rxBuffered stays 0 (no stale-seq leak).
	time.Sleep(150 * time.Millisecond)
	scRecv.rxMu.Lock()
	leaked := scRecv.rxBuffered
	scRecv.rxMu.Unlock()
	if leaked != 0 {
		t.Fatalf("stale duplicate chunk leaked %d bytes in rxBuffered, want 0", leaked)
	}
}

func TestWarmStreamUnlocksSmuxWindowE2E(t *testing.T) {
	for _, stripeN := range []int{1, 3} {
		name := "unstriped"
		if stripeN > 1 {
			name = "striped"
		}
		t.Run(name, func(t *testing.T) {
			cliLink, srvLink := rawlink.NewMockPair()
			cliEnv := rawlink.NetEnv{
				InterfaceName: "eth0",
				LocalIP:       netip.MustParseAddr("192.168.100.20"),
				LocalMAC:      [6]byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x88},
				GatewayMAC:    [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
			}
			srvEnv := rawlink.NetEnv{
				InterfaceName: "eth0",
				LocalIP:       netip.MustParseAddr("203.0.113.20"),
				LocalMAC:      [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
			}
			srvCfg, _ := config.Parse([]byte("psk: warm-psk\nserver_addr: 203.0.113.20:443\nlisten_addr: 203.0.113.20:443\nkcp:\n  mode: brutal\n  bandwidth_mbps: 200\n"))
			srvConn, err := faketcp.ListenServer(srvLink, faketcp.ServerConfig{
				Env: srvEnv, ListenPort: 443, PSK: []byte(srvCfg.PSK), Cipher: srvCfg.Cipher, VerifyChecksum: true,
			})
			if err != nil {
				t.Fatalf("ListenServer: %v", err)
			}
			srv, err := NewServer(srvConn, srvCfg, func(stream net.Conn) {
				defer stream.Close()
				_, _ = io.Copy(stream, stream)
				if cw, ok := stream.(interface{ CloseWrite() error }); ok {
					_ = cw.CloseWrite()
				}
			})
			if err != nil {
				t.Fatalf("NewServer: %v", err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			go func() { _ = srv.Serve(ctx) }()
			defer srv.Close()

			mux := faketcp.NewClientMux(cliLink, true)
			defer mux.Close()
			defer srvLink.Close()

			cliCfg, _ := config.Parse([]byte("psk: warm-psk\nserver_addr: 203.0.113.20:443\nkcp:\n  mode: brutal\n  bandwidth_mbps: 200\n"))
			cliCfg.StripeConns = stripeN
			if stripeN > 1 {
				cliCfg.ConnNum = stripeN
			}
			pool, err := NewClientPool(func(dctx context.Context) (*faketcp.ClientConn, error) {
				return faketcp.DialClientOnMux(dctx, mux, faketcp.ClientConfig{
					Env: cliEnv, ServerIP: srvEnv.LocalIP, ServerPort: 443,
					PSK: []byte(cliCfg.PSK), Cipher: cliCfg.Cipher, VerifyChecksum: true, HandshakeTimeout: 4 * time.Second,
				})
			}, cliCfg, nil)
			if err != nil {
				t.Fatalf("NewClientPool: %v", err)
			}
			defer pool.Close()

			// First OpenStream dials slots and triggers capWarmStream background pre-warming.
			st0, err := pool.OpenStream(ctx)
			if err != nil {
				t.Fatalf("OpenStream 0: %v", err)
			}
			_, _ = st0.Write([]byte{0x01, 'P', 'I', 'N', 'G'})
			var pingBuf [5]byte
			if _, err := io.ReadFull(st0, pingBuf[:]); err != nil {
				t.Fatalf("ReadFull 0: %v", err)
			}
			_ = st0.Close()

			// Wait for warmerLoop to populate at least 1 pre-warmed entry.
			dl := time.Now().Add(2 * time.Second)
			for time.Now().Before(dl) && len(pool.warmCh) == 0 {
				time.Sleep(15 * time.Millisecond)
			}
			if len(pool.warmCh) == 0 {
				t.Fatalf("expected warmCh to contain pre-warmed stream(s) for stripeN=%d", stripeN)
			}

			// Next OpenStream pops the pre-warmed stream and transfers 2 MiB cleanly.
			st1, err := pool.OpenStream(ctx)
			if err != nil {
				t.Fatalf("OpenStream 1 (warm): %v", err)
			}
			payload := make([]byte, 2*1024*1024)
			_, _ = rand.Read(payload[1:])
			payload[0] = 0x01
			go func() {
				_, _ = st1.Write(payload)
				if cw, ok := st1.(interface{ CloseWrite() error }); ok {
					_ = cw.CloseWrite()
				}
			}()
			got, err := io.ReadAll(st1)
			_ = st1.Close()
			if err != nil {
				t.Fatalf("ReadAll 1: %v", err)
			}
			if !bytes.Equal(got, payload) {
				t.Fatalf("warm stream echo mismatch: got %d want %d", len(got), len(payload))
			}
		})
	}
}
