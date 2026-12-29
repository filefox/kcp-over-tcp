package tunnel

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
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
			cliCfg.StripeConns = config.StripeConnsSetting(stripeN)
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

func TestStripedConnReinjectPolicyGate(t *testing.T) {
	a0, b0 := net.Pipe()
	a1, b1 := net.Pipe()
	p0Delay := &delayedWriteConn{Conn: a0, delay: 220 * time.Millisecond}
	p1Fast := &delayedWriteConn{Conn: a1, delay: 1 * time.Millisecond}

	inFlight0 := 0
	var loadMu sync.Mutex
	loadFns := []func() int{
		func() int { loadMu.Lock(); defer loadMu.Unlock(); return inFlight0 },
		func() int { return 0 },
	}

	scSend := NewStripedConnWithLoad([]net.Conn{p0Delay, p1Fast}, loadFns)
	scSend.SetReinject(true)
	scSend.SetReinjectPolicy(func() (bool, time.Duration) { return false, 120 * time.Millisecond })
	scRecv := NewStripedConn([]net.Conn{b0, b1})
	defer scSend.Close()
	defer scRecv.Close()

	chunk := bytes.Repeat([]byte("POLICY-GATE-"), 512)
	_, _ = scSend.Write(chunk)
	time.Sleep(140 * time.Millisecond)
	loadMu.Lock()
	inFlight0 = 500
	loadMu.Unlock()
	_, _ = scSend.Write(chunk)
	go func() { _ = scSend.CloseWrite() }()
	_, _ = io.ReadAll(scRecv)
	if scSend.ReinjectCount() != 0 {
		t.Fatalf("expected policy allow=false to block reinject, got ReinjectCount=%d", scSend.ReinjectCount())
	}

	// Verify RTT-scaled minStallAge blocks reinject before minAge elapses.
	c0, d0 := net.Pipe()
	c1, d1 := net.Pipe()
	sc2 := NewStripedConnWithLoad([]net.Conn{&delayedWriteConn{Conn: c0, delay: 220 * time.Millisecond}, c1}, loadFns)
	sc2.SetReinject(true)
	sc2.SetReinjectPolicy(func() (bool, time.Duration) { return true, 400 * time.Millisecond })
	sc2Recv := NewStripedConn([]net.Conn{d0, d1})
	defer sc2.Close()
	defer sc2Recv.Close()

	loadMu.Lock()
	inFlight0 = 0
	loadMu.Unlock()
	_, _ = sc2.Write(chunk)
	time.Sleep(150 * time.Millisecond)
	loadMu.Lock()
	inFlight0 = 500
	loadMu.Unlock()
	_, _ = sc2.Write(chunk)
	go func() { _ = sc2.CloseWrite() }()
	_, _ = io.ReadAll(sc2Recv)
	if sc2.ReinjectCount() != 0 {
		t.Fatalf("expected minStallAge=400ms to suppress reinject at 150ms, got %d", sc2.ReinjectCount())
	}
}

func TestClientPoolAutoStripeLossAndCongestion(t *testing.T) {
	cliCfg, err := config.Parse([]byte(`
psk: auto-stripe-psk
server_addr: 203.0.113.55:443
kcp:
  mode: brutal
  bandwidth_mbps: 250
  data_shards: 10
  parity_shards: 3
`))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if !cliCfg.AutoStripeEnabled() {
		t.Fatal("expected AutoStripeEnabled()==true when stripe_conns omitted")
	}
	pool, err := NewClientPool(func(ctx context.Context) (*faketcp.ClientConn, error) {
		return nil, context.Canceled
	}, cliCfg, nil)
	if err != nil {
		t.Fatalf("NewClientPool: %v", err)
	}
	defer pool.Close()

	if len(pool.slots) != autoStripeMax {
		t.Fatalf("expected %d lazy slots allocated, got %d", autoStripeMax, len(pool.slots))
	}
	// No sample -> 1 pipe.
	if got := pool.activeStripeConns(); got != 1 {
		t.Fatalf("no sample expected 1 pipe, got %d", got)
	}

	// Attach a hostPacer in pool.hostPacers and drive transitions.
	pacer := WrapBrutalPacketConnShared(&stubPacketConn{}, cliCfg.KCP, pool.hostPacers).(*PacedPacketConn)
	defer pacer.Close()
	addr := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 55), Port: 443}
	hp := pacer.getPeer(addr).host

	setState := func(loss float64, capMbps float64, srttMs int32, congested bool) {
		hp.mu.Lock()
		hp.rxRawLossEWMA = loss
		hp.rxLossHasSample.Store(true)
		hp.knownWireCapBps = capMbps * 1_000_000.0 / 8.0
		hp.lastSRTTMs = srttMs
		hp.congested = congested
		hp.mu.Unlock()
	}

	// 1. Clean 0% loss -> 1 pipe.
	setState(0.0, 250, 0, false)
	if got := pool.activeStripeConns(); got != 1 {
		t.Fatalf("0%% loss expected 1 pipe, got %d", got)
	}

	// 2. 5% loss on 250M -> 2 pipes.
	setState(0.05, 250, 0, false)
	if got := pool.activeStripeConns(); got != 2 {
		t.Fatalf("5%% loss expected 2 pipes, got %d", got)
	}

	// 3. 10% loss on 250M -> 3 pipes.
	setState(0.10, 250, 0, false)
	if got := pool.activeStripeConns(); got != 3 {
		t.Fatalf("10%% loss on 250M expected 3 pipes, got %d", got)
	}

	// 4. Expanded autoStripeMax (up to 8 pipes) on high-capacity lossy routes.
	setState(0.10, 400, 120, false)
	if got := pool.activeStripeConns(); got != 4 {
		t.Fatalf("10%% loss on 400M expected 4 pipes, got %d", got)
	}
	setState(0.15, 500, 120, false)
	if got := pool.activeStripeConns(); got != 6 {
		t.Fatalf("15%% loss on 500M expected 6 pipes, got %d", got)
	}
	setState(0.20, 600, 120, false)
	if got := pool.activeStripeConns(); got != 8 {
		t.Fatalf("20%% loss on 600M expected 8 pipes, got %d", got)
	}
	// Step-down hysteresis holds 8 pipes inside the 13%..18% band.
	setState(0.14, 600, 120, false)
	if got := pool.activeStripeConns(); got != 8 {
		t.Fatalf("14%% loss on 600M should hold 8 pipes (hysteresis), got %d", got)
	}
	// Hold timer blocks non-congested step-down for 15s even below 13%.
	setState(0.11, 600, 120, false)
	if got := pool.activeStripeConns(); got != 8 {
		t.Fatalf("11%% loss within 15s hold should stay at 8 pipes, got %d", got)
	}

	// 5. High-RTT high-BDP route with light loss (e.g. trans-Pacific 170ms, 600M).
	setState(0.0, 600, 170, true) // reset cur to 1 via congestion
	if got := pool.activeStripeConns(); got != 1 {
		t.Fatalf("congested expected immediate drop to 1 pipe, got %d", got)
	}
	// Very light loss (0.5%) on high-BDP (600M/170ms) scales straight to 3 pipes (not 6/8).
	setState(0.005, 600, 170, false)
	if got := pool.activeStripeConns(); got != 3 {
		t.Fatalf("0.5%% loss on 600M/170ms expected 3 pipes, got %d", got)
	}
	// Hysteresis holds 3 pipes down to 0.1%.
	setState(0.0015, 600, 170, false)
	if got := pool.activeStripeConns(); got != 3 {
		t.Fatalf("0.15%% loss on 600M/170ms should hold 3 pipes (hysteresis), got %d", got)
	}
	// Low-RTT (<100ms) with 0.5% loss stays at 1 pipe.
	setState(0.0, 600, 50, true)
	if got := pool.activeStripeConns(); got != 1 {
		t.Fatalf("congested reset expected 1 pipe, got %d", got)
	}
	setState(0.005, 600, 50, false)
	if got := pool.activeStripeConns(); got != 1 {
		t.Fatalf("0.5%% loss on low-RTT 600M/50ms expected 1 pipe, got %d", got)
	}
	// Restore high-BDP light/moderate loss checks.
	setState(0.02, 600, 170, false)
	if got := pool.activeStripeConns(); got != 3 {
		t.Fatalf("2%% loss on 600M/170ms expected 3 pipes, got %d", got)
	}
	setState(0.032, 600, 170, false)
	if got := pool.activeStripeConns(); got != 4 {
		t.Fatalf("3.2%% loss on 600M/170ms expected 4 pipes, got %d", got)
	}

	// 6. Congestion -> immediately drops to 1 pipe (bypasses 3s step-down hold).
	setState(0.10, 250, 0, true)
	if got := pool.activeStripeConns(); got != 1 {
		t.Fatalf("congested expected immediate drop to 1 pipe, got %d", got)
	}

	// 7. Low capacity (<80 Mbps) -> stays at 1 pipe even at 15% loss.
	setState(0.15, 50, 0, false)
	if got := pool.activeStripeConns(); got != 1 {
		t.Fatalf("50M cap with 15%% loss expected 1 pipe, got %d", got)
	}

	// 8. Interactive low-rate traffic (<2 Mbps recent sample) stays at 1 pipe even on 600M/18% loss.
	hp.mu.Lock()
	hp.lastTxBps = 64 * 1024
	hp.lastTxAt = time.Now()
	hp.lastRxBps = 128 * 1024
	hp.lastRxAt = time.Now()
	hp.mu.Unlock()
	setState(0.18, 600, 120, false)
	if got := pool.activeStripeConns(); got != 1 {
		t.Fatalf("interactive <2 Mbps traffic expected 1 pipe, got %d", got)
	}
	// Stale rate samples (>3s idle gap after prior traffic) must remain at 1 pipe (no 1<->N flapping).
	hp.mu.Lock()
	hp.lastTxAt = time.Now().Add(-5 * time.Second)
	hp.lastRxAt = time.Now().Add(-5 * time.Second)
	hp.mu.Unlock()
	if got := pool.activeStripeConns(); got != 1 {
		t.Fatalf("idle gap after low-rate traffic expected 1 pipe (no flapping), got %d", got)
	}
	// Once bulk traffic ramps (>=2 Mbps), auto-stripe immediately scales up.
	hp.mu.Lock()
	hp.lastRxBps = 4 * 1024 * 1024
	hp.lastRxAt = time.Now()
	hp.mu.Unlock()
	if got := pool.activeStripeConns(); got != 8 {
		t.Fatalf("bulk >=2 Mbps traffic at 18%% loss on 600M expected 8 pipes, got %d", got)
	}
	// Idle gap shortly after bulk traffic on a high-loss/high-RTT link holds striped pipes for 45s.
	hp.mu.Lock()
	hp.lastTxAt = time.Now().Add(-5 * time.Second)
	hp.lastRxAt = time.Now().Add(-5 * time.Second)
	hp.mu.Unlock()
	pool.autoStripeMu.Lock()
	pool.lastStripeChange = time.Now().Add(-16 * time.Second)
	pool.autoStripeMu.Unlock()
	if got := pool.activeStripeConns(); got != 8 {
		t.Fatalf("short idle gap after bulk on high-loss/RTT link expected hold at 8 pipes, got %d", got)
	}
	// Once 90s elapse since last bulk traffic, auto-stripe steps back down to 1 pipe and stays at 1.
	pool.autoStripeMu.Lock()
	pool.lastStripeBulkAt = time.Now().Add(-60 * time.Second)
	pool.autoStripeMu.Unlock()
	if got := pool.activeStripeConns(); got != 8 {
		t.Fatalf("60s idle gap after bulk on high-loss/RTT link expected hold at 8 pipes, got %d", got)
	}
	pool.autoStripeMu.Lock()
	pool.lastStripeBulkAt = time.Now().Add(-91 * time.Second)
	pool.autoStripeMu.Unlock()
	if got := pool.activeStripeConns(); got != 1 {
		t.Fatalf("idle gap >=90s after bulk traffic expected drop to 1 pipe, got %d", got)
	}
	if got := pool.activeStripeConns(); got != 1 {
		t.Fatalf("subsequent idle check must stay at 1 pipe (no flapping), got %d", got)
	}
}

func TestAutoStripeColdSeedAndBurstGuard(t *testing.T) {
	cliCfg, err := config.Parse([]byte(`
mode: client
psk: "test-psk-auto-stripe-cold"
cipher: aes-128-gcm
server_addr: "203.0.113.56:443"
kcp:
  mode: brutal
  bandwidth_mbps: 600
  data_shards: 10
  parity_shards: 3
`))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	pool, err := NewClientPool(func(ctx context.Context) (*faketcp.ClientConn, error) {
		return nil, context.Canceled
	}, cliCfg, nil)
	if err != nil {
		t.Fatalf("NewClientPool: %v", err)
	}
	defer pool.Close()

	pacer := WrapBrutalPacketConnShared(&stubPacketConn{}, cliCfg.KCP, pool.hostPacers).(*PacedPacketConn)
	defer pacer.Close()
	addr := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 56), Port: 443}
	pacer.SeedHostRXLoss(addr, 0.25)
	hp := pacer.getPeer(addr).host
	hp.mu.Lock()
	hp.knownWireCapBps = 600 * 1_000_000.0 / 8.0
	hp.mu.Unlock()

	// Seeded loss with zero live rate sample must stay at 1 pipe (no cold-start jump).
	if got := pool.activeStripeConns(); got != 1 {
		t.Fatalf("cold-start seeded loss expected 1 pipe, got %d", got)
	}

	// Single 250ms HTTP probe burst in 2..8 Mbps (bulkRateStreak=1) must stay at 1 pipe.
	hp.mu.Lock()
	hp.lastRxBps = 512 * 1024
	hp.lastRxAt = time.Now()
	hp.bulkRateStreak = 1
	hp.mu.Unlock()
	if got := pool.activeStripeConns(); got != 1 {
		t.Fatalf("single 4 Mbps burst expected 1 pipe, got %d", got)
	}

	// Second consecutive window >=2 Mbps (bulkRateStreak=2) unlocks multi-pipe scaling.
	hp.mu.Lock()
	hp.bulkRateStreak = 2
	hp.mu.Unlock()
	if got := pool.activeStripeConns(); got != 8 {
		t.Fatalf("sustained 4 Mbps at 25%% loss on 600M expected 8 pipes, got %d", got)
	}
}

func TestAutoStripeBandwidthUtilizationAndMarginalGain(t *testing.T) {
	const mbps = 1_000_000.0 / 8.0
	cliCfg, err := config.Parse([]byte(`
mode: client
psk: "test-psk-auto-stripe-bw"
cipher: aes-128-gcm
server_addr: "203.0.113.57:443"
kcp:
  mode: brutal
  bandwidth_mbps: 600
  max_bandwidth_mbps: 1000
  data_shards: 10
  parity_shards: 3
`))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	pool, err := NewClientPool(func(ctx context.Context) (*faketcp.ClientConn, error) {
		return nil, context.Canceled
	}, cliCfg, nil)
	if err != nil {
		t.Fatalf("NewClientPool: %v", err)
	}
	defer pool.Close()

	pacer := WrapBrutalPacketConnShared(&stubPacketConn{}, cliCfg.KCP, pool.hostPacers).(*PacedPacketConn)
	defer pacer.Close()
	addr := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 57), Port: 443}
	hp := pacer.getPeer(addr).host

	set := func(loss, liveMbps, maxCapMbps float64, srttMs int32) {
		now := time.Now()
		hp.mu.Lock()
		hp.rxRawLossEWMA = loss
		hp.rxLossHasSample.Store(true)
		hp.explicitMax = true
		hp.probeMaxBps = maxCapMbps * mbps
		hp.ceilingTargetBps = maxCapMbps * mbps
		hp.knownWireCapBps = 0
		hp.effectiveTargetBps = maxCapMbps * mbps
		hp.lastSRTTMs = srttMs
		hp.congested = false
		hp.lastRxBps = liveMbps * mbps
		hp.lastRxAt = now
		hp.bulkRateStreak = 2
		hp.mu.Unlock()
	}
	resetPool := func() {
		pool.autoStripeMu.Lock()
		pool.curAutoStripe.Store(1)
		pool.lastStripeChange = time.Time{}
		pool.bwStripePrevPipes = 0
		pool.bwStripePrevRateMbps = 0
		pool.bwStripeSteppedAt = time.Time{}
		pool.bwStripeCeiling = 0
		pool.bwStripeCeilingUntil = time.Time{}
		pool.autoStripeMu.Unlock()
	}

	// (a) High-RTT clean optimized route (optimized 1G trans-Pacific route): 0% loss, srtt=171ms, MaxCap=1000M, bulk 60 Mbps -> 1 -> 3.
	set(0.0, 60, 1000, 171)
	if got := pool.activeStripeConns(); got != 3 {
		t.Fatalf("(a) high-RTT 0%% loss 60/1000M expected 3 pipes, got %d", got)
	}

	// (b) Marginal gain confirmed (+183% >= +15%) after >=3s/4s -> 3 -> 4 -> 6.
	pool.autoStripeMu.Lock()
	pool.bwStripeSteppedAt = time.Now().Add(-5 * time.Second)
	pool.autoStripeMu.Unlock()
	set(0.0, 170, 1000, 171)
	if got := pool.activeStripeConns(); got != 4 {
		t.Fatalf("(b1) confirmed 60->170 Mbps (util=17%%) expected 3->4 pipes, got %d", got)
	}
	pool.autoStripeMu.Lock()
	pool.bwStripeSteppedAt = time.Now().Add(-5 * time.Second)
	pool.autoStripeMu.Unlock()
	set(0.0, 225, 1000, 171)
	if got := pool.activeStripeConns(); got != 6 {
		t.Fatalf("(b2) confirmed 170->225 Mbps (util=22.5%%) expected 4->6 pipes, got %d", got)
	}

	// (c) Marginal gain NOT met (+2% < +15%) -> immediately reverts 6 -> 4 (bypassing 15s hold) and pins ceiling=4.
	pool.autoStripeMu.Lock()
	pool.bwStripeSteppedAt = time.Now().Add(-4 * time.Second)
	pool.lastStripeChange = time.Now()
	pool.autoStripeMu.Unlock()
	set(0.0, 230, 1000, 171)
	if got := pool.activeStripeConns(); got != 4 {
		t.Fatalf("(c1) flat 225->230 Mbps expected immediate revert 6->4, got %d", got)
	}
	pool.autoStripeMu.Lock()
	pool.bwStripeSteppedAt = time.Now().Add(-5 * time.Second)
	ceil := pool.bwStripeCeiling
	pool.autoStripeMu.Unlock()
	if ceil != 4 {
		t.Fatalf("(c2) expected bwStripeCeiling=4, got %d", ceil)
	}
	if got := pool.activeStripeConns(); got != 4 {
		t.Fatalf("(c3) subsequent call under ceiling=4 expected 4 pipes, got %d", got)
	}

	// (d) Already saturated small port (small 200M port): MaxCap=200M, live=124 Mbps (util=62% >= 55%), srtt=38ms -> stays 1.
	resetPool()
	set(0.0, 124, 200, 38)
	if got := pool.activeStripeConns(); got != 1 {
		t.Fatalf("(d) saturated 124/200M at 38ms expected 1 pipe, got %d", got)
	}

	// (e) Low-rate streaming (<16 Mbps) on 1000M/40ms/0% -> stays 1.
	resetPool()
	set(0.0, 5, 1000, 40)
	if got := pool.activeStripeConns(); got != 1 {
		t.Fatalf("(e) low-rate 5/1000M at 40ms expected 1 pipe, got %d", got)
	}

	// (f) Under-utilized high-RTT 200M port: live=64 Mbps (util=32% < 55%), srtt=158ms -> 1 -> 2.
	resetPool()
	set(0.0, 64, 200, 158)
	if got := pool.activeStripeConns(); got != 2 {
		t.Fatalf("(f) under-utilized 64/200M at 158ms expected 1->2 pipes, got %d", got)
	}

	// (g) Low-RTT (35ms) lossy (2.5%) link at cur=4, live=39/1000M must NOT expand 4->6 via bwWant.
	resetPool()
	pool.autoStripeMu.Lock()
	pool.curAutoStripe.Store(4)
	pool.lastStripeChange = time.Now()
	pool.autoStripeMu.Unlock()
	set(0.025, 39, 1000, 35)
	if got := pool.activeStripeConns(); got != 4 {
		t.Fatalf("(g) low-RTT 35ms with 2.5%% loss at cur=4 must NOT expand via bwWant, got %d", got)
	}
}

func TestClientPoolAutoStripeNonBlockingExpansion(t *testing.T) {
	cliLink, srvLink := rawlink.NewMockPair()
	cliEnv := rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       netip.MustParseAddr("192.168.100.41"),
		LocalMAC:      [6]byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x91},
		GatewayMAC:    [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
	}
	srvEnv := rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       netip.MustParseAddr("203.0.113.41"),
		LocalMAC:      [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
	}
	srvCfg, _ := config.Parse([]byte("psk: nb-stripe-psk\nserver_addr: 203.0.113.41:443\nlisten_addr: 203.0.113.41:443\nkcp:\n  mode: brutal\n  bandwidth_mbps: 250\n"))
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

	cliCfg, _ := config.Parse([]byte("psk: nb-stripe-psk\nserver_addr: 203.0.113.41:443\nkcp:\n  mode: brutal\n  bandwidth_mbps: 250\n  fec_memory_path: none\n"))
	var dialCount atomic.Int32
	pool, err := NewClientPool(func(dctx context.Context) (*faketcp.ClientConn, error) {
		if dialCount.Add(1) > 1 {
			select {
			case <-time.After(400 * time.Millisecond):
			case <-dctx.Done():
				return nil, dctx.Err()
			}
		}
		return faketcp.DialClientOnMux(dctx, mux, faketcp.ClientConfig{
			Env: cliEnv, ServerIP: srvEnv.LocalIP, ServerPort: 443,
			PSK: []byte(cliCfg.PSK), Cipher: cliCfg.Cipher, VerifyChecksum: true, HandshakeTimeout: 4 * time.Second,
		})
	}, cliCfg, nil)
	if err != nil {
		t.Fatalf("NewClientPool: %v", err)
	}
	defer pool.Close()

	// Warm up slot[0] first.
	st0, err := pool.OpenStream(ctx)
	if err != nil {
		t.Fatalf("OpenStream 0: %v", err)
	}
	_ = st0.Close()

	// Force auto-stripe target to 3 pipes (10% loss on 250M).
	pool.hostPacers.mu.Lock()
	hp := pool.hostPacers.hosts["203.0.113.41"]
	pool.hostPacers.mu.Unlock()
	if hp == nil {
		t.Fatal("expected hostPacer for 203.0.113.41")
	}
	hp.mu.Lock()
	hp.rxRawLossEWMA = 0.10
	hp.rxLossHasSample.Store(true)
	hp.knownWireCapBps = 250 * 1_000_000.0 / 8.0
	hp.congested = false
	hp.mu.Unlock()
	if got := pool.activeStripeConns(); got != 3 {
		t.Fatalf("expected activeStripeConns=3, got %d", got)
	}

	// OpenStream must return immediately (<100ms) on slot[0] while slot[1..2] dial in background (400ms).
	t0 := time.Now()
	stFast, err := pool.OpenStream(ctx)
	elapsed := time.Since(t0)
	if err != nil {
		t.Fatalf("OpenStream fast: %v", err)
	}
	defer stFast.Close()
	if elapsed >= 100*time.Millisecond {
		t.Fatalf("OpenStream blocked for %v waiting for background expansion", elapsed)
	}
	if _, isStriped := stFast.(*StripedConn); isStriped {
		t.Fatalf("expected single-pipe fallback while slot[1..2] still dialing")
	}

	// Wait for background slotDialerLoop to bring slot[1] and slot[2] up.
	dl := time.Now().Add(2 * time.Second)
	for time.Now().Before(dl) {
		h1, _, _ := pool.slots[1].inspect()
		h2, _, _ := pool.slots[2].inspect()
		if h1 && h2 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	h1, _, _ := pool.slots[1].inspect()
	h2, _, _ := pool.slots[2].inspect()
	if !h1 || !h2 {
		t.Fatalf("expected background dialer to establish slot[1..2], got h1=%v h2=%v", h1, h2)
	}

	// Subsequent OpenStream gets a full 3-pipe StripedConn.
	stFull, err := pool.OpenStream(ctx)
	if err != nil {
		t.Fatalf("OpenStream full: %v", err)
	}
	defer stFull.Close()
	sc, ok := stFull.(*StripedConn)
	if !ok || len(sc.pipes) != 3 {
		t.Fatalf("expected 3-pipe *StripedConn after expansion, got %T", stFull)
	}
}

func TestClientPoolIsolatesBulkSlotAndUsesExpressLane(t *testing.T) {
	cliLink, srvLink := rawlink.NewMockPair()
	cliEnv := rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       netip.MustParseAddr("192.168.100.42"),
		LocalMAC:      [6]byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x92},
		GatewayMAC:    [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
	}
	srvEnv := rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       netip.MustParseAddr("203.0.113.42"),
		LocalMAC:      [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
	}
	srvCfg, _ := config.Parse([]byte("psk: iso-psk\nserver_addr: 203.0.113.42:443\nlisten_addr: 203.0.113.42:443\nkcp:\n  mode: brutal\n  bandwidth_mbps: 250\n"))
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

	cliCfg, _ := config.Parse([]byte("psk: iso-psk\nserver_addr: 203.0.113.42:443\nkcp:\n  mode: brutal\n  bandwidth_mbps: 250\n  fec_memory_path: none\n"))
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

	// Pre-dial slots 0..3.
	for i := 0; i < 4; i++ {
		if err := pool.ensureSlotDialed(ctx, pool.slots[i]); err != nil {
			t.Fatalf("ensureSlotDialed[%d]: %v", i, err)
		}
	}
	markBulk := func(idx int, bulk bool) {
		sl := pool.slots[idx]
		addr := sl.fakeConn.RemoteAddr().String()
		sl.paced.peersMu.RLock()
		ps := sl.paced.peers[addr]
		sl.paced.peersMu.RUnlock()
		if ps == nil {
			t.Fatalf("missing peerSession for slot[%d]", idx)
		}
		if bulk {
			ps.lastRxRateNs.Store(time.Now().UnixNano())
			ps.rxBpsAtomic.Store(4 * 1024 * 1024)
		} else {
			ps.lastRxRateNs.Store(0)
			ps.rxBpsAtomic.Store(0)
		}
	}
	numStreams := func(idx int) int {
		pool.slots[idx].mu.Lock()
		defer pool.slots[idx].mu.Unlock()
		return pool.slots[idx].smuxSess.NumStreams()
	}

	// Wait for async dial-time negotiation streams on slots 0..3 to finish and
	// drain any pre-warmed entries so NumStreams() delta assertions are deterministic.
	settleDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(settleDeadline) {
		pool.warmStreamCap.Store(false)
		draining := true
		for draining {
			select {
			case entry := <-pool.warmCh:
				entry.closeAll()
			default:
				draining = false
			}
		}
		if numStreams(0) == 0 && numStreams(1) == 0 && numStreams(2) == 0 && numStreams(3) == 0 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Part A: stripeN=3, slot[0] bulk, slot[1..2] clean -> OpenStream excludes slot[0] and uses slot[1..2].
	pool.hostPacers.mu.Lock()
	hp := pool.hostPacers.hosts["203.0.113.42"]
	pool.hostPacers.mu.Unlock()
	hp.mu.Lock()
	hp.rxRawLossEWMA = 0.10
	hp.rxLossHasSample.Store(true)
	hp.knownWireCapBps = 250 * 1_000_000.0 / 8.0
	hp.congested = false
	hp.mu.Unlock()
	markBulk(0, true)
	markBulk(1, false)
	markBulk(2, false)
	markBulk(3, false)

	b0, b1, b2 := numStreams(0), numStreams(1), numStreams(2)
	stA, err := pool.OpenStream(ctx)
	if err != nil {
		t.Fatalf("Part A OpenStream: %v", err)
	}
	defer stA.Close()
	scA, ok := stA.(*StripedConn)
	if !ok || len(scA.pipes) != 2 {
		t.Fatalf("Part A expected 2-pipe *StripedConn excluding bulk slot[0], got %T", stA)
	}
	if numStreams(0) != b0 {
		t.Fatalf("Part A leaked stream onto bulk slot[0]: before=%d after=%d", b0, numStreams(0))
	}
	if numStreams(1) != b1+1 || numStreams(2) != b2+1 {
		t.Fatalf("Part A expected +1 on slot[1..2], got slot1 %d->%d slot2 %d->%d", b1, numStreams(1), b2, numStreams(2))
	}

	// Part B1: stripeN=3, slot[0..2] all bulk, slot[3] express clean -> routes directly to slot[3].
	markBulk(1, true)
	markBulk(2, true)
	b3 := numStreams(3)
	stB1, err := pool.OpenStream(ctx)
	if err != nil {
		t.Fatalf("Part B1 OpenStream: %v", err)
	}
	defer stB1.Close()
	if _, isStriped := stB1.(*StripedConn); isStriped {
		t.Fatalf("Part B1 expected single-pipe express stream on slot[3]")
	}
	if numStreams(3) != b3+1 {
		t.Fatalf("Part B1 expected stream on express slot[3], got %d->%d", b3, numStreams(3))
	}

	// Part B2: stripeN=1, slot[0] bulk, slot[1] clean -> routes directly to slot[1].
	hp.mu.Lock()
	hp.rxRawLossEWMA = 0.0
	hp.congested = true
	hp.mu.Unlock()
	if got := pool.activeStripeConns(); got != 1 {
		t.Fatalf("Part B2 expected activeStripeConns=1, got %d", got)
	}
	markBulk(1, false)
	b0, b1 = numStreams(0), numStreams(1)
	stB2, err := pool.OpenStream(ctx)
	if err != nil {
		t.Fatalf("Part B2 OpenStream: %v", err)
	}
	defer stB2.Close()
	if numStreams(0) != b0 {
		t.Fatalf("Part B2 leaked stream onto bulk slot[0]: %d->%d", b0, numStreams(0))
	}
	if numStreams(1) != b1+1 {
		t.Fatalf("Part B2 expected express stream on slot[1]: %d->%d", b1, numStreams(1))
	}
}

func TestClientPoolExpressLaneAtMaxStripeAndSplitBulk(t *testing.T) {
	cliLink, srvLink := rawlink.NewMockPair()
	cliEnv := rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       netip.MustParseAddr("192.168.100.43"),
		LocalMAC:      [6]byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x93},
		GatewayMAC:    [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
	}
	srvEnv := rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       netip.MustParseAddr("203.0.113.43"),
		LocalMAC:      [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
	}
	srvCfg, _ := config.Parse([]byte("psk: max-exp-psk\nserver_addr: 203.0.113.43:443\nlisten_addr: 203.0.113.43:443\nkcp:\n  mode: brutal\n  bandwidth_mbps: 600\n"))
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

	cliCfg, _ := config.Parse([]byte("psk: max-exp-psk\nserver_addr: 203.0.113.43:443\nkcp:\n  mode: brutal\n  bandwidth_mbps: 600\n  fec_memory_path: none\n"))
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

	if pool.expressSlot == nil {
		t.Fatal("expected lazy expressSlot allocated when AutoStripeEnabled()")
	}
	if len(pool.slots) != autoStripeMax {
		t.Fatalf("expected len(slots)==%d, got %d", autoStripeMax, len(pool.slots))
	}

	// Pre-dial slots 0..7 and wait for async dial-time negotiation streams to settle.
	for i := 0; i < autoStripeMax; i++ {
		if err := pool.ensureSlotDialed(ctx, pool.slots[i]); err != nil {
			t.Fatalf("ensureSlotDialed[%d]: %v", i, err)
		}
	}
	numStreamsSlot := func(sl *poolSlot) int {
		sl.mu.Lock()
		defer sl.mu.Unlock()
		if sl.smuxSess == nil {
			return 0
		}
		return sl.smuxSess.NumStreams()
	}
	settleDeadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(settleDeadline) {
		pool.warmStreamCap.Store(false)
		draining := true
		for draining {
			select {
			case entry := <-pool.warmCh:
				entry.closeAll()
			default:
				draining = false
			}
		}
		allZero := true
		for i := 0; i < autoStripeMax; i++ {
			if numStreamsSlot(pool.slots[i]) != 0 {
				allZero = false
				break
			}
		}
		if allZero {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Keep 1 active stream on each of slots 0..7 to model an 8-pipe YouTube flow.
	held := make([]net.Conn, autoStripeMax)
	for i := 0; i < autoStripeMax; i++ {
		st, _, _, _, _, ok := pool.slots[i].tryOpenExistingStream()
		if !ok {
			t.Fatalf("failed to open active stream on slot[%d]", i)
		}
		held[i] = st
	}
	defer func() {
		for _, st := range held {
			if st != nil {
				_ = st.Close()
			}
		}
	}()

	// Force stripeN == 8 (20% loss on 600M) with split bulk: host 5 MiB/s, each pipe 600 KiB/s (<2 MiB/s).
	pool.hostPacers.mu.Lock()
	hp := pool.hostPacers.hosts["203.0.113.43"]
	pool.hostPacers.mu.Unlock()
	now := time.Now()
	nowNs := now.UnixNano()
	hp.mu.Lock()
	hp.rxRawLossEWMA = 0.20
	hp.rxLossHasSample.Store(true)
	hp.knownWireCapBps = 600 * 1_000_000.0 / 8.0
	hp.rxRateEWMAAtomic.Store(5 * 1024 * 1024)
	hp.lastRxBps = 5 * 1024 * 1024
	hp.lastRxAt = now
	hp.bulkRateStreak = 2
	hp.congested = false
	hp.mu.Unlock()
	if got := pool.activeStripeConns(); got != autoStripeMax {
		t.Fatalf("expected activeStripeConns=%d, got %d", autoStripeMax, got)
	}

	setPeerRates := func(rateNs int64, rxBps int64, lastBulkNs int64) {
		for i := 0; i < autoStripeMax; i++ {
			sl := pool.slots[i]
			addr := sl.fakeConn.RemoteAddr().String()
			sl.paced.peersMu.RLock()
			ps := sl.paced.peers[addr]
			sl.paced.peersMu.RUnlock()
			if ps == nil {
				t.Fatalf("missing peerSession for slot[%d]", i)
			}
			ps.lastRxRateNs.Store(rateNs)
			ps.rxBpsAtomic.Store(rxBps)
			ps.lastBulkRxNs.Store(lastBulkNs)
		}
	}
	setPeerRates(nowNs, 600*1024, nowNs)

	// First OpenStream triggers background kickDialExpress().
	stFirst, err := pool.OpenStream(ctx)
	if err != nil {
		t.Fatalf("OpenStream first: %v", err)
	}
	_ = stFirst.Close()

	// Wait until lazy expressSlot becomes healthy.
	dl := time.Now().Add(3 * time.Second)
	for time.Now().Before(dl) {
		if h, _, _ := pool.expressSlot.inspect(); h {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if h, _, _ := pool.expressSlot.inspect(); !h {
		t.Fatal("expected lazy expressSlot to dial asynchronously at stripeN==8")
	}
	// Wait for async dial-time negotiation streams on expressSlot to settle so eStreams reflects user streams only.
	expSettleDL := time.Now().Add(2 * time.Second)
	for time.Now().Before(expSettleDL) && (pool.expressSlot.ctrlStreams.Load() != 0 || numStreamsSlot(pool.expressSlot) != 0) {
		time.Sleep(5 * time.Millisecond)
	}

	// Capture expressSlot's unique ephemeral local address and assert streams route
	// deterministically onto it (without racing async dial-time negotiation streams).
	pool.expressSlot.mu.Lock()
	expressLocal := pool.expressSlot.fakeConn.LocalAddr().String()
	pool.expressSlot.mu.Unlock()
	checkEcho := func(label string, st net.Conn, msg string) {
		t.Helper()
		_ = st.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := st.Write([]byte(msg)); err != nil {
			t.Fatalf("%s write: %v", label, err)
		}
		buf := make([]byte, len(msg))
		if _, err := io.ReadFull(st, buf); err != nil {
			t.Fatalf("%s read: %v", label, err)
		}
		if string(buf) != msg {
			t.Fatalf("%s echo = %q, want %q", label, string(buf), msg)
		}
	}
	checkNoSlotLeak := func(label string) {
		t.Helper()
		for i := 0; i < autoStripeMax; i++ {
			if got := numStreamsSlot(pool.slots[i]); got != 1 {
				t.Fatalf("%s leaked stream onto bulk slot[%d]: got %d streams, want 1", label, i, got)
			}
		}
	}

	// Next OpenStream MUST route to non-striped expressSlot (NOT StripedConn on slot[0..7]).
	stExp1, err := pool.OpenStream(ctx)
	if err != nil {
		t.Fatalf("OpenStream express 1: %v", err)
	}
	defer stExp1.Close()
	if _, isStriped := stExp1.(*StripedConn); isStriped {
		t.Fatalf("expected single-pipe express stream on expressSlot, got *StripedConn")
	}
	if got := stExp1.LocalAddr().String(); got != expressLocal {
		t.Fatalf("OpenStream express 1 local=%s, want expressSlot=%s", got, expressLocal)
	}
	checkNoSlotLeak("express 1")
	checkEcho("express 1", stExp1, "ping1")

	// Simulate a 3-second YouTube chunk pause (PeerRxBps==0, lastBulkRxNs 3s ago, NumStreams>0).
	pauseNs := time.Now().Add(-3 * time.Second).UnixNano()
	setPeerRates(pauseNs, 600*1024, pauseNs)
	stExp2, err := pool.OpenStream(ctx)
	if err != nil {
		t.Fatalf("OpenStream express 2 (paused bulk): %v", err)
	}
	defer stExp2.Close()
	if _, isStriped := stExp2.(*StripedConn); isStriped {
		t.Fatalf("expected single-pipe express stream during 3s bulk pause, got *StripedConn")
	}
	if got := stExp2.LocalAddr().String(); got != expressLocal {
		t.Fatalf("OpenStream express 2 local=%s, want expressSlot=%s", got, expressLocal)
	}
	checkNoSlotLeak("express 2")
	checkEcho("express 2", stExp2, "ping2")

	// With both stExp1 and stExp2 still open (2 active streams on expressSlot), a 3rd stream
	// MUST fall through to multi-pipe striping across slots[0..7] instead of piling onto expressSlot.
	stExp3, err := pool.OpenStream(ctx)
	if err != nil {
		t.Fatalf("OpenStream express 3 (overflow to striped): %v", err)
	}
	defer stExp3.Close()
	sc3, isStriped := stExp3.(*StripedConn)
	if !isStriped || len(sc3.pipes) != autoStripeMax {
		t.Fatalf("expected 3rd stream to stripe across %d pipes when expressSlot has 2 streams, got %T", autoStripeMax, stExp3)
	}
	checkEcho("express 3", stExp3, "ping3")
}

func TestAutoStripeAsymmetricDownlinkIgnoresUplinkCap(t *testing.T) {
	const mbps = 1_000_000.0 / 8.0
	cliCfg, err := config.Parse([]byte(`
mode: client
psk: "test-psk-auto-stripe-asym"
cipher: aes-128-gcm
server_addr: "203.0.113.58:443"
kcp:
  mode: brutal
  bandwidth_mbps: 600
  max_bandwidth_mbps: 2500
  data_shards: 10
  parity_shards: 3
`))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	pool, err := NewClientPool(func(ctx context.Context) (*faketcp.ClientConn, error) {
		return nil, context.Canceled
	}, cliCfg, nil)
	if err != nil {
		t.Fatalf("NewClientPool: %v", err)
	}
	defer pool.Close()

	pacer := WrapBrutalPacketConnShared(&stubPacketConn{}, cliCfg.KCP, pool.hostPacers).(*PacedPacketConn)
	defer pacer.Close()
	addr := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 58), Port: 443}
	hp := pacer.getPeer(addr).host

	hp.mu.Lock()
	hp.bbrStarted = true
	hp.bbrState = bbrProbeBW
	hp.knownWireCapBps = 48 * mbps
	hp.effectiveTargetBps = 48 * mbps
	hp.rxRawLossEWMA = 0.18
	hp.rxLossHasSample.Store(true)
	hp.bulkRateStreak = 2
	hp.lastSRTTMs = 128
	hp.congested = false
	hp.mu.Unlock()

	resetPool := func() {
		pool.autoStripeMu.Lock()
		pool.curAutoStripe.Store(1)
		pool.lastStripeChange = time.Time{}
		pool.bwStripePrevPipes = 0
		pool.bwStripePrevRateMbps = 0
		pool.bwStripeSteppedAt = time.Time{}
		pool.bwStripeCeiling = 0
		pool.bwStripeCeilingUntil = time.Time{}
		pool.autoStripeMu.Unlock()
	}

	// 1. Upload-dominant (tx=36M, rx=1M) respects low uplink cap (48M < 80M) -> stays 1 pipe.
	now := time.Now()
	hp.mu.Lock()
	hp.lastTxBps = 36 * mbps
	hp.lastTxAt = now
	hp.lastRxBps = 1 * mbps
	hp.rxRateEWMA = 1 * mbps
	hp.lastRxAt = now
	hp.mu.Unlock()
	if got := pool.activeStripeConns(); got != 1 {
		t.Fatalf("upload-dominant 36/48M expected 1 pipe, got %d", got)
	}

	// 2. Download-dominant (rx=241M, tx=2M, rxPeak=400M) ignores uplink 48M cap -> scales to 8 pipes.
	now = time.Now()
	hp.mu.Lock()
	hp.lastRxBps = 241 * mbps
	hp.rxRateEWMA = 241 * mbps
	hp.lastRxAt = now
	hp.lastTxBps = 2 * mbps
	hp.lastTxAt = now
	hp.rxPeakBps = 400 * mbps
	hp.rxBWFilter.Reset(now, 400*mbps)
	hp.mu.Unlock()
	m := pool.hostPacers.AutoStripeMetrics(addr.String())
	if m.WireCapMbps < 600 || m.MaxCapMbps < 600 {
		t.Fatalf("expected download-dominant caps >= 600 Mbps, got wire=%.1f max=%.1f", m.WireCapMbps, m.MaxCapMbps)
	}
	if got := pool.activeStripeConns(); got != 8 {
		t.Fatalf("download-dominant 241M rx (48M uplink cap, 18%% loss) expected 8 pipes, got %d", got)
	}

	// 3. Early download ramp (rx=10M, tx=0.5M, rxPeak=0) still uses ceilingTargetBps -> scales to 8 pipes.
	resetPool()
	now = time.Now()
	hp.mu.Lock()
	hp.lastRxBps = 10 * mbps
	hp.rxRateEWMA = 10 * mbps
	hp.lastRxAt = now
	hp.lastTxBps = 0.5 * mbps
	hp.lastTxAt = now
	hp.rxPeakBps = 0
	hp.rxBWFilter.Reset(time.Time{}, 0)
	hp.mu.Unlock()
	if got := pool.activeStripeConns(); got != 8 {
		t.Fatalf("early download ramp 10M rx (48M uplink cap, 18%% loss) expected 8 pipes, got %d", got)
	}

	// 4. Upload phase right after a 400M download (within 60s) must keep recentRxCap >= 400M
	//    and hold 8 pipes instead of collapsing 8->1 on the 31M uplink cap.
	now = time.Now()
	hp.mu.Lock()
	hp.knownWireCapBps = 31 * mbps
	hp.effectiveTargetBps = 31 * mbps
	hp.rxPeakBps = 400 * mbps
	hp.rxBWFilter.Reset(now, 400*mbps)
	hp.lastTxBps = 26 * mbps
	hp.lastTxAt = now
	hp.lastRxBps = 0
	hp.rxRateEWMA = 0
	hp.lastRxAt = now.Add(-5 * time.Second)
	hp.bulkRateStreak = 2
	hp.congested = false
	hp.mu.Unlock()
	pool.autoStripeMu.Lock()
	pool.lastStripeChange = now.Add(-16 * time.Second)
	pool.autoStripeMu.Unlock()
	m4 := pool.hostPacers.AutoStripeMetrics(addr.String())
	if m4.WireCapMbps < 400 {
		t.Fatalf("case 4 expected recentRxCap >= 400 Mbps during upload after download, got %.1f", m4.WireCapMbps)
	}
	if got := pool.activeStripeConns(); got != 8 {
		t.Fatalf("case 4 upload after 400M download expected hold at 8 pipes, got %d", got)
	}

	// 5. rxBWFilter stale (>60s) but lastHighRxAt fresh (8s ago, 220M) with downMaxBps=1000M
	//    must still ignore the 65M uplink cap and keep 8 pipes.
	now = time.Now()
	hp.mu.Lock()
	hp.knownWireCapBps = 65 * mbps
	hp.effectiveTargetBps = 65 * mbps
	hp.rxPeakBps = 572 * mbps
	hp.rxBWFilter.Reset(now.Add(-100*time.Second), 572*mbps)
	hp.lastHighRxAt = now.Add(-8 * time.Second)
	hp.lastHighRxBps = 220 * mbps
	hp.downMaxBps = 1000 * mbps
	hp.lastTxBps = 38 * mbps
	hp.lastTxAt = now
	hp.lastRxBps = 0
	hp.rxRateEWMA = 0
	hp.lastRxAt = now.Add(-5 * time.Second)
	hp.bulkRateStreak = 2
	hp.congested = false
	hp.mu.Unlock()
	pool.autoStripeMu.Lock()
	pool.lastStripeChange = now.Add(-16 * time.Second)
	pool.autoStripeMu.Unlock()
	m5 := pool.hostPacers.AutoStripeMetrics(addr.String())
	if m5.WireCapMbps < 220 {
		t.Fatalf("case 5 expected WireCapMbps >= 220 Mbps via lastHighRxAt/downMaxBps, got %.1f", m5.WireCapMbps)
	}
	if got := pool.activeStripeConns(); got != 8 {
		t.Fatalf("case 5 upload after 220M download (stale rxBWFilter) expected hold at 8 pipes, got %d", got)
	}
}

func TestStripeHubOrphanEmitsRST(t *testing.T) {
	origTTL := stripeOrphanTTL
	stripeOrphanTTL = 50 * time.Millisecond
	t.Cleanup(func() { stripeOrphanTTL = origTTL })

	hub := newStripeHub()
	defer hub.close()

	c1a, c1b := net.Pipe()
	c2a, c2b := net.Pipe()
	defer c2a.Close()
	defer c2b.Close()

	// Only pipe 0 arrives at server hub; pipe 1 simulates a blackholed sibling.
	if got := hub.addPipe(0x12345678, 2, 0, c1b, nil); got != nil {
		t.Fatal("expected nil bonded conn with only 1 of 2 pipes")
	}

	sc := NewStripedConn([]net.Conn{c1a, c2a})
	defer sc.Close()

	errCh := make(chan error, 1)
	go func() {
		var buf [64]byte
		_, err := sc.Read(buf[:])
		errCh <- err
	}()

	select {
	case err := <-errCh:
		if !errors.Is(err, ErrStreamReset) {
			t.Fatalf("expected ErrStreamReset from orphaned stripeHub pipe, got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for ErrStreamReset from orphaned stripeHub pipe")
	}
}

type dropRawLink struct {
	rawlink.RawLink
	drop atomic.Bool
}

func (d *dropRawLink) WritePacketData(data []byte) error {
	if d.drop.Load() {
		return nil
	}
	return d.RawLink.WritePacketData(data)
}

func TestClientPoolExcludesAndReapsDeadSlot(t *testing.T) {
	origStall, origDead, origSilent := slotStallNoRx, slotDeadNoRx, slotSilentDeadNoRx
	slotStallNoRx = 50 * time.Millisecond
	slotDeadNoRx = 80 * time.Millisecond
	slotSilentDeadNoRx = 150 * time.Millisecond
	t.Cleanup(func() {
		slotStallNoRx = origStall
		slotDeadNoRx = origDead
		slotSilentDeadNoRx = origSilent
	})

	cliLink, srvLinkRaw := rawlink.NewMockPair()
	srvLink := &dropRawLink{RawLink: srvLinkRaw}

	cliEnv := rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       netip.MustParseAddr("192.168.100.20"),
		LocalMAC:      [6]byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x66},
		GatewayMAC:    [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
	}
	srvEnv := rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       netip.MustParseAddr("203.0.113.20"),
		LocalMAC:      [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
	}
	srvCfg, err := config.Parse([]byte("psk: dead-slot-psk\nserver_addr: 203.0.113.20:443\nlisten_addr: 203.0.113.20:443\n"))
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
		_, _ = io.Copy(io.Discard, stream)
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
	defer srvLinkRaw.Close()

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
	cliCfg, err := config.Parse([]byte("psk: dead-slot-psk\nserver_addr: 203.0.113.20:443\nconn_num: 1\n"))
	if err != nil {
		t.Fatalf("config.Parse client: %v", err)
	}
	cliCfg.KCP = srvCfg.KCP
	pool, err := NewClientPool(dialFn, cliCfg, nil)
	if err != nil {
		t.Fatalf("NewClientPool: %v", err)
	}
	defer pool.Close()

	st, err := pool.OpenStream(ctx)
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	defer st.Close()
	// Wait briefly for initial negotiation packets to establish healthy LastRxNano.
	time.Sleep(50 * time.Millisecond)
	if h, _, _, _ := pool.slots[0].inspectWithStreams(false); !h {
		t.Fatal("expected freshly dialed slot[0] to be healthy")
	}

	// Blackhole all server replies and write data so KCP retries hit MaxXmit >= 5.
	srvLink.drop.Store(true)
	if _, err := st.Write([]byte("blackhole-probe")); err != nil {
		t.Fatalf("st.Write: %v", err)
	}

	deadline := time.Now().Add(3 * time.Second)
	excluded := false
	for time.Now().Before(deadline) {
		if h, _, _, _ := pool.slots[0].inspectWithStreams(false); !h {
			excluded = true
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !excluded {
		pool.slots[0].mu.Lock()
		tm := pool.slots[0].kcpSess.GetTelemetry()
		lastRx := pool.slots[0].fakeConn.LastRxNano()
		pool.slots[0].mu.Unlock()
		t.Fatalf("expected stalled slot[0] to be excluded by inspectWithStreams (noRx=%v inflight=%d maxXmit=%d dead=%v)",
			time.Since(time.Unix(0, lastRx)), tm.InFlight, tm.MaxXmit, tm.DeadLink)
	}

	// Reap dead slot and assert slot[0] is closed (isHealthyLocked == false).
	time.Sleep(120 * time.Millisecond)
	pool.reapDeadSlots(time.Now())
	pool.slots[0].mu.Lock()
	stillHealthy := pool.slots[0].isHealthyLocked()
	pool.slots[0].mu.Unlock()
	if stillHealthy {
		t.Fatal("expected reapDeadSlots to close dead slot[0]")
	}
}

func TestAutoStripeHighRTTMidBandwidthAnd90sHold(t *testing.T) {
	const mbps = 1_000_000.0 / 8.0
	cliCfg, err := config.Parse([]byte(`
mode: client
psk: "test-psk-auto-stripe-highrtt"
cipher: aes-128-gcm
server_addr: "203.0.113.60:443"
stripe_conns: auto
kcp:
  mode: brutal
  bandwidth_mbps: 180
  max_bandwidth_mbps: 200
  data_shards: 10
  parity_shards: 3
`))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	pool, err := NewClientPool(func(ctx context.Context) (*faketcp.ClientConn, error) {
		return nil, context.Canceled
	}, cliCfg, nil)
	if err != nil {
		t.Fatalf("NewClientPool: %v", err)
	}
	defer pool.Close()

	pacer := WrapBrutalPacketConnShared(&stubPacketConn{}, cliCfg.KCP, pool.hostPacers).(*PacedPacketConn)
	defer pacer.Close()
	addr := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 60), Port: 443}
	hp := pacer.getPeer(addr).host
	now := time.Now()

	hp.mu.Lock()
	hp.bbrStarted = true
	hp.bbrState = bbrProbeBW
	hp.knownWireCapBps = 160 * mbps
	hp.effectiveTargetBps = 160 * mbps
	hp.lastRxBps = 50 * mbps
	hp.rxRateEWMA = 50 * mbps
	hp.lastRxAt = now
	hp.rxRawLossEWMA = 0.20
	hp.rxLossHasSample.Store(true)
	hp.bulkRateStreak = 2
	hp.lastSRTTMs = 165
	hp.congested = false
	hp.mu.Unlock()

	if got := pool.activeStripeConns(); got != 4 {
		t.Fatalf("165ms 20%% loss 160M expected 4 pipes, got %d", got)
	}

	// Lower cap to 120M with 16% loss at 165ms -> at least 3 pipes (holds 4 during 15s shrinkHold).
	pool.autoStripeMu.Lock()
	pool.curAutoStripe.Store(1)
	pool.lastStripeChange = time.Time{}
	pool.autoStripeMu.Unlock()
	hp.mu.Lock()
	hp.knownWireCapBps = 120 * mbps
	hp.effectiveTargetBps = 120 * mbps
	hp.rxRawLossEWMA = 0.16
	hp.mu.Unlock()
	if got := pool.activeStripeConns(); got != 3 {
		t.Fatalf("165ms 16%% loss 120M expected 3 pipes, got %d", got)
	}
}

func TestAutoStripeAsymmetricUploadCongestionDoesNotCollapseDownlink(t *testing.T) {
	const mbps = 1_000_000.0 / 8.0
	cliCfg, err := config.Parse([]byte(`
mode: client
psk: "test-psk-auto-stripe-asym-cong"
cipher: aes-128-gcm
server_addr: "203.0.113.61:443"
stripe_conns: auto
kcp:
  mode: brutal
  bandwidth_mbps: 600
  max_bandwidth_mbps: 1000
  data_shards: 10
  parity_shards: 3
`))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	pool, err := NewClientPool(func(ctx context.Context) (*faketcp.ClientConn, error) {
		return nil, context.Canceled
	}, cliCfg, nil)
	if err != nil {
		t.Fatalf("NewClientPool: %v", err)
	}
	defer pool.Close()

	pacer := WrapBrutalPacketConnShared(&stubPacketConn{}, cliCfg.KCP, pool.hostPacers).(*PacedPacketConn)
	defer pacer.Close()
	addr := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 61), Port: 443}
	hp := pacer.getPeer(addr).host
	now := time.Now()

	// Asymmetric home broadband: downlink active at 300 Mbps while client upload TX hits policer (congested=true).
	hp.mu.Lock()
	hp.bbrStarted = true
	hp.bbrState = bbrProbeBW
	hp.ceilingTargetBps = 1000 * mbps
	hp.probeMaxBps = 1000 * mbps
	hp.downMaxBps = 1000 * mbps
	hp.effectiveTargetBps = 80 * mbps
	hp.knownWireCapBps = 80 * mbps
	hp.lastRxBps = 300 * mbps
	hp.rxRateEWMA = 300 * mbps
	hp.lastRxAt = now
	hp.lastTxBps = 25 * mbps
	hp.lastTxAt = now
	hp.rxRawLossEWMA = 0.20
	hp.rxLossHasSample.Store(true)
	hp.bulkRateStreak = 2
	hp.lastSRTTMs = 120
	hp.congested = true
	hp.mu.Unlock()

	m := pool.hostPacers.AutoStripeMetrics(cliCfg.ServerAddr)
	if m.Congested {
		t.Fatalf("rxDominant asymmetric downlink must not expose TX hp.congested as stripe congestion")
	}
	if got := pool.activeStripeConns(); got != 8 {
		t.Fatalf("rxDominant 300M/20%% loss with upload TX congestion expected 8 pipes, got %d", got)
	}

	// Upload-dominant congestion (no active downlink) still collapses to 1 pipe.
	hp.mu.Lock()
	hp.lastRxBps = 0
	hp.rxRateEWMA = 0
	hp.lastTxBps = 40 * mbps
	hp.congested = true
	hp.mu.Unlock()
	if got := pool.activeStripeConns(); got != 1 {
		t.Fatalf("upload-dominant TX congestion expected collapse to 1 pipe, got %d", got)
	}
}

func TestStripedConnECFAndBLESTAvoidsSlowPipe(t *testing.T) {
	c0a, c0b := net.Pipe()
	c1a, c1b := net.Pipe()

	var fastPipeBytes, slowPipeBytes atomic.Int64
	drain := func(c net.Conn, cnt *atomic.Int64) {
		buf := make([]byte, 64*1024)
		for {
			n, err := c.Read(buf)
			if n > 0 {
				cnt.Add(int64(n))
			}
			if err != nil {
				return
			}
		}
	}
	go drain(c0b, &fastPipeBytes)
	go drain(c1b, &slowPipeBytes)
	defer c0b.Close()
	defer c1b.Close()

	// Pipe 0: fast clean ECMP leg (80ms, 20 MiB/s, 1% loss).
	// Pipe 1: slow congested ECMP leg (420ms, 1 MiB/s, 15% loss).
	metricFns := []func() PipeMetrics{
		func() PipeMetrics {
			return PipeMetrics{InFlight: 30, SRTTMs: 80, DelivBps: 20 * 1024 * 1024, LossRate: 0.01}
		},
		func() PipeMetrics {
			return PipeMetrics{InFlight: 5, SRTTMs: 420, DelivBps: 1 * 1024 * 1024, LossRate: 0.15}
		},
	}
	sc := NewStripedConnWithMetrics([]net.Conn{c0a, c1a}, nil, metricFns)
	defer sc.Close()

	payload := make([]byte, 16*64*1024) // 1 MiB across 16 chunks
	if _, err := sc.Write(payload); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if err := sc.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}

	fastB := fastPipeBytes.Load()
	slowB := slowPipeBytes.Load()
	if fastB <= slowB*4 {
		t.Fatalf("ECF/BLEST should steer bulk traffic onto fast pipe: fast=%d slow=%d", fastB, slowB)
	}

	// Deterministic symmetric-pipe check: equal metrics must strictly alternate 0, 1, 0, 1...
	s0a, s0b := net.Pipe()
	s1a, s1b := net.Pipe()
	defer s0b.Close()
	defer s1b.Close()
	symMetrics := []func() PipeMetrics{
		func() PipeMetrics {
			return PipeMetrics{InFlight: 20, SRTTMs: 100, DelivBps: 10 * 1024 * 1024, LossRate: 0.02}
		},
		func() PipeMetrics {
			return PipeMetrics{InFlight: 20, SRTTMs: 100, DelivBps: 10 * 1024 * 1024, LossRate: 0.02}
		},
	}
	scSym := NewStripedConnWithMetrics([]net.Conn{s0a, s1a}, nil, symMetrics)
	defer scSym.Close()
	var picks [2]int
	for i := 0; i < 16; i++ {
		idx := scSym.pickPipeForChunk(stripeChunkSize, false)
		if idx < 0 || idx > 1 {
			t.Fatalf("unexpected symmetric pick %d", idx)
		}
		picks[idx]++
	}
	if picks[0] != 8 || picks[1] != 8 {
		t.Fatalf("symmetric pipes must balance 8/8, got %d/%d", picks[0], picks[1])
	}

	// Deterministic BLEST HoL-avoidance check: when fast pipe 0 queue is full,
	// pickPipeForChunk must return -1 (wait for fast pipe) rather than dumping onto slow pipe 1.
	scBlest := &StripedConn{
		pipes:     []net.Conn{s0a, s1a},
		metricFns: metricFns,
		txChs: []chan stripeChunk{
			make(chan stripeChunk, stripePipeQueueLen),
			make(chan stripeChunk, stripePipeQueueLen),
		},
	}
	for i := 0; i < stripePipeQueueLen; i++ {
		scBlest.txChs[0] <- stripeChunk{}
	}
	if got := scBlest.pickPipeForChunk(stripeChunkSize, false); got != -1 {
		t.Fatalf("BLEST HoL guard should wait (-1) when fast pipe is full and slow pipe is 420ms/1MiB/s, got pipe %d", got)
	}

	// Anti-starvation check: an unloaded comparable-RTT sibling whose DelivBps decayed
	// during a brief pause must still be chosen ahead of a busy sibling (no winner-take-all spiral).
	antiStarveMetrics := []func() PipeMetrics{
		func() PipeMetrics {
			return PipeMetrics{InFlight: 150, SRTTMs: 100, DelivBps: 20 * 1024 * 1024, LossRate: 0.02}
		},
		func() PipeMetrics { return PipeMetrics{InFlight: 0, SRTTMs: 105, DelivBps: 300 * 1024, LossRate: 0.02} },
	}
	scStarve := &StripedConn{
		pipes:     []net.Conn{s0a, s1a},
		metricFns: antiStarveMetrics,
		txChs: []chan stripeChunk{
			make(chan stripeChunk, stripePipeQueueLen),
			make(chan stripeChunk, stripePipeQueueLen),
		},
	}
	if got := scStarve.pickPipeForChunk(stripeChunkSize, false); got != 1 {
		t.Fatalf("ECF must not starve idle comparable sibling pipe 1 with decayed DelivBps, got pipe %d", got)
	}
}

func TestStripedConnAbruptCloseAbortsServerTX(t *testing.T) {
	c0a, c0b := net.Pipe()
	c1a, c1b := net.Pipe()

	scClient := NewStripedConn([]net.Conn{c0a, c1a})
	scServer := NewStripedConn([]net.Conn{c0b, c1b})
	defer scServer.Close()

	// Client sends a small request and then abruptly calls Close() WITHOUT CloseWrite()
	// (simulating curl --max-time abort or browser cancel).
	if _, err := scClient.Write([]byte("GET /big HTTP/1.1\r\n\r\n")); err != nil {
		t.Fatalf("client Write: %v", err)
	}
	buf := make([]byte, 64)
	if _, err := scServer.Read(buf); err != nil {
		t.Fatalf("server initial Read: %v", err)
	}
	_ = scClient.Close()

	// Server Read must report ErrStreamReset (not clean io.EOF) and immediately abort TX.
	_, err := scServer.Read(buf)
	if !errors.Is(err, ErrStreamReset) {
		t.Fatalf("expected ErrStreamReset on abrupt client close without FIN, got %v", err)
	}
	if _, werr := scServer.Write([]byte("zombie-data")); werr == nil {
		t.Fatalf("expected server Write to fail immediately after abrupt client close")
	}
}

func TestPortTrackerSelectionAndBackoff(t *testing.T) {
	now := time.Now()
	pt := newPortTracker([]uint16{443, 40443, 40444})

	// Initial exploration spreads slots across all configured ports.
	if p := pt.pickPort(0, 0, now); p != 443 {
		t.Fatalf("slot 0 initial pick=%d, want 443", p)
	}
	if p := pt.pickPort(1, 0, now); p != 40443 {
		t.Fatalf("slot 1 initial pick=%d, want 40443", p)
	}
	if p := pt.pickPort(2, 0, now); p != 40444 {
		t.Fatalf("slot 2 initial pick=%d, want 40444", p)
	}

	// Feed observed quality: 443 is congested (340ms, 10% loss), 40443 is clean (100ms, 2% loss),
	// 40444 is moderate (150ms, 4% loss).
	for i := 0; i < 4; i++ {
		pt.observe(443, 340, 0.10, now)
		pt.observe(40443, 100, 0.02, now)
		pt.observe(40444, 150, 0.04, now)
	}

	if p := pt.pickPort(3, 0, now); p != 40443 {
		t.Fatalf("expected best-quality port 40443, got %d", p)
	}
	if p := pt.pickPort(0, 443, now); p != 40443 {
		t.Fatalf("expected outlier rotation away from 443 to pick 40443, got %d", p)
	}

	// Simulate 40443 failing (e.g. blocked by firewall) -> cooldown skips 40443 and picks 40444.
	pt.recordFail(40443, now)
	if p := pt.pickPort(1, 0, now.Add(time.Second)); p != 40444 {
		t.Fatalf("expected cooldown to skip failed 40443 and pick 40444, got %d", p)
	}
	// If 40444 and 443 also fail, fall back cleanly to primary 443.
	pt.recordFail(40444, now)
	pt.recordFail(443, now)
	if p := pt.pickPort(1, 0, now.Add(time.Second)); p != 443 {
		t.Fatalf("expected all-cooldown fallback to primary 443, got %d", p)
	}
}
