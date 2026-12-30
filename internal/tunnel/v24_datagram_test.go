package tunnel

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"kot/internal/config"
	"kot/internal/crypto"
	"kot/internal/faketcp"
	"kot/internal/rawlink"
	"kot/internal/socks5"
	"kot/internal/tunnelproto"
)

func setupTunnelPairForV24(t *testing.T, cliLink, srvLink rawlink.RawLink, cfg *config.Config, streamHandler func(net.Conn)) (*Server, *ClientPool, func()) {
	t.Helper()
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
	ctx, cancel := context.WithCancel(context.Background())
	srvConn, err := faketcp.ListenServer(srvLink, faketcp.ServerConfig{
		Env: srvEnv, ListenPort: 443, PSK: []byte(cfg.PSK), Cipher: cfg.Cipher, VerifyChecksum: true,
		TLS: crypto.TLSOptions{Enabled: cfg.TLS.Enabled, ServerNames: []string{cfg.TLS.SNI}},
	})
	if err != nil {
		cancel()
		t.Fatalf("ListenServer: %v", err)
	}
	if streamHandler == nil {
		streamHandler = func(st net.Conn) {
			defer st.Close()
			socks5.HandleServerStreamWithOptions(ctx, st, socks5.ServerOptions{DialTimeout: 5 * time.Second})
		}
	}
	tunSrv, err := NewServer(srvConn, cfg, streamHandler)
	if err != nil {
		_ = srvConn.Close()
		cancel()
		t.Fatalf("NewServer: %v", err)
	}
	go func() { _ = tunSrv.Serve(ctx) }()

	mux := faketcp.NewClientMux(cliLink, true)
	pool, err := NewClientPool(func(dctx context.Context) (*faketcp.ClientConn, error) {
		return faketcp.DialClientOnMux(dctx, mux, faketcp.ClientConfig{
			Env: cliEnv, ServerIP: srvEnv.LocalIP, ServerPort: 443,
			PSK: []byte(cfg.PSK), Cipher: cfg.Cipher, VerifyChecksum: true,
			TLS: crypto.TLSOptions{Enabled: cfg.TLS.Enabled, SNI: cfg.TLS.SNI, Fingerprint: cfg.TLS.Fingerprint},
		})
	}, cfg, nil)
	if err != nil {
		_ = mux.Close()
		_ = tunSrv.Close()
		cancel()
		t.Fatalf("NewClientPool: %v", err)
	}
	cleanup := func() {
		_ = pool.Close()
		_ = mux.Close()
		_ = tunSrv.Close()
		cancel()
		_ = cliLink.Close()
		_ = srvLink.Close()
	}
	return tunSrv, pool, cleanup
}

func waitPoolNegotiated(t *testing.T, pool *ClientPool) {
	t.Helper()
	// Open and close a dummy stream to ensure initial ctrlInitV2 negotiation finishes.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	st, err := pool.OpenStream(ctx)
	if err != nil {
		t.Fatalf("OpenStream warmup: %v", err)
	}
	_ = st.Close()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && !pool.caps2Settled.Load() {
		time.Sleep(10 * time.Millisecond)
	}
	if !pool.caps2Settled.Load() {
		t.Fatal("timed out waiting for caps2 negotiation")
	}
}

func percentileDur(vals []time.Duration, pct float64) time.Duration {
	if len(vals) == 0 {
		return 0
	}
	cp := append([]time.Duration(nil), vals...)
	sort.Slice(cp, func(i, j int) bool { return cp[i] < cp[j] })
	idx := int(float64(len(cp)-1) * pct)
	return cp[idx]
}

func TestV24NativeDatagramZeroHoLJitter(t *testing.T) {
	echo, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	echoAP := netip.MustParseAddrPort(echo.LocalAddr().String())
	go func() {
		var buf [2048]byte
		for {
			n, addr, err := echo.ReadFromUDP(buf[:])
			if err != nil {
				return
			}
			_, _ = echo.WriteToUDP(buf[:n], addr)
		}
	}()

	cfg, err := config.Parse([]byte(`
psk: v24-dgram-jitter-psk
server_addr: 203.0.113.10:443
listen_addr: 203.0.113.10:443
stripe_conns: 1
tls:
  enabled: true
  sni: www.microsoft.com
datagram:
  enabled: true
  fec: "on"
kcp:
  mode: brutal
  data_shards: 0
  parity_shards: 0
  fec_memory_path: none
`))
	if err != nil {
		t.Fatal(err)
	}
	cliLink, srvLink := newDelayedLossPair(60*time.Millisecond, 10)
	_, pool, cleanup := setupTunnelPairForV24(t, cliLink, srvLink, cfg, nil)
	defer cleanup()
	waitPoolNegotiated(t, pool)

	const totalPkts = 120
	const interval = 20 * time.Millisecond // 50 pps

	measureNative := func() (p99Jitter time.Duration, n int, p50, p99 time.Duration) {
		ds, err := pool.OpenDatagram(context.Background())
		if err != nil {
			t.Fatalf("OpenDatagram: %v", err)
		}
		defer ds.Close()

		var recvMu sync.Mutex
		var rtts []time.Duration
		done := make(chan struct{})
		go func() {
			defer close(done)
			buf := make([]byte, 2048)
			for i := 0; i < totalPkts; i++ {
				_, _, pl, err := ds.Receive(buf)
				if err != nil {
					return
				}
				if len(pl) < 16 {
					continue
				}
				txNs := int64(binary.BigEndian.Uint64(pl[8:16]))
				rtt := time.Duration(time.Now().UnixNano() - txNs)
				if rtt > 0 {
					recvMu.Lock()
					rtts = append(rtts, rtt)
					recvMu.Unlock()
				}
			}
		}()
		var pkt [64]byte
		for i := 0; i < totalPkts; i++ {
			binary.BigEndian.PutUint64(pkt[0:8], uint64(i))
			binary.BigEndian.PutUint64(pkt[8:16], uint64(time.Now().UnixNano()))
			_ = ds.Send(echoAP, "", pkt[:])
			time.Sleep(interval)
		}
		select {
		case <-done:
		case <-time.After(1500 * time.Millisecond):
		}
		_ = ds.Close()
		<-done
		recvMu.Lock()
		defer recvMu.Unlock()
		if len(rtts) < 40 {
			t.Fatalf("too few native datagrams received: %d", len(rtts))
		}
		p50 = percentileDur(rtts, 0.50)
		p99 = percentileDur(rtts, 0.99)
		return p99 - p50, len(rtts), p50, p99
	}

	measureLegacyCmdUDP := func() (p99Jitter time.Duration, n int, p50, p99 time.Duration) {
		st, err := pool.OpenStream(context.Background())
		if err != nil {
			t.Fatalf("OpenStream CmdUDP: %v", err)
		}
		defer st.Close()
		if err := tunnelproto.WriteStreamHeader(st, tunnelproto.CmdUDP, echoAP.String()); err != nil {
			t.Fatalf("WriteStreamHeader: %v", err)
		}
		var recvMu sync.Mutex
		var rtts []time.Duration
		done := make(chan struct{})
		go func() {
			defer close(done)
			buf := make([]byte, 2048)
			for i := 0; i < totalPkts; i++ {
				_, pl, err := tunnelproto.ReadUDPFrame(st, buf)
				if err != nil {
					return
				}
				if len(pl) < 16 {
					continue
				}
				txNs := int64(binary.BigEndian.Uint64(pl[8:16]))
				rtt := time.Duration(time.Now().UnixNano() - txNs)
				if rtt > 0 {
					recvMu.Lock()
					rtts = append(rtts, rtt)
					recvMu.Unlock()
				}
			}
		}()
		var pkt [64]byte
		for i := 0; i < totalPkts; i++ {
			binary.BigEndian.PutUint64(pkt[0:8], uint64(i))
			binary.BigEndian.PutUint64(pkt[8:16], uint64(time.Now().UnixNano()))
			if err := tunnelproto.WriteUDPFrame(st, echoAP.String(), pkt[:]); err != nil {
				break
			}
			time.Sleep(interval)
		}
		select {
		case <-done:
		case <-time.After(1500 * time.Millisecond):
		}
		_ = st.Close()
		<-done
		recvMu.Lock()
		defer recvMu.Unlock()
		if len(rtts) < 40 {
			t.Fatalf("too few legacy CmdUDP frames received: %d", len(rtts))
		}
		p50 = percentileDur(rtts, 0.50)
		p99 = percentileDur(rtts, 0.99)
		return p99 - p50, len(rtts), p50, p99
	}

	nativeJit, nCnt, nP50, nP99 := measureNative()
	legacyJit, lCnt, lP50, lP99 := measureLegacyCmdUDP()
	reduction := float64(legacyJit-nativeJit) / float64(legacyJit)
	t.Logf("50pps 120ms/10%% loss RTT jitter (P99-P50): native=(n=%d p50=%v p99=%v jit=%v) legacy=(n=%d p50=%v p99=%v jit=%v) reduction=%.1f%%",
		nCnt, nP50, nP99, nativeJit, lCnt, lP50, lP99, legacyJit, reduction*100)
	if nativeJit >= legacyJit || reduction < 0.60 {
		t.Fatalf("expected >=60%% P99 jitter reduction: nativeJit=%v legacyJit=%v reduction=%.1f%%", nativeJit, legacyJit, reduction*100)
	}
}

func TestV24FullConeNATRFC4787(t *testing.T) {
	// Three distinct local UDP endpoints: serverA, serverB, and unsolicited serverC.
	listenEcho := func() (*net.UDPConn, netip.AddrPort) {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			t.Fatal(err)
		}
		return c, netip.MustParseAddrPort(c.LocalAddr().String())
	}
	srvA, apA := listenEcho()
	defer srvA.Close()
	srvB, apB := listenEcho()
	defer srvB.Close()
	srvC, apC := listenEcho()
	defer srvC.Close()

	var mappedA, mappedB atomic.Value
	replyMapped := func(conn *net.UDPConn, store *atomic.Value) {
		var buf [1500]byte
		for {
			n, addr, err := conn.ReadFromUDP(buf[:])
			if err != nil {
				return
			}
			_ = n
			store.Store(addr.String())
			_, _ = conn.WriteToUDP([]byte(addr.String()), addr)
		}
	}
	go replyMapped(srvA, &mappedA)
	go replyMapped(srvB, &mappedB)

	cfg, err := config.Parse([]byte(`
psk: v24-fullcone-psk
server_addr: 203.0.113.10:443
listen_addr: 203.0.113.10:443
stripe_conns: 1
datagram:
  enabled: true
  fec: "off"
kcp:
  mode: brutal
  fec_memory_path: none
`))
	if err != nil {
		t.Fatal(err)
	}
	cliLink, srvLink := rawlink.NewMockPair()
	_, pool, cleanup := setupTunnelPairForV24(t, cliLink, srvLink, cfg, nil)
	defer cleanup()
	waitPoolNegotiated(t, pool)

	ds, err := pool.OpenDatagram(context.Background())
	if err != nil {
		t.Fatalf("OpenDatagram: %v", err)
	}
	defer ds.Close()

	buf := make([]byte, 2048)
	if err := ds.Send(apA, "", []byte("ping-a")); err != nil {
		t.Fatal(err)
	}
	fromA, _, plA, err := ds.Receive(buf)
	if err != nil || fromA != apA {
		t.Fatalf("receive from A failed: from=%v err=%v", fromA, err)
	}
	gotMappedA := string(plA)

	if err := ds.Send(apB, "", []byte("ping-b")); err != nil {
		t.Fatal(err)
	}
	fromB, _, plB, err := ds.Receive(buf)
	if err != nil || fromB != apB {
		t.Fatalf("receive from B failed: from=%v err=%v", fromB, err)
	}
	gotMappedB := string(plB)

	if gotMappedA != gotMappedB {
		t.Fatalf("RFC 4787 Endpoint-Independent Mapping violated: A=%q B=%q", gotMappedA, gotMappedB)
	}

	// RFC 4787 Endpoint-Independent Filtering: unsolicited packet from serverC must reach client.
	mappedUDP, err := net.ResolveUDPAddr("udp4", gotMappedA)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := srvC.WriteToUDP([]byte("unsolicited-from-c"), mappedUDP); err != nil {
		t.Fatal(err)
	}
	fromC, _, plC, err := ds.Receive(buf)
	if err != nil || fromC != apC || string(plC) != "unsolicited-from-c" {
		t.Fatalf("RFC 4787 Filtering violated: from=%v want=%v payload=%q err=%v", fromC, apC, string(plC), err)
	}
}

func TestV24DatagramFragmentationTTLFallback(t *testing.T) {
	// Direct unit check on incomplete fragment TTL eviction.
	var reasm datagramReassembler
	now := time.Now()
	_, done := reasm.push("peer1", dgramFrame{sessionID: 1, datagramID: 99, fragIdx: 0, fragCount: 2, payload: []byte("part0")}, now)
	if done {
		t.Fatal("expected incomplete fragment not complete yet")
	}
	inUse := 0
	for i := range reasm.slots {
		if reasm.slots[i].inUse {
			inUse++
		}
	}
	if inUse != 1 {
		t.Fatalf("expected 1 active slot, got %d", inUse)
	}
	// Trigger TTL eviction by pushing a different fragment past dgramReasmTTL.
	_, _ = reasm.push("peer1", dgramFrame{sessionID: 1, datagramID: 100, fragIdx: 0, fragCount: 2, payload: []byte("fresh")}, now.Add(dgramReasmTTL+50*time.Millisecond))
	for i := range reasm.slots {
		if reasm.slots[i].inUse && reasm.slots[i].key.datagramID == 99 {
			t.Fatal("expected expired incomplete fragment 99 to be evicted after TTL")
		}
	}

	// End-to-end 8 KiB and 32 KiB fragmented datagrams over Fake-TCP.
	echo, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	echoAP := netip.MustParseAddrPort(echo.LocalAddr().String())
	go func() {
		buf := make([]byte, 65536)
		for {
			n, addr, err := echo.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = echo.WriteToUDP(buf[:n], addr)
		}
	}()

	cfg, err := config.Parse([]byte(`
psk: v24-frag-psk
server_addr: 203.0.113.10:443
listen_addr: 203.0.113.10:443
stripe_conns: 1
datagram:
  enabled: true
  fec: "off"
kcp:
  mode: brutal
  fec_memory_path: none
`))
	if err != nil {
		t.Fatal(err)
	}
	cliLink, srvLink := rawlink.NewMockPair()
	_, pool, cleanup := setupTunnelPairForV24(t, cliLink, srvLink, cfg, nil)
	defer cleanup()
	waitPoolNegotiated(t, pool)

	ds, err := pool.OpenDatagram(context.Background())
	if err != nil {
		t.Fatalf("OpenDatagram: %v", err)
	}
	defer ds.Close()

	rxBuf := make([]byte, 65536)
	for _, sz := range []int{8192, 32768} {
		payload := make([]byte, sz)
		_, _ = rand.Read(payload)
		if err := ds.Send(echoAP, "", payload); err != nil {
			t.Fatalf("Send %dB: %v", sz, err)
		}
		_, _, got, err := ds.Receive(rxBuf)
		if err != nil {
			t.Fatalf("Receive %dB: %v", sz, err)
		}
		if !bytes.Equal(got, payload) {
			t.Fatalf("fragmented %dB echo mismatch (got %dB)", sz, len(got))
		}
	}

	// Automatic fallback: disabling cap2NativeDatagram causes OpenDatagram to return ErrDatagramUnsupported.
	pool.nativeDgramCap.Store(false)
	if _, err := pool.OpenDatagram(context.Background()); !errors.Is(err, tunnelproto.ErrDatagramUnsupported) {
		t.Fatalf("expected ErrDatagramUnsupported when cap disabled, got %v", err)
	}
	// Verify legacy CmdUDP stream still works seamlessly.
	st, err := pool.OpenStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := tunnelproto.WriteStreamHeader(st, tunnelproto.CmdUDP, echoAP.String()); err != nil {
		t.Fatal(err)
	}
	if err := tunnelproto.WriteUDPFrame(st, echoAP.String(), []byte("fallback-ok")); err != nil {
		t.Fatal(err)
	}
	_, got, err := tunnelproto.ReadUDPFrame(st, rxBuf)
	if err != nil || string(got) != "fallback-ok" {
		t.Fatalf("legacy CmdUDP fallback failed: %q err=%v", string(got), err)
	}
	_ = io.Discard
}
