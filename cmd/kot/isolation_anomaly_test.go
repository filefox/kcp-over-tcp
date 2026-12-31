package main

import (
	"context"
	"errors"
	"io"
	"log"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"kot/internal/config"
	"kot/internal/faketcp"
	"kot/internal/rawlink"
	"kot/internal/stats"
)

func TestMultiNodeStartupIsolatesDeadDNSAndRecoversLater(t *testing.T) {
	cfg, err := config.Parse([]byte(`
mode: client
psk: "isolation-test-psk-123456"
endpoints:
  - name: dead-dns-node
    server_addr: "dead.example.invalid:2083"
    transport: udp
  - name: healthy-node
    server_addr: "198.51.100.20:2083"
    transport: udp
`))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	var deadResolved atomic.Bool
	rt := newClientRuntime(cfg, "", false, "none", &stats.Counters{}, log.New(io.Discard, "", 0))
	rt.resolveServerAddrFn = func(ctx context.Context, rawAddr, localIP string, prefer netip.Addr) (netip.Addr, uint16, error) {
		if strings.HasPrefix(rawAddr, "dead.example.invalid") {
			if !deadResolved.Load() {
				return netip.Addr{}, 0, errors.New("no such host")
			}
			return netip.MustParseAddr("198.51.100.99"), 2083, nil
		}
		return config.ResolveServerAddrPrefer(ctx, rawAddr, localIP, prefer)
	}

	ctx := context.Background()
	if _, err := rt.resolveEndpoints(ctx); err != nil {
		t.Fatalf("resolveEndpoints must NOT fail entire multi-node client when 1 domain fails DNS: %v", err)
	}
	defer rt.closeResources()

	for _, item := range rt.resolved {
		if err := rt.initPool(item); err != nil {
			t.Fatalf("initPool(%s): %v", item.ep.Name, err)
		}
	}

	deadItem := rt.resolved[0]
	healthyItem := rt.resolved[1]
	if !deadItem.deferredDNS.Load() || deadItem.currentPool() != nil {
		t.Fatal("expected dead-dns-node to be in deferredDNS state with nil pool")
	}
	if healthyItem.deferredDNS.Load() || healthyItem.currentPool() == nil {
		t.Fatal("expected healthy-node to initialize normally")
	}
	if _, err := deadItem.openStream(ctx); err == nil || !strings.Contains(err.Error(), "DNS") {
		t.Fatalf("expected descriptive DNS error from deferred endpoint, got %v", err)
	}

	// Once DNS recovers, refreshEndpointDNS activates dead-dns-node online.
	deadResolved.Store(true)
	if !rt.refreshEndpointDNS(ctx, 0, deadItem) {
		t.Fatal("expected refreshEndpointDNS to activate recovered deferred-DNS endpoint")
	}
	if deadItem.deferredDNS.Load() || deadItem.currentPool() == nil {
		t.Fatal("expected dead-dns-node pool to be live after DNS recovery")
	}
	if deadItem.serverIP != netip.MustParseAddr("198.51.100.99") {
		t.Fatalf("unexpected resolved IP: %v", deadItem.serverIP)
	}
}

func TestDNSRefreshSlowNodeDoesNotBlockRebindOrSibling(t *testing.T) {
	cfg, err := config.Parse([]byte(`
mode: client
psk: "dns-nonblock-psk-123456"
endpoints:
  - name: slow-dns
    server_addr: "slow.example.invalid:2083"
    transport: udp
  - name: fast-dns
    server_addr: "fast.example.invalid:2083"
    transport: udp
`))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	var slowHanging atomic.Bool
	rt := newClientRuntime(cfg, "", false, "none", &stats.Counters{}, log.New(io.Discard, "", 0))
	rt.probeLocalIPFn = func(_ netip.Addr, _ string) (netip.Addr, bool) {
		return netip.MustParseAddr("192.0.2.10"), true
	}
	rt.resolveServerAddrFn = func(ctx context.Context, rawAddr, _ string, _ netip.Addr) (netip.Addr, uint16, error) {
		if strings.HasPrefix(rawAddr, "slow.example.invalid") {
			if slowHanging.Load() {
				select {
				case <-ctx.Done():
					return netip.Addr{}, 0, ctx.Err()
				case <-time.After(1500 * time.Millisecond):
					return netip.MustParseAddr("198.51.100.10"), 2083, nil
				}
			}
			return netip.MustParseAddr("198.51.100.10"), 2083, nil
		}
		return netip.MustParseAddr("198.51.100.20"), 2083, nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if _, err := rt.resolveEndpoints(ctx); err != nil {
		t.Fatalf("resolveEndpoints: %v", err)
	}
	defer rt.closeResources()
	for _, item := range rt.resolved {
		if err := rt.initPool(item); err != nil {
			t.Fatalf("initPool: %v", err)
		}
	}

	// Start a 1.5s hanging DNS refresh on slow-dns.
	slowHanging.Store(true)
	slowDone := make(chan struct{})
	go func() {
		defer close(slowDone)
		rt.refreshEndpointDNS(ctx, 0, rt.resolved[0])
	}()
	time.Sleep(40 * time.Millisecond)

	// Concurrently run handleLocalNetChange AND sibling DNS refresh: neither may block on slow-dns!
	start := time.Now()
	rt.refreshEndpointDNS(ctx, 1, rt.resolved[1])
	_ = rt.handleLocalNetChange(ctx, rawlink.NetChangeEvent{Reason: rawlink.NetChangeOSNotify})
	if elapsed := time.Since(start); elapsed > 400*time.Millisecond {
		t.Fatalf("slow DNS on node 0 blocked sibling refresh/roam for %s (want < 400ms)", elapsed)
	}
	cancel()
	<-slowDone
}

func TestSharedMuxSingleDeadNodeDoesNotTearDownHealthySibling(t *testing.T) {
	origCooldown := muxRebuildCooldown
	origDead := muxDeadRebuildMinInterval
	origThresh := muxRebuildTimeoutThreshold
	origGrace := muxAliveRXGrace
	muxRebuildCooldown = 20 * time.Millisecond
	muxDeadRebuildMinInterval = 20 * time.Millisecond
	muxRebuildTimeoutThreshold = 2
	muxAliveRXGrace = 10 * time.Millisecond
	t.Cleanup(func() {
		muxRebuildCooldown = origCooldown
		muxDeadRebuildMinInterval = origDead
		muxRebuildTimeoutThreshold = origThresh
		muxAliveRXGrace = origGrace
	})

	cfg, err := config.Parse([]byte(`
mode: client
psk: "shared-mux-isolation-psk"
endpoints:
  - name: dead-vps
    server_addr: "198.51.100.31:443"
    transport: faketcp
  - name: healthy-vps
    server_addr: "198.51.100.32:443"
    transport: faketcp
`))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	var opened atomic.Int32
	rt := newClientRuntime(cfg, "", false, "none", &stats.Counters{}, log.New(io.Discard, "", 0))
	rt.rootCtx = context.Background()
	rt.discoverNetEnvFn = func(netip.Addr, string, string, string) (*rawlink.NetEnv, error) {
		return &rawlink.NetEnv{
			InterfaceName: "eth0",
			LocalIP:       netip.MustParseAddr("192.0.2.10"),
			LocalMAC:      [6]byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x01},
			GatewayMAC:    [6]byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x02},
		}, nil
	}
	rt.openLiveFn = func(string, rawlink.FilterSpec) (rawlink.RawLink, error) {
		opened.Add(1)
		return newControllableRawLink(), nil
	}

	if _, err := rt.resolveEndpoints(context.Background()); err != nil {
		t.Fatalf("resolveEndpoints: %v", err)
	}
	if err := rt.initSharedMuxes(); err != nil {
		t.Fatalf("initSharedMuxes: %v", err)
	}
	defer rt.closeResources()

	mm := rt.resolved[0].mux
	if mm == nil || rt.resolved[1].mux != mm || mm.refs != 2 {
		t.Fatalf("expected both endpoints sharing one mux with refs=2, got mm=%v refs=%d", mm, mm.refs)
	}

	// 1. Repeated SYN-ACK timeouts from ONLY dead-vps must NOT rebuild the shared mux.
	for i := 0; i < 4; i++ {
		mm.onEndpointDialResult("dead-vps", faketcp.ErrSYNACKTimeout)
	}
	time.Sleep(120 * time.Millisecond)
	if opened.Load() != 1 || rt.resolved[1].mux != mm || mm.mux.IsClosed() {
		t.Fatalf("single dead endpoint triggered shared mux rebuild affecting healthy sibling! opened=%d closed=%v",
			opened.Load(), mm.mux.IsClosed())
	}

	// 2. Once a SECOND distinct endpoint on the same mux also times out, rebuild DOES trigger.
	mm.onEndpointDialResult("healthy-vps", faketcp.ErrSYNACKTimeout)
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) && opened.Load() < 2 {
		time.Sleep(15 * time.Millisecond)
	}
	if opened.Load() < 2 {
		t.Fatalf("expected shared mux rebuild once >=2 distinct endpoints timed out, opened=%d", opened.Load())
	}
}
