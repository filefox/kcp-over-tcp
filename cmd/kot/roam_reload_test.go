package main

import (
	"bytes"
	"context"
	"io"
	"log"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"kot/internal/config"
	"kot/internal/faketcp"
	"kot/internal/rawlink"
	"kot/internal/socks5"
	"kot/internal/stats"
	"kot/internal/tunnel"
	"kot/pkg/transport"
	"kot/pkg/transport/udpmasq"
)

func startEchoTCP(t *testing.T) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func dialSOCKS5Target(t *testing.T, proxyAddr, targetAddr string) net.Conn {
	t.Helper()
	host, portStr, _ := net.SplitHostPort(targetAddr)
	port, _ := strconv.Atoi(portStr)
	ip := net.ParseIP(host).To4()

	c, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial socks5 %s: %v", proxyAddr, err)
	}
	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		_ = c.Close()
		t.Fatalf("socks5 greeting: %v", err)
	}
	var authRep [2]byte
	if _, err := io.ReadFull(c, authRep[:]); err != nil || authRep[1] != 0x00 {
		_ = c.Close()
		t.Fatalf("socks5 auth reply: %v %v", authRep, err)
	}
	req := []byte{0x05, 0x01, 0x00, 0x01, ip[0], ip[1], ip[2], ip[3], byte(port >> 8), byte(port)}
	if _, err := c.Write(req); err != nil {
		_ = c.Close()
		t.Fatalf("socks5 req: %v", err)
	}
	var rep [10]byte
	if _, err := io.ReadFull(c, rep[:]); err != nil || rep[1] != 0x00 {
		_ = c.Close()
		t.Fatalf("socks5 connect reply: %v %v", rep, err)
	}
	return c
}

func echoRoundTrip(c net.Conn, payload []byte, timeout time.Duration) error {
	_ = c.SetDeadline(time.Now().Add(timeout))
	if _, err := c.Write(payload); err != nil {
		return err
	}
	got := make([]byte, len(payload))
	_, err := io.ReadFull(c, got)
	if err != nil {
		return err
	}
	if !bytes.Equal(got, payload) {
		return io.ErrUnexpectedEOF
	}
	return nil
}

func reserveFreeTCPAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func waitTCPListening(t *testing.T, addr string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err == nil {
			_ = c.Close()
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("listener %s did not come up in time", addr)
}

func TestClientLocalNetRoamGatewayMACLiveRecovery(t *testing.T) {
	echoAddr, stopEcho := startEchoTCP(t)
	defer stopEcho()
	proxyAddr := reserveFreeTCPAddr(t)

	cliLink, srvLink := rawlink.NewMockPair()
	defer srvLink.Close()

	oldMAC := [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01}
	newMAC := [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x02}
	var wantMAC atomic.Uint64
	wantMAC.Store(uint64(oldMAC[5]))
	cliLink.SetDropFunc(func(frame []byte) bool {
		if len(frame) < 6 {
			return false
		}
		return uint64(frame[5]) != wantMAC.Load()
	})

	srvIP := netip.MustParseAddr("203.0.113.10")
	cliEnv1 := &rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       netip.MustParseAddr("192.168.10.10"),
		LocalMAC:      [6]byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x55},
		GatewayMAC:    oldMAC,
	}
	cliEnv2 := &rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       netip.MustParseAddr("192.168.10.10"),
		LocalMAC:      [6]byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x55},
		GatewayMAC:    newMAC,
	}
	srvEnv := rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       srvIP,
		LocalMAC:      oldMAC,
	}

	cfg, err := config.Parse([]byte("psk: roam-mac-psk\nserver_addr: 203.0.113.10:443\nlisten_addr: 203.0.113.10:443\ntls:\n  enabled: false\nsocks5:\n  listen: " + proxyAddr + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	srvConn, err := faketcp.ListenServer(srvLink, faketcp.ServerConfig{
		Env: srvEnv, ListenPort: 443, PSK: []byte(cfg.PSK), Cipher: cfg.Cipher, VerifyChecksum: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	tunSrv, err := tunnel.NewServer(srvConn, cfg, func(st net.Conn) {
		socks5.HandleServerStream(ctx, st, 5*time.Second)
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = tunSrv.Serve(ctx) }()
	defer tunSrv.Close()

	var curEnv atomic.Pointer[rawlink.NetEnv]
	curEnv.Store(cliEnv1)

	logger := log.New(io.Discard, "", 0)
	rt := newClientRuntime(cfg, "", false, "auto", &stats.Counters{}, logger)
	rt.rootCtx = ctx
	rt.errCh = make(chan error, 8)
	rt.discoverNetEnvFn = func(netip.Addr, string, string, string) (*rawlink.NetEnv, error) {
		cp := *curEnv.Load()
		return &cp, nil
	}
	rt.openLiveFn = func(string, rawlink.FilterSpec) (rawlink.RawLink, error) { return cliLink, nil }

	if _, err := rt.resolveEndpoints(ctx); err != nil {
		t.Fatal(err)
	}
	if err := rt.initSharedMuxes(); err != nil {
		t.Fatal(err)
	}
	defer rt.closeResources()
	for _, item := range rt.resolved {
		if err := rt.initPool(item); err != nil {
			t.Fatal(err)
		}
		inb, err := startEndpointInboundsManaged(ctx, item.ep, item.openStream, rt.counters, logger, rt.errCh)
		if err != nil {
			t.Fatal(err)
		}
		item.inbounds = inb
	}
	waitTCPListening(t, proxyAddr)

	// Open a long-lived TCP stream and verify traffic flows before roaming.
	conn := dialSOCKS5Target(t, proxyAddr, echoAddr)
	defer conn.Close()
	if err := echoRoundTrip(conn, []byte("before-gw-roam"), 2*time.Second); err != nil {
		t.Fatalf("pre-roam echo failed: %v", err)
	}

	// Switch gateway MAC: frames with oldMAC are blackholed.
	wantMAC.Store(uint64(newMAC[5]))
	curEnv.Store(cliEnv2)

	t0 := time.Now()
	if ok := rt.handleLocalNetChange(ctx, rawlink.NetChangeEvent{Reason: rawlink.NetChangeNeighbor, At: t0}); !ok {
		t.Fatal("handleLocalNetChange returned false")
	}
	// The SAME active TCP connection MUST resume echoing in < 500ms.
	if err := echoRoundTrip(conn, []byte("after-gw-roam-same-conn"), 450*time.Millisecond); err != nil {
		t.Fatalf("active TCP conn failed to recover after gateway MAC roam: %v", err)
	}
	if elapsed := time.Since(t0); elapsed >= 500*time.Millisecond {
		t.Fatalf("gateway MAC recovery took %v, want < 500ms", elapsed)
	}
}

func TestClientLocalNetRoamNICSwitchUnder500ms(t *testing.T) {
	echoAddr, stopEcho := startEchoTCP(t)
	defer stopEcho()
	proxyAddr := reserveFreeTCPAddr(t)

	// Server accepts packets routed from whichever mock link (eth0 or eth1) is active.
	srvIP := netip.MustParseAddr("203.0.113.20")
	srvEnv := rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       srvIP,
		LocalMAC:      [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
	}
	var srvLinkMu sync.RWMutex
	var activeCliLink *sharedRouteLink
	srvLink := &sharedRouteLink{
		rxCh:   make(chan []byte, 4096),
		doneCh: make(chan struct{}),
		txFn: func(pkt []byte) error {
			srvLinkMu.RLock()
			dst := activeCliLink
			srvLinkMu.RUnlock()
			if dst == nil || dst.closed.Load() {
				return nil
			}
			select {
			case dst.rxCh <- pkt:
			default:
			}
			return nil
		},
	}
	defer srvLink.Close()

	makeCliLink := func() *sharedRouteLink {
		return &sharedRouteLink{
			rxCh:   make(chan []byte, 4096),
			doneCh: make(chan struct{}),
			txFn: func(pkt []byte) error {
				if srvLink.closed.Load() {
					return nil
				}
				select {
				case srvLink.rxCh <- pkt:
				default:
				}
				return nil
			},
		}
	}

	linkA := makeCliLink()
	linkB := makeCliLink()
	activeCliLink = linkA

	cfg, err := config.Parse([]byte("psk: roam-nic-psk\nserver_addr: 203.0.113.20:443\nlisten_addr: 203.0.113.20:443\ntls:\n  enabled: false\nstripe_conns: 1\nsocks5:\n  listen: " + proxyAddr + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	srvConn, err := faketcp.ListenServer(srvLink, faketcp.ServerConfig{
		Env: srvEnv, ListenPort: 443, PSK: []byte(cfg.PSK), Cipher: cfg.Cipher, VerifyChecksum: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	tunSrv, err := tunnel.NewServer(srvConn, cfg, func(st net.Conn) {
		socks5.HandleServerStream(ctx, st, 5*time.Second)
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = tunSrv.Serve(ctx) }()
	defer tunSrv.Close()

	envA := &rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       netip.MustParseAddr("192.168.1.10"),
		LocalMAC:      [6]byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x01},
		GatewayMAC:    [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
	}
	envB := &rawlink.NetEnv{
		InterfaceName: "eth1",
		LocalIP:       netip.MustParseAddr("192.168.2.10"),
		LocalMAC:      [6]byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x02},
		GatewayMAC:    [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
	}
	var curEnv atomic.Pointer[rawlink.NetEnv]
	curEnv.Store(envA)

	logger := log.New(io.Discard, "", 0)
	rt := newClientRuntime(cfg, "", false, "auto", &stats.Counters{}, logger)
	rt.rootCtx = ctx
	rt.errCh = make(chan error, 8)
	rt.discoverNetEnvFn = func(netip.Addr, string, string, string) (*rawlink.NetEnv, error) {
		cp := *curEnv.Load()
		return &cp, nil
	}
	rt.openLiveFn = func(iface string, _ rawlink.FilterSpec) (rawlink.RawLink, error) {
		if iface == "eth1" {
			return linkB, nil
		}
		return linkA, nil
	}

	if _, err := rt.resolveEndpoints(ctx); err != nil {
		t.Fatal(err)
	}
	if err := rt.initSharedMuxes(); err != nil {
		t.Fatal(err)
	}
	defer rt.closeResources()
	for _, item := range rt.resolved {
		if err := rt.initPool(item); err != nil {
			t.Fatal(err)
		}
		inb, err := startEndpointInboundsManaged(ctx, item.ep, item.openStream, rt.counters, logger, rt.errCh)
		if err != nil {
			t.Fatal(err)
		}
		item.inbounds = inb
	}
	waitTCPListening(t, proxyAddr)

	c1 := dialSOCKS5Target(t, proxyAddr, echoAddr)
	if err := echoRoundTrip(c1, []byte("before-nic-switch"), 2*time.Second); err != nil {
		_ = c1.Close()
		t.Fatalf("pre-switch echo failed: %v", err)
	}
	_ = c1.Close()

	// Kill eth0 and switch OS routing to eth1.
	_ = linkA.Close()
	srvLinkMu.Lock()
	activeCliLink = linkB
	srvLinkMu.Unlock()
	curEnv.Store(envB)

	t0 := time.Now()
	if ok := rt.handleLocalNetChange(ctx, rawlink.NetChangeEvent{Reason: rawlink.NetChangeOSNotify, At: t0}); !ok {
		t.Fatal("handleLocalNetChange returned false on NIC switch")
	}

	// Verify proxy recovers forwarding over eth1 in < 500ms without restarting process.
	c2 := dialSOCKS5Target(t, proxyAddr, echoAddr)
	defer c2.Close()
	if err := echoRoundTrip(c2, []byte("after-nic-switch-eth1"), 450*time.Millisecond); err != nil {
		t.Fatalf("post-switch echo failed: %v", err)
	}
	if elapsed := time.Since(t0); elapsed >= 500*time.Millisecond {
		t.Fatalf("NIC switch recovery took %v, want < 500ms", elapsed)
	}
}

func TestClientFullHotReload(t *testing.T) {
	echoAddr, stopEcho := startEchoTCP(t)
	defer stopEcho()
	addrA1 := reserveFreeTCPAddr(t)
	addrB1 := reserveFreeTCPAddr(t)
	addrB2 := reserveFreeTCPAddr(t)
	addrC1 := reserveFreeTCPAddr(t)

	cliEnv := rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       netip.MustParseAddr("192.168.100.10"),
		LocalMAC:      [6]byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x55},
		GatewayMAC:    [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	srvIPs := []netip.Addr{
		netip.MustParseAddr("203.0.113.10"),
		netip.MustParseAddr("203.0.113.11"),
		netip.MustParseAddr("203.0.113.12"),
	}
	srvLinks := make([]*sharedRouteLink, len(srvIPs))
	var cliLinksMu sync.Mutex
	var cliLinks []*sharedRouteLink
	makeCliMuxLink := func() *sharedRouteLink {
		cl := &sharedRouteLink{
			rxCh:   make(chan []byte, 4096),
			doneCh: make(chan struct{}),
			txFn: func(pkt []byte) error {
				if len(pkt) < 34 {
					return nil
				}
				var d4 [4]byte
				copy(d4[:], pkt[30:34])
				dst := netip.AddrFrom4(d4)
				for i, ip := range srvIPs {
					if dst == ip && !srvLinks[i].closed.Load() {
						select {
						case srvLinks[i].rxCh <- pkt:
						default:
						}
						return nil
					}
				}
				return nil
			},
		}
		cliLinksMu.Lock()
		cliLinks = append(cliLinks, cl)
		cliLinksMu.Unlock()
		return cl
	}
	for i, ip := range srvIPs {
		srvLinks[i] = &sharedRouteLink{
			rxCh:   make(chan []byte, 4096),
			doneCh: make(chan struct{}),
			txFn: func(pkt []byte) error {
				cliLinksMu.Lock()
				snapshot := append([]*sharedRouteLink(nil), cliLinks...)
				cliLinksMu.Unlock()
				for _, cl := range snapshot {
					if !cl.closed.Load() {
						select {
						case cl.rxCh <- pkt:
						default:
						}
					}
				}
				return nil
			},
		}
		defer srvLinks[i].Close()
		cfg, _ := config.Parse([]byte("psk: hot-cli-psk\nserver_addr: " + ip.String() + ":443\nlisten_addr: " + ip.String() + ":443\ntls:\n  enabled: false\n"))
		srvConn, err := faketcp.ListenServer(srvLinks[i], faketcp.ServerConfig{
			Env: rawlink.NetEnv{InterfaceName: "eth0", LocalIP: ip, LocalMAC: [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee}},
			ListenPort: 443, PSK: []byte(cfg.PSK), Cipher: cfg.Cipher, VerifyChecksum: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		tunSrv, err := tunnel.NewServer(srvConn, cfg, func(st net.Conn) {
			socks5.HandleServerStream(ctx, st, 5*time.Second)
		})
		if err != nil {
			t.Fatal(err)
		}
		go func() { _ = tunSrv.Serve(ctx) }()
		defer tunSrv.Close()
	}

	initYAML := `
psk: hot-cli-psk
tls:
  enabled: false
kcp:
  mode: brutal
  max_bandwidth_mbps: 500
endpoints:
  - name: ep-a
    server_addr: 203.0.113.10:443
    socks5: { listen: "` + addrA1 + `" }
  - name: ep-b
    server_addr: 203.0.113.11:443
    socks5: { listen: "` + addrB1 + `" }
`
	initCfg, err := config.Parse([]byte(initYAML))
	if err != nil {
		t.Fatal(err)
	}
	logger := log.New(io.Discard, "", 0)
	rt := newClientRuntime(initCfg, "", false, "auto", &stats.Counters{}, logger)
	rt.rootCtx = ctx
	rt.errCh = make(chan error, 16)
	rt.discoverNetEnvFn = func(netip.Addr, string, string, string) (*rawlink.NetEnv, error) {
		cp := cliEnv
		return &cp, nil
	}
	rt.openLiveFn = func(string, rawlink.FilterSpec) (rawlink.RawLink, error) { return makeCliMuxLink(), nil }

	if _, err := rt.resolveEndpoints(ctx); err != nil {
		t.Fatal(err)
	}
	if err := rt.initSharedMuxes(); err != nil {
		t.Fatal(err)
	}
	defer rt.closeResources()
	for _, item := range rt.resolved {
		if err := rt.initPool(item); err != nil {
			t.Fatal(err)
		}
		inb, err := startEndpointInboundsManaged(ctx, item.ep, item.openStream, rt.counters, logger, rt.errCh)
		if err != nil {
			t.Fatal(err)
		}
		item.inbounds = inb
	}
	waitTCPListening(t, addrA1)
	waitTCPListening(t, addrB1)

	// Keep an active TCP stream on ep-a across reload.
	connA := dialSOCKS5Target(t, addrA1, echoAddr)
	defer connA.Close()
	if err := echoRoundTrip(connA, []byte("ep-a-before-reload"), 2*time.Second); err != nil {
		t.Fatalf("ep-a pre-reload echo: %v", err)
	}

	// Reload:
	// - ep-a: bandwidth limit updated only (max_bandwidth_mbps 500 -> 200)
	// - ep-b: inbound port moved addrB1 -> addrB2
	// - ep-c: newly added endpoint on addrC1
	reloadYAML := `
psk: hot-cli-psk
tls:
  enabled: false
kcp:
  mode: brutal
  max_bandwidth_mbps: 200
endpoints:
  - name: ep-a
    server_addr: 203.0.113.10:443
    socks5: { listen: "` + addrA1 + `" }
  - name: ep-b
    server_addr: 203.0.113.11:443
    socks5: { listen: "` + addrB2 + `" }
  - name: ep-c
    server_addr: 203.0.113.12:443
    socks5: { listen: "` + addrC1 + `" }
`
	reloadCfg, err := config.Parse([]byte(reloadYAML))
	if err != nil {
		t.Fatal(err)
	}
	if err := rt.applyClientConfig(ctx, reloadCfg); err != nil {
		t.Fatalf("applyClientConfig: %v", err)
	}

	// 1. ep-a active stream stays alive with zero drops.
	if err := echoRoundTrip(connA, []byte("ep-a-after-reload"), 2*time.Second); err != nil {
		t.Fatalf("ep-a active stream broke on reload: %v", err)
	}
	// 2. ep-b moved to addrB2 and addrB1 stopped.
	waitTCPListening(t, addrB2)
	if c, err := net.DialTimeout("tcp", addrB1, 150*time.Millisecond); err == nil {
		_ = c.Close()
		t.Fatalf("expected old ep-b listener %s closed after reload", addrB1)
	}
	connB := dialSOCKS5Target(t, addrB2, echoAddr)
	defer connB.Close()
	if err := echoRoundTrip(connB, []byte("ep-b-new-port"), 2*time.Second); err != nil {
		t.Fatalf("ep-b new port echo failed: %v", err)
	}
	// 3. ep-c added and works.
	waitTCPListening(t, addrC1)
	connC := dialSOCKS5Target(t, addrC1, echoAddr)
	defer connC.Close()
	if err := echoRoundTrip(connC, []byte("ep-c-added"), 2*time.Second); err != nil {
		t.Fatalf("ep-c echo failed: %v", err)
	}

	// 4. Reload removing ep-c closes addrC1 cleanly while ep-a stays alive.
	removeYAML := `
psk: hot-cli-psk
tls:
  enabled: false
kcp:
  mode: brutal
  max_bandwidth_mbps: 200
endpoints:
  - name: ep-a
    server_addr: 203.0.113.10:443
    socks5: { listen: "` + addrA1 + `" }
`
	removeCfg, err := config.Parse([]byte(removeYAML))
	if err != nil {
		t.Fatal(err)
	}
	if err := rt.applyClientConfig(ctx, removeCfg); err != nil {
		t.Fatalf("applyClientConfig remove: %v", err)
	}
	if c, err := net.DialTimeout("tcp", addrC1, 150*time.Millisecond); err == nil {
		_ = c.Close()
		t.Fatalf("expected removed ep-c listener %s closed", addrC1)
	}
	if err := echoRoundTrip(connA, []byte("ep-a-still-alive"), 2*time.Second); err != nil {
		t.Fatalf("ep-a broke after removing ep-c: %v", err)
	}
}

func TestServerFullHotReload(t *testing.T) {
	echoAddr, stopEcho := startEchoTCP(t)
	defer stopEcho()

	srvIP := netip.MustParseAddr("203.0.113.30")
	srvEnv := rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       srvIP,
		LocalMAC:      [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
	}
	cliEnv := rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       netip.MustParseAddr("192.168.100.10"),
		LocalMAC:      [6]byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x55},
		GatewayMAC:    [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
	}

	var cliLinkMu sync.RWMutex
	var srvLinks []*sharedRouteLink
	var cliLink *sharedRouteLink
	makeSrvLink := func() *sharedRouteLink {
		sl := &sharedRouteLink{
			rxCh:   make(chan []byte, 4096),
			doneCh: make(chan struct{}),
			txFn: func(pkt []byte) error {
				cliLinkMu.RLock()
				cl := cliLink
				cliLinkMu.RUnlock()
				if cl == nil || cl.closed.Load() {
					return nil
				}
				select {
				case cl.rxCh <- pkt:
				default:
				}
				return nil
			},
		}
		cliLinkMu.Lock()
		srvLinks = append(srvLinks, sl)
		cliLinkMu.Unlock()
		return sl
	}
	cliLink = &sharedRouteLink{
		rxCh:   make(chan []byte, 4096),
		doneCh: make(chan struct{}),
		txFn: func(pkt []byte) error {
			cliLinkMu.RLock()
			cur := srvLinks[len(srvLinks)-1]
			cliLinkMu.RUnlock()
			if cur == nil || cur.closed.Load() {
				return nil
			}
			select {
			case cur.rxCh <- pkt:
			default:
			}
			return nil
		},
	}
	defer cliLink.Close()

	initCfg, err := config.Parse([]byte(`
mode: server
psk: old-psk
listen_addr: 203.0.113.30:443
share_port: false
tls:
  enabled: false
kcp:
  mode: brutal
  max_bandwidth_mbps: 500
`))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	firstLink := makeSrvLink()
	srvConn, err := faketcp.ListenServer(firstLink, faketcp.ServerConfig{
		Env: srvEnv, ListenPort: 443, PSK: []byte(initCfg.PSK), Cipher: initCfg.Cipher, VerifyChecksum: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srvConn.Close()

	tunSrv, err := tunnel.NewServer(srvConn, initCfg, func(st net.Conn) {
		socks5.HandleServerStream(ctx, st, 5*time.Second)
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = tunSrv.Serve(ctx) }()
	defer tunSrv.Close()

	sr := &serverRuntime{
		cfg:         initCfg,
		env:         &srvEnv,
		listenIP:    srvIP,
		listenPorts: []uint16{443},
		srvConn:     srvConn,
		tunSrv:      tunSrv,
		counters:    &stats.Counters{},
		logger:      log.New(io.Discard, "", 0),
		discoverNetEnvFn: func(netip.Addr, string, string, string) (*rawlink.NetEnv, error) {
			cp := srvEnv
			return &cp, nil
		},
		openLiveFn: func(string, rawlink.FilterSpec) (rawlink.RawLink, error) {
			return makeSrvLink(), nil
		},
		detectListenersFn: func([]uint16) map[uint16]bool { return nil },
	}

	mux := faketcp.NewClientMux(cliLink, true)
	defer mux.Close()

	// Client 1 connects on :443 with old-psk before reload.
	cli1Cfg, _ := config.Parse([]byte("psk: old-psk\nserver_addr: 203.0.113.30:443\ntls:\n  enabled: false\n"))
	pool1, err := tunnel.NewClientPool(func(dctx context.Context) (*faketcp.ClientConn, error) {
		return faketcp.DialClientOnMux(dctx, mux, faketcp.ClientConfig{
			Env: cliEnv, ServerIP: srvIP, ServerPort: 443,
			PSK: []byte(cli1Cfg.PSK), Cipher: cli1Cfg.Cipher, VerifyChecksum: true,
		})
	}, cli1Cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer pool1.Close()

	proxy1Addr := reserveFreeTCPAddr(t)
	s51 := socks5.NewClientServer(proxy1Addr, "", "", pool1.OpenStream)
	go func() { _ = s51.Serve(ctx) }()
	defer s51.Close()
	waitTCPListening(t, proxy1Addr)

	conn1 := dialSOCKS5Target(t, proxy1Addr, echoAddr)
	defer conn1.Close()
	if err := echoRoundTrip(conn1, []byte("srv-before-reload"), 2*time.Second); err != nil {
		t.Fatalf("client1 pre-reload echo: %v", err)
	}

	// Reload server: add port 40443, rotate PSK to new-psk, lower max_bandwidth_mbps to 200.
	newCfg, err := config.Parse([]byte(`
mode: server
psk: new-psk
listen_addr: 203.0.113.30:443
listen_ports: ["40443"]
share_port: false
tls:
  enabled: false
kcp:
  mode: brutal
  max_bandwidth_mbps: 200
`))
	if err != nil {
		t.Fatal(err)
	}
	if err := sr.applyServerConfig(ctx, newCfg); err != nil {
		t.Fatalf("applyServerConfig: %v", err)
	}

	// 1. Existing client1 session on :443 stays alive across RawLink swap + port-set shift + PSK rotation!
	if err := echoRoundTrip(conn1, []byte("srv-after-reload-keep-conn1"), 2*time.Second); err != nil {
		t.Fatalf("client1 active stream broke after server hot-reload: %v", err)
	}

	// 2. New client2 connects on newly added port :40443 with rotated new-psk.
	cli2Cfg, _ := config.Parse([]byte("psk: new-psk\nserver_addr: 203.0.113.30:40443\ntls:\n  enabled: false\n"))
	pool2, err := tunnel.NewClientPool(func(dctx context.Context) (*faketcp.ClientConn, error) {
		return faketcp.DialClientOnMux(dctx, mux, faketcp.ClientConfig{
			Env: cliEnv, ServerIP: srvIP, ServerPort: 40443,
			PSK: []byte(cli2Cfg.PSK), Cipher: cli2Cfg.Cipher, VerifyChecksum: true,
		})
	}, cli2Cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer pool2.Close()

	proxy2Addr := reserveFreeTCPAddr(t)
	s52 := socks5.NewClientServer(proxy2Addr, "", "", pool2.OpenStream)
	go func() { _ = s52.Serve(ctx) }()
	defer s52.Close()
	waitTCPListening(t, proxy2Addr)

	conn2 := dialSOCKS5Target(t, proxy2Addr, echoAddr)
	defer conn2.Close()
	if err := echoRoundTrip(conn2, []byte("srv-new-port-40443-new-psk"), 2*time.Second); err != nil {
		t.Fatalf("client2 on reloaded :40443 failed: %v", err)
	}
}

func TestServerReloadLargePortRangeBandwidthOnly(t *testing.T) {
	cfg, err := config.Parse([]byte(`
mode: server
psk: range-reload-psk
listen_addr: 203.0.113.30:40000
listen_ports: ["40000-45000"]
share_port: false
tls:
  enabled: false
kcp:
  mode: brutal
  max_bandwidth_mbps: 300
`))
	if err != nil {
		t.Fatal(err)
	}
	listenIP, listenRanges, err := cfg.ResolvedListenAddrPortRanges()
	if err != nil {
		t.Fatal(err)
	}
	cliLink, srvLink := rawlink.NewMockPair()
	defer cliLink.Close()
	defer srvLink.Close()

	srvEnv := rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       listenIP,
		LocalMAC:      [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01},
	}
	srvConn, err := faketcp.ListenServer(srvLink, faketcp.ServerConfig{
		Env:              srvEnv,
		ListenPort:       listenRanges[0].Start,
		ListenPortRanges: toRawPortRanges(listenRanges),
		PSK:              []byte(cfg.PSK),
		Cipher:           cfg.Cipher,
		VerifyChecksum:   true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srvConn.Close()
	tunSrv, err := tunnel.NewServer(srvConn, cfg, func(st net.Conn) { _ = st.Close() })
	if err != nil {
		t.Fatal(err)
	}
	defer tunSrv.Close()

	var openLiveCalls atomic.Int32
	sr := &serverRuntime{
		cfg:          cfg,
		listenIP:     listenIP,
		listenRanges: listenRanges,
		queueNum:     cfg.ResolvedShareQueueNum(),
		srvConn:      srvConn,
		tunSrv:       tunSrv,
		activeLink:   srvLink,
		counters:     &stats.Counters{},
		logger:       log.New(io.Discard, "", 0),
		openLiveFn: func(string, rawlink.FilterSpec) (rawlink.RawLink, error) {
			openLiveCalls.Add(1)
			return srvLink, nil
		},
	}

	newCfg, err := config.Parse([]byte(`
mode: server
psk: range-reload-psk
listen_addr: 203.0.113.30:40000
listen_ports: ["40000-45000"]
share_port: false
tls:
  enabled: false
kcp:
  mode: brutal
  max_bandwidth_mbps: 150
`))
	if err != nil {
		t.Fatal(err)
	}
	if err := sr.applyServerConfig(context.Background(), newCfg); err != nil {
		t.Fatalf("applyServerConfig bandwidth-only on 40000-45000 failed: %v", err)
	}
	if got := openLiveCalls.Load(); got != 0 {
		t.Fatalf("expected 0 rawlink reopens for bandwidth-only reload on large range, got %d", got)
	}
}

func TestZeroPrivilegeNetRoamRebind(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	uConn, err := udpmasq.ListenServer(udpmasq.ServerConfig{
		ListenIP:   netip.MustParseAddr("127.0.0.1"),
		ListenPort: 0,
		PSK:        []byte("roam-zero-priv-psk"),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer uConn.Close()
	srvPort := uConn.BoundPorts()[0]

	echoAddr, stopEcho := startEchoTCP(t)
	defer stopEcho()
	srvCfg, _ := config.Parse([]byte("mode: server\npsk: roam-zero-priv-psk\nlisten_addr: 127.0.0.1:" + strconv.Itoa(int(srvPort)) + "\ntransports: [\"udp\"]\nkcp:\n  mode: brutal\n  fec_memory_path: none\n"))
	tunSrv, err := tunnel.NewServer(uConn, srvCfg, func(st net.Conn) {
		socks5.HandleServerStreamWithOptions(ctx, st, socks5.ServerOptions{DialTimeout: 3 * time.Second})
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = tunSrv.Serve(ctx) }()
	defer tunSrv.Close()

	proxyAddr := reserveFreeTCPAddr(t)
	cliCfg, _ := config.Parse([]byte("mode: client\npsk: roam-zero-priv-psk\nserver_addr: 127.0.0.1:" + strconv.Itoa(int(srvPort)) + "\ntransport: auto\nstripe_conns: 1\nsocks5:\n  listen: " + proxyAddr + "\nkcp:\n  mode: brutal\n  fec_memory_path: none\n"))
	rt := newClientRuntime(cliCfg, "", false, "auto", &stats.Counters{}, log.New(io.Discard, "", 0))
	rt.rootCtx = ctx
	rt.probeFakeTCPFn = func() error { return transport.ErrPrivilegeUnavailable }
	rt.errCh = make(chan error, 8)
	if _, err := rt.resolveEndpoints(ctx); err != nil {
		t.Fatal(err)
	}
	if err := rt.initPool(rt.resolved[0]); err != nil {
		t.Fatal(err)
	}
	defer rt.closeResources()
	inb, err := startEndpointInboundsManaged(ctx, rt.resolved[0].ep, rt.resolved[0].openStream, rt.counters, rt.logger, rt.errCh, rt.resolved[0].openDatagram)
	if err != nil {
		t.Fatal(err)
	}
	rt.resolved[0].inbounds = inb
	waitTCPListening(t, proxyAddr)

	c1 := dialSOCKS5Target(t, proxyAddr, echoAddr)
	if err := echoRoundTrip(c1, []byte("pre-roam-udp"), 3*time.Second); err != nil {
		_ = c1.Close()
		t.Fatalf("pre-roam echo failed: %v", err)
	}
	_ = c1.Close()

	if ok := rt.handleLocalNetChange(ctx, rawlink.NetChangeEvent{Reason: rawlink.NetChangeSleepWake}); !ok {
		t.Fatal("expected handleLocalNetChange to succeed for zero-priv endpoint")
	}

	c2 := dialSOCKS5Target(t, proxyAddr, echoAddr)
	defer c2.Close()
	if err := echoRoundTrip(c2, []byte("post-roam-udp"), 3*time.Second); err != nil {
		t.Fatalf("post-roam echo failed: %v", err)
	}
}

func TestZeroPrivRoamIgnoresNeighborAndUnchangedLocalIP(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	uConn, err := udpmasq.ListenServer(udpmasq.ServerConfig{
		ListenIP:   netip.MustParseAddr("127.0.0.1"),
		ListenPort: 0,
		PSK:        []byte("roam-zero-priv-neighbor-psk"),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer uConn.Close()
	srvPort := uConn.BoundPorts()[0]

	echoAddr, stopEcho := startEchoTCP(t)
	defer stopEcho()

	srvCfg, _ := config.Parse([]byte("mode: server\npsk: roam-zero-priv-neighbor-psk\nlisten_addr: 127.0.0.1:" + strconv.Itoa(int(srvPort)) + "\ntransports: [\"udp\"]\nkcp:\n  mode: brutal\n  fec_memory_path: none\n"))
	tunSrv, err := tunnel.NewServer(uConn, srvCfg, func(st net.Conn) {
		socks5.HandleServerStreamWithOptions(ctx, st, socks5.ServerOptions{DialTimeout: 3 * time.Second})
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = tunSrv.Serve(ctx) }()
	defer tunSrv.Close()

	proxyAddr := reserveFreeTCPAddr(t)
	cliCfg, _ := config.Parse([]byte("mode: client\npsk: roam-zero-priv-neighbor-psk\nserver_addr: 127.0.0.1:" + strconv.Itoa(int(srvPort)) + "\ntransport: udp\nstripe_conns: 1\nsocks5:\n  listen: " + proxyAddr + "\nkcp:\n  mode: brutal\n  fec_memory_path: none\n"))
	rt := newClientRuntime(cliCfg, "", false, "auto", &stats.Counters{}, log.New(io.Discard, "", 0))
	rt.rootCtx = ctx
	rt.errCh = make(chan error, 8)
	var curLocalIP atomic.Pointer[netip.Addr]
	ip1 := netip.MustParseAddr("192.0.2.10")
	curLocalIP.Store(&ip1)
	rt.probeLocalIPFn = func(_ netip.Addr, _ string) (netip.Addr, bool) {
		return *curLocalIP.Load(), true
	}
	if _, err := rt.resolveEndpoints(ctx); err != nil {
		t.Fatal(err)
	}
	if err := rt.initPool(rt.resolved[0]); err != nil {
		t.Fatal(err)
	}
	defer rt.closeResources()
	inb, err := startEndpointInboundsManaged(ctx, rt.resolved[0].ep, rt.resolved[0].openStream, rt.counters, rt.logger, rt.errCh, rt.resolved[0].openDatagram)
	if err != nil {
		t.Fatal(err)
	}
	rt.resolved[0].inbounds = inb
	waitTCPListening(t, proxyAddr)

	// Open a long-lived stream and verify routine LAN neighbor events AND
	// OS route/link notifications with unchanged local IP do NOT drop it.
	c1 := dialSOCKS5Target(t, proxyAddr, echoAddr)
	defer c1.Close()
	if err := echoRoundTrip(c1, []byte("before-neighbor"), 3*time.Second); err != nil {
		t.Fatalf("before-neighbor echo failed: %v", err)
	}
	if ok := rt.handleLocalNetChange(ctx, rawlink.NetChangeEvent{Reason: rawlink.NetChangeNeighbor}); !ok {
		t.Fatal("handleLocalNetChange(Neighbor) returned false")
	}
	if err := echoRoundTrip(c1, []byte("after-neighbor"), 3*time.Second); err != nil {
		t.Fatalf("active zero-priv stream broke on NetChangeNeighbor: %v", err)
	}
	if ok := rt.handleLocalNetChange(ctx, rawlink.NetChangeEvent{Reason: rawlink.NetChangeOSNotify}); !ok {
		t.Fatal("handleLocalNetChange(OSNotify same IP) returned false")
	}
	if err := echoRoundTrip(c1, []byte("after-same-ip"), 3*time.Second); err != nil {
		t.Fatalf("active zero-priv stream broke on unchanged-IP OSNotify: %v", err)
	}

	// Changing outbound local IP must trigger a rebind and update unprivLocalIP.
	ip2 := netip.MustParseAddr("192.0.2.20")
	curLocalIP.Store(&ip2)
	if ok := rt.handleLocalNetChange(ctx, rawlink.NetChangeEvent{Reason: rawlink.NetChangeOSNotify}); !ok {
		t.Fatal("handleLocalNetChange(OSNotify new IP) returned false")
	}
	if got := rt.resolved[0].unprivLocalIP; got != ip2 {
		t.Fatalf("unprivLocalIP = %s, want %s", got, ip2)
	}
	c2 := dialSOCKS5Target(t, proxyAddr, echoAddr)
	defer c2.Close()
	if err := echoRoundTrip(c2, []byte("after-ip-change"), 3*time.Second); err != nil {
		t.Fatalf("post-IP-change echo failed: %v", err)
	}
}
