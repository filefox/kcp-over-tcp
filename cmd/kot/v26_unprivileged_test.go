package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"testing"
	"time"

	"kot/internal/config"
	"kot/internal/rawlink"
	"kot/internal/socks5"
	"kot/internal/stats"
	"kot/internal/tunnel"
	"kot/pkg/transport"
	"kot/pkg/transport/udpmasq"
	"kot/pkg/transport/xhttp"
)

func dialSOCKS5TCP(t *testing.T, socksAddr, targetAddr string) net.Conn {
	t.Helper()
	waitTCPListening(t, socksAddr)
	conn, err := net.DialTimeout("tcp", socksAddr, 4*time.Second)
	if err != nil {
		t.Fatalf("dial socks5 %s: %v", socksAddr, err)
	}
	// Greeting: ver=5, 1 method, no-auth=0
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		_ = conn.Close()
		t.Fatalf("socks5 greeting write: %v", err)
	}
	var gResp [2]byte
	if _, err := io.ReadFull(conn, gResp[:]); err != nil || gResp[0] != 0x05 || gResp[1] != 0x00 {
		_ = conn.Close()
		t.Fatalf("socks5 greeting resp=%v err=%v", gResp, err)
	}
	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	ip := net.ParseIP(host).To4()
	p, _ := strconv.Atoi(portStr)
	req := []byte{0x05, 0x01, 0x00, 0x01, ip[0], ip[1], ip[2], ip[3], byte(p >> 8), byte(p)}
	if _, err := conn.Write(req); err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	var rep [10]byte
	if _, err := io.ReadFull(conn, rep[:]); err != nil || rep[1] != 0x00 {
		_ = conn.Close()
		t.Fatalf("socks5 connect failed: rep=%v err=%v", rep, err)
	}
	return conn
}

func TestV26ZeroPrivilegeAutoModeUDPAndXHTTPFallback(t *testing.T) {
	// Local HTTP origin reachable via SOCKS5 TCP through the tunnel.
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("zero-priv-ok:" + r.URL.Path))
	}))
	defer origin.Close()
	originAddr := origin.Listener.Addr().String()

	// Pick a free port for dual-protocol UDP (udpmasq) + TCP (xhttp) coexistence!
	udpProbe, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	srvPort := uint16(udpProbe.LocalAddr().(*net.UDPAddr).Port)
	_ = udpProbe.Close()

	psk := "v26-unprivileged-psk-secret"
	srvCfg, err := config.Parse([]byte(`
mode: server
psk: ` + psk + `
listen_addr: 127.0.0.1:` + strconv.Itoa(int(srvPort)) + `
transports: ["udp", "xhttp"]
kcp:
  mode: brutal
  fec_memory_path: none
`))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Start zero-privilege server with UDP/H3-Masquerade + XHTTP on the SAME port (UDP+TCP).
	streamHandler := func(st net.Conn) {
		defer st.Close()
		socks5.HandleServerStreamWithOptions(ctx, st, socks5.ServerOptions{DialTimeout: 5 * time.Second})
	}
	uConn, err := udpmasq.ListenServer(udpmasq.ServerConfig{
		ListenIP:   netip.MustParseAddr("127.0.0.1"),
		ListenPort: srvPort,
		PSK:        []byte(psk),
	})
	if err != nil {
		t.Fatalf("udpmasq ListenServer: %v", err)
	}
	defer uConn.Close()
	uTunSrv, err := tunnel.NewServer(uConn, srvCfg, streamHandler)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = uTunSrv.Serve(ctx) }()
	defer uTunSrv.Close()

	xSrv, err := xhttp.ListenServer(xhttp.ServerConfig{
		ListenAddr: net.JoinHostPort("127.0.0.1", strconv.Itoa(int(srvPort))),
		Path:       srvCfg.XHTTP.Path,
		PSK:        []byte(psk),
		UseTLS:     true,
	})
	if err != nil {
		t.Fatalf("xhttp ListenServer on same port %d: %v", srvPort, err)
	}
	defer xSrv.Close()
	go func() { _ = uTunSrv.ServeStreamListener(ctx, xSrv) }()

	// Client runtime with Fake-TCP preflight returning ErrPrivilegeUnavailable -> auto falls back cleanly!
	pickFreeTCP := func() string {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		a := ln.Addr().String()
		_ = ln.Close()
		return a
	}
	socksAddr := pickFreeTCP()
	cliCfg, err := config.Parse([]byte(`
mode: client
psk: ` + psk + `
server_addr: 127.0.0.1:` + strconv.Itoa(int(srvPort)) + `
transport: auto
stripe_conns: 1
socks5:
  listen: ` + socksAddr + `
kcp:
  mode: brutal
  fec_memory_path: none
`))
	if err != nil {
		t.Fatal(err)
	}
	logger := log.New(io.Discard, "", 0)
	rt := newClientRuntime(cliCfg, "", false, "auto", &stats.Counters{}, logger)
	rt.rootCtx = ctx
	rt.probeFakeTCPFn = func() error { return transport.ErrPrivilegeUnavailable }
	rt.errCh = make(chan error, 8)

	fwTargets, err := rt.resolveEndpoints(ctx)
	if err != nil {
		t.Fatalf("resolveEndpoints: %v", err)
	}
	if len(fwTargets) != 0 {
		t.Fatalf("expected zero firewall targets when unprivileged, got %v", fwTargets)
	}
	if err := rt.initSharedMuxes(); err != nil {
		t.Fatalf("initSharedMuxes should skip rawlink cleanly: %v", err)
	}
	if rt.resolved[0].useFakeTCP {
		t.Fatal("expected useFakeTCP=false under ErrPrivilegeUnavailable")
	}
	if err := rt.initPool(rt.resolved[0]); err != nil {
		t.Fatalf("initPool: %v", err)
	}
	defer rt.closeResources()
	inb, err := startEndpointInboundsManaged(ctx, rt.resolved[0].ep, rt.resolved[0].openStream, rt.counters, logger, rt.errCh, rt.resolved[0].openDatagram)
	if err != nil {
		t.Fatal(err)
	}
	rt.resolved[0].inbounds = inb

	// 1. Verify SOCKS5 TCP works over zero-privilege udp-h3masq with ML-KEM-768 PQ upgrade.
	conn := dialSOCKS5TCP(t, socksAddr, originAddr)
	if _, err := conn.Write([]byte("GET /tier2 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")); err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	respBytes, _ := io.ReadAll(conn)
	_ = conn.Close()
	if !bytes.Contains(respBytes, []byte("zero-priv-ok:/tier2")) {
		t.Fatalf("expected tier2 response, got %q", string(respBytes))
	}

	// Verify active transport is udp-h3masq and native zero-HoL UDP datagram works over it.
	st := rt.resolved[0].currentPool().Status()
	t.Logf("tier2 auto status: %+v", st)
	if st.Transport != "udp-h3masq" || st.TransportTier != 2 {
		t.Fatalf("expected active transport udp-h3masq (Tier-2), got %q (tier=%d)", st.Transport, st.TransportTier)
	}
	echoUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer echoUDP.Close()
	go func() {
		var buf [1500]byte
		for {
			n, addr, err := echoUDP.ReadFromUDP(buf[:])
			if err != nil {
				return
			}
			_, _ = echoUDP.WriteToUDP(buf[:n], addr)
		}
	}()
	ds, err := rt.resolved[0].openDatagram(ctx)
	if err != nil {
		t.Fatalf("openDatagram over zero-privilege udp-h3masq: %v", err)
	}
	echoAP := netip.MustParseAddrPort(echoUDP.LocalAddr().String())
	if err := ds.Send(echoAP, "", []byte("v26-udp-ok")); err != nil {
		_ = ds.Close()
		t.Fatalf("ds.Send: %v", err)
	}
	dgBuf := make([]byte, 2048)
	fromAP, _, dgPayload, err := ds.Receive(dgBuf)
	_ = ds.Close()
	if err != nil || fromAP != echoAP || string(dgPayload) != "v26-udp-ok" {
		t.Fatalf("datagram echo over udp-h3masq failed: from=%v payload=%q err=%v", fromAP, string(dgPayload), err)
	}

	// 2. Verify Tier-3 XHTTP fallback succeeds when UDP is unavailable.
	_ = uConn.Close()
	_ = uTunSrv.Close()
	streamOnlySrv, err := tunnel.NewServer(nil, srvCfg, streamHandler)
	if err != nil {
		t.Fatal(err)
	}
	defer streamOnlySrv.Close()
	go func() { _ = streamOnlySrv.Serve(ctx) }()
	xSrv2, err := xhttp.ListenServer(xhttp.ServerConfig{
		ListenAddr: "127.0.0.1:0",
		Path:       srvCfg.XHTTP.Path,
		PSK:        []byte(psk),
		UseTLS:     true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer xSrv2.Close()
	go func() { _ = streamOnlySrv.ServeStreamListener(ctx, xSrv2) }()
	_, xPortStr, _ := net.SplitHostPort(xSrv2.Addr().String())
	xPort, _ := strconv.Atoi(xPortStr)

	xSocksAddr := pickFreeTCP()
	xCfg, err := config.Parse([]byte(`
mode: client
psk: ` + psk + `
server_addr: 127.0.0.1:` + strconv.Itoa(xPort) + `
transport: auto
stripe_conns: 1
socks5:
  listen: ` + xSocksAddr + `
kcp:
  mode: brutal
  fec_memory_path: none
`))
	if err != nil {
		t.Fatal(err)
	}
	rt2 := newClientRuntime(xCfg, "", false, "auto", &stats.Counters{}, logger)
	rt2.rootCtx = ctx
	rt2.probeFakeTCPFn = func() error { return transport.ErrPrivilegeUnavailable }
	rt2.errCh = make(chan error, 8)
	if _, err := rt2.resolveEndpoints(ctx); err != nil {
		t.Fatal(err)
	}
	if err := rt2.initSharedMuxes(); err != nil {
		t.Fatal(err)
	}
	if err := rt2.initPool(rt2.resolved[0]); err != nil {
		t.Fatal(err)
	}
	defer rt2.closeResources()
	inb2, err := startEndpointInboundsManaged(ctx, rt2.resolved[0].ep, rt2.resolved[0].openStream, rt2.counters, logger, rt2.errCh, rt2.resolved[0].openDatagram)
	if err != nil {
		t.Fatal(err)
	}
	rt2.resolved[0].inbounds = inb2

	conn2 := dialSOCKS5TCP(t, xSocksAddr, originAddr)
	if _, err := conn2.Write([]byte("GET /tier3 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")); err != nil {
		_ = conn2.Close()
		t.Fatal(err)
	}
	resp2, _ := io.ReadAll(conn2)
	_ = conn2.Close()
	if !bytes.Contains(resp2, []byte("zero-priv-ok:/tier3")) {
		t.Fatalf("expected tier3 xhttp fallback response, got %q", string(resp2))
	}
	st2 := rt2.resolved[0].currentPool().Status()
	t.Logf("tier3 xhttp status: %+v", st2)
	if st2.Transport != "xhttp" || st2.TransportTier != 3 {
		t.Fatalf("expected fallback active transport xhttp (Tier-3), got %q (tier=%d)", st2.Transport, st2.TransportTier)
	}
	_ = binary.BigEndian
}

func TestV26PrivilegedAutoModeFallsBackFromBlockedFakeTCPToUDP(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("he3-fallback-ok:" + r.URL.Path))
	}))
	defer origin.Close()
	originAddr := origin.Listener.Addr().String()

	udpProbe, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	srvPort := uint16(udpProbe.LocalAddr().(*net.UDPAddr).Port)
	_ = udpProbe.Close()

	psk := "v26-he3-3tier-fallback-psk"
	srvCfg, err := config.Parse([]byte(`
mode: server
psk: ` + psk + `
listen_addr: 127.0.0.1:` + strconv.Itoa(int(srvPort)) + `
transports: ["udp"]
kcp:
  mode: brutal
  fec_memory_path: none
`))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	streamHandler := func(st net.Conn) {
		defer st.Close()
		socks5.HandleServerStreamWithOptions(ctx, st, socks5.ServerOptions{DialTimeout: 5 * time.Second})
	}
	uConn, err := udpmasq.ListenServer(udpmasq.ServerConfig{
		ListenIP:   netip.MustParseAddr("127.0.0.1"),
		ListenPort: srvPort,
		PSK:        []byte(psk),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer uConn.Close()
	uTunSrv, err := tunnel.NewServer(uConn, srvCfg, streamHandler)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = uTunSrv.Serve(ctx) }()
	defer uTunSrv.Close()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	socksAddr := ln.Addr().String()
	_ = ln.Close()

	cliCfg, err := config.Parse([]byte(`
mode: client
psk: ` + psk + `
server_addr: 127.0.0.1:` + strconv.Itoa(int(srvPort)) + `
transport: auto
stripe_conns: 1
socks5:
  listen: ` + socksAddr + `
kcp:
  mode: brutal
  fec_memory_path: none
`))
	if err != nil {
		t.Fatal(err)
	}
	// Simulate privileged Fake-TCP whose raw link silently drops every packet (ISP/Wi-Fi block).
	cliMock, srvMock := rawlink.NewMockPair()
	defer srvMock.Close()
	cliMock.SetDropFunc(func([]byte) bool { return true })

	logger := log.New(io.Discard, "", 0)
	rt := newClientRuntime(cliCfg, "", false, "auto", &stats.Counters{}, logger)
	rt.rootCtx = ctx
	rt.probeFakeTCPFn = func() error { return nil }
	rt.discoverNetEnvFn = func(_ netip.Addr, _, _, _ string) (*rawlink.NetEnv, error) {
		return &rawlink.NetEnv{
			InterfaceName: "eth0",
			LocalIP:       netip.MustParseAddr("127.0.0.1"),
			LocalMAC:      [6]byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x55},
			GatewayMAC:    [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
		}, nil
	}
	rt.openLiveFn = func(_ string, _ rawlink.FilterSpec) (rawlink.RawLink, error) {
		return cliMock, nil
	}
	rt.errCh = make(chan error, 8)

	if _, err := rt.resolveEndpoints(ctx); err != nil {
		t.Fatal(err)
	}
	if err := rt.initSharedMuxes(); err != nil {
		t.Fatal(err)
	}
	if !rt.resolved[0].useFakeTCP {
		t.Fatal("expected privileged auto mode to enable Fake-TCP candidate")
	}
	if err := rt.initPool(rt.resolved[0]); err != nil {
		t.Fatal(err)
	}
	defer rt.closeResources()
	inb, err := startEndpointInboundsManaged(ctx, rt.resolved[0].ep, rt.resolved[0].openStream, rt.counters, logger, rt.errCh, rt.resolved[0].openDatagram)
	if err != nil {
		t.Fatal(err)
	}
	rt.resolved[0].inbounds = inb

	conn := dialSOCKS5TCP(t, socksAddr, originAddr)
	if _, err := conn.Write([]byte("GET /he3 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")); err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	respBytes, _ := io.ReadAll(conn)
	_ = conn.Close()
	if !bytes.Contains(respBytes, []byte("he3-fallback-ok:/he3")) {
		t.Fatalf("expected 3-tier HE fallback response, got %q", string(respBytes))
	}
	st := rt.resolved[0].currentPool().Status()
	if st.Transport != "udp-h3masq" || st.TransportTier != 2 {
		t.Fatalf("expected active transport udp-h3masq (Tier-2) after Fake-TCP blackhole, got %q (tier=%d)", st.Transport, st.TransportTier)
	}
}

func TestV26PrivilegedAuto3TierFullCascadeToXHTTPWithPortRange(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("he3-tier3-cascade-ok:" + r.URL.Path))
	}))
	defer origin.Close()
	originAddr := origin.Listener.Addr().String()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Only Tier-3 XHTTP listens on the primary port (NO Fake-TCP, NO UDP listener).
	psk := "v26-he3-full-cascade-psk"
	srvCfg, err := config.Parse([]byte(`
mode: server
psk: ` + psk + `
listen_addr: 127.0.0.1:0
transports: ["xhttp"]
kcp:
  mode: brutal
  fec_memory_path: none
`))
	if err != nil {
		t.Fatal(err)
	}
	streamOnlySrv, err := tunnel.NewServer(nil, srvCfg, func(st net.Conn) {
		defer st.Close()
		socks5.HandleServerStreamWithOptions(ctx, st, socks5.ServerOptions{DialTimeout: 5 * time.Second})
	})
	if err != nil {
		t.Fatal(err)
	}
	defer streamOnlySrv.Close()
	go func() { _ = streamOnlySrv.Serve(ctx) }()

	xSrv, err := xhttp.ListenServer(xhttp.ServerConfig{
		ListenAddr: "127.0.0.1:0",
		Path:       srvCfg.XHTTP.Path,
		PSK:        []byte(psk),
		UseTLS:     true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer xSrv.Close()
	go func() { _ = streamOnlySrv.ServeStreamListener(ctx, xSrv) }()
	_, srvPortStr, _ := net.SplitHostPort(xSrv.Addr().String())

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	socksAddr := ln.Addr().String()
	_ = ln.Close()

	// Privileged auto client configured with a large port range (40000-45000).
	// Tier-3 XHTTP MUST still dial primary srvPortStr, NOT a hopped port inside 40000-45000!
	cliCfg, err := config.Parse([]byte(`
mode: client
psk: ` + psk + `
server_addr: 127.0.0.1:` + srvPortStr + `
server_ports: ["40000-45000"]
transport: auto
stripe_conns: 1
socks5:
  listen: ` + socksAddr + `
kcp:
  mode: brutal
  fec_memory_path: none
`))
	if err != nil {
		t.Fatal(err)
	}
	cliMock, srvMock := rawlink.NewMockPair()
	defer srvMock.Close()
	cliMock.SetDropFunc(func([]byte) bool { return true })

	logger := log.New(io.Discard, "", 0)
	rt := newClientRuntime(cliCfg, "", false, "auto", &stats.Counters{}, logger)
	rt.rootCtx = ctx
	rt.probeFakeTCPFn = func() error { return nil }
	rt.discoverNetEnvFn = func(_ netip.Addr, _, _, _ string) (*rawlink.NetEnv, error) {
		return &rawlink.NetEnv{
			InterfaceName: "eth0",
			LocalIP:       netip.MustParseAddr("127.0.0.1"),
			LocalMAC:      [6]byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x55},
			GatewayMAC:    [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
		}, nil
	}
	rt.openLiveFn = func(_ string, _ rawlink.FilterSpec) (rawlink.RawLink, error) {
		return cliMock, nil
	}
	rt.errCh = make(chan error, 8)

	if _, err := rt.resolveEndpoints(ctx); err != nil {
		t.Fatal(err)
	}
	if err := rt.initSharedMuxes(); err != nil {
		t.Fatal(err)
	}
	if err := rt.initPool(rt.resolved[0]); err != nil {
		t.Fatal(err)
	}
	defer rt.closeResources()
	inb, err := startEndpointInboundsManaged(ctx, rt.resolved[0].ep, rt.resolved[0].openStream, rt.counters, logger, rt.errCh, rt.resolved[0].openDatagram)
	if err != nil {
		t.Fatal(err)
	}
	rt.resolved[0].inbounds = inb

	conn := dialSOCKS5TCP(t, socksAddr, originAddr)
	if _, err := conn.Write([]byte("GET /cascade HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")); err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	respBytes, _ := io.ReadAll(conn)
	_ = conn.Close()
	if !bytes.Contains(respBytes, []byte("he3-tier3-cascade-ok:/cascade")) {
		t.Fatalf("expected Tier-3 cascade response, got %q", string(respBytes))
	}
	st := rt.resolved[0].currentPool().Status()
	if st.Transport != "xhttp" || st.TransportTier != 3 {
		t.Fatalf("expected active transport xhttp (Tier-3), got %q (tier=%d)", st.Transport, st.TransportTier)
	}
}

func TestSkipRawProbeEnvAndSingleLog(t *testing.T) {
	t.Setenv("KOT_SKIP_RAW_PROBE", "1")
	t.Setenv("KOT_SKIP_RAW_PROBE_REASON", "cached permission denied")

	var logBuf bytes.Buffer
	logger := log.New(&logBuf, "", 0)
	rt := newClientRuntime(&config.Config{}, "", false, "auto", &stats.Counters{}, logger)

	if err := rt.probeFakeTCP(); err == nil || !bytes.Contains([]byte(err.Error()), []byte("cached permission denied")) {
		t.Fatalf("expected cached skip error, got %v", err)
	}
	ep1 := &resolvedClientEndpoint{ep: &config.Config{Name: "node-1", Transport: "auto"}}
	ep2 := &resolvedClientEndpoint{ep: &config.Config{Name: "node-2", Transport: "auto"}}
	if rt.endpointUsesFakeTCP(ep1) || rt.endpointUsesFakeTCP(ep2) {
		t.Fatal("expected both endpoints to skip Fake-TCP under KOT_SKIP_RAW_PROBE=1")
	}
	if got := bytes.Count(logBuf.Bytes(), []byte("Fake-TCP unavailable")); got != 1 {
		t.Fatalf("expected Fake-TCP unavailable logged once, got %d in %q", got, logBuf.String())
	}
}
