package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"kot/internal/config"
	"kot/internal/rawlink"
	"kot/internal/socks5"
	"kot/internal/stats"
	"kot/internal/tunnel"
	"kot/pkg/transport/xhttp"
)

func TestBuildXHTTPClientConfigCFDynamicToggle(t *testing.T) {
	logger := log.New(io.Discard, "", 0)

	t.Run("disabled leaves CFDomain and CFAuthToken empty", func(t *testing.T) {
		cfg, err := config.Parse([]byte(`
mode: client
psk: "test-psk"
server_addr: "203.0.113.10:443"
transport: xhttp
xhttp:
  cf_dynamic:
    enabled: false
    domain: "xx.com"
    auth_token: "worker-secret"
`))
		if err != nil {
			t.Fatal(err)
		}
		rt := newClientRuntime(cfg, "", false, "auto", &stats.Counters{}, logger)
		xcfg := rt.buildXHTTPClientConfig(&resolvedClientEndpoint{ep: cfg, serverPort: 443}, netip.MustParseAddr("203.0.113.10"))
		if xcfg.CFDomain != "" || xcfg.CFAuthToken != "" {
			t.Fatalf("CFDomain=%q CFAuthToken=%q, want both empty when disabled", xcfg.CFDomain, xcfg.CFAuthToken)
		}
	})

	t.Run("enabled passes normalized CFDomain and CFAuthToken", func(t *testing.T) {
		cfg, err := config.Parse([]byte(`
mode: client
psk: "test-psk"
server_addr: "203.0.113.10:443"
transport: xhttp
xhttp:
  cf_dynamic:
    enabled: true
    domain: "*.XX.COM."
    auth_token: "  worker-secret  "
`))
		if err != nil {
			t.Fatal(err)
		}
		rt := newClientRuntime(cfg, "", false, "auto", &stats.Counters{}, logger)
		xcfg := rt.buildXHTTPClientConfig(&resolvedClientEndpoint{ep: cfg, serverPort: 443}, netip.MustParseAddr("203.0.113.10"))
		if xcfg.CFDomain != "xx.com" {
			t.Fatalf("CFDomain = %q, want %q", xcfg.CFDomain, "xx.com")
		}
		if xcfg.CFAuthToken != "worker-secret" {
			t.Fatalf("CFAuthToken = %q, want %q", xcfg.CFAuthToken, "worker-secret")
		}
		if len(xcfg.CFDomains) != 1 || xcfg.CFDomains[0].Domain != "xx.com" {
			t.Fatalf("CFDomains = %+v, want 1 entry for xx.com", xcfg.CFDomains)
		}
	})

	t.Run("reload detects cf_dynamic toggle or token change", func(t *testing.T) {
		offCfg, err := config.Parse([]byte(`
mode: client
psk: "test-psk"
server_addr: "203.0.113.10:443"
transport: xhttp
xhttp:
  cf_dynamic:
    enabled: false
    domain: "xx.com"
    auth_token: "tok-1"
`))
		if err != nil {
			t.Fatal(err)
		}
		onCfg, err := config.Parse([]byte(`
mode: client
psk: "test-psk"
server_addr: "203.0.113.10:443"
transport: xhttp
xhttp:
  cf_dynamic:
    enabled: true
    domain: "xx.com"
    auth_token: "tok-1"
`))
		if err != nil {
			t.Fatal(err)
		}
		rotCfg, err := config.Parse([]byte(`
mode: client
psk: "test-psk"
server_addr: "203.0.113.10:443"
transport: xhttp
xhttp:
  cf_dynamic:
    enabled: true
    domain: "xx.com"
    auth_token: "tok-2"
`))
		if err != nil {
			t.Fatal(err)
		}
		if sameEndpointTunnelCore(offCfg, onCfg) {
			t.Fatal("expected sameEndpointTunnelCore=false when cf_dynamic.enabled changes")
		}
		if sameEndpointTunnelCore(onCfg, rotCfg) {
			t.Fatal("expected sameEndpointTunnelCore=false when cf_dynamic.auth_token changes")
		}
	})
}

func verifyEdgeSigForTest(token, method, hostname, path, hdr string, now time.Time) bool {
	raw, err := base64.RawURLEncoding.DecodeString(hdr)
	if err != nil || len(raw) != 48 {
		return false
	}
	bucket := int64(binary.BigEndian.Uint32(raw[0:4]))
	cur := now.Unix() / 30
	if bucket < cur-1 || bucket > cur+1 {
		return false
	}
	m := hmac.New(sha256.New, []byte(token))
	m.Write([]byte("edge-gw-v1\x00" + strings.ToUpper(method) + "\x00" + strings.ToLower(hostname) + "\x00" + path + "\x00"))
	m.Write(raw[0:16])
	return hmac.Equal(raw[16:48], m.Sum(nil))
}

func TestAuto3TierFallbackToCFXHTTPWhenIPBlocked(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("blocked-ip-cf-xhttp-ok:" + r.URL.Path))
	}))
	defer origin.Close()
	originAddr := origin.Listener.Addr().String()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	psk := "kot-blocked-ip-cf-xhttp-psk"
	cfToken := "cf-worker-blocked-ip-secret"
	authHdr := "X-Client-Signature"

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

	// Simulated Cloudflare Worker edge endpoint accepting only authenticated masked requests.
	edgeSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !verifyEdgeSigForTest(cfToken, r.Method, r.Host, r.URL.Path, r.Header.Get(authHdr), time.Now()) {
			http.Error(w, "Not Found", http.StatusNotFound)
			return
		}
		r.Header.Del(authHdr)
		xSrv.ServeHTTP(w, r)
	}))
	edgeSrv.EnableHTTP2 = true
	edgeSrv.StartTLS()
	defer edgeSrv.Close()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	socksAddr := ln.Addr().String()
	_ = ln.Close()

	// Server IP is TEST-NET-2 (198.51.100.77:40443, non-CF port & unreachable directly for Tier-1/Tier-2).
	// Tier-3 XHTTP MUST automatically route via cf_dynamic -> simulated preferred CF edge!
	cliCfg, err := config.Parse([]byte(`
mode: client
psk: ` + psk + `
server_addr: 198.51.100.77:40443
transport: auto
stripe_conns: 1
xhttp:
  path: /api/v2/stream
  cf_dynamic:
    enabled: true
    domain: "blocked-test.invalid"
    auth_token: "` + cfToken + `"
    auth_header: "` + authHdr + `"
    host_format: "masked"
    preferred_ips: ["` + edgeSrv.Listener.Addr().String() + `"]
socks5:
  listen: ` + socksAddr + `
kcp:
  mode: brutal
  fec_memory_path: none
`))
	if err != nil {
		t.Fatal(err)
	}
	// Simulate privileged Fake-TCP whose raw link silently drops every packet (IP blocked).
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
			LocalIP:       netip.MustParseAddr("192.0.2.10"),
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
		t.Fatal("expected privileged auto mode to start with Tier-1 Fake-TCP")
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
	if _, err := conn.Write([]byte("GET /cf-bypass HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")); err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	respBytes, _ := io.ReadAll(conn)
	_ = conn.Close()
	if !bytes.Contains(respBytes, []byte("blocked-ip-cf-xhttp-ok:/cf-bypass")) {
		t.Fatalf("expected CF XHTTP fallback response when IP is blocked, got %q", string(respBytes))
	}
	st := rt.resolved[0].currentPool().Status()
	if st.Transport != "xhttp" || st.TransportTier != 3 {
		t.Fatalf("expected active transport xhttp (Tier-3), got %q (tier=%d)", st.Transport, st.TransportTier)
	}
}
