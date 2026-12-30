package xhttp

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestXHTTPTLSAndPlainSplitStreamFallbackAndReplay(t *testing.T) {
	fallbackSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("fallback:" + r.URL.Path))
	}))
	defer fallbackSrv.Close()

	for _, useTLS := range []bool{false, true} {
		name := "plain"
		if useTLS {
			name = "tls-h2"
		}
		t.Run(name, func(t *testing.T) {
			psk := []byte("kot-test-xhttp-psk-01")
			srv, err := ListenServer(ServerConfig{
				ListenAddr:   "127.0.0.1:0",
				Path:         "/api/v2/stream",
				PSK:          psk,
				Cipher:       "auto",
				UseTLS:       useTLS,
				FallbackAddr: fallbackSrv.URL,
			})
			if err != nil {
				t.Fatalf("ListenServer: %v", err)
			}
			defer srv.Close()

			_, portStr, _ := net.SplitHostPort(srv.Addr().String())
			port, _ := strconv.Atoi(portStr)

			go func() {
				for {
					c, err := srv.Accept()
					if err != nil {
						return
					}
					go func(conn net.Conn) {
						defer conn.Close()
						_, _ = io.Copy(conn, conn)
					}(c)
				}
			}()

			// Unauthenticated GET hits fallback reverse proxy.
			scheme := "http"
			if useTLS {
				scheme = "https"
			}
			cliHTTP := &http.Client{Timeout: 3 * time.Second}
			if useTLS {
				cliHTTP.Transport = &http.Transport{TLSClientConfig: nil}
			}
			if !useTLS {
				resp, err := cliHTTP.Get(scheme + "://" + srv.Addr().String() + "/other")
				if err != nil {
					t.Fatalf("fallback GET: %v", err)
				}
				body, _ := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if string(body) != "fallback:/other" {
					t.Fatalf("unexpected fallback body %q", string(body))
				}
			}

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			cli, err := DialClient(ctx, ClientConfig{
				ServerIP:   netip.MustParseAddr("127.0.0.1"),
				ServerPort: uint16(port),
				Path:       "/api/v2/stream",
				PSK:        psk,
				UseTLS:     useTLS,
				SkipVerify: true,
			})
			if err != nil {
				t.Fatalf("DialClient: %v", err)
			}
			defer cli.Close()

			payload := make([]byte, 256*1024)
			_, _ = rand.Read(payload)
			errCh := make(chan error, 1)
			go func() {
				_, err := cli.Write(payload)
				errCh <- err
			}()
			got := make([]byte, len(payload))
			if _, err := io.ReadFull(cli, got); err != nil {
				t.Fatalf("ReadFull: %v", err)
			}
			if err := <-errCh; err != nil {
				t.Fatalf("Write: %v", err)
			}
			if !bytes.Equal(got, payload) {
				t.Fatal("echo payload mismatch")
			}

			// Replay cache rejects duplicate request tokens.
			now := time.Now()
			cache := newReqNonceCache()
			tok := makeReqAuthHeader(psk, http.MethodGet, "sid-1", now)
			if !verifyReqAuthHeader(psk, http.MethodGet, "sid-1", tok, now, cache) {
				t.Fatal("expected first token valid")
			}
			if verifyReqAuthHeader(psk, http.MethodGet, "sid-1", tok, now, cache) {
				t.Fatal("expected replayed token rejected")
			}
		})
	}
}

func TestXHTTPDecoyWithoutFallback(t *testing.T) {
	srv, err := ListenServer(ServerConfig{
		ListenAddr: "127.0.0.1:0",
		Path:       "/api/v2/stream",
		PSK:        []byte("kot-decoy-psk"),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	resp, err := http.Get("http://" + srv.Addr().String() + "/api/v2/stream?s=bad")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || len(body) == 0 {
		t.Fatalf("expected decoy 200 OK, got %d %q", resp.StatusCode, string(body))
	}
}

func TestXHTTPViaHTTPProxy(t *testing.T) {
	psk := []byte("kot-proxy-xhttp-psk")
	srv, err := ListenServer(ServerConfig{
		ListenAddr: "127.0.0.1:0",
		Path:       "/api/v2/stream",
		PSK:        psk,
		UseTLS:     true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	go func() {
		for {
			c, err := srv.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	_, srvPortStr, _ := net.SplitHostPort(srv.Addr().String())
	srvPort, _ := strconv.Atoi(srvPortStr)
	targetAddr := srv.Addr().String()

	// Minimal HTTP CONNECT proxy forwarding connections to targetAddr (rewriting a synthetic Host).
	var connectHost atomic.Pointer[string]
	var connectHit atomic.Bool
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		h := r.Host
		connectHost.Store(&h)
		connectHit.Store(true)
		up, err := net.DialTimeout("tcp", targetAddr, 3*time.Second)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			_ = up.Close()
			http.Error(w, "no hijack", http.StatusInternalServerError)
			return
		}
		cliConn, buf, err := hj.Hijack()
		if err != nil {
			_ = up.Close()
			return
		}
		_, _ = buf.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n")
		_ = buf.Flush()
		go func() {
			defer up.Close()
			defer cliConn.Close()
			_, _ = io.Copy(up, cliConn)
		}()
		go func() {
			defer up.Close()
			defer cliConn.Close()
			_, _ = io.Copy(cliConn, up)
		}()
	}))
	defer proxySrv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cli, err := DialClient(ctx, ClientConfig{
		ServerIP:   netip.MustParseAddr("198.51.100.1"), // unreachable directly; must traverse proxy via Host
		ServerPort: uint16(srvPort),
		Host:       "cdn-proxy.example",
		Path:       "/api/v2/stream",
		ProxyURL:   proxySrv.URL,
		PSK:        psk,
		UseTLS:     true,
		SkipVerify: true,
	})
	if err != nil {
		t.Fatalf("DialClient via proxy: %v", err)
	}
	defer cli.Close()
	gotHost := ""
	if p := connectHost.Load(); p != nil {
		gotHost = *p
	}
	if !connectHit.Load() || gotHost != net.JoinHostPort("cdn-proxy.example", srvPortStr) {
		t.Fatalf("expected CONNECT cdn-proxy.example:%s, got hit=%v host=%q", srvPortStr, connectHit.Load(), gotHost)
	}
	msg := []byte("xhttp-via-http-connect-proxy-ok")
	if _, err := cli.Write(msg); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(cli, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("got %q, want %q", string(got), string(msg))
	}
}

func TestFormatCFDynamicHost(t *testing.T) {
	got, err := FormatCFDynamicHost(netip.MustParseAddr("203.0.113.10"), "  *.XX.COM. ")
	if err != nil {
		t.Fatalf("FormatCFDynamicHost IPv4: %v", err)
	}
	if got != "203-0-113-10.xx.com" {
		t.Fatalf("got %q, want %q", got, "203-0-113-10.xx.com")
	}

	got, err = FormatCFDynamicHost(netip.MustParseAddr("::ffff:198.51.100.7"), "p.example.org")
	if err != nil {
		t.Fatalf("FormatCFDynamicHost mapped IPv4: %v", err)
	}
	if got != "198-51-100-7.p.example.org" {
		t.Fatalf("got %q, want %q", got, "198-51-100-7.p.example.org")
	}

	if _, err := FormatCFDynamicHost(netip.MustParseAddr("2001:db8::1"), "xx.com"); err == nil {
		t.Fatal("expected error for IPv6 address")
	}
	if _, err := FormatCFDynamicHost(netip.MustParseAddr("203.0.113.10"), ""); err == nil {
		t.Fatal("expected error for empty domain")
	}
}

func TestXHTTPCFDynamicViaHTTPProxy(t *testing.T) {
	psk := []byte("kot-cf-dynamic-xhttp-psk")
	cfToken := "cf-worker-shared-secret-token"
	customHdr := "X-Edge-Sig"
	srv, err := ListenServer(ServerConfig{
		ListenAddr: "127.0.0.1:0",
		Path:       "/api/v2/stream",
		PSK:        psk,
		UseTLS:     true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	// Wrap xhttp.Server with a simulated edge Worker auth gate verifying customHdr
	// (compact base64url HMAC, no "kot" header) on both GET and POST and stripping it.
	var verifiedGet, verifiedPost, sawKotHeader atomic.Bool
	workerHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(legacyAuthHeaderName) != "" || r.Header.Get("X-Kot-CF-Auth") != "" {
			sawKotHeader.Store(true)
		}
		hdr := r.Header.Get(customHdr)
		if !verifyCFAuthHeader(cfToken, r.Method, r.Host, r.URL.Path, hdr, time.Now()) {
			http.Error(w, "Not Found", http.StatusNotFound)
			return
		}
		if r.Method == http.MethodGet {
			verifiedGet.Store(true)
		} else if r.Method == http.MethodPost {
			verifiedPost.Store(true)
		}
		r.Header.Del(customHdr)
		srv.ServeHTTP(w, r)
	})
	workerSrv := httptest.NewUnstartedServer(workerHandler)
	workerSrv.EnableHTTP2 = true
	workerSrv.StartTLS()
	defer workerSrv.Close()

	_, srvPortStr, _ := net.SplitHostPort(workerSrv.Listener.Addr().String())
	srvPort, _ := strconv.Atoi(srvPortStr)
	targetAddr := workerSrv.Listener.Addr().String()

	var connectHost atomic.Pointer[string]
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		h := r.Host
		connectHost.Store(&h)
		up, err := net.DialTimeout("tcp", targetAddr, 3*time.Second)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			_ = up.Close()
			http.Error(w, "no hijack", http.StatusInternalServerError)
			return
		}
		cliConn, buf, err := hj.Hijack()
		if err != nil {
			_ = up.Close()
			return
		}
		_, _ = buf.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n")
		_ = buf.Flush()
		go func() {
			defer up.Close()
			defer cliConn.Close()
			_, _ = io.Copy(up, cliConn)
		}()
		go func() {
			defer up.Close()
			defer cliConn.Close()
			_, _ = io.Copy(cliConn, up)
		}()
	}))
	defer proxySrv.Close()

	// Missing CFAuthToken is rejected immediately.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := DialClient(ctx, ClientConfig{
		ServerIP:   netip.MustParseAddr("198.51.100.42"),
		ServerPort: uint16(srvPort),
		CFDomain:   "*.cf-test.example",
		Path:       "/api/v2/stream",
		ProxyURL:   proxySrv.URL,
		PSK:        psk,
		UseTLS:     true,
		SkipVerify: true,
	}); err == nil {
		t.Fatal("expected error when CFAuthToken is empty")
	}

	// Wrong CFAuthToken is rejected by the Worker auth gate (403).
	if _, err := DialClient(ctx, ClientConfig{
		ServerIP:    netip.MustParseAddr("198.51.100.42"),
		ServerPort:  uint16(srvPort),
		CFDomain:    "*.cf-test.example",
		CFAuthToken: "wrong-token",
		Path:        "/api/v2/stream",
		ProxyURL:    proxySrv.URL,
		PSK:         psk,
		UseTLS:      true,
		SkipVerify:  true,
	}); err == nil {
		t.Fatal("expected 403 error when CFAuthToken is wrong")
	}

	// Need server accept loop for the valid connection.
	go func() {
		for {
			c, err := srv.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	cli, err := DialClient(ctx, ClientConfig{
		ServerIP:     netip.MustParseAddr("198.51.100.42"),
		ServerPort:   uint16(srvPort),
		Host:         "ignored-when-cf-dynamic.example",
		CFDomain:     "*.cf-test.example",
		CFAuthToken:  cfToken,
		CFAuthHeader: customHdr,
		CFHostFormat: "masked",
		Path:         "/api/v2/stream",
		ProxyURL:     proxySrv.URL,
		PSK:          psk,
		UseTLS:       true,
		SkipVerify:   true,
	})
	if err != nil {
		t.Fatalf("DialClient cf_dynamic: %v", err)
	}
	defer cli.Close()

	wantLabel, err := FormatCFDynamicHostWithMode(netip.MustParseAddr("198.51.100.42"), "cf-test.example", cfToken, "masked")
	if err != nil {
		t.Fatal(err)
	}
	wantHost := net.JoinHostPort(wantLabel, "443")
	gotHost := ""
	if p := connectHost.Load(); p != nil {
		gotHost = *p
	}
	if gotHost != wantHost {
		t.Fatalf("CONNECT host = %q, want %q", gotHost, wantHost)
	}
	if cli.PeerKey() != wantHost {
		t.Fatalf("PeerKey = %q, want %q", cli.PeerKey(), wantHost)
	}
	if sawKotHeader.Load() {
		t.Fatal("client must not emit legacy X-Kot-* headers")
	}

	msg := []byte("cf-dynamic-wildcard-ok")
	if _, err := cli.Write(msg); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(cli, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("got %q, want %q", string(got), string(msg))
	}
	if !verifiedGet.Load() || !verifiedPost.Load() {
		t.Fatalf("expected both GET and POST verified by Worker auth gate (get=%v post=%v)", verifiedGet.Load(), verifiedPost.Load())
	}
}

func TestCFAuthHeaderBindingAndWindow(t *testing.T) {
	tok := "cf-worker-binding-test-secret"
	now := time.Unix(1_700_000_000, 0)
	hdr := makeCFAuthHeader(tok, http.MethodPost, "203-0-113-10.xx.com", "/api/v2/stream", now)

	if !verifyCFAuthHeader(tok, http.MethodPost, "203-0-113-10.xx.com", "/api/v2/stream", hdr, now) {
		t.Fatal("expected valid token accepted")
	}
	// Adjacent buckets (±30s) accepted for clock skew.
	if !verifyCFAuthHeader(tok, http.MethodPost, "203-0-113-10.xx.com", "/api/v2/stream", hdr, now.Add(25*time.Second)) {
		t.Fatal("expected adjacent bucket accepted")
	}
	// Expired token (>1 bucket) rejected.
	if verifyCFAuthHeader(tok, http.MethodPost, "203-0-113-10.xx.com", "/api/v2/stream", hdr, now.Add(90*time.Second)) {
		t.Fatal("expected expired token rejected")
	}
	// Tampering method, hostname, path, or secret must fail.
	if verifyCFAuthHeader(tok, http.MethodGet, "203-0-113-10.xx.com", "/api/v2/stream", hdr, now) {
		t.Fatal("expected method mismatch rejected")
	}
	if verifyCFAuthHeader(tok, http.MethodPost, "203-0-113-11.xx.com", "/api/v2/stream", hdr, now) {
		t.Fatal("expected hostname mismatch rejected")
	}
	if verifyCFAuthHeader(tok, http.MethodPost, "203-0-113-10.xx.com", "/other", hdr, now) {
		t.Fatal("expected path mismatch rejected")
	}
	if verifyCFAuthHeader("other-secret", http.MethodPost, "203-0-113-10.xx.com", "/api/v2/stream", hdr, now) {
		t.Fatal("expected wrong secret rejected")
	}
}

func TestXHTTPCFPreferredIPSelectionAndDial(t *testing.T) {
	psk := []byte("kot-cf-preferred-ip-psk")
	cfToken := "cf-preferred-edge-secret"
	customHdr := "X-Edge-Sig"
	srv, err := ListenServer(ServerConfig{
		ListenAddr: "127.0.0.1:0",
		Path:       "/api/v2/stream",
		PSK:        psk,
		UseTLS:     true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	go func() {
		for {
			c, err := srv.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	var sawHost atomic.Pointer[string]
	edgeSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := r.Host
		sawHost.Store(&h)
		if !verifyCFAuthHeader(cfToken, r.Method, r.Host, r.URL.Path, r.Header.Get(customHdr), time.Now()) {
			http.Error(w, "Not Found", http.StatusNotFound)
			return
		}
		r.Header.Del(customHdr)
		srv.ServeHTTP(w, r)
	}))
	edgeSrv.EnableHTTP2 = true
	edgeSrv.StartTLS()
	defer edgeSrv.Close()

	// Simulate a fast-TCP-SYN but slow/stalled-TLS edge (must lose to healthy edgeSrv).
	slowTLSLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer slowTLSLn.Close()
	go func() {
		for {
			c, aerr := slowTLSLn.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				time.Sleep(400 * time.Millisecond)
				_ = conn.Close()
			}(c)
		}
	}()
	slowTLSAddr := slowTLSLn.Addr().String()

	// Pick an unused local port to verify dead preferred edge is skipped automatically.
	deadLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := deadLn.Addr().String()
	_ = deadLn.Close()

	clearCFEdgeCache()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cli, err := DialClient(ctx, ClientConfig{
		ServerIP:       netip.MustParseAddr("198.51.100.42"),
		ServerPort:     443,
		CFDomain:       "nonexistent-wildcard.invalid", // must NOT be resolved via DNS
		CFAuthToken:    cfToken,
		CFAuthHeader:   customHdr,
		CFHostFormat:   "masked",
		CFPreferredIPs: []string{deadAddr, slowTLSAddr, edgeSrv.Listener.Addr().String()},
		Path:           "/api/v2/stream",
		PSK:            psk,
		UseTLS:         true,
		SkipVerify:     true,
	})
	if err != nil {
		t.Fatalf("DialClient with CFPreferredIPs: %v", err)
	}
	defer cli.Close()

	wantHost, err := FormatCFDynamicHostWithMode(netip.MustParseAddr("198.51.100.42"), "nonexistent-wildcard.invalid", cfToken, "masked")
	if err != nil {
		t.Fatal(err)
	}
	gotHost := ""
	if p := sawHost.Load(); p != nil {
		gotHost = *p
	}
	if !strings.HasPrefix(gotHost, wantHost) {
		t.Fatalf("edge received Host=%q, want prefix %q", gotHost, wantHost)
	}

	msg := []byte("cf-preferred-edge-echo-ok")
	if _, err := cli.Write(msg); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(cli, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("got %q, want %q", string(got), string(msg))
	}
}

func TestEffectiveCFEdgePort(t *testing.T) {
	cases := []struct {
		port   uint16
		useTLS bool
		want   uint16
	}{
		{443, true, 443},
		{8443, true, 8443},
		{2053, true, 2053},
		{40443, true, 443},
		{8080, true, 443},
		{80, false, 80},
		{8080, false, 8080},
		{40443, false, 80},
		{443, false, 80},
	}
	for _, tc := range cases {
		if got := EffectiveCFEdgePort(tc.port, tc.useTLS); got != tc.want {
			t.Errorf("EffectiveCFEdgePort(%d, %v) = %d, want %d", tc.port, tc.useTLS, got, tc.want)
		}
	}
}

func TestXHTTPCFMultiDomainFailoverOnQuota429(t *testing.T) {
	clearCFPoolStates()
	clearCFEdgeCache()

	psk := []byte("kot-cf-multidomain-psk")
	tokA, tokB := "secret-account-a", "secret-account-b"
	hdrA, hdrB := "X-Acct-A", "X-Acct-B"

	srv, err := ListenServer(ServerConfig{
		ListenAddr: "127.0.0.1:0",
		Path:       "/api/v2/stream",
		PSK:        psk,
		UseTLS:     true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	go func() {
		for {
			c, err := srv.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	var hitsA, hitsB atomic.Int32
	edgeSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.Host, ".acct-a.invalid"):
			hitsA.Add(1)
			http.Error(w, "error code: 1027", http.StatusTooManyRequests)
			return
		case strings.Contains(r.Host, ".acct-b.invalid"):
			hitsB.Add(1)
			if !verifyCFAuthHeader(tokB, r.Method, r.Host, r.URL.Path, r.Header.Get(hdrB), time.Now()) {
				http.Error(w, "Not Found", http.StatusNotFound)
				return
			}
			r.Header.Del(hdrB)
			srv.ServeHTTP(w, r)
		default:
			http.Error(w, "Not Found", http.StatusNotFound)
		}
	}))
	edgeSrv.EnableHTTP2 = true
	edgeSrv.StartTLS()
	defer edgeSrv.Close()

	edgeAddr := edgeSrv.Listener.Addr().String()
	cfg := ClientConfig{
		ServerIP:   netip.MustParseAddr("198.51.100.55"),
		ServerPort: 443,
		Path:       "/api/v2/stream",
		PSK:        psk,
		UseTLS:     true,
		SkipVerify: true,
		CFDomains: []CFDomainEntry{
			{Domain: "acct-a.invalid", AuthToken: tokA, AuthHeader: hdrA, HostFormat: "masked", PreferredIPs: []string{edgeAddr}},
			{Domain: "acct-b.invalid", AuthToken: tokB, AuthHeader: hdrB, HostFormat: "masked", PreferredIPs: []string{edgeAddr}},
		},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cli1, err := DialClient(ctx, cfg)
	if err != nil {
		t.Fatalf("first DialClient failover failed: %v", err)
	}
	msg := []byte("failover-to-acct-b-ok")
	if _, err := cli1.Write(msg); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(cli1, got); err != nil {
		t.Fatal(err)
	}
	_ = cli1.Close()
	if !bytes.Equal(got, msg) {
		t.Fatalf("got %q, want %q", string(got), string(msg))
	}
	if !strings.Contains(cli1.PeerKey(), ".acct-b.invalid") {
		t.Fatalf("expected failover to acct-b.invalid, got PeerKey=%q", cli1.PeerKey())
	}

	// Second dial MUST skip exhausted acct-a.invalid directly (zero extra hits on A!).
	hitsABefore := hitsA.Load()
	cli2, err := DialClient(ctx, cfg)
	if err != nil {
		t.Fatalf("second DialClient failed: %v", err)
	}
	_ = cli2.Close()
	if hitsA.Load() != hitsABefore {
		t.Fatalf("expected cooled-down acct-a.invalid to be skipped, hitsA went %d -> %d", hitsABefore, hitsA.Load())
	}
	if hitsB.Load() == 0 {
		t.Fatal("expected hits on acct-b.invalid")
	}
}

func TestSelectCFEdgeProbesSingleTargetWhenAutoSelect(t *testing.T) {
	deadLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := deadLn.Addr().String()
	_ = deadLn.Close()

	clearCFEdgeCache()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := selectCFEdge(ctx, []string{deadAddr}, true, true, "probe.invalid", true, time.Second, nil); err == nil {
		t.Fatal("expected autoSelect=true to probe and reject dead single preferred target")
	}
	if got, err := selectCFEdge(ctx, []string{deadAddr}, false, true, "probe.invalid", true, time.Second, nil); err != nil || got != deadAddr {
		t.Fatalf("expected autoSelect=false to return pinned target verbatim, got %q (err=%v)", got, err)
	}
}

func TestBuildFallbackProxyDefaultsToHTTPSInsecure(t *testing.T) {
	rp := buildFallbackProxy("127.0.0.1:8443")
	if rp == nil || rp.Transport == nil {
		t.Fatal("expected HTTPS reverse proxy with custom Transport for bare host:port")
	}
	tr, ok := rp.Transport.(*http.Transport)
	if !ok || tr.TLSClientConfig == nil || !tr.TLSClientConfig.InsecureSkipVerify {
		t.Fatalf("expected InsecureSkipVerify=true on fallback HTTPS transport, got %+v", rp.Transport)
	}
	// Explicit http:// still stays plain HTTP.
	rpHTTP := buildFallbackProxy("http://127.0.0.1:8080")
	if rpHTTP == nil || rpHTTP.Transport != nil {
		t.Fatalf("expected explicit http:// fallback to keep default transport, got %+v", rpHTTP)
	}
}

func TestInvalidateCFEdgeSingleTarget(t *testing.T) {
	clearCFEdgeCache()
	targets := []string{"saas.example.invalid:443"}
	key := cfEdgeCacheKey(targets, true)
	cfEdgeCacheMu.Lock()
	cfEdgeCache[key] = cfEdgeCacheEntry{
		addrs:   []string{"203.0.113.9:443"},
		expires: time.Now().Add(time.Minute),
	}
	cfEdgeCacheMu.Unlock()

	invalidateCFEdge(targets, true, "203.0.113.9:443")

	cfEdgeCacheMu.Lock()
	_, stillCached := cfEdgeCache[key]
	cfEdgeCacheMu.Unlock()
	if stillCached {
		t.Fatal("expected invalidateCFEdge to evict cached IP even for a single preferred domain target")
	}
}

func TestSelectCFEdgeTopKRoundRobinAndSurgicalInvalidate(t *testing.T) {
	clearCFEdgeCache()
	lns := make([]net.Listener, 3)
	addrs := make([]string, 3)
	for i := range lns {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		lns[i] = ln
		addrs[i] = ln.Addr().String()
		go func(l net.Listener) {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				_ = c.Close()
			}
		}(ln)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	first, err := selectCFEdge(ctx, addrs, true, false, "", true, time.Second, nil)
	if err != nil {
		t.Fatalf("selectCFEdge: %v", err)
	}
	// Wait briefly for background Top-K collection to gather the remaining 2 edges.
	key := cfEdgeCacheKey(addrs, false)
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		cfEdgeCacheMu.Lock()
		n := len(cfEdgeCache[key].addrs)
		cfEdgeCacheMu.Unlock()
		if n == 3 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	seen := map[string]bool{first: true}
	for i := 0; i < 6; i++ {
		picked, err := selectCFEdge(ctx, addrs, true, false, "", true, time.Second, nil)
		if err != nil {
			t.Fatalf("selectCFEdge round %d: %v", i, err)
		}
		seen[picked] = true
	}
	if len(seen) < 2 {
		t.Fatalf("expected Top-K round-robin across multiple cached edges, only saw %v", seen)
	}

	// Surgically invalidating one bad edge must keep the other healthy cached edges.
	invalidateCFEdge(addrs, false, first)
	cfEdgeCacheMu.Lock()
	remaining := append([]string(nil), cfEdgeCache[key].addrs...)
	cfEdgeCacheMu.Unlock()
	if len(remaining) == 0 {
		t.Fatal("expected sibling healthy edges to remain cached after single-IP invalidation")
	}
	for _, a := range remaining {
		if a == first {
			t.Fatalf("expected invalidated edge %q to be removed, still in %v", first, remaining)
		}
	}
}

func TestPacketUpCoalescesSmallWritesWhileInFlight(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var posts atomic.Int32
	gate := make(chan struct{})
	var rxMu sync.Mutex
	var rxAll []byte

	pw := newPacketUpWriter(ctx, 1, func(_ context.Context, seq uint64, payload []byte) error {
		n := posts.Add(1)
		if n == 1 {
			<-gate // hold first POST in flight while small writes arrive
		}
		rxMu.Lock()
		rxAll = append(rxAll, payload...)
		rxMu.Unlock()
		return nil
	})
	defer pw.Close()

	// 1st write dispatches immediately (inFlight==0).
	if _, err := pw.Write([]byte("init")); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) && posts.Load() == 0 {
		time.Sleep(time.Millisecond)
	}
	if posts.Load() != 1 {
		t.Fatalf("expected immediate first POST with 0ms delay, got %d", posts.Load())
	}

	// Burst 10 tiny 16-byte writes while POST #1 is in flight; they should
	// coalesce instead of firing 10 separate Worker POSTs.
	for i := 0; i < 10; i++ {
		if _, err := pw.Write([]byte("0123456789abcdef")); err != nil {
			t.Fatal(err)
		}
	}
	close(gate)
	_ = pw.Close()
	pw.wg.Wait()

	if got := posts.Load(); got > 3 {
		t.Fatalf("expected tiny in-flight writes to coalesce into <=3 POSTs, got %d", got)
	}
	if len(rxAll) != 4+10*16 {
		t.Fatalf("received %d bytes, want %d", len(rxAll), 4+10*16)
	}
}

type countingWriter struct {
	mu     sync.Mutex
	writes int
	buf    bytes.Buffer
}

func (w *countingWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.writes++
	return w.buf.Write(p)
}

func TestAEADStreamConnCoalescedWriteAndBufioRead(t *testing.T) {
	psk := []byte("coalesce-test-psk")
	sid := "0123456789abcdef01234567"
	pr1, pw1 := io.Pipe()
	cw := &countingWriter{}

	priv, cliNonce, cFrame, err := prepareClientHandshake(psk, sid, "aes-128-gcm")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		_, _ = pw1.Write(cFrame[:])
	}()
	srvResp := &bytes.Buffer{}
	srvConn, err := serverStreamHandshake(pr1, srvResp, psk, sid, "aes-128-gcm")
	if err != nil {
		t.Fatal(err)
	}
	cliConn, err := finishClientHandshake(bytes.NewReader(srvResp.Bytes()), cw, psk, sid, priv, cliNonce)
	if err != nil {
		t.Fatal(err)
	}
	defer cliConn.Close()
	defer srvConn.Close()

	// Writing a 60 KiB smux-sized frame must coalesce all four 16 KiB AEAD
	// records into a single underlying writer call (instead of 4 separate flushes).
	payload := bytes.Repeat([]byte("A"), 60*1024)
	if _, err := cliConn.Write(payload); err != nil {
		t.Fatal(err)
	}
	if cw.writes != 1 {
		t.Fatalf("expected 60 KiB write to coalesce into 1 underlying Write, got %d", cw.writes)
	}
	// Verify wire compatibility by decrypting with server side.
	srvConn.r = bytes.NewReader(cw.buf.Bytes())
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(srvConn, got); err != nil {
		t.Fatalf("server ReadFull: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("decrypted payload mismatch")
	}
}
