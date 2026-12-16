package httpproxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"kcp-over-tcp/internal/socks5"
)

func startMockTunnel(t *testing.T, ctx context.Context) func(context.Context) (net.Conn, error) {
	t.Helper()
	return func(context.Context) (net.Conn, error) {
		c, s := net.Pipe()
		go socks5.HandleServerStream(ctx, s, 5*time.Second)
		return c, nil
	}
}

func startProxyServer(t *testing.T, ctx context.Context, user, pass string, openStream func(context.Context) (net.Conn, error), cb ...Callbacks) (*Server, string) {
	t.Helper()
	srv := NewServer("127.0.0.1:0", user, pass, openStream, cb...)
	go func() {
		_ = srv.Serve(ctx)
	}()
	t.Cleanup(func() { _ = srv.Close() })
	for i := 0; i < 100; i++ {
		if a := srv.Addr(); a != nil {
			return srv, a.String()
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("httpproxy did not start")
	return nil, ""
}

func TestHTTPProxyPlainHTTPAndHTTPSConnect(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Origin HTTP server verifying headers and echoing POST body.
	var seenProxyAuth atomic.Bool
	httpOrigin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Proxy-Authorization") != "" || r.Header.Get("Proxy-Connection") != "" {
			seenProxyAuth.Store(true)
		}
		w.Header().Set("X-Origin-Path", r.URL.RequestURI())
		body, _ := io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("echo:" + string(body)))
	}))
	defer httpOrigin.Close()

	// Origin HTTPS server for CONNECT tunneling verification.
	tlsOrigin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-TLS-OK", "1")
		_, _ = w.Write([]byte("hello-over-connect"))
	}))
	defer tlsOrigin.Close()

	var opens, closes atomic.Int64
	_, proxyAddr := startProxyServer(t, ctx, "", "", startMockTunnel(t, ctx), Callbacks{
		OnStreamOpen:  func() { opens.Add(1) },
		OnStreamClose: func() { closes.Add(1) },
	})

	proxyURL, err := url.Parse("http://" + proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	cli := tlsOrigin.Client()
	tr := cli.Transport.(*http.Transport).Clone()
	tr.Proxy = http.ProxyURL(proxyURL)
	cli.Transport = tr

	// 1. Plain HTTP POST through proxy
	req, err := http.NewRequest(http.MethodPost, httpOrigin.URL+"/api/test?a=1", strings.NewReader("payload-123"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Proxy-Connection", "keep-alive")
	resp, err := cli.Do(req)
	if err != nil {
		t.Fatalf("plain HTTP via proxy: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "echo:payload-123" {
		t.Fatalf("plain HTTP got status=%d body=%q", resp.StatusCode, body)
	}
	if resp.Header.Get("X-Origin-Path") != "/api/test?a=1" {
		t.Fatalf("X-Origin-Path = %q, want /api/test?a=1", resp.Header.Get("X-Origin-Path"))
	}
	if seenProxyAuth.Load() {
		t.Fatalf("hop-by-hop proxy headers leaked to origin")
	}

	// 2. HTTPS GET via CONNECT tunnel
	resp2, err := cli.Get(tlsOrigin.URL + "/secure")
	if err != nil {
		t.Fatalf("HTTPS CONNECT via proxy: %v", err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK || string(body2) != "hello-over-connect" || resp2.Header.Get("X-TLS-OK") != "1" {
		t.Fatalf("HTTPS CONNECT got status=%d body=%q hdr=%q", resp2.StatusCode, body2, resp2.Header.Get("X-TLS-OK"))
	}

	// Close idle connections so trackedConn callbacks settle.
	tr.CloseIdleConnections()
	if opens.Load() < 2 {
		t.Fatalf("expected >= 2 stream opens, got %d", opens.Load())
	}
}

func TestHTTPProxyBasicAuth(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	httpOrigin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Proxy-Authorization") != "" {
			t.Errorf("Proxy-Authorization leaked to origin")
		}
		_, _ = w.Write([]byte("authed-ok"))
	}))
	defer httpOrigin.Close()

	tlsOrigin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("tls-authed-ok"))
	}))
	defer tlsOrigin.Close()

	_, proxyAddr := startProxyServer(t, ctx, "dsh-user", "s3cr3t:pass", startMockTunnel(t, ctx))

	// 1. No credentials -> 407
	noAuthProxy, _ := url.Parse("http://" + proxyAddr)
	noAuthCli := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(noAuthProxy)}}
	resp, err := noAuthCli.Get(httpOrigin.URL)
	if err != nil {
		t.Fatalf("unauthenticated GET: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("expected 407, got %d", resp.StatusCode)
	}
	if !strings.Contains(resp.Header.Get("Proxy-Authenticate"), "Basic") {
		t.Fatalf("missing Basic Proxy-Authenticate header: %q", resp.Header.Get("Proxy-Authenticate"))
	}

	// 2. Wrong credentials -> 407 on CONNECT
	conn, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	wrongCred := base64.StdEncoding.EncodeToString([]byte("dsh-user:wrong"))
	_, _ = io.WriteString(conn, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nProxy-Authorization: Basic "+wrongCred+"\r\n\r\n")
	br := bufio.NewReader(conn)
	statusLine, err := br.ReadString('\n')
	conn.Close()
	if err != nil || !strings.Contains(statusLine, "407") {
		t.Fatalf("expected 407 on bad CONNECT auth, got %q (err=%v)", statusLine, err)
	}

	// 3. Valid credentials -> plain HTTP & HTTPS CONNECT succeed
	authProxy := &url.URL{
		Scheme: "http",
		User:   url.UserPassword("dsh-user", "s3cr3t:pass"),
		Host:   proxyAddr,
	}
	cli := tlsOrigin.Client()
	tr := cli.Transport.(*http.Transport).Clone()
	tr.Proxy = http.ProxyURL(authProxy)
	cli.Transport = tr

	resp, err = cli.Get(httpOrigin.URL)
	if err != nil {
		t.Fatalf("authenticated HTTP GET: %v", err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(b) != "authed-ok" {
		t.Fatalf("authenticated HTTP got %d %q", resp.StatusCode, b)
	}

	resp, err = cli.Get(tlsOrigin.URL)
	if err != nil {
		t.Fatalf("authenticated HTTPS GET: %v", err)
	}
	b, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(b) != "tls-authed-ok" {
		t.Fatalf("authenticated HTTPS got %d %q", resp.StatusCode, b)
	}
}

func TestHTTPProxyConnectPipelinedDataAndDirectReject(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Raw TCP echo server
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	_, proxyAddr := startProxyServer(t, ctx, "", "", startMockTunnel(t, ctx))

	// Direct non-proxy request (origin-form) should be rejected with 400.
	directResp, err := http.Get("http://" + proxyAddr + "/health")
	if err != nil {
		t.Fatalf("direct GET: %v", err)
	}
	directResp.Body.Close()
	if directResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for non-proxy origin-form request, got %d", directResp.StatusCode)
	}

	// CONNECT with pipelined payload bytes immediately following header CRLF.
	conn, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	payload := make([]byte, 32*1024)
	_, _ = rand.Read(payload)

	target := echoLn.Addr().String()
	req := "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n"
	go func() {
		_, _ = conn.Write(append([]byte(req), payload...))
	}()

	br := bufio.NewReader(conn)
	line, err := br.ReadString('\n')
	if err != nil || !strings.Contains(line, "200") {
		t.Fatalf("CONNECT response line = %q err=%v", line, err)
	}
	// Consume remaining response headers until empty line.
	for {
		hl, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("reading CONNECT response headers: %v", err)
		}
		if hl == "\r\n" {
			break
		}
	}

	got := make([]byte, len(payload))
	if _, err := io.ReadFull(br, got); err != nil {
		t.Fatalf("reading echoed pipelined data: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("pipelined CONNECT echo mismatch")
	}
}
