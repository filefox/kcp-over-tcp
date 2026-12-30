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
