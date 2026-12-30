package xhttp

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"

	"kot/pkg/transport"
)

// ClientConfig configures a zero-privilege Tier-3 split-stream XHTTP client session.
type ClientConfig struct {
	ServerIP   netip.Addr
	ServerPort uint16
	Host       string // optional Host/SNI override
	Path       string // defaults to /api/v2/stream
	ProxyURL   string // optional HTTP/HTTPS/SOCKS5 proxy URL (falls back to HTTP(S)_PROXY env)
	PSK        []byte
	Cipher     string
	UseTLS     bool
	SkipVerify bool
	Timeout    time.Duration
	Control    func(network, address string, c syscall.RawConn) error
}

// ClientSession implements transport.StreamSession over split GET/POST HTTP streams.
type ClientSession struct {
	*aeadStreamConn
	peerKey string
}

var _ transport.StreamSession = (*ClientSession)(nil)

func (s *ClientSession) Capabilities() transport.Capabilities {
	return transport.Capabilities{
		Name:              "xhttp",
		Reliable:          true,
		SupportsPortHop:   false,
		SupportsDatagram:  false,
		RequiresPrivilege: false,
		MaxPayloadMTU:     maxRecordPayload,
	}
}
func (s *ClientSession) PeerKey() string { return s.peerKey }
func (s *ClientSession) UsedPQ() bool    { return false }

// DialClient establishes a split-stream authenticated XHTTP session:
// GET <path>?s=<id> receives downlink AEAD frames while POST <path>?s=<id> streams uplink frames.
func DialClient(ctx context.Context, cfg ClientConfig) (*ClientSession, error) {
	if !cfg.ServerIP.IsValid() || cfg.ServerPort == 0 || len(cfg.PSK) == 0 {
		return nil, errors.New("xhttp: server_ip, server_port, and psk are required")
	}
	path := strings.TrimSpace(cfg.Path)
	if path == "" {
		path = "/api/v2/stream"
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	scheme := "http"
	if cfg.UseTLS {
		scheme = "https"
	}
	addr := net.JoinHostPort(cfg.ServerIP.Unmap().String(), fmt.Sprintf("%d", cfg.ServerPort))
	return dialClientClean(ctx, cfg, addr, path, scheme, timeout)
}

func dialClientClean(ctx context.Context, cfg ClientConfig, addr, path, scheme string, timeout time.Duration) (*ClientSession, error) {
	var sidRaw [12]byte
	_, _ = rand.Read(sidRaw[:])
	streamID := hex.EncodeToString(sidRaw[:])
	urlStr := fmt.Sprintf("%s://%s%s?s=%s", scheme, addr, path, streamID)

	proxyFn := http.ProxyFromEnvironment
	explicitProxy := strings.TrimSpace(cfg.ProxyURL) != ""
	if explicitProxy {
		pu, err := url.Parse(strings.TrimSpace(cfg.ProxyURL))
		if err != nil {
			return nil, fmt.Errorf("xhttp: invalid proxy URL %q: %w", cfg.ProxyURL, err)
		}
		proxyFn = http.ProxyURL(pu)
	}
	if cfg.Host != "" {
		useHostInURL := explicitProxy
		if !useHostInURL {
			if testReq, err := http.NewRequest(http.MethodGet, urlStr, nil); err == nil {
				if p, perr := proxyFn(testReq); perr == nil && p != nil {
					useHostInURL = true
				}
			}
		}
		if useHostInURL {
			hostAddr := net.JoinHostPort(cfg.Host, fmt.Sprintf("%d", cfg.ServerPort))
			urlStr = fmt.Sprintf("%s://%s%s?s=%s", scheme, hostAddr, path, streamID)
		}
	}

	tr := &http.Transport{
		Proxy:             proxyFn,
		ForceAttemptHTTP2: cfg.UseTLS,
		DialContext: (&net.Dialer{
			Timeout: timeout,
			Control: cfg.Control,
		}).DialContext,
	}
	if cfg.UseTLS {
		sni := strings.TrimSpace(cfg.Host)
		if sni == "" {
			sni = cfg.ServerIP.Unmap().String()
		}
		tr.TLSClientConfig = &tls.Config{
			ServerName:         sni,
			InsecureSkipVerify: cfg.SkipVerify,
			NextProtos:         []string{"h2", "http/1.1"},
		}
	}
	client := &http.Client{Transport: tr}

	sessCtx, cancel := context.WithCancel(context.Background())
	// Tie caller ctx cancellation to sessCtx only until handshake finishes.
	hsDone := make(chan struct{})
	hsTimer := time.AfterFunc(timeout, cancel)
	go func() {
		select {
		case <-ctx.Done():
			cancel()
		case <-hsDone:
		}
	}()

	pr, pw := io.Pipe()
	postReq, err := http.NewRequestWithContext(sessCtx, http.MethodPost, urlStr, pr)
	if err != nil {
		close(hsDone)
		hsTimer.Stop()
		cancel()
		tr.CloseIdleConnections()
		return nil, err
	}
	if cfg.Host != "" {
		postReq.Host = cfg.Host
	}
	postReq.Header.Set("Content-Type", "application/octet-stream")
	postReq.Header.Set(authHeaderName, makeReqAuthHeader(cfg.PSK, http.MethodPost, streamID, time.Now()))
	go func() {
		resp, err := client.Do(postReq)
		if err != nil {
			_ = pr.CloseWithError(err)
			return
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}()

	getReq, err := http.NewRequestWithContext(sessCtx, http.MethodGet, urlStr, nil)
	if err != nil {
		close(hsDone)
		hsTimer.Stop()
		cancel()
		_ = pw.Close()
		tr.CloseIdleConnections()
		return nil, err
	}
	if cfg.Host != "" {
		getReq.Host = cfg.Host
	}
	getReq.Header.Set(authHeaderName, makeReqAuthHeader(cfg.PSK, http.MethodGet, streamID, time.Now()))
	getResp, err := client.Do(getReq)
	if err != nil {
		close(hsDone)
		hsTimer.Stop()
		cancel()
		_ = pw.Close()
		tr.CloseIdleConnections()
		return nil, fmt.Errorf("xhttp: GET downlink: %w", err)
	}
	if getResp.StatusCode != http.StatusOK {
		_ = getResp.Body.Close()
		close(hsDone)
		hsTimer.Stop()
		cancel()
		_ = pw.Close()
		tr.CloseIdleConnections()
		return nil, fmt.Errorf("xhttp: GET status %d", getResp.StatusCode)
	}

	ac, err := clientStreamHandshake(getResp.Body, pw, cfg.PSK, streamID, cfg.Cipher)
	if err != nil {
		_ = getResp.Body.Close()
		close(hsDone)
		hsTimer.Stop()
		cancel()
		_ = pw.Close()
		tr.CloseIdleConnections()
		return nil, fmt.Errorf("xhttp: inner handshake: %w", err)
	}
	hsTimer.Stop()
	close(hsDone)

	ac.setAddrs(dummyAddr("xhttp-client"), dummyAddr(addr))
	ac.setCloseFn(func() error {
		_ = pw.Close()
		_ = getResp.Body.Close()
		cancel()
		tr.CloseIdleConnections()
		return nil
	})
	return &ClientSession{
		aeadStreamConn: ac,
		peerKey:        addr,
	}, nil
}
