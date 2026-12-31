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
	ProxyURL    string // optional HTTP/HTTPS/SOCKS5 proxy URL (falls back to HTTP(S)_PROXY env)
	CFDomain       string          // optional Cloudflare wildcard base domain; when set, dials encoded subdomain under domain
	CFAuthToken    string          // required shared secret for edge HMAC header when CFDomain is set
	CFAuthHeader   string          // optional custom auth header name (defaults to "X-Client-Signature")
	CFHostFormat   string          // "masked" (default, keyed 8/12-hex) or "dashed" (a-b-c-d[-port])
	CFOriginPort   uint16          // optional dynamic origin port (1..65535) encoded into subdomain; 0 lets Worker decide
	CFPreferredIPs []string        // optional Cloudflare preferred edge IPs/domains (optional :port)
	CFAutoSelectIP *bool           // default true when multiple CFPreferredIPs are provided
	CFDomains      []CFDomainEntry // optional multi-domain pool for automatic daily-quota (429) failover
	PSK            []byte
	Cipher     string
	UseTLS     bool
	SkipVerify bool
	Timeout    time.Duration
	Control    func(network, address string, c syscall.RawConn) error
}

// NormalizeCFDomain lowercases a wildcard base domain and strips optional
// whitespace, leading "*.", and leading/trailing dots.
func NormalizeCFDomain(domain string) string {
	d := strings.ToLower(strings.TrimSpace(domain))
	for strings.HasPrefix(d, "*.") {
		d = d[2:]
	}
	return strings.Trim(d, ".")
}

// FormatCFDynamicHost encodes an IPv4 origin address into a dashed Cloudflare
// wildcard Worker hostname such as "203-0-113-10.example.com".
func FormatCFDynamicHost(serverIP netip.Addr, domain string) (string, error) {
	return FormatCFDynamicHostWithMode(serverIP, domain, "", "dashed")
}

// FormatCFDynamicHostWithMode encodes an IPv4 origin address using either:
//   - "masked" (default): 8 lowercase hex chars XOR-masked by SHA-256("hm-v1\0"+authToken)
//   - "dashed": legacy "a-b-c-d" label
func FormatCFDynamicHostWithMode(serverIP netip.Addr, domain, authToken, format string) (string, error) {
	return FormatCFDynamicTargetWithMode(serverIP, 0, domain, authToken, format)
}

// FormatCFDynamicTargetWithMode encodes an IPv4 origin address and optional
// origin port (1..65535; 0 omits port for backward compatibility) using either:
//   - "masked" (default): 8 hex (IPv4) or 12 hex (IPv4+portBE) XOR-masked by SHA-256("hm-v1\0"+authToken)
//   - "dashed": "a-b-c-d" or "a-b-c-d-port"
func FormatCFDynamicTargetWithMode(serverIP netip.Addr, originPort uint16, domain, authToken, format string) (string, error) {
	ip := serverIP.Unmap()
	if !ip.IsValid() || !ip.Is4() {
		return "", fmt.Errorf("xhttp: cf_dynamic requires a valid IPv4 server address, got %s", serverIP)
	}
	d := NormalizeCFDomain(domain)
	if d == "" {
		return "", errors.New("xhttp: cf_dynamic domain is required")
	}
	octets := ip.As4()
	var label string
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "dashed":
		if originPort > 0 {
			label = fmt.Sprintf("%d-%d-%d-%d-%d", octets[0], octets[1], octets[2], octets[3], originPort)
		} else {
			label = fmt.Sprintf("%d-%d-%d-%d", octets[0], octets[1], octets[2], octets[3])
		}
	case "", "masked":
		if strings.TrimSpace(authToken) == "" {
			return "", errors.New("xhttp: cf_dynamic auth_token is required for masked host format")
		}
		if originPort > 0 {
			label = maskCFIPv4PortHex(octets, originPort, strings.TrimSpace(authToken))
		} else {
			label = maskCFIPv4Hex(octets, strings.TrimSpace(authToken))
		}
	default:
		return "", fmt.Errorf("xhttp: unsupported cf_dynamic host_format %q", format)
	}
	host := fmt.Sprintf("%s.%s", label, d)
	if len(host) > 253 {
		return "", fmt.Errorf("xhttp: cf_dynamic hostname %q exceeds 253 bytes", host)
	}
	return host, nil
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
	cfPool := buildCFDomainPool(cfg)
	if len(cfPool) == 0 {
		dialHost := cfg.ServerIP.Unmap().String()
		reqHost := strings.TrimSpace(cfg.Host)
		addr := net.JoinHostPort(dialHost, fmt.Sprintf("%d", cfg.ServerPort))
		sess, _, err := dialClientClean(ctx, cfg, addr, reqHost, path, scheme, timeout, false, "", defaultCFAuthHeader, cfg.ServerPort, nil)
		return sess, err
	}

	ordered := orderedCFDomains(cfPool, time.Now())
	var lastErr error
	for i, entry := range ordered {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if entry.AuthToken == "" {
			lastErr = errors.New("xhttp: cf_dynamic auth_token is required")
			markCFDomainFailure(cfPool, entry.Domain, 0)
			continue
		}
		cfHost, err := FormatCFDynamicTargetWithMode(cfg.ServerIP, entry.OriginPort, entry.Domain, entry.AuthToken, entry.HostFormat)
		if err != nil {
			lastErr = err
			markCFDomainFailure(cfPool, entry.Domain, 0)
			continue
		}
		effectivePort := EffectiveCFEdgePort(cfg.ServerPort, cfg.UseTLS)
		addr := net.JoinHostPort(cfHost, fmt.Sprintf("%d", effectivePort))
		attemptCfg := cfg
		attemptCfg.CFDomain = entry.Domain
		attemptCfg.CFAuthToken = entry.AuthToken
		attemptCfg.CFAuthHeader = entry.AuthHeader
		attemptCfg.CFHostFormat = entry.HostFormat
		attemptCfg.CFOriginPort = entry.OriginPort
		attemptCfg.CFPreferredIPs = entry.PreferredIPs
		attemptCfg.CFAutoSelectIP = entry.AutoSelectIP
		onQuota := func(statusCode int) {
			if statusCode == http.StatusTooManyRequests {
				markCFDomainFailure(cfPool, entry.Domain, statusCode)
			}
		}
		// Bound non-final CF domain attempts so one blackholed/slow Worker domain
		// cannot consume the entire caller context and starve healthy backup domains.
		attemptCtx := ctx
		attemptCancel := func() {}
		attemptTimeout := timeout
		if i < len(ordered)-1 {
			if dl, ok := ctx.Deadline(); ok {
				rem := time.Until(dl)
				if rem > 1200*time.Millisecond {
					budget := min(rem/2, timeout)
					attemptCtx, attemptCancel = context.WithTimeout(ctx, budget)
					attemptTimeout = budget
				}
			}
		}
		sess, statusCode, dialErr := dialClientClean(attemptCtx, attemptCfg, addr, cfHost, path, scheme, attemptTimeout, true, entry.AuthToken, entry.AuthHeader, effectivePort, onQuota)
		attemptCancel()
		if dialErr == nil {
			markCFDomainSuccess(cfPool, entry.Domain)
			return sess, nil
		}
		lastErr = dialErr
		markCFDomainFailure(cfPool, entry.Domain, statusCode)
	}
	return nil, fmt.Errorf("xhttp: all %d cf_dynamic domains failed: %w", len(ordered), lastErr)
}

func dialClientClean(ctx context.Context, cfg ClientConfig, addr, reqHost, path, scheme string, timeout time.Duration, useCFDynamic bool, cfAuthToken, cfAuthHeader string, effectivePort uint16, onPostStatus func(int)) (*ClientSession, int, error) {
	var sidRaw [12]byte
	_, _ = rand.Read(sidRaw[:])
	streamID := hex.EncodeToString(sidRaw[:])
	urlStr := fmt.Sprintf("%s://%s%s?s=%s", scheme, addr, path, streamID)

	proxyFn := http.ProxyFromEnvironment
	explicitProxy := strings.TrimSpace(cfg.ProxyURL) != ""
	if explicitProxy {
		pu, err := url.Parse(strings.TrimSpace(cfg.ProxyURL))
		if err != nil {
			return nil, 0, fmt.Errorf("xhttp: invalid proxy URL %q: %w", cfg.ProxyURL, err)
		}
		proxyFn = http.ProxyURL(pu)
	}
	if !useCFDynamic && reqHost != "" {
		useHostInURL := explicitProxy
		if !useHostInURL {
			if testReq, err := http.NewRequest(http.MethodGet, urlStr, nil); err == nil {
				if p, perr := proxyFn(testReq); perr == nil && p != nil {
					useHostInURL = true
				}
			}
		}
		if useHostInURL {
			hostAddr := net.JoinHostPort(reqHost, fmt.Sprintf("%d", cfg.ServerPort))
			urlStr = fmt.Sprintf("%s://%s%s?s=%s", scheme, hostAddr, path, streamID)
		}
	}

	var cfTargets []string
	var selectedCFEdge string
	cfAutoSelect := cfg.CFAutoSelectIP == nil || *cfg.CFAutoSelectIP
	sni := reqHost
	if sni == "" {
		sni = cfg.ServerIP.Unmap().String()
	}
	if useCFDynamic && !explicitProxy && len(cfg.CFPreferredIPs) > 0 {
		// Bare preferred SaaS domains/IPs (without explicit :port) default to
		// standard Cloudflare edge ports (443/80) because many preferred proxies
		// only expose 443 and Workers route origin_port independently.
		prefPort := uint16(80)
		if cfg.UseTLS {
			prefPort = 443
		}
		var terr error
		cfTargets, terr = NormalizeCFPreferredTargets(cfg.CFPreferredIPs, prefPort)
		if terr != nil {
			return nil, 0, terr
		}
		if edge, selErr := selectCFEdge(ctx, cfTargets, cfAutoSelect, cfg.UseTLS, sni, cfg.SkipVerify, timeout, cfg.Control); selErr == nil {
			selectedCFEdge = edge
			// Connect directly to the selected Cloudflare edge IP without routing through
			// ambient HTTP(S)_PROXY env vars (which would send plaintext CONNECT to the edge).
			proxyFn = nil
		}
		// If all preferred_ips failed (e.g. dead/challenged edge or DNS timeout on a
		// custom SaaS domain), fall through and dial the wildcard domain directly.
	}

	netDialer := &net.Dialer{
		Timeout:   timeout,
		KeepAlive: 15 * time.Second,
		Control:   cfg.Control,
	}
	dialCtxFn := netDialer.DialContext
	if selectedCFEdge != "" {
		edgeAddr := selectedCFEdge
		dialCtxFn = func(dctx context.Context, network, _ string) (net.Conn, error) {
			conn, derr := netDialer.DialContext(dctx, network, edgeAddr)
			if derr != nil {
				invalidateCFEdge(cfTargets, cfg.UseTLS, edgeAddr)
			}
			return conn, derr
		}
	}

	tlsHandshakeTimeout := timeout
	if tlsHandshakeTimeout <= 0 || tlsHandshakeTimeout > 12*time.Second {
		tlsHandshakeTimeout = 10 * time.Second
	}
	tr := &http.Transport{
		Proxy:                 proxyFn,
		ForceAttemptHTTP2:     cfg.UseTLS,
		DisableCompression:    true,
		MaxIdleConns:          16,
		MaxIdleConnsPerHost:   8,
		DialContext:           dialCtxFn,
		TLSHandshakeTimeout:   tlsHandshakeTimeout,
		IdleConnTimeout:       30 * time.Second,
		ExpectContinueTimeout: 2 * time.Second,
	}
	if cfg.UseTLS {
		tr.TLSClientConfig = &tls.Config{
			ServerName:         sni,
			InsecureSkipVerify: cfg.SkipVerify,
			NextProtos:         []string{"h2", "http/1.1"},
			ClientSessionCache: xhttpTLSSessionCache,
		}
		// High-BDP HTTP/2 flow-control windows (3 MiB vs Go's 1 MiB default) plus
		// keepalive pings to detect silent mobile NAT / Wi-Fi<->5G / CF edge drops.
		tr.HTTP2 = &http.HTTP2Config{
			MaxReadFrameSize:              256 * 1024,
			MaxReceiveBufferPerConnection: 3 * 1024 * 1024,
			MaxReceiveBufferPerStream:     3 * 1024 * 1024,
			SendPingTimeout:               15 * time.Second,
			PingTimeout:                   10 * time.Second,
			WriteByteTimeout:              20 * time.Second,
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
	usePacketUp := useCFDynamic
	baseURL := urlStr
	if usePacketUp {
		urlStr = baseURL + "&m=p"
	}

	var sendSeqFn packetUpSendFunc
	if usePacketUp {
		sendSeqFn = func(pctx context.Context, seq uint64, payload []byte) error {
			err := doPacketUpPost(pctx, client, baseURL, reqHost, cfg.PSK, streamID, useCFDynamic, cfAuthToken, cfAuthHeader, path, seq, payload)
			if err != nil && onPostStatus != nil {
				if se, ok := err.(*httpStatusError); ok {
					onPostStatus(se.code)
				}
			}
			return err
		}
	} else {
		postReq, err := http.NewRequestWithContext(sessCtx, http.MethodPost, urlStr, pr)
		if err != nil {
			close(hsDone)
			hsTimer.Stop()
			cancel()
			tr.CloseIdleConnections()
			return nil, 0, err
		}
		if reqHost != "" {
			postReq.Host = reqHost
		}
		postReq.Header.Set("Content-Type", "application/octet-stream")
		now := time.Now()
		postReq.Header.Set(authHeaderName, makeReqAuthHeader(cfg.PSK, http.MethodPost, streamID, now))
		go func() {
			resp, err := client.Do(postReq)
			if err != nil {
				_ = pr.CloseWithError(err)
				// Immediately cancel the split GET downlink so an aborted/reset POST
				// never leaves a half-open zombie waiting 45s for smux keepalive.
				cancel()
				return
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			_ = pr.CloseWithError(io.ErrClosedPipe)
			cancel()
		}()
	}

	priv, cliNonce, cFrame, err := prepareClientHandshake(cfg.PSK, streamID, cfg.Cipher)
	if err != nil {
		close(hsDone)
		hsTimer.Stop()
		cancel()
		_ = pw.Close()
		tr.CloseIdleConnections()
		return nil, 0, fmt.Errorf("xhttp: prepare handshake: %w", err)
	}
	// Stream the 82-byte client handshake frame immediately on POST so reverse
	// proxies and CDNs (e.g. Cloudflare Workers) do not deadlock GET pairing.
	cFrameDone := make(chan error, 1)
	go func() {
		if usePacketUp {
			cFrameDone <- sendSeqFn(sessCtx, 0, cFrame[:])
			return
		}
		_, werr := pw.Write(cFrame[:])
		cFrameDone <- werr
	}()

	getReq, err := http.NewRequestWithContext(sessCtx, http.MethodGet, urlStr, nil)
	if err != nil {
		close(hsDone)
		hsTimer.Stop()
		cancel()
		_ = pw.Close()
		tr.CloseIdleConnections()
		return nil, 0, err
	}
	if reqHost != "" {
		getReq.Host = reqHost
	}
	now := time.Now()
	getReq.Header.Set(authHeaderName, makeReqAuthHeader(cfg.PSK, http.MethodGet, streamID, now))
	if useCFDynamic {
		getReq.Header.Set(cfAuthHeader, makeCFAuthHeader(cfAuthToken, http.MethodGet, reqHost, path, now))
	}
	getResp, err := client.Do(getReq)
	if err != nil {
		close(hsDone)
		hsTimer.Stop()
		cancel()
		_ = pw.Close()
		tr.CloseIdleConnections()
		if selectedCFEdge != "" {
			invalidateCFEdge(cfTargets, cfg.UseTLS, selectedCFEdge)
		}
		return nil, 0, fmt.Errorf("xhttp: GET downlink: %w", err)
	}
	if getResp.StatusCode != http.StatusOK {
		_ = getResp.Body.Close()
		close(hsDone)
		hsTimer.Stop()
		cancel()
		_ = pw.Close()
		tr.CloseIdleConnections()
		if selectedCFEdge != "" && (getResp.StatusCode == http.StatusForbidden || getResp.StatusCode >= 500) {
			invalidateCFEdge(cfTargets, cfg.UseTLS, selectedCFEdge)
		}
		return nil, getResp.StatusCode, fmt.Errorf("xhttp: GET status %d", getResp.StatusCode)
	}

	// Ensure cFrame finished writing before transferring uplink writer ownership.
	select {
	case werr := <-cFrameDone:
		if werr != nil {
			_ = getResp.Body.Close()
			close(hsDone)
			hsTimer.Stop()
			cancel()
			_ = pw.Close()
			tr.CloseIdleConnections()
			return nil, 0, fmt.Errorf("xhttp: write client handshake: %w", werr)
		}
	case <-sessCtx.Done():
		_ = getResp.Body.Close()
		close(hsDone)
		hsTimer.Stop()
		cancel()
		_ = pw.Close()
		tr.CloseIdleConnections()
		return nil, 0, fmt.Errorf("xhttp: write client handshake: %w", sessCtx.Err())
	}

	var uplink io.WriteCloser = pw
	if usePacketUp {
		_ = pw.Close()
		_ = pr.Close()
		pwUp := newPacketUpWriter(sessCtx, 1, sendSeqFn)
		// Immediately cancel the downlink if uplink fails permanently so kot reconnects cleanly.
		pwUp.onFatal = cancel
		uplink = pwUp
	}
	ac, err := finishClientHandshake(getResp.Body, uplink, cfg.PSK, streamID, priv, cliNonce)
	if err != nil {
		_ = getResp.Body.Close()
		close(hsDone)
		hsTimer.Stop()
		cancel()
		_ = uplink.Close()
		tr.CloseIdleConnections()
		return nil, 0, fmt.Errorf("xhttp: inner handshake: %w", err)
	}
	hsTimer.Stop()
	close(hsDone)

	ac.setAddrs(dummyAddr("xhttp-client"), dummyAddr(addr))
	ac.setCloseFn(func() error {
		if pu, ok := uplink.(*packetUpWriter); ok {
			pu.Abort()
		} else {
			_ = uplink.Close()
		}
		_ = getResp.Body.Close()
		cancel()
		tr.CloseIdleConnections()
		return nil
	})
	return &ClientSession{
		aeadStreamConn: ac,
		peerKey:        addr,
	}, http.StatusOK, nil
}
