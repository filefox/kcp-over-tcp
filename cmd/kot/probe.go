package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"kot/internal/clash"
	"kot/internal/config"
	"kot/internal/stats"
	"kot/internal/tunnelproto"
	"kot/pkg/transport"
)

const defaultProbeURL = "http://cp.cloudflare.com/generate_204"

// probeEndpointHTTP executes a real Clash-Verge/Mihomo-style HTTP URLTest
// (GET targetURL) end-to-end through item's kot proxy tunnel.
func probeEndpointHTTP(ctx context.Context, item *resolvedClientEndpoint, rawURL string) clash.DelayProbeResult {
	res := clash.DelayProbeResult{Name: item.ep.Name}
	targetURL := strings.TrimSpace(rawURL)
	if targetURL == "" {
		targetURL = defaultProbeURL
	}
	u, err := url.Parse(targetURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		res.Error = fmt.Sprintf("invalid probe url %q", targetURL)
		return res
	}

	// Record when the kot tunnel stream finishes opening so reported latency
	// reflects the real end-to-end HTTP proxy round-trip through the node
	// (consistent between warm and cold slots, matching Clash Verge URLTest).
	var httpStartNano atomic.Int64
	tr := &http.Transport{
		DisableKeepAlives: true,
		Proxy:             nil,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true,
		},
		DialContext: func(dctx context.Context, _, addr string) (net.Conn, error) {
			st, derr := item.openStream(dctx)
			if derr != nil {
				return nil, derr
			}
			httpStartNano.Store(time.Now().UnixNano())
			if werr := tunnelproto.WriteStreamHeader(st, tunnelproto.CmdTCP, addr); werr != nil {
				_ = st.Close()
				return nil, werr
			}
			return st, nil
		},
	}
	defer tr.CloseIdleConnections()

	cli := &http.Client{
		Transport: tr,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	req.Header.Set("User-Agent", "kot/3.0")

	overallStart := time.Now()
	resp, err := cli.Do(req)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()

	var ms int64
	if hs := httpStartNano.Load(); hs > 0 {
		ms = time.Since(time.Unix(0, hs)).Milliseconds()
	} else {
		ms = time.Since(overallStart).Milliseconds()
	}
	if ms < 1 {
		ms = 1
	}

	res.StatusCode = resp.StatusCode
	res.LatencyMs = ms
	res.Delay = ms
	if p := item.currentPool(); p != nil {
		res.Transport = p.Status().Transport
	}
	res.OK = resp.StatusCode < 500
	if !res.OK {
		res.Error = fmt.Sprintf("HTTP %d", resp.StatusCode)
	}
	return res
}

func (r *clientRuntime) probeEndpointByName(ctx context.Context, name, targetURL string) clash.DelayProbeResult {
	var target *resolvedClientEndpoint
	r.stateMu.RLock()
	for _, item := range r.resolved {
		if item != nil && item.ep != nil && item.ep.Name == name {
			target = item
			break
		}
	}
	r.stateMu.RUnlock()
	if target == nil {
		return clash.DelayProbeResult{
			Name:  name,
			Error: fmt.Sprintf("endpoint %q not found in running kot instance", name),
		}
	}
	return probeEndpointHTTP(ctx, target, targetURL)
}

// runProbe runs a one-shot, zero-privilege HTTP URLTest across all configured
// client endpoints (or a single --endpoint) without touching host firewall rules,
// printing a JSON array of clash.DelayProbeResult to stdout.
func runProbe(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("probe", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("c", "", "path to client YAML config file")
	targetURL := fs.String("url", defaultProbeURL, "HTTP/HTTPS URL to request through each proxy tunnel")
	timeout := fs.Duration("timeout", 8*time.Second, "per-endpoint probe timeout")
	onlyEndpoint := fs.String("endpoint", "", "optional single endpoint name to probe")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *cfgPath == "" {
		fmt.Fprintln(stderr, "error: -c <config.yaml> is required")
		return 2
	}
	if *timeout < time.Second {
		*timeout = time.Second
	}
	if *timeout > 30*time.Second {
		*timeout = 30 * time.Second
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		fmt.Fprintf(stderr, "error: load config: %v\n", err)
		return 1
	}
	// kot probe does not open local inbound listeners; satisfy client inbound validation
	// when probing minimal endpoint-only configs (such as kot-client's temp probe YAML).
	if cfg.Mixed.Listen == "" && cfg.SOCKS5.Listen == "" && cfg.HTTP.Listen == "" && cfg.VLESS.Listen == "" && cfg.Forward.Listen == "" && !cfg.TUN.Enabled && !cfg.TProxy.Enabled {
		cfg.Mixed.Listen = "127.0.0.1:0"
	}
	if err := cfg.Validate("client"); err != nil {
		fmt.Fprintf(stderr, "error: invalid config: %v\n", err)
		return 1
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout+3*time.Second)
	defer cancel()

	// Silence verbose tunnel logs and skip Fake-TCP/Npcap/firewall completely so
	// one-shot probes never interfere with an active kot daemon or netsh rules.
	logger := log.New(io.Discard, "", 0)
	rt := newClientRuntime(cfg, *cfgPath, false, "auto", &stats.Counters{}, logger)
	rt.rootCtx = ctx
	rt.probeFakeTCPFn = func() error { return transport.ErrPrivilegeUnavailable }
	rt.errCh = make(chan error, 8)
	defer rt.closeResources()

	if _, err := rt.resolveEndpoints(ctx); err != nil {
		fmt.Fprintf(stderr, "error: resolve endpoints: %v\n", err)
		return 1
	}

	var targets []*resolvedClientEndpoint
	want := strings.TrimSpace(*onlyEndpoint)
	for _, item := range rt.resolved {
		if item == nil || item.ep == nil {
			continue
		}
		if want != "" && item.ep.Name != want {
			continue
		}
		// Ensure auto/faketcp endpoints can probe via zero-privilege Tier-2 UDP / Tier-3 XHTTP.
		if item.ep.ResolvedTransport() == "faketcp" {
			cp := *item.ep
			cp.Transport = "auto"
			item.ep = &cp
		}
		item.useFakeTCP = false
		if err := rt.initPool(item); err != nil {
			continue
		}
		targets = append(targets, item)
	}

	results := make([]clash.DelayProbeResult, len(targets))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 6)
	for i, item := range targets {
		wg.Add(1)
		go func(idx int, ep *resolvedClientEndpoint) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			pctx, pcancel := context.WithTimeout(ctx, *timeout)
			defer pcancel()
			results[idx] = probeEndpointHTTP(pctx, ep, *targetURL)
		}(i, item)
	}
	wg.Wait()

	enc := json.NewEncoder(stdout)
	if err := enc.Encode(results); err != nil {
		fmt.Fprintf(stderr, "error: encode results: %v\n", err)
		return 1
	}
	return 0
}
