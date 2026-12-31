package xhttp

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	cfEdgeCacheTTL     = 5 * time.Minute
	cfEdgeFailCacheTTL = 60 * time.Second
	cfEdgeProbeMax     = 16
	cfEdgeTopK         = 4
	cfEdgeProbeWindow  = 3 * time.Second
)

type cfEdgeCacheEntry struct {
	addrs   []string
	nextIdx uint64
	failed  bool
	expires time.Time
}

var (
	cfEdgeCacheMu        sync.Mutex
	cfEdgeCache          = make(map[string]cfEdgeCacheEntry)
	xhttpTLSSessionCache = tls.NewLRUClientSessionCache(256)
)

// EffectiveCFEdgePort returns port if it is supported by Cloudflare's proxy edge
// for the chosen scheme, otherwise returns the canonical default (443 for HTTPS,
// 80 for HTTP). This lets Tier-3 CF XHTTP work seamlessly even when server_addr
// uses a non-Cloudflare port such as :40443 for Tier-1 Fake-TCP / Tier-2 UDP.
func EffectiveCFEdgePort(port uint16, useTLS bool) uint16 {
	if useTLS {
		switch port {
		case 443, 2053, 2083, 2087, 2096, 8443:
			return port
		default:
			return 443
		}
	}
	switch port {
	case 80, 8080, 8880, 2052, 2082, 2086, 2095:
		return port
	default:
		return 80
	}
}

// NormalizeCFPreferredTargets parses configured Cloudflare preferred edge entries
// (IPv4, IPv6, bracketed IPv6, or domain, with optional :port) into dialable host:port strings.
func NormalizeCFPreferredTargets(entries []string, defaultPort uint16) ([]string, error) {
	if len(entries) == 0 {
		return nil, nil
	}
	seen := make(map[string]struct{}, len(entries))
	out := make([]string, 0, len(entries))
	for _, raw := range entries {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		var host string
		port := defaultPort
		if ip, err := netip.ParseAddr(s); err == nil {
			host = ip.Unmap().String()
		} else if h, pStr, err := net.SplitHostPort(s); err == nil {
			p, perr := strconv.Atoi(pStr)
			if perr != nil || p <= 0 || p > 65535 {
				return nil, fmt.Errorf("xhttp: invalid cf_dynamic preferred_ips port in %q", raw)
			}
			host = strings.TrimSpace(h)
			if ip, ierr := netip.ParseAddr(host); ierr == nil {
				host = ip.Unmap().String()
			}
			port = uint16(p)
		} else {
			host = s
		}
		if host == "" || port == 0 {
			return nil, fmt.Errorf("xhttp: invalid cf_dynamic preferred_ips entry %q", raw)
		}
		addr := net.JoinHostPort(host, strconv.Itoa(int(port)))
		if _, dup := seen[addr]; dup {
			continue
		}
		seen[addr] = struct{}{}
		out = append(out, addr)
	}
	return out, nil
}

func cfEdgeCacheKey(targets []string, useTLS bool) string {
	mode := "tcp"
	if useTLS {
		mode = "tls"
	}
	return mode + "|" + strings.Join(targets, ",")
}

func invalidateCFEdge(targets []string, useTLS bool, badAddr string) {
	if len(targets) == 0 || badAddr == "" {
		return
	}
	key := cfEdgeCacheKey(targets, useTLS)
	cfEdgeCacheMu.Lock()
	if ent, ok := cfEdgeCache[key]; ok && !ent.failed {
		kept := ent.addrs[:0]
		for _, a := range ent.addrs {
			if a != badAddr {
				kept = append(kept, a)
			}
		}
		if len(kept) == 0 {
			delete(cfEdgeCache, key)
		} else {
			ent.addrs = append([]string(nil), kept...)
			cfEdgeCache[key] = ent
		}
	}
	cfEdgeCacheMu.Unlock()
}

func clearCFEdgeCache() {
	cfEdgeCacheMu.Lock()
	clear(cfEdgeCache)
	cfEdgeCacheMu.Unlock()
}

func expandCFProbeCandidates(ctx context.Context, targets []string) []string {
	var expanded []string
	seen := make(map[string]struct{}, len(targets)*2)
	add := func(addr string) {
		if len(expanded) >= cfEdgeProbeMax {
			return
		}
		if _, dup := seen[addr]; dup {
			return
		}
		seen[addr] = struct{}{}
		expanded = append(expanded, addr)
	}
	resCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	for _, target := range targets {
		host, portStr, err := net.SplitHostPort(target)
		if err != nil {
			add(target)
			continue
		}
		if _, err := netip.ParseAddr(host); err == nil {
			add(target)
			continue
		}
		ips, err := net.DefaultResolver.LookupNetIP(resCtx, "ip", host)
		if err != nil || len(ips) == 0 {
			add(target)
			continue
		}
		// Prefer IPv4 first within each domain's bounded expansion slice, keeping
		// up to 4 IPs per domain so dual-stack DNS records race individual edges.
		addedForHost := 0
		for _, ip := range ips {
			u := ip.Unmap()
			if u.Is4() && addedForHost < 4 {
				add(net.JoinHostPort(u.String(), portStr))
				addedForHost++
			}
		}
		for _, ip := range ips {
			u := ip.Unmap()
			if u.Is6() && addedForHost < 4 {
				add(net.JoinHostPort(u.String(), portStr))
				addedForHost++
			}
		}
	}
	if len(expanded) == 0 {
		return targets
	}
	return expanded
}

// selectCFEdge chooses the fastest reachable Cloudflare preferred edge address
// using a parallel TCP+TLS handshake race (falling back to TCP-only when TLS is
// disabled) across resolved individual IPs with a 5-minute sticky cache keyed to
// the exact winning IP. Racing full TLS avoids picking edges with fast TCP SYN
// but slow or congested TLS/HTTP paths, without consuming Worker request quota.
func selectCFEdge(
	ctx context.Context,
	targets []string,
	autoSelect bool,
	useTLS bool,
	sni string,
	skipVerify bool,
	timeout time.Duration,
	control func(network, address string, c syscall.RawConn) error,
) (string, error) {
	if len(targets) == 0 {
		return "", nil
	}
	if !autoSelect {
		return targets[0], nil
	}
	key := cfEdgeCacheKey(targets, useTLS)
	now := time.Now()
	cfEdgeCacheMu.Lock()
	if ent, ok := cfEdgeCache[key]; ok && now.Before(ent.expires) {
		if ent.failed {
			cfEdgeCacheMu.Unlock()
			return "", fmt.Errorf("xhttp: preferred Cloudflare edges recently failed (cached)")
		}
		if len(ent.addrs) > 0 {
			picked := ent.addrs[ent.nextIdx%uint64(len(ent.addrs))]
			ent.nextIdx++
			cfEdgeCache[key] = ent
			cfEdgeCacheMu.Unlock()
			return picked, nil
		}
	}
	cfEdgeCacheMu.Unlock()

	cands := expandCFProbeCandidates(ctx, targets)
	probeTimeout := cfEdgeProbeWindow
	if timeout > 0 && timeout < probeTimeout {
		probeTimeout = timeout
	}
	// Detach background Top-K collection from the caller's dial ctx so once the
	// #1 fastest edge wins, runners-up (up to cfEdgeTopK) still populate the
	// cache without delaying the first dial.
	probeCtx, cancel := context.WithTimeout(context.Background(), probeTimeout)
	stopCallerCancel := context.AfterFunc(ctx, cancel)

	type probeRes struct {
		addr string
		err  error
	}
	resCh := make(chan probeRes, len(cands))
	for _, cand := range cands {
		addr := cand
		go func() {
			d := &net.Dialer{Timeout: probeTimeout, Control: control}
			var conn net.Conn
			var err error
			if useTLS {
				td := &tls.Dialer{
					NetDialer: d,
					Config: &tls.Config{
						ServerName:         sni,
						InsecureSkipVerify: skipVerify,
						NextProtos:         []string{"h2", "http/1.1"},
						ClientSessionCache: xhttpTLSSessionCache,
					},
				}
				conn, err = td.DialContext(probeCtx, "tcp", addr)
			} else {
				conn, err = d.DialContext(probeCtx, "tcp", addr)
			}
			if err == nil {
				resolvedAddr := addr
				if ra := conn.RemoteAddr(); ra != nil && ra.String() != "" {
					resolvedAddr = ra.String()
				}
				_ = conn.Close()
				resCh <- probeRes{addr: resolvedAddr, err: nil}
				return
			}
			resCh <- probeRes{addr: addr, err: err}
		}()
	}

	var lastErr error
	for i := 0; i < len(cands); i++ {
		r := <-resCh
		if r.err == nil {
			stopCallerCancel()
			expires := time.Now().Add(cfEdgeCacheTTL)
			cfEdgeCacheMu.Lock()
			cfEdgeCache[key] = cfEdgeCacheEntry{
				addrs:   []string{r.addr},
				nextIdx: 1, // next dial prefers 2nd edge once collected
				expires: expires,
			}
			cfEdgeCacheMu.Unlock()

			remaining := len(cands) - 1 - i
			if remaining > 0 && cfEdgeTopK > 1 {
				winner := r.addr
				go func() {
					defer cancel()
					seen := map[string]struct{}{winner: {}}
					limit := time.NewTimer(min(probeTimeout, 1500*time.Millisecond))
					defer limit.Stop()
					for rem := remaining; rem > 0 && len(seen) < cfEdgeTopK; rem-- {
						select {
						case next := <-resCh:
							if next.err != nil {
								continue
							}
							if _, dup := seen[next.addr]; dup {
								continue
							}
							seen[next.addr] = struct{}{}
							cfEdgeCacheMu.Lock()
							if cur, ok := cfEdgeCache[key]; ok && !cur.failed && cur.expires.Equal(expires) && len(cur.addrs) < cfEdgeTopK {
								cur.addrs = append(cur.addrs, next.addr)
								cfEdgeCache[key] = cur
							}
							cfEdgeCacheMu.Unlock()
						case <-limit.C:
							return
						}
					}
				}()
			} else {
				cancel()
			}
			return r.addr, nil
		}
		lastErr = r.err
	}
	stopCallerCancel()
	cancel()
	cfEdgeCacheMu.Lock()
	cfEdgeCache[key] = cfEdgeCacheEntry{failed: true, expires: time.Now().Add(cfEdgeFailCacheTTL)}
	cfEdgeCacheMu.Unlock()
	return "", fmt.Errorf("xhttp: all %d preferred Cloudflare edges failed: %w", len(cands), lastErr)
}
