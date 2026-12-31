package xhttp

import (
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	cfQuotaCooldown = 30 * time.Minute // HTTP 429 / Worker daily request limit
	cfFailCooldown  = 2 * time.Minute  // transient error / 5xx / 403 / 404
)

// CFDomainEntry describes one Cloudflare wildcard Worker domain in a
// multi-domain failover pool.
type CFDomainEntry struct {
	Domain       string
	AuthToken    string
	AuthHeader   string
	HostFormat   string
	OriginPort   uint16
	PreferredIPs []string
	AutoSelectIP *bool
}

type cfPoolState struct {
	cooldownUntil map[string]time.Time
	activeDomain  string
}

var (
	cfPoolsMu sync.Mutex
	cfPools   = make(map[string]*cfPoolState)
)

func cfPoolKey(entries []CFDomainEntry) string {
	parts := make([]string, len(entries))
	for i, e := range entries {
		parts[i] = NormalizeCFDomain(e.Domain)
	}
	return strings.Join(parts, ",")
}

func getCFPoolState(key string) *cfPoolState {
	cfPoolsMu.Lock()
	defer cfPoolsMu.Unlock()
	st := cfPools[key]
	if st == nil {
		st = &cfPoolState{cooldownUntil: make(map[string]time.Time)}
		cfPools[key] = st
	}
	return st
}

func clearCFPoolStates() {
	cfPoolsMu.Lock()
	clear(cfPools)
	cfPoolsMu.Unlock()
}

func orderedCFDomains(entries []CFDomainEntry, now time.Time) []CFDomainEntry {
	if len(entries) <= 1 {
		return entries
	}
	st := getCFPoolState(cfPoolKey(entries))
	cfPoolsMu.Lock()
	defer cfPoolsMu.Unlock()

	var healthy []CFDomainEntry
	var cooled []CFDomainEntry
	active := st.activeDomain
	for _, e := range entries {
		d := NormalizeCFDomain(e.Domain)
		if until, ok := st.cooldownUntil[d]; ok && now.Before(until) {
			cooled = append(cooled, e)
			continue
		}
		if d == active {
			healthy = append([]CFDomainEntry{e}, healthy...)
		} else {
			healthy = append(healthy, e)
		}
	}
	// If all domains are in cooldown, try the one expiring earliest first.
	if len(healthy) == 0 && len(cooled) > 1 {
		for i := 0; i < len(cooled)-1; i++ {
			for j := i + 1; j < len(cooled); j++ {
				di := NormalizeCFDomain(cooled[i].Domain)
				dj := NormalizeCFDomain(cooled[j].Domain)
				if st.cooldownUntil[dj].Before(st.cooldownUntil[di]) {
					cooled[i], cooled[j] = cooled[j], cooled[i]
				}
			}
		}
	}
	return append(healthy, cooled...)
}

func markCFDomainSuccess(entries []CFDomainEntry, domain string) {
	if len(entries) <= 1 {
		return
	}
	d := NormalizeCFDomain(domain)
	st := getCFPoolState(cfPoolKey(entries))
	cfPoolsMu.Lock()
	st.activeDomain = d
	delete(st.cooldownUntil, d)
	cfPoolsMu.Unlock()
}

func markCFDomainFailure(entries []CFDomainEntry, domain string, statusCode int) {
	if len(entries) <= 1 {
		return
	}
	// Cloudflare 521/522/523/525/526 are origin-specific VPS errors (not Worker
	// account faults). Cooling down a shared Worker domain on one dead VPS origin
	// would unnecessarily disrupt healthy sibling endpoints sharing the Worker.
	switch statusCode {
	case 521, 522, 523, 525, 526:
		return
	}
	d := NormalizeCFDomain(domain)
	dur := cfFailCooldown
	if statusCode == http.StatusTooManyRequests {
		dur = cfQuotaCooldown
	}
	st := getCFPoolState(cfPoolKey(entries))
	cfPoolsMu.Lock()
	st.cooldownUntil[d] = time.Now().Add(dur)
	if st.activeDomain == d {
		st.activeDomain = ""
	}
	cfPoolsMu.Unlock()
}

// buildCFDomainPool normalizes multi-domain CFEntries while staying backwards
// compatible with legacy single-domain ClientConfig fields.
func buildCFDomainPool(cfg ClientConfig) []CFDomainEntry {
	if len(cfg.CFDomains) > 0 {
		out := make([]CFDomainEntry, 0, len(cfg.CFDomains))
		for _, e := range cfg.CFDomains {
			d := NormalizeCFDomain(e.Domain)
			if d == "" {
				continue
			}
			tok := strings.TrimSpace(e.AuthToken)
			if tok == "" {
				tok = strings.TrimSpace(cfg.CFAuthToken)
			}
			hdr := strings.TrimSpace(e.AuthHeader)
			if hdr == "" {
				hdr = strings.TrimSpace(cfg.CFAuthHeader)
			}
			if hdr == "" {
				hdr = defaultCFAuthHeader
			}
			fmtMode := strings.ToLower(strings.TrimSpace(e.HostFormat))
			if fmtMode == "" {
				fmtMode = strings.ToLower(strings.TrimSpace(cfg.CFHostFormat))
			}
			origPort := e.OriginPort
			if origPort == 0 {
				origPort = cfg.CFOriginPort
			}
			prefs := e.PreferredIPs
			if len(prefs) == 0 {
				prefs = cfg.CFPreferredIPs
			}
			autoSel := e.AutoSelectIP
			if autoSel == nil {
				autoSel = cfg.CFAutoSelectIP
			}
			out = append(out, CFDomainEntry{
				Domain:       d,
				AuthToken:    tok,
				AuthHeader:   hdr,
				HostFormat:   fmtMode,
				OriginPort:   origPort,
				PreferredIPs: prefs,
				AutoSelectIP: autoSel,
			})
		}
		if len(out) > 0 {
			return out
		}
	}
	if d := NormalizeCFDomain(cfg.CFDomain); d != "" {
		hdr := strings.TrimSpace(cfg.CFAuthHeader)
		if hdr == "" {
			hdr = defaultCFAuthHeader
		}
		return []CFDomainEntry{{
			Domain:       d,
			AuthToken:    strings.TrimSpace(cfg.CFAuthToken),
			AuthHeader:   hdr,
			HostFormat:   strings.ToLower(strings.TrimSpace(cfg.CFHostFormat)),
			OriginPort:   cfg.CFOriginPort,
			PreferredIPs: cfg.CFPreferredIPs,
			AutoSelectIP: cfg.CFAutoSelectIP,
		}}
	}
	return nil
}
