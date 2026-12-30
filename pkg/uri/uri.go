// Package uri implements encoding, decoding, and config conversion for kot://
// share URIs along with a pure-Go terminal QR code renderer.
package uri

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"kot/internal/config"
)

// Scheme is the canonical URI scheme for kot node share links.
const Scheme = "kot"

// Endpoint represents a parsed kot:// share URI with v2.2 optimal defaults
// and forward-compatible reserved fields (PublicKey, Transport, Via) for v2.6-v3.0.
type Endpoint struct {
	Name                 string
	PSK                  string
	Host                 string
	Port                 uint16
	ServerPorts          []string
	Cipher               string
	TLSEnabled           *bool
	SNI                  string
	ALPN                 []string
	Fingerprint          string
	KCPMode              string
	MTU                  int
	DataShards           *int
	ParityShards         *int
	AutoFEC              *bool
	BandwidthMbps        int
	MaxBandwidthMbps     int
	MaxDownBandwidthMbps int
	MaxUpBandwidthMbps   int
	AutoTune             *bool
	StripeConns          *int

	// Forward-compatible / Phase 1-2 parameters.
	PublicKey string // pbk
	Transport string // tx
	Via       string // via
	PortHop   string // hop ("off" or "20s-45s")
	Obfuscate string // obfs
	XHTTPPath string // xpath
	Datagram  *bool  // dgram
}

func boolPtr(b bool) *bool { return &b }
func intPtr(n int) *int    { return &n }

func parseOptionalBool(q url.Values, key string) (*bool, error) {
	if !q.Has(key) {
		return nil, nil
	}
	v := strings.TrimSpace(strings.ToLower(q.Get(key)))
	switch v {
	case "1", "true", "yes", "on":
		return boolPtr(true), nil
	case "0", "false", "no", "off":
		return boolPtr(false), nil
	default:
		return nil, fmt.Errorf("invalid boolean %q for %s", q.Get(key), key)
	}
}

func parseOptionalInt(q url.Values, key string, lo, hi int) (int, bool, error) {
	if !q.Has(key) {
		return 0, false, nil
	}
	raw := strings.TrimSpace(q.Get(key))
	if raw == "" {
		return 0, false, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < lo || n > hi {
		return 0, false, fmt.Errorf("invalid %s %q: must be integer in [%d, %d]", key, raw, lo, hi)
	}
	return n, true, nil
}

func parseFECParam(raw string) (data, parity int, err error) {
	dStr, pStr, ok := strings.Cut(strings.TrimSpace(raw), "/")
	if !ok {
		return 0, 0, fmt.Errorf("invalid fec %q: expected data/parity (e.g. 10/3)", raw)
	}
	d, err := strconv.Atoi(strings.TrimSpace(dStr))
	if err != nil || d < 0 || d > 255 {
		return 0, 0, fmt.Errorf("invalid fec data shards in %q", raw)
	}
	p, err := strconv.Atoi(strings.TrimSpace(pStr))
	if err != nil || p < 0 || p > 255 {
		return 0, 0, fmt.Errorf("invalid fec parity shards in %q", raw)
	}
	if (d == 0) != (p == 0) {
		return 0, 0, fmt.Errorf("invalid fec %q: data and parity must both be 0 or both > 0", raw)
	}
	return d, p, nil
}

// Parse parses a kot:// share URI into an Endpoint struct.
func Parse(raw string) (*Endpoint, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("uri is empty")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("parse uri: %w", err)
	}
	if !strings.EqualFold(u.Scheme, Scheme) {
		return nil, fmt.Errorf("unsupported uri scheme %q: expected %s://", u.Scheme, Scheme)
	}
	if u.User == nil {
		return nil, errors.New("uri missing PSK userinfo (kot://<psk>@host:port)")
	}
	// Preserve raw PSK including ":" when no password separator was intended.
	psk := u.User.Username()
	if pass, hasPass := u.User.Password(); hasPass {
		psk = psk + ":" + pass
	}
	if strings.TrimSpace(psk) == "" {
		return nil, errors.New("uri PSK must not be empty")
	}

	host := strings.TrimSpace(u.Hostname())
	if host == "" {
		return nil, errors.New("uri missing server host")
	}
	port := config.DefaultServerPort
	if ps := u.Port(); ps != "" {
		p, convErr := strconv.Atoi(ps)
		if convErr != nil || p <= 0 || p > 65535 {
			return nil, fmt.Errorf("invalid uri port %q", ps)
		}
		port = uint16(p)
	}
	addrStr := host
	if strings.Contains(host, ":") {
		addrStr = net.JoinHostPort(host, strconv.Itoa(int(port)))
	} else {
		addrStr = fmt.Sprintf("%s:%d", host, port)
	}
	normHost, normPort, _, err := config.ParseServerAddr(addrStr)
	if err != nil {
		return nil, fmt.Errorf("invalid uri server address: %w", err)
	}

	q := u.Query()
	tx := strings.ToLower(strings.TrimSpace(q.Get("tx")))
	if tx == "" {
		tx = strings.ToLower(strings.TrimSpace(q.Get("transport")))
	}
	ep := &Endpoint{
		Name:        strings.TrimSpace(u.Fragment),
		PSK:         psk,
		Host:        normHost,
		Port:        normPort,
		Cipher:      strings.ToLower(strings.TrimSpace(q.Get("cipher"))),
		SNI:         strings.TrimSpace(q.Get("sni")),
		Fingerprint: strings.ToLower(strings.TrimSpace(q.Get("fp"))),
		KCPMode:     strings.ToLower(strings.TrimSpace(q.Get("mode"))),
		PublicKey:   strings.TrimSpace(q.Get("pbk")),
		Transport:   tx,
		Via:         strings.TrimSpace(q.Get("via")),
		PortHop:     strings.TrimSpace(q.Get("hop")),
		Obfuscate:   strings.TrimSpace(q.Get("obfs")),
		XHTTPPath:   strings.TrimSpace(q.Get("xpath")),
	}
	if ep.Datagram, err = parseOptionalBool(q, "dgram"); err != nil {
		return nil, err
	}
	if ep.TLSEnabled, err = parseOptionalBool(q, "tls"); err != nil {
		return nil, err
	}
	if ep.AutoFEC, err = parseOptionalBool(q, "auto_fec"); err != nil {
		return nil, err
	}
	if ep.AutoTune, err = parseOptionalBool(q, "auto_tune"); err != nil {
		return nil, err
	}
	if q.Has("alpn") {
		for _, tok := range strings.Split(q.Get("alpn"), ",") {
			if tok = strings.TrimSpace(tok); tok != "" {
				ep.ALPN = append(ep.ALPN, tok)
			}
		}
	}
	if q.Has("ports") {
		for _, tok := range strings.Split(q.Get("ports"), ",") {
			if tok = strings.TrimSpace(tok); tok != "" {
				ep.ServerPorts = append(ep.ServerPorts, tok)
			}
		}
	}
	if n, ok, err := parseOptionalInt(q, "mtu", config.MinKCPMTU, config.MaxPlaintextMTU); err != nil {
		return nil, err
	} else if ok {
		ep.MTU = n
	}
	if q.Has("fec") && strings.TrimSpace(q.Get("fec")) != "" {
		d, p, err := parseFECParam(q.Get("fec"))
		if err != nil {
			return nil, err
		}
		ep.DataShards = intPtr(d)
		ep.ParityShards = intPtr(p)
	}
	if n, ok, err := parseOptionalInt(q, "bw", 0, 10000); err != nil {
		return nil, err
	} else if ok {
		ep.BandwidthMbps = n
	}
	if n, ok, err := parseOptionalInt(q, "max_bw", 0, 10000); err != nil {
		return nil, err
	} else if ok {
		ep.MaxBandwidthMbps = n
	}
	if n, ok, err := parseOptionalInt(q, "max_down", 0, 10000); err != nil {
		return nil, err
	} else if ok {
		ep.MaxDownBandwidthMbps = n
	}
	if n, ok, err := parseOptionalInt(q, "max_up", 0, 10000); err != nil {
		return nil, err
	} else if ok {
		ep.MaxUpBandwidthMbps = n
	}
	if q.Has("stripe") {
		sv := strings.TrimSpace(strings.ToLower(q.Get("stripe")))
		switch sv {
		case "", "auto":
			ep.StripeConns = intPtr(0)
		default:
			n, convErr := strconv.Atoi(sv)
			if convErr != nil || n < 0 || n > 8 {
				return nil, fmt.Errorf("invalid stripe %q: must be \"auto\" or integer in [0, 8]", q.Get("stripe"))
			}
			ep.StripeConns = intPtr(n)
		}
	}
	return ep, nil
}

func sameStringSlice(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// String formats e as a compact canonical kot:// URI, omitting parameters
// that match v2.2 production-optimal defaults so generated QR codes stay small.
func (e *Endpoint) String() string {
	port := e.Port
	if port == 0 {
		port = config.DefaultServerPort
	}
	host := strings.TrimSpace(e.Host)
	u := &url.URL{
		Scheme: Scheme,
		User:   url.User(e.PSK),
		Host:   net.JoinHostPort(host, strconv.Itoa(int(port))),
	}

	q := url.Values{}
	if e.SNI != "" && e.SNI != config.DefaultTLSSNI {
		q.Set("sni", e.SNI)
	}
	if e.TLSEnabled != nil && !*e.TLSEnabled {
		q.Set("tls", "false")
	}
	if e.Fingerprint != "" && !strings.EqualFold(e.Fingerprint, config.DefaultTLSFingerprint) {
		q.Set("fp", strings.ToLower(e.Fingerprint))
	}
	if len(e.ALPN) > 0 && !sameStringSlice(e.ALPN, []string{"h2", "http/1.1"}) {
		q.Set("alpn", strings.Join(e.ALPN, ","))
	}
	if e.Cipher != "" && !strings.EqualFold(e.Cipher, config.DefaultCipher) {
		q.Set("cipher", strings.ToLower(e.Cipher))
	}
	if len(e.ServerPorts) > 0 {
		q.Set("ports", strings.Join(e.ServerPorts, ","))
	}
	if e.KCPMode != "" && !strings.EqualFold(e.KCPMode, config.DefaultKCPMode) {
		q.Set("mode", strings.ToLower(e.KCPMode))
	}
	if e.MTU > 0 && e.MTU != config.DefaultKCPMTU {
		q.Set("mtu", strconv.Itoa(e.MTU))
	}
	if e.DataShards != nil && e.ParityShards != nil {
		if *e.DataShards != config.DefaultDataShards || *e.ParityShards != config.DefaultParityShards {
			q.Set("fec", fmt.Sprintf("%d/%d", *e.DataShards, *e.ParityShards))
		}
	}
	if e.AutoFEC != nil && !*e.AutoFEC {
		q.Set("auto_fec", "false")
	}
	if e.BandwidthMbps > 0 {
		q.Set("bw", strconv.Itoa(e.BandwidthMbps))
	}
	if e.MaxBandwidthMbps > 0 {
		q.Set("max_bw", strconv.Itoa(e.MaxBandwidthMbps))
	}
	if e.MaxDownBandwidthMbps > 0 {
		q.Set("max_down", strconv.Itoa(e.MaxDownBandwidthMbps))
	}
	if e.MaxUpBandwidthMbps > 0 {
		q.Set("max_up", strconv.Itoa(e.MaxUpBandwidthMbps))
	}
	if e.AutoTune != nil && !*e.AutoTune {
		q.Set("auto_tune", "false")
	}
	if e.StripeConns != nil && *e.StripeConns != 0 {
		q.Set("stripe", strconv.Itoa(*e.StripeConns))
	}
	if e.PublicKey != "" {
		q.Set("pbk", e.PublicKey)
	}
	if e.Transport != "" && !strings.EqualFold(e.Transport, "auto") {
		q.Set("tx", strings.ToLower(e.Transport))
	}
	if e.PortHop != "" {
		q.Set("hop", e.PortHop)
	}
	if e.Obfuscate != "" {
		q.Set("obfs", e.Obfuscate)
	}
	if e.XHTTPPath != "" && e.XHTTPPath != config.DefaultXHTTPPath {
		q.Set("xpath", e.XHTTPPath)
	}
	if e.Datagram != nil && !*e.Datagram {
		q.Set("dgram", "false")
	}
	if e.Via != "" {
		q.Set("via", e.Via)
	}
	if len(q) > 0 {
		u.RawQuery = q.Encode()
	}
	if strings.TrimSpace(e.Name) != "" {
		u.Fragment = strings.TrimSpace(e.Name)
	}
	return u.String()
}

// ToClientConfig converts the Endpoint into a validated client *config.Config
// with v2.2 optimal defaults applied for omitted fields.
func (e *Endpoint) ToClientConfig() (*config.Config, error) {
	if e == nil {
		return nil, errors.New("endpoint is nil")
	}
	port := e.Port
	if port == 0 {
		port = config.DefaultServerPort
	}
	cfg := &config.Config{
		Name:        e.Name,
		Mode:        "client",
		PSK:         e.PSK,
		Cipher:      e.Cipher,
		Transport:   e.Transport,
		ServerAddr:  net.JoinHostPort(e.Host, strconv.Itoa(int(port))),
		ServerPorts: append([]string(nil), e.ServerPorts...),
		UDP: config.UDPTransportConfig{
			Obfuscate: e.Obfuscate,
		},
		XHTTP: config.XHTTPTransportConfig{
			Path: e.XHTTPPath,
		},
		TLS: config.TLSConfig{
			SNI:         e.SNI,
			ALPN:        append([]string(nil), e.ALPN...),
			Fingerprint: e.Fingerprint,
		},
		KCP: config.KCPConfig{
			Mode:                 e.KCPMode,
			MTU:                  e.MTU,
			AutoFEC:              e.AutoFEC,
			AutoTune:             e.AutoTune,
			BandwidthMbps:        e.BandwidthMbps,
			MaxBandwidthMbps:     e.MaxBandwidthMbps,
			MaxDownBandwidthMbps: e.MaxDownBandwidthMbps,
			MaxUpBandwidthMbps:   e.MaxUpBandwidthMbps,
		},
	}
	if e.TLSEnabled != nil {
		cfg.TLS.Enabled = *e.TLSEnabled
		cfg.MarkExplicitTLS()
	}
	if e.DataShards != nil && e.ParityShards != nil {
		cfg.KCP.DataShards = *e.DataShards
		cfg.KCP.ParityShards = *e.ParityShards
		cfg.MarkExplicitShards()
	}
	if e.StripeConns != nil {
		cfg.StripeConns = config.StripeConnsSetting(*e.StripeConns)
	}
	if e.Datagram != nil {
		dg := *e.Datagram
		cfg.Datagram.Enabled = &dg
	}
	if e.PortHop != "" {
		switch strings.ToLower(e.PortHop) {
		case "off", "false", "0", "no":
			f := false
			cfg.PortHop.Enabled = &f
		default:
			if loS, hiS, ok := strings.Cut(e.PortHop, "-"); ok {
				if lo, err := parseHopDuration(loS); err == nil {
					cfg.PortHop.MinInterval = lo
				}
				if hi, err := parseHopDuration(hiS); err == nil {
					cfg.PortHop.MaxInterval = hi
				}
			}
		}
	}
	cfg.ApplyDefaults()
	if err := cfg.Validate("client"); err != nil {
		return nil, err
	}
	return cfg, nil
}

func parseHopDuration(s string) (time.Duration, error) {
	return time.ParseDuration(strings.TrimSpace(s))
}

// FromServerConfig builds a shareable kot:// Endpoint from a server Config.
// If host is empty, a non-unspecified listen IP from cfg is used when present.
func FromServerConfig(cfg *config.Config, host, name string) (*Endpoint, error) {
	if cfg == nil {
		return nil, errors.New("config is nil")
	}
	listenIP, ranges, err := cfg.ResolvedListenAddrPortRanges()
	if err != nil {
		return nil, err
	}
	primary := ranges[0].Start
	h := strings.TrimSpace(host)
	if h == "" {
		if listenIP.IsValid() && !listenIP.IsUnspecified() {
			h = listenIP.String()
		} else if cfg.LocalIP != "" {
			if lip, perr := netip.ParseAddr(cfg.LocalIP); perr == nil {
				h = lip.Unmap().String()
			}
		}
	}
	if h == "" {
		return nil, errors.New("public server host is required (pass --host)")
	}
	sni := config.DefaultTLSSNI
	if len(cfg.TLS.ServerNames) > 0 && strings.TrimSpace(cfg.TLS.ServerNames[0]) != "" {
		sni = strings.TrimSpace(cfg.TLS.ServerNames[0])
	} else if cfg.TLS.SNI != "" {
		sni = cfg.TLS.SNI
	}
	tlsEnabled := cfg.TLS.Enabled
	ds, ps := cfg.KCP.DataShards, cfg.KCP.ParityShards
	ep := &Endpoint{
		Name:                 strings.TrimSpace(name),
		PSK:                  cfg.PSK,
		Host:                 h,
		Port:                 primary,
		ServerPorts:          config.FormatPortRanges(ranges, primary),
		Cipher:               cfg.Cipher,
		TLSEnabled:           &tlsEnabled,
		SNI:                  sni,
		ALPN:                 append([]string(nil), cfg.TLS.ALPN...),
		Fingerprint:          cfg.TLS.Fingerprint,
		KCPMode:              cfg.KCP.Mode,
		MTU:                  cfg.KCP.MTU,
		DataShards:           &ds,
		ParityShards:         &ps,
		AutoFEC:              cfg.KCP.AutoFEC,
		BandwidthMbps:        cfg.KCP.BandwidthMbps,
		MaxBandwidthMbps:     cfg.KCP.MaxBandwidthMbps,
		MaxDownBandwidthMbps: cfg.KCP.MaxDownBandwidthMbps,
		MaxUpBandwidthMbps:   cfg.KCP.MaxUpBandwidthMbps,
		AutoTune:             cfg.KCP.AutoTune,
		Obfuscate:            cfg.UDP.Obfuscate,
		XHTTPPath:            cfg.XHTTP.Path,
	}
	if cfg.Datagram.Enabled != nil && !*cfg.Datagram.Enabled {
		f := false
		ep.Datagram = &f
	}
	return ep, nil
}

// FromClientConfig converts all configured client endpoints into shareable kot:// URIs.
func FromClientConfig(cfg *config.Config) ([]*Endpoint, error) {
	if cfg == nil {
		return nil, errors.New("config is nil")
	}
	eps := cfg.ResolvedEndpoints()
	out := make([]*Endpoint, 0, len(eps))
	for _, epCfg := range eps {
		host, port, _, err := config.ParseServerAddr(epCfg.ServerAddr)
		if err != nil {
			return nil, fmt.Errorf("endpoint %q: %w", epCfg.Name, err)
		}
		ranges, err := epCfg.ResolvedServerPortRanges(port)
		if err != nil {
			return nil, fmt.Errorf("endpoint %q: %w", epCfg.Name, err)
		}
		tlsEnabled := epCfg.TLS.Enabled
		ds, ps := epCfg.KCP.DataShards, epCfg.KCP.ParityShards
		sc := int(epCfg.StripeConns)
		ep := &Endpoint{
			Name:                 epCfg.Name,
			PSK:                  epCfg.PSK,
			Host:                 host,
			Port:                 port,
			ServerPorts:          config.FormatPortRanges(ranges, port),
			Cipher:               epCfg.Cipher,
			TLSEnabled:           &tlsEnabled,
			SNI:                  epCfg.TLS.SNI,
			ALPN:                 append([]string(nil), epCfg.TLS.ALPN...),
			Fingerprint:          epCfg.TLS.Fingerprint,
			KCPMode:              epCfg.KCP.Mode,
			MTU:                  epCfg.KCP.MTU,
			DataShards:           &ds,
			ParityShards:         &ps,
			AutoFEC:              epCfg.KCP.AutoFEC,
			BandwidthMbps:        epCfg.KCP.BandwidthMbps,
			MaxBandwidthMbps:     epCfg.KCP.MaxBandwidthMbps,
			MaxDownBandwidthMbps: epCfg.KCP.MaxDownBandwidthMbps,
			MaxUpBandwidthMbps:   epCfg.KCP.MaxUpBandwidthMbps,
			AutoTune:             epCfg.KCP.AutoTune,
			StripeConns:          &sc,
			Transport:            epCfg.Transport,
			Obfuscate:            epCfg.UDP.Obfuscate,
			XHTTPPath:            epCfg.XHTTP.Path,
		}
		if epCfg.Datagram.Enabled != nil && !*epCfg.Datagram.Enabled {
			f := false
			ep.Datagram = &f
		}
		if epCfg.PortHop.Enabled != nil && !*epCfg.PortHop.Enabled {
			ep.PortHop = "off"
		}
		out = append(out, ep)
	}
	return out, nil
}
