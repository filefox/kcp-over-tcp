package config

import (
	"fmt"
	"runtime"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	DefaultCipher             = "auto"
	DefaultKCPMode            = "brutal"
	DefaultKCPMTU             = 1350
	DefaultDataShards         = 10
	DefaultParityShards       = 3
	MinKCPMTU                 = 256
	MaxPlaintextMTU           = 1435
	MaxPlaintextMTUV6         = 1415
	TLSExtraOverhead          = 4 // TLS 1.3 Record (5B) vs native FrameType (1B)
	FECHeaderOverhead         = 8
	DefaultTLSSNI             = "www.microsoft.com"
	DefaultTLSFingerprint     = "chrome"
	DefaultSndWnd             = 2048
	DefaultRcvWnd             = 2048
	DefaultBrutalMaxLoss      = 0.50
	DefaultBrutalBurstKB      = 48
	DefaultConnNum            = 1
	DefaultKeepaliveInterval  = 20 * time.Second
	DefaultSessionTimeout     = 90 * time.Second
	DefaultPendingLimit       = 4096
	DefaultPendingTimeout     = 5 * time.Second
	DefaultDNSRefreshInterval = 60 * time.Second
	DefaultShareQueueNum      = uint16(4430)
	DefaultSOCKS5Listen       = "127.0.0.1:1080"
	DefaultServerPort         = uint16(443)
	MaxListenPorts            = 48
	DefaultTransport          = "auto"
	DefaultPortHopMin         = 20 * time.Second
	DefaultPortHopMax         = 45 * time.Second
	DefaultPortHopMaxBytesMB  = 128
	DefaultDatagramFEC        = "auto"
	DefaultDatagramNATTimeout = 120 * time.Second
	DefaultUDPMaxBindPorts    = 64
	DefaultXHTTPPath          = "/api/v2/stream"

	DefaultTUNAddress        = "198.18.0.1/30"
	DefaultTUNMTU            = 1500
	DefaultTUNFWMark         = uint32(0x16a8)
	DefaultTUNRouteTable     = 2022
	DefaultTProxyListen      = "0.0.0.0:12345"
	DefaultTProxyMark        = uint32(0x1)
	DefaultTProxyBypassMark  = uint32(0x16a8)
	DefaultTProxyRouteTable  = 100
	DefaultFakeIPRange       = "198.18.0.0/15"
	DefaultFakeIPRange6      = "fc00::/18"
	DefaultDNSCacheSize      = 4096
	DefaultRoutingMode       = "rule"
	DefaultRoutingBalancer   = "auto"
)

// StripeConnsSetting accepts either "auto"/"" (0, automatic loss-adaptive
// striping across 1..3 pipes) or an explicit integer pipe count (0..8).
type StripeConnsSetting int

func (s *StripeConnsSetting) UnmarshalYAML(value *yaml.Node) error {
	if value == nil {
		*s = 0
		return nil
	}
	if value.Kind == yaml.ScalarNode && value.Tag == "!!null" {
		*s = 0
		return nil
	}
	if value.Kind == yaml.ScalarNode && value.Tag == "!!str" {
		txt := strings.TrimSpace(strings.ToLower(value.Value))
		if txt == "" || txt == "auto" {
			*s = 0
			return nil
		}
		n, err := strconv.Atoi(txt)
		if err != nil {
			return fmt.Errorf("invalid stripe_conns %q: must be \"auto\" or an integer in [0, 8]", value.Value)
		}
		*s = StripeConnsSetting(n)
		return nil
	}
	var n int
	if err := value.Decode(&n); err != nil {
		return fmt.Errorf("invalid stripe_conns %q: must be \"auto\" or an integer in [0, 8]", value.Value)
	}
	*s = StripeConnsSetting(n)
	return nil
}

func (s StripeConnsSetting) MarshalYAML() (any, error) {
	if s == 0 {
		return "auto", nil
	}
	return int(s), nil
}

type Config struct {
	Name               string              `yaml:"name"`
	Group              string              `yaml:"group,omitempty"`
	Mode               string              `yaml:"mode"`
	PSK                string              `yaml:"psk"`
	Cipher             string              `yaml:"cipher"`
	Interface          string              `yaml:"interface"`
	OutboundInterface  string              `yaml:"outbound_interface,omitempty"`
	LocalIP            string              `yaml:"local_ip"`
	GatewayMAC         string              `yaml:"gateway_mac"`
	ServerAddr         string              `yaml:"server_addr"`
	ServerPorts        []string            `yaml:"server_ports,omitempty"`
	ListenAddr         string              `yaml:"listen_addr"`
	ListenPorts        []string            `yaml:"listen_ports,omitempty"`
	SharePort          *bool               `yaml:"share_port,omitempty"`
	ShareQueueNum      uint16              `yaml:"share_queue_num,omitempty"`
	VerifyChecksum     *bool               `yaml:"verify_checksum"`
	KeepaliveInterval  time.Duration       `yaml:"keepalive_interval"`
	SessionTimeout     time.Duration       `yaml:"session_timeout"`
	PendingLimit       int                 `yaml:"pending_limit"`
	PendingTimeout     time.Duration       `yaml:"pending_timeout"`
	DNSRefreshInterval time.Duration       `yaml:"dns_refresh_interval,omitempty"`
	ConnNum            int                  `yaml:"conn_num"`
	StripeConns        StripeConnsSetting   `yaml:"stripe_conns,omitempty"`
	Transport          string               `yaml:"transport,omitempty"`
	Transports         []string             `yaml:"transports,omitempty"`
	PortHop            PortHopConfig        `yaml:"port_hop,omitempty"`
	Datagram           DatagramConfig       `yaml:"datagram,omitempty"`
	DropWindow         DropWindowConfig     `yaml:"drop_window,omitempty"`
	UDP                UDPTransportConfig   `yaml:"udp,omitempty"`
	XHTTP              XHTTPTransportConfig `yaml:"xhttp,omitempty"`
	TLS                TLSConfig            `yaml:"tls"`
	KCP                KCPConfig            `yaml:"kcp"`
	SOCKS5             SOCKS5Config         `yaml:"socks5"`
	HTTP               HTTPConfig           `yaml:"http"`
	VLESS              VLESSConfig          `yaml:"vless"`
	Forward            ForwardConfig        `yaml:"forward"`
	Mixed              MixedConfig          `yaml:"mixed,omitempty"`
	SysProxy           SysProxyConfig       `yaml:"sysproxy,omitempty"`
	TUN                TUNConfig            `yaml:"tun,omitempty"`
	TProxy             TProxyConfig         `yaml:"tproxy,omitempty"`
	DNS                DNSConfig            `yaml:"dns,omitempty"`
	Routing            RoutingConfig        `yaml:"routing,omitempty"`
	ClashProvider      ClashProviderConfig  `yaml:"clash_provider"`
	Endpoints          []EndpointConfig     `yaml:"endpoints"`

	tlsHasEnabled bool
	kcpHasShards  bool
}

// PortHopConfig controls smooth client port hopping across configured server_ports ranges.
type PortHopConfig struct {
	Enabled     *bool         `yaml:"enabled,omitempty"`
	MinInterval time.Duration `yaml:"min_interval,omitempty"`
	MaxInterval time.Duration `yaml:"max_interval,omitempty"`
	MaxBytesMB  int           `yaml:"max_bytes_mb,omitempty"`
}

// EnabledOrDefault returns true unless explicitly set to false.
func (p PortHopConfig) EnabledOrDefault() bool {
	return p.Enabled == nil || *p.Enabled
}

// EffectiveEnabled reports whether automatic port hopping should run for a pool
// of totalPorts ports. When unset, auto-hopping only activates for larger port
// ranges (>= 4 ports) so 2-port [443, 40443] ECMP hunting does not churn.
func (p PortHopConfig) EffectiveEnabled(totalPorts int) bool {
	if p.Enabled != nil {
		return *p.Enabled
	}
	return totalPorts >= 4
}

// DatagramConfig controls the native zero-HoL UDP datagram channel.
type DatagramConfig struct {
	Enabled    *bool         `yaml:"enabled,omitempty"`
	FEC        string        `yaml:"fec,omitempty"` // "auto" (default), "on", or "off"
	NATTimeout time.Duration `yaml:"nat_timeout,omitempty"`
}

// EnabledOrDefault returns true unless explicitly set to false.
func (d DatagramConfig) EnabledOrDefault() bool {
	return d.Enabled == nil || *d.Enabled
}

// DropWindowConfig controls runtime packet-size drop-window and split-route shaping.
type DropWindowConfig struct {
	Enabled *bool `yaml:"enabled,omitempty"`
}

// EnabledOrDefault returns true unless explicitly set to false.
func (d DropWindowConfig) EnabledOrDefault() bool {
	return d.Enabled == nil || *d.Enabled
}

// UDPTransportConfig configures the zero-privilege Tier-2 UDP/HTTP3-Masquerade transport.
type UDPTransportConfig struct {
	Obfuscate      string `yaml:"obfuscate,omitempty"`       // optional XOR keystream seed; "auto" derives from PSK
	MasqueradeAddr string `yaml:"masquerade_addr,omitempty"` // optional upstream UDP/H3 target for unauthenticated packets
	MaxBindPorts   int    `yaml:"max_bind_ports,omitempty"`  // max deterministic UDP sockets bound across port ranges
}

// XHTTPCloudflareDomain represents a single Cloudflare wildcard Worker domain
// inside xhttp.cf_dynamic.domains for multi-account daily quota failover.
// It unmarshals from either a bare domain string (inheriting parent auth fields)
// or a mapping with per-domain overrides.
type XHTTPCloudflareDomain struct {
	Domain       string   `yaml:"domain"`
	AuthToken    string   `yaml:"auth_token,omitempty"`
	AuthHeader   string   `yaml:"auth_header,omitempty"`
	HostFormat   string   `yaml:"host_format,omitempty"`
	OriginPort   uint16   `yaml:"origin_port,omitempty"`
	PreferredIPs []string `yaml:"preferred_ips,omitempty"`
	AutoSelectIP *bool    `yaml:"auto_select_ip,omitempty"`
}

func (d *XHTTPCloudflareDomain) UnmarshalYAML(value *yaml.Node) error {
	if value == nil {
		return nil
	}
	if value.Kind == yaml.ScalarNode && value.Tag == "!!str" {
		d.Domain = value.Value
		return nil
	}
	type rawDomain XHTTPCloudflareDomain
	var raw rawDomain
	if err := value.Decode(&raw); err != nil {
		return err
	}
	*d = XHTTPCloudflareDomain(raw)
	return nil
}

// XHTTPCloudflareConfig configures Cloudflare wildcard Worker dynamic origin
// routing for Tier-3 XHTTP. When enabled, kot encodes the target IPv4 server
// address into an opaque subdomain label under Domain (masked 8-hex by default,
// or dashed a-b-c-d when host_format is "dashed"), signs each request with a
// compact base64url time-windowed HMAC-SHA256 header using AuthToken, and dials
// through Cloudflare's edge instead of hitting the origin IP directly.
// Multiple wildcard domains across different Cloudflare accounts can be listed
// in Domains to fail over automatically when a Worker hits its daily quota (429).
type XHTTPCloudflareConfig struct {
	Enabled      *bool                   `yaml:"enabled,omitempty"`
	Domain       string                  `yaml:"domain,omitempty"`
	AuthToken    string                  `yaml:"auth_token,omitempty"`
	AuthHeader   string                  `yaml:"auth_header,omitempty"`    // optional custom auth header name (default "X-Client-Signature")
	HostFormat   string                  `yaml:"host_format,omitempty"`    // "masked" (default, opaque 8/12-hex) or "dashed" (a-b-c-d[-port])
	OriginPort   uint16                  `yaml:"origin_port,omitempty"`    // optional origin port (1..65535) encoded into subdomain; 0 lets Worker default
	PreferredIPs []string                `yaml:"preferred_ips,omitempty"`  // optional Cloudflare edge IPs/domains (optional :port)
	AutoSelectIP *bool                   `yaml:"auto_select_ip,omitempty"` // default true: race TCP+TLS handshake across preferred_ips and cache fastest
	Domains      []XHTTPCloudflareDomain `yaml:"domains,omitempty"`        // optional multi-domain pool for automatic daily-quota failover
}

// AutoSelectIPEnabled reports whether automatic fastest-edge selection is enabled.
func (x XHTTPCloudflareConfig) AutoSelectIPEnabled() bool {
	return x.AutoSelectIP == nil || *x.AutoSelectIP
}

// ResolvedDomains returns the normalized, deduplicated pool of Cloudflare
// wildcard domains, inheriting unset per-domain fields from parent defaults.
func (x XHTTPCloudflareConfig) ResolvedDomains() []XHTTPCloudflareDomain {
	rawList := make([]XHTTPCloudflareDomain, 0, len(x.Domains)+1)
	if d := NormalizeWildcardDomain(x.Domain); d != "" {
		rawList = append(rawList, XHTTPCloudflareDomain{
			Domain:       d,
			AuthToken:    strings.TrimSpace(x.AuthToken),
			AuthHeader:   strings.TrimSpace(x.AuthHeader),
			HostFormat:   strings.ToLower(strings.TrimSpace(x.HostFormat)),
			OriginPort:   x.OriginPort,
			PreferredIPs: append([]string(nil), x.PreferredIPs...),
			AutoSelectIP: x.AutoSelectIP,
		})
	}
	for _, entry := range x.Domains {
		d := NormalizeWildcardDomain(entry.Domain)
		if d == "" {
			continue
		}
		tok := strings.TrimSpace(entry.AuthToken)
		if tok == "" {
			tok = strings.TrimSpace(x.AuthToken)
		}
		hdr := strings.TrimSpace(entry.AuthHeader)
		if hdr == "" {
			hdr = strings.TrimSpace(x.AuthHeader)
		}
		fmtMode := strings.ToLower(strings.TrimSpace(entry.HostFormat))
		if fmtMode == "" {
			fmtMode = strings.ToLower(strings.TrimSpace(x.HostFormat))
		}
		origPort := entry.OriginPort
		if origPort == 0 {
			origPort = x.OriginPort
		}
		prefs := normalizePreferredIPList(entry.PreferredIPs)
		if len(prefs) == 0 && len(x.PreferredIPs) > 0 {
			prefs = normalizePreferredIPList(x.PreferredIPs)
		}
		autoSel := entry.AutoSelectIP
		if autoSel == nil {
			autoSel = x.AutoSelectIP
		}
		rawList = append(rawList, XHTTPCloudflareDomain{
			Domain:       d,
			AuthToken:    tok,
			AuthHeader:   hdr,
			HostFormat:   fmtMode,
			OriginPort:   origPort,
			PreferredIPs: prefs,
			AutoSelectIP: autoSel,
		})
	}
	if len(rawList) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(rawList))
	out := make([]XHTTPCloudflareDomain, 0, len(rawList))
	for _, item := range rawList {
		if _, dup := seen[item.Domain]; dup {
			continue
		}
		seen[item.Domain] = struct{}{}
		out = append(out, item)
	}
	return out
}

// IsEnabled reports whether Cloudflare wildcard dynamic origin routing is turned on.
func (x XHTTPCloudflareConfig) IsEnabled() bool {
	return x.Enabled != nil && *x.Enabled
}

// NormalizeWildcardDomain lowercases a wildcard base domain and strips optional
// whitespace, leading "*.", and leading/trailing dots.
func NormalizeWildcardDomain(domain string) string {
	d := strings.ToLower(strings.TrimSpace(domain))
	for strings.HasPrefix(d, "*.") {
		d = d[2:]
	}
	return strings.Trim(d, ".")
}

// XHTTPTransportConfig configures the zero-privilege Tier-3 split-stream HTTP/HTTPS transport.
type XHTTPTransportConfig struct {
	Listen             string                `yaml:"listen,omitempty"`
	Path               string                `yaml:"path,omitempty"`
	Host               string                `yaml:"host,omitempty"`
	Proxy              string                `yaml:"proxy,omitempty"`
	InsecureSkipVerify *bool                 `yaml:"insecure_skip_verify,omitempty"`
	PlainHTTP          bool                  `yaml:"plain_http,omitempty"`
	CFDynamic          XHTTPCloudflareConfig `yaml:"cf_dynamic,omitempty"`
}

// SkipVerifyEnabled defaults to true so ephemeral self-signed certs work seamlessly
// because server identity is authenticated by the inner X25519+PSK handshake.
func (x XHTTPTransportConfig) SkipVerifyEnabled() bool {
	return x.InsecureSkipVerify == nil || *x.InsecureSkipVerify
}

type TLSConfig struct {
	Enabled      bool     `yaml:"enabled"`
	SNI          string   `yaml:"sni"`
	ServerNames  []string `yaml:"server_names"`
	ALPN         []string `yaml:"alpn"`
	Fingerprint  string   `yaml:"fingerprint"`
	FallbackAddr string   `yaml:"fallback_addr,omitempty"`
}

type KCPConfig struct {
	Mode                 string  `yaml:"mode"`
	MTU                  int     `yaml:"mtu"`
	SndWnd               int     `yaml:"sndwnd"`
	RcvWnd               int     `yaml:"rcvwnd"`
	DataShards           int     `yaml:"data_shards"`
	ParityShards         int     `yaml:"parity_shards"`
	AutoFEC              *bool   `yaml:"auto_fec,omitempty"`        // default true when FEC enabled: adaptively scale 0% <-> 10/3 <-> 20/8 <-> 20/12
	FECMemoryPath        string  `yaml:"fec_memory_path,omitempty"` // optional client FEC memory JSON path ("none" disables persistence)
	AutoTune             *bool   `yaml:"auto_tune,omitempty"`       // default true in brutal mode: hybrid BBR/Brutal auto-tuning for clean & lossy links
	Interval             int     `yaml:"interval,omitempty"`
	Resend               *int    `yaml:"resend,omitempty"`
	NoDelay              *int    `yaml:"nodelay,omitempty"`
	NC                   *int    `yaml:"nc,omitempty"`
	ACKNoDelay           *bool   `yaml:"ack_nodelay,omitempty"`
	BandwidthMbps        int     `yaml:"bandwidth_mbps,omitempty"`
	MaxBandwidthMbps     int     `yaml:"max_bandwidth_mbps,omitempty"`
	MaxDownBandwidthMbps int     `yaml:"max_down_bandwidth_mbps,omitempty"`
	MaxUpBandwidthMbps   int     `yaml:"max_up_bandwidth_mbps,omitempty"`
	BrutalMaxLoss        float64 `yaml:"brutal_max_loss,omitempty"`
	BrutalBurstKB        int     `yaml:"brutal_burst_kb,omitempty"`
}

type SOCKS5Config struct {
	Listen   string `yaml:"listen"`
	Username string `yaml:"username"`
	Password string `yaml:"password"`
}

type HTTPConfig struct {
	Listen   string `yaml:"listen"`
	Username string `yaml:"username"`
	Password string `yaml:"password"`
}

type VLESSConfig struct {
	Listen string `yaml:"listen"`
	UUID   string `yaml:"uuid"`
}

type ForwardConfig struct {
	Listen string `yaml:"listen"`
	Target string `yaml:"target"`
}

type ClashProviderConfig struct {
	Listen     string `yaml:"listen"`
	PublicHost string `yaml:"public_host"`
}

// MixedConfig configures the unified single-port SOCKS5/SOCKS4/HTTP/VLESS inbound.
type MixedConfig struct {
	Listen   string `yaml:"listen,omitempty"`
	Username string `yaml:"username,omitempty"`
	Password string `yaml:"password,omitempty"`
	UUID     string `yaml:"uuid,omitempty"`
}

// SysProxyConfig configures automatic OS system proxy management.
type SysProxyConfig struct {
	Enabled bool     `yaml:"enabled,omitempty"`
	Bypass  []string `yaml:"bypass,omitempty"`
}

// TUNConfig configures the built-in cross-platform TUN virtual NIC with local TCP termination.
type TUNConfig struct {
	Enabled       bool     `yaml:"enabled,omitempty"`
	Name          string   `yaml:"name,omitempty"`
	Address       string   `yaml:"address,omitempty"`
	Address6      string   `yaml:"address6,omitempty"`
	MTU           int      `yaml:"mtu,omitempty"`
	AutoRoute     *bool    `yaml:"auto_route,omitempty"`
	FWMark        uint32   `yaml:"fwmark,omitempty"`
	RouteTable    int      `yaml:"route_table,omitempty"`
	HijackDNS     *bool    `yaml:"hijack_dns,omitempty"`
	StrictRoute   bool     `yaml:"strict_route,omitempty"`
	ExcludedCIDRs []string `yaml:"excluded_cidrs,omitempty"`
}

func (t TUNConfig) AutoRouteEnabled() bool { return t.AutoRoute == nil || *t.AutoRoute }
func (t TUNConfig) HijackDNSEnabled() bool { return t.HijackDNS == nil || *t.HijackDNS }

func DefaultTUNName() string {
	switch runtime.GOOS {
	case "darwin":
		return "utun"
	case "windows":
		return "kot"
	default:
		return "kot0"
	}
}

// TProxyConfig configures Linux transparent proxy capture (IP_TRANSPARENT + isolated nftables table).
type TProxyConfig struct {
	Enabled       bool     `yaml:"enabled,omitempty"`
	Listen        string   `yaml:"listen,omitempty"`
	Listen6       string   `yaml:"listen6,omitempty"`
	AutoRules     *bool    `yaml:"auto_rules,omitempty"`
	LanOnly       bool     `yaml:"lan_only,omitempty"`
	TProxyMark    uint32   `yaml:"tproxy_mark,omitempty"`
	BypassMark    uint32   `yaml:"bypass_mark,omitempty"`
	RouteTable    int      `yaml:"route_table,omitempty"`
	ExcludedCIDRs []string `yaml:"excluded_cidrs,omitempty"`
}

func (t TProxyConfig) AutoRulesEnabled() bool { return t.AutoRules == nil || *t.AutoRules }

// DNSConfig configures the built-in anti-pollution split DNS and FakeIP engine.
type DNSConfig struct {
	Enabled      *bool    `yaml:"enabled,omitempty"`
	Listen       string   `yaml:"listen,omitempty"`
	Direct       []string `yaml:"direct,omitempty"`
	Proxy        []string `yaml:"proxy,omitempty"`
	FakeIP       *bool    `yaml:"fake_ip,omitempty"`
	FakeIPRange  string   `yaml:"fake_ip_range,omitempty"`
	FakeIPRange6 string   `yaml:"fake_ip_range6,omitempty"`
	CacheSize    int      `yaml:"cache_size,omitempty"`
}

func (d DNSConfig) IsEnabled(tunEnabled bool) bool {
	if d.Enabled != nil {
		return *d.Enabled
	}
	return tunEnabled || d.Listen != ""
}

func (d DNSConfig) FakeIPEnabled(tunEnabled bool) bool {
	if d.FakeIP != nil {
		return *d.FakeIP
	}
	return tunEnabled
}

// RuleSetConfig binds an external binary .srs or text rule-set file to a routing action.
type RuleSetConfig struct {
	Tag    string `yaml:"tag,omitempty"`
	Path   string `yaml:"path"`
	Action string `yaml:"action"` // DIRECT, PROXY, PROXY:<name>, or BLOCK
}

// RoutingConfig configures protocol sniffing, rule evaluation, and channel-aware load balancing.
type RoutingConfig struct {
	Mode          string          `yaml:"mode,omitempty"` // rule (default), global, direct
	Sniff         *bool           `yaml:"sniff,omitempty"`
	Balancer      string          `yaml:"balancer,omitempty"` // auto (default), fallback, round-robin
	BuiltinRules  *bool           `yaml:"builtin_rules,omitempty"`
	DirectDomains []string        `yaml:"direct_domains,omitempty"`
	ProxyDomains  []string        `yaml:"proxy_domains,omitempty"`
	BlockDomains  []string        `yaml:"block_domains,omitempty"`
	DirectCIDRs   []string        `yaml:"direct_cidrs,omitempty"`
	ProxyCIDRs    []string        `yaml:"proxy_cidrs,omitempty"`
	BlockCIDRs    []string        `yaml:"block_cidrs,omitempty"`
	RuleSets      []RuleSetConfig `yaml:"rule_sets,omitempty"`
	Rules         []string        `yaml:"rules,omitempty"`
}

func (r RoutingConfig) SniffEnabled() bool        { return r.Sniff == nil || *r.Sniff }
func (r RoutingConfig) BuiltinRulesEnabled() bool { return r.BuiltinRules == nil || *r.BuiltinRules }

// HasAutonomousInbound reports whether any top-level autonomous inbound (mixed, TUN, or TProxy) is enabled.
func (c *Config) HasAutonomousInbound() bool {
	return strings.TrimSpace(c.Mixed.Listen) != "" || c.TUN.Enabled || c.TProxy.Enabled
}

type EndpointConfig struct {
	Name        string              `yaml:"name"`
	Group       string              `yaml:"group,omitempty"`
	ServerAddr  string              `yaml:"server_addr"`
	ServerPorts []string            `yaml:"server_ports,omitempty"`
	PSK         string              `yaml:"psk"`
	Cipher      string              `yaml:"cipher"`
	ConnNum     int                   `yaml:"conn_num"`
	StripeConns *StripeConnsSetting   `yaml:"stripe_conns,omitempty"`
	Transport   string                `yaml:"transport,omitempty"`
	PortHop     *PortHopConfig        `yaml:"port_hop,omitempty"`
	Datagram    *DatagramConfig       `yaml:"datagram,omitempty"`
	DropWindow  *DropWindowConfig     `yaml:"drop_window,omitempty"`
	UDP         *UDPTransportConfig   `yaml:"udp,omitempty"`
	XHTTP       *XHTTPTransportConfig `yaml:"xhttp,omitempty"`
	TLS         *TLSConfig            `yaml:"tls"`
	KCP         *KCPConfig          `yaml:"kcp"`
	SOCKS5      *SOCKS5Config       `yaml:"socks5"`
	HTTP        *HTTPConfig         `yaml:"http"`
	VLESS       *VLESSConfig        `yaml:"vless"`
	Forward     *ForwardConfig      `yaml:"forward"`

	tlsHasEnabled bool
	kcpHasShards  bool
}

func minPositiveInt(a, b int) int {
	if a <= 0 {
		return b
	}
	if b <= 0 {
		return a
	}
	if a < b {
		return a
	}
	return b
}

// EffectiveMaxDownBandwidthMbps returns the effective inbound (RX) bandwidth ceiling in Mbps.
func (k KCPConfig) EffectiveMaxDownBandwidthMbps() int {
	return minPositiveInt(k.MaxBandwidthMbps, k.MaxDownBandwidthMbps)
}

// EffectiveMaxUpBandwidthMbps returns the effective outbound (TX) bandwidth ceiling in Mbps.
func (k KCPConfig) EffectiveMaxUpBandwidthMbps() int {
	return minPositiveInt(k.MaxBandwidthMbps, k.MaxUpBandwidthMbps)
}

// AutoFECEnabled returns true when FEC is configured and adaptive parity pruning
// is enabled (default true unless explicitly set to false).
func (k KCPConfig) AutoFECEnabled() bool {
	return k.DataShards > 0 && k.ParityShards > 0 && (k.AutoFEC == nil || *k.AutoFEC)
}

// DefaultBaseFECPct returns the configured base FEC overhead percentage (e.g. 30 for 10/3).
func (k KCPConfig) DefaultBaseFECPct() int {
	if k.DataShards <= 0 || k.ParityShards <= 0 {
		return 0
	}
	return (k.ParityShards*100 + k.DataShards - 1) / k.DataShards
}

// AutoTuneEnabled returns true when KCP mode is brutal and automatic regime
// tuning (probing, anti-policer knee lock, dynamic BDP window & RTO margin) is enabled.
func (k KCPConfig) AutoTuneEnabled() bool {
	return k.Mode == "brutal" && (k.AutoTune == nil || *k.AutoTune)
}

func defaultBrutalWnd(k KCPConfig) int {
	if k.BandwidthMbps >= 600 || (k.BandwidthMbps == 0 && k.AutoTuneEnabled()) {
		return 8192
	}
	return 4096
}

func (c *Config) AutoStripeEnabled() bool {
	return c.StripeConns == 0
}

func (c *Config) VerifyChecksumEnabled() bool {
	if c.VerifyChecksum == nil {
		return true
	}
	return *c.VerifyChecksum
}

// SharePortEnabled returns true when kernel-native port sharing (share_port) is enabled.
// Defaults to true for better stealth and native coexistence with existing TCP services
// (e.g. Caddy/Nginx on :443); set share_port: false to use legacy standalone RST suppression.
func (c *Config) SharePortEnabled() bool {
	return c.SharePort == nil || *c.SharePort
}

// ResolvedTransport returns the normalized client transport mode (defaults to "auto").
func (c *Config) ResolvedTransport() string {
	t := strings.ToLower(strings.TrimSpace(c.Transport))
	if t == "" {
		return "auto"
	}
	return t
}

// ResolvedServerTransports returns the deduplicated list of server transports
// to attempt (defaults to ["auto"] which runs Fake-TCP+UDP on privileged Linux
// or zero-privilege UDP+XHTTP everywhere else).
func (c *Config) ResolvedServerTransports() []string {
	if len(c.Transports) == 0 {
		return []string{"auto"}
	}
	seen := make(map[string]struct{}, len(c.Transports))
	out := make([]string, 0, len(c.Transports))
	for _, raw := range c.Transports {
		t := strings.ToLower(strings.TrimSpace(raw))
		if t == "" {
			continue
		}
		if _, ok := seen[t]; ok {
			continue
		}
		seen[t] = struct{}{}
		out = append(out, t)
	}
	if len(out) == 0 {
		return []string{"auto"}
	}
	return out
}

// ResolvedShareQueueNum returns the configured NFQUEUE number or DefaultShareQueueNum (4430).
func (c *Config) ResolvedShareQueueNum() uint16 {
	if c.ShareQueueNum != 0 {
		return c.ShareQueueNum
	}
	return DefaultShareQueueNum
}

func (c *Config) maxAllowedMTU(isV6 bool) int {
	maxMTU := MaxPlaintextMTU
	if isV6 {
		maxMTU = MaxPlaintextMTUV6
	}
	if c.TLS.Enabled {
		maxMTU -= TLSExtraOverhead
	}
	if c.KCP.DataShards > 0 {
		maxMTU -= FECHeaderOverhead
	}
	return maxMTU
}

type inboundListener struct {
	name string
	addr string
}

func (c *Config) inboundListeners() []inboundListener {
	return []inboundListener{
		{"socks5.listen", c.SOCKS5.Listen},
		{"http.listen", c.HTTP.Listen},
		{"vless.listen", c.VLESS.Listen},
		{"forward.listen", c.Forward.Listen},
	}
}
