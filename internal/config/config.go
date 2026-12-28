package config

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	DefaultCipher            = "auto"
	DefaultKCPMode           = "fast2"
	DefaultKCPMTU            = 1350
	MinKCPMTU                = 256
	MaxPlaintextMTU          = 1435
	MaxPlaintextMTUV6        = 1415
	TLSExtraOverhead         = 4 // TLS 1.3 Record (5B) vs native FrameType (1B)
	FECHeaderOverhead        = 8
	DefaultTLSSNI            = "www.microsoft.com"
	DefaultTLSFingerprint    = "chrome"
	DefaultSndWnd            = 2048
	DefaultRcvWnd            = 2048
	DefaultBrutalMaxLoss     = 0.50
	DefaultBrutalBurstKB     = 48
	DefaultConnNum           = 1
	DefaultKeepaliveInterval  = 20 * time.Second
	DefaultSessionTimeout     = 90 * time.Second
	DefaultPendingLimit       = 4096
	DefaultPendingTimeout     = 5 * time.Second
	DefaultDNSRefreshInterval = 60 * time.Second
	DefaultShareQueueNum      = uint16(4430)
	DefaultSOCKS5Listen       = "127.0.0.1:1080"
	DefaultServerPort         = uint16(443)
	MaxListenPorts            = 48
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
	Name              string              `yaml:"name"`
	Mode              string              `yaml:"mode"`
	PSK               string              `yaml:"psk"`
	Cipher            string              `yaml:"cipher"`
	Interface         string              `yaml:"interface"`
	OutboundInterface string              `yaml:"outbound_interface,omitempty"`
	LocalIP           string              `yaml:"local_ip"`
	GatewayMAC        string              `yaml:"gateway_mac"`
	ServerAddr        string              `yaml:"server_addr"`
	ServerPorts       []string            `yaml:"server_ports,omitempty"`
	ListenAddr        string              `yaml:"listen_addr"`
	ListenPorts       []string            `yaml:"listen_ports,omitempty"`
	SharePort         *bool               `yaml:"share_port,omitempty"`
	ShareQueueNum     uint16              `yaml:"share_queue_num,omitempty"`
	VerifyChecksum     *bool         `yaml:"verify_checksum"`
	KeepaliveInterval  time.Duration `yaml:"keepalive_interval"`
	SessionTimeout     time.Duration `yaml:"session_timeout"`
	PendingLimit       int           `yaml:"pending_limit"`
	PendingTimeout     time.Duration `yaml:"pending_timeout"`
	DNSRefreshInterval time.Duration `yaml:"dns_refresh_interval,omitempty"`
	ConnNum            int           `yaml:"conn_num"`
	StripeConns       StripeConnsSetting  `yaml:"stripe_conns,omitempty"`
	TLS               TLSConfig           `yaml:"tls"`
	KCP               KCPConfig           `yaml:"kcp"`
	SOCKS5            SOCKS5Config        `yaml:"socks5"`
	HTTP              HTTPConfig          `yaml:"http"`
	VLESS             VLESSConfig         `yaml:"vless"`
	Forward           ForwardConfig       `yaml:"forward"`
	ClashProvider     ClashProviderConfig `yaml:"clash_provider"`
	Endpoints         []EndpointConfig    `yaml:"endpoints"`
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
	Mode             string  `yaml:"mode"`
	MTU              int     `yaml:"mtu"`
	SndWnd           int     `yaml:"sndwnd"`
	RcvWnd           int     `yaml:"rcvwnd"`
	DataShards       int     `yaml:"data_shards"`
	ParityShards     int     `yaml:"parity_shards"`
	AutoFEC          *bool   `yaml:"auto_fec,omitempty"`        // default true when FEC enabled: adaptively scale 0% <-> 10/3 <-> 20/8 <-> 20/12
	FECMemoryPath    string  `yaml:"fec_memory_path,omitempty"` // optional client FEC memory JSON path ("none" disables persistence)
	AutoTune         *bool   `yaml:"auto_tune,omitempty"`       // default true in brutal mode: hybrid BBR/Brutal auto-tuning for clean & lossy links
	Interval         int     `yaml:"interval,omitempty"`
	Resend           *int    `yaml:"resend,omitempty"`
	NoDelay          *int    `yaml:"nodelay,omitempty"`
	NC               *int    `yaml:"nc,omitempty"`
	ACKNoDelay       *bool   `yaml:"ack_nodelay,omitempty"`
	BandwidthMbps        int     `yaml:"bandwidth_mbps,omitempty"`
	MaxBandwidthMbps     int     `yaml:"max_bandwidth_mbps,omitempty"`
	MaxDownBandwidthMbps int     `yaml:"max_down_bandwidth_mbps,omitempty"`
	MaxUpBandwidthMbps   int     `yaml:"max_up_bandwidth_mbps,omitempty"`
	BrutalMaxLoss        float64 `yaml:"brutal_max_loss,omitempty"`
	BrutalBurstKB        int     `yaml:"brutal_burst_kb,omitempty"`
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

type EndpointConfig struct {
	Name        string              `yaml:"name"`
	ServerAddr  string              `yaml:"server_addr"`
	ServerPorts []string            `yaml:"server_ports,omitempty"`
	PSK         string              `yaml:"psk"`
	Cipher     string         `yaml:"cipher"`
	ConnNum     int                 `yaml:"conn_num"`
	StripeConns *StripeConnsSetting `yaml:"stripe_conns,omitempty"`
	TLS        *TLSConfig     `yaml:"tls"`
	KCP        *KCPConfig     `yaml:"kcp"`
	SOCKS5     *SOCKS5Config  `yaml:"socks5"`
	HTTP       *HTTPConfig    `yaml:"http"`
	VLESS      *VLESSConfig   `yaml:"vless"`
	Forward    *ForwardConfig `yaml:"forward"`
}

func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %q: %w", path, err)
	}
	return Parse(data)
}

func Parse(data []byte) (*Config, error) {
	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse yaml: %w", err)
	}
	cfg.applyDefaults()
	return &cfg, nil
}

func (c *Config) applyDefaults() {
	c.Cipher = strings.ToLower(strings.TrimSpace(c.Cipher))
	c.OutboundInterface = strings.TrimSpace(c.OutboundInterface)
	if c.Cipher == "" {
		c.Cipher = DefaultCipher
	}
	if c.VerifyChecksum == nil {
		v := true
		c.VerifyChecksum = &v
	}
	if c.KeepaliveInterval == 0 {
		c.KeepaliveInterval = DefaultKeepaliveInterval
	}
	if c.SessionTimeout == 0 {
		c.SessionTimeout = DefaultSessionTimeout
	}
	if c.PendingLimit == 0 {
		c.PendingLimit = DefaultPendingLimit
	}
	if c.PendingTimeout == 0 {
		c.PendingTimeout = DefaultPendingTimeout
	}
	if c.DNSRefreshInterval == 0 {
		c.DNSRefreshInterval = DefaultDNSRefreshInterval
	}
	if c.StripeConns > 1 && c.ConnNum < int(c.StripeConns) {
		c.ConnNum = int(c.StripeConns)
	}
	if c.ConnNum == 0 {
		c.ConnNum = DefaultConnNum
	}
	if c.KCP.Mode == "" {
		c.KCP.Mode = DefaultKCPMode
	}
	// When auto_fec is explicitly enabled without fixed shards, default to 10/3 base
	// (which dynamically scales across 0% <-> 10/3 <-> 20/8 <-> 20/12).
	if c.KCP.DataShards == 0 && c.KCP.ParityShards == 0 && c.KCP.AutoFEC != nil && *c.KCP.AutoFEC {
		c.KCP.DataShards = 10
		c.KCP.ParityShards = 3
	}
	if c.KCP.MTU == 0 {
		c.KCP.MTU = DefaultKCPMTU
	}
	if c.KCP.SndWnd == 0 {
		if c.KCP.Mode == "brutal" {
			c.KCP.SndWnd = defaultBrutalWnd(c.KCP)
		} else {
			c.KCP.SndWnd = DefaultSndWnd
		}
	}
	if c.KCP.RcvWnd == 0 {
		if c.KCP.Mode == "brutal" {
			c.KCP.RcvWnd = defaultBrutalWnd(c.KCP)
		} else {
			c.KCP.RcvWnd = DefaultRcvWnd
		}
	}
	if c.KCP.BrutalMaxLoss == 0 {
		c.KCP.BrutalMaxLoss = DefaultBrutalMaxLoss
	}
	if c.KCP.BrutalBurstKB == 0 {
		c.KCP.BrutalBurstKB = DefaultBrutalBurstKB
	}
	// Only default SOCKS5 listen in single-endpoint mode when no other inbound is specified.
	if len(c.Endpoints) == 0 && c.SOCKS5.Listen == "" && c.HTTP.Listen == "" && c.VLESS.Listen == "" && c.Forward.Listen == "" {
		c.SOCKS5.Listen = DefaultSOCKS5Listen
	}
	if c.TLS.SNI == "" {
		c.TLS.SNI = DefaultTLSSNI
	}
	if c.TLS.Fingerprint == "" {
		c.TLS.Fingerprint = DefaultTLSFingerprint
	}
	if len(c.TLS.ALPN) == 0 {
		c.TLS.ALPN = []string{"h2", "http/1.1"}
	}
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

// ResolvedEndpoints expands multi-endpoint client configurations into fully
// populated per-endpoint Config instances inheriting top-level defaults.
// For single-endpoint configs, it returns a slice containing a copy of c.
func (c *Config) ResolvedEndpoints() []*Config {
	if len(c.Endpoints) == 0 {
		cp := *c
		if cp.Name == "" {
			cp.Name = "kcp-over-tcp"
		}
		return []*Config{&cp}
	}

	out := make([]*Config, 0, len(c.Endpoints))
	for i, ep := range c.Endpoints {
		ec := *c
		ec.Endpoints = nil
		ec.SOCKS5 = SOCKS5Config{}
		ec.HTTP = HTTPConfig{}
		ec.VLESS = VLESSConfig{}
		ec.Forward = ForwardConfig{}
		ec.Name = ep.Name
		if ec.Name == "" {
			ec.Name = fmt.Sprintf("endpoint-%d", i+1)
		}
		ec.ServerAddr = ep.ServerAddr
		if len(ep.ServerPorts) > 0 {
			ec.ServerPorts = append([]string(nil), ep.ServerPorts...)
		} else if len(c.ServerPorts) > 0 {
			ec.ServerPorts = append([]string(nil), c.ServerPorts...)
		}
		if ep.PSK != "" {
			ec.PSK = ep.PSK
		}
		if ep.Cipher != "" {
			ec.Cipher = strings.ToLower(strings.TrimSpace(ep.Cipher))
		}
		if ep.ConnNum > 0 {
			ec.ConnNum = ep.ConnNum
		}
		if ep.StripeConns != nil {
			ec.StripeConns = *ep.StripeConns
			if ec.StripeConns > 1 && ec.ConnNum < int(ec.StripeConns) {
				ec.ConnNum = int(ec.StripeConns)
			}
		}
		if ep.TLS != nil {
			t := *ep.TLS
			if t.SNI == "" {
				t.SNI = c.TLS.SNI
			}
			if t.Fingerprint == "" {
				t.Fingerprint = c.TLS.Fingerprint
			}
			if len(t.ALPN) == 0 {
				t.ALPN = append([]string(nil), c.TLS.ALPN...)
			}
			ec.TLS = t
		}
		if ep.KCP != nil {
			k := *ep.KCP
			overrodeRateOrMode := k.BandwidthMbps != 0 || k.Mode != "" || k.AutoTune != nil
			if k.Mode == "" {
				k.Mode = c.KCP.Mode
			}
			if k.MTU == 0 {
				k.MTU = c.KCP.MTU
			}
			if k.AutoTune == nil {
				k.AutoTune = c.KCP.AutoTune
			}
			// Top-level max_*_bandwidth_mbps acts as a local environment ceiling clamping per-endpoint caps via min(global, endpoint).
			k.MaxBandwidthMbps = minPositiveInt(c.KCP.MaxBandwidthMbps, k.MaxBandwidthMbps)
			k.MaxDownBandwidthMbps = minPositiveInt(c.KCP.MaxDownBandwidthMbps, k.MaxDownBandwidthMbps)
			k.MaxUpBandwidthMbps = minPositiveInt(c.KCP.MaxUpBandwidthMbps, k.MaxUpBandwidthMbps)
			if k.BandwidthMbps == 0 {
				k.BandwidthMbps = c.KCP.BandwidthMbps
			}
			if k.SndWnd == 0 {
				if overrodeRateOrMode {
					if k.Mode == "brutal" {
						k.SndWnd = defaultBrutalWnd(k)
					} else {
						k.SndWnd = DefaultSndWnd
					}
				} else {
					k.SndWnd = c.KCP.SndWnd
				}
			}
			if k.RcvWnd == 0 {
				if overrodeRateOrMode {
					if k.Mode == "brutal" {
						k.RcvWnd = defaultBrutalWnd(k)
					} else {
						k.RcvWnd = DefaultRcvWnd
					}
				} else {
					k.RcvWnd = c.KCP.RcvWnd
				}
			}
			if k.Interval == 0 {
				k.Interval = c.KCP.Interval
			}
			if k.Resend == nil {
				k.Resend = c.KCP.Resend
			}
			if k.NoDelay == nil {
				k.NoDelay = c.KCP.NoDelay
			}
			if k.NC == nil {
				k.NC = c.KCP.NC
			}
			if k.AutoFEC == nil {
				k.AutoFEC = c.KCP.AutoFEC
			}
			if k.FECMemoryPath == "" {
				k.FECMemoryPath = c.KCP.FECMemoryPath
			}
			if k.DataShards == 0 && k.ParityShards == 0 && k.AutoFEC != nil && *k.AutoFEC {
				k.DataShards = 10
				k.ParityShards = 3
			}
			if k.ACKNoDelay == nil {
				k.ACKNoDelay = c.KCP.ACKNoDelay
			}
			if k.BrutalMaxLoss == 0 {
				k.BrutalMaxLoss = c.KCP.BrutalMaxLoss
			}
			if k.BrutalBurstKB == 0 {
				k.BrutalBurstKB = c.KCP.BrutalBurstKB
			}
			ec.KCP = k
		}
		if ep.SOCKS5 != nil {
			ec.SOCKS5 = *ep.SOCKS5
		}
		if ep.HTTP != nil {
			h := *ep.HTTP
			if h.Username == "" && h.Password == "" && c.HTTP.Username != "" {
				h.Username = c.HTTP.Username
				h.Password = c.HTTP.Password
			}
			ec.HTTP = h
		}
		if ep.VLESS != nil {
			ec.VLESS = *ep.VLESS
		}
		if ep.Forward != nil {
			ec.Forward = *ep.Forward
		}
		out = append(out, &ec)
	}
	return out
}

// SharePortEnabled returns true when kernel-native port sharing (share_port) is enabled.
// Defaults to true for better stealth and native coexistence with existing TCP services
// (e.g. Caddy/Nginx on :443); set share_port: false to use legacy standalone RST suppression.
func (c *Config) SharePortEnabled() bool {
	return c.SharePort == nil || *c.SharePort
}

// ResolvedShareQueueNum returns the configured NFQUEUE number or DefaultShareQueueNum (4430).
func (c *Config) ResolvedShareQueueNum() uint16 {
	if c.ShareQueueNum != 0 {
		return c.ShareQueueNum
	}
	return DefaultShareQueueNum
}

func (c *Config) Validate(mode string) error {
	if mode == "" {
		mode = c.Mode
	}
	if mode != "client" && mode != "server" {
		return fmt.Errorf("invalid mode %q: must be client or server", mode)
	}
	if c.SharePort != nil && *c.SharePort && mode != "server" {
		return errors.New("share_port is only supported in server mode")
	}
	if c.OutboundInterface != "" {
		if mode != "server" {
			return errors.New("outbound_interface is only supported in server mode; use interface in client mode")
		}
		if strings.ContainsRune(c.OutboundInterface, 0) {
			return errors.New("outbound_interface must not contain NUL byte")
		}
	}
	if c.ClashProvider.Listen != "" {
		if _, _, err := net.SplitHostPort(c.ClashProvider.Listen); err != nil {
			return fmt.Errorf("invalid clash_provider.listen %q: %w", c.ClashProvider.Listen, err)
		}
	}
	if mode == "client" && len(c.Endpoints) > 0 {
		seenListen := make(map[string]string)
		if c.ClashProvider.Listen != "" {
			seenListen[c.ClashProvider.Listen] = "clash_provider"
		}
		for _, ep := range c.ResolvedEndpoints() {
			if err := ep.validateSingle("client"); err != nil {
				return fmt.Errorf("endpoint %q: %w", ep.Name, err)
			}
			for _, addr := range []string{ep.SOCKS5.Listen, ep.HTTP.Listen, ep.VLESS.Listen, ep.Forward.Listen} {
				if addr == "" {
					continue
				}
				if prev, dup := seenListen[addr]; dup {
					return fmt.Errorf("duplicate inbound listen address %q shared by %q and %q", addr, prev, ep.Name)
				}
				seenListen[addr] = ep.Name
			}
		}
		return nil
	}
	return c.validateSingle(mode)
}

func (c *Config) validateSingle(mode string) error {
	if strings.TrimSpace(c.PSK) == "" {
		return errors.New("psk is required")
	}
	switch c.Cipher {
	case "auto", "aes-128-gcm", "aes-256-gcm", "chacha20-poly1305":
	default:
		return fmt.Errorf("unsupported cipher %q: must be auto, aes-128-gcm, aes-256-gcm, or chacha20-poly1305", c.Cipher)
	}
	switch c.KCP.Mode {
	case "fast", "fast2", "fast3", "normal", "brutal":
	default:
		return fmt.Errorf("unsupported kcp.mode %q: must be fast, fast2, fast3, normal, or brutal", c.KCP.Mode)
	}
	if c.StripeConns < 0 || c.StripeConns > 8 {
		return fmt.Errorf("stripe_conns %d out of range [0, 8]", c.StripeConns)
	}
	if c.KCP.Interval < 0 || c.KCP.Interval > 1000 {
		return fmt.Errorf("kcp.interval %d out of range [0, 1000]", c.KCP.Interval)
	}
	if c.KCP.BandwidthMbps < 0 || c.KCP.BandwidthMbps > 10000 {
		return fmt.Errorf("kcp.bandwidth_mbps %d out of range [0, 10000]", c.KCP.BandwidthMbps)
	}
	if c.KCP.MaxBandwidthMbps < 0 || c.KCP.MaxBandwidthMbps > 10000 {
		return fmt.Errorf("kcp.max_bandwidth_mbps %d out of range [0, 10000]", c.KCP.MaxBandwidthMbps)
	}
	if c.KCP.MaxDownBandwidthMbps < 0 || c.KCP.MaxDownBandwidthMbps > 10000 {
		return fmt.Errorf("kcp.max_down_bandwidth_mbps %d out of range [0, 10000]", c.KCP.MaxDownBandwidthMbps)
	}
	if c.KCP.MaxUpBandwidthMbps < 0 || c.KCP.MaxUpBandwidthMbps > 10000 {
		return fmt.Errorf("kcp.max_up_bandwidth_mbps %d out of range [0, 10000]", c.KCP.MaxUpBandwidthMbps)
	}
	if c.KCP.BrutalMaxLoss < 0 || c.KCP.BrutalMaxLoss > 0.80 {
		return fmt.Errorf("kcp.brutal_max_loss %.2f out of range [0, 0.80]", c.KCP.BrutalMaxLoss)
	}
	if c.KCP.BrutalBurstKB < 0 || c.KCP.BrutalBurstKB > 4096 {
		return fmt.Errorf("kcp.brutal_burst_kb %d out of range [0, 4096]", c.KCP.BrutalBurstKB)
	}
	if c.KCP.DataShards < 0 || c.KCP.ParityShards < 0 {
		return errors.New("kcp.data_shards and kcp.parity_shards must be >= 0")
	}
	if (c.KCP.DataShards == 0) != (c.KCP.ParityShards == 0) {
		return errors.New("kcp.data_shards and kcp.parity_shards must both be 0 or both > 0")
	}
	var tunnelIP netip.Addr
	if mode == "client" {
		_, port, ip, err := ParseServerAddr(c.ServerAddr)
		if err != nil {
			return fmt.Errorf("invalid server_addr: %w", err)
		}
		if len(c.ServerPorts) > 0 {
			if _, err := c.ResolvedServerPorts(port); err != nil {
				return fmt.Errorf("invalid server_ports: %w", err)
			}
		}
		tunnelIP = ip
	} else {
		ip, _, err := c.ResolvedListenAddrPorts()
		if err != nil {
			return fmt.Errorf("invalid listen config: %w", err)
		}
		tunnelIP = ip
	}

	maxMTU := MaxPlaintextMTU
	if tunnelIP.Is6() {
		maxMTU = MaxPlaintextMTUV6
	}
	if c.TLS.Enabled {
		maxMTU -= TLSExtraOverhead
	}
	if c.KCP.DataShards > 0 {
		maxMTU -= FECHeaderOverhead
	}
	if c.KCP.MTU < MinKCPMTU || c.KCP.MTU > maxMTU {
		return fmt.Errorf("kcp.mtu %d out of range [%d, %d]", c.KCP.MTU, MinKCPMTU, maxMTU)
	}
	switch c.TLS.Fingerprint {
	case "chrome", "firefox", "safari":
	default:
		return fmt.Errorf("unsupported tls.fingerprint %q: must be chrome, firefox, or safari", c.TLS.Fingerprint)
	}
	if c.TLS.Enabled && mode == "client" {
		if len(c.TLS.SNI) == 0 || len(c.TLS.SNI) > 253 {
			return fmt.Errorf("invalid tls.sni %q", c.TLS.SNI)
		}
	}
	if c.KCP.SndWnd <= 0 || c.KCP.RcvWnd <= 0 {
		return errors.New("kcp.sndwnd and kcp.rcvwnd must be > 0")
	}
	if c.KeepaliveInterval <= 0 {
		return errors.New("keepalive_interval must be > 0")
	}
	if c.SessionTimeout <= 0 {
		return errors.New("session_timeout must be > 0")
	}
	if c.PendingLimit <= 0 {
		return errors.New("pending_limit must be > 0")
	}
	if c.PendingTimeout <= 0 {
		return errors.New("pending_timeout must be > 0")
	}
	if c.DNSRefreshInterval <= 0 {
		return errors.New("dns_refresh_interval must be > 0")
	}
	if c.ConnNum <= 0 {
		return errors.New("conn_num must be > 0")
	}
	if c.LocalIP != "" {
		ip, err := netip.ParseAddr(c.LocalIP)
		if err != nil || ip.Zone() != "" {
			return fmt.Errorf("local_ip %q must be a valid IPv4 or IPv6 address", c.LocalIP)
		}
		ip = ip.Unmap()
		if tunnelIP.IsValid() && ip.Is6() != tunnelIP.Is6() {
			return fmt.Errorf("local_ip %q address family does not match tunnel address %s", c.LocalIP, tunnelIP)
		}
	}
	if c.GatewayMAC != "" {
		mac, err := net.ParseMAC(c.GatewayMAC)
		if err != nil || len(mac) != 6 {
			return fmt.Errorf("gateway_mac %q must be a valid 6-byte MAC address", c.GatewayMAC)
		}
	}
	if (c.SOCKS5.Username == "") != (c.SOCKS5.Password == "") {
		return errors.New("socks5.username and socks5.password must both be set or both be empty")
	}
	if (c.HTTP.Username == "") != (c.HTTP.Password == "") {
		return errors.New("http.username and http.password must both be set or both be empty")
	}

	if mode == "client" {
		if c.SOCKS5.Listen == "" && c.HTTP.Listen == "" && c.VLESS.Listen == "" && c.Forward.Listen == "" {
			return errors.New("at least one inbound (socks5.listen, http.listen, vless.listen, or forward.listen) must be configured")
		}
		if c.SOCKS5.Listen != "" {
			if _, _, err := net.SplitHostPort(c.SOCKS5.Listen); err != nil {
				return fmt.Errorf("invalid socks5.listen %q: %w", c.SOCKS5.Listen, err)
			}
		}
		if c.HTTP.Listen != "" {
			if _, _, err := net.SplitHostPort(c.HTTP.Listen); err != nil {
				return fmt.Errorf("invalid http.listen %q: %w", c.HTTP.Listen, err)
			}
		}
		if c.VLESS.Listen != "" {
			if _, _, err := net.SplitHostPort(c.VLESS.Listen); err != nil {
				return fmt.Errorf("invalid vless.listen %q: %w", c.VLESS.Listen, err)
			}
			if _, err := ParseUUID(c.VLESS.UUID); err != nil {
				return fmt.Errorf("invalid vless.uuid: %w", err)
			}
		}
		if c.Forward.Listen != "" {
			if _, _, err := net.SplitHostPort(c.Forward.Listen); err != nil {
				return fmt.Errorf("invalid forward.listen %q: %w", c.Forward.Listen, err)
			}
			if _, _, err := net.SplitHostPort(c.Forward.Target); err != nil {
				return fmt.Errorf("invalid forward.target %q: %w", c.Forward.Target, err)
			}
		}
		seenLocal := make(map[string]string)
		for _, item := range []struct {
			name string
			addr string
		}{
			{"socks5.listen", c.SOCKS5.Listen},
			{"http.listen", c.HTTP.Listen},
			{"vless.listen", c.VLESS.Listen},
			{"forward.listen", c.Forward.Listen},
		} {
			if item.addr == "" {
				continue
			}
			if prev, dup := seenLocal[item.addr]; dup {
				return fmt.Errorf("duplicate inbound listen address %q shared by %s and %s", item.addr, prev, item.name)
			}
			seenLocal[item.addr] = item.name
		}
	}
	return nil
}

// ParseServerAddr parses a client server_addr supporting IPv4, bracketed/bare IPv6,
// or DNS hostname, with an optional ":port" suffix. When no port is specified,
// DefaultServerPort (443) is used. For literal IPs, the returned netip.Addr is valid
// and normalized (unmapped). For hostnames, the returned netip.Addr is invalid.
func ParseServerAddr(addr string) (host string, port uint16, ip netip.Addr, err error) {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return "", 0, netip.Addr{}, errors.New("address is empty")
	}

	// Bare IPv4 or IPv6 literal without port.
	if parsed, parseErr := netip.ParseAddr(addr); parseErr == nil {
		if parsed.Zone() != "" {
			return "", 0, netip.Addr{}, fmt.Errorf("address %q must not contain an IPv6 zone", addr)
		}
		parsed = parsed.Unmap()
		return parsed.String(), DefaultServerPort, parsed, nil
	}

	// Bracketed IPv6 literal without port (e.g. "[2001:db8::1]").
	if strings.HasPrefix(addr, "[") && strings.HasSuffix(addr, "]") {
		inner := addr[1 : len(addr)-1]
		parsed, parseErr := netip.ParseAddr(inner)
		if parseErr != nil || !parsed.Is6() || parsed.Zone() != "" {
			return "", 0, netip.Addr{}, fmt.Errorf("bracketed host %q must be a valid IPv6 address", addr)
		}
		parsed = parsed.Unmap()
		return parsed.String(), DefaultServerPort, parsed, nil
	}

	// host:port form.
	if h, portStr, splitErr := net.SplitHostPort(addr); splitErr == nil {
		if h == "" {
			return "", 0, netip.Addr{}, fmt.Errorf("host is required in %q", addr)
		}
		portNum, convErr := strconv.Atoi(portStr)
		if convErr != nil || portNum <= 0 || portNum > 65535 {
			return "", 0, netip.Addr{}, fmt.Errorf("invalid port %q", portStr)
		}
		if strings.HasPrefix(addr, "[") {
			parsed, parseErr := netip.ParseAddr(h)
			if parseErr != nil || !parsed.Is6() || parsed.Zone() != "" {
				return "", 0, netip.Addr{}, fmt.Errorf("bracketed host %q must be a valid IPv6 address", h)
			}
			parsed = parsed.Unmap()
			return parsed.String(), uint16(portNum), parsed, nil
		}
		if parsed, parseErr := netip.ParseAddr(h); parseErr == nil {
			if parsed.Zone() != "" {
				return "", 0, netip.Addr{}, fmt.Errorf("host %q must not contain an IPv6 zone", h)
			}
			parsed = parsed.Unmap()
			return parsed.String(), uint16(portNum), parsed, nil
		}
		if !isValidHostname(h) {
			return "", 0, netip.Addr{}, fmt.Errorf("host %q must be a valid IP address or domain name", h)
		}
		return h, uint16(portNum), netip.Addr{}, nil
	} else if strings.Contains(addr, ":") {
		return "", 0, netip.Addr{}, fmt.Errorf("split host:port %q: %w", addr, splitErr)
	}

	// Bare hostname without port.
	if !isValidHostname(addr) {
		return "", 0, netip.Addr{}, fmt.Errorf("host %q must be a valid IP address or domain name", addr)
	}
	return addr, DefaultServerPort, netip.Addr{}, nil
}

func isValidHostname(host string) bool {
	if host == "" {
		return false
	}
	// Allow a single trailing dot for FQDNs.
	h := strings.TrimSuffix(host, ".")
	if h == "" || len(h) > 253 {
		return false
	}
	labels := strings.Split(h, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
			isDigit := c >= '0' && c <= '9'
			if !isAlpha && !isDigit && c != '-' {
				return false
			}
		}
	}
	// Reject all-numeric final labels (e.g. "12345" or malformed IPv4 "999.999.999.999").
	last := labels[len(labels)-1]
	allDigits := true
	for i := 0; i < len(last); i++ {
		if last[i] < '0' || last[i] > '9' {
			allDigits = false
			break
		}
	}
	return !allDigits
}

var lookupNetIP = func(ctx context.Context, network, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, network, host)
}

// ValidateResolvedMTU checks kcp.mtu against the resolved server IP family
// (needed when a domain endpoint resolves to IPv6, which has a smaller max MTU).
func (c *Config) ValidateResolvedMTU(serverIP netip.Addr) error {
	maxMTU := MaxPlaintextMTU
	if serverIP.IsValid() && serverIP.Unmap().Is6() {
		maxMTU = MaxPlaintextMTUV6
	}
	if c.TLS.Enabled {
		maxMTU -= TLSExtraOverhead
	}
	if c.KCP.DataShards > 0 {
		maxMTU -= FECHeaderOverhead
	}
	if c.KCP.MTU < MinKCPMTU || c.KCP.MTU > maxMTU {
		return fmt.Errorf("kcp.mtu %d out of range [%d, %d] for resolved server %s", c.KCP.MTU, MinKCPMTU, maxMTU, serverIP)
	}
	return nil
}

// ResolveServerAddr parses a client server_addr (with default port 443 when omitted)
// and resolves DNS hostnames to a single normalized netip.Addr.
// If localIP is specified, the resolved address matches its IP family.
// Otherwise IPv4 is preferred when available, falling back to IPv6.
func ResolveServerAddr(ctx context.Context, addr, localIP string) (netip.Addr, uint16, error) {
	return ResolveServerAddrPrefer(ctx, addr, localIP, netip.Addr{})
}

// ResolveServerAddrPrefer behaves like ResolveServerAddr, except when preferIP
// is valid and still present in the DNS answer (matching localIP's family if set),
// preferIP is kept to avoid flapping across round-robin DNS records.
func ResolveServerAddrPrefer(ctx context.Context, addr, localIP string, preferIP netip.Addr) (netip.Addr, uint16, error) {
	host, port, ip, err := ParseServerAddr(addr)
	if err != nil {
		return netip.Addr{}, 0, err
	}
	if ip.IsValid() {
		return ip, port, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if preferIP.IsValid() {
		preferIP = preferIP.Unmap()
	}
	addrs, err := lookupNetIP(ctx, "ip", host)
	if err != nil {
		return netip.Addr{}, 0, fmt.Errorf("resolve server host %q: %w", host, err)
	}
	var wantV6 *bool
	if localIP != "" {
		if lip, parseErr := netip.ParseAddr(localIP); parseErr == nil && lip.Zone() == "" {
			v6 := lip.Unmap().Is6()
			wantV6 = &v6
		}
	}
	var firstV4, firstV6 netip.Addr
	for _, a := range addrs {
		if !a.IsValid() || a.Zone() != "" {
			continue
		}
		a = a.Unmap()
		if wantV6 != nil {
			if a.Is6() != *wantV6 {
				continue
			}
			if preferIP.IsValid() && a == preferIP {
				return preferIP, port, nil
			}
			if a.Is4() && !firstV4.IsValid() {
				firstV4 = a
			} else if a.Is6() && !firstV6.IsValid() {
				firstV6 = a
			}
			continue
		}
		if preferIP.IsValid() && a == preferIP {
			return preferIP, port, nil
		}
		if a.Is4() && !firstV4.IsValid() {
			firstV4 = a
		} else if a.Is6() && !firstV6.IsValid() {
			firstV6 = a
		}
	}
	if wantV6 != nil {
		if *wantV6 && firstV6.IsValid() {
			return firstV6, port, nil
		}
		if !*wantV6 && firstV4.IsValid() {
			return firstV4, port, nil
		}
		fam := "IPv4"
		if *wantV6 {
			fam = "IPv6"
		}
		return netip.Addr{}, 0, fmt.Errorf("resolved server host %q has no %s address matching local_ip %s", host, fam, localIP)
	}
	if firstV4.IsValid() {
		return firstV4, port, nil
	}
	if firstV6.IsValid() {
		return firstV6, port, nil
	}
	return netip.Addr{}, 0, fmt.Errorf("no IP address found for server host %q", host)
}

func parsePortSpecs(specs []string, portSet map[uint16]struct{}, maxPorts int, fieldName string) error {
	addPort := func(p int) error {
		if p <= 0 || p > 65535 {
			return fmt.Errorf("invalid %s port %d: must be in [1, 65535]", fieldName, p)
		}
		portSet[uint16(p)] = struct{}{}
		if len(portSet) > maxPorts {
			return fmt.Errorf("too many %s ports: max %d", fieldName, maxPorts)
		}
		return nil
	}
	for _, raw := range specs {
		for _, tok := range strings.Split(raw, ",") {
			tok = strings.TrimSpace(tok)
			if tok == "" {
				continue
			}
			if loStr, hiStr, isRange := strings.Cut(tok, "-"); isRange {
				lo, err := strconv.Atoi(strings.TrimSpace(loStr))
				if err != nil {
					return fmt.Errorf("invalid %s range %q", fieldName, tok)
				}
				hi, err := strconv.Atoi(strings.TrimSpace(hiStr))
				if err != nil {
					return fmt.Errorf("invalid %s range %q", fieldName, tok)
				}
				if lo <= 0 || hi <= 0 || lo > 65535 || hi > 65535 || lo > hi {
					return fmt.Errorf("invalid %s range %q", fieldName, tok)
				}
				if hi-lo+1 > maxPorts {
					return fmt.Errorf("%s range %q exceeds max %d ports", fieldName, tok, maxPorts)
				}
				for p := lo; p <= hi; p++ {
					if err := addPort(p); err != nil {
						return err
					}
				}
				continue
			}
			p, err := strconv.Atoi(tok)
			if err != nil {
				return fmt.Errorf("invalid %s entry %q", fieldName, tok)
			}
			if err := addPort(p); err != nil {
				return err
			}
		}
	}
	return nil
}

// ResolvedServerPorts returns the deduplicated list of server ports for a client endpoint,
// always preserving primaryPort (from server_addr) as index 0, followed by sorted additional
// ports parsed from server_ports (supporting single ports, commas, and ranges like "40443-40450").
func (c *Config) ResolvedServerPorts(primaryPort uint16) ([]uint16, error) {
	if primaryPort == 0 {
		return nil, errors.New("primary server port must be > 0")
	}
	if len(c.ServerPorts) == 0 {
		return []uint16{primaryPort}, nil
	}
	portSet := map[uint16]struct{}{primaryPort: {}}
	if err := parsePortSpecs(c.ServerPorts, portSet, MaxListenPorts, "server_ports"); err != nil {
		return nil, err
	}
	extra := make([]uint16, 0, len(portSet)-1)
	for p := range portSet {
		if p != primaryPort {
			extra = append(extra, p)
		}
	}
	sort.Slice(extra, func(i, j int) bool { return extra[i] < extra[j] })
	out := make([]uint16, 0, len(portSet))
	out = append(out, primaryPort)
	out = append(out, extra...)
	return out, nil
}

// ResolvedListenAddrPorts parses server listen_addr and optional listen_ports
// (single ports like "8443", comma-separated "443,8443", or ranges "40000-40005")
// into a normalized bind IP and deduplicated, sorted list of TCP ports.
// If only listen_ports is set, the bind IP defaults to "::" (dual-stack).
func (c *Config) ResolvedListenAddrPorts() (netip.Addr, []uint16, error) {
	if c.ListenAddr == "" && len(c.ListenPorts) == 0 {
		return netip.Addr{}, nil, errors.New("listen_addr or listen_ports is required")
	}
	var ip netip.Addr
	portSet := make(map[uint16]struct{})
	if c.ListenAddr != "" {
		parsedIP, basePort, err := ParseIPHostPort(c.ListenAddr)
		if err != nil {
			return netip.Addr{}, nil, fmt.Errorf("invalid listen_addr: %w", err)
		}
		ip = parsedIP
		portSet[basePort] = struct{}{}
	} else {
		ip = netip.IPv6Unspecified()
	}

	if err := parsePortSpecs(c.ListenPorts, portSet, MaxListenPorts, "listen_ports"); err != nil {
		return netip.Addr{}, nil, err
	}

	if len(portSet) == 0 {
		return netip.Addr{}, nil, errors.New("listen_ports must specify at least one port")
	}
	ports := make([]uint16, 0, len(portSet))
	for p := range portSet {
		ports = append(ports, p)
	}
	sort.Slice(ports, func(i, j int) bool { return ports[i] < ports[j] })
	return ip, ports, nil
}

// ParseIPHostPort parses an IPv4, bracketed IPv6, or wildcard ":port" host:port string
// (e.g. "203.0.113.10:443", "[2001:db8::10]:443", "[::]:443", or ":443") into a
// normalized netip.Addr and TCP port. An empty host ":port" maps to "::" (dual-stack).
func ParseIPHostPort(addr string) (netip.Addr, uint16, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return netip.Addr{}, 0, fmt.Errorf("split host:port %q: %w", addr, err)
	}
	var ip netip.Addr
	if host == "" {
		ip = netip.IPv6Unspecified()
	} else {
		parsed, err := netip.ParseAddr(host)
		if err != nil || parsed.Zone() != "" {
			return netip.Addr{}, 0, fmt.Errorf("host %q must be a valid IPv4 or IPv6 address", host)
		}
		ip = parsed.Unmap()
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum <= 0 || portNum > 65535 {
		return netip.Addr{}, 0, fmt.Errorf("invalid port %q", portStr)
	}
	return ip, uint16(portNum), nil
}

// ParseUUID parses a canonical 36-char hyphenated UUID or 32-char hex string into 16 bytes.
func ParseUUID(s string) ([16]byte, error) {
	var out [16]byte
	clean := strings.ReplaceAll(strings.TrimSpace(s), "-", "")
	if len(clean) != 32 {
		return out, fmt.Errorf("uuid %q must contain 32 hex chars", s)
	}
	b, err := hex.DecodeString(clean)
	if err != nil || len(b) != 16 {
		return out, fmt.Errorf("invalid hex in uuid %q", s)
	}
	copy(out[:], b)
	return out, nil
}

func ParseIPv4HostPort(addr string) ([4]byte, uint16, error) {
	var ip4 [4]byte
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return ip4, 0, fmt.Errorf("split host:port %q: %w", addr, err)
	}
	ip := net.ParseIP(host)
	if ip == nil || ip.To4() == nil {
		return ip4, 0, fmt.Errorf("host %q must be an IPv4 address in v1", host)
	}
	copy(ip4[:], ip.To4())
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum <= 0 || portNum > 65535 {
		return ip4, 0, fmt.Errorf("invalid port %q", portStr)
	}
	return ip4, uint16(portNum), nil
}
