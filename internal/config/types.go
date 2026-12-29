package config

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	DefaultCipher             = "auto"
	DefaultKCPMode            = "fast2"
	DefaultKCPMTU             = 1350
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
	ConnNum            int                 `yaml:"conn_num"`
	StripeConns        StripeConnsSetting  `yaml:"stripe_conns,omitempty"`
	TLS                TLSConfig           `yaml:"tls"`
	KCP                KCPConfig           `yaml:"kcp"`
	SOCKS5             SOCKS5Config        `yaml:"socks5"`
	HTTP               HTTPConfig          `yaml:"http"`
	VLESS              VLESSConfig         `yaml:"vless"`
	Forward            ForwardConfig       `yaml:"forward"`
	ClashProvider      ClashProviderConfig `yaml:"clash_provider"`
	Endpoints          []EndpointConfig    `yaml:"endpoints"`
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

type EndpointConfig struct {
	Name        string              `yaml:"name"`
	ServerAddr  string              `yaml:"server_addr"`
	ServerPorts []string            `yaml:"server_ports,omitempty"`
	PSK         string              `yaml:"psk"`
	Cipher      string              `yaml:"cipher"`
	ConnNum     int                 `yaml:"conn_num"`
	StripeConns *StripeConnsSetting `yaml:"stripe_conns,omitempty"`
	TLS         *TLSConfig          `yaml:"tls"`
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
