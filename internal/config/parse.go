package config

import (
	"fmt"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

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

func (k *KCPConfig) defaultWindow(fallback int) int {
	if k.Mode == "brutal" {
		return defaultBrutalWnd(*k)
	}
	return fallback
}

func (k *KCPConfig) applyAutoFECDefaultShards() {
	// When auto_fec is explicitly enabled without fixed shards, default to 10/3 base
	// (which dynamically scales across 0% <-> 10/3 <-> 20/8 <-> 20/12).
	if k.DataShards == 0 && k.ParityShards == 0 && k.AutoFEC != nil && *k.AutoFEC {
		k.DataShards = 10
		k.ParityShards = 3
	}
}

func (k *KCPConfig) applyDefaults() {
	if k.Mode == "" {
		k.Mode = DefaultKCPMode
	}
	k.applyAutoFECDefaultShards()
	if k.MTU == 0 {
		k.MTU = DefaultKCPMTU
	}
	if k.SndWnd == 0 {
		k.SndWnd = k.defaultWindow(DefaultSndWnd)
	}
	if k.RcvWnd == 0 {
		k.RcvWnd = k.defaultWindow(DefaultRcvWnd)
	}
	if k.BrutalMaxLoss == 0 {
		k.BrutalMaxLoss = DefaultBrutalMaxLoss
	}
	if k.BrutalBurstKB == 0 {
		k.BrutalBurstKB = DefaultBrutalBurstKB
	}
}

func hasYAMLMappingKey(n *yaml.Node, key string) bool {
	if n == nil || n.Kind != yaml.MappingNode {
		return false
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			return true
		}
	}
	return false
}

func findYAMLMappingValue(n *yaml.Node, key string) *yaml.Node {
	if n == nil || n.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			return n.Content[i+1]
		}
	}
	return nil
}

// UnmarshalYAML decodes EndpointConfig while recording whether tls.enabled,
// kcp.data_shards, or kcp.parity_shards were explicitly specified so omitted
// fields inherit cleanly from top-level defaults.
func (ep *EndpointConfig) UnmarshalYAML(value *yaml.Node) error {
	type rawEndpointConfig EndpointConfig
	var raw rawEndpointConfig
	if err := value.Decode(&raw); err != nil {
		return err
	}
	*ep = EndpointConfig(raw)
	if tlsNode := findYAMLMappingValue(value, "tls"); tlsNode != nil {
		ep.tlsHasEnabled = hasYAMLMappingKey(tlsNode, "enabled")
	}
	if kcpNode := findYAMLMappingValue(value, "kcp"); kcpNode != nil {
		ep.kcpHasShards = hasYAMLMappingKey(kcpNode, "data_shards") || hasYAMLMappingKey(kcpNode, "parity_shards")
	}
	return nil
}

func (k *KCPConfig) mergeFrom(base KCPConfig, hasExplicitShards bool) {
	overrodeRateOrMode := k.BandwidthMbps != 0 || k.Mode != "" || k.AutoTune != nil
	if k.Mode == "" {
		k.Mode = base.Mode
	}
	if k.MTU == 0 {
		k.MTU = base.MTU
	}
	if k.AutoTune == nil {
		k.AutoTune = base.AutoTune
	}
	// Top-level max_*_bandwidth_mbps acts as a local environment ceiling clamping per-endpoint caps via min(global, endpoint).
	k.MaxBandwidthMbps = minPositiveInt(base.MaxBandwidthMbps, k.MaxBandwidthMbps)
	k.MaxDownBandwidthMbps = minPositiveInt(base.MaxDownBandwidthMbps, k.MaxDownBandwidthMbps)
	k.MaxUpBandwidthMbps = minPositiveInt(base.MaxUpBandwidthMbps, k.MaxUpBandwidthMbps)
	if k.BandwidthMbps == 0 {
		k.BandwidthMbps = base.BandwidthMbps
	}
	if k.SndWnd == 0 {
		if overrodeRateOrMode {
			k.SndWnd = k.defaultWindow(DefaultSndWnd)
		} else {
			k.SndWnd = base.SndWnd
		}
	}
	if k.RcvWnd == 0 {
		if overrodeRateOrMode {
			k.RcvWnd = k.defaultWindow(DefaultRcvWnd)
		} else {
			k.RcvWnd = base.RcvWnd
		}
	}
	if k.Interval == 0 {
		k.Interval = base.Interval
	}
	if k.Resend == nil {
		k.Resend = base.Resend
	}
	if k.NoDelay == nil {
		k.NoDelay = base.NoDelay
	}
	if k.NC == nil {
		k.NC = base.NC
	}
	if k.AutoFEC == nil {
		k.AutoFEC = base.AutoFEC
	}
	if k.FECMemoryPath == "" {
		k.FECMemoryPath = base.FECMemoryPath
	}
	if k.DataShards == 0 && k.ParityShards == 0 && !hasExplicitShards {
		k.DataShards = base.DataShards
		k.ParityShards = base.ParityShards
	}
	k.applyAutoFECDefaultShards()
	if k.ACKNoDelay == nil {
		k.ACKNoDelay = base.ACKNoDelay
	}
	if k.BrutalMaxLoss == 0 {
		k.BrutalMaxLoss = base.BrutalMaxLoss
	}
	if k.BrutalBurstKB == 0 {
		k.BrutalBurstKB = base.BrutalBurstKB
	}
}

func (t *TLSConfig) mergeFrom(base TLSConfig, hasExplicitEnabled bool) {
	if !hasExplicitEnabled && !t.Enabled {
		t.Enabled = base.Enabled
	}
	if t.SNI == "" {
		t.SNI = base.SNI
	}
	if t.Fingerprint == "" {
		t.Fingerprint = base.Fingerprint
	}
	if len(t.ALPN) == 0 {
		t.ALPN = append([]string(nil), base.ALPN...)
	}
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
	c.KCP.applyDefaults()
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
			t.mergeFrom(c.TLS, ep.tlsHasEnabled)
			ec.TLS = t
		}
		if ep.KCP != nil {
			k := *ep.KCP
			k.mergeFrom(c.KCP, ep.kcpHasShards)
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
