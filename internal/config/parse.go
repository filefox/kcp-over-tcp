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

func (k *KCPConfig) applyAutoFECDefaultShards(hasExplicitShards bool) {
	// Default to 10/3 StreamFEC base (which dynamically scales across 0% <-> 4% XOR <-> 10/3 <-> 20/8 <-> 20/12 <-> K=40)
	// unless shards were explicitly configured or auto_fec was explicitly disabled.
	if !hasExplicitShards && k.DataShards == 0 && k.ParityShards == 0 && (k.AutoFEC == nil || *k.AutoFEC) {
		k.DataShards = DefaultDataShards
		k.ParityShards = DefaultParityShards
	}
}

func (k *KCPConfig) applyDefaults(hasExplicitShards bool) {
	if k.Mode == "" {
		k.Mode = DefaultKCPMode
	}
	k.applyAutoFECDefaultShards(hasExplicitShards)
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

// UnmarshalYAML decodes Config while recording whether tls.enabled,
// kcp.data_shards, or kcp.parity_shards were explicitly specified so omitted
// fields receive v2.2 optimal production defaults while explicit opt-outs stick.
func (c *Config) UnmarshalYAML(value *yaml.Node) error {
	type rawConfig Config
	var raw rawConfig
	if err := value.Decode(&raw); err != nil {
		return err
	}
	*c = Config(raw)
	if tlsNode := findYAMLMappingValue(value, "tls"); tlsNode != nil {
		c.tlsHasEnabled = hasYAMLMappingKey(tlsNode, "enabled")
	}
	if kcpNode := findYAMLMappingValue(value, "kcp"); kcpNode != nil {
		c.kcpHasShards = hasYAMLMappingKey(kcpNode, "data_shards") || hasYAMLMappingKey(kcpNode, "parity_shards")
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
	k.applyAutoFECDefaultShards(hasExplicitShards)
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

// ApplyDefaults fills unset fields on a programmatically constructed Config
// with v2.2 production-optimal defaults without overriding already-set values.
func (c *Config) ApplyDefaults() {
	c.applyDefaults()
}

// MarkExplicitTLS disables defaulting tls.enabled to true for programmatically
// constructed Configs where TLS was explicitly set (e.g. to false).
func (c *Config) MarkExplicitTLS() {
	c.tlsHasEnabled = true
}

// MarkExplicitShards disables defaulting kcp shards to 10/3 for programmatically
// constructed Configs where data_shards/parity_shards were explicitly set (e.g. to 0/0).
func (c *Config) MarkExplicitShards() {
	c.kcpHasShards = true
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
	c.Transport = strings.ToLower(strings.TrimSpace(c.Transport))
	if c.Transport == "" {
		c.Transport = DefaultTransport
	}
	for i, tx := range c.Transports {
		c.Transports[i] = strings.ToLower(strings.TrimSpace(tx))
	}
	if c.PortHop.MinInterval == 0 {
		c.PortHop.MinInterval = DefaultPortHopMin
	}
	if c.PortHop.MaxInterval == 0 {
		c.PortHop.MaxInterval = DefaultPortHopMax
		if c.PortHop.MaxInterval < c.PortHop.MinInterval {
			c.PortHop.MaxInterval = c.PortHop.MinInterval
		}
	}
	if c.PortHop.MaxBytesMB == 0 {
		c.PortHop.MaxBytesMB = DefaultPortHopMaxBytesMB
	}
	c.Datagram.FEC = strings.ToLower(strings.TrimSpace(c.Datagram.FEC))
	if c.Datagram.FEC == "" {
		c.Datagram.FEC = DefaultDatagramFEC
	}
	if c.Datagram.NATTimeout == 0 {
		c.Datagram.NATTimeout = DefaultDatagramNATTimeout
	}
	c.UDP.Obfuscate = strings.TrimSpace(c.UDP.Obfuscate)
	c.UDP.MasqueradeAddr = strings.TrimSpace(c.UDP.MasqueradeAddr)
	if c.UDP.MaxBindPorts == 0 {
		c.UDP.MaxBindPorts = DefaultUDPMaxBindPorts
	}
	c.XHTTP.Listen = strings.TrimSpace(c.XHTTP.Listen)
	c.XHTTP.Path = strings.TrimSpace(c.XHTTP.Path)
	if c.XHTTP.Path == "" {
		c.XHTTP.Path = DefaultXHTTPPath
	}
	c.XHTTP.Host = strings.TrimSpace(c.XHTTP.Host)
	c.XHTTP.Proxy = strings.TrimSpace(c.XHTTP.Proxy)
	c.XHTTP.CFDynamic.Domain = NormalizeWildcardDomain(c.XHTTP.CFDynamic.Domain)
	c.XHTTP.CFDynamic.AuthToken = strings.TrimSpace(c.XHTTP.CFDynamic.AuthToken)
	c.XHTTP.CFDynamic.AuthHeader = strings.TrimSpace(c.XHTTP.CFDynamic.AuthHeader)
	c.XHTTP.CFDynamic.HostFormat = strings.ToLower(strings.TrimSpace(c.XHTTP.CFDynamic.HostFormat))
	c.XHTTP.CFDynamic.PreferredIPs = normalizePreferredIPList(c.XHTTP.CFDynamic.PreferredIPs)
	for i := range c.XHTTP.CFDynamic.Domains {
		c.XHTTP.CFDynamic.Domains[i].Domain = NormalizeWildcardDomain(c.XHTTP.CFDynamic.Domains[i].Domain)
		c.XHTTP.CFDynamic.Domains[i].AuthToken = strings.TrimSpace(c.XHTTP.CFDynamic.Domains[i].AuthToken)
		c.XHTTP.CFDynamic.Domains[i].AuthHeader = strings.TrimSpace(c.XHTTP.CFDynamic.Domains[i].AuthHeader)
		c.XHTTP.CFDynamic.Domains[i].HostFormat = strings.ToLower(strings.TrimSpace(c.XHTTP.CFDynamic.Domains[i].HostFormat))
		c.XHTTP.CFDynamic.Domains[i].PreferredIPs = normalizePreferredIPList(c.XHTTP.CFDynamic.Domains[i].PreferredIPs)
	}
	c.Mixed.Listen = strings.TrimSpace(c.Mixed.Listen)
	c.Mixed.UUID = strings.TrimSpace(c.Mixed.UUID)
	c.TUN.Name = strings.TrimSpace(c.TUN.Name)
	c.TUN.Address = strings.TrimSpace(c.TUN.Address)
	c.TUN.Address6 = strings.TrimSpace(c.TUN.Address6)
	if c.TUN.Enabled {
		if c.TUN.Name == "" {
			c.TUN.Name = DefaultTUNName()
		}
		if c.TUN.Address == "" {
			c.TUN.Address = DefaultTUNAddress
		}
		if c.TUN.MTU == 0 {
			c.TUN.MTU = DefaultTUNMTU
		}
		if c.TUN.FWMark == 0 {
			c.TUN.FWMark = DefaultTUNFWMark
		}
		if c.TUN.RouteTable == 0 {
			c.TUN.RouteTable = DefaultTUNRouteTable
		}
	}
	c.TProxy.Listen = strings.TrimSpace(c.TProxy.Listen)
	c.TProxy.Listen6 = strings.TrimSpace(c.TProxy.Listen6)
	if c.TProxy.Enabled {
		if c.TProxy.Listen == "" {
			c.TProxy.Listen = DefaultTProxyListen
		}
		if c.TProxy.TProxyMark == 0 {
			c.TProxy.TProxyMark = DefaultTProxyMark
		}
		if c.TProxy.BypassMark == 0 {
			c.TProxy.BypassMark = DefaultTProxyBypassMark
		}
		if c.TProxy.RouteTable == 0 {
			c.TProxy.RouteTable = DefaultTProxyRouteTable
		}
	}
	c.DNS.Listen = strings.TrimSpace(c.DNS.Listen)
	if len(c.DNS.Direct) == 0 {
		c.DNS.Direct = []string{"223.5.5.5:53", "119.29.29.29:53"}
	}
	if len(c.DNS.Proxy) == 0 {
		c.DNS.Proxy = []string{"https://1.1.1.1/dns-query", "8.8.8.8:53"}
	}
	c.DNS.FakeIPRange = strings.TrimSpace(c.DNS.FakeIPRange)
	if c.DNS.FakeIPRange == "" {
		c.DNS.FakeIPRange = DefaultFakeIPRange
	}
	c.DNS.FakeIPRange6 = strings.TrimSpace(c.DNS.FakeIPRange6)
	if c.DNS.FakeIPRange6 == "" {
		c.DNS.FakeIPRange6 = DefaultFakeIPRange6
	}
	if c.DNS.CacheSize == 0 {
		c.DNS.CacheSize = DefaultDNSCacheSize
	}
	c.Routing.Mode = strings.ToLower(strings.TrimSpace(c.Routing.Mode))
	if c.Routing.Mode == "" {
		c.Routing.Mode = DefaultRoutingMode
	}
	c.Routing.Balancer = strings.ToLower(strings.TrimSpace(c.Routing.Balancer))
	if c.Routing.Balancer == "" {
		c.Routing.Balancer = DefaultRoutingBalancer
	}
	if c.StripeConns > 1 && c.ConnNum < int(c.StripeConns) {
		c.ConnNum = int(c.StripeConns)
	}
	if c.ConnNum == 0 {
		c.ConnNum = DefaultConnNum
	}
	if !c.tlsHasEnabled {
		c.TLS.Enabled = true
	}
	c.KCP.applyDefaults(c.kcpHasShards)
	// Only default SOCKS5 listen in single-endpoint mode when no other inbound (or autonomous inbound) is specified.
	if len(c.Endpoints) == 0 && !c.HasAutonomousInbound() && c.SOCKS5.Listen == "" && c.HTTP.Listen == "" && c.VLESS.Listen == "" && c.Forward.Listen == "" {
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

func normalizePreferredIPList(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, raw := range in {
		v := strings.TrimSpace(raw)
		if v == "" {
			continue
		}
		if _, dup := seen[v]; dup {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// ResolvedEndpoints expands multi-endpoint client configurations into fully
// populated per-endpoint Config instances inheriting top-level defaults.
// For single-endpoint configs, it returns a slice containing a copy of c.
func (c *Config) ResolvedEndpoints() []*Config {
	if len(c.Endpoints) == 0 {
		cp := *c
		if cp.Name == "" {
			cp.Name = "kot"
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
		ec.Group = strings.TrimSpace(ep.Group)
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
		if strings.TrimSpace(ep.Transport) != "" {
			ec.Transport = strings.ToLower(strings.TrimSpace(ep.Transport))
		}
		if ep.PortHop != nil {
			ph := *ep.PortHop
			if ph.Enabled == nil {
				ph.Enabled = c.PortHop.Enabled
			}
			if ph.MinInterval == 0 {
				ph.MinInterval = c.PortHop.MinInterval
			}
			if ph.MaxInterval == 0 {
				ph.MaxInterval = c.PortHop.MaxInterval
			}
			if ph.MaxBytesMB == 0 {
				ph.MaxBytesMB = c.PortHop.MaxBytesMB
			}
			ec.PortHop = ph
		}
		if ep.Datagram != nil {
			dg := *ep.Datagram
			if dg.Enabled == nil {
				dg.Enabled = c.Datagram.Enabled
			}
			dg.FEC = strings.ToLower(strings.TrimSpace(dg.FEC))
			if dg.FEC == "" {
				dg.FEC = c.Datagram.FEC
			}
			if dg.NATTimeout == 0 {
				dg.NATTimeout = c.Datagram.NATTimeout
			}
			ec.Datagram = dg
		}
		if ep.DropWindow != nil {
			dw := *ep.DropWindow
			if dw.Enabled == nil {
				dw.Enabled = c.DropWindow.Enabled
			}
			ec.DropWindow = dw
		}
		if ep.UDP != nil {
			u := *ep.UDP
			u.Obfuscate = strings.TrimSpace(u.Obfuscate)
			u.MasqueradeAddr = strings.TrimSpace(u.MasqueradeAddr)
			if u.Obfuscate == "" {
				u.Obfuscate = c.UDP.Obfuscate
			}
			if u.MasqueradeAddr == "" {
				u.MasqueradeAddr = c.UDP.MasqueradeAddr
			}
			if u.MaxBindPorts == 0 {
				u.MaxBindPorts = c.UDP.MaxBindPorts
			}
			ec.UDP = u
		}
		if ep.XHTTP != nil {
			x := *ep.XHTTP
			x.Listen = strings.TrimSpace(x.Listen)
			x.Path = strings.TrimSpace(x.Path)
			x.Host = strings.TrimSpace(x.Host)
			if x.Path == "" {
				x.Path = c.XHTTP.Path
			}
			if x.Host == "" {
				x.Host = c.XHTTP.Host
			}
			if x.InsecureSkipVerify == nil {
				x.InsecureSkipVerify = c.XHTTP.InsecureSkipVerify
			}
			x.CFDynamic.Domain = NormalizeWildcardDomain(x.CFDynamic.Domain)
			x.CFDynamic.AuthToken = strings.TrimSpace(x.CFDynamic.AuthToken)
			x.CFDynamic.AuthHeader = strings.TrimSpace(x.CFDynamic.AuthHeader)
			x.CFDynamic.HostFormat = strings.ToLower(strings.TrimSpace(x.CFDynamic.HostFormat))
			x.CFDynamic.PreferredIPs = normalizePreferredIPList(x.CFDynamic.PreferredIPs)
			if x.CFDynamic.Enabled == nil {
				x.CFDynamic.Enabled = c.XHTTP.CFDynamic.Enabled
			}
			if x.CFDynamic.Domain == "" {
				x.CFDynamic.Domain = c.XHTTP.CFDynamic.Domain
			}
			if x.CFDynamic.AuthToken == "" {
				x.CFDynamic.AuthToken = c.XHTTP.CFDynamic.AuthToken
			}
			if x.CFDynamic.AuthHeader == "" {
				x.CFDynamic.AuthHeader = c.XHTTP.CFDynamic.AuthHeader
			}
			if x.CFDynamic.HostFormat == "" {
				x.CFDynamic.HostFormat = c.XHTTP.CFDynamic.HostFormat
			}
			if x.CFDynamic.OriginPort == 0 {
				x.CFDynamic.OriginPort = c.XHTTP.CFDynamic.OriginPort
			}
			if len(x.CFDynamic.PreferredIPs) == 0 && len(c.XHTTP.CFDynamic.PreferredIPs) > 0 {
				x.CFDynamic.PreferredIPs = append([]string(nil), c.XHTTP.CFDynamic.PreferredIPs...)
			}
			if x.CFDynamic.AutoSelectIP == nil {
				x.CFDynamic.AutoSelectIP = c.XHTTP.CFDynamic.AutoSelectIP
			}
			if len(x.CFDynamic.Domains) == 0 && len(c.XHTTP.CFDynamic.Domains) > 0 {
				x.CFDynamic.Domains = append([]XHTTPCloudflareDomain(nil), c.XHTTP.CFDynamic.Domains...)
			}
			for i := range x.CFDynamic.Domains {
				x.CFDynamic.Domains[i].Domain = NormalizeWildcardDomain(x.CFDynamic.Domains[i].Domain)
				x.CFDynamic.Domains[i].AuthToken = strings.TrimSpace(x.CFDynamic.Domains[i].AuthToken)
				x.CFDynamic.Domains[i].AuthHeader = strings.TrimSpace(x.CFDynamic.Domains[i].AuthHeader)
				x.CFDynamic.Domains[i].HostFormat = strings.ToLower(strings.TrimSpace(x.CFDynamic.Domains[i].HostFormat))
				x.CFDynamic.Domains[i].PreferredIPs = normalizePreferredIPList(x.CFDynamic.Domains[i].PreferredIPs)
			}
			ec.XHTTP = x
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
