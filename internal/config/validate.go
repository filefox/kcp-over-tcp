package config

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"
)

func checkIntRange(name string, v, lo, hi int) error {
	if v < lo || v > hi {
		return fmt.Errorf("%s %d out of range [%d, %d]", name, v, lo, hi)
	}
	return nil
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
	if mode == "client" {
		if err := c.validateAutonomous(); err != nil {
			return err
		}
	}
	if mode == "client" && len(c.Endpoints) > 0 {
		seenListen := make(map[string]string)
		if c.ClashProvider.Listen != "" {
			seenListen[c.ClashProvider.Listen] = "clash_provider"
		}
		for _, top := range c.topLevelListeners() {
			if prev, dup := seenListen[top.addr]; dup {
				return fmt.Errorf("duplicate listen address %q shared by %q and %q", top.addr, prev, top.name)
			}
			seenListen[top.addr] = top.name
		}
		for _, ep := range c.ResolvedEndpoints() {
			if err := ep.validateSingle("client"); err != nil {
				return fmt.Errorf("endpoint %q: %w", ep.Name, err)
			}
			for _, in := range ep.inboundListeners() {
				if in.addr == "" {
					continue
				}
				if prev, dup := seenListen[in.addr]; dup {
					return fmt.Errorf("duplicate inbound listen address %q shared by %q and %q", in.addr, prev, ep.Name)
				}
				seenListen[in.addr] = ep.Name
			}
		}
		return nil
	}
	return c.validateSingle(mode)
}

func (c *Config) topLevelListeners() []inboundListener {
	var out []inboundListener
	if c.Mixed.Listen != "" {
		out = append(out, inboundListener{"mixed.listen", c.Mixed.Listen})
	}
	if c.TProxy.Enabled && c.TProxy.Listen != "" {
		out = append(out, inboundListener{"tproxy.listen", c.TProxy.Listen})
	}
	if c.TProxy.Enabled && c.TProxy.Listen6 != "" {
		out = append(out, inboundListener{"tproxy.listen6", c.TProxy.Listen6})
	}
	if c.DNS.Listen != "" && c.DNS.IsEnabled(c.TUN.Enabled) {
		out = append(out, inboundListener{"dns.listen", c.DNS.Listen})
	}
	return out
}

func (c *Config) validateAutonomous() error {
	if c.Mixed.Listen != "" {
		if _, _, err := net.SplitHostPort(c.Mixed.Listen); err != nil {
			return fmt.Errorf("invalid mixed.listen %q: %w", c.Mixed.Listen, err)
		}
	}
	if (c.Mixed.Username == "") != (c.Mixed.Password == "") {
		return errors.New("mixed.username and mixed.password must both be set or both be empty")
	}
	if c.Mixed.UUID != "" {
		if _, err := ParseUUID(c.Mixed.UUID); err != nil {
			return fmt.Errorf("invalid mixed.uuid: %w", err)
		}
	}
	if c.TUN.Enabled {
		if c.TUN.Address != "" {
			if _, err := netip.ParsePrefix(c.TUN.Address); err != nil {
				return fmt.Errorf("invalid tun.address %q: %w", c.TUN.Address, err)
			}
		}
		if c.TUN.Address6 != "" {
			if _, err := netip.ParsePrefix(c.TUN.Address6); err != nil {
				return fmt.Errorf("invalid tun.address6 %q: %w", c.TUN.Address6, err)
			}
		}
		if c.TUN.MTU != 0 {
			if err := checkIntRange("tun.mtu", c.TUN.MTU, 1280, 65535); err != nil {
				return err
			}
		}
		for _, cidr := range c.TUN.ExcludedCIDRs {
			if _, err := netip.ParsePrefix(strings.TrimSpace(cidr)); err != nil {
				return fmt.Errorf("invalid tun.excluded_cidrs entry %q: %w", cidr, err)
			}
		}
	}
	if c.TProxy.Enabled {
		if c.TProxy.Listen != "" {
			if _, _, err := net.SplitHostPort(c.TProxy.Listen); err != nil {
				return fmt.Errorf("invalid tproxy.listen %q: %w", c.TProxy.Listen, err)
			}
		}
		if c.TProxy.Listen6 != "" {
			if _, _, err := net.SplitHostPort(c.TProxy.Listen6); err != nil {
				return fmt.Errorf("invalid tproxy.listen6 %q: %w", c.TProxy.Listen6, err)
			}
		}
		for _, cidr := range c.TProxy.ExcludedCIDRs {
			if _, err := netip.ParsePrefix(strings.TrimSpace(cidr)); err != nil {
				return fmt.Errorf("invalid tproxy.excluded_cidrs entry %q: %w", cidr, err)
			}
		}
	}
	if c.DNS.Listen != "" {
		if _, _, err := net.SplitHostPort(c.DNS.Listen); err != nil {
			return fmt.Errorf("invalid dns.listen %q: %w", c.DNS.Listen, err)
		}
	}
	if c.DNS.FakeIPRange != "" {
		if p, err := netip.ParsePrefix(c.DNS.FakeIPRange); err != nil || !p.Addr().Is4() {
			return fmt.Errorf("invalid dns.fake_ip_range %q: must be IPv4 CIDR", c.DNS.FakeIPRange)
		}
	}
	if c.DNS.FakeIPRange6 != "" {
		if p, err := netip.ParsePrefix(c.DNS.FakeIPRange6); err != nil || !p.Addr().Is6() {
			return fmt.Errorf("invalid dns.fake_ip_range6 %q: must be IPv6 CIDR", c.DNS.FakeIPRange6)
		}
	}
	if c.DNS.CacheSize < 0 {
		return errors.New("dns.cache_size must be >= 0")
	}
	switch c.Routing.Mode {
	case "", "rule", "global", "direct":
	default:
		return fmt.Errorf("unsupported routing.mode %q: must be rule, global, or direct", c.Routing.Mode)
	}
	switch c.Routing.Balancer {
	case "", "auto", "fallback", "round-robin":
	default:
		return fmt.Errorf("unsupported routing.balancer %q: must be auto, fallback, or round-robin", c.Routing.Balancer)
	}
	for _, list := range [][]string{c.Routing.DirectCIDRs, c.Routing.ProxyCIDRs, c.Routing.BlockCIDRs} {
		for _, cidr := range list {
			if _, err := netip.ParsePrefix(strings.TrimSpace(cidr)); err != nil {
				return fmt.Errorf("invalid routing CIDR %q: %w", cidr, err)
			}
		}
	}
	return nil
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
	if err := c.validateTransports(mode); err != nil {
		return err
	}
	if err := c.validateKCP(); err != nil {
		return err
	}
	tunnelIP, err := c.validateTunnelAddr(mode)
	if err != nil {
		return err
	}
	maxMTU := c.maxAllowedMTU(tunnelIP.Is6())
	if err := checkIntRange("kcp.mtu", c.KCP.MTU, MinKCPMTU, maxMTU); err != nil {
		return err
	}
	if err := c.validateTLS(mode); err != nil {
		return err
	}
	if err := c.validateNetwork(tunnelIP); err != nil {
		return err
	}
	if mode == "client" {
		return c.validateInbounds()
	}
	return nil
}

func (c *Config) validateKCP() error {
	switch c.KCP.Mode {
	case "fast", "fast2", "fast3", "normal", "brutal":
	default:
		return fmt.Errorf("unsupported kcp.mode %q: must be fast, fast2, fast3, normal, or brutal", c.KCP.Mode)
	}
	ranges := []struct {
		name      string
		v, lo, hi int
	}{
		{"stripe_conns", int(c.StripeConns), 0, 8},
		{"kcp.interval", c.KCP.Interval, 0, 1000},
		{"kcp.bandwidth_mbps", c.KCP.BandwidthMbps, 0, 10000},
		{"kcp.max_bandwidth_mbps", c.KCP.MaxBandwidthMbps, 0, 10000},
		{"kcp.max_down_bandwidth_mbps", c.KCP.MaxDownBandwidthMbps, 0, 10000},
		{"kcp.max_up_bandwidth_mbps", c.KCP.MaxUpBandwidthMbps, 0, 10000},
		{"kcp.brutal_burst_kb", c.KCP.BrutalBurstKB, 0, 4096},
	}
	for _, r := range ranges {
		if err := checkIntRange(r.name, r.v, r.lo, r.hi); err != nil {
			return err
		}
	}
	if c.KCP.BrutalMaxLoss < 0 || c.KCP.BrutalMaxLoss > 0.80 {
		return fmt.Errorf("kcp.brutal_max_loss %.2f out of range [0, 0.80]", c.KCP.BrutalMaxLoss)
	}
	if c.KCP.DataShards < 0 || c.KCP.ParityShards < 0 {
		return errors.New("kcp.data_shards and kcp.parity_shards must be >= 0")
	}
	if (c.KCP.DataShards == 0) != (c.KCP.ParityShards == 0) {
		return errors.New("kcp.data_shards and kcp.parity_shards must both be 0 or both > 0")
	}
	if c.KCP.SndWnd <= 0 || c.KCP.RcvWnd <= 0 {
		return errors.New("kcp.sndwnd and kcp.rcvwnd must be > 0")
	}
	return nil
}

func (c *Config) validateTransports(mode string) error {
	if mode == "client" {
		switch c.Transport {
		case "", "auto", "faketcp", "udp", "xhttp":
		default:
			return fmt.Errorf("unsupported transport %q: must be auto, faketcp, udp, or xhttp", c.Transport)
		}
	} else {
		for _, tx := range c.Transports {
			switch tx {
			case "auto", "faketcp", "udp", "xhttp":
			default:
				return fmt.Errorf("unsupported server transport %q: must be auto, faketcp, udp, or xhttp", tx)
			}
		}
	}
	if c.PortHop.MinInterval < 0 || c.PortHop.MaxInterval < 0 {
		return errors.New("port_hop intervals must be >= 0")
	}
	if c.PortHop.MaxInterval > 0 && c.PortHop.MinInterval > c.PortHop.MaxInterval {
		return errors.New("port_hop.min_interval must be <= port_hop.max_interval")
	}
	if err := checkIntRange("port_hop.max_bytes_mb", c.PortHop.MaxBytesMB, 0, 4096); err != nil {
		return err
	}
	switch c.Datagram.FEC {
	case "", "auto", "on", "off":
	default:
		return fmt.Errorf("unsupported datagram.fec %q: must be auto, on, or off", c.Datagram.FEC)
	}
	if c.Datagram.NATTimeout < 0 {
		return errors.New("datagram.nat_timeout must be >= 0")
	}
	if err := checkIntRange("udp.max_bind_ports", c.UDP.MaxBindPorts, 1, 256); err != nil {
		return err
	}
	if c.XHTTP.Listen != "" && mode == "server" {
		if _, _, err := net.SplitHostPort(c.XHTTP.Listen); err != nil {
			return fmt.Errorf("invalid xhttp.listen %q: %w", c.XHTTP.Listen, err)
		}
	}
	if c.XHTTP.Path != "" && !strings.HasPrefix(c.XHTTP.Path, "/") {
		return fmt.Errorf("xhttp.path %q must start with '/'", c.XHTTP.Path)
	}
	if c.XHTTP.Proxy != "" {
		u, err := url.Parse(c.XHTTP.Proxy)
		if err != nil || u.Host == "" {
			return fmt.Errorf("invalid xhttp.proxy %q: must be a valid URL with host", c.XHTTP.Proxy)
		}
		switch strings.ToLower(u.Scheme) {
		case "http", "https", "socks5", "socks5h":
		default:
			return fmt.Errorf("unsupported xhttp.proxy scheme %q: must be http, https, socks5, or socks5h", u.Scheme)
		}
	}
	if mode == "client" {
		if err := validateCFDynamicConfig(c.XHTTP.CFDynamic); err != nil {
			return err
		}
	}
	return nil
}

func isValidHTTPHeaderName(name string) bool {
	if name == "" || len(name) > 64 {
		return false
	}
	for i := 0; i < len(name); i++ {
		ch := name[i]
		isAlpha := (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z')
		isDigit := ch >= '0' && ch <= '9'
		if !isAlpha && !isDigit && ch != '-' && ch != '_' {
			return false
		}
	}
	return true
}

func validateCFDomainName(raw string) error {
	domain := NormalizeWildcardDomain(raw)
	if len(domain) > 237 {
		return fmt.Errorf("invalid xhttp.cf_dynamic.domain %q: exceeds maximum length 237", raw)
	}
	if strings.ContainsAny(domain, " \t\r\n/:*@?#") || !strings.Contains(domain, ".") {
		return fmt.Errorf("invalid xhttp.cf_dynamic.domain %q: must be a bare domain name (e.g. \"example.com\")", raw)
	}
	for _, label := range strings.Split(domain, ".") {
		if len(label) == 0 || len(label) > 63 {
			return fmt.Errorf("invalid xhttp.cf_dynamic.domain %q: invalid label length", raw)
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return fmt.Errorf("invalid xhttp.cf_dynamic.domain %q: label cannot start or end with '-'", raw)
		}
		for i := 0; i < len(label); i++ {
			ch := label[i]
			if !((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-') {
				return fmt.Errorf("invalid xhttp.cf_dynamic.domain %q: invalid character %q", raw, ch)
			}
		}
	}
	return nil
}

func validateCFDynamicFields(hostFormat, authHeader string, preferredIPs []string) error {
	switch strings.ToLower(strings.TrimSpace(hostFormat)) {
	case "", "masked", "dashed":
	default:
		return fmt.Errorf("unsupported xhttp.cf_dynamic.host_format %q: must be masked or dashed", hostFormat)
	}
	if h := strings.TrimSpace(authHeader); h != "" && !isValidHTTPHeaderName(h) {
		return fmt.Errorf("invalid xhttp.cf_dynamic.auth_header %q: must contain only [A-Za-z0-9-_]", authHeader)
	}
	for _, raw := range preferredIPs {
		entry := strings.TrimSpace(raw)
		if entry == "" {
			continue
		}
		if _, _, _, err := ParseServerAddr(entry); err != nil {
			return fmt.Errorf("invalid xhttp.cf_dynamic.preferred_ips entry %q: %w", raw, err)
		}
	}
	return nil
}

func validateCFDynamicConfig(cf XHTTPCloudflareConfig) error {
	if err := validateCFDynamicFields(cf.HostFormat, cf.AuthHeader, cf.PreferredIPs); err != nil {
		return err
	}
	if d := NormalizeWildcardDomain(cf.Domain); d != "" {
		if err := validateCFDomainName(cf.Domain); err != nil {
			return err
		}
	}
	for _, item := range cf.Domains {
		if err := validateCFDynamicFields(item.HostFormat, item.AuthHeader, item.PreferredIPs); err != nil {
			return err
		}
		if err := validateCFDomainName(item.Domain); err != nil {
			return err
		}
	}
	if !cf.IsEnabled() {
		return nil
	}
	resolved := cf.ResolvedDomains()
	if len(resolved) == 0 {
		return errors.New("xhttp.cf_dynamic.domain (or domains) is required when xhttp.cf_dynamic.enabled is true")
	}
	for _, item := range resolved {
		if err := validateCFDomainName(item.Domain); err != nil {
			return err
		}
		if strings.TrimSpace(item.AuthToken) == "" {
			return fmt.Errorf("xhttp.cf_dynamic.auth_token is required for domain %q when xhttp.cf_dynamic.enabled is true", item.Domain)
		}
	}
	return nil
}

func (c *Config) validateTunnelAddr(mode string) (netip.Addr, error) {
	if mode == "client" {
		_, port, ip, err := ParseServerAddr(c.ServerAddr)
		if err != nil {
			return netip.Addr{}, fmt.Errorf("invalid server_addr: %w", err)
		}
		if len(c.ServerPorts) > 0 {
			if _, err := c.ResolvedServerPortRanges(port); err != nil {
				return netip.Addr{}, fmt.Errorf("invalid server_ports: %w", err)
			}
		}
		return ip, nil
	}
	ip, _, err := c.ResolvedListenAddrPortRanges()
	if err != nil {
		return netip.Addr{}, fmt.Errorf("invalid listen config: %w", err)
	}
	return ip, nil
}

func (c *Config) validateTLS(mode string) error {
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
	return nil
}

func (c *Config) validateNetwork(tunnelIP netip.Addr) error {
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
	return nil
}

func (c *Config) validateInbounds() error {
	listeners := c.inboundListeners()
	seenLocal := make(map[string]string, len(listeners))
	for _, in := range listeners {
		if in.addr == "" {
			continue
		}
		if _, _, err := net.SplitHostPort(in.addr); err != nil {
			return fmt.Errorf("invalid %s %q: %w", in.name, in.addr, err)
		}
		if prev, dup := seenLocal[in.addr]; dup {
			return fmt.Errorf("duplicate inbound listen address %q shared by %s and %s", in.addr, prev, in.name)
		}
		seenLocal[in.addr] = in.name
	}
	if len(seenLocal) == 0 && !c.HasAutonomousInbound() {
		return errors.New("at least one inbound (socks5.listen, http.listen, vless.listen, forward.listen, mixed.listen, tun.enabled, or tproxy.enabled) must be configured")
	}
	if c.VLESS.Listen != "" {
		if _, err := ParseUUID(c.VLESS.UUID); err != nil {
			return fmt.Errorf("invalid vless.uuid: %w", err)
		}
	}
	if c.Forward.Listen != "" {
		if _, _, err := net.SplitHostPort(c.Forward.Target); err != nil {
			return fmt.Errorf("invalid forward.target %q: %w", c.Forward.Target, err)
		}
	}
	return nil
}

// ValidateResolvedMTU checks kcp.mtu against the resolved server IP family
// (needed when a domain endpoint resolves to IPv6, which has a smaller max MTU).
func (c *Config) ValidateResolvedMTU(serverIP netip.Addr) error {
	maxMTU := c.maxAllowedMTU(serverIP.IsValid() && serverIP.Unmap().Is6())
	if c.KCP.MTU < MinKCPMTU || c.KCP.MTU > maxMTU {
		return fmt.Errorf("kcp.mtu %d out of range [%d, %d] for resolved server %s", c.KCP.MTU, MinKCPMTU, maxMTU, serverIP)
	}
	return nil
}
