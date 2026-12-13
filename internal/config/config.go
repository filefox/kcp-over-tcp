package config

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	DefaultCipher            = "aes-256-gcm"
	DefaultKCPMode           = "fast2"
	DefaultKCPMTU            = 1350
	MinKCPMTU                = 256
	MaxPlaintextMTU          = 1435
	TLSExtraOverhead         = 4 // TLS 1.3 Record (5B) vs native FrameType (1B)
	FECHeaderOverhead        = 8
	DefaultTLSSNI            = "www.microsoft.com"
	DefaultTLSFingerprint    = "chrome"
	DefaultSndWnd            = 1024
	DefaultRcvWnd            = 1024
	DefaultConnNum           = 1
	DefaultKeepaliveInterval = 20 * time.Second
	DefaultSessionTimeout    = 90 * time.Second
	DefaultPendingLimit      = 4096
	DefaultPendingTimeout    = 5 * time.Second
	DefaultSOCKS5Listen      = "127.0.0.1:1080"
)

type Config struct {
	Mode              string        `yaml:"mode"`
	PSK               string        `yaml:"psk"`
	Cipher            string        `yaml:"cipher"`
	Interface         string        `yaml:"interface"`
	LocalIP           string        `yaml:"local_ip"`
	GatewayMAC        string        `yaml:"gateway_mac"`
	ServerAddr        string        `yaml:"server_addr"`
	ListenAddr        string        `yaml:"listen_addr"`
	VerifyChecksum    *bool         `yaml:"verify_checksum"`
	KeepaliveInterval time.Duration `yaml:"keepalive_interval"`
	SessionTimeout    time.Duration `yaml:"session_timeout"`
	PendingLimit      int           `yaml:"pending_limit"`
	PendingTimeout    time.Duration `yaml:"pending_timeout"`
	ConnNum           int           `yaml:"conn_num"`
	TLS               TLSConfig     `yaml:"tls"`
	KCP               KCPConfig     `yaml:"kcp"`
	SOCKS5            SOCKS5Config  `yaml:"socks5"`
}

type TLSConfig struct {
	Enabled     bool     `yaml:"enabled"`
	SNI         string   `yaml:"sni"`
	ServerNames []string `yaml:"server_names"`
	ALPN        []string `yaml:"alpn"`
	Fingerprint string   `yaml:"fingerprint"`
}

type KCPConfig struct {
	Mode         string `yaml:"mode"`
	MTU          int    `yaml:"mtu"`
	SndWnd       int    `yaml:"sndwnd"`
	RcvWnd       int    `yaml:"rcvwnd"`
	DataShards   int    `yaml:"data_shards"`
	ParityShards int    `yaml:"parity_shards"`
}

type SOCKS5Config struct {
	Listen   string `yaml:"listen"`
	Username string `yaml:"username"`
	Password string `yaml:"password"`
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
	if c.ConnNum == 0 {
		c.ConnNum = DefaultConnNum
	}
	if c.KCP.Mode == "" {
		c.KCP.Mode = DefaultKCPMode
	}
	if c.KCP.MTU == 0 {
		c.KCP.MTU = DefaultKCPMTU
	}
	if c.KCP.SndWnd == 0 {
		c.KCP.SndWnd = DefaultSndWnd
	}
	if c.KCP.RcvWnd == 0 {
		c.KCP.RcvWnd = DefaultRcvWnd
	}
	if c.SOCKS5.Listen == "" {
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

func (c *Config) VerifyChecksumEnabled() bool {
	if c.VerifyChecksum == nil {
		return true
	}
	return *c.VerifyChecksum
}

func (c *Config) Validate(mode string) error {
	if mode == "" {
		mode = c.Mode
	}
	if mode != "client" && mode != "server" {
		return fmt.Errorf("invalid mode %q: must be client or server", mode)
	}
	if strings.TrimSpace(c.PSK) == "" {
		return errors.New("psk is required")
	}
	switch c.Cipher {
	case "aes-256-gcm", "chacha20-poly1305":
	default:
		return fmt.Errorf("unsupported cipher %q: must be aes-256-gcm or chacha20-poly1305", c.Cipher)
	}
	switch c.KCP.Mode {
	case "fast", "fast2", "fast3", "normal":
	default:
		return fmt.Errorf("unsupported kcp.mode %q: must be fast, fast2, fast3, or normal", c.KCP.Mode)
	}
	if c.KCP.DataShards < 0 || c.KCP.ParityShards < 0 {
		return errors.New("kcp.data_shards and kcp.parity_shards must be >= 0")
	}
	if (c.KCP.DataShards == 0) != (c.KCP.ParityShards == 0) {
		return errors.New("kcp.data_shards and kcp.parity_shards must both be 0 or both > 0")
	}
	maxMTU := MaxPlaintextMTU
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
	if c.ConnNum <= 0 {
		return errors.New("conn_num must be > 0")
	}
	if c.LocalIP != "" {
		ip := net.ParseIP(c.LocalIP)
		if ip == nil || ip.To4() == nil {
			return fmt.Errorf("local_ip %q must be a valid IPv4 address", c.LocalIP)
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

	if mode == "client" {
		if _, _, err := ParseIPv4HostPort(c.ServerAddr); err != nil {
			return fmt.Errorf("invalid server_addr: %w", err)
		}
		if _, _, err := net.SplitHostPort(c.SOCKS5.Listen); err != nil {
			return fmt.Errorf("invalid socks5.listen %q: %w", c.SOCKS5.Listen, err)
		}
	} else {
		if _, _, err := ParseIPv4HostPort(c.ListenAddr); err != nil {
			return fmt.Errorf("invalid listen_addr: %w", err)
		}
	}
	return nil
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
