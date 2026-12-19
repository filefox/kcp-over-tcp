package clash

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"kcp-over-tcp/internal/config"
)

type ProviderDoc struct {
	Proxies []ProxyEntry `yaml:"proxies"`
}

type ProxyEntry struct {
	Name     string `yaml:"name"`
	Type     string `yaml:"type"`
	Server   string `yaml:"server"`
	Port     int    `yaml:"port"`
	UUID     string `yaml:"uuid,omitempty"`
	UDP      bool   `yaml:"udp"`
	TLS      *bool  `yaml:"tls,omitempty"`
	Network  string `yaml:"network,omitempty"`
	Username string `yaml:"username,omitempty"`
	Password string `yaml:"password,omitempty"`
}

type ProxyGroup struct {
	Name      string   `yaml:"name"`
	Type      string   `yaml:"type"`
	Proxies   []string `yaml:"proxies"`
	URL       string   `yaml:"url,omitempty"`
	Interval  int      `yaml:"interval,omitempty"`
	Tolerance int      `yaml:"tolerance,omitempty"`
}

type FullProfileDoc struct {
	MixedPort   int          `yaml:"mixed-port"`
	AllowLan    bool         `yaml:"allow-lan"`
	Mode        string       `yaml:"mode"`
	LogLevel    string       `yaml:"log-level"`
	IPv6        bool         `yaml:"ipv6"`
	Proxies     []ProxyEntry `yaml:"proxies"`
	ProxyGroups []ProxyGroup `yaml:"proxy-groups"`
	Rules       []string     `yaml:"rules"`
}

func resolveHostAndPort(listenAddr, publicHost string) (string, int, error) {
	host, portStr, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return "", 0, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return "", 0, err
	}
	if publicHost != "" {
		host = publicHost
	} else if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	return host, port, nil
}

func buildProxiesAndServerIPs(cfg *config.Config, publicHost string) ([]ProxyEntry, []string, error) {
	if publicHost == "" {
		if cfg.ClashProvider.PublicHost != "" {
			publicHost = cfg.ClashProvider.PublicHost
		} else if cfg.LocalIP != "" {
			publicHost = cfg.LocalIP
		}
	}

	var proxies []ProxyEntry
	var serverIPs []string
	seenIP := make(map[string]bool)
	tlsFalse := false

	for _, ep := range cfg.ResolvedEndpoints() {
		if host, _, err := net.SplitHostPort(ep.ServerAddr); err == nil {
			if ip, err := netip.ParseAddr(host); err == nil {
				ipStr := ip.Unmap().String()
				if !seenIP[ipStr] {
					seenIP[ipStr] = true
					serverIPs = append(serverIPs, ipStr)
				}
			}
		}
		if ep.VLESS.Listen != "" {
			h, p, err := resolveHostAndPort(ep.VLESS.Listen, publicHost)
			if err != nil {
				return nil, nil, fmt.Errorf("endpoint %q vless.listen: %w", ep.Name, err)
			}
			proxies = append(proxies, ProxyEntry{
				Name:    ep.Name,
				Type:    "vless",
				Server:  h,
				Port:    p,
				UUID:    ep.VLESS.UUID,
				UDP:     true,
				TLS:     &tlsFalse,
				Network: "tcp",
			})
		}
		if ep.SOCKS5.Listen != "" {
			h, p, err := resolveHostAndPort(ep.SOCKS5.Listen, publicHost)
			if err != nil {
				return nil, nil, fmt.Errorf("endpoint %q socks5.listen: %w", ep.Name, err)
			}
			name := ep.Name
			if ep.VLESS.Listen != "" {
				name = ep.Name + "-socks5"
			}
			proxies = append(proxies, ProxyEntry{
				Name:     name,
				Type:     "socks5",
				Server:   h,
				Port:     p,
				UDP:      true,
				Username: ep.SOCKS5.Username,
				Password: ep.SOCKS5.Password,
			})
		}
		if ep.HTTP.Listen != "" && ep.VLESS.Listen == "" && ep.SOCKS5.Listen == "" {
			h, p, err := resolveHostAndPort(ep.HTTP.Listen, publicHost)
			if err != nil {
				return nil, nil, fmt.Errorf("endpoint %q http.listen: %w", ep.Name, err)
			}
			proxies = append(proxies, ProxyEntry{
				Name:     ep.Name,
				Type:     "http",
				Server:   h,
				Port:     p,
				UDP:      false,
				Username: ep.HTTP.Username,
				Password: ep.HTTP.Password,
			})
		}
	}
	return proxies, serverIPs, nil
}

// RenderProviderYAML generates a standard OpenClash / Mihomo proxy-providers YAML document
// exporting all configured VLESS and SOCKS5 client endpoints.
func RenderProviderYAML(cfg *config.Config, publicHost string) (string, error) {
	proxies, _, err := buildProxiesAndServerIPs(cfg, publicHost)
	if err != nil {
		return "", err
	}
	out, err := yaml.Marshal(&ProviderDoc{Proxies: proxies})
	if err != nil {
		return "", err
	}
	return string(out), nil
}

// RenderFullProfileYAML generates a complete, immediately importable Clash Verge Rev /
// Mihomo Party / FlClash profile containing all FakeTCP endpoints, proxy groups, and
// loop-prevention DIRECT rules for every configured FakeTCP server IP.
func RenderFullProfileYAML(cfg *config.Config, publicHost string) (string, error) {
	proxies, serverIPs, err := buildProxiesAndServerIPs(cfg, publicHost)
	if err != nil {
		return "", err
	}

	proxyNames := make([]string, 0, len(proxies))
	for _, p := range proxies {
		proxyNames = append(proxyNames, p.Name)
	}

	var groups []ProxyGroup
	if len(proxyNames) > 1 {
		selectList := append([]string{"♻️ Auto"}, proxyNames...)
		selectList = append(selectList, "DIRECT")
		groups = []ProxyGroup{
			{
				Name:    "🚀 FakeTCP",
				Type:    "select",
				Proxies: selectList,
			},
			{
				Name:      "♻️ Auto",
				Type:      "url-test",
				Proxies:   proxyNames,
				URL:       "http://cp.cloudflare.com/generate_204",
				Interval:  300,
				Tolerance: 50,
			},
		}
	} else {
		selectList := append([]string{}, proxyNames...)
		selectList = append(selectList, "DIRECT")
		groups = []ProxyGroup{
			{
				Name:    "🚀 FakeTCP",
				Type:    "select",
				Proxies: selectList,
			},
		}
	}

	rules := make([]string, 0, len(serverIPs)+9)
	hasIPv6Server := false
	for _, ipStr := range serverIPs {
		if addr, err := netip.ParseAddr(ipStr); err == nil && addr.Is6() {
			hasIPv6Server = true
			rules = append(rules, fmt.Sprintf("IP-CIDR6,%s/128,DIRECT,no-resolve", addr.String()))
		} else {
			rules = append(rules, fmt.Sprintf("IP-CIDR,%s/32,DIRECT,no-resolve", ipStr))
		}
	}
	rules = append(rules,
		"IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
		"IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
		"IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
		"IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
	)
	if hasIPv6Server {
		rules = append(rules,
			"IP-CIDR6,::1/128,DIRECT,no-resolve",
			"IP-CIDR6,fc00::/7,DIRECT,no-resolve",
			"IP-CIDR6,fe80::/10,DIRECT,no-resolve",
		)
	}
	rules = append(rules, "MATCH,🚀 FakeTCP")

	doc := FullProfileDoc{
		MixedPort:   7897,
		AllowLan:    false,
		Mode:        "rule",
		LogLevel:    "info",
		IPv6:        hasIPv6Server,
		Proxies:     proxies,
		ProxyGroups: groups,
		Rules:       rules,
	}
	out, err := yaml.Marshal(&doc)
	if err != nil {
		return "", err
	}
	return string(out), nil
}

// RenderMergeYAML generates a Clash Verge Rev / Mihomo Party Merge override snippet
// that injects the local FakeTCP proxy-provider and loop-prevention DIRECT rules into
// an existing Clash subscription.
func RenderMergeYAML(cfg *config.Config, providerURL string) (string, error) {
	_, serverIPs, err := buildProxiesAndServerIPs(cfg, "")
	if err != nil {
		return "", err
	}
	if providerURL == "" {
		providerURL = "http://127.0.0.1:18080/proxies.yaml"
	}

	var b strings.Builder
	b.WriteString("# Clash Verge Rev / Mihomo Party Merge (覆写) 配置片段\n")
	b.WriteString("# 将此内容粘贴到现有订阅的 Merge / 全局扩展配置中，即可把 FakeTCP 节点合并进现有订阅\n")
	b.WriteString("proxy-providers:\n")
	b.WriteString("  kcp-faketcp:\n")
	b.WriteString("    type: http\n")
	b.WriteString("    url: " + providerURL + "\n")
	b.WriteString("    interval: 600\n")
	b.WriteString("    path: ./providers/kcp-faketcp.yaml\n")
	b.WriteString("    health-check:\n")
	b.WriteString("      enable: true\n")
	b.WriteString("      url: http://cp.cloudflare.com/generate_204\n")
	b.WriteString("      interval: 300\n\n")
	b.WriteString("prepend-proxy-groups:\n")
	b.WriteString("  - name: 🚀 FakeTCP\n")
	b.WriteString("    type: select\n")
	b.WriteString("    use:\n")
	b.WriteString("      - kcp-faketcp\n\n")
	b.WriteString("prepend-rules:\n")
	for _, ipStr := range serverIPs {
		if addr, err := netip.ParseAddr(ipStr); err == nil && addr.Is6() {
			b.WriteString(fmt.Sprintf("  - IP-CIDR6,%s/128,DIRECT,no-resolve\n", addr.String()))
		} else {
			b.WriteString(fmt.Sprintf("  - IP-CIDR,%s/32,DIRECT,no-resolve\n", ipStr))
		}
	}
	b.WriteString("  - IP-CIDR,127.0.0.0/8,DIRECT,no-resolve\n")
	return b.String(), nil
}

// ServeProviderHTTP serves Clash/OpenClash YAML endpoints:
//   - /proxies.yaml (and /): proxy-providers YAML fragment
//   - /clash.yaml (and /profile.yaml): complete directly-importable Clash/Mihomo profile
//   - /merge.yaml: Clash Verge Rev / Mihomo Party Merge override snippet
func ServeProviderHTTP(ctx context.Context, listenAddr string, cfg *config.Config, publicHost string) (*http.Server, net.Addr, error) {
	providerContent, err := RenderProviderYAML(cfg, publicHost)
	if err != nil {
		return nil, nil, err
	}
	profileContent, err := RenderFullProfileYAML(cfg, publicHost)
	if err != nil {
		return nil, nil, err
	}
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return nil, nil, err
	}

	hostForURL := publicHost
	if hostForURL == "" {
		hostForURL = "127.0.0.1"
	}
	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	defaultProviderURL := fmt.Sprintf("http://%s/proxies.yaml", net.JoinHostPort(hostForURL, portStr))
	mergeContent, err := RenderMergeYAML(cfg, defaultProviderURL)
	if err != nil {
		_ = ln.Close()
		return nil, nil, err
	}

	mux := http.NewServeMux()
	providerHandler := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/yaml; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(providerContent))
	}
	profileHandler := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/yaml; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="kcp-over-tcp-clash.yaml"`)
		w.Header().Set("profile-update-interval", "24")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(profileContent))
	}
	mergeHandler := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/yaml; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(mergeContent))
	}
	mux.HandleFunc("/", providerHandler)
	mux.HandleFunc("/proxies.yaml", providerHandler)
	mux.HandleFunc("/clash.yaml", profileHandler)
	mux.HandleFunc("/profile.yaml", profileHandler)
	mux.HandleFunc("/merge.yaml", mergeHandler)

	srv := &http.Server{Handler: mux}
	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()
	go func() {
		_ = srv.Serve(ln)
	}()
	return srv, ln.Addr(), nil
}
