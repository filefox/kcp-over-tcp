// Package clash renders and serves Clash/Mihomo proxy-provider, full profile,
// and merge override YAML configurations.
package clash

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"gopkg.in/yaml.v3"

	"kot/internal/config"
	"kot/internal/proxyutil"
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

func buildProxiesAndServerIPs(cfg *config.Config, publicHost string) ([]ProxyEntry, []string, []string, error) {
	if publicHost == "" {
		if cfg.ClashProvider.PublicHost != "" {
			publicHost = cfg.ClashProvider.PublicHost
		} else if cfg.LocalIP != "" {
			publicHost = cfg.LocalIP
		}
	}

	var proxies []ProxyEntry
	var serverIPs []string
	var serverDomains []string
	seenIP := make(map[string]bool)
	seenDomain := make(map[string]bool)
	tlsFalse := false

	for _, ep := range cfg.ResolvedEndpoints() {
		if host, _, ip, err := config.ParseServerAddr(ep.ServerAddr); err == nil {
			if ip.IsValid() {
				ipStr := ip.String()
				if !seenIP[ipStr] {
					seenIP[ipStr] = true
					serverIPs = append(serverIPs, ipStr)
				}
			} else if host != "" && !seenDomain[host] {
				seenDomain[host] = true
				serverDomains = append(serverDomains, host)
			}
		}
		if ep.VLESS.Listen != "" {
			h, p, err := resolveHostAndPort(ep.VLESS.Listen, publicHost)
			if err != nil {
				return nil, nil, nil, fmt.Errorf("endpoint %q vless.listen: %w", ep.Name, err)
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
				return nil, nil, nil, fmt.Errorf("endpoint %q socks5.listen: %w", ep.Name, err)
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
				return nil, nil, nil, fmt.Errorf("endpoint %q http.listen: %w", ep.Name, err)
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
	return proxies, serverIPs, serverDomains, nil
}

// RenderProviderYAML generates a standard OpenClash / Mihomo proxy-providers YAML document
// exporting all configured VLESS and SOCKS5 client endpoints.
func RenderProviderYAML(cfg *config.Config, publicHost string) (string, error) {
	proxies, _, _, err := buildProxiesAndServerIPs(cfg, publicHost)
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
// loop-prevention DIRECT rules for every configured FakeTCP server IP or domain.
func RenderFullProfileYAML(cfg *config.Config, publicHost string) (string, error) {
	return RenderFullProfileYAMLWithIPs(cfg, publicHost, nil)
}

// RenderFullProfileYAMLWithIPs renders a complete Clash/Mihomo profile while
// preserving DOMAIN,<host>,DIRECT rules for domain endpoints and adding
// IP-CIDR,<ip>/32,DIRECT,no-resolve rules for any extra resolved server IPs.
func RenderFullProfileYAMLWithIPs(cfg *config.Config, publicHost string, extraServerIPs []string) (string, error) {
	proxies, serverIPs, serverDomains, err := buildProxiesAndServerIPs(cfg, publicHost)
	if err != nil {
		return "", err
	}
	serverIPs = mergeUniqueIPs(serverIPs, extraServerIPs)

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

	directRules, hasIPv6Server := formatServerDirectRules(serverIPs, serverDomains)
	rules := make([]string, 0, len(directRules)+9)
	rules = append(rules, directRules...)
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
	return RenderMergeYAMLWithIPs(cfg, providerURL, nil)
}

// RenderMergeYAMLWithIPs renders a Clash Merge override snippet with both
// DOMAIN and resolved IP-CIDR loop-prevention DIRECT rules.
func RenderMergeYAMLWithIPs(cfg *config.Config, providerURL string, extraServerIPs []string) (string, error) {
	_, serverIPs, serverDomains, err := buildProxiesAndServerIPs(cfg, "")
	if err != nil {
		return "", err
	}
	serverIPs = mergeUniqueIPs(serverIPs, extraServerIPs)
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
	directRules, _ := formatServerDirectRules(serverIPs, serverDomains)
	for _, r := range directRules {
		b.WriteString("  - " + r + "\n")
	}
	b.WriteString("  - IP-CIDR,127.0.0.0/8,DIRECT,no-resolve\n")
	return b.String(), nil
}

func mergeUniqueIPs(base, extra []string) []string {
	if len(extra) == 0 {
		return base
	}
	seen := make(map[string]bool, len(base)+len(extra))
	out := make([]string, 0, len(base)+len(extra))
	for _, s := range base {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	for _, s := range extra {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if ap, err := netip.ParseAddrPort(s); err == nil {
			s = ap.Addr().Unmap().String()
		} else if a, err := netip.ParseAddr(s); err == nil {
			s = a.Unmap().String()
		} else {
			continue
		}
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func formatServerDirectRules(serverIPs, serverDomains []string) ([]string, bool) {
	rules := make([]string, 0, len(serverIPs)+len(serverDomains))
	hasIPv6 := false
	for _, ipStr := range serverIPs {
		if addr, err := netip.ParseAddr(ipStr); err == nil && addr.Is6() {
			hasIPv6 = true
			rules = append(rules, fmt.Sprintf("IP-CIDR6,%s/128,DIRECT,no-resolve", addr.String()))
		} else {
			rules = append(rules, fmt.Sprintf("IP-CIDR,%s/32,DIRECT,no-resolve", ipStr))
		}
	}
	for _, d := range serverDomains {
		rules = append(rules, fmt.Sprintf("DOMAIN,%s,DIRECT", d))
	}
	return rules, hasIPv6
}

type renderedClashDocs struct {
	provider string
	profile  string
	merge    string
}

// DelayProbeResult holds the result of a real Clash-Verge/Mihomo-style HTTP
// URLTest executed through a specific kot endpoint's proxy tunnel.
type DelayProbeResult struct {
	OK         bool   `json:"ok"`
	Name       string `json:"name"`
	Delay      int64  `json:"delay"` // Clash/Mihomo-compatible alias (ms)
	LatencyMs  int64  `json:"latency_ms"`
	StatusCode int    `json:"status_code,omitempty"`
	Transport  string `json:"transport,omitempty"`
	Error      string `json:"error,omitempty"`
}

// DelayProbeFunc executes an end-to-end HTTP GET URLTest through endpointName.
type DelayProbeFunc func(ctx context.Context, endpointName, targetURL string) DelayProbeResult

// ProviderServer serves dynamically updatable Clash/OpenClash YAML endpoints,
// a read-only JSON status snapshot (/status.json), and Clash-compatible
// real-HTTP delay testing (/delay and /proxies/{name}/delay).
type ProviderServer struct {
	srv         *http.Server
	addr        net.Addr
	publicHost  string
	providerURL string
	docs        atomic.Pointer[renderedClashDocs]
	statusFn    atomic.Pointer[func() any]
	delayFn     atomic.Pointer[DelayProbeFunc]
	reloadFn    atomic.Pointer[func() error]
}

// Addr returns the listening TCP address.
func (p *ProviderServer) Addr() net.Addr {
	return p.addr
}

// SetStatusProvider registers a callback invoked on GET /status.json.
func (p *ProviderServer) SetStatusProvider(fn func() any) {
	if fn == nil {
		p.statusFn.Store(nil)
		return
	}
	p.statusFn.Store(&fn)
}

// SetDelayProber registers a callback invoked on GET /delay and GET /proxies/{name}/delay.
func (p *ProviderServer) SetDelayProber(fn DelayProbeFunc) {
	if fn == nil {
		p.delayFn.Store(nil)
		return
	}
	p.delayFn.Store(&fn)
}

// SetReloadHandler registers a loopback-only callback invoked on POST /reload
// so Windows/desktop control daemons can trigger zero-downtime hot-reload without SIGHUP.
func (p *ProviderServer) SetReloadHandler(fn func() error) {
	if fn == nil {
		p.reloadFn.Store(nil)
		return
	}
	p.reloadFn.Store(&fn)
}

// UpdateConfig re-renders /proxies.yaml, /clash.yaml, and /merge.yaml atomically.
func (p *ProviderServer) UpdateConfig(cfg *config.Config) error {
	return p.UpdateConfigWithIPs(cfg, nil)
}

// UpdateConfigWithIPs re-renders YAML docs using cfg (preserving raw domain names)
// while adding resolvedServerIPs as IP-CIDR DIRECT rules alongside DOMAIN rules.
func (p *ProviderServer) UpdateConfigWithIPs(cfg *config.Config, resolvedServerIPs []string) error {
	providerContent, err := RenderProviderYAML(cfg, p.publicHost)
	if err != nil {
		return err
	}
	profileContent, err := RenderFullProfileYAMLWithIPs(cfg, p.publicHost, resolvedServerIPs)
	if err != nil {
		return err
	}
	mergeContent, err := RenderMergeYAMLWithIPs(cfg, p.providerURL, resolvedServerIPs)
	if err != nil {
		return err
	}
	p.docs.Store(&renderedClashDocs{
		provider: providerContent,
		profile:  profileContent,
		merge:    mergeContent,
	})
	return nil
}

func (p *ProviderServer) handleStatus(w http.ResponseWriter, _ *http.Request) {
	fnPtr := p.statusFn.Load()
	if fnPtr == nil || *fnPtr == nil {
		http.Error(w, "status provider not configured", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode((*fnPtr)())
}

func (p *ProviderServer) handleDelay(w http.ResponseWriter, r *http.Request) {
	fnPtr := p.delayFn.Load()
	if fnPtr == nil || *fnPtr == nil {
		http.Error(w, "delay prober not configured", http.StatusNotFound)
		return
	}
	q := r.URL.Query()
	name := strings.TrimSpace(q.Get("name"))
	if name == "" && strings.HasPrefix(r.URL.Path, "/proxies/") && strings.HasSuffix(r.URL.Path, "/delay") {
		raw := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/proxies/"), "/delay")
		if dec, err := url.PathUnescape(raw); err == nil {
			name = strings.TrimSpace(dec)
		} else {
			name = strings.TrimSpace(raw)
		}
	}
	if name == "" {
		http.Error(w, "missing endpoint name", http.StatusBadRequest)
		return
	}
	targetURL := strings.TrimSpace(q.Get("url"))
	if targetURL == "" {
		targetURL = "http://cp.cloudflare.com/generate_204"
	}
	timeoutMs := 8000
	if rawT := strings.TrimSpace(q.Get("timeout")); rawT != "" {
		if n, err := strconv.Atoi(rawT); err == nil && n >= 1000 && n <= 25000 {
			timeoutMs = n
		}
	}
	pctx, cancel := context.WithTimeout(r.Context(), time.Duration(timeoutMs)*time.Millisecond)
	defer cancel()

	res := (*fnPtr)(pctx, name, targetURL)
	if res.Delay == 0 && res.LatencyMs > 0 {
		res.Delay = res.LatencyMs
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(res)
}

func (p *ProviderServer) handleReload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	if ip == nil || !ip.IsLoopback() {
		http.Error(w, "forbidden: loopback only", http.StatusForbidden)
		return
	}
	fnPtr := p.reloadFn.Load()
	if fnPtr == nil || *fnPtr == nil {
		http.Error(w, "reload handler not configured", http.StatusNotFound)
		return
	}
	if err := (*fnPtr)(); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"ok":true}`))
}

func (p *ProviderServer) handleProvider(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/yaml; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(p.docs.Load().provider))
}

func (p *ProviderServer) handleProfile(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/yaml; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="kot-clash.yaml"`)
	w.Header().Set("profile-update-interval", "24")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(p.docs.Load().profile))
}

func (p *ProviderServer) handleMerge(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/yaml; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(p.docs.Load().merge))
}

func serveProviderListener(srv *http.Server, ln net.Listener) {
	_ = srv.Serve(ln)
}

// StartProviderHTTP starts a Clash/OpenClash HTTP server whose rendered configs
// can be refreshed at runtime via UpdateConfig.
func StartProviderHTTP(ctx context.Context, listenAddr string, cfg *config.Config, publicHost string) (*ProviderServer, error) {
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return nil, err
	}

	hostForURL := publicHost
	if hostForURL == "" {
		hostForURL = "127.0.0.1"
	}
	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	defaultProviderURL := fmt.Sprintf("http://%s/proxies.yaml", net.JoinHostPort(hostForURL, portStr))

	ps := &ProviderServer{
		addr:        ln.Addr(),
		publicHost:  publicHost,
		providerURL: defaultProviderURL,
	}
	if err := ps.UpdateConfig(cfg); err != nil {
		_ = ln.Close()
		return nil, err
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", ps.handleProvider)
	mux.HandleFunc("/proxies.yaml", ps.handleProvider)
	mux.HandleFunc("/clash.yaml", ps.handleProfile)
	mux.HandleFunc("/profile.yaml", ps.handleProfile)
	mux.HandleFunc("/merge.yaml", ps.handleMerge)
	mux.HandleFunc("/status.json", ps.handleStatus)
	mux.HandleFunc("/delay", ps.handleDelay)
	mux.HandleFunc("/proxies/", ps.handleDelay)
	mux.HandleFunc("/reload", ps.handleReload)

	srv := &http.Server{Handler: mux}
	ps.srv = srv
	go proxyutil.CloseOnContextDone(ctx, srv)
	go serveProviderListener(srv, ln)
	return ps, nil
}

// ServeProviderHTTP serves Clash/OpenClash YAML endpoints:
//   - /proxies.yaml (and /): proxy-providers YAML fragment
//   - /clash.yaml (and /profile.yaml): complete directly-importable Clash/Mihomo profile
//   - /merge.yaml: Clash Verge Rev / Mihomo Party Merge override snippet
func ServeProviderHTTP(ctx context.Context, listenAddr string, cfg *config.Config, publicHost string) (*http.Server, net.Addr, error) {
	ps, err := StartProviderHTTP(ctx, listenAddr, cfg, publicHost)
	if err != nil {
		return nil, nil, err
	}
	return ps.srv, ps.addr, nil
}
