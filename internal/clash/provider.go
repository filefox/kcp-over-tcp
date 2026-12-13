package clash

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"strconv"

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

// RenderProviderYAML generates a standard OpenClash / Mihomo proxy-providers YAML document
// exporting all configured VLESS and SOCKS5 client endpoints.
func RenderProviderYAML(cfg *config.Config, publicHost string) (string, error) {
	if publicHost == "" {
		if cfg.ClashProvider.PublicHost != "" {
			publicHost = cfg.ClashProvider.PublicHost
		} else if cfg.LocalIP != "" {
			publicHost = cfg.LocalIP
		}
	}

	var doc ProviderDoc
	tlsFalse := false
	for _, ep := range cfg.ResolvedEndpoints() {
		if ep.VLESS.Listen != "" {
			h, p, err := resolveHostAndPort(ep.VLESS.Listen, publicHost)
			if err != nil {
				return "", fmt.Errorf("endpoint %q vless.listen: %w", ep.Name, err)
			}
			doc.Proxies = append(doc.Proxies, ProxyEntry{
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
				return "", fmt.Errorf("endpoint %q socks5.listen: %w", ep.Name, err)
			}
			name := ep.Name
			if ep.VLESS.Listen != "" {
				name = ep.Name + "-socks5"
			}
			doc.Proxies = append(doc.Proxies, ProxyEntry{
				Name:     name,
				Type:     "socks5",
				Server:   h,
				Port:     p,
				UDP:      true,
				Username: ep.SOCKS5.Username,
				Password: ep.SOCKS5.Password,
			})
		}
	}

	out, err := yaml.Marshal(&doc)
	if err != nil {
		return "", err
	}
	return string(out), nil
}

// ServeProviderHTTP serves the rendered OpenClash proxy-provider YAML at /proxies.yaml (and /).
func ServeProviderHTTP(ctx context.Context, listenAddr string, cfg *config.Config, publicHost string) (*http.Server, net.Addr, error) {
	content, err := RenderProviderYAML(cfg, publicHost)
	if err != nil {
		return nil, nil, err
	}
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return nil, nil, err
	}

	mux := http.NewServeMux()
	handler := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/yaml; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(content))
	}
	mux.HandleFunc("/", handler)
	mux.HandleFunc("/proxies.yaml", handler)
	mux.HandleFunc("/clash.yaml", handler)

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
