//go:build android || (linux && !cgo)

package main

import (
	"context"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"time"
)

var (
	androidDNSIdx     atomic.Uint32
	androidDNSServers = defaultAndroidDNSServers()
)

func defaultAndroidDNSServers() []string {
	if raw := strings.TrimSpace(os.Getenv("KOT_DNS_SERVERS")); raw != "" {
		var out []string
		for _, p := range strings.Split(raw, ",") {
			addr := strings.TrimSpace(p)
			if addr == "" {
				continue
			}
			if _, _, err := net.SplitHostPort(addr); err != nil {
				addr = net.JoinHostPort(addr, "53")
			}
			out = append(out, addr)
		}
		if len(out) > 0 {
			return out
		}
	}
	return []string{"223.5.5.5:53", "119.29.29.29:53", "8.8.8.8:53", "1.1.1.1:53"}
}

func hasResolvConf() bool {
	b, err := os.ReadFile("/etc/resolv.conf")
	if err != nil {
		return false
	}
	return strings.Contains(string(b), "nameserver")
}

func init() {
	// Android 14+ stores system CA certificates under /apex/com.android.conscrypt/cacerts.
	// Setting SSL_CERT_DIR here ensures pure-Go TLS verification (DoH, kot update, XHTTP)
	// works on Android 14/15/16 across both arm64 and x86_64 builds.
	if os.Getenv("SSL_CERT_DIR") == "" {
		var certDirs []string
		for _, d := range []string{"/apex/com.android.conscrypt/cacerts", "/system/etc/security/cacerts"} {
			if fi, err := os.Stat(d); err == nil && fi.IsDir() {
				certDirs = append(certDirs, d)
			}
		}
		if len(certDirs) > 0 {
			_ = os.Setenv("SSL_CERT_DIR", strings.Join(certDirs, ":"))
		}
	}

	// Android has no /etc/resolv.conf; pure-Go (CGO_ENABLED=0) builds would
	// otherwise send every DNS lookup (e.g. saas.sin.fan, server domains) to
	// 127.0.0.1:53 and time out.
	if hasResolvConf() {
		return
	}
	net.DefaultResolver = &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			servers := androidDNSServers
			idx := int(androidDNSIdx.Add(1)-1) % len(servers)
			proto := "udp"
			if strings.HasPrefix(network, "tcp") {
				proto = "tcp"
			}
			d := net.Dialer{Timeout: 2 * time.Second}
			return d.DialContext(ctx, proto, servers[idx])
		},
	}
}
