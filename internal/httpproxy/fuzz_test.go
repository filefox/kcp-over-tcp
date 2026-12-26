package httpproxy

import (
	"net"
	"net/http"
	"testing"
)

func FuzzHTTPProxyParsers(f *testing.F) {
	f.Add("example.com:443", "443", "Basic dXNlcjpwYXNz", "keep-alive, X-Custom")
	f.Add("[2001:db8::1]:8443", "443", "Basic !!!", "Upgrade, Proxy-Connection")
	f.Add("[2001:db8::1]", "443", "Bearer token", "")
	f.Add("example.com", "80", "Basic Og==", " , , ")
	f.Add("", "443", "", "")
	f.Add("example.com:99999", "", "Basic dXNlcg==", "Te")

	srv := NewServer("127.0.0.1:0", "user", "pass", nil)

	f.Fuzz(func(t *testing.T, authority, defaultPort, authHdr, connHdr string) {
		if out, err := normalizeTarget(authority, defaultPort); err == nil {
			host, _, serr := net.SplitHostPort(out)
			if serr != nil || host == "" {
				t.Fatalf("normalizeTarget(%q, %q) returned invalid %q: %v", authority, defaultPort, out, serr)
			}
		}

		req := &http.Request{Header: make(http.Header)}
		req.Header.Set("Proxy-Authorization", authHdr)
		req.Header.Set("Connection", connHdr)
		_ = srv.checkAuth(req)
		removeHopByHopHeaders(req.Header)
	})
}
