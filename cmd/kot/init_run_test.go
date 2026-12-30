package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kot/internal/config"
	"kot/pkg/uri"
)

func TestInitShareAndRunURI(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "server.yaml")

	var stdout, stderr bytes.Buffer
	code := runCLI([]string{
		"init",
		"--non-interactive",
		"-o", cfgPath,
		"--host", "203.0.113.10",
		"--name", "Tokyo-Test",
		"--listen", "[::]:443",
		"--listen-ports", "40443-40445",
		"--sni", "www.apple.com",
		"--max-bw", "800",
		"--ascii-qr",
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("init exit=%d stderr=%s", code, stderr.String())
	}

	// Verify generated YAML is readable, chmod 0600, and validates with v3.0.0 defaults.
	fi, err := os.Stat(cfgPath)
	if err != nil {
		t.Fatalf("stat %s: %v", cfgPath, err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("server.yaml perm = %o, want 0600", fi.Mode().Perm())
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	if err := cfg.Validate("server"); err != nil {
		t.Fatalf("Validate(server): %v", err)
	}
	if !cfg.TLS.Enabled || cfg.KCP.Mode != "brutal" || cfg.KCP.DataShards != 10 || cfg.KCP.ParityShards != 3 || !cfg.KCP.AutoFECEnabled() {
		t.Fatalf("init server.yaml missing optimal defaults: tls=%v kcp=%+v", cfg.TLS.Enabled, cfg.KCP)
	}

	// Extract kot:// URI from stdout and verify it parses and converts to optimal client config.
	var shareURI string
	for _, line := range strings.Split(stdout.String(), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "kot://") {
			shareURI = line
			break
		}
	}
	if shareURI == "" {
		t.Fatalf("init output missing kot:// URI:\n%s", stdout.String())
	}
	if !strings.Contains(stdout.String(), "##") {
		t.Fatalf("expected ASCII QR output in init stdout")
	}

	ep, err := uri.Parse(shareURI)
	if err != nil {
		t.Fatalf("uri.Parse(%q): %v", shareURI, err)
	}
	if ep.Host != "203.0.113.10" || ep.Port != 443 || ep.Name != "Tokyo-Test" || ep.MaxBandwidthMbps != 800 {
		t.Fatalf("unexpected parsed URI endpoint: %+v", ep)
	}

	// Verify `share` subcommand emits the exact same URI for server config.
	stdout.Reset()
	stderr.Reset()
	if code := runCLI([]string{"share", "-c", cfgPath, "--host", "203.0.113.10", "--name", "Tokyo-Test", "--no-qr"}, &stdout, &stderr); code != 0 {
		t.Fatalf("share exit=%d stderr=%s", code, stderr.String())
	}
	if got := strings.TrimSpace(stdout.String()); got != shareURI {
		t.Fatalf("share URI = %q, want %q", got, shareURI)
	}

	// Verify `run` flag parser handles BOTH `run [flags] kot://...` and `run kot://... [flags]`.
	for name, args := range map[string][]string{
		"flags-before-uri": {"--socks5", "127.0.0.1:1089", "--max-bw", "500", "--auto-firewall=false", shareURI},
		"uri-before-flags": {shareURI, "--socks5", "127.0.0.1:1089", "--max-bw", "500", "--auto-firewall=false"},
	} {
		t.Run(name, func(t *testing.T) {
			var es bytes.Buffer
			cliCfg, autoFW, _, _, _, _, rc := buildConfigFromRunArgs(args, &es)
			if rc != -1 {
				t.Fatalf("buildConfigFromRunArgs rc=%d stderr=%s", rc, es.String())
			}
			if autoFW {
				t.Fatalf("expected autoFW=false")
			}
			if cliCfg.SOCKS5.Listen != "127.0.0.1:1089" || cliCfg.KCP.MaxBandwidthMbps != 500 || cliCfg.KCP.Mode != "brutal" || !cliCfg.TLS.Enabled || cliCfg.KCP.DataShards != 10 {
				t.Fatalf("unexpected run config: socks5=%q tls=%v kcp=%+v", cliCfg.SOCKS5.Listen, cliCfg.TLS.Enabled, cliCfg.KCP)
			}
		})
	}
}
