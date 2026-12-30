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

func TestCFImportAndURLExportCLI(t *testing.T) {
	dir := t.TempDir()
	clientPath := filepath.Join(dir, "client.yaml")
	initial := []byte(`mode: client
psk: "test-psk-123"
server_addr: "203.0.113.10:40443"
socks5:
  listen: "127.0.0.1:1080"
`)
	if err := os.WriteFile(clientPath, initial, 0o600); err != nil {
		t.Fatal(err)
	}

	u1 := "kot-cf://secret-one@d1.example?ips=saas.sin.fan"
	u2 := "kot-cf://secret-two@d2.example?hdr=X-Trace-Sig&fmt=dashed"

	// 1. Dry-run preview must not modify file.
	var out, errBuf bytes.Buffer
	if rc := runCLI([]string{"cf-import", "-c", clientPath, "--dry-run", u1}, &out, &errBuf); rc != 0 {
		t.Fatalf("cf-import --dry-run rc=%d stderr=%s", rc, errBuf.String())
	}
	if !strings.Contains(out.String(), "d1.example") {
		t.Fatalf("expected dry-run preview to contain d1.example, got:\n%s", out.String())
	}
	afterDry, _ := os.ReadFile(clientPath)
	if !bytes.Equal(afterDry, initial) {
		t.Fatal("dry-run modified client.yaml")
	}

	// 2. Real multi-domain import writes config + backup.
	out.Reset()
	errBuf.Reset()
	if rc := runCLI([]string{"cf-import", "-c", clientPath, u1, u2}, &out, &errBuf); rc != 0 {
		t.Fatalf("cf-import rc=%d stderr=%s", rc, errBuf.String())
	}
	cfg, err := config.Load(clientPath)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	if len(cfg.XHTTP.CFDynamic.ResolvedDomains()) != 2 {
		t.Fatalf("expected 2 domains, got %+v", cfg.XHTTP.CFDynamic.ResolvedDomains())
	}
	matches, _ := filepath.Glob(clientPath + ".bak.*")
	if len(matches) != 1 {
		t.Fatalf("expected 1 backup file, got %v", matches)
	}

	// 3. `kot url -c client.yaml --cf` exports both kot-cf:// URLs without QR.
	out.Reset()
	errBuf.Reset()
	if rc := runCLI([]string{"url", "-c", clientPath, "--cf"}, &out, &errBuf); rc != 0 {
		t.Fatalf("url --cf rc=%d stderr=%s", rc, errBuf.String())
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 exported kot-cf lines, got %q", out.String())
	}
	for i, line := range lines {
		if _, perr := uri.ParseCF(line); perr != nil {
			t.Fatalf("exported line %d invalid (%q): %v", i, line, perr)
		}
	}

	// 4. `kot url -c server.yaml --host ...` exports raw kot:// URI without QR.
	srvPath := filepath.Join(dir, "server.yaml")
	srvYAML := []byte(`mode: server
psk: "srv-psk-abc"
listen_addr: "[::]:443"
listen_ports: ["40443"]
`)
	if err := os.WriteFile(srvPath, srvYAML, 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if rc := runCLI([]string{"url", "-c", srvPath, "--host", "203.0.113.10", "--name", "jp-1"}, &out, &errBuf); rc != 0 {
		t.Fatalf("url server rc=%d stderr=%s", rc, errBuf.String())
	}
	srvOut := strings.TrimSpace(out.String())
	if strings.Contains(srvOut, "\n") || !strings.HasPrefix(srvOut, "kot://srv-psk-abc@203.0.113.10:443") {
		t.Fatalf("unexpected kot url output: %q", srvOut)
	}

	// 5. `kot run --cf <kot-cf://...> <kot://...>` builds valid config with cf_dynamic enabled.
	errBuf.Reset()
	runCfg, _, _, _, _, _, code := buildConfigFromRunArgs([]string{"--cf", u1, "--cf", u2, srvOut}, &errBuf)
	if code != -1 {
		t.Fatalf("buildConfigFromRunArgs code=%d stderr=%s", code, errBuf.String())
	}
	if !runCfg.XHTTP.CFDynamic.IsEnabled() || len(runCfg.XHTTP.CFDynamic.ResolvedDomains()) != 2 {
		t.Fatalf("expected 2 CF domains in kot run --cf config, got %+v", runCfg.XHTTP.CFDynamic)
	}
}
