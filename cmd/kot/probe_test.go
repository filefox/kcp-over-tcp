package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"kot/internal/clash"
	"kot/internal/config"
	"kot/internal/socks5"
	"kot/internal/tunnel"
	"kot/pkg/transport/udpmasq"
)

func TestKotProbeSubcommandAndClashDelayEndpoint(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(15 * time.Millisecond)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer origin.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Pick a free UDP port on loopback.
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srvPort := uint16(pc.LocalAddr().(*net.UDPAddr).Port)
	_ = pc.Close()

	psk := "kot-probe-urltest-psk"
	udpSrv, err := udpmasq.ListenServer(udpmasq.ServerConfig{
		ListenIP:   netip.MustParseAddr("127.0.0.1"),
		ListenPort: srvPort,
		PSK:        []byte(psk),
		Cipher:     "auto",
	})
	if err != nil {
		t.Fatalf("ListenServer udp: %v", err)
	}
	defer udpSrv.Close()
	srvAddr := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), srvPort).String()

	srvCfg, err := config.Parse([]byte(`
mode: server
psk: ` + psk + `
listen_addr: ` + srvAddr + `
transports: ["udp"]
kcp:
  mode: brutal
  fec_memory_path: none
`))
	if err != nil {
		t.Fatal(err)
	}
	tunSrv, err := tunnel.NewServer(udpSrv, srvCfg, func(st net.Conn) {
		defer st.Close()
		socks5.HandleServerStreamWithOptions(ctx, st, socks5.ServerOptions{DialTimeout: 5 * time.Second})
	})
	if err != nil {
		t.Fatal(err)
	}
	defer tunSrv.Close()
	go func() { _ = tunSrv.Serve(ctx) }()

	cfgPath := filepath.Join(t.TempDir(), "probe.yaml")
	cliYAML := `
mode: client
psk: ` + psk + `
transport: auto
kcp:
  mode: brutal
  fec_memory_path: none
endpoints:
  - name: "node-live"
    server_addr: "` + srvAddr + `"
`
	if err := os.WriteFile(cfgPath, []byte(cliYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	code := runProbe([]string{"-c", cfgPath, "--url", origin.URL + "/generate_204", "--timeout", "5s"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("runProbe failed (code=%d): stderr=%s", code, stderr.String())
	}
	var results []clash.DelayProbeResult
	if err := json.Unmarshal(stdout.Bytes(), &results); err != nil {
		t.Fatalf("decode probe JSON %q: %v", stdout.String(), err)
	}
	if len(results) != 1 || !results[0].OK {
		t.Fatalf("expected 1 OK probe result, got %+v", results)
	}
	if results[0].Name != "node-live" || results[0].StatusCode != http.StatusNoContent {
		t.Fatalf("unexpected probe result: %+v", results[0])
	}
	if results[0].LatencyMs < 15 {
		t.Fatalf("expected real HTTP round-trip >= 15ms, got %dms", results[0].LatencyMs)
	}
	if results[0].Transport == "" {
		t.Fatalf("expected transport populated, got %+v", results[0])
	}
}
