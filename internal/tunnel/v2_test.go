package tunnel

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtaci/smux"

	"kcp-over-tcp/internal/config"
	"kcp-over-tcp/internal/crypto"
	"kcp-over-tcp/internal/faketcp"
	"kcp-over-tcp/internal/rawlink"
)

func TestNewSmuxConfigDisableKeepAlive(t *testing.T) {
	cfg := NewSmuxConfig(true)
	if err := smux.VerifyConfig(cfg); err != nil {
		t.Fatalf("smux.VerifyConfig(true): %v", err)
	}
	if !cfg.KeepAliveDisabled {
		t.Fatal("expected KeepAliveDisabled=true for TLS v2 sessions")
	}
}

func TestCtrlOpInitV2SingleStreamNegotiation(t *testing.T) {
	cliLink, srvLink := rawlink.NewMockPair()
	defer srvLink.Close()

	cliEnv := rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       netip.MustParseAddr("192.168.100.10"),
		LocalMAC:      [6]byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x55},
		GatewayMAC:    [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
	}
	srvEnv := rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       netip.MustParseAddr("203.0.113.10"),
		LocalMAC:      [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
	}

	cfg, err := config.Parse([]byte("psk: v2-ctrl-psk\nserver_addr: 203.0.113.10:443\nlisten_addr: 203.0.113.10:443\ntls:\n  enabled: true\n  sni: www.example.com\nkcp:\n  mode: brutal\n  max_bandwidth_mbps: 500\n  data_shards: 10\n  parity_shards: 3\n  auto_fec: true\n  fec_memory_path: none\n"))
	if err != nil {
		t.Fatal(err)
	}

	srvConn, err := faketcp.ListenServer(srvLink, faketcp.ServerConfig{
		Env: srvEnv, ListenPort: 443, PSK: []byte(cfg.PSK), Cipher: "auto",
		TLS:            crypto.TLSOptions{Enabled: true, ServerNames: []string{"www.example.com"}},
		VerifyChecksum: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(srvConn, cfg, func(stream net.Conn) {
		defer stream.Close()
		_, _ = io.Copy(stream, stream)
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.Serve(ctx) }()
	defer srv.Close()

	mux := faketcp.NewClientMux(cliLink, true)
	defer mux.Close()

	var negotiated atomic.Bool
	pool, err := NewClientPool(func(dctx context.Context) (*faketcp.ClientConn, error) {
		return faketcp.DialClientOnMux(dctx, mux, faketcp.ClientConfig{
			Env: cliEnv, ServerIP: srvEnv.LocalIP, ServerPort: 443,
			PSK: []byte(cfg.PSK), Cipher: "auto",
			TLS:            crypto.TLSOptions{Enabled: true, SNI: "www.example.com", Fingerprint: "chrome"},
			VerifyChecksum: true,
		})
	}, cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()

	pool.SetFECLogger(func(format string, _ ...any) {
		if len(format) > 0 {
			negotiated.Store(true)
		}
	})

	st, err := pool.OpenStream(ctx)
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	defer st.Close()

	payload := append([]byte{0x01}, bytes.Repeat([]byte("Z"), 256)...)
	if _, err := st.Write(payload); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(st, got); err != nil {
		t.Fatalf("ReadFull: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("v2 tunnel echo mismatch")
	}

	// Verify single-stream ctrlOpInitV2 negotiation completed.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && (!pool.maxBWNegotiated.Load() || !pool.warmStreamCap.Load()) {
		time.Sleep(10 * time.Millisecond)
	}
	if !pool.maxBWNegotiated.Load() {
		t.Fatal("expected ctrlOpInitV2 to negotiate max_bandwidth_mbps")
	}
	if !pool.warmStreamCap.Load() {
		t.Fatal("expected ctrlOpInitV2 to negotiate capWarmStream")
	}

	// Verify a secondary ctrlOpInitV2 with WantFEC=false does NOT overwrite
	// an already-adapted server host FEC percentage (e.g., 60% must stay 60%).
	var peerAddr net.Addr
	srv.paced.peersMu.RLock()
	for _, hp := range srv.paced.hosts {
		hp.mu.Lock()
		srv.paced.setActiveFECLocked(hp, 60)
		hp.lastFlowNs.Store(time.Now().UnixNano())
		hp.mu.Unlock()
		peerAddr = &net.UDPAddr{IP: net.ParseIP("192.168.100.10"), Port: 12345}
	}
	srv.paced.peersMu.RUnlock()
	if peerAddr == nil {
		t.Fatal("expected server host pacer entry")
	}
	srv.paced.peersMu.RLock()
	var hk string
	for k := range srv.paced.hosts {
		hk = k
	}
	srv.paced.peersMu.RUnlock()
	srv.paced.SetHostInitialFECPct(peerAddr, 60, true)
	var gotResp ctrlInitV2Response
	var slotSess *smux.Session
	pool.slots[0].mu.Lock()
	slotSess = pool.slots[0].smuxSess
	pool.slots[0].mu.Unlock()
	negotiateClientInitV2(slotSess, ctrlInitV2Request{
		ReqDownMbps: 200,
		ReqUpMbps:   200,
		Caps:        capWarmStream | capStripeReinject | capDynamicFEC | capStreamFEC,
		WantFEC:     false,
	}, func(r ctrlInitV2Response) {
		gotResp = r
	})
	srv.paced.peersMu.RLock()
	hp := srv.paced.hosts[hk]
	srv.paced.peersMu.RUnlock()
	if got := int(hp.activeFECPct.Load()); got != 60 {
		t.Fatalf("secondary ctrlOpInitV2 overwrote live server FEC: got %d%%, want 60%% (resp=%+v)", got, gotResp)
	}
}
