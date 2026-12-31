package tunnel

import (
	"context"
	"crypto/rand"
	"io"
	"net"
	"net/netip"
	"reflect"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"kot/internal/config"
	"kot/internal/crypto"
	"kot/internal/faketcp"
	"kot/internal/rawlink"
)

type delayedLossLink struct {
	peer   *delayedLossLink
	delay  time.Duration
	dropFn func([]byte) bool
	rxCh   chan []byte
	mu     sync.RWMutex
	closed atomic.Bool
	doneCh chan struct{}
	wg     sync.WaitGroup
}

func newDelayedLossPair(oneWay time.Duration, lossPct uint64) (*delayedLossLink, *delayedLossLink) {
	a := &delayedLossLink{delay: oneWay, rxCh: make(chan []byte, 8192), doneCh: make(chan struct{})}
	b := &delayedLossLink{delay: oneWay, rxCh: make(chan []byte, 8192), doneCh: make(chan struct{})}
	a.peer, b.peer = b, a
	var seqA, seqB atomic.Uint64
	if lossPct > 0 {
		a.dropFn = func([]byte) bool { return ((seqA.Add(1) * 37) % 100) < lossPct }
		b.dropFn = func([]byte) bool { return ((seqB.Add(1) * 37) % 100) < lossPct }
	}
	return a, b
}

func (l *delayedLossLink) ZeroCopyReadPacketData() ([]byte, error) {
	select {
	case <-l.doneCh:
		return nil, io.EOF
	case pkt := <-l.rxCh:
		return pkt, nil
	}
}

func (l *delayedLossLink) WritePacketData(data []byte) error {
	if l.closed.Load() {
		return rawlink.ErrLinkClosed
	}
	if l.dropFn != nil && l.dropFn(data) {
		return nil
	}
	cp := append([]byte(nil), data...)
	if l.delay <= 0 {
		select {
		case l.peer.rxCh <- cp:
		default:
		}
		return nil
	}
	l.mu.RLock()
	if l.closed.Load() {
		l.mu.RUnlock()
		return rawlink.ErrLinkClosed
	}
	l.wg.Add(1)
	l.mu.RUnlock()
	go func() {
		defer l.wg.Done()
		t := time.NewTimer(l.delay)
		defer t.Stop()
		select {
		case <-l.doneCh:
			return
		case <-l.peer.doneCh:
			return
		case <-t.C:
			select {
			case l.peer.rxCh <- cp:
			default:
			}
		}
	}()
	return nil
}

func (l *delayedLossLink) Close() error {
	l.mu.Lock()
	if l.closed.Swap(true) {
		l.mu.Unlock()
		return nil
	}
	close(l.doneCh)
	l.mu.Unlock()
	l.wg.Wait()
	return nil
}

func TestMinimalVsExpertConfigParity120ms10PctLoss(t *testing.T) {
	minimalYAML := []byte(`
psk: parity-test-psk
server_addr: 203.0.113.10:443
listen_addr: 203.0.113.10:443
`)
	expertYAML := []byte(`
mode: client
psk: parity-test-psk
cipher: auto
server_addr: 203.0.113.10:443
listen_addr: 203.0.113.10:443
verify_checksum: true
keepalive_interval: 20s
session_timeout: 90s
pending_limit: 4096
pending_timeout: 5s
dns_refresh_interval: 60s
conn_num: 1
stripe_conns: auto
tls:
  enabled: true
  sni: www.microsoft.com
  alpn: ["h2", "http/1.1"]
  fingerprint: chrome
kcp:
  mode: brutal
  mtu: 1350
  sndwnd: 8192
  rcvwnd: 8192
  data_shards: 10
  parity_shards: 3
  auto_fec: true
  auto_tune: true
  brutal_max_loss: 0.50
  brutal_burst_kb: 48
socks5:
  listen: 127.0.0.1:1080
`)
	minCfg, err := config.Parse(minimalYAML)
	if err != nil {
		t.Fatal(err)
	}
	minCfg.Mode = "client"
	expCfg, err := config.Parse(expertYAML)
	if err != nil {
		t.Fatal(err)
	}
	if err := minCfg.Validate("client"); err != nil {
		t.Fatalf("minCfg validate: %v", err)
	}
	if err := expCfg.Validate("client"); err != nil {
		t.Fatalf("expCfg validate: %v", err)
	}
	// Structural & semantic equality between 3-line minimal config and full expert config!
	minKCP, expKCP := minCfg.KCP, expCfg.KCP
	minKCP.AutoFEC, expKCP.AutoFEC = nil, nil
	minKCP.AutoTune, expKCP.AutoTune = nil, nil
	if minCfg.Cipher != expCfg.Cipher ||
		!reflect.DeepEqual(minCfg.TLS, expCfg.TLS) ||
		!reflect.DeepEqual(minKCP, expKCP) ||
		minCfg.KCP.AutoFECEnabled() != expCfg.KCP.AutoFECEnabled() ||
		minCfg.KCP.AutoTuneEnabled() != expCfg.KCP.AutoTuneEnabled() ||
		minCfg.VerifyChecksumEnabled() != expCfg.VerifyChecksumEnabled() ||
		minCfg.StripeConns != expCfg.StripeConns ||
		minCfg.ConnNum != expCfg.ConnNum ||
		minCfg.KeepaliveInterval != expCfg.KeepaliveInterval {
		t.Fatalf("minimal vs expert effective config mismatch:\nmin=%+v\nexp=%+v", minCfg, expCfg)
	}

	// Measure throughput under 120ms RTT (60ms one-way) / 10% deterministic bidirectional loss.
	runThroughput := func(cfg *config.Config) float64 {
		cliLink, srvLink := newDelayedLossPair(60*time.Millisecond, 10)
		defer cliLink.Close()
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

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		srvConn, err := faketcp.ListenServer(srvLink, faketcp.ServerConfig{
			Env: srvEnv, ListenPort: 443, PSK: []byte(cfg.PSK), Cipher: cfg.Cipher, VerifyChecksum: true,
			TLS: crypto.TLSOptions{Enabled: cfg.TLS.Enabled, ServerNames: []string{cfg.TLS.SNI}},
		})
		if err != nil {
			t.Fatal(err)
		}
		var recvBytes atomic.Int64
		doneSrv := make(chan struct{})
		const totalBytes = 2 * 1024 * 1024
		tunSrv, err := NewServer(srvConn, cfg, func(st net.Conn) {
			defer st.Close()
			n, _ := io.Copy(io.Discard, st)
			if recvBytes.Add(n) >= totalBytes {
				select {
				case <-doneSrv:
				default:
					close(doneSrv)
				}
			}
		})
		if err != nil {
			t.Fatal(err)
		}
		go func() { _ = tunSrv.Serve(ctx) }()
		defer tunSrv.Close()

		mux := faketcp.NewClientMux(cliLink, true)
		defer mux.Close()
		pool, err := NewClientPool(func(dctx context.Context) (*faketcp.ClientConn, error) {
			return faketcp.DialClientOnMux(dctx, mux, faketcp.ClientConfig{
				Env: cliEnv, ServerIP: srvEnv.LocalIP, ServerPort: 443,
				PSK: []byte(cfg.PSK), Cipher: cfg.Cipher, VerifyChecksum: true,
				TLS: crypto.TLSOptions{Enabled: cfg.TLS.Enabled, SNI: cfg.TLS.SNI, Fingerprint: cfg.TLS.Fingerprint},
			})
		}, cfg, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer pool.Close()

		st, err := pool.OpenStream(ctx)
		if err != nil {
			t.Fatal(err)
		}
		payload := make([]byte, totalBytes)
		_, _ = rand.Read(payload)
		payload[0] = 0x01 // non-ctrl/non-stripe stream magic

		t0 := time.Now()
		go func() {
			_, _ = st.Write(payload)
			_ = st.Close()
		}()
		select {
		case <-doneSrv:
		case <-time.After(15 * time.Second):
			t.Fatalf("timed out transferring %d bytes at 120ms/10%% (got %d)", totalBytes, recvBytes.Load())
		}
		elapsed := time.Since(t0).Seconds()
		return (float64(totalBytes) * 8.0 / 1e6) / elapsed
	}

	// Alternate 3 rounds each and compare medians so Go -race scheduler jitter
	// on short (~0.7s) simulated transfers does not skew identical configs.
	const rounds = 3
	minSamples := make([]float64, rounds)
	expSamples := make([]float64, rounds)
	for i := 0; i < rounds; i++ {
		minSamples[i] = runThroughput(minCfg)
		expSamples[i] = runThroughput(expCfg)
	}
	sort.Float64s(minSamples)
	sort.Float64s(expSamples)
	minMbps := minSamples[rounds/2]
	expMbps := expSamples[rounds/2]
	t.Logf("120ms/10%% parity (median of %d): minimal=%.2f Mbps %v, expert=%.2f Mbps %v", rounds, minMbps, minSamples, expMbps, expSamples)
	gap := (expMbps - minMbps) / expMbps
	if gap > 0.03 {
		t.Fatalf("minimal config median throughput %.2f Mbps lagged expert %.2f Mbps by %.2f%% (> 3%%)", minMbps, expMbps, gap*100)
	}
}
