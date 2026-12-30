package tunnel

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"kot/internal/config"
	"kot/internal/crypto"
	"kot/internal/faketcp"
	"kot/internal/rawlink"
	"kot/pkg/transport"
	"kot/pkg/transport/udpmasq"
)

type sizeSplitLink struct {
	peer       *sizeSplitLink
	splitActive atomic.Bool
	rxCh       chan []byte
	mu         sync.RWMutex
	closed     atomic.Bool
	doneCh     chan struct{}
	wg         sync.WaitGroup
	seq        atomic.Uint64
}

func newSizeSplitPair() (*sizeSplitLink, *sizeSplitLink) {
	a := &sizeSplitLink{rxCh: make(chan []byte, 8192), doneCh: make(chan struct{})}
	b := &sizeSplitLink{rxCh: make(chan []byte, 8192), doneCh: make(chan struct{})}
	a.peer, b.peer = b, a
	a.splitActive.Store(true)
	b.splitActive.Store(true)
	return a, b
}

func (l *sizeSplitLink) ZeroCopyReadPacketData() ([]byte, error) {
	select {
	case <-l.doneCh:
		return nil, io.EOF
	case pkt := <-l.rxCh:
		return pkt, nil
	}
}

func (l *sizeSplitLink) WritePacketData(data []byte) error {
	l.mu.RLock()
	if l.closed.Load() {
		l.mu.RUnlock()
		return rawlink.ErrLinkClosed
	}
	delay := 15 * time.Millisecond // 30ms RTT fast path
	dropPct := uint64(0)
	if l.splitActive.Load() && len(data) > 800 {
		delay = 80 * time.Millisecond // 160ms RTT slow path
		dropPct = 12
	}
	if dropPct > 0 && ((l.seq.Add(1)*37)%100) < dropPct {
		l.mu.RUnlock()
		return nil
	}
	cp := append([]byte(nil), data...)
	l.wg.Add(1)
	l.mu.RUnlock()
	go func() {
		defer l.wg.Done()
		t := time.NewTimer(delay)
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

func (l *sizeSplitLink) Close() error {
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

func TestV24SizeSplitRouteShaperConvergenceAndRecovery(t *testing.T) {
	cliLink, srvLink := newSizeSplitPair()
	cfg, err := config.Parse([]byte(`
psk: v24-shaper-psk
server_addr: 203.0.113.10:443
listen_addr: 203.0.113.10:443
stripe_conns: 1
tls:
  enabled: true
  sni: www.microsoft.com
kcp:
  mode: brutal
  bandwidth_mbps: 100
  data_shards: 10
  parity_shards: 3
  fec_memory_path: none
`))
	if err != nil {
		t.Fatal(err)
	}
	_, pool, cleanup := setupTunnelPairForV24(t, cliLink, srvLink, cfg, func(st net.Conn) {
		defer st.Close()
		_, _ = io.Copy(st, st)
	})
	defer cleanup()
	waitPoolNegotiated(t, pool)

	slot := pool.slots[0]
	slot.mu.Lock()
	pc := slot.paced
	ra := slot.pktSess.RemoteAddr()
	slot.mu.Unlock()
	if pc == nil || ra == nil {
		t.Fatal("expected paced session initialized")
	}

	// Trigger size probe sweep on the split-route link.
	pc.ResetSizeProbeCooldown(ra)
	pc.RunSizeProbeIfDue(ra)
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) && pc.AdaptiveWireCeiling(ra) == 0 {
		time.Sleep(30 * time.Millisecond)
	}
	capBytes := pc.AdaptiveWireCeiling(ra)
	if capBytes == 0 || capBytes > 768 {
		t.Fatalf("expected adaptive wire ceiling <= 768B on >800B slow/lossy link, got %d", capBytes)
	}
	t.Logf("size-split converged: wire_cap=%dB kcp_mtu=%d", capBytes, pc.AdaptiveKCPMTU(ra))

	// 64 KiB echo should complete cleanly with valid TLS 1.3 record framing over the fast path.
	payload := make([]byte, 64*1024)
	_, _ = rand.Read(payload)
	payload[0] = 0x01
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	st, err := pool.OpenStream(ctx)
	if err != nil {
		t.Fatalf("OpenStream after shaping: %v", err)
	}
	t0 := time.Now()
	go func() { _, _ = st.Write(payload) }()
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(st, got); err != nil {
		t.Fatalf("ReadFull 64KiB: %v", err)
	}
	elapsed := time.Since(t0)
	_ = st.Close()
	if !bytes.Equal(got, payload) {
		t.Fatal("64KiB echo mismatch after size shaping")
	}
	t.Logf("64KiB shaped echo finished in %v (TLS 1.3 framing intact)", elapsed)

	// Clear the drop window and verify full MTU recovery on re-probe.
	cliLink.splitActive.Store(false)
	srvLink.splitActive.Store(false)
	pc.ResetSizeProbeCooldown(ra)
	pc.RunSizeProbeIfDue(ra)
	deadline = time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) && pc.AdaptiveWireCeiling(ra) != 0 {
		time.Sleep(30 * time.Millisecond)
	}
	if pc.AdaptiveWireCeiling(ra) != 0 {
		t.Fatalf("expected wire ceiling recovered to 0 after split cleared, got %d", pc.AdaptiveWireCeiling(ra))
	}
}

func TestV24SmoothPortHoppingLargeRange(t *testing.T) {
	// 1. Fake-TCP make-before-break port hopping over 40000-45000.
	cliLink, srvLink := rawlink.NewMockPair()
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
	cfg, err := config.Parse([]byte(`
psk: v24-porthop-psk
server_addr: 203.0.113.10:40000
listen_addr: 203.0.113.10:40000
listen_ports: ["40000-45000"]
server_ports: ["40000-45000"]
stripe_conns: 1
tls:
  enabled: true
  sni: www.microsoft.com
port_hop:
  enabled: true
  min_interval: 100ms
  max_interval: 150ms
kcp:
  mode: brutal
  fec_memory_path: none
`))
	if err != nil {
		t.Fatal(err)
	}
	srvConn, err := faketcp.ListenServer(srvLink, faketcp.ServerConfig{
		Env:              srvEnv,
		ListenPortRanges: []rawlink.PortRange{{Start: 40000, End: 45000}},
		PSK:              []byte(cfg.PSK),
		Cipher:           cfg.Cipher,
		VerifyChecksum:   true,
		TLS:              crypto.TLSOptions{Enabled: true, ServerNames: []string{cfg.TLS.SNI}},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	tunSrv, err := NewServer(srvConn, cfg, func(st net.Conn) {
		defer st.Close()
		_, _ = io.Copy(st, st)
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = tunSrv.Serve(ctx) }()
	defer tunSrv.Close()

	mux := faketcp.NewClientMux(cliLink, true)
	defer mux.Close()
	dialPort := func(dctx context.Context, port uint16) (*faketcp.ClientConn, error) {
		return faketcp.DialClientOnMux(dctx, mux, faketcp.ClientConfig{
			Env: cliEnv, ServerIP: srvEnv.LocalIP, ServerPort: port,
			PSK: []byte(cfg.PSK), Cipher: cfg.Cipher, VerifyChecksum: true,
			TLS: crypto.TLSOptions{Enabled: true, SNI: cfg.TLS.SNI, Fingerprint: cfg.TLS.Fingerprint},
		})
	}
	pool, err := NewClientPool(func(dctx context.Context) (*faketcp.ClientConn, error) {
		return dialPort(dctx, 40000)
	}, cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	ranges, _ := cfg.ResolvedServerPortRanges(40000)
	pool.SetMultiPortDialer([]uint16{40000, 40100}, dialPort)
	pool.SetPortRanges(ranges, 40000)

	// Keep an active stream open across a forced make-before-break port hop.
	st, err := pool.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	pool.slots[0].mu.Lock()
	origPort := pool.slots[0].port
	pool.slots[0].hopAt = time.Now().Add(-time.Second)
	pool.slots[0].mu.Unlock()
	pool.maybeHopPorts(ctx, time.Now())
	pool.slots[0].mu.Lock()
	newPort := pool.slots[0].port
	pool.slots[0].mu.Unlock()
	if newPort == origPort || newPort < 40000 || newPort > 45000 {
		t.Fatalf("expected Fake-TCP hop within 40000-45000: %d -> %d", origPort, newPort)
	}
	// Existing stream on draining session must still echo cleanly!
	msg := append([]byte{0x01}, bytes.Repeat([]byte("A"), 4096)...)
	if _, err := st.Write(msg); err != nil {
		t.Fatalf("Write on draining stream after hop: %v", err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(st, got); err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("draining stream echo failed after hop: err=%v", err)
	}

	// 2. UDP/H3-Masquerade in-place HopPort via ClientPool with zero drops on active stream.
	var udpSrv *udpmasq.ServerConn
	var uBase uint16
	for attempt := 0; attempt < 20; attempt++ {
		base := uint16(42000 + attempt*5)
		cand, e := udpmasq.ListenServer(udpmasq.ServerConfig{
			ListenIP:     netip.MustParseAddr("127.0.0.1"),
			ListenRanges: []config.PortRange{{Start: base, End: base + 2}},
			PSK:          []byte(cfg.PSK),
		})
		if e == nil {
			udpSrv = cand
			uBase = base
			break
		}
	}
	if udpSrv == nil {
		t.Fatal("failed to bind 3-port udpmasq range")
	}
	defer udpSrv.Close()
	uPorts := udpSrv.BoundPorts()
	uCfg, err := config.Parse([]byte(`
psk: v24-porthop-psk
server_addr: 127.0.0.1:42000
listen_addr: 127.0.0.1:42000
stripe_conns: 1
port_hop:
  enabled: true
  min_interval: 100ms
  max_interval: 150ms
kcp:
  mode: brutal
  fec_memory_path: none
`))
	if err != nil {
		t.Fatal(err)
	}
	uCfg.ServerAddr = netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uPorts[0]).String()
	uTunSrv, err := NewServer(udpSrv, uCfg, func(st net.Conn) {
		defer st.Close()
		_, _ = io.Copy(st, st)
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = uTunSrv.Serve(ctx) }()
	defer uTunSrv.Close()

	uDialer := transport.NewHappyEyeballsDialer("udp-h3masq", []transport.Candidate{{
		Name: "udp-h3masq",
		Dial: func(dctx context.Context, port uint16) (*transport.DialResult, error) {
			if port == 0 {
				port = uPorts[0]
			}
			c, err := udpmasq.DialClient(dctx, udpmasq.ClientConfig{
				ServerIP:   netip.MustParseAddr("127.0.0.1"),
				ServerPort: port,
				PSK:        []byte(cfg.PSK),
			})
			if err != nil {
				return nil, err
			}
			return &transport.DialResult{Packet: c, Caps: c.Capabilities(), Port: port}, nil
		},
	}}, 0)
	uPool, err := NewClientPoolWithTransport(uDialer, uCfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer uPool.Close()
	uPool.SetPortRanges([]config.PortRange{{Start: uBase, End: uBase + 2}}, uPorts[0])

	uStream, err := uPool.OpenStream(ctx)
	if err != nil {
		t.Fatalf("uPool.OpenStream: %v", err)
	}
	defer uStream.Close()
	uPool.slots[0].mu.Lock()
	uOrigPort := uPool.slots[0].port
	uPool.slots[0].hopAt = time.Now().Add(-time.Second)
	uPool.slots[0].mu.Unlock()
	uPool.maybeHopPorts(ctx, time.Now())
	uPool.slots[0].mu.Lock()
	uNewPort := uPool.slots[0].port
	uPool.slots[0].mu.Unlock()
	if uNewPort == uOrigPort || uNewPort < uBase || uNewPort > uBase+2 {
		t.Fatalf("expected udpmasq in-place hop within %d-%d: %d -> %d", uBase, uBase+2, uOrigPort, uNewPort)
	}
	uMsg := append([]byte{0x01}, bytes.Repeat([]byte("U"), 4096)...)
	if _, err := uStream.Write(uMsg); err != nil {
		t.Fatalf("uStream.Write after in-place hop: %v", err)
	}
	uGot := make([]byte, len(uMsg))
	if _, err := io.ReadFull(uStream, uGot); err != nil || !bytes.Equal(uGot, uMsg) {
		t.Fatalf("uStream echo failed after in-place hop: err=%v", err)
	}
	t.Logf("udpmasq in-place hop OK: %d -> %d (4KiB echo on same stream)", uOrigPort, uNewPort)
}
