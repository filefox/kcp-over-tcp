package tunnel

import (
	"context"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtaci/smux"

	"kot/internal/config"
	"kot/internal/faketcp"
	"kot/pkg/transport"
	"kot/pkg/transport/udpmasq"
)

type fakeStreamSession struct {
	net.Conn
	peerKey string
	done    chan struct{}
	lastRx  atomic.Int64
}

func newFakeStreamPair(peerKey string) (*fakeStreamSession, *fakeStreamSession) {
	c1, c2 := net.Pipe()
	s1 := &fakeStreamSession{Conn: c1, peerKey: peerKey, done: make(chan struct{})}
	s2 := &fakeStreamSession{Conn: c2, peerKey: peerKey, done: make(chan struct{})}
	now := time.Now().UnixNano()
	s1.lastRx.Store(now)
	s2.lastRx.Store(now)
	return s1, s2
}

func (f *fakeStreamSession) Capabilities() transport.Capabilities {
	return transport.Capabilities{Name: "xhttp", Reliable: true}
}
func (f *fakeStreamSession) PeerKey() string           { return f.peerKey }
func (f *fakeStreamSession) Done() <-chan struct{}     { return f.done }
func (f *fakeStreamSession) UsedPQ() bool              { return false }
func (f *fakeStreamSession) NegotiatedCipher() string  { return "aes-128-gcm" }
func (f *fakeStreamSession) LastAuthRxUnixNano() int64 { return f.lastRx.Load() }
func (f *fakeStreamSession) Close() error {
	select {
	case <-f.done:
	default:
		close(f.done)
	}
	return f.Conn.Close()
}

type fakeStreamDialer struct {
	peerKey string
	srvFn   func(c net.Conn)
}

func (d *fakeStreamDialer) Name() string     { return "xhttp" }
func (d *fakeStreamDialer) Preflight() error { return nil }
func (d *fakeStreamDialer) Dial(_ context.Context, port uint16) (*transport.DialResult, error) {
	cli, srv := newFakeStreamPair(d.peerKey)
	if d.srvFn != nil {
		go d.srvFn(srv)
	} else {
		go func() {
			defer srv.Close()
			_, _ = io.Copy(io.Discard, srv)
		}()
	}
	return &transport.DialResult{
		Stream: cli,
		Caps:   cli.Capabilities(),
		Port:   port,
	}, nil
}

func TestSharedTransportInterfaces(t *testing.T) {
	var _ transport.GSOController = (*faketcp.ClientConn)(nil)
	var _ transport.GSOController = (*faketcp.ServerConn)(nil)
	if _, ok := any((*udpmasq.ClientConn)(nil)).(transport.GSOController); ok {
		t.Fatal("udpmasq.ClientConn should intentionally omit transport.GSOController")
	}
	if _, ok := any((*udpmasq.ServerConn)(nil)).(transport.GSOController); ok {
		t.Fatal("udpmasq.ServerConn should intentionally omit transport.GSOController")
	}

	var _ TransportMetricsProvider = (*HostPacerTable)(nil)
	var _ TransportMetricsProvider = (*StreamMetricsTracker)(nil)
}

func TestStreamMetricsTrackerAggregationAndIsolation(t *testing.T) {
	tr := NewStreamMetricsTracker()
	var hinted atomic.Bool
	tr.SetOnStripeHint(func() { hinted.Store(true) })

	const serverAddr = "203.0.113.50:2083"
	// Both sessions share the exact same PeerKey (mirroring xhttp.ClientSession).
	c1, s1 := newFakeStreamPair(serverAddr)
	c2, s2 := newFakeStreamPair(serverAddr)
	defer s1.Close()
	defer s2.Close()

	w1 := tr.Wrap(serverAddr, c1, 110*time.Millisecond)
	w2 := tr.Wrap(serverAddr, c2, 130*time.Millisecond)
	defer w1.Close()
	defer w2.Close()

	drain := func(r io.Reader) {
		buf := make([]byte, 32*1024)
		for {
			if _, err := r.Read(buf); err != nil {
				return
			}
		}
	}
	go drain(s1)
	go drain(s2)

	// Force sample windows elapsed so writes immediately produce EWMA samples.
	mc1 := w1.(*meteredStreamConn)
	mc2 := w2.(*meteredStreamConn)
	past := time.Now().Add(-500 * time.Millisecond).UnixNano()
	mc1.lastTxSampleNs.Store(past)
	mc2.lastTxSampleNs.Store(past)

	payload := make([]byte, 1200*1024) // ~1.2 MiB over 0.5s ≈ 19 Mbps per pipe
	if _, err := w1.Write(payload); err != nil {
		t.Fatalf("w1 write: %v", err)
	}
	if _, err := w2.Write(payload); err != nil {
		t.Fatalf("w2 write: %v", err)
	}

	if !hinted.Load() {
		t.Fatal("expected stripe hint callback after crossing 16 Mbps")
	}

	m := tr.AutoStripeMetrics(serverAddr)
	if !m.HasSample || m.Interactive {
		t.Fatalf("expected active bulk sample, got %+v", m)
	}
	if m.LiveRateMbps < 30.0 {
		t.Fatalf("expected summed aggregate rate >= 30 Mbps across 2 pipes, got %.2f Mbps", m.LiveRateMbps)
	}
	if m.SRTTMs < 110 || m.SRTTMs > 130 {
		t.Fatalf("expected averaged dial SRTT in [110,130]ms, got %dms", m.SRTTMs)
	}

	// Verify per-pipe callbacks are isolated and independent.
	lf1, mf1 := tr.PipeCallbacks(w1, nil)
	lf2, mf2 := tr.PipeCallbacks(w2, nil)
	if lf1 == nil || mf1 == nil || lf2 == nil || mf2 == nil {
		t.Fatal("expected non-nil PipeCallbacks for metered stream sessions")
	}
	if lf1() <= 0 || lf2() <= 0 {
		t.Fatalf("expected positive busy load scores, got %d, %d", lf1(), lf2())
	}
	pm1, pm2 := mf1(), mf2()
	if pm1.SRTTMs != 110 || pm2.SRTTMs != 130 {
		t.Fatalf("expected isolated per-pipe SRTTs (110, 130), got (%d, %d)", pm1.SRTTMs, pm2.SRTTMs)
	}
	if pm1.DelivBps <= 0 || pm2.DelivBps <= 0 {
		t.Fatalf("expected positive per-pipe DelivBps, got (%f, %f)", pm1.DelivBps, pm2.DelivBps)
	}

	// Verify explicit bandwidth cap suppresses auto-stripe expansion when < 80 Mbps.
	tr.SetHostMaxTargetMbps(serverAddr, 50, 50)
	capped := tr.AutoStripeMetrics(serverAddr)
	if !capped.ExplicitMax || capped.WireCapMbps != 50 || capped.MaxCapMbps != 50 {
		t.Fatalf("expected explicit 50 Mbps cap, got %+v", capped)
	}

	// Closing w1 removes it from host peers and marks its PipeMetrics stalled.
	_ = w1.Close()
	if !mf1().Stalled {
		t.Fatal("expected closed metered stream to report Stalled=true")
	}
	h := tr.getHost(serverAddr)
	h.mu.Lock()
	remaining := len(h.peers)
	h.mu.Unlock()
	if remaining != 1 {
		t.Fatalf("expected 1 remaining peer after closing w1, got %d", remaining)
	}
}

func TestClientPoolStreamAutoStripeAndWarmValidity(t *testing.T) {
	cfg := &config.Config{
		ServerAddr:  "203.0.113.51:2083",
		ConnNum:     1,
		StripeConns: 0, // auto
		KCP:         config.KCPConfig{MTU: 1350},
	}
	dialer := &fakeStreamDialer{peerKey: cfg.ServerAddr}
	pool, err := NewClientPoolWithTransport(dialer, cfg, nil)
	if err != nil {
		t.Fatalf("NewClientPoolWithTransport: %v", err)
	}
	defer pool.Close()

	// Dial slot 0 and verify streamMetrics is attached and callbacks are non-nil.
	slot0 := pool.slots[0]
	if err := pool.ensureSlotDialed(context.Background(), slot0); err != nil {
		t.Fatalf("ensureSlotDialed: %v", err)
	}
	slot0.mu.Lock()
	lf, mf := slot0.pipeCallbacksLocked()
	ss := slot0.streamSess
	smuxSess := slot0.smuxSess
	slot0.mu.Unlock()
	if lf == nil || mf == nil || ss == nil || smuxSess == nil {
		t.Fatal("expected stream session, smux session, and non-nil PipeCallbacks on XHTTP slot 0")
	}

	// Verify warmStreamEntry validity works for StreamSession (conns[0] == nil).
	wp, err := smuxSess.OpenStream()
	if err != nil {
		t.Fatalf("OpenStream for warm entry: %v", err)
	}
	we := warmStreamEntry{
		pipes:     []net.Conn{wp},
		loadFns:   []func() int{lf},
		metricFns: []func() PipeMetrics{mf},
		sessions:  []*smux.Session{smuxSess},
		conns:     []transport.PacketSession{nil},
		streams:   []transport.StreamSession{ss},
		slots:     []*poolSlot{slot0},
		createdAt: time.Now(),
	}
	if !we.isValid(warmStreamMaxAge) {
		we.closeAll()
		t.Fatal("expected warmStreamEntry with live StreamSession to be valid")
	}
	we.closeAll()

	// Simulate sustained >16 Mbps bulk traffic on XHTTP slot 0 and verify auto-stripe expands.
	mc := ss.(*meteredStreamConn)
	mc.setInitialRTT(120 * time.Millisecond)
	mc.srttMsAtomic.Store(120)
	mc.lastRxSampleNs.Store(time.Now().Add(-500 * time.Millisecond).UnixNano())
	mc.recordDir(true, 1500*1024) // ~24 Mbps

	want := pool.activeStripeConns()
	if want < 2 {
		t.Fatalf("expected XHTTP auto-stripe to expand past 1 pipe under 24 Mbps/120ms bulk load, got %d", want)
	}

	// Closing the underlying StreamSession invalidates the warm entry.
	_ = ss.Close()
	if we.isValid(warmStreamMaxAge) {
		t.Fatal("expected warmStreamEntry with closed StreamSession to be invalid")
	}
}

func TestClientPoolGracefulDrainPreservesActiveStreamOnRedial(t *testing.T) {
	cfg := &config.Config{
		ServerAddr:  "203.0.113.52:8443",
		ConnNum:     2,
		StripeConns: 2,
		KCP:         config.KCPConfig{MTU: 1350},
	}
	dialer := &fakeStreamDialer{
		peerKey: cfg.ServerAddr,
		srvFn: func(c net.Conn) {
			defer c.Close()
			ss, err := smux.Server(c, NewSmuxConfig(false))
			if err != nil {
				return
			}
			defer ss.Close()
			for {
				st, err := ss.AcceptStream()
				if err != nil {
					return
				}
				go func(s net.Conn) {
					defer s.Close()
					var first [1]byte
					if _, err := io.ReadFull(s, first[:]); err != nil {
						return
					}
					if first[0] == CtrlMagic {
						return
					}
					_, _ = s.Write(first[:])
					_, _ = io.Copy(s, s)
				}(st)
			}
		},
	}
	pool, err := NewClientPoolWithTransport(dialer, cfg, nil)
	if err != nil {
		t.Fatalf("NewClientPoolWithTransport: %v", err)
	}
	defer pool.Close()

	slot0 := pool.slots[0]
	if err := pool.ensureSlotDialed(context.Background(), slot0); err != nil {
		t.Fatalf("ensureSlotDialed: %v", err)
	}
	// Wait for the initial InitV2 ctrl stream to close on the fake server.
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) && slot0.ctrlStreams.Load() > 0 {
		time.Sleep(5 * time.Millisecond)
	}
	slot0.mu.Lock()
	oldSmux := slot0.smuxSess
	oldStream, err := oldSmux.OpenStream()
	slot0.mu.Unlock()
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}

	// Graceful rebind marks slot0 draining while oldStream is active; redialing
	// slot0 must detach oldSmux to drainingList instead of closing it mid-flight.
	slot0.draining.Store(true)
	slot0.drainSince = time.Now()
	if err := pool.ensureSlotDialed(context.Background(), slot0); err != nil {
		t.Fatalf("ensureSlotDialed on draining slot: %v", err)
	}
	if oldSmux.IsClosed() {
		t.Fatal("expected active draining smux session to stay open while user stream is active")
	}
	// Active user stream on the detached draining session must still pass data!
	msg := []byte("survive-graceful-rebind")
	if _, err := oldStream.Write(msg); err != nil {
		t.Fatalf("oldStream write after redial: %v", err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(oldStream, got); err != nil {
		t.Fatalf("oldStream read after redial: %v", err)
	}
	if string(got) != string(msg) {
		t.Fatalf("oldStream echo = %q, want %q", string(got), string(msg))
	}
	slot0.mu.Lock()
	newSmux := slot0.smuxSess
	slot0.mu.Unlock()
	if newSmux == nil || newSmux == oldSmux || newSmux.IsClosed() {
		t.Fatal("expected slot0 to hold a fresh replacement smux session")
	}

	// Closing the user stream and reaping draining sessions cleans up oldSmux.
	_ = oldStream.Close()
	deadline = time.Now().Add(time.Second)
	for time.Now().Before(deadline) && oldSmux.NumStreams() > 0 {
		time.Sleep(5 * time.Millisecond)
	}
	pool.reapDrainingSessions(time.Now())
	if !oldSmux.IsClosed() {
		t.Fatal("expected draining smux session to close once all streams closed and reaped")
	}
}

func TestDesiredBWStripeHighRTTEvalWindow(t *testing.T) {
	cfg := &config.Config{
		ServerAddr:  "203.0.113.53:8443",
		ConnNum:     1,
		StripeConns: 0, // auto
		KCP:         config.KCPConfig{MTU: 1350},
	}
	dialer := &fakeStreamDialer{peerKey: cfg.ServerAddr}
	pool, err := NewClientPoolWithTransport(dialer, cfg, nil)
	if err != nil {
		t.Fatalf("NewClientPoolWithTransport: %v", err)
	}
	defer pool.Close()

	now := time.Now()
	pool.autoStripeMu.Lock()
	pool.bwStripePrevPipes = 2
	pool.bwStripePrevRateMbps = 50
	pool.bwStripeSteppedAt = now.Add(-3500 * time.Millisecond)
	// On a 1200ms CF XHTTP link, 3.5s is still inside the RTT-aware eval window
	// (1200ms * 6 = 7.2s), so auto-stripe must NOT prematurely revert 3 -> 2.
	want, reverted := pool.desiredBWStripePipesLocked(cfg.ServerAddr, now, 3, HostAutoStripeMetrics{
		HasSample:    true,
		LiveRateMbps: 52, // < 50 * 1.15, would falsely revert at 3s
		SRTTMs:       1200,
	}, 0, 150)
	pool.autoStripeMu.Unlock()
	if reverted || want != 3 {
		t.Fatalf("high-RTT XHTTP step prematurely reverted at 3.5s: want=%d reverted=%v", want, reverted)
	}

	// Verify XHTTP (reliable stream) auto-stripe caps at streamAutoStripeMax (4)
	// rather than expanding to 6-8 pipes and hitting CF Worker isolate limits.
	pool.autoStripeMu.Lock()
	pool.curAutoStripe.Store(4)
	pool.bwStripePrevPipes = 0
	pool.bwStripeSteppedAt = time.Time{}
	pool.autoStripeMu.Unlock()
	if err := pool.ensureSlotDialed(context.Background(), pool.slots[0]); err != nil {
		t.Fatalf("ensureSlotDialed: %v", err)
	}
	pool.slots[0].mu.Lock()
	mc := pool.slots[0].streamSess.(*meteredStreamConn)
	pool.slots[0].mu.Unlock()
	mc.srttMsAtomic.Store(800)
	mc.lastRxSampleNs.Store(time.Now().Add(-500 * time.Millisecond).UnixNano())
	mc.recordDir(true, 4*1024*1024) // ~64 Mbps
	pool.streamMetrics.SetHostMaxTargetMbps(cfg.ServerAddr, 1000, 1000)
	if got := pool.activeStripeConns(); got > streamAutoStripeMax {
		t.Fatalf("XHTTP auto-stripe exceeded cap %d: got %d", streamAutoStripeMax, got)
	}
	smuxCfg := NewStreamSmuxConfig()
	if smuxCfg.MaxStreamBuffer != 2*1024*1024 || smuxCfg.MaxReceiveBuffer != 8*1024*1024 {
		t.Fatalf("unexpected NewStreamSmuxConfig buffers: stream=%d recv=%d", smuxCfg.MaxStreamBuffer, smuxCfg.MaxReceiveBuffer)
	}
}

func TestStreamMetricsWriteStallDetectionForServerStripedConn(t *testing.T) {
	tr := NewStreamMetricsTracker()
	c1, s1 := net.Pipe()
	defer c1.Close()
	defer s1.Close()

	wrapped, ss := tr.WrapConn("203.0.113.60:8443", c1, 50*time.Millisecond)
	defer wrapped.Close()
	loadFn, metricFn := tr.PipeCallbacks(ss, nil)
	if loadFn == nil || metricFn == nil {
		t.Fatal("expected non-nil PipeCallbacks from WrapConn")
	}

	// Block a Write on c1 (no reader on s1) and verify busyScore spikes and Stalled flips true.
	writeDone := make(chan struct{})
	go func() {
		defer close(writeDone)
		_, _ = wrapped.Write([]byte("blocked-chunk"))
	}()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if metricFn().Stalled && loadFn() >= 25 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	m := metricFn()
	if !m.Stalled || loadFn() < 25 {
		t.Fatalf("expected stalled pipe detection while Write is blocked, got metrics=%+v load=%d", m, loadFn())
	}

	// Unblock reader and verify stall clears + write latency recorded.
	buf := make([]byte, 32)
	if _, err := s1.Read(buf); err != nil {
		t.Fatalf("unblock read: %v", err)
	}
	<-writeDone
	mAfter := metricFn()
	if mAfter.Stalled {
		t.Fatalf("expected Stalled=false after Write completed, got %+v", mAfter)
	}
	if mAfter.RTTVarMs <= 0 {
		t.Fatalf("expected write latency EWMA (RTTVarMs) > 0 after slow write, got %+v", mAfter)
	}
}

func TestDesiredBWStripeBandwidthScaledCapAndTroughGuard(t *testing.T) {
	cfg := &config.Config{
		ServerAddr:  "203.0.113.61:2083",
		ConnNum:     1,
		StripeConns: 0, // auto
		KCP:         config.KCPConfig{MTU: 1350},
	}
	dialer := &fakeStreamDialer{peerKey: cfg.ServerAddr}
	pool, err := NewClientPoolWithTransport(dialer, cfg, nil)
	if err != nil {
		t.Fatalf("NewClientPoolWithTransport: %v", err)
	}
	defer pool.Close()

	now := time.Now()
	pool.autoStripeMu.Lock()
	// On a 150 Mbps link, a momentary 22 Mbps ramp-up trough at
	// cur=4 must NOT over-stripe to 6 pipes.
	want, rev := pool.desiredBWStripePipesLocked(cfg.ServerAddr, now, 4, HostAutoStripeMetrics{
		HasSample:    true,
		LiveRateMbps: 22,
		SRTTMs:       180,
	}, 0, 150)
	pool.autoStripeMu.Unlock()
	if rev || want > 4 {
		t.Fatalf("150 Mbps link over-striped on trough: want=%d reverted=%v", want, rev)
	}

	// Low-RTT 180 Mbps link caps BW expansion at 3 pipes.
	pool.autoStripeMu.Lock()
	pool.bwStripeSteppedAt = time.Time{}
	want2, _ := pool.desiredBWStripePipesLocked(cfg.ServerAddr, now, 3, HostAutoStripeMetrics{
		HasSample:    true,
		LiveRateMbps: 40,
		SRTTMs:       50,
	}, 0, 180)
	pool.autoStripeMu.Unlock()
	if want2 > 3 {
		t.Fatalf("180 Mbps low-RTT link exceeded 3-pipe BW cap: want=%d", want2)
	}
}

func TestOpenStreamPartialStripeDegradesGracefully(t *testing.T) {
	cfg := &config.Config{
		ServerAddr:  "203.0.113.62:2083",
		ConnNum:     4,
		StripeConns: 4, // static stripe=4
		KCP:         config.KCPConfig{MTU: 1350},
	}
	base := &fakeStreamDialer{
		peerKey: cfg.ServerAddr,
		srvFn: func(c net.Conn) {
			ss, err := smux.Server(c, NewStreamSmuxConfig())
			if err != nil {
				return
			}
			defer ss.Close()
			for {
				st, err := ss.AcceptStream()
				if err != nil {
					return
				}
				go func(s net.Conn) {
					defer s.Close()
					_, _ = io.Copy(io.Discard, s)
				}(st)
			}
		},
	}
	pool, err := NewClientPoolWithTransport(base, cfg, nil)
	if err != nil {
		t.Fatalf("NewClientPoolWithTransport: %v", err)
	}
	defer pool.Close()

	// Pre-dial 3 of 4 slots, then swap dialer to nilDialer (simulating 1 slot
	// blocked by an ISP UDP flood policer) and verify OpenStream degrades cleanly
	// to a 3-pipe StripedConn instead of failing the request.
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	for i := 0; i < 3; i++ {
		if err := pool.ensureSlotDialed(ctx, pool.slots[i]); err != nil {
			t.Fatalf("pre-dial slot %d: %v", i, err)
		}
	}
	if err := pool.UpdateTransportDialerKeepActive(cfg.ServerAddr, nil, 2083, nilDialer{}); err != nil {
		t.Fatalf("UpdateTransportDialerKeepActive: %v", err)
	}
	openCtx, openCancel := context.WithTimeout(context.Background(), 900*time.Millisecond)
	defer openCancel()
	st, err := pool.OpenStream(openCtx)
	if err != nil {
		t.Fatalf("expected OpenStream(stripe=4) to degrade gracefully when 3/4 slots succeed, got err=%v", err)
	}
	defer st.Close()
	sc, ok := st.(*StripedConn)
	if !ok {
		t.Fatalf("expected *StripedConn from 3/4 partial stripe, got %T", st)
	}
	if got := sc.PipeCount(); got != 3 {
		t.Fatalf("expected degraded StripedConn with 3 pipes, got %d", got)
	}
}

type udpNamedDialer struct{ nilDialer }

func (udpNamedDialer) Name() string { return "udp-h3masq" }

func TestAutoStripeUDPGradualColdStart(t *testing.T) {
	const mbps = 1_000_000.0 / 8.0
	cfg := &config.Config{
		ServerAddr:  "203.0.113.63:2083",
		ConnNum:     1,
		StripeConns: 0, // auto
		KCP: config.KCPConfig{
			Mode:             "brutal",
			MTU:              1350,
			BandwidthMbps:    700,
			MaxBandwidthMbps: 1000,
			DataShards:       10,
			ParityShards:     3,
		},
	}
	pool, err := NewClientPoolWithTransport(udpNamedDialer{}, cfg, nil)
	if err != nil {
		t.Fatalf("NewClientPoolWithTransport: %v", err)
	}
	defer pool.Close()

	pacer := WrapBrutalPacketConnShared(&stubPacketConn{}, cfg.KCP, pool.hostPacers).(*PacedPacketConn)
	defer pacer.Close()
	addr := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 63), Port: 2083}
	hp := pacer.getPeer(addr).host
	now := time.Now()
	hp.mu.Lock()
	hp.rxRawLossEWMA = 0.85 // transient ISP UDP policer burst
	hp.rxLossHasSample.Store(true)
	hp.knownWireCapBps = 700 * mbps
	hp.effectiveTargetBps = 700 * mbps
	hp.probeMaxBps = 1000 * mbps
	hp.lastRxBps = 120 * mbps
	hp.lastRxAt = now
	hp.bulkRateStreak = 2
	hp.lastSRTTMs = 35
	hp.congested = false
	hp.mu.Unlock()

	// On UDP, even an 85% loss burst from cur=1 steps gradually (1->2 on low RTT,
	// or 1->3 on high BDP) rather than blasting 7 simultaneous handshakes (1->8).
	got := pool.activeStripeConns()
	if got > 3 {
		t.Fatalf("UDP cold-start loss spike leaped to %d pipes (want <= 3 gradual step)", got)
	}
}
