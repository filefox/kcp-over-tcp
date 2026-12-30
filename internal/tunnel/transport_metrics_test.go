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
