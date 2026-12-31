package tunnel

import (
	"bytes"
	"context"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"kot/internal/config"
	"kot/pkg/transport"
)

type tierMockStreamSession struct {
	net.Conn
	name    string
	peerKey string
	done    chan struct{}
	once    sync.Once
}

func newTierMockStreamSession(c net.Conn, name, peerKey string) *tierMockStreamSession {
	return &tierMockStreamSession{
		Conn:    c,
		name:    name,
		peerKey: peerKey,
		done:    make(chan struct{}),
	}
}

func (s *tierMockStreamSession) PeerKey() string                     { return s.peerKey }
func (s *tierMockStreamSession) NegotiatedCipher() string            { return "aes-128-gcm" }
func (s *tierMockStreamSession) UsedPQ() bool                        { return false }
func (s *tierMockStreamSession) LastAuthRxUnixNano() int64           { return time.Now().UnixNano() }
func (s *tierMockStreamSession) Done() <-chan struct{}               { return s.done }
func (s *tierMockStreamSession) Capabilities() transport.Capabilities { return transport.Capabilities{Name: s.name, Reliable: true} }
func (s *tierMockStreamSession) Close() error {
	s.once.Do(func() { close(s.done) })
	return s.Conn.Close()
}

type tierSwitchingDialer struct {
	promoteTier1 atomic.Bool
	srvTier1     *Server
	srvTier2     *Server
	ctx          context.Context
	tier1Dials   atomic.Int32
	tier2Dials   atomic.Int32
}

func (d *tierSwitchingDialer) Name() string     { return "auto" }
func (d *tierSwitchingDialer) Preflight() error { return nil }
func (d *tierSwitchingDialer) Dial(_ context.Context, _ uint16) (*transport.DialResult, error) {
	c, s := net.Pipe()
	if d.promoteTier1.Load() {
		d.tier1Dials.Add(1)
		go d.srvTier1.serveReliableStream(d.ctx, s)
		ss := newTierMockStreamSession(c, "faketcp", "127.0.0.1:443")
		return &transport.DialResult{Stream: ss, Caps: ss.Capabilities(), Port: 443}, nil
	}
	d.tier2Dials.Add(1)
	go d.srvTier2.serveReliableStream(d.ctx, s)
	ss := newTierMockStreamSession(c, "udp-h3masq", "127.0.0.1:443")
	return &transport.DialResult{Stream: ss, Caps: ss.Capabilities(), Port: 443}, nil
}

func TestServerShareStripeHubBondsCrossTransportPipes(t *testing.T) {
	cfg, err := config.Parse([]byte("mode: server\npsk: share-hub-test-psk\n"))
	if err != nil {
		t.Fatal(err)
	}
	echoHandler := func(st net.Conn) {
		defer st.Close()
		_, _ = io.Copy(st, st)
	}
	primary, err := NewServer(nil, cfg, echoHandler)
	if err != nil {
		t.Fatal(err)
	}
	secondary, err := NewServer(nil, cfg, echoHandler)
	if err != nil {
		t.Fatal(err)
	}
	secondary.ShareStripeHub(primary)

	c0, s0 := net.Pipe()
	c1, s1 := net.Pipe()
	defer c0.Close()
	defer c1.Close()

	go primary.dispatchStream(s0, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 40001}, nil, nil, nil)
	go secondary.dispatchStream(s1, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 40002}, nil, nil, nil)

	flowID := randomFlowID()
	if err := writeStripePipeHeader(c0, flowID, 2, 0); err != nil {
		t.Fatal(err)
	}
	if err := writeStripePipeHeader(c1, flowID, 2, 1); err != nil {
		t.Fatal(err)
	}

	sc := NewStripedConn([]net.Conn{c0, c1})
	defer sc.Close()
	_ = sc.SetDeadline(time.Now().Add(3 * time.Second))

	payload := []byte("cross-transport-bonded-stripe-ok")
	if _, err := sc.Write(payload); err != nil {
		t.Fatalf("write bonded stream: %v", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(sc, got); err != nil {
		t.Fatalf("read bonded stream: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("got %q, want %q", got, payload)
	}

	// Closing both servers that share one stripeHub must be idempotent and panic-free.
	if err := secondary.Close(); err != nil {
		t.Fatalf("secondary.Close: %v", err)
	}
	if err := primary.Close(); err != nil {
		t.Fatalf("primary.Close: %v", err)
	}
}

func TestClientPoolMixedTierSameTierFilterAndConvergence(t *testing.T) {
	origTTL := stripeOrphanTTL
	stripeOrphanTTL = 300 * time.Millisecond
	t.Cleanup(func() { stripeOrphanTTL = origTTL })

	srvCfg, err := config.Parse([]byte("mode: server\npsk: tier-conv-test-psk\n"))
	if err != nil {
		t.Fatal(err)
	}
	echoHandler := func(st net.Conn) {
		defer st.Close()
		_, _ = io.Copy(st, st)
	}
	// Intentionally DO NOT share stripeHub between srvTier1 and srvTier2 to simulate
	// an un-upgraded server where mixing Tier-1 and Tier-2 pipes causes ErrStreamReset.
	srvTier1, err := NewServer(nil, srvCfg, echoHandler)
	if err != nil {
		t.Fatal(err)
	}
	defer srvTier1.Close()
	srvTier2, err := NewServer(nil, srvCfg, echoHandler)
	if err != nil {
		t.Fatal(err)
	}
	defer srvTier2.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	dialer := &tierSwitchingDialer{
		srvTier1: srvTier1,
		srvTier2: srvTier2,
		ctx:      ctx,
	}

	cliCfg, err := config.Parse([]byte("mode: client\npsk: tier-conv-test-psk\nserver_addr: 127.0.0.1:443\nstripe_conns: 2\n"))
	if err != nil {
		t.Fatal(err)
	}
	pool, err := NewClientPoolWithTransport(dialer, cliCfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()

	// Step 1: Open initial striped stream on Tier-2 (both slots dial Tier-2).
	st1, err := pool.OpenStream(ctx)
	if err != nil {
		t.Fatalf("initial Tier-2 OpenStream failed: %v", err)
	}
	_ = st1.SetDeadline(time.Now().Add(2 * time.Second))
	msg1 := []byte("tier2-baseline")
	if _, err := st1.Write(msg1); err != nil {
		t.Fatalf("tier2 write: %v", err)
	}
	got1 := make([]byte, len(msg1))
	if _, err := io.ReadFull(st1, got1); err != nil {
		t.Fatalf("tier2 read: %v", err)
	}
	_ = st1.Close()

	if pool.slots[0].tier() != 2 || pool.slots[1].tier() != 2 {
		t.Fatalf("expected both slots on tier 2 initially, got slot0=%d slot1=%d",
			pool.slots[0].tier(), pool.slots[1].tier())
	}

	// Step 2: Tier-1 recovers, and slot[0] promotes to Tier-1 while slot[1] is still Tier-2.
	dialer.promoteTier1.Store(true)
	pool.slots[0].mu.Lock()
	if err := pool.dialSlotLocked(ctx, pool.slots[0], true); err != nil {
		pool.slots[0].mu.Unlock()
		t.Fatalf("slot[0] promote dial failed: %v", err)
	}
	pool.slots[0].mu.Unlock()

	// Step 3: Immediately open streams during and after transition — must NEVER hit ErrStreamReset.
	for i := 0; i < 4; i++ {
		st, err := pool.OpenStream(ctx)
		if err != nil {
			t.Fatalf("OpenStream #%d during/after Tier-1 promotion failed: %v", i, err)
		}
		_ = st.SetDeadline(time.Now().Add(2 * time.Second))
		msg := []byte("post-promote-echo")
		if _, err := st.Write(msg); err != nil {
			_ = st.Close()
			t.Fatalf("write #%d failed: %v", i, err)
		}
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(st, got); err != nil {
			_ = st.Close()
			t.Fatalf("read #%d failed (split-brain reset?): %v", i, err)
		}
		_ = st.Close()
		if !bytes.Equal(got, msg) {
			t.Fatalf("read #%d mismatch: got %q want %q", i, got, msg)
		}
	}

	// Step 4: Wait briefly for drainWorseTierSlots -> slotDialerLoop convergence to Tier-1.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if pool.slots[0].tier() == 1 && pool.slots[1].tier() == 1 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if pool.slots[0].tier() != 1 || pool.slots[1].tier() != 1 {
		t.Fatalf("expected pool to converge all slots to tier 1, got slot0=%d slot1=%d (tier1Dials=%d tier2Dials=%d)",
			pool.slots[0].tier(), pool.slots[1].tier(), dialer.tier1Dials.Load(), dialer.tier2Dials.Load())
	}
}
