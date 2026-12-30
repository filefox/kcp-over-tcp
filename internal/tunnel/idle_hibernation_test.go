package tunnel

import (
	"context"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtaci/smux"

	"kot/internal/config"
	"kot/pkg/transport"
)

func TestClientPoolIdleStripeShrinkAndFullHibernation(t *testing.T) {
	cfg := &config.Config{
		ServerAddr:  "203.0.113.70:8443",
		ConnNum:     3,
		StripeConns: 3,
		KCP:         config.KCPConfig{MTU: 1350},
	}
	var dialCount atomic.Int32
	var closedCount atomic.Int32
	dialer := &countingStreamDialer{
		inner: &fakeStreamDialer{
			peerKey: cfg.ServerAddr,
			srvFn: func(c net.Conn) {
				defer closedCount.Add(1)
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
		},
		dials: &dialCount,
	}

	pool, err := NewClientPoolWithTransport(dialer, cfg, nil)
	if err != nil {
		t.Fatalf("NewClientPoolWithTransport: %v", err)
	}
	defer pool.Close()

	pool.SetIdleTimeouts(120*time.Millisecond, 260*time.Millisecond)

	// 1. Unused pool starts with 0 dialed connections.
	if got := dialCount.Load(); got != 0 {
		t.Fatalf("expected 0 dials on unused pool, got %d", got)
	}
	if pool.hasAnyOpenSlot() {
		t.Fatal("expected unused pool to have 0 open slots")
	}

	// 2. Dial all 3 slots via OpenStream (stripe=3).
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	st, err := pool.OpenStream(ctx)
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	if st.Close() != nil {
		t.Fatal("close stream failed")
	}
	// Wait for smux stream close to settle on all slots.
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) && pool.hasActiveUserWork() {
		time.Sleep(10 * time.Millisecond)
	}
	if !pool.slots[0].hasSession.Load() || !pool.slots[1].hasSession.Load() || !pool.slots[2].hasSession.Load() {
		t.Fatal("expected all 3 slots dialed after stripe=3 OpenStream")
	}

	// 3. Stage 1 (shrinkAfter): excess slots 1..2 close while slot 0 stays warm.
	pool.reapIdleSlotsAndHibernate(time.Now().Add(150 * time.Millisecond))
	if !pool.slots[0].hasSession.Load() {
		t.Fatal("expected slot 0 to remain warm after Stage 1 shrink")
	}
	if pool.slots[1].hasSession.Load() || pool.slots[2].hasSession.Load() {
		t.Fatal("expected excess slots 1..2 to close after Stage 1 shrink")
	}

	// 4. Stage 2 (sleepAfter): full endpoint hibernation closes slot 0 too (0 active conns).
	pool.reapIdleSlotsAndHibernate(time.Now().Add(320 * time.Millisecond))
	if pool.hasAnyOpenSlot() {
		t.Fatal("expected 0 open slots after Stage 2 full endpoint hibernation")
	}
	if got := pool.Status().HealthySlots; got != 0 {
		t.Fatalf("expected HealthySlots=0 after hibernation, got %d", got)
	}

	// 5. Re-opening a stream transparently wakes up the hibernated endpoint.
	dialsBeforeWake := dialCount.Load()
	st2, err := pool.OpenStream(ctx)
	if err != nil {
		t.Fatalf("OpenStream wake from hibernation: %v", err)
	}
	defer st2.Close()
	if dialCount.Load() <= dialsBeforeWake {
		t.Fatal("expected wake-on-demand to dial fresh slot(s)")
	}
}

func TestClientPoolDormantRebindNeverEagerlyDials(t *testing.T) {
	cfg := &config.Config{
		ServerAddr:  "203.0.113.71:8443",
		ConnNum:     1,
		StripeConns: 0, // auto
		KCP:         config.KCPConfig{MTU: 1350},
	}
	var dialCount atomic.Int32
	dialer := &countingStreamDialer{
		inner: &fakeStreamDialer{peerKey: cfg.ServerAddr},
		dials: &dialCount,
	}
	pool, err := NewClientPoolWithTransport(dialer, cfg, nil)
	if err != nil {
		t.Fatalf("NewClientPoolWithTransport: %v", err)
	}
	defer pool.Close()

	// Network roam on a never-used endpoint must NOT eagerly dial it.
	if err := pool.RebindTransportLocalNetwork(cfg.ServerAddr, nil, 8443, dialer, true); err != nil {
		t.Fatalf("RebindTransportLocalNetwork: %v", err)
	}
	time.Sleep(120 * time.Millisecond)
	if got := dialCount.Load(); got != 0 {
		t.Fatalf("dormant pool eagerly dialed %d times on network roam", got)
	}
}

func TestClientPoolDeadNodeConcurrentCallersBailOnCtxCancel(t *testing.T) {
	cfg := &config.Config{
		ServerAddr:  "192.0.2.1:2083",
		ConnNum:     1,
		StripeConns: 1,
		KCP:         config.KCPConfig{MTU: 1350},
	}
	hanging := &slowFailDialer{delay: 500 * time.Millisecond}
	pool, err := NewClientPoolWithTransport(hanging, cfg, nil)
	if err != nil {
		t.Fatalf("NewClientPoolWithTransport: %v", err)
	}
	defer pool.Close()

	const n = 10
	start := time.Now()
	var wg sync.WaitGroup
	errs := make([]error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 350*time.Millisecond)
			defer cancel()
			_, errs[idx] = pool.OpenStream(ctx)
		}(i)
	}
	wg.Wait()
	elapsed := time.Since(start)
	for i, e := range errs {
		if e == nil {
			t.Fatalf("caller %d unexpectedly succeeded on dead node", i)
		}
	}
	// Without ctx-check after acquiring slot.mu, 10 queued callers would serialize
	// to 10 * 350ms = 3.5s+. With fast-fail ctx check, all 10 bail within ~1s.
	if elapsed > 1500*time.Millisecond {
		t.Fatalf("10 concurrent callers on dead node serialized for %s (want < 1.5s)", elapsed)
	}
}

func TestStatusNonBlockingWhileSlotDialingDeadHost(t *testing.T) {
	cfg := &config.Config{
		Name:        "dead-node",
		ServerAddr:  "192.0.2.1:2083",
		ConnNum:     1,
		StripeConns: 1,
		KCP:         config.KCPConfig{MTU: 1350},
	}
	hanging := &slowFailDialer{delay: 3 * time.Second}
	pool, err := NewClientPoolWithTransport(hanging, cfg, nil)
	if err != nil {
		t.Fatalf("NewClientPoolWithTransport: %v", err)
	}
	defer pool.Close()

	dialCtx, dialCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer dialCancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = pool.OpenStream(dialCtx)
	}()
	time.Sleep(50 * time.Millisecond)

	// Status() MUST return immediately (< 20ms) even while slot 0 holds slot.mu
	// inside a 2s dead-host Dial, so Balancer and /status.json are never blocked!
	start := time.Now()
	st := pool.Status()
	if elapsed := time.Since(start); elapsed > 50*time.Millisecond {
		t.Fatalf("Status() blocked for %s while slot was dialing dead host", elapsed)
	}
	if st.HealthySlots != 0 {
		t.Fatalf("expected HealthySlots=0 while dialing, got %d", st.HealthySlots)
	}
	dialCancel()
	<-done
}

type countingStreamDialer struct {
	inner *fakeStreamDialer
	dials *atomic.Int32
}

func (d *countingStreamDialer) Name() string     { return d.inner.Name() }
func (d *countingStreamDialer) Preflight() error { return nil }
func (d *countingStreamDialer) Dial(ctx context.Context, port uint16) (*transport.DialResult, error) {
	d.dials.Add(1)
	return d.inner.Dial(ctx, port)
}

type slowFailDialer struct {
	delay time.Duration
}

func (d *slowFailDialer) Name() string     { return "udp-h3masq" }
func (d *slowFailDialer) Preflight() error { return nil }
func (d *slowFailDialer) Dial(ctx context.Context, _ uint16) (*transport.DialResult, error) {
	t := time.NewTimer(d.delay)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-t.C:
		return nil, context.DeadlineExceeded
	}
}
