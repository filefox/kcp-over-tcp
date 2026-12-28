package netbind

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func newFakeConn(network, addr string) net.Conn {
	c1, c2 := net.Pipe()
	_ = c2.Close()
	return &taggedFakeConn{Conn: c1, netName: network, addrStr: addr}
}

type taggedFakeConn struct {
	net.Conn
	netName string
	addrStr string
}

func (c *taggedFakeConn) RemoteAddr() net.Addr {
	return fakeAddr{network: c.netName, str: c.addrStr}
}

type fakeAddr struct {
	network string
	str     string
}

func (a fakeAddr) Network() string { return a.network }
func (a fakeAddr) String() string  { return a.str }

func TestDualStackBlackholedIPv6AutoDeprioritizes(t *testing.T) {
	nowVal := time.Unix(1790000000, 0)
	var v4Attempts, v6Attempts atomic.Int32
	health := &dualStackHealth{}

	d := &dualStackDialer{
		timeout:               2 * time.Second,
		health:                health,
		staggerDelay:          25 * time.Millisecond,
		degradedFallbackDelay: 200 * time.Millisecond,
		now:                   func() time.Time { return nowVal },
		lookupIP: func(_ context.Context, _ string) ([]net.IPAddr, error) {
			return []net.IPAddr{
				{IP: net.ParseIP("2606:4700:4700::1111")},
				{IP: net.ParseIP("1.1.1.1")},
			}, nil
		},
		dialAddr: func(ctx context.Context, network, address string) (net.Conn, error) {
			if network == "tcp6" {
				v6Attempts.Add(1)
				<-ctx.Done()
				return nil, ctx.Err()
			}
			v4Attempts.Add(1)
			return newFakeConn(network, address), nil
		},
	}

	// Dials 1 & 2: IPv6 blackholed -> stagger triggers IPv4 win -> IPv6 degraded after 2 losses.
	for i := 0; i < 2; i++ {
		c, err := d.DialContext(context.Background(), "tcp", "dual.example.com:443")
		if err != nil {
			t.Fatalf("dial %d failed: %v", i+1, err)
		}
		if c.RemoteAddr().Network() != "tcp4" {
			t.Fatalf("dial %d expected tcp4 win, got %s", i+1, c.RemoteAddr().Network())
		}
		_ = c.Close()
	}
	if v6Attempts.Load() != 2 || v4Attempts.Load() != 2 {
		t.Fatalf("after 2 dials: v6=%d v4=%d, want 2/2", v6Attempts.Load(), v4Attempts.Load())
	}

	// Dial 3: IPv6 is in cooldown -> IPv4 tried immediately at 0ms without touching IPv6!
	t0 := time.Now()
	c, err := d.DialContext(context.Background(), "tcp", "dual.example.com:443")
	elapsed := time.Since(t0)
	if err != nil {
		t.Fatalf("dial 3 failed: %v", err)
	}
	_ = c.Close()
	if v6Attempts.Load() != 2 {
		t.Fatalf("dial 3 should not attempt degraded IPv6, got v6Attempts=%d", v6Attempts.Load())
	}
	if elapsed >= 20*time.Millisecond {
		t.Fatalf("dial 3 should not pay stagger delay, took %v", elapsed)
	}

	// UDP address preference must also pick IPv4 while IPv6 is degraded.
	chosen := health.preferHealthyIP([]net.IP{net.ParseIP("2606:4700:4700::1111"), net.ParseIP("1.1.1.1")}, nowVal)
	if chosen.To4() == nil {
		t.Fatalf("preferHealthyIP picked %v, want IPv4 while IPv6 degraded", chosen)
	}
}

func TestDualStackBlackholedIPv4AutoDeprioritizes(t *testing.T) {
	nowVal := time.Unix(1790000000, 0)
	var v4Attempts, v6Attempts atomic.Int32
	health := &dualStackHealth{}

	d := &dualStackDialer{
		timeout:               2 * time.Second,
		health:                health,
		staggerDelay:          25 * time.Millisecond,
		degradedFallbackDelay: 200 * time.Millisecond,
		now:                   func() time.Time { return nowVal },
		lookupIP: func(_ context.Context, _ string) ([]net.IPAddr, error) {
			return []net.IPAddr{
				{IP: net.ParseIP("1.1.1.1")},
				{IP: net.ParseIP("2606:4700:4700::1111")},
			}, nil
		},
		dialAddr: func(ctx context.Context, network, address string) (net.Conn, error) {
			if network == "tcp4" {
				v4Attempts.Add(1)
				<-ctx.Done()
				return nil, ctx.Err()
			}
			v6Attempts.Add(1)
			return newFakeConn(network, address), nil
		},
	}

	for i := 0; i < 2; i++ {
		c, err := d.DialContext(context.Background(), "tcp", "dual.example.com:443")
		if err != nil {
			t.Fatalf("dial %d failed: %v", i+1, err)
		}
		if c.RemoteAddr().Network() != "tcp6" {
			t.Fatalf("dial %d expected tcp6 win, got %s", i+1, c.RemoteAddr().Network())
		}
		_ = c.Close()
	}

	c, err := d.DialContext(context.Background(), "tcp", "dual.example.com:443")
	if err != nil {
		t.Fatalf("dial 3 failed: %v", err)
	}
	_ = c.Close()
	if v4Attempts.Load() != 2 {
		t.Fatalf("dial 3 should not attempt degraded IPv4, got v4Attempts=%d", v4Attempts.Load())
	}

	chosen := health.preferHealthyIP([]net.IP{net.ParseIP("1.1.1.1"), net.ParseIP("2606:4700:4700::1111")}, nowVal)
	if chosen.To4() != nil {
		t.Fatalf("preferHealthyIP picked %v, want IPv6 while IPv4 degraded", chosen)
	}
}

func TestDualStackCooldownProbeEscalationAndRecovery(t *testing.T) {
	var mu sync.Mutex
	nowVal := time.Unix(1790000000, 0)
	getNow := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return nowVal
	}
	advance := func(dt time.Duration) {
		mu.Lock()
		nowVal = nowVal.Add(dt)
		mu.Unlock()
	}

	var v6Healthy atomic.Bool
	var v6Attempts atomic.Int32
	health := &dualStackHealth{}

	d := &dualStackDialer{
		timeout:               2 * time.Second,
		health:                health,
		staggerDelay:          20 * time.Millisecond,
		degradedFallbackDelay: 200 * time.Millisecond,
		now:                   getNow,
		lookupIP: func(_ context.Context, _ string) ([]net.IPAddr, error) {
			return []net.IPAddr{
				{IP: net.ParseIP("2606:4700:4700::1111")},
				{IP: net.ParseIP("1.1.1.1")},
			}, nil
		},
		dialAddr: func(ctx context.Context, network, address string) (net.Conn, error) {
			if network == "tcp6" {
				v6Attempts.Add(1)
				if !v6Healthy.Load() {
					return nil, errors.New("network unreachable")
				}
				return newFakeConn(network, address), nil
			}
			return newFakeConn(network, address), nil
		},
	}

	// Trigger initial 3m cooldown on IPv6.
	for i := 0; i < 2; i++ {
		c, err := d.DialContext(context.Background(), "tcp", "dual.example.com:443")
		if err != nil {
			t.Fatalf("dial %d: %v", i+1, err)
		}
		_ = c.Close()
	}
	if v6Attempts.Load() != 2 {
		t.Fatalf("expected 2 v6 attempts, got %d", v6Attempts.Load())
	}

	// After 3m + 1s, one probe retries IPv6, fails, and escalates cooldown to 10m.
	advance(3*time.Minute + time.Second)
	c, err := d.DialContext(context.Background(), "tcp", "dual.example.com:443")
	if err != nil {
		t.Fatalf("probe dial failed: %v", err)
	}
	_ = c.Close()
	if v6Attempts.Load() != 3 {
		t.Fatalf("expected 1 post-cooldown probe (total 3), got %d", v6Attempts.Load())
	}

	// 5 minutes later (< 10m escalated cooldown): IPv6 must still be skipped.
	advance(5 * time.Minute)
	c, err = d.DialContext(context.Background(), "tcp", "dual.example.com:443")
	if err != nil {
		t.Fatalf("mid-cooldown dial failed: %v", err)
	}
	_ = c.Close()
	if v6Attempts.Load() != 3 {
		t.Fatalf("IPv6 should stay skipped during 10m cooldown, got v6Attempts=%d", v6Attempts.Load())
	}

	// After 10m total, IPv6 recovers -> probe succeeds -> IPv6 immediately restored!
	v6Healthy.Store(true)
	advance(5*time.Minute + time.Second)
	c, err = d.DialContext(context.Background(), "tcp", "dual.example.com:443")
	if err != nil {
		t.Fatalf("recovery dial failed: %v", err)
	}
	if c.RemoteAddr().Network() != "tcp6" {
		t.Fatalf("expected recovered tcp6 win, got %s", c.RemoteAddr().Network())
	}
	_ = c.Close()
	if v6Attempts.Load() != 4 {
		t.Fatalf("expected 4 v6 attempts after recovery, got %d", v6Attempts.Load())
	}
}

func TestDualStackBothFailDoesNotBlameAndDegradedFallbackWorks(t *testing.T) {
	nowVal := time.Unix(1790000000, 0)
	health := &dualStackHealth{}
	var v4Fail atomic.Bool
	var v6Fail atomic.Bool
	v4Fail.Store(true)
	v6Fail.Store(true)

	d := &dualStackDialer{
		timeout:               1 * time.Second,
		health:                health,
		staggerDelay:          15 * time.Millisecond,
		degradedFallbackDelay: 150 * time.Millisecond,
		now:                   func() time.Time { return nowVal },
		lookupIP: func(_ context.Context, _ string) ([]net.IPAddr, error) {
			return []net.IPAddr{
				{IP: net.ParseIP("2606:4700:4700::1111")},
				{IP: net.ParseIP("1.1.1.1")},
			}, nil
		},
		dialAddr: func(_ context.Context, network, address string) (net.Conn, error) {
			if network == "tcp4" && v4Fail.Load() {
				return nil, errors.New("connection refused")
			}
			if network == "tcp6" && v6Fail.Load() {
				return nil, errors.New("connection refused")
			}
			return newFakeConn(network, address), nil
		},
	}

	// Both families fail -> neither family should enter cooldown.
	for i := 0; i < 3; i++ {
		if _, err := d.DialContext(context.Background(), "tcp", "closed.example.com:443"); err == nil {
			t.Fatal("expected error when both families fail")
		}
	}
	if !health.v4.cooldownUntil.IsZero() || !health.v6.cooldownUntil.IsZero() {
		t.Fatalf("both-failed dials must not degrade families: v4=%v v6=%v", health.v4.cooldownUntil, health.v6.cooldownUntil)
	}

	// Now degrade IPv6 via 2 IPv4 wins, then fail IPv4 on a single target -> must still fall back to IPv6!
	v4Fail.Store(false)
	for i := 0; i < 2; i++ {
		c, err := d.DialContext(context.Background(), "tcp", "dual.example.com:443")
		if err != nil {
			t.Fatalf("degrade setup %d: %v", i, err)
		}
		_ = c.Close()
	}
	v4Fail.Store(true)
	v6Fail.Store(false)
	c, err := d.DialContext(context.Background(), "tcp", "v6only-reachable.example.com:443")
	if err != nil {
		t.Fatalf("expected fallback to degraded IPv6 when IPv4 fails, got: %v", err)
	}
	if c.RemoteAddr().Network() != "tcp6" {
		t.Fatalf("expected tcp6 fallback, got %s", c.RemoteAddr().Network())
	}
	_ = c.Close()
}
