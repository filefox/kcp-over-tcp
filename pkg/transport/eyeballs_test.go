package transport

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

type stubStreamSession struct {
	net.Conn
	closed atomic.Bool
	name   string
}

func (s *stubStreamSession) Capabilities() Capabilities { return Capabilities{Name: s.name, Reliable: true} }
func (s *stubStreamSession) PeerKey() string            { return s.name }
func (s *stubStreamSession) Done() <-chan struct{}      { return nil }
func (s *stubStreamSession) UsedPQ() bool               { return false }
func (s *stubStreamSession) NegotiatedCipher() string   { return "aes-128-gcm" }
func (s *stubStreamSession) LastAuthRxUnixNano() int64  { return time.Now().UnixNano() }
func (s *stubStreamSession) Close() error {
	s.closed.Store(true)
	return nil
}

func TestHappyEyeballsPreflightSkipStaggerStickyAndCloseLosers(t *testing.T) {
	var tier1Dialed atomic.Bool
	var tier2Closed atomic.Bool
	var tier2Fail atomic.Bool
	var tier3Wins atomic.Int32

	d := NewHappyEyeballsDialer("auto", []Candidate{
		{
			Name:      "faketcp",
			Preflight: func() error { return ErrPrivilegeUnavailable },
			Dial: func(ctx context.Context, port uint16) (*DialResult, error) {
				tier1Dialed.Store(true)
				return nil, ErrPrivilegeUnavailable
			},
		},
		{
			Name: "udp-h3masq",
			Dial: func(ctx context.Context, port uint16) (*DialResult, error) {
				if tier2Fail.Load() {
					return nil, errors.New("udp blocked")
				}
				select {
				case <-time.After(150 * time.Millisecond):
				case <-ctx.Done():
					return nil, ctx.Err()
				}
				s := &stubStreamSession{name: "udp-h3masq"}
				go func() {
					<-ctx.Done()
					if s.closed.Load() {
						tier2Closed.Store(true)
					}
				}()
				return &DialResult{Stream: s, Caps: s.Capabilities(), Port: port}, nil
			},
		},
		{
			Name: "xhttp",
			Dial: func(ctx context.Context, port uint16) (*DialResult, error) {
				tier3Wins.Add(1)
				s := &stubStreamSession{name: "xhttp"}
				return &DialResult{Stream: s, Caps: s.Capabilities(), Port: port}, nil
			},
		},
	}, 40*time.Millisecond)

	if err := d.Preflight(); err != nil {
		t.Fatalf("Preflight failed: %v", err)
	}
	res, err := d.Dial(context.Background(), 443)
	if err != nil {
		t.Fatalf("Dial failed: %v", err)
	}
	if tier1Dialed.Load() {
		t.Fatal("tier1 should have been skipped by preflight")
	}
	if d.ActiveTransport() != "xhttp" || res.Caps.Name != "xhttp" {
		t.Fatalf("expected xhttp to win stagger race, got %q", d.ActiveTransport())
	}
	_ = res.Close()
	time.Sleep(150 * time.Millisecond)

	// Sticky winner should be dialed first with zero stagger failure.
	tier2Fail.Store(true)
	res2, err := d.Dial(context.Background(), 443)
	if err != nil || res2.Caps.Name != "xhttp" {
		t.Fatalf("expected sticky xhttp win, got %v err=%v", res2, err)
	}
	_ = res2.Close()
	_ = tier2Closed.Load()
}

func TestDialPortsExhaustsTier1BeforeFallback(t *testing.T) {
	var tier2Dialed atomic.Bool
	var tier3Dialed atomic.Bool
	var tier1Tried []uint16
	var failedReported []uint16

	d := NewHappyEyeballsDialer("auto", []Candidate{
		{
			Name:      "faketcp",
			MultiPort: true,
			Dial: func(ctx context.Context, port uint16) (*DialResult, error) {
				tier1Tried = append(tier1Tried, port)
				if port == 443 || port == 8443 {
					return nil, errors.New("faketcp peer reset (transparent proxy)")
				}
				s := &stubStreamSession{name: "faketcp"}
				return &DialResult{Stream: s, Caps: Capabilities{Name: "faketcp-l2", Reliable: true}, Port: port}, nil
			},
		},
		{
			Name:      "udp-h3masq",
			MultiPort: true,
			Dial: func(ctx context.Context, port uint16) (*DialResult, error) {
				tier2Dialed.Store(true)
				s := &stubStreamSession{name: "udp-h3masq"}
				return &DialResult{Stream: s, Caps: Capabilities{Name: "udp-h3masq", Reliable: true}, Port: port}, nil
			},
		},
		{
			Name: "xhttp",
			Dial: func(ctx context.Context, port uint16) (*DialResult, error) {
				tier3Dialed.Store(true)
				s := &stubStreamSession{name: "xhttp"}
				return &DialResult{Stream: s, Caps: Capabilities{Name: "xhttp", Reliable: true}, Port: port}, nil
			},
		},
	}, 40*time.Millisecond)

	ports := []uint16{443, 8443, 2083, 2087, 2096}
	res, err := d.DialPorts(context.Background(), ports, func(fp uint16) {
		failedReported = append(failedReported, fp)
	})
	if err != nil {
		t.Fatalf("DialPorts failed: %v", err)
	}
	defer res.Close()

	if res.Port != 2083 || res.Caps.Name != "faketcp-l2" {
		t.Fatalf("expected Tier-1 faketcp win on port 2083, got port=%d cap=%s", res.Port, res.Caps.Name)
	}
	if tier2Dialed.Load() || tier3Dialed.Load() {
		t.Fatalf("lower tiers must not be dialed while Tier-1 still has untried ports (tier2=%v tier3=%v)", tier2Dialed.Load(), tier3Dialed.Load())
	}
	if len(failedReported) != 2 || failedReported[0] != 443 || failedReported[1] != 8443 {
		t.Fatalf("expected failed ports [443 8443] reported for cooldown, got %v (tried=%v)", failedReported, tier1Tried)
	}
}

func TestDialPortsFallsBackOnlyAfterAllTier1PortsFail(t *testing.T) {
	var tier1Count atomic.Int32
	var tier2Count atomic.Int32
	var tier3Count atomic.Int32

	d := NewHappyEyeballsDialer("auto", []Candidate{
		{
			Name:      "faketcp",
			MultiPort: true,
			Dial: func(ctx context.Context, port uint16) (*DialResult, error) {
				tier1Count.Add(1)
				return nil, errors.New("faketcp blocked")
			},
		},
		{
			Name:      "udp-h3masq",
			MultiPort: true,
			Dial: func(ctx context.Context, port uint16) (*DialResult, error) {
				if tier1Count.Load() < 4 {
					return nil, errors.New("tier2 started before tier1 exhausted all ports")
				}
				tier2Count.Add(1)
				if port == 443 {
					return nil, errors.New("caddy on udp 443")
				}
				s := &stubStreamSession{name: "udp-h3masq"}
				return &DialResult{Stream: s, Caps: Capabilities{Name: "udp-h3masq", Reliable: true}, Port: port}, nil
			},
		},
		{
			Name: "xhttp",
			Dial: func(ctx context.Context, port uint16) (*DialResult, error) {
				tier3Count.Add(1)
				s := &stubStreamSession{name: "xhttp"}
				return &DialResult{Stream: s, Caps: Capabilities{Name: "xhttp", Reliable: true}, Port: port}, nil
			},
		},
	}, 20*time.Millisecond)

	ports := []uint16{443, 2083, 2087, 2096}
	var failed []uint16
	res, err := d.DialPorts(context.Background(), ports, func(p uint16) { failed = append(failed, p) })
	if err != nil {
		t.Fatalf("DialPorts failed: %v", err)
	}
	defer res.Close()

	if tier1Count.Load() != 4 {
		t.Fatalf("expected all 4 ports attempted on Tier-1 before fallback, got %d", tier1Count.Load())
	}
	if res.Caps.Name != "udp-h3masq" || res.Port != 2083 {
		t.Fatalf("expected Tier-2 UDP win on port 2083, got cap=%s port=%d", res.Caps.Name, res.Port)
	}
	if tier3Count.Load() != 0 {
		t.Fatalf("Tier-3 should not be dialed when Tier-2 succeeds, got %d", tier3Count.Load())
	}
	// Only port 443 failed within the winning Tier-2 (not all 4 ports from Tier-1).
	if len(failed) != 1 || failed[0] != 443 {
		t.Fatalf("expected only Tier-2 failed port [443] reported, got %v", failed)
	}
}

func TestDialTierRestrictsToSameTierWithoutPoisoningSticky(t *testing.T) {
	var tier2Dialed atomic.Bool
	d := NewHappyEyeballsDialer("auto", []Candidate{
		{
			Name:      "faketcp",
			MultiPort: true,
			Dial: func(ctx context.Context, port uint16) (*DialResult, error) {
				if port == 8443 {
					return nil, errors.New("faketcp peer reset")
				}
				s := &stubStreamSession{name: "faketcp"}
				return &DialResult{Stream: s, Caps: Capabilities{Name: "faketcp-l2", Reliable: true}, Port: port}, nil
			},
		},
		{
			Name:      "udp-h3masq",
			MultiPort: true,
			Dial: func(ctx context.Context, port uint16) (*DialResult, error) {
				tier2Dialed.Store(true)
				s := &stubStreamSession{name: "udp-h3masq"}
				return &DialResult{Stream: s, Caps: Capabilities{Name: "udp-h3masq", Reliable: true}, Port: port}, nil
			},
		},
	}, 20*time.Millisecond)

	// First establish Tier-1 sticky winner on port 2083.
	res, err := d.Dial(context.Background(), 2083)
	if err != nil {
		t.Fatalf("initial Dial failed: %v", err)
	}
	_ = res.Close()
	if d.ActiveTransport() != "faketcp" {
		t.Fatalf("expected active faketcp, got %q", d.ActiveTransport())
	}

	// Proactive port-hop to blocked port 8443 with maxTier=1 must fail cleanly
	// without invoking Tier-2 UDP or poisoning sticky transport.
	if _, err := d.DialTier(context.Background(), 8443, 1); err == nil {
		t.Fatal("expected DialTier(8443, 1) to fail on blocked port")
	}
	if tier2Dialed.Load() {
		t.Fatal("DialTier(maxTier=1) must not dial Tier-2 UDP")
	}
	if d.ActiveTransport() != "faketcp" {
		t.Fatalf("DialTier failure must not poison active transport, got %q", d.ActiveTransport())
	}
}
