package tunnel

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"kot/internal/config"
	"kot/pkg/transport"
)

type stubTierStream struct {
	net.Conn
	name string
	done chan struct{}
}

func (s *stubTierStream) Capabilities() transport.Capabilities {
	return transport.Capabilities{Name: s.name, Reliable: true}
}
func (s *stubTierStream) PeerKey() string           { return s.name }
func (s *stubTierStream) Done() <-chan struct{}     { return s.done }
func (s *stubTierStream) UsedPQ() bool              { return false }
func (s *stubTierStream) NegotiatedCipher() string  { return "aes-128-gcm" }
func (s *stubTierStream) LastAuthRxUnixNano() int64 { return time.Now().UnixNano() }
func (s *stubTierStream) Close() error {
	if s.Conn != nil {
		_ = s.Conn.Close()
	}
	return nil
}

func TestDialTargetAttemptExhaustsTier1AcrossPortsAndCoolsBlockedPorts(t *testing.T) {
	var tier2Dialed atomic.Bool
	var tier3Dialed atomic.Bool
	var mu sync.Mutex
	var dialedPorts []uint16

	he := transport.NewHappyEyeballsDialer("auto", []transport.Candidate{
		{
			Name:      "faketcp",
			MultiPort: true,
			Dial: func(ctx context.Context, port uint16) (*transport.DialResult, error) {
				mu.Lock()
				dialedPorts = append(dialedPorts, port)
				mu.Unlock()
				if port == 443 || port == 8443 {
					return nil, errors.New("faketcp peer reset")
				}
				c1, c2 := net.Pipe()
				_ = c2.Close()
				st := &stubTierStream{Conn: c1, name: "faketcp-l2", done: make(chan struct{})}
				return &transport.DialResult{Stream: st, Caps: st.Capabilities(), Port: port}, nil
			},
		},
		{
			Name:      "udp-h3masq",
			MultiPort: true,
			Dial: func(ctx context.Context, port uint16) (*transport.DialResult, error) {
				tier2Dialed.Store(true)
				return nil, errors.New("should not reach udp")
			},
		},
		{
			Name: "xhttp",
			Dial: func(ctx context.Context, port uint16) (*transport.DialResult, error) {
				tier3Dialed.Store(true)
				return nil, errors.New("should not reach xhttp")
			},
		},
	}, 20*time.Millisecond)

	pt := newPortTrackerRanges([]config.PortRange{
		{Start: 443, End: 443},
		{Start: 2083, End: 2083},
		{Start: 2087, End: 2087},
		{Start: 2096, End: 2096},
		{Start: 8443, End: 8443},
	}, 443)
	target := &poolTarget{
		serverAddr: "203.0.113.10:443",
		dialer:     he,
		ports:      pt,
	}

	res, dialedPort, _, err := dialTargetAttempt(context.Background(), target, 0, 0)
	if err != nil {
		t.Fatalf("dialTargetAttempt failed: %v", err)
	}
	_ = res.Close()

	if dialedPort != 2083 || res.Caps.Name != "faketcp-l2" {
		t.Fatalf("expected faketcp-l2 on port 2083, got port=%d cap=%s", dialedPort, res.Caps.Name)
	}
	if tier2Dialed.Load() || tier3Dialed.Load() {
		t.Fatalf("lower tiers must not be dialed while Tier-1 port 2083 works (tier2=%v tier3=%v)", tier2Dialed.Load(), tier3Dialed.Load())
	}

	// Port 443 failed during Tier-1 hunting and should now be in cooldown so the
	// next candidatePorts list prioritizes healthy/ready ports ahead of 443.
	nextCands := pt.candidatePorts(0, 0, 6, time.Now())
	if len(nextCands) != 5 {
		t.Fatalf("expected all 5 configured ports in candidate list, got %v", nextCands)
	}
	if nextCands[0] == 443 {
		t.Fatalf("expected cooled-down port 443 deprioritized, got %v (initial dialed=%v)", nextCands, dialedPorts)
	}
}
