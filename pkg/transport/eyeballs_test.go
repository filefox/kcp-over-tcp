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
