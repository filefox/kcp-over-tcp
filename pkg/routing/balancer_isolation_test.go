package routing

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"kot/internal/tunnel"
)

func TestBalancerDeadFirstNodeFailsOverWithinCallerBudget(t *testing.T) {
	var deadCalls atomic.Int32
	deadNode := EndpointHandle{
		Name: "dead-blackhole",
		OpenStream: func(ctx context.Context) (net.Conn, error) {
			deadCalls.Add(1)
			<-ctx.Done()
			return nil, ctx.Err()
		},
		Status: func() tunnel.EndpointStatus {
			return tunnel.EndpointStatus{Name: "dead-blackhole", HealthySlots: 1, SRTTMs: 30}
		},
	}
	healthyNode := EndpointHandle{
		Name: "healthy-backup",
		OpenStream: func(ctx context.Context) (net.Conn, error) {
			c1, c2 := net.Pipe()
			_ = c2.Close()
			return c1, nil
		},
		Status: func() tunnel.EndpointStatus {
			return tunnel.EndpointStatus{Name: "healthy-backup", HealthySlots: 1, SRTTMs: 120}
		},
	}

	bal := NewBalancer("auto", []EndpointHandle{deadNode, healthyNode})

	// Caller gives a 2s total timeout. Without per-candidate budgeting, deadNode
	// would consume the entire 2s and prevent failover to healthyNode!
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	start := time.Now()
	conn, picked, err := bal.OpenStream(ctx, "")
	if err != nil {
		t.Fatalf("expected failover to healthy-backup within 2s caller budget, got err=%v after %s", err, time.Since(start))
	}
	_ = conn.Close()
	if picked != "healthy-backup" {
		t.Fatalf("picked = %q, want healthy-backup", picked)
	}

	// Second call immediately picks healthy-backup (0ms) because dead-blackhole is in cooldown.
	start2 := time.Now()
	conn2, picked2, err := bal.OpenStream(ctx, "")
	if err != nil || picked2 != "healthy-backup" {
		t.Fatalf("second call = (%q, %v), want healthy-backup", picked2, err)
	}
	_ = conn2.Close()
	if time.Since(start2) > 100*time.Millisecond {
		t.Fatalf("second call unexpectedly hit cooled-down dead node (%s)", time.Since(start2))
	}
	if deadCalls.Load() != 1 {
		t.Fatalf("expected dead-blackhole called only once, got %d", deadCalls.Load())
	}
}
