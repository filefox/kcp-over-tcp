package tunnel

import (
	"context"
	"net"
	"runtime"
	"sync"
	"testing"
	"time"

	"kot/internal/config"
	"kot/pkg/transport"
)

type blockingWritePipe struct {
	net.Conn
	blockCh chan struct{}
	once    sync.Once
}

func newBlockingWritePipe() *blockingWritePipe {
	a, b := net.Pipe()
	_ = b.Close() // keep only as fallback; Write blocks on blockCh
	return &blockingWritePipe{Conn: a, blockCh: make(chan struct{})}
}

func (p *blockingWritePipe) Write(_ []byte) (int, error) {
	<-p.blockCh
	return 0, net.ErrClosed
}

func (p *blockingWritePipe) Read(_ []byte) (int, error) {
	<-p.blockCh
	return 0, net.ErrClosed
}

func (p *blockingWritePipe) Close() error {
	p.once.Do(func() { close(p.blockCh) })
	return p.Conn.Close()
}

func TestStripedConnCloseWriteAndCloseNoDeadlock(t *testing.T) {
	bp := newBlockingWritePipe()
	sc := NewStripedConn([]net.Conn{bp})

	if _, err := sc.Write([]byte("hello")); err != nil {
		t.Fatalf("Write: %v", err)
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_ = sc.CloseWrite()
	}()
	go func() {
		defer wg.Done()
		time.Sleep(30 * time.Millisecond)
		_ = sc.Close()
	}()

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("StripedConn CloseWrite + Close deadlocked")
	}
}

func TestStripedConnBLESTWithholdBoundsWait(t *testing.T) {
	bp := newBlockingWritePipe()
	p2a, p2b := net.Pipe()
	defer p2b.Close()

	mets := []func() PipeMetrics{
		func() PipeMetrics { return PipeMetrics{SRTTMs: 10, InFlight: 1, DelivBps: 100_000_000, Stalled: false} },
		func() PipeMetrics { return PipeMetrics{SRTTMs: 400, InFlight: 1, DelivBps: 1_000_000, Stalled: false} },
	}
	sc := NewStripedConnWithMetrics([]net.Conn{bp, p2a}, nil, mets)
	defer sc.Close()

	// Saturate pipe 0 writer + full queue so pickPipeWithECF enters BLEST withhold.
	for i := 0; i < stripePipeQueueLen+1; i++ {
		select {
		case sc.txChs[0] <- stripeChunk{frame: getStripeFrame(0)}:
		default:
		}
	}
	time.Sleep(15 * time.Millisecond)
	for len(sc.txChs[0]) < stripePipeQueueLen {
		select {
		case sc.txChs[0] <- stripeChunk{frame: getStripeFrame(0)}:
		default:
		}
	}
	sc.blestWithholdSinceNs.Store(0)

	idx, handled := sc.pickPipeWithECF(2, 1000, false)
	if !handled || idx != -1 {
		t.Fatalf("expected initial BLEST withhold (-1, true), got (%d, %v)", idx, handled)
	}
	time.Sleep(230 * time.Millisecond)
	idx2, handled2 := sc.pickPipeWithECF(2, 1000, false)
	if !handled2 || idx2 != 1 {
		t.Fatalf("expected BLEST withhold to expire and pick pipe 1, got (%d, %v)", idx2, handled2)
	}
}

func TestPacedPacketConnStopGCDoesNotCloseUnderlying(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	defer pc.Close()

	before := runtime.NumGoroutine()
	wrapped := WrapBrutalPacketConnShared(pc, config.KCPConfig{BandwidthMbps: 50}, NewHostPacerTable())
	paced, ok := wrapped.(*PacedPacketConn)
	if !ok {
		t.Fatal("expected *PacedPacketConn")
	}
	paced.stopGC()
	time.Sleep(40 * time.Millisecond)
	after := runtime.NumGoroutine()
	if after > before+1 {
		t.Fatalf("possible gcLoop leak: goroutines before=%d after=%d", before, after)
	}
	// Underlying PacketConn must still be usable.
	if _, err := pc.WriteTo([]byte("ok"), pc.LocalAddr()); err != nil {
		t.Fatalf("underlying PacketConn closed by stopGC: %v", err)
	}
}

func TestClientPoolEnsureSlotDialedDoesNotReuseDrainingSlot(t *testing.T) {
	cfg := &config.Config{
		ServerAddr:  "198.51.100.1:443",
		ConnNum:     1,
		StripeConns: 1,
	}
	p, err := NewClientPoolWithTransport(nilDialer{}, cfg, nil)
	if err != nil {
		t.Fatalf("NewClientPoolWithTransport: %v", err)
	}
	defer p.Close()

	p.slots[0].draining.Store(true)
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	if err := p.ensureSlotDialed(ctx, p.slots[0]); err == nil {
		t.Fatal("expected ensureSlotDialed to redial draining slot rather than returning nil")
	}
}

type nilDialer struct{}

func (nilDialer) Name() string { return "nil-dialer" }

func (nilDialer) Preflight() error { return nil }

func (nilDialer) Dial(ctx context.Context, _ uint16) (*transport.DialResult, error) {
	return nil, context.DeadlineExceeded
}
