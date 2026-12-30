package tunnel

import (
	"context"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"testing"
	"time"

	kcp "github.com/xtaci/kcp-go/v5"
	"github.com/xtaci/smux"

	"kcp-over-tcp/internal/config"
	"kcp-over-tcp/internal/faketcp"
	"kcp-over-tcp/internal/rawlink"
)

type blockingWritePipe struct {
	net.Conn
	blockCh chan struct{}
	once    sync.Once
}

func newBlockingWritePipe() *blockingWritePipe {
	a, b := net.Pipe()
	_ = b.Close()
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
	p, err := NewClientPool(func(ctx context.Context) (*faketcp.ClientConn, error) {
		return nil, context.DeadlineExceeded
	}, cfg, nil)
	if err != nil {
		t.Fatalf("NewClientPool: %v", err)
	}
	defer p.Close()

	p.slots[0].draining.Store(true)
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	if err := p.ensureSlotDialed(ctx, p.slots[0]); err == nil {
		t.Fatal("expected ensureSlotDialed to redial draining slot rather than returning nil")
	}
}

func TestPortTrackerRotatesCooledDownPorts(t *testing.T) {
	now := time.Now()
	pt := newPortTracker([]uint16{443, 2087, 2096})
	for _, p := range pt.ports {
		pt.stats[p].cooldownUntil = now.Add(time.Minute)
		pt.stats[p].lastTriedAt = now
	}
	seen := make(map[uint16]bool)
	for i := 0; i < 3; i++ {
		p := pt.pickPort(0, 0, now.Add(time.Duration(i+1)*time.Millisecond))
		seen[p] = true
	}
	if len(seen) != 3 {
		t.Fatalf("expected round-robin across all 3 cooled-down ports, got %v", seen)
	}
}

func TestDrainRTTRebaseSkippedDuringQueueBloat(t *testing.T) {
	p := &PacedPacketConn{}
	now := time.Now()
	hp := &hostPacer{
		bbrState:              bbrDrain,
		drainFromStartup:      true,
		drainStartAt:          now.Add(-4 * time.Second),
		drainStartSRTTMs:      897,
		drainMinSRTTMs:        450,
		drainLateMinSRTTMs:    450,
		drainPreStartupCapBps: 51 * 1e6 / 8,
		effectiveTargetBps:    42 * 1e6 / 8,
		minSRTTMs:             158,
	}
	hp.minSRTTMsAtomic.Store(158)
	w := &windowState{
		now:          now,
		srttInflated: true,
		srttSevere:   true,
		inDrain:      false,
		netSRTT:      2143,
		deliveredBps: 0,
		floorBps:     4 * 1e6 / 8,
		probeMax:     100 * 1e6 / 8,
	}
	var chg autoTuneChange
	p.stepBBRDrainLocked(hp, w, &chg)
	if chg.reason == "drain-rtt-rebase" {
		t.Fatalf("expected no drain-rtt-rebase during severe bloat/zero delivery, got %+v", chg)
	}
	if hp.bbrState != bbrProbeBW {
		t.Fatalf("expected bbrProbeBW exit without startup double, got state=%d", hp.bbrState)
	}
	if hp.minSRTTMs != 158 {
		t.Fatalf("expected minSRTTMs preserved at 158, got %d", hp.minSRTTMs)
	}
}

func TestCellularLossOutlierGuard(t *testing.T) {
	origHold, origMinAge, origCooldown := slotOutlierHold, slotOutlierMinAge, slotOutlierCooldown
	slotOutlierHold = 0
	slotOutlierMinAge = 0
	slotOutlierCooldown = 0
	t.Cleanup(func() {
		slotOutlierHold, slotOutlierMinAge, slotOutlierCooldown = origHold, origMinAge, origCooldown
	})

	cfg := &config.Config{
		Name:        "loss-guard",
		ServerAddr:  "198.51.100.1:443",
		ConnNum:     1,
		StripeConns: 2,
	}
	pool, err := NewClientPool(func(ctx context.Context) (*faketcp.ClientConn, error) {
		return nil, context.DeadlineExceeded
	}, cfg, nil)
	if err != nil {
		t.Fatalf("NewClientPool: %v", err)
	}
	defer pool.Close()

	cliLink, srvLink := rawlink.NewMockPair()
	defer srvLink.Close()
	cliEnv := rawlink.NetEnv{InterfaceName: "eth0", LocalIP: netip.MustParseAddr("192.168.100.10"), LocalMAC: [6]byte{2, 1, 2, 3, 4, 5}, GatewayMAC: [6]byte{2, 9, 8, 7, 6, 5}}
	srvEnv := rawlink.NetEnv{InterfaceName: "eth0", LocalIP: netip.MustParseAddr("203.0.113.10"), LocalMAC: [6]byte{2, 9, 8, 7, 6, 5}}
	srv, err := faketcp.ListenServer(srvLink, faketcp.ServerConfig{Env: srvEnv, ListenPort: 443, PSK: []byte("cell-test")})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	dctx, dcancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer dcancel()
	fc, err := faketcp.DialClient(dctx, cliLink, faketcp.ClientConfig{Env: cliEnv, ServerIP: srvEnv.LocalIP, ServerPort: 443, PSK: []byte("cell-test")})
	if err != nil {
		t.Fatal(err)
	}
	defer fc.Close()
	ks, err := kcp.NewConn2(fc.RemoteAddr(), nil, 0, 0, fc)
	if err != nil {
		t.Fatal(err)
	}
	defer ks.Close()
	ss, err := smux.Client(ks, NewSmuxConfig(false))
	if err != nil {
		t.Fatal(err)
	}
	defer ss.Close()

	st, err := ss.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	sl0, sl1 := pool.slots[0], pool.slots[1]
	sl1.mu.Lock()
	sl1.fakeConn = fc
	sl1.kcpSess = ks
	sl1.smuxSess = ss
	sl1.port = 40443
	sl1.dialedAt = time.Now().Add(-time.Minute)
	sl1.mu.Unlock()

	now := time.Now()
	nowNs := now.UnixNano()
	pool.rotateWorstOutlierSlot([]slotQualitySample{
		{idx: 0, slot: sl0, port: 443, srttMs: 158, loss: 0.135, age: time.Minute, numStream: 2, lastActiveNs: nowNs},
		{idx: 1, slot: sl1, port: 40443, srttMs: 159, loss: 0.291, age: time.Minute, numStream: 30, lastActiveNs: nowNs},
	}, now)
	if sl1.draining.Load() {
		t.Fatal("cellular 29.1% vs 13.5% loss with matching SRTT must not rotate active slot")
	}

	pool.rotateWorstOutlierSlot([]slotQualitySample{
		{idx: 0, slot: sl0, port: 443, srttMs: 158, loss: 0.135, age: time.Minute, numStream: 2, lastActiveNs: nowNs},
		{idx: 1, slot: sl1, port: 40443, srttMs: 159, loss: 0.45, age: time.Minute, numStream: 30, lastActiveNs: nowNs},
	}, now)
	if !sl1.draining.Load() {
		t.Fatal("severe 45% loss slot should still rotate")
	}
}
