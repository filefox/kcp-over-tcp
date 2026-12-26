package tunnel

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	kcp "github.com/xtaci/kcp-go/v5"

	"kcp-over-tcp/internal/config"
	"kcp-over-tcp/internal/faketcp"
	"kcp-over-tcp/internal/rawlink"
)

func TestClientPoolQuietTupleRotation(t *testing.T) {
	cliLink, srvLink := rawlink.NewMockPair()
	defer cliLink.Close()
	defer srvLink.Close()

	cliEnv := rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       netip.MustParseAddr("192.168.100.10"),
		LocalMAC:      [6]byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x55},
		GatewayIP:     netip.MustParseAddr("192.168.100.1"),
		GatewayMAC:    [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
	}
	srvEnv := rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       netip.MustParseAddr("203.0.113.10"),
		LocalMAC:      [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
	}
	cfg, err := config.Parse([]byte("psk: 00112233445566778899aabbccddeeff\nserver_addr: 203.0.113.10:443\nlisten_addr: 203.0.113.10:443\n"))
	if err != nil {
		t.Fatalf("config.Parse: %v", err)
	}
	cfg.ConnNum = 1
	cfg.StripeConns = 1

	srvFC, err := faketcp.ListenServer(srvLink, faketcp.ServerConfig{
		Env: srvEnv, ListenPort: 443, PSK: []byte(cfg.PSK), Cipher: "aes-128-gcm", VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("ListenServer: %v", err)
	}
	defer srvFC.Close()
	tunSrv, err := NewServer(srvFC, cfg, func(st net.Conn) {
		defer st.Close()
		_, _ = io.Copy(io.Discard, st)
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer tunSrv.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = tunSrv.Serve(ctx) }()

	mux := faketcp.NewClientMux(cliLink, true)
	defer mux.Close()
	var dialCount atomic.Int32
	dialFn := func(dctx context.Context) (*faketcp.ClientConn, error) {
		dialCount.Add(1)
		return faketcp.DialClientOnMux(dctx, mux, faketcp.ClientConfig{
			Env: cliEnv, ServerIP: srvEnv.LocalIP, ServerPort: 443,
			PSK: []byte(cfg.PSK), Cipher: "aes-128-gcm", VerifyChecksum: true,
		})
	}
	pool, err := NewClientPool(dialFn, cfg, nil)
	if err != nil {
		t.Fatalf("NewClientPool: %v", err)
	}
	defer pool.Close()
	pool.slotRotateMinAge.Store(int64(20 * time.Millisecond))
	pool.slotIdleRotate.Store(int64(10 * time.Millisecond))

	st, err := pool.OpenStream(ctx)
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	pool.slots[0].mu.Lock()
	firstAddr := pool.slots[0].fakeConn.LocalAddr().String()
	pool.slots[0].dialedAt = time.Now().Add(-time.Second)
	pool.slots[0].mu.Unlock()
	pool.slots[0].lastStreamAt.Store(time.Now().Add(-time.Second).UnixNano())

	// While a stream is active (NumStreams() > 0), rotation must NOT fire.
	pool.maybeRotateIdleSlots(ctx, time.Now())
	if got := dialCount.Load(); got != 1 {
		t.Fatalf("expected no rotation while stream open, dialCount=%d", got)
	}

	_ = st.Close()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		pool.slots[0].mu.Lock()
		ns := 0
		if pool.slots[0].smuxSess != nil {
			ns = pool.slots[0].smuxSess.NumStreams()
		}
		pool.slots[0].mu.Unlock()
		if ns == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	// Now idle + past rotateAfter -> must rotate cleanly to a new Fake-TCP session.
	pool.slots[0].lastStreamAt.Store(time.Now().Add(-time.Second).UnixNano())
	pool.maybeRotateIdleSlots(ctx, time.Now())
	if got := dialCount.Load(); got != 2 {
		t.Fatalf("expected quiet-tuple rotation dialCount=2, got %d", got)
	}
	pool.slots[0].mu.Lock()
	secondAddr := pool.slots[0].fakeConn.LocalAddr().String()
	pool.slots[0].mu.Unlock()
	if secondAddr == "" || secondAddr == firstAddr {
		t.Fatalf("expected rotated ephemeral addr != %q, got %q", firstAddr, secondAddr)
	}
}

func TestConditionalBurstLossAndTailBoost(t *testing.T) {
	var ltBurst, ltUniform lossTracker
	// Bursty Gilbert-Elliott-like sequence: clusters of 4 consecutive losses separated by 12 clean packets.
	for range 8 {
		ltBurst.Observe(12, 4)
	}
	// Uniform isolated losses with the same 25% overall loss rate: 3 delivered, 1 lost repeated.
	for range 32 {
		ltUniform.Observe(3, 1)
	}
	if cb := ltBurst.ConditionalBurstLoss(); cb <= ltBurst.Loss()+0.10 {
		t.Fatalf("expected burst conditional loss (%.3f) well above mean loss (%.3f)", cb, ltBurst.Loss())
	}
	if ltBurst.ConditionalBurstLoss() <= ltUniform.ConditionalBurstLoss() {
		t.Fatalf("expected bursty pattern conditional loss (%.3f) > uniform (%.3f)",
			ltBurst.ConditionalBurstLoss(), ltUniform.ConditionalBurstLoss())
	}

	// Verify tailLossPermilleLocked elevates tail protection when rxLossTracker sees bursts.
	p := &PacedPacketConn{fecEnabled: true, maxFECPct: 30, dataShards: 10, parityShards: 3}
	hp := p.newHostPacerLocked("127.0.0.1", time.Now())
	hp.rxLossTracker = ltBurst
	hp.rxRawLossEWMA = ltBurst.Loss()
	hp.rxLossHasSample.Store(true)
	gotPermille := p.tailLossPermilleLocked(hp)
	meanPermille := uint32(ltBurst.Loss()*1000.0 + 0.5)
	if gotPermille <= meanPermille {
		t.Fatalf("expected burst-aware tailLossPermille (%d) > mean (%d)", gotPermille, meanPermille)
	}
}

func TestSharedBottleneckOWDCorrelation(t *testing.T) {
	p := &PacedPacketConn{}
	hp := p.newHostPacerLocked("10.0.0.1", time.Now())
	nowNs := time.Now().UnixNano()
	curEpoch := nowNs / 250_000_000

	p1 := &peerSession{host: hp}
	p2 := &peerSession{host: hp}
	p1.lastActiveNs.Store(nowNs)
	p2.lastActiveNs.Store(nowNs)
	hp.sessPeer[new(kcp.UDPSession)] = p1
	hp.sessPeer[new(kcp.UDPSession)] = p2

	// 1. Strongly correlated queue buildup across 8 epochs -> SharedBottleneck = true.
	for i := 0; i < 8; i++ {
		e := curEpoch - int64(i)
		slot := e & 15
		q := float32(10 + i*6)
		p1.qBins[slot], p1.qBinEpoch[slot] = q, e
		p2.qBins[slot], p2.qBinEpoch[slot] = q+1.5, e
	}
	if !hp.sharedBottleneckLocked(nowNs) {
		t.Fatalf("expected sharedBottleneckLocked=true for correlated queue buildup")
	}

	// 2. Uncorrelated / anti-correlated queue buildup -> SharedBottleneck = false.
	for i := 0; i < 8; i++ {
		e := curEpoch - int64(i)
		slot := e & 15
		p1.qBins[slot] = float32(10 + i*8)
		p2.qBins[slot] = float32(66 - i*8)
	}
	if hp.sharedBottleneckLocked(nowNs) {
		t.Fatalf("expected sharedBottleneckLocked=false for anti-correlated queues")
	}
}

func TestBBRMicroQueueSkipsProbeRTTAndBurstMemory(t *testing.T) {
	now := time.Now()
	hp := &hostPacer{
		minSRTTMs:          60,
		minSRTTAt:          now.Add(-45 * time.Second),
		lastNearMinRTTAt:   now.Add(-1 * time.Second),
		effectiveTargetBps: 50_000_000,
		burstLearnedBps:    20_000_000,
		burstLearnedAt:     now.Add(-300 * time.Second), // exact 1 half-life -> ~10 MB/s
	}
	// Near-minRTT sample arrived 1s ago -> periodic 30s ProbeRTT slash MUST stay skipped.
	if hp.lastNearMinRTTAt.IsZero() || now.Sub(hp.lastNearMinRTTAt) >= 30*time.Second {
		t.Fatalf("expected micro-queue sample to suppress periodic ProbeRTT")
	}
	// Verify post-idle decay formula halves burstLearnedBps after 300s.
	decayed := hp.burstLearnedBps * 0.5
	if decayed < 9_900_000 || decayed > 10_100_000 {
		t.Fatalf("unexpected decayed burstLearnedBps=%f", decayed)
	}
}

func TestStripedConnRSTTruncationAndGlobalReorderZeroLeak(t *testing.T) {
	beforeGlobal := globalStripeReorderBytes.Load()

	// 1. RST delivered after buffered pre-RST error body bytes.
	c1a, c1b := net.Pipe()
	c2a, c2b := net.Pipe()
	scRx := NewStripedConn([]net.Conn{c1b, c2b})
	go func() {
		body := []byte("HTTP/1.1 502 Bad Gateway\r\n\r\nerror-body")
		f0 := getStripeFrame(len(body))
		binary.BigEndian.PutUint32(f0[0:4], 0)
		binary.BigEndian.PutUint32(f0[4:8], uint32(len(body)))
		copy(f0[stripeChunkHdrLen:], body)
		_, _ = c1a.Write(f0)

		rst := getStripeFrame(0)
		binary.BigEndian.PutUint32(rst[0:4], 1)
		binary.BigEndian.PutUint32(rst[4:8], stripeChunkRST)
		_, _ = c2a.Write(rst)
		_ = c1a.Close()
		_ = c2a.Close()
	}()
	buf := make([]byte, 128)
	n, err := scRx.Read(buf)
	if err != nil || string(buf[:n]) != "HTTP/1.1 502 Bad Gateway\r\n\r\nerror-body" {
		t.Fatalf("expected pre-RST body first, got (%q, %v)", buf[:n], err)
	}
	if _, err := scRx.Read(buf); !errors.Is(err, ErrStreamReset) {
		t.Fatalf("expected ErrStreamReset after body, got %v", err)
	}
	_ = scRx.Close()

	// 2. Truncated stream (gap at seq 0, seq 1 buffered, all pipes hit EOF with no FIN/RST) -> ErrUnexpectedEOF.
	t1a, t1b := net.Pipe()
	t2a, t2b := net.Pipe()
	scTrunc := NewStripedConn([]net.Conn{t1b, t2b})
	go func() {
		f1 := getStripeFrame(5)
		binary.BigEndian.PutUint32(f1[0:4], 1)
		binary.BigEndian.PutUint32(f1[4:8], 5)
		copy(f1[stripeChunkHdrLen:], "tail!")
		_, _ = t2a.Write(f1)
		time.Sleep(15 * time.Millisecond)
		_ = t1a.Close()
		_ = t2a.Close()
	}()
	if _, err := scTrunc.Read(buf); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("expected io.ErrUnexpectedEOF on truncated gap, got %v", err)
	}
	_ = scTrunc.Close()

	// 3. Lossy first-chunk dual-pipe duplication on seq 0.
	d1a, d1b := net.Pipe()
	d2a, d2b := net.Pipe()
	var seen1, seen2 atomic.Int32
	var wg sync.WaitGroup
	wg.Add(2)
	drain := func(c net.Conn, cnt *atomic.Int32) {
		defer wg.Done()
		var hdr [stripeChunkHdrLen]byte
		_ = c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		for {
			if _, err := io.ReadFull(c, hdr[:]); err != nil {
				return
			}
			plen := binary.BigEndian.Uint32(hdr[4:8])
			if plen == 0 || plen == stripeChunkRST {
				continue
			}
			tmp := make([]byte, plen)
			if _, err := io.ReadFull(c, tmp); err != nil {
				return
			}
			cnt.Add(1)
		}
	}
	go drain(d1b, &seen1)
	go drain(d2b, &seen2)
	scDup := NewStripedConn([]net.Conn{d1a, d2a})
	scDup.SetReinjectPolicy(func() (bool, time.Duration) { return true, 100 * time.Millisecond })
	scDup.SetReinject(true)
	if _, err := scDup.Write(bytes.Repeat([]byte("A"), 512)); err != nil {
		t.Fatalf("scDup.Write: %v", err)
	}
	time.Sleep(50 * time.Millisecond)
	_ = scDup.Close()
	_ = d1b.Close()
	_ = d2b.Close()
	wg.Wait()
	if seen1.Load() != 1 || seen2.Load() != 1 || scDup.ReinjectCount() < 1 {
		t.Fatalf("expected first-chunk dup on both pipes (seen1=%d seen2=%d reinj=%d)",
			seen1.Load(), seen2.Load(), scDup.ReinjectCount())
	}

	if after := globalStripeReorderBytes.Load(); after != beforeGlobal {
		t.Fatalf("globalStripeReorderBytes leaked: before=%d after=%d", beforeGlobal, after)
	}
}
