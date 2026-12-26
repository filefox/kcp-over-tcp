package tunnel

import (
	"bytes"
	"context"
	"io"
	"math"
	"net"
	"net/netip"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	kcp "github.com/xtaci/kcp-go/v5"

	"kcp-over-tcp/internal/config"
	"kcp-over-tcp/internal/crypto"
	"kcp-over-tcp/internal/faketcp"
	"kcp-over-tcp/internal/rawlink"
)

func TestLossTrackerBootstrapAnd3SigmaSnap(t *testing.T) {
	var lt lossTracker

	// 1. Unbiased bootstrap: 20 packets with 10% loss (2 lost, 18 delivered).
	for i := 1; i <= 20; i++ {
		if i%10 == 0 {
			lt.Observe(1, 1) // missing 1 before arriving packet
		} else {
			lt.Observe(1, 0)
		}
	}
	if !lt.HasSample() {
		t.Fatal("expected bootstrap sample after >=16 packets")
	}
	if got := lt.Loss(); got < 0.06 || got > 0.14 {
		t.Fatalf("bootstrap loss = %.3f, want ~0.10", got)
	}

	// 2. Stabilize at 0% loss over 128 clean packets.
	for range 128 {
		lt.Observe(1, 0)
	}
	if got := lt.Loss(); got > 0.01 {
		t.Fatalf("expected clean loss ~0.0, got %.3f", got)
	}

	// 3. Sudden 25% step change across 64 packets -> 3-sigma snaps immediately!
	for range 16 {
		lt.Observe(3, 1)
	}
	if got := lt.Loss(); got < 0.20 || got > 0.30 {
		t.Fatalf("expected 3-sigma snap to ~0.25, got %.3f", got)
	}

	// 4. Sudden drop from ~25% back to 0% across 64 clean packets -> snaps back to 0%!
	for range 64 {
		lt.Observe(1, 0)
	}
	if got := lt.Loss(); got > 0.02 {
		t.Fatalf("expected 3-sigma snap back to ~0.0, got %.3f", got)
	}

	// 5. Reorder subtraction reduces recent ring loss count cleanly.
	lt.Observe(1, 3)
	expBefore, lostBefore := lt.Totals()
	lt.SubtractReorder(2)
	expAfter, lostAfter := lt.Totals()
	if expAfter != expBefore || lostAfter != lostBefore-2 {
		t.Fatalf("SubtractReorder totals = (%d,%d), want (%d,%d)", expAfter, lostAfter, expBefore, lostBefore-2)
	}
}

func TestPhaseFateRandomProofAndJudgeProbe(t *testing.T) {
	now := time.Now()
	var pf phaseFate

	// Random 20% loss in both down (low rate) and cruise phases -> proven random loss ~20%.
	pf.Record(phaseDown, 100, 20, now)
	pf.Record(phaseCruise, 100, 19, now)
	loss, proven := pf.RandomLoss(now)
	if !proven || math.Abs(loss-0.19) > 0.02 {
		t.Fatalf("RandomLoss(random 20%%) = (%.3f, %v), want (~0.19, true)", loss, proven)
	}

	// Clean probeUp (20% loss matching baseline) with +15% delivery gain -> accepted!
	pf.Record(phaseUp, 100, 20, now)
	acc, pol := pf.JudgeProbe(1.15, 115, 100, false, now)
	if !acc || pol {
		t.Fatalf("expected clean random-loss probe accepted, got acc=%v pol=%v", acc, pol)
	}

	// Policer probeUp (42% loss vs 20% baseline) with stalled delivery -> rejected as policer!
	pf.ResetProbe()
	pf.Record(phaseUp, 100, 42, now)
	acc, pol = pf.JudgeProbe(1.15, 101, 100, false, now)
	if acc || !pol {
		t.Fatalf("expected policer excess-loss probe rejected, got acc=%v pol=%v", acc, pol)
	}

	// SRTT-inflated probeUp -> rejected (not policer).
	acc, pol = pf.JudgeProbe(1.15, 115, 100, true, now)
	if acc || pol {
		t.Fatalf("expected SRTT-inflated probe rejected as non-policer, got acc=%v pol=%v", acc, pol)
	}

	// Plateau (no extra loss, delivery barely grew) -> rejected (not policer).
	pf.ResetProbe()
	pf.Record(phaseUp, 100, 20, now)
	acc, pol = pf.JudgeProbe(1.20, 102, 100, false, now)
	if acc || pol {
		t.Fatalf("expected plateau probe rejected as non-policer, got acc=%v pol=%v", acc, pol)
	}
}

func TestOOBLossReportCodec(t *testing.T) {
	pkt := encodeLossReportOOB(375, 0x01, 123456, 46296, 25, 4.2, true)
	permille, flags, rxExp, rxLost, fwdQ, slope, hasOWD, ok := decodeLossReportOOB(pkt[:])
	if !ok || !hasOWD || permille != 375 || flags != 0x01 || rxExp != 123456 || rxLost != 46296 || fwdQ != 25 || math.Abs(slope-4.2) > 0.15 {
		t.Fatalf("decodeLossReportOOB = (%d, %d, %d, %d, %d, %v, %v, %v)",
			permille, flags, rxExp, rxLost, fwdQ, slope, hasOWD, ok)
	}
	if _, _, _, _, _, _, _, ok := decodeLossReportOOB(pkt[:14]); ok {
		t.Fatal("expected 14B v1-length OOB report rejected")
	}
	v1Frame := []byte{'R', 'L', 1, 0x01, 0x01, 0x77, 0, 0, 0, 10, 0, 0, 0, 1}
	if _, _, _, _, _, _, _, ok := decodeLossReportOOB(v1Frame); ok {
		t.Fatal("expected v1 OOB report rejected")
	}
	bad := pkt
	bad[0] = 'X'
	if _, _, _, _, _, _, _, ok := decodeLossReportOOB(bad[:]); ok {
		t.Fatal("expected bad-magic OOB report rejected")
	}
}

func TestBBRStartupDoublingOverrunAndResumeMemory(t *testing.T) {
	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 120), Port: 40443}
	mc := newFakeAckPacketConn(peer)
	defer mc.Close()
	cfg := config.KCPConfig{
		Mode:          "brutal",
		MTU:           1350,
		DataShards:    10,
		ParityShards:  3,
		BandwidthMbps: 250,
	}
	pacer := WrapBrutalPacketConn(mc, cfg).(*PacedPacketConn)
	defer pacer.Close()
	sess, err := kcp.NewConn2(peer, nil, 10, 3, mc)
	if err != nil {
		t.Fatalf("NewConn2: %v", err)
	}
	defer sess.Close()
	pacer.RegisterKCPSession(peer, sess)

	hp := pacer.getPeer(peer).host
	hp.mu.Lock()
	initCapMbps := hp.startupCapBps * 8.0 / 1_000_000.0
	initState := hp.bbrState
	hp.mu.Unlock()
	if initState != bbrStartup || initCapMbps < 15.5 || initCapMbps > 16.5 {
		t.Fatalf("expected initial bbrStartup @16 Mbps, got state=%d cap=%.1f", initState, initCapMbps)
	}

	// Simulate 1 clean bulk Startup window with ACKed delivery -> startupCapBps doubles (>32 Mbps).
	hp.winAckedSegs.Store(60)
	for i := uint32(1); i < 60; i++ {
		_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, i, 1200), peer)
	}
	hp.mu.Lock()
	hp.winStart = time.Now().Add(-140 * time.Millisecond)
	hp.mu.Unlock()
	_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, 60, 1200), peer)
	hp.mu.Lock()
	doubledMbps := hp.startupCapBps * 8.0 / 1_000_000.0
	hp.mu.Unlock()
	if doubledMbps < 32.0 {
		t.Fatalf("expected Startup doubling >=32 Mbps, got %.1f Mbps", doubledMbps)
	}

	// Simulate 2 consecutive policer-overrun rounds (>25% loss, flat delivery) -> exits Startup to bbrDrain.
	hp.mu.Lock()
	hp.startupBestDeliv = 20.0 * 1_000_000.0 / 8.0
	hp.mu.Unlock()
	sn := uint32(100)
	for round := 0; round < 2; round++ {
		for i := 0; i < 90; i++ {
			_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, sn, 1200), peer)
			sn++
		}
		for i := 0; i < 90; i++ {
			_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, sn-1, 1200), peer)
		}
		hp.mu.Lock()
		hp.winStart = time.Now().Add(-140 * time.Millisecond)
		hp.mu.Unlock()
		_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, sn-1, 1200), peer)
	}
	hp.mu.Lock()
	afterState := hp.bbrState
	policerCap := hp.policerCapActive
	overrunRounds := hp.startupOverrunRounds
	capMbps := hp.startupCapBps * 8.0 / 1_000_000.0
	kcpMbps := hp.kcpBucketBps * 8.0 / 1_000_000.0
	lossEWMA := hp.lossEWMA
	hp.mu.Unlock()
	if afterState != bbrDrain || !policerCap {
		t.Fatalf("expected policer-overrun exit to bbrDrain with policerCapActive=true, got state=%d cap=%v overrunRounds=%d startupCap=%.1f kcpBucket=%.1f lossEWMA=%.3f", afterState, policerCap, overrunRounds, capMbps, kcpMbps, lossEWMA)
	}

	// Persistent Careful Resume memory round-trip.
	memPath := filepath.Join(t.TempDir(), "resume.json")
	st := OpenFECMemoryStore(memPath)
	now := time.Now()
	st.UpdatePathResume("203.0.113.50:443", 420, 118, now)
	if err := st.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}
	st2 := OpenFECMemoryStore(memPath)
	bw, rtt, ok := st2.ResolveResume("203.0.113.50:443", now.Add(5*time.Minute))
	if !ok || bw != 420 || rtt != 118 {
		t.Fatalf("ResolveResume fresh = (%d, %d, %v), want (420, 118, true)", bw, rtt, ok)
	}
	if _, _, ok := st2.ResolveResume("203.0.113.50:443", now.Add(45*time.Minute)); ok {
		t.Fatal("expected expired resume entry (>30m) ignored")
	}
}

func TestExtFECK40TailFECAndResumeNegotiationE2E(t *testing.T) {
	cliLink, srvLink := rawlink.NewMockPair()
	defer cliLink.Close()
	defer srvLink.Close()

	cliEnv := rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       netip.MustParseAddr("192.168.100.20"),
		LocalMAC:      [6]byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x88},
		GatewayIP:     netip.MustParseAddr("192.168.100.1"),
		GatewayMAC:    [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
	}
	srvEnv := rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       netip.MustParseAddr("203.0.113.20"),
		LocalMAC:      [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
	}

	srvCfg, err := config.Parse([]byte(`
mode: server
psk: "ext-fec-k40-psk"
listen_addr: "203.0.113.20:443"
tls:
  enabled: true
  server_names: ["www.microsoft.com"]
kcp:
  mode: brutal
  mtu: 1350
  auto_fec: true
  bandwidth_mbps: 250
`))
	if err != nil {
		t.Fatalf("parse server cfg: %v", err)
	}
	srvFake, err := faketcp.ListenServer(srvLink, faketcp.ServerConfig{
		Env: srvEnv, ListenPort: 443, PSK: []byte(srvCfg.PSK), Cipher: srvCfg.Cipher,
		TLS: crypto.TLSOptions{Enabled: true, ServerNames: srvCfg.TLS.ServerNames}, VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("ListenServer: %v", err)
	}
	defer srvFake.Close()

	srvCtx, srvCancel := context.WithCancel(context.Background())
	defer srvCancel()
	tunSrv, err := NewServer(srvFake, srvCfg, func(stream net.Conn) {
		defer stream.Close()
		_, _ = io.Copy(stream, stream)
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer tunSrv.Close()
	go func() { _ = tunSrv.Serve(srvCtx) }()

	memPath := filepath.Join(t.TempDir(), "mem.json")
	mem := OpenFECMemoryStore(memPath)
	mem.Update("203.0.113.20:443", 70, 30, true, true, time.Now())
	mem.UpdatePathResume("203.0.113.20:443", 200, 50, time.Now())
	if err := mem.Save(); err != nil {
		t.Fatalf("Save mem: %v", err)
	}

	autoFEC := true
	cliCfg := &config.Config{
		Mode:       "client",
		ServerAddr: "203.0.113.20:443",
		PSK:        srvCfg.PSK,
		Cipher:     srvCfg.Cipher,
		ConnNum:     1,
		StripeConns: 1,
		TLS:         config.TLSConfig{Enabled: true, SNI: "www.microsoft.com", Fingerprint: "chrome"},
		KCP: config.KCPConfig{
			Mode:          "brutal",
			MTU:           1350,
			SndWnd:        2048,
			RcvWnd:        2048,
			DataShards:    10,
			ParityShards:  3,
			AutoFEC:       &autoFEC,
			FECMemoryPath: memPath,
			BandwidthMbps: 250,
		},
	}

	cliMux := faketcp.NewClientMux(cliLink, true)
	defer cliMux.Close()
	pool, err := NewClientPool(func(ctx context.Context) (*faketcp.ClientConn, error) {
		return faketcp.DialClientOnMux(ctx, cliMux, faketcp.ClientConfig{
			Env: cliEnv, ServerIP: srvEnv.LocalIP, ServerPort: 443,
			PSK: []byte(cliCfg.PSK), Cipher: cliCfg.Cipher,
			TLS:            crypto.TLSOptions{Enabled: true, SNI: "www.microsoft.com", Fingerprint: "chrome"},
			VerifyChecksum: true,
		})
	}, cliCfg, nil)
	if err != nil {
		t.Fatalf("NewClientPool: %v", err)
	}
	defer pool.Close()
	pool.SetFECMemoryStore(OpenFECMemoryStore(memPath))

	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	st, err := pool.OpenStream(ctx)
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	defer st.Close()

	// Wait for capExtFEC, capTailFEC, and resume negotiation via ctrlOpInitV2.
	dl := time.Now().Add(2 * time.Second)
	var gotResume int32
	var gotExt, gotTail bool
	for time.Now().Before(dl) {
		tunSrv.paced.peersMu.RLock()
		for _, hp := range tunSrv.paced.hosts {
			hp.mu.Lock()
			gotExt = hp.extFEC.Load()
			gotTail = hp.tailFEC.Load()
			gotResume = hp.resumeMinRTTMs
			hp.mu.Unlock()
		}
		tunSrv.paced.peersMu.RUnlock()
		if gotExt && gotTail && gotResume == 50 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !gotExt || !gotTail || gotResume != 50 {
		t.Fatalf("negotiation incomplete: ext=%v tail=%v resumeMinRTT=%d", gotExt, gotTail, gotResume)
	}

	// Force server to K=40 Tier 7 (95% parity) and drop 35% of downlink packets.
	tunSrv.paced.peersMu.RLock()
	for _, hp := range tunSrv.paced.hosts {
		hp.mu.Lock()
		tunSrv.paced.setActiveFECLocked(hp, 95)
		hp.mu.Unlock()
	}
	tunSrv.paced.peersMu.RUnlock()

	var pktIdx atomic.Uint64
	srvLink.SetDropFunc(func(_ []byte) bool {
		m := pktIdx.Add(1) % 20
		return m == 0 || m == 3 || m == 6 || m == 9 || m == 12 || m == 15 || m == 18
	})

	payload := bytes.Repeat([]byte("PLAN-A-K40-TAIL-FEC-35PCT-RECOVERY-"), 1500) // ~52 KiB
	go func() {
		_, _ = st.Write(payload)
	}()
	echoed := make([]byte, len(payload))
	_ = st.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(st, echoed); err != nil {
		t.Fatalf("ReadFull under 35%% loss with K=40 Tier 7 failed: %v", err)
	}
	if !bytes.Equal(echoed, payload) {
		t.Fatal("echoed payload mismatch under 35% loss")
	}
}

func TestWinMaxFilterAndRTTTrend(t *testing.T) {
	var f winMaxFilter
	t0 := time.Unix(1766000000, 0)
	win := 10 * time.Second

	if got := f.Update(t0, 500, win); got != 500 {
		t.Fatalf("initial max = %.1f, want 500", got)
	}
	if got := f.Update(t0.Add(2*time.Second), 200, win); got != 500 {
		t.Fatalf("within window max = %.1f, want 500", got)
	}
	// After 5s (> win/2) and 11s (> win), the 500M peak expires to newer samples.
	if got := f.Update(t0.Add(6*time.Second), 150, win); got != 500 {
		t.Fatalf("at 6s max = %.1f, want 500", got)
	}
	if got := f.Update(t0.Add(11*time.Second), 100, win); got >= 500 {
		t.Fatalf("expected 500M peak to expire after 10s window, got %.1f", got)
	}
	if got := f.Update(t0.Add(17*time.Second), 100, win); got != 100 {
		t.Fatalf("expected window to settle to 100M, got %.1f", got)
	}
	f.Reset(t0, 80)
	if !f.HasSample(t0, win) || f.Max(t0, win) != 80 {
		t.Fatalf("Reset(80) failed: max=%.1f", f.Max(t0, win))
	}
	f.Reset(time.Time{}, 0)
	if f.HasSample(t0, win) {
		t.Fatal("expected empty filter after zero Reset")
	}

	var tr rttTrendEstimator
	// Growing queue: +20 ms/s slope.
	for i := 0; i < 6; i++ {
		tr.Observe(t0.Add(time.Duration(i*300)*time.Millisecond), int32(80+i*6))
	}
	nowPos := t0.Add(1500 * time.Millisecond)
	slope, ok := tr.SlopeMsPerSec(nowPos)
	if !ok || slope < 15.0 {
		t.Fatalf("expected positive RTT slope >=15 ms/s, got (%.2f, %v)", slope, ok)
	}
	if st, ok := tr.StandingRTTMs(nowPos, 2*time.Second); !ok || st != 80 {
		t.Fatalf("StandingRTTMs = (%d, %v), want (80, true)", st, ok)
	}

	// Flat shifted RTT: slope near 0 ms/s.
	tr.Reset()
	for i := 0; i < 6; i++ {
		tr.Observe(t0.Add(time.Duration(i*300)*time.Millisecond), 140)
	}
	slope, ok = tr.SlopeMsPerSec(nowPos)
	if !ok || math.Abs(slope) > 1.0 {
		t.Fatalf("expected flat RTT slope ~0 ms/s, got (%.2f, %v)", slope, ok)
	}
}

func TestPhaseFateJudgeDownAndVivaceProbe(t *testing.T) {
	now := time.Now()
	var pf phaseFate

	// 1. Delivery-invariance policer test: cutting rate to 0.50x keeps >=88% delivery.
	pol, rnd := pf.JudgeDown(0.50, 95, 100, 0.50, now)
	if !pol || rnd {
		t.Fatalf("expected delivery-invariance policer confirmation, got pol=%v rnd=%v", pol, rnd)
	}

	// 2. Loss-relief policer test: loss drops from 50% to 5% while delivery stays >=78%.
	pf.ResetDown()
	pf.Record(phaseDown, 40, 2, now)
	pol, rnd = pf.JudgeDown(0.60, 82, 100, 0.50, now)
	if !pol || rnd {
		t.Fatalf("expected loss-relief policer confirmation, got pol=%v rnd=%v", pol, rnd)
	}

	// 3. Genuine constant random loss (25% -> 25%, delivery drops proportionally).
	pf.ResetDown()
	pf.Record(phaseDown, 64, 16, now)
	pol, rnd = pf.JudgeDown(0.50, 50, 100, 0.25, now)
	if pol || !rnd {
		t.Fatalf("expected genuine random loss confirmation, got pol=%v rnd=%v", pol, rnd)
	}

	// 4. Vivace excess-loss JudgeProbe rejection even when delivery appears to grow slightly.
	pf.ResetDown()
	pf.ResetProbe()
	pf.Record(phaseCruise, 200, 4, now)  // 2% baseline
	pf.Record(phaseUp, 200, 70, now)     // 35% spike (+33% > gainDelta 20% and > 3*sigma)
	acc, isPol := pf.JudgeProbe(1.20, 115, 100, false, now)
	if acc || !isPol {
		t.Fatalf("expected Vivace excess-loss guard to reject as policer, got acc=%v pol=%v", acc, isPol)
	}

	// 5. Constant ~40% random loss with noisy delivery invariance must NOT trigger policer confirmation.
	pf.ResetDown()
	pf.Record(phaseDown, 64, 26, now) // 40.6%
	pol, rnd = pf.JudgeDown(0.60, 92, 100, 0.40, now)
	if pol {
		t.Fatalf("constant 40%% random loss with noisy delivery must NOT confirm policer, got pol=%v rnd=%v", pol, rnd)
	}
}

func TestDiurnalPathMemoryDayNightSeparation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "diurnal-mem.json")
	st := OpenFECMemoryStore(path)
	node := "203.0.113.88:443"

	// Day 1 14:00 (slot "12-16"): fast clean 500M / 80ms / 0% FEC.
	day1Afternoon := time.Date(2026, 12, 20, 14, 0, 0, 0, time.Local)
	st.Update(node, 0, 0, true, false, day1Afternoon)
	st.UpdatePathResume(node, 500, 80, day1Afternoon)

	// Day 1 20:30 (slot "20-24"): evening-peak 110M / 145ms / 45% FEC.
	day1Evening := time.Date(2026, 12, 20, 20, 30, 0, 0, time.Local)
	st.Update(node, 45, 10, true, true, day1Evening)
	st.UpdatePathResume(node, 110, 145, day1Evening)

	// Day 2 14:00 overwrites top-level fields with daytime clean metrics.
	day2Afternoon := time.Date(2026, 12, 21, 14, 0, 0, 0, time.Local)
	st.Update(node, 0, 0, true, true, day2Afternoon)
	st.UpdatePathResume(node, 500, 80, day2Afternoon)
	if err := st.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}

	reloaded := OpenFECMemoryStore(path)
	// At Day 2 20:30 (6.5h after Day 2 14:00, 24h after Day 1 20:30), ResolveResume must
	// pick up the evening diurnal prior (110M, 145ms), NOT the stale daytime 500M/80ms.
	day2Evening := time.Date(2026, 12, 21, 20, 30, 0, 0, time.Local)
	bw, rtt, ok := reloaded.ResolveResume(node, day2Evening)
	if !ok || bw != 110 || rtt != 145 {
		t.Fatalf("evening ResolveResume = (%d, %d, %v), want (110, 145, true)", bw, rtt, ok)
	}
	// ResolveInitial at Day 2 20:30 must include the evening 45% downlink FEC cushion.
	downFEC, _, hasMem := reloaded.ResolveInitial(node, day2Evening, 60)
	if !hasMem || downFEC < 45 {
		t.Fatalf("evening ResolveInitial downFEC = (%d, %v), want (>=45, true)", downFEC, hasMem)
	}

	// Concurrent read/write/save stress check for Diurnal map race safety.
	var wg sync.WaitGroup
	for g := range 4 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := range 25 {
				ts := day2Evening.Add(time.Duration(i*10) * time.Second)
				reloaded.UpdatePathResume(node, 110+id+i%5, 140+i%10, ts)
				reloaded.Update(node, 40+i%10, 10, true, true, ts)
				reloaded.UpdateLoss(node, 15+i%10, ts)
				_, _, _ = reloaded.ResolveResume(node, ts)
				_, _, _ = reloaded.ResolveInitial(node, ts, 60)
				_ = reloaded.Save()
			}
		}(g)
	}
	wg.Wait()
}

func TestExactBinomialAndFisherPrimitives(t *testing.T) {
	// Fixes old 3-sigma false positive: 5/64 at 2% has tail ~0.0092 > 5e-4.
	if binomTooMany(64, 5, 0.02) {
		t.Fatal("binomTooMany(64, 5, 0.02) must be false")
	}
	if !binomTooMany(64, 7, 0.02) {
		t.Fatal("binomTooMany(64, 7, 0.02) must be true")
	}
	if binomChanged(64, 1, 0) || binomChanged(64, 2, 0) {
		t.Fatal("binomChanged(64, 1|2, 0) must be false")
	}
	if !binomChanged(64, 3, 0) {
		t.Fatal("binomChanged(64, 3, 0) must be true")
	}
	if p := fisherMoreThan(100, 42, 100, 20); p >= 0.01 {
		t.Fatalf("fisherMoreThan(100,42,100,20) = %.6f, want < 0.01", p)
	}
	if p := fisherMoreThan(100, 20, 100, 20); p <= 0.4 {
		t.Fatalf("fisherMoreThan(100,20,100,20) = %.6f, want > 0.4", p)
	}
	if got := wilsonUpperLoss(0.05, 0, 0.80); got != 0.05 {
		t.Fatalf("wilsonUpperLoss(seen=0) = %.4f, want 0.05", got)
	}
	if got := wilsonUpperLoss(0, 64, 0.80); got != 0 {
		t.Fatalf("wilsonUpperLoss(p=0) = %.4f, want 0", got)
	}
	uSmall := wilsonUpperLoss(0.05, 48, 0.80)
	uLarge := wilsonUpperLoss(0.05, 512, 0.80)
	if !(uSmall > uLarge && uLarge > 0.05) {
		t.Fatalf("expected uSmall(%.4f) > uLarge(%.4f) > 0.05", uSmall, uLarge)
	}
	if got := wilsonUpperLoss(0.74, 16, 2.0); got > 0.75 {
		t.Fatalf("wilsonUpperLoss exceeded 0.75 cap: %.4f", got)
	}
}

func TestLossTrackerBurstLevel(t *testing.T) {
	// Distributed ~10% loss (every 10th packet lost) -> BurstLevel 0.
	var ltDist lossTracker
	for i := 1; i <= 64; i++ {
		if i%10 == 0 {
			ltDist.Observe(0, 1)
		} else {
			ltDist.Observe(1, 0)
		}
	}
	if got := ltDist.BurstLevel(); got != 0 {
		t.Fatalf("distributed loss BurstLevel = %d, want 0", got)
	}

	// Clustered bursts of 4 consecutive losses (8 lost / 64 = 12.5%) -> BurstLevel >= 1.
	var ltBurst lossTracker
	for range 20 {
		ltBurst.Observe(1, 0)
	}
	ltBurst.Observe(0, 4)
	for range 20 {
		ltBurst.Observe(1, 0)
	}
	ltBurst.Observe(0, 4)
	for range 16 {
		ltBurst.Observe(1, 0)
	}
	if got := ltBurst.BurstLevel(); got < 1 {
		t.Fatalf("clustered burst loss BurstLevel = %d, want >= 1", got)
	}
	if ltBurst.Seen() != 64 {
		t.Fatalf("expected Seen() = 64, got %d", ltBurst.Seen())
	}
}

func TestRxSeenWindow256Bit(t *testing.T) {
	var w rxSeenWindow
	w.Reset()
	if !w.Has(0) || w.Has(1) || w.Has(-1) || w.Has(256) {
		t.Fatal("unexpected initial Has() state after Reset")
	}

	// Shift across 64-bit word boundaries: 1, 63, 64, 65, 128, 200.
	w.Shift(1)
	if !w.Has(0) || !w.Has(1) || w.Has(2) {
		t.Fatalf("after Shift(1): Has(0,1,2) = (%v,%v,%v)", w.Has(0), w.Has(1), w.Has(2))
	}
	w.Shift(63)
	if !w.Has(0) || !w.Has(63) || !w.Has(64) || w.Has(65) {
		t.Fatalf("after Shift(63): Has(0,63,64,65) = (%v,%v,%v,%v)", w.Has(0), w.Has(63), w.Has(64), w.Has(65))
	}
	w.Shift(64)
	if !w.Has(0) || !w.Has(64) || !w.Has(127) || !w.Has(128) || w.Has(129) {
		t.Fatalf("after Shift(64): unexpected bits")
	}
	w.Set(200)
	if !w.Has(200) {
		t.Fatal("Set(200) did not persist")
	}
	w.Shift(65) // 128+65=193 (kept), 200+65=265 (evicted)
	if !w.Has(0) || !w.Has(65) || !w.Has(193) || w.Has(200) {
		t.Fatalf("after Shift(65): Has(0,65,193,200) = (%v,%v,%v,%v)", w.Has(0), w.Has(65), w.Has(193), w.Has(200))
	}
	w.Shift(256)
	if !w.Has(0) || w.Has(1) || w.Has(65) || w.Has(193) {
		t.Fatal("Shift(256) must reset to bit 0 only")
	}
}

func TestOWDTrackerAndOOBCodec(t *testing.T) {
	// 1. 18B v2 OOB round-trip and rejection of legacy 14B v1 frames.
	v1 := []byte{'R', 'L', 1, 0x02, 0x00, 0x7d, 0, 0, 0x03, 0xe8, 0, 0, 0, 0x7d}
	if _, _, _, _, _, _, _, ok := decodeLossReportOOB(v1); ok {
		t.Fatalf("expected legacy 14B v1 OOB report to be rejected")
	}
	v2 := encodeLossReportOOB(250, 0x01, 2048, 512, 37, 14.3, true)
	p, fl, exp, lost, q, slope, hasOWD, ok := decodeLossReportOOB(v2[:])
	if !ok || !hasOWD || p != 250 || fl != 0x01 || exp != 2048 || lost != 512 || q != 37 || math.Abs(slope-14.3) > 0.15 {
		t.Fatalf("v2 decode mismatch: p=%d fl=%d exp=%d lost=%d q=%d slope=%.2f has=%v ok=%v", p, fl, exp, lost, q, slope, hasOWD, ok)
	}
	v2No := encodeLossReportOOB(10, 0, 100, 1, 0, 0, false)
	_, _, _, _, _, _, hasOWD, ok = decodeLossReportOOB(v2No[:])
	if !ok || hasOWD {
		t.Fatalf("v2 invalid OWD decode mismatch: has=%v ok=%v", hasOWD, ok)
	}

	// 2. owdTracker: flat queue (0ms), standing queue (+40ms), rising GCC slope (>10ms/s), clock jump re-anchor.
	var owd owdTracker
	t0 := time.Now()
	const baseOffset = uint32(50000)
	for i := 0; i < 6; i++ {
		at := t0.Add(time.Duration(i*250) * time.Millisecond)
		pktTS := uint32(1000 + i*250)
		owd.Observe(at, pktTS+baseOffset, pktTS)
	}
	if !owd.HasSample() || owd.QueueMs() > 2 {
		t.Fatalf("expected flat OWD queue ~0ms, got has=%v q=%d", owd.HasSample(), owd.QueueMs())
	}

	// Inject +40ms standing queue.
	for i := 6; i < 16; i++ {
		at := t0.Add(time.Duration(i*250) * time.Millisecond)
		pktTS := uint32(1000 + i*250)
		owd.Observe(at, pktTS+baseOffset+40, pktTS)
	}
	if owd.QueueMs() < 32 {
		t.Fatalf("expected standing queue ~40ms, got %dms", owd.QueueMs())
	}

	// Inject rising queue ramp (+20ms/s -> GCC slope > 10 ms/s).
	owd.Reset()
	for i := 0; i < 10; i++ {
		at := t0.Add(time.Duration(i*250) * time.Millisecond)
		pktTS := uint32(2000 + i*250)
		owd.Observe(at, pktTS+baseOffset+uint32(i*5), pktTS)
	}
	if owd.SlopeMsPerSec() <= 10.0 {
		t.Fatalf("expected rising GCC slope > 10 ms/s, got %.2f", owd.SlopeMsPerSec())
	}

	// Sudden peer clock restart (>60s jump) re-anchors cleanly to 0ms.
	jumpAt := t0.Add(5 * time.Second)
	owd.Observe(jumpAt, 900000, 1000)
	if owd.QueueMs() != 0 {
		t.Fatalf("expected re-anchor queue=0ms after clock jump, got %d", owd.QueueMs())
	}
}
