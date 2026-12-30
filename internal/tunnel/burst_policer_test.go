package tunnel

import (
	"context"
	"crypto/rand"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	kcp "github.com/xtaci/kcp-go/v5"

	"kot/internal/config"
	"kot/internal/faketcp"
	"kot/internal/rawlink"
)

func TestBurstPolicerDepthEstimatorStartupAndProbeUp(t *testing.T) {
	const mbps = 1_000_000.0 / 8.0
	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 210), Port: 443}
	mc := newFakeAckPacketConn(peer)
	defer mc.Close()
	autoTune := true
	autoFEC := true
	cfg := config.KCPConfig{
		Mode:             "brutal",
		MTU:              1350,
		DataShards:       10,
		ParityShards:     3,
		AutoFEC:          &autoFEC,
		AutoTune:         &autoTune,
		BandwidthMbps:    250,
		MaxBandwidthMbps: 1000,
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

	var t0 time.Time
	stepWindow := func(now time.Time, sendMbps, delivMbps float64, retrans, newPkts uint64, peerExp, peerLost uint32, elapsed time.Duration) (fecChange, autoTuneChange) {
		hp.mu.Lock()
		hp.winNew = newPkts
		hp.winRetrans = retrans
		hp.winWireBytes = uint64(sendMbps * mbps * elapsed.Seconds())
		hp.winAckedSegs.Store(uint64((delivMbps * mbps * elapsed.Seconds()) / pacer.segPayloadB))
		hp.winStart = now.Add(-elapsed)
		if peerExp > 0 {
			hp.peerRawLossValid = true
			hp.peerRawLastAt = now
			hp.peerWinInit = true
			hp.peerRawExp += peerExp
			hp.peerRawLost += peerLost
			hp.peerRawLoss = float64(peerLost) / float64(peerExp)
		}
		hp.sessTelemetry[sess] = sess.GetTelemetry()
		w := windowState{
			now:              now,
			nowNs:            now.UnixNano(),
			snap:             txWindowSnap{winNew: hp.winNew, winRetrans: hp.winRetrans, winWireBytes: hp.winWireBytes, elapsedWin: elapsed, winStartFECPct: int(hp.activeFECPct.Load())},
			total:            hp.winNew + hp.winRetrans,
			elapsedSec:       elapsed.Seconds(),
			hasSessTelemetry: true,
			avgSRTT:          80,
			netSRTT:          80,
			floorBps:         4 * mbps,
			probeMax:         1000 * mbps,
		}
		pacer.evaluateWindowDeliveryAndLossLocked(hp, &w, sessTelemetryTotals{
			deltaAckedBytes: uint64(delivMbps * mbps * elapsed.Seconds()),
			deltaAckedSegs:  uint64((delivMbps * mbps * elapsed.Seconds()) / pacer.segPayloadB),
		})
		w.isBulkWindow = true
		w.continuousFlow = true
		var fc fecChange
		var tc autoTuneChange
		pacer.runBBRStateMachineLocked(hp, &w, false, &fc, &tc)
		hp.mu.Unlock()
		return fc, tc
	}

	// (a) bbrStartup: 6x burst (540M) for 600ms, then cliff to 90M steady with 65% step loss.
	t0 = time.Now()
	hp.mu.Lock()
	hp.bbrStarted = true
	hp.bbrState = bbrStartup
	hp.startupCapBps = 540 * mbps
	hp.effectiveTargetBps = 540 * mbps
	hp.minSRTTMs = 80
	hp.lastSRTTMs = 80
	hp.srttSeeded.Store(true)
	hp.extFEC.Store(true)
	hp.activeFECPct.Store(60)
	hp.burstLearnedBps = 540 * mbps
	hp.burstLearnedAt = t0
	pacer.updateWireBpsLocked(hp)
	hp.mu.Unlock()

	stepWindow(t0.Add(200*time.Millisecond), 540, 480, 0, 5000, 1000, 5, 200*time.Millisecond)
	stepWindow(t0.Add(400*time.Millisecond), 540, 500, 0, 5000, 1000, 5, 200*time.Millisecond)
	stepWindow(t0.Add(600*time.Millisecond), 540, 490, 0, 5000, 1000, 5, 200*time.Millisecond)
	// Burst exhausted: constant high send rate, step loss ~65%, delivery drops to ~90M wire (~82M payload).
	stepWindow(t0.Add(850*time.Millisecond), 540, 75, 2500, 2000, 1000, 650, 250*time.Millisecond)
	_, tc := stepWindow(t0.Add(1100*time.Millisecond), 540, 78, 2500, 2000, 1000, 650, 250*time.Millisecond)

	hp.mu.Lock()
	st := hp.bbrState
	capMbps := hp.knownWireCapBps / mbps
	effMbps := hp.effectiveTargetBps / mbps
	peakMbps := hp.peakDelivWireBps / mbps
	learnedMbps := hp.burstLearnedBps / mbps
	detected := hp.burstPolicer.detected
	estBucket := hp.burstPolicer.estBucketBytes
	fecPct := int(hp.activeFECPct.Load())
	hp.rxBWFilter.Reset(t0.Add(1100*time.Millisecond), 500*mbps)
	hp.minSRTTMs = 80
	hp.mu.Unlock()

	if tc.reason != "burst-policer" || st != bbrDrain || !detected {
		t.Fatalf("expected burst-policer -> bbrDrain, got reason=%q state=%d detected=%v", tc.reason, st, detected)
	}
	if capMbps < 60 || capMbps > 140 {
		t.Fatalf("knownWireCapBps=%.1f Mbps, want locked near steady ~90-115 Mbps (not 540M burst)", capMbps)
	}
	if effMbps >= capMbps {
		t.Fatalf("effectiveTargetBps=%.1f Mbps should be below knownWireCapBps=%.1f Mbps for low steady loss", effMbps, capMbps)
	}
	if peakMbps > 140 || learnedMbps > 140 {
		t.Fatalf("burst peak was not purged: peak=%.1f burstLearned=%.1f", peakMbps, learnedMbps)
	}
	if estBucket <= 0 {
		t.Fatalf("expected positive estBucketBytes, got %.0f", estBucket)
	}
	if fecPct > 25 {
		t.Fatalf("expected FEC clamped on burst-policer, got %d%%", fecPct)
	}
	if bw, _, ok := pacer.HostObservedPathResume(peer); !ok || float64(bw) > capMbps+1 {
		t.Fatalf("HostObservedPathResume returned (%d, %v), want clamped <= %.1f Mbps", bw, ok, capMbps)
	}

	// (b) probeUp burst -> cliff also detects burst-policer.
	t1 := t0.Add(20 * time.Second)
	hp.mu.Lock()
	hp.burstPolicer.reset()
	hp.bbrState = bbrProbeBW
	hp.probeSubState = probeUp
	hp.probeGain = 1.25
	hp.drainUntil = time.Time{}
	hp.drainGain = 1.0
	hp.effectiveTargetBps = 400 * mbps
	hp.knownWireCapBps = 0
	hp.burstLearnedBps = 400 * mbps
	hp.burstLearnedAt = t1
	hp.randomLossProven = false
	pacer.updateWireBpsLocked(hp)
	hp.mu.Unlock()

	stepWindow(t1.Add(200*time.Millisecond), 500, 420, 0, 4000, 1000, 4, 200*time.Millisecond)
	stepWindow(t1.Add(450*time.Millisecond), 500, 410, 0, 4000, 1000, 4, 250*time.Millisecond)
	stepWindow(t1.Add(700*time.Millisecond), 500, 70, 2000, 2000, 1000, 620, 250*time.Millisecond)
	_, tc2 := stepWindow(t1.Add(950*time.Millisecond), 500, 72, 2000, 2000, 1000, 620, 250*time.Millisecond)
	if tc2.reason != "burst-policer" {
		t.Fatalf("probeUp expected burst-policer trigger, got reason=%q", tc2.reason)
	}

	// (c) No false positive when clean high rate is sustained > 4s.
	t2 := t1.Add(20 * time.Second)
	hp.mu.Lock()
	hp.burstPolicer.reset()
	hp.bbrState = bbrStartup
	hp.startupCapBps = 500 * mbps
	hp.effectiveTargetBps = 500 * mbps
	hp.drainUntil = time.Time{}
	hp.drainGain = 1.0
	pacer.updateWireBpsLocked(hp)
	hp.mu.Unlock()

	for i := 1; i <= 22; i++ {
		stepWindow(t2.Add(time.Duration(i*200)*time.Millisecond), 500, 450, 0, 4000, 1000, 2, 200*time.Millisecond)
	}
	_, tc3 := stepWindow(t2.Add(4700*time.Millisecond), 500, 90, 2000, 2000, 1000, 500, 250*time.Millisecond)
	if tc3.reason == "burst-policer" {
		t.Fatalf("false positive burst-policer after >4s clean sustained transfer")
	}

	// (d) No false positive on steady 20% random-loss route (subtract randomLossEst).
	t3 := t2.Add(20 * time.Second)
	hp.mu.Lock()
	hp.burstPolicer.reset()
	hp.bbrState = bbrStartup
	hp.startupCapBps = 400 * mbps
	hp.effectiveTargetBps = 400 * mbps
	hp.drainUntil = time.Time{}
	hp.drainGain = 1.0
	hp.randomLossProven = true
	hp.randomLossEst = 0.20
	hp.fate = pacePhaseStats{}
	hp.fate.Record(phaseCruise, 2000, 400, t3)
	pacer.updateWireBpsLocked(hp)
	hp.mu.Unlock()

	stepWindow(t3.Add(200*time.Millisecond), 400, 300, 100, 3000, 1000, 200, 200*time.Millisecond)
	stepWindow(t3.Add(450*time.Millisecond), 400, 300, 100, 3000, 1000, 200, 250*time.Millisecond)
	stepWindow(t3.Add(700*time.Millisecond), 400, 120, 400, 2000, 1000, 220, 250*time.Millisecond)
	_, tc4 := stepWindow(t3.Add(950*time.Millisecond), 400, 120, 400, 2000, 1000, 220, 250*time.Millisecond)
	if tc4.reason == "burst-policer" {
		t.Fatalf("false positive burst-policer on steady 20%% random-loss route")
	}
}

type tbfShaper struct {
	mu          sync.Mutex
	rateBps     float64
	burstBytes  float64
	tokens      float64
	lastRefill  time.Time
	txBytes     atomic.Uint64
	dropBytes   atomic.Uint64
	steadyStart atomic.Int64
	steadyTx    atomic.Uint64
	steadyPass  atomic.Uint64
}

func newTBFShaper(steadyMbps, burstMB float64) *tbfShaper {
	now := time.Now()
	b := burstMB * 1024 * 1024
	return &tbfShaper{
		rateBps:    mbpsToBps(steadyMbps),
		burstBytes: b,
		tokens:     b,
		lastRefill: now,
	}
}

func (s *tbfShaper) drop(pkt []byte) bool {
	now := time.Now()
	n := float64(len(pkt))
	s.mu.Lock()
	if dt := now.Sub(s.lastRefill).Seconds(); dt > 0 {
		s.tokens += s.rateBps * dt
		if s.tokens > s.burstBytes {
			s.tokens = s.burstBytes
		}
		s.lastRefill = now
	}
	dropped := false
	if s.tokens >= n {
		s.tokens -= n
	} else {
		dropped = true
	}
	s.mu.Unlock()

	s.txBytes.Add(uint64(len(pkt)))
	if dropped {
		s.dropBytes.Add(uint64(len(pkt)))
	}
	if startNs := s.steadyStart.Load(); startNs > 0 && now.UnixNano() >= startNs {
		s.steadyTx.Add(uint64(len(pkt)))
		if !dropped {
			s.steadyPass.Add(uint64(len(pkt)))
		}
	}
	return dropped
}

func TestBurstPolicerTBFE2EConvergence(t *testing.T) {
	cliLink, srvLink := rawlink.NewMockPair()
	defer srvLink.Close()

	// Simulate an 8x burst-bucket policer: 24 Mbps steady rate with a 4.5 MiB burst bucket
	// (so cold-start BBR Startup delivers a short high-rate burst before hitting a hard cliff).
	const steadyMbps = 24.0
	shaper := newTBFShaper(steadyMbps, 4.5)
	cliLink.SetDropFunc(shaper.drop)

	cliEnv := rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       netip.MustParseAddr("192.168.100.10"),
		LocalMAC:      [6]byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x55},
		GatewayMAC:    [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
	}
	srvEnv := rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       netip.MustParseAddr("203.0.113.10"),
		LocalMAC:      [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
	}

	cfg, err := config.Parse([]byte(`
psk: burst-tbf-e2e-psk
server_addr: 203.0.113.10:443
listen_addr: 203.0.113.10:443
stripe_conns: 1
tls:
  enabled: false
kcp:
  mode: brutal
  bandwidth_mbps: 192
  max_bandwidth_mbps: 300
  data_shards: 10
  parity_shards: 3
  auto_fec: true
  auto_tune: true
  fec_memory_path: none
`))
	if err != nil {
		t.Fatalf("config.Parse: %v", err)
	}

	srvConn, err := faketcp.ListenServer(srvLink, faketcp.ServerConfig{
		Env: srvEnv, ListenPort: 443, PSK: []byte(cfg.PSK), Cipher: cfg.Cipher, VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("ListenServer: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	tunSrv, err := NewServer(srvConn, cfg, func(st net.Conn) {
		defer st.Close()
		_, _ = io.Copy(io.Discard, st)
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	go func() { _ = tunSrv.Serve(ctx) }()
	defer tunSrv.Close()

	mux := faketcp.NewClientMux(cliLink, true)
	defer mux.Close()
	pool, err := NewClientPool(func(dctx context.Context) (*faketcp.ClientConn, error) {
		return faketcp.DialClientOnMux(dctx, mux, faketcp.ClientConfig{
			Env: cliEnv, ServerIP: srvEnv.LocalIP, ServerPort: 443,
			PSK: []byte(cfg.PSK), Cipher: cfg.Cipher, VerifyChecksum: true,
		})
	}, cfg, nil)
	if err != nil {
		t.Fatalf("NewClientPool: %v", err)
	}
	defer pool.Close()

	st, err := pool.OpenStream(ctx)
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	defer st.Close()

	// Drive continuous bulk upload from cold start for ~7s total.
	stopWrite := make(chan struct{})
	writeDone := make(chan struct{})
	chunk := make([]byte, 32*1024)
	_, _ = rand.Read(chunk)
	var writeErr atomic.Value
	go func() {
		defer close(writeDone)
		for {
			select {
			case <-stopWrite:
				return
			default:
			}
			_ = st.SetWriteDeadline(time.Now().Add(3 * time.Second))
			if _, err := st.Write(chunk); err != nil {
				select {
				case <-stopWrite:
				default:
					writeErr.Store(err)
				}
				return
			}
		}
	}()

	// Wait up to 4.5s for burst-policer convergence, then measure steady-state window for 2.5s.
	time.Sleep(4500 * time.Millisecond)
	shaper.steadyStart.Store(time.Now().UnixNano())
	time.Sleep(2500 * time.Millisecond)
	close(stopWrite)
	_ = st.Close()
	<-writeDone

	status := pool.Status()
	steadyTx := shaper.steadyTx.Load()
	steadyPass := shaper.steadyPass.Load()
	if steadyPass == 0 {
		t.Fatalf("expected steady-state delivered bytes > 0 (tx=%d totalTx=%d totalDrop=%d writeErr=%v status=%+v)",
			steadyTx, shaper.txBytes.Load(), shaper.dropBytes.Load(), writeErr.Load(), status)
	}
	lossAmp := float64(steadyTx) / float64(steadyPass)
	if status.EffectiveMbps > steadyMbps*1.60 {
		t.Fatalf("expected EffectiveTargetMbps converged near steady %.1f Mbps (not 192M burst), got %.1f Mbps (wire=%.1f, lossAmp=%.2fx)",
			steadyMbps, status.EffectiveMbps, status.WireMbps, lossAmp)
	}
	if lossAmp > 1.30 {
		t.Fatalf("steady-state loss amplification %.2fx > 1.30x (tx=%d pass=%d eff=%.1fM wire=%.1fM)",
			lossAmp, steadyTx, steadyPass, status.EffectiveMbps, status.WireMbps)
	}
	t.Logf("TBF convergence OK: steady=%.0fM eff=%.1fM wire=%.1fM fec=%d%% lossAmp=%.2fx",
		steadyMbps, status.EffectiveMbps, status.WireMbps, status.ActiveFECPct, lossAmp)
}
