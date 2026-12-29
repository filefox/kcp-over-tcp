package tunnel

import (
	"net"
	"testing"
	"time"

	"kcp-over-tcp/internal/config"
)

func TestRecoveryBlindCCSkipsUrgentProbeDownWhenFECCovered(t *testing.T) {
	stub := &stubPacketConn{}
	cfg := config.KCPConfig{
		Mode:          "brutal",
		MTU:           1350,
		DataShards:    10,
		ParityShards:  3,
		BandwidthMbps: 200,
	}
	pacer := WrapBrutalPacketConn(stub, cfg).(*PacedPacketConn)
	defer pacer.Close()

	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 91), Port: 443}
	hp := pacer.getPeer(peer).host
	now := time.Now()

	hp.mu.Lock()
	hp.extFEC.Store(true)
	hp.streamFEC.Store(true)
	hp.activeFECPct.Store(35)
	hp.randomLossProven = true
	hp.randomLossEst = 0.22
	hp.peerRawLossValid = true
	hp.peerRawLoss = 0.22
	hp.peerRawLastAt = now
	hp.lossEWMA = 0.01
	hp.effectiveTargetBps = mbpsToBps(120)
	hp.wireBps = mbpsToBps(120)
	hp.cruiseUntil = now.Add(-time.Second)

	// Case 1: Pre-FEC peerRawLoss=22% is cleanly absorbed by StreamFEC (post-FEC sampleLoss=1%,
	// no RTT inflation, no RTO). Even with a transient delivery gap, urgent probeDown must NOT fire.
	wClean := &windowState{
		now:              now,
		isBulkWindow:     true,
		continuousFlow:   true,
		fecCovered:       true,
		sampleLoss:       0.01,
		curSentWireBps:   mbpsToBps(110),
		estBottleWireBps: mbpsToBps(65),
	}
	for i := 0; i < 4; i++ {
		if hp.tryEnterCruiseUrgentProbeDownLocked(wClean, true, 0.22) {
			hp.mu.Unlock()
			t.Fatalf("iteration %d: recovery-blind CC must not fire urgent probeDown on FEC-absorbed baseline random loss", i)
		}
	}

	// Case 2: Real policer onset (pre-FEC loss jumps +18% above randomLossEst to 40% AND post-FEC loss rises to 12%)
	// MUST still trigger urgent probeDown after 2 consecutive windows.
	hp.peerRawLoss = 0.40
	wPolicer := &windowState{
		now:              now,
		isBulkWindow:     true,
		continuousFlow:   true,
		fecCovered:       true,
		sampleLoss:       0.12,
		curSentWireBps:   mbpsToBps(110),
		estBottleWireBps: mbpsToBps(60),
	}
	_ = hp.tryEnterCruiseUrgentProbeDownLocked(wPolicer, true, 0.40)
	if !hp.tryEnterCruiseUrgentProbeDownLocked(wPolicer, true, 0.40) {
		hp.mu.Unlock()
		t.Fatal("expected urgent probeDown to trigger when real policer pushes loss above FEC-absorbed baseline")
	}
	hp.mu.Unlock()
}

func TestDynamicECFBLESTLossAndJitterSkew(t *testing.T) {
	c0a, c0b := net.Pipe()
	c1a, c1b := net.Pipe()
	defer c0a.Close()
	defer c0b.Close()
	defer c1a.Close()
	defer c1b.Close()

	// 1. Equal-RTT ECMP skew: Pipe 0 clean (120ms, 2% loss, 18 MiB/s), Pipe 1 degraded (125ms, 29% loss, 2 MiB/s).
	// When Pipe 0 queue is full, dynamic BLEST must withhold (-1) rather than dumping onto the 29%-loss leg.
	lossSkewMetrics := []func() PipeMetrics{
		func() PipeMetrics {
			return PipeMetrics{InFlight: 30, SRTTMs: 120, RTTVarMs: 4, DelivBps: 18 * 1024 * 1024, LossRate: 0.02, FECPct: 10}
		},
		func() PipeMetrics {
			return PipeMetrics{InFlight: 20, SRTTMs: 125, RTTVarMs: 12, DelivBps: 2 * 1024 * 1024, LossRate: 0.29, FECPct: 45}
		},
	}
	scLoss := &StripedConn{
		pipes:     []net.Conn{c0a, c1a},
		metricFns: lossSkewMetrics,
		txChs: []chan stripeChunk{
			make(chan stripeChunk, stripePipeQueueLen),
			make(chan stripeChunk, stripePipeQueueLen),
		},
	}
	for i := 0; i < stripePipeQueueLen; i++ {
		scLoss.txChs[0] <- stripeChunk{}
	}
	if got := scLoss.pickPipeForChunk(stripeChunkSize, false); got != -1 {
		t.Fatalf("M2 BLEST loss-skew guard should wait (-1) instead of dumping onto 29%%-loss ECMP leg, got pipe %d", got)
	}

	// 2. Equal-RTT, equal-loss jitter skew: Pipe 0 smooth (100ms, var=4ms), Pipe 1 jittery (100ms, var=55ms).
	jitterMetrics := []func() PipeMetrics{
		func() PipeMetrics {
			return PipeMetrics{InFlight: 20, SRTTMs: 100, RTTVarMs: 4, DelivBps: 15 * 1024 * 1024, LossRate: 0.02}
		},
		func() PipeMetrics {
			return PipeMetrics{InFlight: 20, SRTTMs: 100, RTTVarMs: 55, DelivBps: 15 * 1024 * 1024, LossRate: 0.02}
		},
	}
	scJitter := &StripedConn{
		pipes:     []net.Conn{c0a, c1a},
		metricFns: jitterMetrics,
		txChs: []chan stripeChunk{
			make(chan stripeChunk, stripePipeQueueLen),
			make(chan stripeChunk, stripePipeQueueLen),
		},
	}
	if got := scJitter.pickPipeForChunk(stripeChunkSize, false); got != 0 {
		t.Fatalf("M2 ECF should prefer smooth pipe 0 over jittery pipe 1, got pipe %d", got)
	}
	for i := 0; i < stripePipeQueueLen; i++ {
		scJitter.txChs[0] <- stripeChunk{}
	}
	if got := scJitter.pickPipeForChunk(stripeChunkSize, false); got != -1 {
		t.Fatalf("M2 BLEST jitter-skew guard should wait (-1) when smooth pipe is full and alt pipe has 55ms RTTVar, got pipe %d", got)
	}

	// 3. Symmetric high-loss pipes (15% vs 15%): must NOT withhold, and must balance 50/50.
	symLossMetrics := []func() PipeMetrics{
		func() PipeMetrics {
			return PipeMetrics{InFlight: 25, SRTTMs: 120, RTTVarMs: 8, DelivBps: 8 * 1024 * 1024, LossRate: 0.15, FECPct: 30}
		},
		func() PipeMetrics {
			return PipeMetrics{InFlight: 25, SRTTMs: 120, RTTVarMs: 8, DelivBps: 8 * 1024 * 1024, LossRate: 0.15, FECPct: 30}
		},
	}
	scSym := &StripedConn{
		pipes:     []net.Conn{c0a, c1a},
		metricFns: symLossMetrics,
		txChs: []chan stripeChunk{
			make(chan stripeChunk, stripePipeQueueLen),
			make(chan stripeChunk, stripePipeQueueLen),
		},
	}
	var picks [2]int
	for i := 0; i < 16; i++ {
		idx := scSym.pickPipeForChunk(stripeChunkSize, false)
		if idx < 0 || idx > 1 {
			t.Fatalf("symmetric high-loss pipes must not block, got %d", idx)
		}
		picks[idx]++
	}
	if picks[0] != 8 || picks[1] != 8 {
		t.Fatalf("symmetric high-loss pipes must balance 8/8, got %d/%d", picks[0], picks[1])
	}
}
