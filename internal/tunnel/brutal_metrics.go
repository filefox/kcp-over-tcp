package tunnel

import (
	"math"
	"net"
	"time"
)

func peerRxBpsFromPS(ps *peerSession, nowNs int64) float64 {
	if ps == nil {
		return 0
	}
	lastNs := ps.lastRxRateNs.Load()
	if lastNs == 0 || nowNs-lastNs > 2_000_000_000 {
		return 0
	}
	bps := ps.rxBpsAtomic.Load()
	if bps <= 0 {
		return 0
	}
	return float64(bps)
}

// PeerRxBps returns the recent per-peer receive throughput (bytes/sec) or 0 if stale (>2s).
func (p *PacedPacketConn) PeerRxBps(addr string) float64 {
	p.peersMu.RLock()
	ps := p.peers[addr]
	p.peersMu.RUnlock()
	return peerRxBpsFromPS(ps, time.Now().UnixNano())
}

func peerTxBpsFromPS(ps *peerSession, nowNs int64) float64 {
	if ps == nil {
		return 0
	}
	lastNs := ps.lastTxRateNs.Load()
	if lastNs == 0 || nowNs-lastNs > 2_000_000_000 {
		return 0
	}
	bps := ps.txBpsAtomic.Load()
	if bps <= 0 {
		return 0
	}
	return float64(bps)
}

// PeerTxBps returns the recent per-peer transmit throughput (bytes/sec) or 0 if stale (>2s).
func (p *PacedPacketConn) PeerTxBps(addr string) float64 {
	p.peersMu.RLock()
	ps := p.peers[addr]
	p.peersMu.RUnlock()
	return peerTxBpsFromPS(ps, time.Now().UnixNano())
}

func decayedLossMilli(raw int32, sampleAtNs, nowNs int64) int32 {
	if raw <= 0 || sampleAtNs <= 0 {
		return raw
	}
	age := nowNs - sampleAtNs
	if age <= int64(5*time.Second) {
		return raw
	}
	if age >= int64(45*time.Second) {
		return 0
	}
	return int32(float64(raw) * math.Exp2(-float64(age-int64(5*time.Second))/float64(10*time.Second)))
}

// PeerPipeMetrics returns lock-free per-pipe path telemetry for ECF/BLEST multipath
// chunk scheduling in StripedConn and outlier slot detection in ClientPool.
func (p *PacedPacketConn) PeerPipeMetrics(addr string) PipeMetrics {
	p.peersMu.RLock()
	ps := p.peers[addr]
	p.peersMu.RUnlock()
	if ps == nil {
		return PipeMetrics{}
	}
	nowNs := time.Now().UnixNano()
	inFlight := 0
	if ps.hasRxUNA.Load() {
		if diff := int32(ps.txMaxSN.Load() - ps.rxUNA.Load()); diff > 0 {
			inFlight = int(diff)
		}
	}
	txLoss := decayedLossMilli(ps.lossMilliAtomic.Load(), ps.lossSampleAtNs.Load(), nowNs)
	rxLoss := decayedLossMilli(ps.rxLossMilliAtomic.Load(), ps.rxLossSampleAtNs.Load(), nowNs)
	lossMilli := max(txLoss, rxLoss)
	fecPct := 0
	if ps.host != nil {
		fecPct = int(ps.host.activeFECPct.Load())
	}
	lastActiveNs := max(ps.lastActiveNs.Load(), max(ps.srttSampleAtNs.Load(), max(ps.lossSampleAtNs.Load(), ps.rxLossSampleAtNs.Load())))
	return PipeMetrics{
		InFlight:     inFlight,
		SRTTMs:       ps.srttMsAtomic.Load(),
		RTTVarMs:     ps.rttVarMsAtomic.Load(),
		DelivBps:     float64(ps.delivBpsAtomic.Load()),
		LossRate:     float64(lossMilli) / 1000.0,
		FECPct:       fecPct,
		Stalled:      ps.stalledAtomic.Load(),
		LastActiveNs: lastActiveNs,
	}
}

// PeerBusyScore returns a bidirectional pipe load score combining TX in-flight segments,
// recent TX throughput, and recent RX throughput.
func (p *PacedPacketConn) PeerBusyScore(addr string) int {
	return p.InFlight(addr) + int(p.PeerRxBps(addr)/16384.0) + int(p.PeerTxBps(addr)/16384.0)
}

// IsPeerBulk reports whether peer addr is currently carrying sustained bulk traffic.
func (p *PacedPacketConn) IsPeerBulk(addr string) bool {
	return p.InFlight(addr) >= 128 || p.PeerRxBps(addr) >= 2*1024*1024 || p.PeerTxBps(addr) >= 1*1024*1024
}

// IsPeerStripeBulk detects both direct per-pipe bulk load and split/pulsed bulk load
// across striped pipes.
func (p *PacedPacketConn) IsPeerStripeBulk(addr string, hasActiveStreams bool) bool {
	if p.IsPeerBulk(addr) {
		return true
	}
	p.peersMu.RLock()
	ps := p.peers[addr]
	p.peersMu.RUnlock()
	if ps == nil {
		return false
	}
	nowNs := time.Now().UnixNano()
	if peerRx := peerRxBpsFromPS(ps, nowNs); peerRx >= 256*1024 && ps.host != nil && ps.host.rxRateEWMAAtomic.Load() >= 2*1024*1024 {
		return true
	}
	if peerTx := peerTxBpsFromPS(ps, nowNs); peerTx >= 192*1024 && (p.InFlight(addr) >= 16 || (ps.host != nil && ps.host.txRateEWMAAtomic.Load() >= 1*1024*1024)) {
		return true
	}
	if hasActiveStreams && ps.lastRxRateNs.Load() > 0 {
		if lastBulk := ps.lastBulkRxNs.Load(); lastBulk > 0 && nowNs-lastBulk <= int64(4*time.Second) {
			return true
		}
	}
	if hasActiveStreams && ps.lastTxRateNs.Load() > 0 {
		if lastBulkTx := ps.lastBulkTxNs.Load(); lastBulkTx > 0 && nowNs-lastBulkTx <= int64(2*time.Second) {
			return true
		}
	}
	return false
}

// InFlight returns the estimated number of unacknowledged KCP packets currently
// in flight to peer addr (txMaxSN - rxUNA).
func (p *PacedPacketConn) InFlight(addr string) int {
	p.peersMu.RLock()
	ps := p.peers[addr]
	p.peersMu.RUnlock()
	if ps == nil || !ps.hasRxUNA.Load() {
		return 0
	}
	diff := int32(ps.txMaxSN.Load() - ps.rxUNA.Load())
	if diff <= 0 {
		return 0
	}
	return int(diff)
}

// HostAutoStripeMetrics summarizes live physical loss, wire capacity, utilization, and
// congestion state for a remote server IP so ClientPool can automatically select stripe_conns.
type HostAutoStripeMetrics struct {
	HasSample        bool
	RawLoss          float64
	TxLoss           float64
	WireCapMbps      float64
	MaxCapMbps       float64
	LiveRateMbps     float64
	ExplicitMax      bool
	SRTTMs           int32
	Congested        bool
	Interactive      bool
	SharedBottleneck bool
}

func (hp *hostPacer) collectRecentPeersLocked(nowNs int64, dst *[16]*peerSession) int {
	nPeers := 0
	for _, ps := range hp.sessPeer {
		if ps == nil || nowNs-ps.lastActiveNs.Load() > 4_000_000_000 {
			continue
		}
		dup := false
		for i := 0; i < nPeers; i++ {
			if dst[i] == ps {
				dup = true
				break
			}
		}
		if !dup {
			dst[nPeers] = ps
			nPeers++
			if nPeers == len(dst) {
				break
			}
		}
	}
	return nPeers
}

func hasCorrelatedQueueBins(a, b *peerSession, curEpoch int64) bool {
	var cnt int
	var sumX, sumY, sumXX, sumYY, sumXY float64
	for e := curEpoch - 15; e <= curEpoch; e++ {
		slot := e & 15
		if a.qBinEpoch[slot] != e || b.qBinEpoch[slot] != e {
			continue
		}
		x := float64(a.qBins[slot])
		y := float64(b.qBins[slot])
		if x < 8.0 && y < 8.0 {
			continue
		}
		cnt++
		sumX += x
		sumY += y
		sumXX += x * x
		sumYY += y * y
		sumXY += x * y
	}
	if cnt < 6 {
		return false
	}
	fn := float64(cnt)
	cov := fn*sumXY - sumX*sumY
	varX := fn*sumXX - sumX*sumX
	varY := fn*sumYY - sumY*sumY
	return varX > 1e-6 && varY > 1e-6 && cov/math.Sqrt(varX*varY) >= 0.65
}

// sharedBottleneckLocked implements RFC 8382-style OWD queue-covariance shared
// bottleneck detection across active sibling peerSessions sharing this hostPacer.
func (hp *hostPacer) sharedBottleneckLocked(nowNs int64) bool {
	if len(hp.sessPeer) < 2 {
		return false
	}
	var peers [16]*peerSession
	nPeers := hp.collectRecentPeersLocked(nowNs, &peers)
	if nPeers < 2 {
		return false
	}
	curEpoch := nowNs / 250_000_000
	for i := 0; i < nPeers; i++ {
		for j := i + 1; j < nPeers; j++ {
			if hasCorrelatedQueueBins(peers[i], peers[j], curEpoch) {
				return true
			}
		}
	}
	return false
}

// NoteStripeProbe suppresses BBR probeUp for ~2*SRTT (clamped [150ms, 500ms])
// so newly added auto-stripe pipes split existing host bandwidth at constant rate.
func (t *HostPacerTable) NoteStripeProbe(serverAddr string) {
	if t == nil || serverAddr == "" {
		return
	}
	hk := hostKeyFromAddrString(serverAddr)
	t.mu.RLock()
	hp := t.hosts[hk]
	t.mu.RUnlock()
	if hp == nil {
		return
	}
	hp.mu.Lock()
	srtt := hp.lastSRTTMs
	if srtt <= 0 {
		srtt = hp.minSRTTMs
	}
	hold := clampDuration(time.Duration(srtt)*2*time.Millisecond, 150*time.Millisecond, 500*time.Millisecond)
	hp.stripeProbeHoldUntil = time.Now().Add(hold)
	hp.mu.Unlock()
}

func (hp *hostPacer) activeTrafficRatesLocked(now time.Time) (txActive, rxActive, maxRate float64, hasRate, everSampled bool) {
	everSampled = !hp.lastTxAt.IsZero() || !hp.lastRxAt.IsZero()
	if !hp.lastTxAt.IsZero() && now.Sub(hp.lastTxAt) <= 3*time.Second {
		hasRate = true
		txActive = hp.lastTxBps
		maxRate = txActive
	}
	if !hp.lastRxAt.IsZero() && now.Sub(hp.lastRxAt) <= 3*time.Second {
		hasRate = true
		rxActive = hp.rxRateEWMA
		if rxActive <= 0 {
			rxActive = hp.lastRxBps
		}
		if rxActive > maxRate {
			maxRate = rxActive
		}
	}
	return txActive, rxActive, maxRate, hasRate, everSampled
}

func (hp *hostPacer) stripeCapacityBoundsLocked(now time.Time, txActive, rxActive float64, rxDominant bool) (capBps, maxBps float64) {
	rxCap := hp.rxPeakBps
	if hp.rxBWFilter.HasSample(now, rxBWFilterWindow) {
		rxCap = hp.rxBWFilter.Max(now, rxBWFilterWindow)
	}
	if rxActive > rxCap {
		rxCap = rxActive
	}

	capBps = hp.knownWireCapBps
	if capBps <= 0 && hp.bbrStarted && hp.bbrState == bbrStartup {
		capBps = max(hp.ceilingTargetBps, hp.rxPeakBps)
	}
	if capBps <= 0 && hp.effectiveTargetBps > 0 {
		capBps = hp.effectiveTargetBps
	}
	if rxDominant {
		capBps = max(capBps, max(hp.ceilingTargetBps, rxCap))
	} else if rxActive > 0 && rxActive >= txActive && rxActive > capBps {
		capBps = rxActive
	}

	maxBps = hp.ceilingTargetBps
	if hp.explicitMax && hp.probeMaxBps > 0 {
		maxBps = hp.probeMaxBps
	}
	if !rxDominant && hp.knownWireCapBps > 0 && (maxBps <= 0 || hp.knownWireCapBps < maxBps) {
		maxBps = hp.knownWireCapBps
	}
	if rxDominant {
		maxBps = max(maxBps, rxCap)
	} else if rxActive > 0 && rxActive >= txActive && rxActive > maxBps {
		maxBps = rxActive
	}

	recentRxCap := hp.rxBWFilter.Max(now, 60*time.Second)
	if !hp.lastHighRxAt.IsZero() && now.Sub(hp.lastHighRxAt) <= 120*time.Second && hp.lastHighRxBps > recentRxCap {
		recentRxCap = hp.lastHighRxBps
	}
	recentHighRx := recentRxCap >= mbpsToBps(100.0)
	if recentHighRx {
		capBps = max(capBps, recentRxCap)
		maxBps = max(maxBps, recentRxCap)
	}
	if hp.downMaxBps > 0 && (rxDominant || recentHighRx) {
		capBps = max(capBps, hp.downMaxBps)
		if rxDominant {
			maxBps = hp.downMaxBps
		} else {
			maxBps = max(maxBps, hp.downMaxBps)
		}
	}
	return capBps, maxBps
}

// AutoStripeMetrics returns the live auto-stripe metrics for serverAddr.
func (t *HostPacerTable) AutoStripeMetrics(serverAddr string) HostAutoStripeMetrics {
	if t == nil || serverAddr == "" {
		return HostAutoStripeMetrics{}
	}
	hk := hostKeyFromAddrString(serverAddr)
	t.mu.RLock()
	hp := t.hosts[hk]
	t.mu.RUnlock()
	if hp == nil {
		return HostAutoStripeMetrics{}
	}
	hp.mu.Lock()
	defer hp.mu.Unlock()

	now := time.Now()
	txActive, rxActive, maxRate, hasRate, everSampled := hp.activeTrafficRatesLocked(now)
	rxDominant := rxActive >= 256*1024 && rxActive >= txActive*2
	capBps, maxBps := hp.stripeCapacityBoundsLocked(now, txActive, rxActive, rxDominant)

	srttMs := hp.lastSRTTMs
	if srttMs == 0 {
		srttMs = hp.minSRTTMs
	}
	interactive := (hp.rxLossSeeded && !everSampled) ||
		(everSampled && (!hasRate || maxRate < 256*1024)) ||
		(hasRate && maxRate >= 256*1024 && maxRate < 1024*1024 && hp.bulkRateStreak < 2)
	liveRateMbps := 0.0
	if hasRate {
		liveRateMbps = bpsToMbps(maxRate)
	}
	stripeCongested := hp.congested && !rxDominant
	return HostAutoStripeMetrics{
		HasSample:        hp.rxLossHasSample.Load(),
		RawLoss:          hp.rxRawLossEWMA,
		TxLoss:           hp.lossEWMA,
		WireCapMbps:      bpsToMbps(capBps),
		MaxCapMbps:       bpsToMbps(maxBps),
		LiveRateMbps:     liveRateMbps,
		ExplicitMax:      hp.explicitMax,
		SRTTMs:           srttMs,
		Congested:        stripeCongested,
		Interactive:      interactive,
		SharedBottleneck: hp.sharedBottleneckLocked(now.UnixNano()),
	}
}

func (hp *hostPacer) observedLossCeilingLocked(recentPeerTTL time.Duration, includeTxWhenCongested bool) float64 {
	var loss float64
	if (includeTxWhenCongested || !hp.congested) && hp.lossEWMA > loss {
		loss = hp.lossEWMA
	}
	if hp.rxLossHasSample.Load() && hp.rxRawLossEWMA > loss {
		loss = hp.rxRawLossEWMA
	}
	if hp.peerRawLossValid && !hp.peerRawLastAt.IsZero() && time.Since(hp.peerRawLastAt) <= 15*time.Second && hp.peerRawLoss > loss {
		loss = hp.peerRawLoss
	} else if (includeTxWhenCongested || !hp.congested) && !hp.recentPeerRawAt.IsZero() && time.Since(hp.recentPeerRawAt) <= recentPeerTTL && hp.recentPeerRawLoss > loss {
		loss = hp.recentPeerRawLoss
	}
	return loss
}

// ReinjectPolicy returns whether opportunistic head-of-line reinjection should run
// for peer addr and the RTT-scaled minimum stall age.
func (p *PacedPacketConn) ReinjectPolicy(addr net.Addr) (allow bool, minStallAge time.Duration) {
	hp := p.findHost(addr)
	if hp == nil {
		return false, stripeReinjectStallAge
	}
	hp.mu.Lock()
	loss := hp.observedLossCeilingLocked(2*time.Minute, true)
	congested := hp.congested
	capBps := hp.knownWireCapBps
	if capBps <= 0 {
		capBps = hp.effectiveTargetBps
	}
	srttMs := hp.lastSRTTMs
	if srttMs <= 0 {
		srttMs = hp.minSRTTMs
	}
	hp.mu.Unlock()

	if congested || loss < 0.02 || (capBps > 0 && capBps < mbpsToBps(150.0)) {
		return false, stripeReinjectStallAge
	}
	minAge := stripeReinjectStallAge
	if srttMs > 0 {
		if rttAge := time.Duration(srttMs)*2*time.Millisecond + 60*time.Millisecond; rttAge > minAge {
			minAge = rttAge
		}
	}
	return true, minAge
}

// InteractiveDupPolicy returns whether tiny initial handshake/request chunks
// should be cross-stripe duplicated on lossy links.
func (p *PacedPacketConn) InteractiveDupPolicy(addr net.Addr) bool {
	hp := p.findHost(addr)
	if hp == nil {
		return false
	}
	hp.mu.Lock()
	loss := hp.observedLossCeilingLocked(5*time.Minute, true)
	congested := hp.congested
	hp.mu.Unlock()
	return !congested && loss >= 0.02
}

// SeedHostRXLoss initializes rxRawLossEWMA from recent persistent node memory
// when no live RX sample has been gathered yet.
func (p *PacedPacketConn) SeedHostRXLoss(addr net.Addr, lossRatio float64) {
	if addr == nil {
		return
	}
	lossRatio = clampFloat64(lossRatio, 0, 0.80)
	now := time.Now()
	p.peersMu.Lock()
	hp := p.getHostLocked(addr, now)
	p.peersMu.Unlock()

	hp.mu.Lock()
	if !hp.rxLossHasSample.Load() {
		hp.rxRawLossEWMA = lossRatio
		hp.rxLossSeeded = true
		hp.rxLossHasSample.Store(true)
	}
	hp.mu.Unlock()
	if lossRatio >= 0.045 && p.sharedHosts != nil {
		p.sharedHosts.notifyStripeHint()
	}
}

// HostObservedLossPct returns the rounded pre-FEC downlink loss percentage (0..100)
// observed for addr, if enough packets have been sampled.
func (p *PacedPacketConn) HostObservedLossPct(addr net.Addr) (int, bool) {
	hp := p.findHost(addr)
	if hp == nil || !hp.rxLossHasSample.Load() {
		return 0, false
	}
	hp.mu.Lock()
	seeded := hp.rxLossSeeded
	loss := hp.rxRawLossEWMA
	hp.mu.Unlock()
	if seeded {
		return 0, false
	}
	return clampInt(int(loss*100+0.5), 0, 100), true
}
