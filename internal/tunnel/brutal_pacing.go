package tunnel

import (
	"math"
	"net"
	"time"

	kcp "github.com/xtaci/kcp-go/v5"
)

type autoTuneChange struct {
	oldMbps   float64
	newMbps   float64
	reason    string
	srttMs    int32
	delivMbps float64
	loss      float64
}

func (p *PacedPacketConn) logAutoTune(host string, chg autoTuneChange) {
	fnPtr := p.logf.Load()
	if fnPtr == nil || *fnPtr == nil || chg.reason == "" {
		return
	}
	(*fnPtr)("[auto-tune] host=%s target=%.0f->%.0f Mbps (%s, srtt=%dms, deliv=%.0f Mbps, loss=%.1f%%)",
		host, chg.oldMbps, chg.newMbps, chg.reason, chg.srttMs, chg.delivMbps, chg.loss*100)
}

func (p *PacedPacketConn) updateAckDupLocked(hp *hostPacer) {
	loss := hp.observedLossCeilingLocked(2*time.Minute, false)
	if hp.randomLossProven && hp.randomLossEst > loss {
		loss = hp.randomLossEst
	}
	switch {
	case loss >= 0.28:
		hp.ackDupCount.Store(2)
	case loss >= 0.15:
		hp.ackDupCount.Store(1)
	default:
		hp.ackDupCount.Store(0)
	}
}

func (p *PacedPacketConn) computeBBRWireBpsLocked(hp *hostPacer) (float64, bool) {
	base := hp.effectiveTargetBps
	if hp.bbrState == bbrStartup && hp.startupCapBps > 0 {
		base = hp.startupCapBps
	}
	if base <= 0 {
		return 0, false
	}
	wire := base
	minWire := mbpsToBps(overloadFloorMbps) * 0.75
	switch {
	case hp.bbrState == bbrProbeBW && hp.probeSubState == probeUp && hp.probeGain > 1.0:
		wire *= hp.probeGain
	case hp.bbrState == bbrProbeBW && hp.probeSubState == probeDown:
		downGain := hp.probeDownGain
		if downGain <= 0 || downGain >= 1.0 {
			downGain = 0.85
		}
		wire = max(wire*downGain, minWire)
	case hp.bbrState == bbrProbeBW && hp.probeSubState == probeRTT:
		g := hp.probeGain
		if g <= 0 || g >= 1.0 {
			g = 0.50
		}
		wire = max(wire*g, minWire)
	case hp.bbrState != bbrStartup && hp.knownWireCapBps > 0 && wire > hp.knownWireCapBps:
		wire = hp.knownWireCapBps
	}
	if hp.drainGain > 0 && hp.drainGain < 1.0 && !hp.drainUntil.IsZero() {
		wire = max(wire*hp.drainGain, minWire)
	}
	if hp.explicitMax && hp.probeMaxBps > 0 && wire > hp.probeMaxBps {
		wire = hp.probeMaxBps
	}
	return wire, true
}

func (p *PacedPacketConn) updateWireBpsLocked(hp *hostPacer) {
	p.updateAckDupLocked(hp)
	if p.autoTune && hp.bbrStarted {
		wire, ok := p.computeBBRWireBpsLocked(hp)
		if !ok {
			return
		}
		hp.wireBps = wire
		hp.wireBpsAtomic.Store(int64(wire))
		hp.congestedAtomic.Store(hp.congested)
		p.syncKCPBucketLocked(hp, false)
		return
	}
	if hp.effectiveTargetBps <= 0 {
		return
	}
	effLoss := min(hp.lossEWMA, p.maxLoss)
	if hp.congested || hp.policerCapActive || hp.knownWireCapBps > 0 || (p.autoTune && hp.hasCleanBaseline && effLoss > 0.03) {
		effLoss = 0
	}
	wire := hp.effectiveTargetBps / (1.0 - effLoss)
	if !hp.probingUp && hp.knownWireCapBps > 0 && wire > hp.knownWireCapBps {
		wire = hp.knownWireCapBps
	}
	if hp.drainGain > 0 && hp.drainGain < 1.0 && !hp.drainUntil.IsZero() {
		wire = max(wire*hp.drainGain, mbpsToBps(overloadFloorMbps)*0.75)
	}
	if hp.explicitMax && hp.probeMaxBps > 0 && wire > hp.probeMaxBps {
		wire = hp.probeMaxBps
	}
	hp.wireBps = wire
	hp.wireBpsAtomic.Store(int64(wire))
	hp.congestedAtomic.Store(hp.congested)
	p.syncKCPBucketLocked(hp, false)
}

// SeedHostResume applies Careful Resume hints (observed downlink Mbps, min RTT ms)
// for addr during BBR Startup.
func (p *PacedPacketConn) SeedHostResume(addr net.Addr, downBWMbps, minRTTMs int) {
	if !p.autoTune || addr == nil || downBWMbps < 10 || minRTTMs <= 0 {
		return
	}
	now := time.Now()
	p.peersMu.Lock()
	hp := p.getHostLocked(addr, now)
	p.peersMu.Unlock()

	hp.mu.Lock()
	defer hp.mu.Unlock()
	hp.resumeWireBps = mbpsToBps(float64(downBWMbps))
	hp.resumeMinRTTMs = int32(minRTTMs)
	if hp.bbrStarted && hp.bbrState == bbrStartup && hp.startupBestDeliv == 0 {
		initBps := mbpsToBps(startupInitMbps)
		resumed := max(hp.resumeWireBps*0.75, initBps)
		if hp.probeMaxBps > 0 && resumed > hp.probeMaxBps {
			resumed = hp.probeMaxBps
		}
		hp.startupCapBps = resumed
		hp.resumeActive = resumed > initBps
		p.updateWireBpsLocked(hp)
	}
}

// HostObservedPathResume returns the peak observed downlink wire bandwidth (Mbps)
// and minimum SRTT (ms) for persistent Careful Resume memory.
func (p *PacedPacketConn) HostObservedPathResume(addr net.Addr) (downBWMbps, minRTTMs int, ok bool) {
	hp := p.findHost(addr)
	if hp == nil {
		return 0, 0, false
	}
	hp.mu.Lock()
	now := time.Now()
	rxPeak := hp.rxBWFilter.Max(now, rxBWFilterWindow)
	if rxPeak <= 0 {
		rxPeak = hp.rxPeakBps
	}
	minRTT := hp.minSRTTMs
	if hp.peerTxMinRTTMs > 0 && !hp.peerTxMinRTTAt.IsZero() && now.Sub(hp.peerTxMinRTTAt) <= rxBWFilterWindow {
		minRTT = hp.peerTxMinRTTMs
	} else if hp.rxBulkMinSRTTMs > 0 && !hp.rxBulkMinSRTTAt.IsZero() && now.Sub(hp.rxBulkMinSRTTAt) <= rxBWFilterWindow {
		minRTT = hp.rxBulkMinSRTTMs
	}
	hp.mu.Unlock()

	if rxPeak <= 0 || minRTT <= 0 {
		return 0, 0, false
	}
	if hp.burstPolicer.detected && hp.burstPolicer.steadyCapBps > 0 && rxPeak > hp.burstPolicer.steadyCapBps {
		rxPeak = hp.burstPolicer.steadyCapBps
	}
	bw := int(bpsToMbps(rxPeak) + 0.5)
	if bw < 10 {
		return 0, 0, false
	}
	return bw, int(minRTT), true
}

func (p *PacedPacketConn) paceWait(ps *peerSession, pktLen int, isPush bool, sn uint32) time.Duration {
	now := time.Now()
	var newCount, retransCount, pushCount int
	if isPush {
		pushCount = 1
		ps.snMu.Lock()
		if !ps.hasMaxSN || int32(sn-ps.maxSN) > 0 {
			ps.hasMaxSN = true
			ps.maxSN = sn
			ps.txMaxSN.Store(sn)
			newCount = 1
		} else {
			retransCount = 1
		}
		ps.snMu.Unlock()
	}
	return p.paceWaitBatch(ps, now, pktLen, 1, pushCount, newCount, retransCount)
}

func recordPeerTxBytes(ps *peerSession, nowNs int64, totalBytes int) {
	ps.lastActiveNs.Store(nowNs)
	if totalBytes <= 0 {
		return
	}
	ps.txBytesWin.Add(uint64(totalBytes))
	prevTxNs := ps.lastTxRateNs.Load()
	if prevTxNs == 0 {
		ps.lastTxRateNs.CompareAndSwap(0, nowNs)
		return
	}
	dtNs := nowNs - prevTxNs
	if dtNs >= 100_000_000 && ps.lastTxRateNs.CompareAndSwap(prevTxNs, nowNs) {
		tb := ps.txBytesWin.Swap(0)
		txBps := int64(float64(tb) * 1e9 / float64(dtNs))
		ps.txBpsAtomic.Store(txBps)
		if txBps >= 256*1024 {
			ps.lastBulkTxNs.Store(nowNs)
		}
	}
}

func (p *PacedPacketConn) maybeResetIdleBBRLocked(hp *hostPacer, now time.Time, idleGap time.Duration) {
	if !p.autoTune || !hp.bbrStarted || hp.ceilingTargetBps <= 0 {
		return
	}
	if idleGap < 30*time.Second && (hp.lastBulkFlowAt.IsZero() || now.Sub(hp.lastBulkFlowAt) < 30*time.Second) {
		return
	}
	prevConfirmedCap := 0.0
	if hp.capConfirmCount > 0 && hp.knownWireCapBps > 0 {
		prevConfirmedCap = hp.knownWireCapBps
	}
	hp.lastBulkFlowAt = time.Time{}
	hp.bulkResumedAt = time.Time{}
	hp.knownWireCapBps = 0
	hp.capConfirmCount = 0
	hp.prevProbeDelivBps = 0
	hp.peakDelivWireBps = 0
	hp.peakDelivAt = time.Time{}
	hp.maxDeliveredBps = 0
	hp.bwFilter.Reset(time.Time{}, 0)
	hp.rttTrend.Reset()
	hp.cruiseOverloadStreak = 0
	hp.burstPolicer.resetEpisode()
	if hp.burstPolicer.detected && !hp.burstPolicer.detectedAt.IsZero() && now.Sub(hp.burstPolicer.detectedAt) > 10*time.Minute {
		hp.burstPolicer.reset()
	}

	initFloor := mbpsToBps(startupInitMbps)
	if hp.ceilingTargetBps > 0 && hp.ceilingTargetBps < initFloor {
		initFloor = hp.ceilingTargetBps
	}
	resumeStart := hp.effectiveTargetBps * 0.85
	if prevConfirmedCap > 0 && resumeStart > prevConfirmedCap {
		resumeStart = prevConfirmedCap
	}
	if hp.burstLearnedBps > 0 && !hp.burstLearnedAt.IsZero() {
		if idleAge := now.Sub(hp.burstLearnedAt).Seconds(); idleAge >= 0 {
			decayed := hp.burstLearnedBps * math.Exp2(-idleAge/300.0)
			if prevConfirmedCap > 0 && decayed > prevConfirmedCap {
				decayed = prevConfirmedCap
			}
			if floorLearned := decayed * 0.85; floorLearned > resumeStart {
				resumeStart = floorLearned
			}
		}
	}
	maxResume := max(hp.ceilingTargetBps, hp.probeMaxBps)
	if maxResume > 0 && resumeStart > maxResume {
		resumeStart = maxResume
	}
	if resumeStart < initFloor {
		resumeStart = initFloor
	}
	if hp.explicitMax && hp.probeMaxBps > 0 && resumeStart > hp.probeMaxBps {
		resumeStart = hp.probeMaxBps
	}

	hp.bbrState = bbrStartup
	hp.idleResetStartup = true
	if hp.minSRTTMs > 0 && !hp.minSRTTAt.IsZero() && now.Sub(hp.minSRTTAt) >= 30*time.Second {
		hp.minSRTTAt = now.Add(-60 * time.Second)
	}
	hp.probeSubState = probeCruise
	hp.probeGain = 1.0
	hp.startupCapBps = resumeStart
	hp.effectiveTargetBps = resumeStart
	hp.startupBestDeliv = 0
	hp.startupFullRounds = 0
	hp.startupOverrunRounds = 0
	hp.resumeActive = false
	p.updateWireBpsLocked(hp)
	p.syncKCPBucketLocked(hp, false)
}

func (p *PacedPacketConn) decaySparseWindowLocked(hp *hostPacer, now time.Time) {
	hp.lossEWMA *= 0.5
	hp.retransEWMA *= 0.5
	hp.overloadStreak = 0
	hp.recoverStreak = 0
	hp.cleanLossStreak = 0
	hp.cleanBulkStreak = 0
	hp.cleanRetransStreak = 0
	hp.plateauStreak = 0
	hp.kneeStreak = 0
	hp.rttBloatStreak = 0
	hp.rttCleanStreak = 0
	hp.congested = false
	hp.drainUntil = time.Time{}
	hp.drainGain = 1.0
	hp.probingUp = false
	hp.clearFECProbeLocked()
	if !hp.fecPolicerCapUntil.IsZero() && !now.Before(hp.fecPolicerCapUntil) {
		hp.fecPolicerCapUntil = time.Time{}
		hp.fecPolicerCapPct = 0
		hp.policerCapActive = false
	}
	hp.lastProbeAt = time.Time{}
	hp.fecDownSince = time.Time{}
	hp.fecWarmupDone = false
	hp.cruiseOverloadStreak = 0

	if hp.ceilingTargetBps > 0 {
		if p.autoTune && hp.bbrStarted {
			if hp.explicitMax && hp.probeMaxBps > 0 && hp.effectiveTargetBps > hp.probeMaxBps {
				hp.effectiveTargetBps = hp.probeMaxBps
				p.syncKCPBucketLocked(hp, true)
			}
			p.updateWireBpsLocked(hp)
		} else {
			if p.autoTune && hp.hasCleanBaseline && hp.maxDeliveredBps > hp.ceilingTargetBps {
				learned := hp.maxDeliveredBps * 0.94
				if len(hp.sessions) > 0 {
					learned *= p.frameOverheadFactor(hp.hostKey) * p.fecFactorForHost(hp, int(hp.activeFECPct.Load()))
				}
				learned = max(learned, hp.ceilingTargetBps)
				if hp.probeMaxBps > 0 && learned > hp.probeMaxBps {
					learned = hp.probeMaxBps
				}
				if hp.knownWireCapBps > 0 && learned > hp.knownWireCapBps {
					learned = hp.knownWireCapBps
				}
				if hp.effectiveTargetBps != learned {
					hp.effectiveTargetBps = learned
					p.syncKCPBucketLocked(hp, false)
				}
			} else if hp.effectiveTargetBps < hp.ceilingTargetBps && (hp.knownWireCapBps == 0 || hp.effectiveTargetBps < hp.knownWireCapBps) {
				nextEff := hp.ceilingTargetBps
				if hp.knownWireCapBps > 0 && nextEff > hp.knownWireCapBps {
					nextEff = hp.knownWireCapBps
				}
				if hp.explicitMax && hp.probeMaxBps > 0 && nextEff > hp.probeMaxBps {
					nextEff = hp.probeMaxBps
				}
				hp.effectiveTargetBps = nextEff
				p.syncKCPBucketLocked(hp, false)
			}
			if hp.explicitMax && hp.probeMaxBps > 0 && hp.effectiveTargetBps > hp.probeMaxBps {
				hp.effectiveTargetBps = hp.probeMaxBps
				p.syncKCPBucketLocked(hp, true)
			}
			p.updateWireBpsLocked(hp)
		}
	}
	hp.winAckedSegs.Store(0)
	hp.winNew = 0
	hp.winRetrans = 0
	hp.winWireBytes = 0
	hp.winStart = now
}

type txWindowSnap struct {
	winNew         uint64
	winRetrans     uint64
	winWireBytes   uint64
	winStartFECPct int
	elapsedWin     time.Duration
}

func (p *PacedPacketConn) checkPacingWindowLocked(hp *hostPacer, now time.Time) (bool, txWindowSnap) {
	total := hp.winNew + hp.winRetrans
	elapsedWin := now.Sub(hp.winStart)
	winDur := 250 * time.Millisecond
	if p.autoTune && hp.bbrStarted && hp.bbrState == bbrStartup {
		winDur = 120 * time.Millisecond
		if hp.lastSRTTMs > 0 {
			winDur = clampDuration(time.Duration(hp.lastSRTTMs)*time.Millisecond, 80*time.Millisecond, 180*time.Millisecond)
		}
	}
	bootstrapReady := p.autoTune && !p.fixedInterval && !hp.intBootstrapped && elapsedWin >= 120*time.Millisecond && total >= 32
	if (elapsedWin >= winDur && total >= 16) || bootstrapReady {
		if bootstrapReady {
			hp.intBootstrapped = true
		}
		snap := txWindowSnap{
			winNew:         hp.winNew,
			winRetrans:     hp.winRetrans,
			winWireBytes:   hp.winWireBytes,
			winStartFECPct: hp.winStartFECPct,
			elapsedWin:     elapsedWin,
		}
		hp.winNew = 0
		hp.winRetrans = 0
		hp.winWireBytes = 0
		hp.winStart = now
		hp.winStartFECPct = int(hp.activeFECPct.Load())
		return true, snap
	}
	if elapsedWin >= time.Second {
		p.decaySparseWindowLocked(hp, now)
	}
	return false, txWindowSnap{elapsedWin: elapsedWin}
}

func (p *PacedPacketConn) trySparseBoostLocked(hp *hostPacer, now time.Time, wireBytes, pacedPkts int) bool {
	if hp.congested || hp.wireBps < mbpsToBps(sparseBoostMinWireMbps) {
		return false
	}
	if hp.lastSparseRefill.IsZero() {
		hp.sparseTokens = sparseBoostBurstBytes
		hp.lastSparseRefill = now
	} else if dt := now.Sub(hp.lastSparseRefill).Seconds(); dt > 0 {
		rate := min(hp.wireBps*0.05, sparseBoostMaxRateBps)
		hp.sparseTokens = min(hp.sparseTokens+dt*rate, sparseBoostBurstBytes)
		hp.lastSparseRefill = now
	}
	need := float64(wireBytes)
	if hp.sparseTokens < need {
		return false
	}
	hp.sparseTokens -= need
	p.sparseBoostedPkts.Add(uint64(pacedPkts))
	return true
}

func (p *PacedPacketConn) computeTokenBucketWaitLocked(hp *hostPacer, now time.Time, wireBytes, totalBytes, pacedPkts, pushCount int) time.Duration {
	dt := now.Sub(hp.lastRefill).Seconds()
	maxBurst := p.hostBurstForLocked(hp, hp.wireBps)
	if dt > 0 {
		hp.tokens = min(hp.tokens+dt*hp.wireBps, maxBurst)
		hp.lastRefill = now
	}
	need := float64(wireBytes)
	hp.tokens -= need
	var waitDur time.Duration
	if hp.tokens < 0 {
		qCap := 24.0 * 1024.0
		if !hp.congested {
			qCap = 96.0 * 1024.0
		}
		quantum := clampFloat64(hp.wireBps*0.0015, p.segPayloadB*8, qCap)
		if halfBurst := maxBurst * 0.5; halfBurst > 0 && quantum > halfBurst {
			quantum = halfBurst
		}
		if quantum < need && need <= maxBurst {
			quantum = need
		}
		debt := -hp.tokens
		if debt >= quantum {
			// Q1 Sparse Flow Boost: tiny interactive PUSH bursts bypass bulk token-debt
			// sleep while still debiting hp.tokens and obeying a bounded sparse credit.
			sparseEligible := pacedPkts > 0 && pacedPkts <= 2 && pushCount == pacedPkts &&
				totalBytes <= sparseBoostMaxPktBytes*pacedPkts
			if !sparseEligible || !p.trySparseBoostLocked(hp, now, wireBytes, pacedPkts) {
				waitDur = time.Duration((debt / hp.wireBps) * float64(time.Second))
				if waitDur > 50*time.Millisecond {
					waitDur = 50 * time.Millisecond
					hp.tokens = -hp.wireBps * 0.050
				}
			}
		}
	}
	hp.congestedAtomic.Store(hp.congested)
	return waitDur
}

func (hp *hostPacer) snapshotSessionsLocked(now time.Time, sessBuf *[16]*kcp.UDPSession, activeMask *[16]bool) int {
	nSess := 0
	for s := range hp.sessions {
		sessBuf[nSess] = s
		if t := hp.sessLastActive[s]; !t.IsZero() && now.Sub(t) <= 2*time.Second {
			activeMask[nSess] = true
		}
		nSess++
		if nSess == len(sessBuf) {
			break
		}
	}
	return nSess
}

func (hp *hostPacer) applySampledSRTTLocked(now time.Time, sessBuf []*kcp.UDPSession, teleBuf []kcp.SessionTelemetry, avgSRTT, maxRTTVar int32, seedOnly bool) {
	for i, s := range sessBuf {
		if peer := hp.sessPeer[s]; peer != nil {
			cur := teleBuf[i]
			if cur.SRTTMs > 0 {
				peer.srttMsAtomic.Store(cur.SRTTMs)
			}
			if cur.RTTVarMs > 0 {
				peer.rttVarMsAtomic.Store(cur.RTTVarMs)
			}
			peer.stalledAtomic.Store(cur.DeadLink || (cur.InFlight > 0 && cur.MaxXmit >= 5))
		}
	}
	if avgSRTT > 0 {
		hp.srttSeeded.Store(true)
		if seedOnly && hp.minSRTTMs == 0 {
			hp.minSRTTMs = avgSRTT
			hp.minSRTTMsAtomic.Store(hp.minSRTTMs)
			hp.lastSRTTMs = avgSRTT
			hp.lastRTTVarMs = maxRTTVar
			hp.minSRTTAt = now
		}
	}
}

type kcpTuneSnapshot struct {
	wireBps     float64
	lossEWMA    float64
	minSRTT     int32
	appliedWnd  int
	appliedInt  int
	hasWireCap  bool
	inStartup   bool
	blackholeMT int
	pathRTTMs   int32
	pathRTTSess *kcp.UDPSession
}

func (hp *hostPacer) captureKCPTuneSnapshotLocked() kcpTuneSnapshot {
	inStartup := hp.bbrStarted && hp.bbrState == bbrStartup
	hasWireCap := !inStartup && (hp.knownWireCapBps > 0 || hp.congested)
	curWire := hp.wireBps
	if inStartup && hp.startupCapBps > curWire {
		curWire = hp.startupCapBps
	}
	if hasWireCap {
		if capRef := max(hp.knownWireCapBps, hp.effectiveTargetBps); capRef > 0 {
			curWire = capRef
		}
	}
	return kcpTuneSnapshot{
		wireBps:    curWire,
		lossEWMA:   hp.lossEWMA,
		minSRTT:    hp.minSRTTMs,
		appliedWnd: hp.appliedWnd,
		appliedInt: hp.appliedInterval,
		hasWireCap: hasWireCap,
		inStartup:  inStartup,
	}
}

func (p *PacedPacketConn) dispatchPostPacingActions(
	hp *hostPacer,
	hk string,
	fecChg fecChange,
	tuneChg autoTuneChange,
	winClosed bool,
	w *windowState,
	sessBuf []*kcp.UDPSession,
	ts kcpTuneSnapshot,
) {
	p.logFECTransition(hk, fecChg.oldPct, fecChg.newPct, fecChg.reason, fecChg.loss)
	p.logAutoTune(hk, tuneChg)
	if ts.blackholeMT > 0 && len(sessBuf) > 0 {
		for _, s := range sessBuf {
			s.SetMtu(ts.blackholeMT)
		}
		if fnPtr := p.logf.Load(); fnPtr != nil && *fnPtr != nil {
			(*fnPtr)("[mtu-blackhole] host=%s clamped KCP MTU to %d", hk, ts.blackholeMT)
		}
	}
	if ts.pathRTTMs > 0 && ts.pathRTTMs <= 10000 && ts.pathRTTSess != nil {
		pkt := encodePathRTTOOB(uint16(ts.pathRTTMs))
		_ = ts.pathRTTSess.SendOOB(pkt[:])
	}
	if winClosed && p.autoTune && len(sessBuf) > 0 && w.avgSRTT > 0 {
		tuneSRTT := w.netSRTT
		if tuneSRTT <= 0 {
			tuneSRTT = w.avgSRTT
		}
		p.applyKCPWindowAndInterval(hp, sessBuf, tuneSRTT, w.maxRTTVar, ts.wireBps, w.curTxBps, ts.lossEWMA, ts.minSRTT, ts.appliedWnd, ts.appliedInt, ts.hasWireCap, ts.inStartup)
	}
}

func (p *PacedPacketConn) paceWaitBatch(ps *peerSession, now time.Time, totalBytes, pacedPkts, pushCount, newCount, retransCount int) time.Duration {
	nowNs := now.UnixNano()
	recordPeerTxBytes(ps, nowNs, totalBytes)

	hp := ps.host
	hp.lastActiveNs.Store(nowNs)

	var (
		fecChg     fecChange
		tuneChg    autoTuneChange
		sessBuf    [16]*kcp.UDPSession
		teleBuf    [16]kcp.SessionTelemetry
		activeMask [16]bool
		nSess      int
		winClosed  bool
		snap       txWindowSnap
		avgSRTT    int32
		maxRTTVar  int32
		w          windowState
		tuneSnap   kcpTuneSnapshot
	)
	isPush := pushCount > 0

	hp.mu.Lock()
	wireBytes := totalBytes + pacedPkts*wireOverheadForHost(hp.hostKey)
	if isPush {
		var idleGap time.Duration
		if !hp.lastFlowAt.IsZero() {
			idleGap = now.Sub(hp.lastFlowAt)
		}
		fecChg = p.resetIdleFECLocked(hp, now)
		p.maybeResetIdleBBRLocked(hp, now, idleGap)
	}
	hp.winNew += uint64(max(newCount, 0))
	hp.winRetrans += uint64(max(retransCount, 0))
	hp.winWireBytes += uint64(max(wireBytes, 0))

	needSRTTSeed := isPush && !hp.srttSeeded.Load() && len(hp.sessions) > 0
	if isPush {
		winClosed, snap = p.checkPacingWindowLocked(hp, now)
	}
	if winClosed || needSRTTSeed {
		nSess = hp.snapshotSessionsLocked(now, &sessBuf, &activeMask)
	}
	if winClosed || (needSRTTSeed && nSess > 0) {
		hp.mu.Unlock()
		avgSRTT, maxRTTVar = sampleSessionsTelemetry(sessBuf[:nSess], activeMask[:nSess], teleBuf[:nSess])
		hp.mu.Lock()
		hp.applySampledSRTTLocked(now, sessBuf[:nSess], teleBuf[:nSess], avgSRTT, maxRTTVar, needSRTTSeed && !winClosed)
	}
	if winClosed {
		w = windowState{
			now:              now,
			nowNs:            nowNs,
			snap:             snap,
			total:            snap.winNew + snap.winRetrans,
			elapsedSec:       snap.elapsedWin.Seconds(),
			hasSessTelemetry: nSess > 0,
			avgSRTT:          avgSRTT,
			maxRTTVar:        maxRTTVar,
		}
		blackholeMT, pathRTTMs, pathRTTSess := p.processClosedWindowLocked(hp, &w, sessBuf[:nSess], teleBuf[:nSess], &fecChg, &tuneChg)
		if p.autoTune {
			tuneSnap = hp.captureKCPTuneSnapshotLocked()
		}
		tuneSnap.blackholeMT = blackholeMT
		tuneSnap.pathRTTMs = pathRTTMs
		tuneSnap.pathRTTSess = pathRTTSess
	}

	var waitDur time.Duration
	hasWirePacing := hp.wireBps > 0
	if hasWirePacing {
		waitDur = p.computeTokenBucketWaitLocked(hp, now, wireBytes, totalBytes, pacedPkts, pushCount)
	}
	hk := hp.hostKey
	hp.mu.Unlock()

	p.dispatchPostPacingActions(hp, hk, fecChg, tuneChg, winClosed, &w, sessBuf[:nSess], tuneSnap)
	if !hasWirePacing {
		return 0
	}
	return waitDur
}
