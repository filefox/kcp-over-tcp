package tunnel

import (
	"net"
	"time"

	kcp "github.com/xtaci/kcp-go/v5"
)

const (
	extTargetFECConfidence           = 0.95
	streamFECCleanXORGuardPct        = 4
	extCleanBaseZeroPkts      uint64 = 600
)

type fecChange struct {
	oldPct int
	newPct int
	reason string
	loss   float64
}

func (p *PacedPacketConn) logFECTransition(host string, oldPct, newPct int, reason string, loss float64) {
	fnPtr := p.logf.Load()
	if fnPtr == nil || *fnPtr == nil || oldPct == newPct {
		return
	}
	if reason == "stable" && newPct != p.maxFECPct-1 && newPct%5 != 0 {
		return
	}
	(*fnPtr)("[auto-fec] host=%s fec=%d%%->%d%% (%s, loss=%.1f%%)", host, oldPct, newPct, reason, loss*100)
}

func (p *PacedPacketConn) maxFECPctForHost(hp *hostPacer) int {
	if !p.fecEnabled {
		return 0
	}
	if p.autoFEC && hp != nil {
		if hp.extFEC.Load() && extMaxFECPct > p.maxFECPct {
			return extMaxFECPct
		}
		if hp.dynamicFEC.Load() && dynamicMaxFECPct > p.maxFECPct {
			return dynamicMaxFECPct
		}
	}
	return p.maxFECPct
}

func (p *PacedPacketConn) maxFECPctForCaps(caps uint8) int {
	if !p.fecEnabled {
		return 0
	}
	if p.autoFEC {
		if caps&(sessCapExt|sessCapStream) != 0 && extMaxFECPct > p.maxFECPct {
			return extMaxFECPct
		}
		if caps&sessCapDynamic != 0 && dynamicMaxFECPct > p.maxFECPct {
			return dynamicMaxFECPct
		}
	}
	return p.maxFECPct
}

func (p *PacedPacketConn) tierForFECPct(pct int, dynamic bool) (tier uint8, ds, ps int) {
	if !dynamic || pct <= p.maxFECPct {
		return 0, p.dataShards, p.parityShards
	}
	if pct <= 40 {
		return 1, 20, 8
	}
	return 2, 20, 12
}

func (p *PacedPacketConn) tierForSessionFECPct(caps uint8, pct int) (tier uint8, ds, ps int) {
	if caps&sessCapExt != 0 {
		switch {
		case pct <= 0:
			return 0, p.dataShards, p.parityShards
		case pct <= 25:
			return 4, 40, 10
		case pct <= 45:
			return 5, 40, 18
		case pct <= 70:
			return 6, 40, 28
		default:
			return 7, 40, 38
		}
	}
	if caps&sessCapDynamic != 0 {
		if pct > dynamicMaxFECPct {
			pct = dynamicMaxFECPct
		}
		return p.tierForFECPct(pct, true)
	}
	return 0, p.dataShards, p.parityShards
}

func (p *PacedPacketConn) tailLossPermilleLocked(hp *hostPacer) uint32 {
	if hp == nil {
		return 0
	}
	pct := int(hp.activeFECPct.Load())
	if pct <= 0 && !hp.peerRawLossValid && !hp.rxLossHasSample.Load() {
		return 0
	}
	if hp.peerRawLossValid && hp.peerRawLoss < 0.005 && pct == 0 {
		return 0
	}
	pLoss := 0.0
	hasRecentPeer := !hp.recentPeerRawAt.IsZero() && time.Since(hp.recentPeerRawAt) <= 5*time.Minute && hp.recentPeerRawLoss > 0
	switch {
	case hp.peerRawLossValid:
		pLoss = hp.peerRawLoss
	case hasRecentPeer:
		pLoss = hp.recentPeerRawLoss
		if hp.rxLossHasSample.Load() && hp.rxRawLossEWMA > pLoss {
			pLoss = hp.rxRawLossEWMA
		}
	case hp.rxLossHasSample.Load():
		pLoss = hp.rxRawLossEWMA
	case hp.lossEWMA > 0:
		pLoss = hp.lossEWMA
	case pct > 0:
		pLoss = 0.15
	}
	if pct > 0 && !hp.peerRawLossValid {
		if implied := float64(pct) / (100.0 + float64(pct)) * 0.70; implied > pLoss {
			pLoss = implied
		}
	}
	if hp.rxLossHasSample.Load() && (!hp.peerRawLossValid || hp.peerRawLoss >= 0.005) {
		if burstAware := 0.55*pLoss + 0.45*hp.rxLossTracker.ConditionalBurstLoss(); burstAware > pLoss {
			pLoss = burstAware
		}
	}
	switch {
	case hp.peerBurstLevel == 1:
		pLoss *= 1.25
	case hp.peerBurstLevel >= 2:
		pLoss *= 1.45
	}
	pLoss = clampFloat64(pLoss, 0, 0.75)
	return uint32(pLoss*1000.0 + 0.5)
}

func (p *PacedPacketConn) fecShardsForTier(tier uint8) (ds, ps int) {
	if tier > 0 {
		if d, pr, ok := kcp.DynamicFECTierShards(tier); ok {
			return d, pr
		}
	}
	return p.dataShards, p.parityShards
}

func (p *PacedPacketConn) fecFactorForHost(hp *hostPacer, fecPct int) float64 {
	if !p.fecEnabled || p.dataShards <= 0 || fecPct <= 0 {
		return 1.0
	}
	maxPct := p.maxFECPctForHost(hp)
	if fecPct > maxPct {
		fecPct = maxPct
	}
	return 1.0 + float64(fecPct)/100.0
}

func (p *PacedPacketConn) parityShardsForPct(fecPct int) int {
	if !p.fecEnabled || p.dataShards <= 0 || fecPct <= 0 {
		return 0
	}
	_, ds, ps := p.tierForFECPct(fecPct, fecPct > p.maxFECPct)
	if fecPct > dynamicMaxFECPct {
		ds, ps = 40, 38
	}
	if ds <= 0 || ps <= 0 {
		return 0
	}
	return clampInt((fecPct*ds+50)/100, 0, ps)
}

// shouldEmitParity determines whether parity shard parityIdx in FEC block groupIdx
// should be emitted at the current fractional FEC overhead percentage fecPct.
func (p *PacedPacketConn) shouldEmitParity(groupIdx uint32, parityIdx int, fecPct int) bool {
	return p.shouldEmitParityShards(groupIdx, parityIdx, fecPct, p.dataShards, p.parityShards)
}

func (p *PacedPacketConn) shouldEmitParityShards(groupIdx uint32, parityIdx int, fecPct int, ds, ps int) bool {
	if !p.fecEnabled || ds <= 0 || ps <= 0 || fecPct <= 0 {
		return false
	}
	shardsX100 := fecPct * ds
	if shardsX100 >= ps*100 {
		return parityIdx < ps
	}
	whole := shardsX100 / 100
	if parityIdx < whole {
		return true
	}
	if parityIdx > whole {
		return false
	}
	frac := uint64(shardsX100 % 100)
	if frac == 0 {
		return false
	}
	g := uint64(groupIdx)
	return ((g+1)*frac)/100 > (g*frac)/100
}

func (p *PacedPacketConn) desiredFECPctForMax(loss float64, maxPct int) int {
	if !p.fecEnabled || maxPct <= 0 {
		return 0
	}
	if maxPct <= 30 {
		switch {
		case loss < 0.01:
			return 0
		case loss < 0.05:
			return clampInt((maxPct+2)/3, 0, maxPct)
		case loss < 0.14:
			return clampInt((maxPct*2+2)/3, 0, maxPct)
		default:
			return maxPct
		}
	}
	switch {
	case loss < 0.01:
		return 0
	case loss < 0.05:
		return 10
	case loss < 0.11:
		return 20
	case loss < 0.16:
		return 30
	case loss < 0.23:
		return clampInt(40, 0, maxPct)
	case loss < 0.30:
		return clampInt(50, 0, maxPct)
	default:
		return maxPct
	}
}

func policerFECCapPctLocked(hp *hostPacer) int {
	capPct := 25
	if hp.randomLossProven && hp.randomLossEst >= 0.08 && hp.randomLossEst < 0.80 {
		randFloor := clampInt(int(hp.randomLossEst*100.0/(1.0-hp.randomLossEst))+10, 0, 60)
		if randFloor > capPct {
			capPct = randFloor
		}
	}
	cur := int(hp.activeFECPct.Load())
	if cur < capPct {
		return cur
	}
	return capPct
}

// armFECProbeLocked snapshots pre-escalation delivery, wire rate, and loss whenever
// auto_fec scales UP under active pacing so verifyFECProbeLocked can distinguish
// true random loss from a bufferless hard policer.
func (p *PacedPacketConn) armFECProbeLocked(hp *hostPacer, now time.Time, prevPct int, preWireBps, sampleLoss, deliveredBps float64) {
	if !hp.burstLearnedAt.IsZero() && now.Sub(hp.burstLearnedAt) <= 5*time.Minute && hp.burstLearnedBps >= preWireBps*0.90 {
		return
	}
	if prevPct >= 40 && hp.peerRawLossValid && !hp.peerRawLastAt.IsZero() && now.Sub(hp.peerRawLastAt) <= 5*time.Second && hp.peerRawLoss >= 0.30 {
		return
	}
	if hp.ceilingTargetBps <= 0 || preWireBps <= 0 {
		return
	}
	baseDeliv := deliveredBps
	if hp.deliveryEWMA > baseDeliv {
		baseDeliv = hp.deliveryEWMA
	}
	if baseDeliv <= 0 {
		return
	}
	baseLoss := hp.lossEWMA
	if sampleLoss > baseLoss {
		baseLoss = sampleLoss
	}
	hp.fecProbeActive = true
	hp.fecProbePrevPct = prevPct
	hp.fecProbeBaseDeliv = baseDeliv
	hp.fecProbeBaseWire = preWireBps
	hp.fecProbeBaseLoss = baseLoss
	hp.fecProbeAt = now
	hp.fecProbeWindows = 0
	hp.fecProbeBadWindows = 0
}

func (hp *hostPacer) clearFECProbeLocked() {
	hp.fecProbeActive = false
	hp.fecProbeWindows = 0
	hp.fecProbeBadWindows = 0
}

func (hp *hostPacer) isFECProbePassingLocked(sampleLoss, deliveredBps float64) bool {
	return deliveredBps >= hp.fecProbeBaseDeliv*1.06 ||
		(sampleLoss < 0.04 && deliveredBps >= hp.fecProbeBaseDeliv*0.90) ||
		(hp.fecProbeBaseLoss > 0 && sampleLoss <= hp.fecProbeBaseLoss*0.72 && sampleLoss < 0.20 && deliveredBps >= hp.fecProbeBaseDeliv*0.95) ||
		(hp.bbrStarted && hp.fecProbeBaseLoss >= 0.20 && sampleLoss <= hp.fecProbeBaseLoss*0.78 && deliveredBps >= hp.fecProbeBaseDeliv*0.75)
}

func (hp *hostPacer) isFECProbeOverdrivenPolicerLocked(now time.Time, sampleLoss, deliveredBps, curTxBps float64) bool {
	delivStalled := deliveredBps <= hp.fecProbeBaseDeliv*1.02 &&
		(hp.deliveryEWMA <= 0 || hp.deliveryEWMA <= hp.fecProbeBaseDeliv*1.04)
	lossUnimproved := (sampleLoss >= 0.08 && sampleLoss >= hp.fecProbeBaseLoss*0.88) ||
		(!hp.bbrStarted && sampleLoss >= 0.25 && deliveredBps <= hp.fecProbeBaseDeliv*0.98)
	if hp.knownWireCapBps > 0 && hp.wireBps <= hp.knownWireCapBps*1.01 {
		delivStalled = deliveredBps < hp.fecProbeBaseDeliv*0.85
		lossUnimproved = sampleLoss >= hp.fecProbeBaseLoss*0.92
	}
	wireOverdriven := hp.wireBps > deliveredBps*1.35 &&
		curTxBps > deliveredBps*1.10 &&
		(hp.wireBps >= hp.fecProbeBaseWire*1.03 || deliveredBps < hp.fecProbeBaseDeliv*0.95)

	provenHighRandom := hp.bbrStarted && hp.randomLossProven && hp.fate.HasDown(now) &&
		hp.randomLossEst >= 0.15 && sampleLoss <= hp.randomLossEst*1.15 &&
		deliveredBps >= hp.fecProbeBaseDeliv*0.75
	provenCapacity := !hp.burstLearnedAt.IsZero() && now.Sub(hp.burstLearnedAt) <= 5*time.Minute && hp.burstLearnedBps >= hp.wireBps*0.90
	extremeExtLoss := hp.fecProbePrevPct >= 40 && hp.peerRawLossValid && !hp.peerRawLastAt.IsZero() && now.Sub(hp.peerRawLastAt) <= 5*time.Second && hp.peerRawLoss >= 0.30 &&
		(hp.randomLossProven || hp.wireBps <= deliveredBps*2.5)

	return delivStalled && lossUnimproved && wireOverdriven && !provenHighRandom && !provenCapacity && !extremeExtLoss
}

func (p *PacedPacketConn) rollbackFECPolicerLocked(hp *hostPacer, now time.Time, sampleLoss, deliveredBps, floorBps float64, hasSessTelemetry bool) (fecChange, autoTuneChange) {
	var fecChg fecChange
	var tuneChg autoTuneChange

	curPct := int(hp.activeFECPct.Load())
	rollbackPct := clampInt(hp.fecProbePrevPct, 0, min(p.maxFECPct, 20))
	p.setActiveFECLocked(hp, rollbackPct)
	hp.clearFECProbeLocked()
	hp.fecUpStreak = 0
	hp.cleanBulkStreak = 0
	hp.fecFloorPct = 0
	hp.fecFloorUntil = time.Time{}
	hp.fecCleanPkts = 0
	hp.fecCleanBackoff = 0
	hp.fecExtDownBackoff = 0
	hp.fecLastExtDownAt = time.Time{}
	hp.fecLastCleanDropAt = time.Time{}
	hp.fecCleanZeroSince = time.Time{}
	hp.fecWarmupDone = true
	hp.fecDownSince = now
	hp.lastFECDownAt = now
	hp.fecPolicerCapPct = rollbackPct
	hp.fecPolicerCapUntil = now.Add(15 * time.Second)
	hp.policerCapActive = true
	hp.fecHoldUntil = now.Add(3 * time.Second)
	hp.cruiseUntil = now.Add(4 * time.Second)
	hp.probingUp = false
	hp.plateauStreak = 0
	hp.kneeStreak = 0

	estDeliv := max(hp.deliveryEWMA, hp.fecProbeBaseDeliv)
	if estDeliv <= 0 {
		estDeliv = deliveredBps
	}
	rollbackFecFac := p.fecFactorForHost(hp, rollbackPct)
	estWireCap := estDeliv * rollbackFecFac * 0.92
	if hasSessTelemetry {
		estWireCap *= p.frameOverheadFactor(hp.hostKey)
	}
	if hp.fecProbeBaseWire > 0 && estWireCap > hp.fecProbeBaseWire*0.85 {
		estWireCap = hp.fecProbeBaseWire * 0.85
	}
	if minWireCap := floorBps * rollbackFecFac; estWireCap < minWireCap {
		estWireCap = minWireCap
	}
	hp.knownWireCapBps = estWireCap
	hp.bwFilter.Reset(now, estWireCap)
	hp.peakDelivWireBps = estWireCap
	hp.peakDelivAt = now
	hp.probeCruiseDelivEWMA = estWireCap

	oldMbps := bpsToMbps(hp.effectiveTargetBps)
	newTarget := clampFloat64(estWireCap, floorBps, max(floorBps, hp.effectiveTargetBps*0.92))
	if newTarget < hp.effectiveTargetBps {
		hp.effectiveTargetBps = newTarget
	}
	if hp.maxDeliveredBps == 0 || estDeliv < hp.maxDeliveredBps {
		hp.maxDeliveredBps = estDeliv
	}
	if hp.lossEWMA > 0.01 {
		hp.lossEWMA = 0.01
	}
	if hp.tokens > 0 {
		hp.tokens = 0
	}
	p.updateWireBpsLocked(hp)
	p.syncKCPBucketLocked(hp, true)
	newMbps := bpsToMbps(hp.effectiveTargetBps)
	hp.lastLoggedTargetMbps = newMbps

	if curPct != rollbackPct {
		fecChg = fecChange{oldPct: curPct, newPct: rollbackPct, reason: "policer-rollback", loss: sampleLoss}
	}
	if newMbps < oldMbps-0.5 {
		tuneChg = autoTuneChange{
			oldMbps: oldMbps, newMbps: newMbps, reason: "policer-rollback",
			srttMs: hp.lastSRTTMs, delivMbps: bpsToMbps(deliveredBps), loss: sampleLoss,
		}
	}
	return fecChg, tuneChg
}

// verifyFECProbeLocked checks whether a recent FEC scale-up actually reduced
// residual KCP loss or lifted ACKed goodput, rolling back if a hard policer is detected.
func (p *PacedPacketConn) verifyFECProbeLocked(hp *hostPacer, now time.Time, sampleLoss, deliveredBps, curTxBps float64, isBulkWindow bool, floorBps float64, hasSessTelemetry bool) (fecChange, autoTuneChange) {
	if !hp.fecPolicerCapUntil.IsZero() && !now.Before(hp.fecPolicerCapUntil) {
		hp.fecPolicerCapUntil = time.Time{}
		hp.fecPolicerCapPct = 0
		hp.policerCapActive = false
	}
	if !hp.fecProbeActive {
		return fecChange{}, autoTuneChange{}
	}
	if now.Sub(hp.fecProbeAt) > 6*time.Second {
		hp.clearFECProbeLocked()
		return fecChange{}, autoTuneChange{}
	}
	settleDur := 250 * time.Millisecond
	if hp.lastSRTTMs > 0 {
		settleDur = clampDuration(time.Duration(hp.lastSRTTMs)*2*time.Millisecond, 250*time.Millisecond, 750*time.Millisecond)
	}
	if now.Sub(hp.fecProbeAt) < settleDur || !isBulkWindow || deliveredBps <= 0 {
		return fecChange{}, autoTuneChange{}
	}
	hp.fecProbeWindows++

	if hp.isFECProbePassingLocked(sampleLoss, deliveredBps) {
		hp.clearFECProbeLocked()
		return fecChange{}, autoTuneChange{}
	}
	if hp.isFECProbeOverdrivenPolicerLocked(now, sampleLoss, deliveredBps, curTxBps) {
		hp.fecProbeBadWindows++
		if hp.fecProbeBadWindows < 2 {
			return fecChange{}, autoTuneChange{}
		}
		return p.rollbackFECPolicerLocked(hp, now, sampleLoss, deliveredBps, floorBps, hasSessTelemetry)
	}

	hp.fecProbeBadWindows = 0
	if hp.fecProbeWindows >= 4 {
		hp.clearFECProbeLocked()
	}
	return fecChange{}, autoTuneChange{}
}

func (p *PacedPacketConn) extEffectiveBlockKLocked(hp *hostPacer) int {
	k := 40
	if hp.streamFEC.Load() {
		switch kcp.DetectStreamFECProfile() {
		case kcp.StreamFECProfileScalar:
			k = 24
		case kcp.StreamFECProfileLowCPU:
			k = 36
		default:
			k = 44
		}
	}
	switch {
	case hp.peerBurstLevel == 1:
		k = max((k*3)/4, 16)
	case hp.peerBurstLevel >= 2:
		k = max((k*2)/3, 14)
	}
	return k
}

func (p *PacedPacketConn) extDesiredFECPctLocked(hp *hostPacer, pPhys, sampleLoss float64, maxPct int) int {
	if pPhys < 0.005 || maxPct <= 0 {
		return 0
	}
	kEff := p.extEffectiveBlockKLocked(hp)
	maxP := clampInt((kEff*maxPct+99)/100, 1, kEff)
	nP := kcp.MinFECParityForConfidence(kEff, pPhys, extTargetFECConfidence, maxP)
	wantPct := (nP*100 + kEff - 1) / kEff
	if wantPct < 5 {
		wantPct = 5
	}
	if !hp.streamFEC.Load() && sampleLoss >= 0.08 && hp.lossEWMA >= 0.08 {
		wantPct += 5
	}
	if !hp.peerSteadyHasSample && wantPct > 60 {
		wantPct = 60
	}
	return min(wantPct, maxPct)
}

func (p *PacedPacketConn) stepExtCleanFECDownLocked(hp *hostPacer, now time.Time, cur int, pPhys, sampleLoss float64, allowExtDown bool) fecChange {
	hp.fecExtUpStreak = 0
	hp.fecCleanPkts += uint64(hp.winNew)
	if hp.fecCleanBackoff > 0 && hp.fecCleanPkts >= 12000 && (hp.fecExtUpAt.IsZero() || now.Sub(hp.fecExtUpAt) >= 120*time.Second) {
		hp.fecCleanBackoff--
		hp.fecCleanPkts = 0
	}
	if !allowExtDown || cur <= 0 {
		hp.fecExtDownStreak = 0
		return fecChange{}
	}
	backoff := min(hp.fecCleanBackoff, 4)
	upCooldown := (4 * time.Second) << backoff
	upCooled := hp.fecExtUpAt.IsZero() || now.Sub(hp.fecExtUpAt) >= upCooldown
	stepShift := min(backoff, 2)
	stepSpacing := (1500 * time.Millisecond) << stepShift
	if hp.fecExtUpAt.IsZero() && backoff == 0 {
		stepSpacing = 1000 * time.Millisecond
	}
	stepCooled := hp.fecDownSince.IsZero() || now.Sub(hp.fecDownSince) >= stepSpacing
	if !upCooled || !stepCooled {
		hp.fecExtDownStreak = 0
		return fecChange{}
	}
	hp.fecExtDownStreak++
	if hp.fecExtDownStreak < 2 {
		return fecChange{}
	}
	step := 10
	if cur > 40 || (hp.fecExtUpAt.IsZero() && backoff == 0) {
		step = 15
	}
	next := max(cur-step, 0)
	zeroPktsNeeded := extCleanBaseZeroPkts << backoff
	guardPct := 5
	if hp.streamFEC.Load() {
		guardPct = streamFECCleanXORGuardPct
	}
	trueZeroLoss := pPhys < 0.002 && sampleLoss < 0.002 && hp.lossEWMA < 0.002
	if cur > guardPct && next < guardPct {
		next = guardPct
	} else if cur <= guardPct {
		holdZero := !trueZeroLoss || hp.fecCleanPkts < zeroPktsNeeded
		if !holdZero && backoff > 0 && !hp.fecExtUpAt.IsZero() {
			zShift := min(backoff-1, 2)
			if now.Sub(hp.fecExtUpAt) < (12*time.Second)<<zShift {
				holdZero = true
			}
		}
		if holdZero {
			hp.fecExtDownStreak = 0
			return fecChange{}
		}
		next = 0
	}
	p.setActiveFECLocked(hp, next)
	hp.fecExtDownStreak = 0
	hp.fecDownSince = now
	hp.lastFECDownAt = now
	hp.fecExtDownBackoff = 0
	hp.fecLastExtDownAt = time.Time{}
	hp.fecWarmupDone = true
	if next <= guardPct {
		hp.fecLastCleanDropAt = now
	}
	if next == 0 {
		hp.fecColdFastConverge = false
		hp.fecCleanZeroSince = now
	}
	return fecChange{oldPct: cur, newPct: next, reason: "ext-clean", loss: pPhys}
}

func (p *PacedPacketConn) stepExtLossFECUpLocked(hp *hostPacer, now time.Time, cur, wantPct int, pPhys float64, isBulkWindow bool) fecChange {
	hp.fecExtDownStreak = 0
	if wantPct < cur+5 && cur >= 10 {
		hp.fecExtUpStreak = 0
		return fecChange{}
	}
	hp.fecExtUpStreak++
	urgentJump := wantPct >= cur+15 && (hp.randomLossProven || !isBulkWindow || (cur > 0 && hp.bbrState == bbrStartup && hp.peerSteadyHasSample))
	if !urgentJump && hp.fecExtUpStreak < 2 {
		return fecChange{}
	}
	p.setActiveFECLocked(hp, wantPct)
	hp.fecExtUpStreak = 0
	hp.fecExtUpAt = now
	hp.fecCleanPkts = 0
	hp.fecCleanZeroSince = time.Time{}
	if !hp.fecLastCleanDropAt.IsZero() && now.Sub(hp.fecLastCleanDropAt) <= 45*time.Second {
		if hp.fecCleanBackoff < 4 {
			hp.fecCleanBackoff++
		}
		hp.fecLastCleanDropAt = time.Time{}
	}
	if !hp.fecLastExtDownAt.IsZero() && now.Sub(hp.fecLastExtDownAt) <= 15*time.Second {
		if hp.fecExtDownBackoff < 3 {
			hp.fecExtDownBackoff++
		}
		hp.fecLastExtDownAt = time.Time{}
	}
	hp.fecColdFastConverge = false
	hp.fecDownSince = time.Time{}
	hp.fecWarmupDone = false
	return fecChange{oldPct: cur, newPct: wantPct, reason: "ext-loss", loss: pPhys}
}

func (p *PacedPacketConn) stepExtLossFECDownLocked(hp *hostPacer, now time.Time, cur, wantPct int, pPhys float64, allowExtDown, congestedGate bool) fecChange {
	hp.fecExtUpStreak = 0
	downBackoff := min(hp.fecExtDownBackoff, 3)
	upCooldown := (4 * time.Second) << downBackoff
	downCooldown := (2500 * time.Millisecond) << min(downBackoff, 2)
	needDownStreak := 3 + int(downBackoff)*2
	extUpCooled := hp.fecExtUpAt.IsZero() || now.Sub(hp.fecExtUpAt) >= upCooldown
	extDownCooled := hp.fecDownSince.IsZero() || now.Sub(hp.fecDownSince) >= downCooldown
	minDrop := 10
	// On steady non-flapping StreamFEC links, trim 6-9% overshoot (e.g. 30%->21% at 10%
	// loss or 59%->50% at 25% loss) after an 8s hold so parity tracks extTargetFECConfidence
	// closely without weakening burst protection.
	if cur-wantPct >= 6 && cur-wantPct < 10 &&
		hp.streamFEC.Load() && downBackoff == 0 &&
		hp.peerSteadyHasSample && hp.peerSteadySeen >= 256 &&
		(hp.fecExtUpAt.IsZero() || now.Sub(hp.fecExtUpAt) >= 8*time.Second) {
		minDrop = 6
		needDownStreak = 4
	}
	if congestedGate || wantPct > cur-minDrop || !allowExtDown || !extUpCooled || !extDownCooled {
		hp.fecExtDownStreak = 0
		return fecChange{}
	}
	hp.fecExtDownStreak++
	if hp.fecExtDownStreak < needDownStreak {
		return fecChange{}
	}
	maxStep := 15
	if cur <= 40 || downBackoff > 0 {
		maxStep = 10
	}
	nextPct := max(wantPct, cur-maxStep)
	p.setActiveFECLocked(hp, nextPct)
	hp.fecExtDownStreak = 0
	hp.fecDownSince = now
	hp.lastFECDownAt = now
	hp.fecLastExtDownAt = now
	hp.fecWarmupDone = true
	if hp.fecExtDownBackoff > 0 && !hp.fecExtUpAt.IsZero() && now.Sub(hp.fecExtUpAt) >= 45*time.Second {
		hp.fecExtDownBackoff--
	}
	return fecChange{oldPct: cur, newPct: nextPct, reason: "ext-down", loss: pPhys}
}

func (p *PacedPacketConn) updateExtAutoFECLocked(hp *hostPacer, now time.Time, cur, maxPct int, sampleLoss float64, allowScaleDown, srttInflated, isBulkWindow bool) fecChange {
	allowExtDown := allowScaleDown && isBulkWindow
	pPhys := hp.peerRawLoss
	if hp.peerSteadyHasSample {
		pPhys = hp.peerSteadyLoss
	}
	if hp.fate.HasDown(now) && hp.randomLossProven && pPhys > hp.randomLossEst+0.12 {
		pPhys = hp.randomLossEst
	}
	congestedGate := srttInflated || hp.congested
	allowUrgentUp := pPhys >= 0.12 && hp.bbrState != bbrDrain && !hp.probingUp
	if congestedGate && !allowUrgentUp {
		hp.fecExtUpStreak = 0
		hp.fecExtDownStreak = 0
		return fecChange{}
	}
	if cur == 0 && pPhys < 0.015 && sampleLoss < 0.01 {
		if hp.fecCleanZeroSince.IsZero() {
			hp.fecCleanZeroSince = now
		} else if hp.fecCleanBackoff > 0 && now.Sub(hp.fecCleanZeroSince) >= 120*time.Second {
			hp.fecCleanBackoff = 0
		}
		if (hp.fecExtDownBackoff > 0 || !hp.fecLastExtDownAt.IsZero()) && now.Sub(hp.fecCleanZeroSince) >= 30*time.Second {
			hp.fecExtDownBackoff = 0
			hp.fecLastExtDownAt = time.Time{}
		}
		hp.fecExtUpStreak = 0
		hp.fecExtDownStreak = 0
		return fecChange{}
	}
	if !congestedGate && pPhys < 0.008 && sampleLoss < 0.008 && hp.lossEWMA < 0.008 {
		return p.stepExtCleanFECDownLocked(hp, now, cur, pPhys, sampleLoss, allowExtDown)
	}
	wantPct := p.extDesiredFECPctLocked(hp, pPhys, sampleLoss, maxPct)
	if wantPct > cur {
		return p.stepExtLossFECUpLocked(hp, now, cur, wantPct, pPhys, isBulkWindow)
	}
	return p.stepExtLossFECDownLocked(hp, now, cur, wantPct, pPhys, allowExtDown, congestedGate)
}

func (p *PacedPacketConn) stepLegacyLossFECUpLocked(hp *hostPacer, now time.Time, cur, maxPct int, sampleLoss, upLoss float64, srttInflated, isBulkWindow, provenLossy bool) fecChange {
	if ((srttInflated || hp.congested) && !provenLossy) || hp.fecProbeActive {
		return fecChange{}
	}
	if p.autoTune && hp.hasCleanBaseline && (!isBulkWindow || hp.probingUp || (!hp.fecHoldUntil.IsZero() && now.Before(hp.fecHoldUntil))) {
		return fecChange{}
	}
	tierLoss := upLoss
	if cur >= p.maxFECPct {
		tierLoss = hp.lossEWMA
	}
	wantUp := p.desiredFECPctForMax(tierLoss, maxPct)
	if cur == p.maxFECPct && maxPct >= 40 && hp.knownWireCapBps == 0 && hp.lossEWMA >= 0.095 && wantUp < 40 {
		wantUp = 40
	}
	if cur < p.maxFECPct {
		if wantUp < cur+5 {
			wantUp = cur + 5
		}
		if wantUp > p.maxFECPct && hp.lossEWMA < 0.16 {
			wantUp = p.maxFECPct
		}
	} else if wantUp <= cur {
		hp.fecUpStreak = 0
		return fecChange{}
	}
	wantUp = min(wantUp, maxPct)
	hp.fecUpStreak++
	hp.cleanBulkStreak = 0
	hp.fecColdFastConverge = false
	hp.fecDownSince = time.Time{}
	hp.fecWarmupDone = false

	instantJump := cur < p.maxFECPct && sampleLoss >= 0.14 && (!p.autoTune || !hp.hasCleanBaseline)
	if !instantJump && hp.fecUpStreak < 2 {
		return fecChange{}
	}
	if instantJump {
		wantUp = p.maxFECPct
	}
	p.setActiveFECLocked(hp, wantUp)
	hp.fecUpStreak = 0
	hp.fecCleanPkts = 0
	hp.fecCleanZeroSince = time.Time{}
	if !hp.fecLastCleanDropAt.IsZero() && now.Sub(hp.fecLastCleanDropAt) <= 45*time.Second {
		if hp.fecCleanBackoff < 4 {
			hp.fecCleanBackoff++
		}
		hp.fecLastCleanDropAt = time.Time{}
	}
	floorLimit := 30
	if maxPct <= 30 {
		floorLimit = 20
	}
	floor := min(cur+10, min(floorLimit, maxPct))
	if floor > hp.fecFloorPct {
		hp.fecFloorPct = floor
	}
	hp.fecFloorUntil = now.Add(60 * time.Second)
	return fecChange{oldPct: cur, newPct: wantUp, reason: "loss", loss: tierLoss}
}

func (p *PacedPacketConn) stepLegacyStableFECDownLocked(hp *hostPacer, now time.Time, cur int, sampleLoss float64) fecChange {
	hp.fecUpStreak = 0
	if hp.fecDownSince.IsZero() {
		hp.fecDownSince = now
		return fecChange{}
	}
	warmup := p.fecDownWarmup
	stepDur := p.fecDownStep
	stepDelta := 1
	reason := "stable"
	if hp.fecColdFastConverge && p.fecDownWarmup == defaultFECDownWarmup && p.fecDownStep == defaultFECDownStep {
		warmup = 3 * time.Second
		stepDur = 1 * time.Second
		stepDelta = 5
		reason = "cold-converge"
	}
	if !hp.fecWarmupDone {
		if warmup > 0 && now.Sub(hp.fecDownSince) < warmup {
			return fecChange{}
		}
		hp.fecWarmupDone = true
		if warmup > 0 {
			hp.fecDownSince = now
			return fecChange{}
		}
	}
	if stepDur <= 0 {
		stepDur = defaultFECDownStep
	}
	if now.Sub(hp.fecDownSince) < stepDur {
		return fecChange{}
	}
	if reason == "cold-converge" && hp.streamFEC.Load() && cur <= streamFECCleanXORGuardPct {
		hp.fecColdFastConverge = false
		return fecChange{}
	}
	if reason == "stable" && hp.streamFEC.Load() {
		pPhysStable := sampleLoss
		if hp.peerRawLossValid && !hp.peerRawLastAt.IsZero() && now.Sub(hp.peerRawLastAt) <= 5*time.Second {
			pObs := hp.peerRawLoss
			if hp.peerSteadyHasSample {
				pObs = hp.peerSteadyLoss
			}
			if pObs > pPhysStable {
				pPhysStable = pObs
			}
		}
		stableTrueZero := pPhysStable < 0.002 && sampleLoss < 0.002 && hp.lossEWMA < 0.002
		if cur <= streamFECCleanXORGuardPct && !stableTrueZero {
			return fecChange{}
		}
	}
	next := max(cur-stepDelta, 0)
	if reason == "cold-converge" && hp.streamFEC.Load() && next < streamFECCleanXORGuardPct {
		next = streamFECCleanXORGuardPct
		hp.fecColdFastConverge = false
	} else if reason == "stable" && hp.streamFEC.Load() && cur > streamFECCleanXORGuardPct && next < streamFECCleanXORGuardPct {
		next = streamFECCleanXORGuardPct
	}
	p.setActiveFECLocked(hp, next)
	hp.fecDownSince = now
	hp.lastFECDownAt = now
	if next == 0 {
		hp.fecColdFastConverge = false
	}
	return fecChange{oldPct: cur, newPct: next, reason: reason, loss: hp.lossEWMA}
}

func (p *PacedPacketConn) updateAutoFECLocked(hp *hostPacer, now time.Time, sampleLoss float64, allowScaleDown, srttInflated, isBulkWindow bool) fecChange {
	if !p.autoFEC {
		return fecChange{}
	}
	cur := int(hp.activeFECPct.Load())
	maxPct := p.maxFECPctForHost(hp)
	if !hp.fecPolicerCapUntil.IsZero() && now.Before(hp.fecPolicerCapUntil) && maxPct > hp.fecPolicerCapPct {
		maxPct = hp.fecPolicerCapPct
	}
	if hp.fecProbeActive {
		hp.cleanBulkStreak = 0
		return fecChange{}
	}

	extInteractiveUp := !isBulkWindow && hp.winNew >= 4 && !srttInflated && !hp.congested
	if hp.extFEC.Load() && hp.peerRawLossValid && !hp.peerRawLastAt.IsZero() && now.Sub(hp.peerRawLastAt) <= 5*time.Second &&
		!hp.policerCapActive && ((isBulkWindow && hp.winNew >= 16) || extInteractiveUp) {
		return p.updateExtAutoFECLocked(hp, now, cur, maxPct, sampleLoss, allowScaleDown, srttInflated, isBulkWindow)
	}

	provenLossy := hp.randomLossProven && hp.randomLossEst >= 0.12 && hp.bbrState != bbrDrain && !hp.probingUp && !hp.policerCapActive && !hp.fecProbeActive
	if maxPct > p.maxFECPct && (((srttInflated || hp.overloadStreak > 0 || hp.kneeStreak > 0) && !provenLossy) || !isBulkWindow || hp.winNew < 32) {
		maxPct = p.maxFECPct
	}
	upLoss := max(hp.lossEWMA, sampleLoss)
	if upLoss >= 0.01 && cur < maxPct {
		return p.stepLegacyLossFECUpLocked(hp, now, cur, maxPct, sampleLoss, upLoss, srttInflated, isBulkWindow, provenLossy)
	}

	fastFloor := 0
	if !hp.fecFloorUntil.IsZero() && now.Before(hp.fecFloorUntil) {
		fastFloor = hp.fecFloorPct
	} else {
		hp.fecFloorPct = 0
	}

	peerPhysHigh := false
	if hp.peerRawLossValid && !hp.peerRawLastAt.IsZero() && now.Sub(hp.peerRawLastAt) <= 15*time.Second {
		pObs := hp.peerRawLoss
		if hp.peerSteadyHasSample {
			pObs = hp.peerSteadyLoss
		}
		peerPhysHigh = pObs >= 0.008
	}

	effFloor := fastFloor
	if hp.streamFEC.Load() && effFloor < streamFECCleanXORGuardPct {
		effFloor = streamFECCleanXORGuardPct
	}
	if p.autoTune && p.fecDownWarmup == defaultFECDownWarmup && p.fecDownStep == defaultFECDownStep &&
		allowScaleDown && !peerPhysHigh && hp.winNew >= 128 && sampleLoss < 0.003 && hp.lossEWMA < 0.003 && !srttInflated && cur > effFloor {
		hp.fecUpStreak = 0
		hp.cleanBulkStreak++
		if hp.cleanBulkStreak >= 2 {
			next := max(cur-10, effFloor)
			p.setActiveFECLocked(hp, next)
			hp.fecDownSince = now
			hp.lastFECDownAt = now
			hp.fecWarmupDone = true
			if next == 0 {
				hp.fecColdFastConverge = false
			}
			return fecChange{oldPct: cur, newPct: next, reason: "clean-fast", loss: hp.lossEWMA}
		}
		if hp.fecDownSince.IsZero() {
			hp.fecDownSince = now
		}
		return fecChange{}
	}
	hp.cleanBulkStreak = 0

	if allowScaleDown && !peerPhysHigh && sampleLoss < 0.01 && hp.lossEWMA < 0.01 && cur > 0 {
		return p.stepLegacyStableFECDownLocked(hp, now, cur, sampleLoss)
	}

	hp.fecUpStreak = 0
	hp.cleanBulkStreak = 0
	hp.fecDownSince = time.Time{}
	hp.fecWarmupDone = false
	return fecChange{}
}

// applySessionFECLocked applies active FEC parameters clamped strictly to sess's
// own negotiated capabilities so mixed-version clients sharing a NAT IP never receive
// unsupported wire markers.
func (p *PacedPacketConn) applySessionFECLocked(hp *hostPacer, sess *kcp.UDPSession, pct int, tailP uint32) {
	caps := hp.sessCaps[sess]
	sessPct := clampInt(pct, 0, p.maxFECPctForCaps(caps))
	hasDyn := caps&(sessCapDynamic|sessCapExt|sessCapStream) != 0
	hasTail := caps&sessCapTail != 0
	if caps&sessCapStream != 0 {
		sess.SetStreamFECEnabled(true)
		sess.SetStreamFECPct(sessPct)
		sess.SetFECBypassMarker(true)
		sess.SetFECTailFlush(hasTail)
		sess.SetFECTailLossPermille(tailP)
		sess.SetFECTailPolicerMode(hp.policerCapActive || hp.congested)
		if w := hp.rxReordWaitMs.Load(); w > 0 {
			sess.SetStreamFECHARQWaitMs(w)
		}
		return
	}
	tier, ds, _ := p.tierForSessionFECPct(caps, sessPct)
	sess.SetFECBypassMarker(hasDyn)
	sess.SetFECParitySkip(p.autoFEC && sessPct == 0)
	sess.SetDynamicFECTier(tier)
	sess.SetFECTailFlush(hasTail)
	sess.SetFECTailLossPermille(tailP)
	if ds > 0 && sessPct > 0 {
		sess.SetHARQSentParityHint((ds*sessPct + 99) / 100)
	} else {
		sess.SetHARQSentParityHint(0)
	}
}

func (p *PacedPacketConn) syncHostCapFlagsLocked(hp *hostPacer) {
	var union uint8
	for s := range hp.sessions {
		union |= hp.sessCaps[s]
	}
	hp.dynamicFEC.Store(union&(sessCapDynamic|sessCapExt|sessCapStream) != 0)
	hp.extFEC.Store(union&(sessCapExt|sessCapStream) != 0)
	hp.streamFEC.Store(union&sessCapStream != 0)
	hp.tailFEC.Store(union&sessCapTail != 0)
	maxPct := p.maxFECPctForHost(hp)
	if curPct := int(hp.activeFECPct.Load()); curPct > maxPct {
		p.setActiveFECLocked(hp, maxPct)
	}
}

func (p *PacedPacketConn) setActiveFECLocked(hp *hostPacer, pct int) {
	pct = clampInt(pct, 0, p.maxFECPctForHost(hp))
	hp.activeFECPct.Store(int32(pct))
	tailP := p.tailLossPermilleLocked(hp)
	gsoAllow := pct <= 4 && !hp.congested && !hp.policerCapActive
	if gsoAllow && hp.peerRawLossValid {
		pPhys := hp.peerRawLoss
		if hp.peerSteadyHasSample {
			pPhys = hp.peerSteadyLoss
		}
		if pPhys >= 0.005 {
			gsoAllow = false
		}
	}
	gsoCtrl, hasGSO := p.PacketConn.(interface{ SetPeerGSOAllowed(net.Addr, bool) })
	for sess := range hp.sessions {
		p.applySessionFECLocked(hp, sess, pct, tailP)
		if hasGSO {
			if addr := sess.RemoteAddr(); addr != nil {
				gsoCtrl.SetPeerGSOAllowed(addr, gsoAllow)
			}
		}
	}
}

func (p *PacedPacketConn) resetIdleFECLocked(hp *hostPacer, now time.Time) fecChange {
	if !p.autoFEC || p.fecIdleReset <= 0 || hp.lastFlowAt.IsZero() || now.Sub(hp.lastFlowAt) < p.fecIdleReset {
		return fecChange{}
	}
	oldPct := int(hp.activeFECPct.Load())
	if oldPct < p.maxFECPct {
		p.setActiveFECLocked(hp, p.maxFECPct)
	}
	hp.fecUpStreak = 0
	hp.fecExtUpStreak = 0
	hp.fecExtDownStreak = 0
	hp.fecExtUpAt = time.Time{}
	hp.cleanBulkStreak = 0
	hp.cleanRetransStreak = 0
	hp.clearFECProbeLocked()
	hp.fecDownSince = time.Time{}
	hp.fecCleanPkts = 0
	hp.fecCleanBackoff = 0
	hp.fecExtDownBackoff = 0
	hp.fecLastExtDownAt = time.Time{}
	hp.fecLastCleanDropAt = time.Time{}
	hp.fecCleanZeroSince = time.Time{}
	hp.fecWarmupDone = false
	hp.peerRawLossValid = false
	hp.peerRawLastAt = time.Time{}
	hp.peerWinInit = false
	hp.peerSteadyInit = false
	hp.peerSteadyHasSample = false
	hp.peerSteadyLoss = 0
	hp.peerSteadySeen = 0
	hp.peerBurstLevel = 0
	hp.rxOWD.Reset()
	hp.peerOWDValid = false
	hp.peerFwdQueueMs = 0
	hp.peerFwdSlope = 0
	hp.peerOWDAt = time.Time{}
	hp.blackholeStreak = 0
	hp.lastFlowAt = time.Time{}
	hp.lastFlowNs.Store(0)
	hp.winNew = 0
	hp.winRetrans = 0
	hp.winStart = now
	if hp.ceilingTargetBps > 0 {
		p.updateWireBpsLocked(hp)
	}
	if oldPct < p.maxFECPct {
		return fecChange{oldPct: oldPct, newPct: p.maxFECPct, reason: "idle", loss: hp.lossEWMA}
	}
	return fecChange{}
}

// EnableSessionFECCaps records negotiated dynamic/extended/tail FEC capabilities
// strictly on sess, updates host summary flags, and configures sess.
func (p *PacedPacketConn) EnableSessionFECCaps(addr net.Addr, sess *kcp.UDPSession, dynamic, ext, tail bool) {
	if !p.fecEnabled || !p.autoFEC || addr == nil || sess == nil {
		return
	}
	var add uint8
	if dynamic {
		add |= sessCapDynamic
	}
	if ext {
		add |= sessCapDynamic | sessCapExt
	}
	if tail {
		add |= sessCapDynamic | sessCapTail
	}
	if add == 0 {
		return
	}
	now := time.Now()
	p.peersMu.Lock()
	hp := p.getHostLocked(addr, now)
	p.peersMu.Unlock()

	var (
		apply     bool
		hasDyn    bool
		hasTail   bool
		hasStream bool
		streamPct int
		skip      bool
		tier      uint8
		tailP     uint32
	)
	hp.mu.Lock()
	if _, ok := hp.sessions[sess]; ok {
		caps := hp.sessCaps[sess] | add
		hp.sessCaps[sess] = caps
		p.syncHostCapFlagsLocked(hp)
		pct := int(hp.activeFECPct.Load())
		if hp.extFEC.Load() && !hp.policerCapActive && !hp.congested &&
			!hp.recentPeerRawAt.IsZero() && now.Sub(hp.recentPeerRawAt) <= 5*time.Minute && hp.recentPeerRawLoss >= 0.12 {
			if want := p.extDesiredFECPctLocked(hp, hp.recentPeerRawLoss, hp.lossEWMA, p.maxFECPctForHost(hp)); want > pct {
				p.setActiveFECLocked(hp, want)
				hp.fecExtUpAt = now
				pct = int(hp.activeFECPct.Load())
			}
		}
		pct = min(pct, p.maxFECPctForCaps(caps))
		hasDyn = caps&(sessCapDynamic|sessCapExt|sessCapStream) != 0
		hasTail = caps&sessCapTail != 0
		hasStream = caps&sessCapStream != 0
		streamPct = pct
		skip = p.autoFEC && pct == 0
		tier, _, _ = p.tierForSessionFECPct(caps, pct)
		tailP = p.tailLossPermilleLocked(hp)
		apply = true
	}
	hp.mu.Unlock()
	if apply {
		sess.SetFECBypassMarker(hasDyn)
		if hasStream {
			sess.SetStreamFECPct(streamPct)
		}
		sess.SetFECParitySkip(skip)
		sess.SetDynamicFECTier(tier)
		sess.SetFECTailFlush(hasTail)
		sess.SetFECTailLossPermille(tailP)
	}
}

// EnableSessionStreamFEC enables or disables sliding-window StreamFEC strictly on sess.
func (p *PacedPacketConn) EnableSessionStreamFEC(addr net.Addr, sess *kcp.UDPSession, enable bool) {
	if !p.fecEnabled || !p.autoFEC || addr == nil || sess == nil {
		return
	}
	now := time.Now()
	p.peersMu.Lock()
	hp := p.getHostLocked(addr, now)
	p.peersMu.Unlock()

	hp.mu.Lock()
	defer hp.mu.Unlock()
	if _, ok := hp.sessions[sess]; !ok {
		return
	}
	if enable {
		hp.sessCaps[sess] |= sessCapStream | sessCapDynamic | sessCapExt
	} else {
		hp.sessCaps[sess] &^= sessCapStream
	}
	p.syncHostCapFlagsLocked(hp)
	p.applySessionFECLocked(hp, sess, int(hp.activeFECPct.Load()), p.tailLossPermilleLocked(hp))
}

// SessionMaxFECPct returns the upper FEC ceiling (%) negotiated specifically for sess.
func (p *PacedPacketConn) SessionMaxFECPct(addr net.Addr, sess *kcp.UDPSession) int {
	if !p.fecEnabled {
		return 0
	}
	if addr == nil {
		return p.maxFECPct
	}
	if sess == nil {
		return p.HostMaxFECPct(addr)
	}
	hp := p.findHost(addr)
	if hp == nil {
		return p.maxFECPct
	}
	hp.mu.Lock()
	caps := hp.sessCaps[sess]
	hp.mu.Unlock()
	return p.maxFECPctForCaps(caps)
}

func (p *PacedPacketConn) enableHostCapBits(addr net.Addr, bits uint8) {
	if !p.fecEnabled || !p.autoFEC || addr == nil || bits == 0 {
		return
	}
	now := time.Now()
	p.peersMu.Lock()
	hp := p.getHostLocked(addr, now)
	p.peersMu.Unlock()

	var sessBuf [16]*kcp.UDPSession
	var capsBuf [16]uint8
	nSess := 0
	hp.mu.Lock()
	if len(hp.sessions) == 0 {
		if bits&(sessCapDynamic|sessCapExt) != 0 {
			hp.dynamicFEC.Store(true)
		}
		if bits&sessCapExt != 0 {
			hp.extFEC.Store(true)
		}
		if bits&sessCapTail != 0 {
			hp.tailFEC.Store(true)
		}
		hp.mu.Unlock()
		return
	}
	for s := range hp.sessions {
		hp.sessCaps[s] |= bits
		if nSess < len(sessBuf) {
			sessBuf[nSess] = s
			capsBuf[nSess] = hp.sessCaps[s]
			nSess++
		}
	}
	p.syncHostCapFlagsLocked(hp)
	pct := int(hp.activeFECPct.Load())
	tailP := p.tailLossPermilleLocked(hp)
	hp.mu.Unlock()

	for i := 0; i < nSess; i++ {
		caps := capsBuf[i]
		sessPct := min(pct, p.maxFECPctForCaps(caps))
		tier, _, _ := p.tierForSessionFECPct(caps, sessPct)
		sessBuf[i].SetFECBypassMarker(caps&(sessCapDynamic|sessCapExt) != 0)
		sessBuf[i].SetFECParitySkip(p.autoFEC && sessPct == 0)
		sessBuf[i].SetDynamicFECTier(tier)
		sessBuf[i].SetFECTailFlush(caps&sessCapTail != 0)
		sessBuf[i].SetFECTailLossPermille(tailP)
	}
}

// EnableHostDynamicFEC unlocks multi-tier dynamic FEC (10/3 <-> 20/8 <-> 20/12) for addr.
func (p *PacedPacketConn) EnableHostDynamicFEC(addr net.Addr) {
	p.enableHostCapBits(addr, sessCapDynamic)
}

// EnableHostExtFEC unlocks extended K=40 dynamic FEC tiers (40/10..40/38 up to 95%) for addr.
func (p *PacedPacketConn) EnableHostExtFEC(addr net.Addr) {
	p.enableHostCapBits(addr, sessCapDynamic|sessCapExt)
}

// EnableHostTailFEC enables 2ms silent tail-closing shortened-RS parity emission for addr.
func (p *PacedPacketConn) EnableHostTailFEC(addr net.Addr) {
	p.enableHostCapBits(addr, sessCapDynamic|sessCapTail)
}

func (hp *hostPacer) resetStalePeerRawLossLocked() {
	hp.peerWinInit = false
	hp.peerSteadyInit = false
	hp.peerSteadyHasSample = false
	hp.peerSteadyLoss = 0
	hp.peerSteadySeen = 0
	hp.peerBurstLevel = 0
	hp.peerOWDValid = false
	hp.peerFwdQueueMs = 0
	hp.peerFwdSlope = 0
	hp.peerOWDAt = time.Time{}
	hp.fecCleanPkts = 0
	hp.fecExtUpStreak = 0
	hp.fecExtDownStreak = 0
}

func (p *PacedPacketConn) tryInteractiveOOBFECBoostLocked(hp *hostPacer, now time.Time, totalTxBps float64, rxExp uint32) fecChange {
	lowRateInteractive := hp.lastFlowNs.Load() == 0 || hp.wireBps <= 0 || totalTxBps < hp.wireBps*0.25
	if !p.autoFEC || !hp.extFEC.Load() || !lowRateInteractive || hp.policerCapActive || hp.fecProbeActive || hp.congested || hp.peerRawLoss < 0.12 || rxExp < 12 {
		return fecChange{}
	}
	curPct := int(hp.activeFECPct.Load())
	maxPct := p.maxFECPctForHost(hp)
	if !hp.fecPolicerCapUntil.IsZero() && now.Before(hp.fecPolicerCapUntil) && maxPct > hp.fecPolicerCapPct {
		maxPct = hp.fecPolicerCapPct
	}
	wantPct := p.extDesiredFECPctLocked(hp, hp.peerRawLoss, hp.lossEWMA, maxPct)
	if wantPct <= curPct || (wantPct < curPct+5 && curPct >= 10) {
		return fecChange{}
	}
	p.setActiveFECLocked(hp, wantPct)
	hp.fecExtUpAt = now
	hp.fecDownSince = time.Time{}
	hp.fecWarmupDone = false
	return fecChange{oldPct: curPct, newPct: wantPct, reason: "ext-oob", loss: hp.peerRawLoss}
}

func (p *PacedPacketConn) handleSessionOOB(hp *hostPacer, data []byte) {
	if peerRTT, ok := decodePathRTTOOB(data); ok {
		now := time.Now()
		hp.mu.Lock()
		hp.peerTxMinRTTMs = peerRTT
		hp.peerTxMinRTTAt = now
		hp.mu.Unlock()
		return
	}
	permille, flags, rxExp, rxLost, fwdQ, fwdSlope, hasOWD, ok := decodeLossReportOOB(data)
	if !ok {
		return
	}
	if permille > 750 {
		permille = 750
	}
	now := time.Now()
	var sessBuf [16]*kcp.UDPSession
	nSess := 0

	hp.mu.Lock()
	if hp.peerRawLossValid && (rxExp < hp.peerRawExp || (!hp.peerRawLastAt.IsZero() && now.Sub(hp.peerRawLastAt) > 10*time.Second)) {
		hp.resetStalePeerRawLossLocked()
	}
	hp.peerRawLoss = float64(permille) / 1000.0
	hp.peerRawLossValid = true
	hp.peerRawExp = rxExp
	hp.peerRawLost = rxLost
	hp.peerRawLastAt = now
	if hp.recentPeerRawAt.IsZero() || now.Sub(hp.recentPeerRawAt) > 2*time.Minute || hp.peerRawLoss >= hp.recentPeerRawLoss {
		hp.recentPeerRawLoss = hp.peerRawLoss
	} else {
		hp.recentPeerRawLoss = 0.85*hp.recentPeerRawLoss + 0.15*hp.peerRawLoss
	}
	hp.recentPeerRawAt = now
	hp.peerBurstLevel = flags & lossReportFlagBurstMask
	if hasOWD {
		hp.peerOWDValid = true
		hp.peerFwdQueueMs = fwdQ
		hp.peerFwdSlope = fwdSlope
		hp.peerOWDAt = now
	}
	if !hp.peerWinInit {
		hp.peerWinInit = true
		hp.peerWinExp = rxExp
		hp.peerWinLost = rxLost
	}
	if !hp.peerSteadyInit {
		hp.peerSteadyInit = true
		hp.peerSteadyExp = rxExp
		hp.peerSteadyLost = rxLost
	}
	var totalTxBps float64
	for s := range hp.sessions {
		if sp := hp.sessPeer[s]; sp != nil {
			totalTxBps += float64(sp.txBpsAtomic.Load())
		}
		if nSess < len(sessBuf) {
			sessBuf[nSess] = s
			nSess++
		}
	}
	oobFecChg := p.tryInteractiveOOBFECBoostLocked(hp, now, totalTxBps, rxExp)
	tailP := p.tailLossPermilleLocked(hp)
	p.updateAckDupLocked(hp)
	hk := hp.hostKey
	hp.mu.Unlock()

	if oobFecChg.oldPct != oobFecChg.newPct {
		p.logFECTransition(hk, oobFecChg.oldPct, oobFecChg.newPct, oobFecChg.reason, oobFecChg.loss)
	}
	for i := 0; i < nSess; i++ {
		sessBuf[i].SetFECTailLossPermille(tailP)
	}
}

// AttachSessionOOB registers the receiver->sender OOB physical loss report handler on sess.
func (p *PacedPacketConn) AttachSessionOOB(addr net.Addr, sess *kcp.UDPSession) {
	if !p.fecEnabled || sess == nil || addr == nil {
		return
	}
	_ = sess.SetOOBHandler(func(data []byte) {
		hp := p.findHost(addr)
		if hp == nil {
			hp = p.getPeer(addr).host
		}
		p.handleSessionOOB(hp, data)
	})
}

func (p *PacedPacketConn) maybeSendOOBLossReport(hp *hostPacer, nowNs int64) {
	if !p.fecEnabled || !hp.rxLossHasSample.Load() {
		return
	}
	lastSent := hp.lastOOBSentNs.Load()
	if lastSent > 0 && nowNs-lastSent < 50_000_000 {
		return
	}
	hp.mu.Lock()
	if hp.rxLossSeeded || !hp.rxLossTracker.HasSample() {
		hp.mu.Unlock()
		return
	}
	loss := hp.rxRawLossEWMA
	exp, lost := hp.rxLossTracker.Totals()
	if hp.lastOOBSentValid && int32(exp-hp.lastOOBSentExp) >= 0 && int32(lost-hp.lastOOBSentLost) < 0 {
		lost = hp.lastOOBSentLost
	} else {
		hp.lastOOBSentLost = lost
	}
	hp.lastOOBSentExp = exp
	hp.lastOOBSentValid = true
	burstFlags := hp.rxLossTracker.BurstLevel() & lossReportFlagBurstMask
	permille := clampInt32(int32(loss*1000.0+0.5), 0, 750)
	diff := permille - hp.lastOOBReportedPermille.Load()
	if diff < 0 {
		diff = -diff
	}
	if lastSent > 0 && nowNs-lastSent < 100_000_000 && diff < 20 {
		hp.mu.Unlock()
		return
	}
	var target *kcp.UDPSession
	for s := range hp.sessions {
		target = s
		break
	}
	if target == nil {
		hp.mu.Unlock()
		return
	}
	hasOWD := hp.rxOWD.HasSample()
	var fwdQ uint16
	var fwdSlope float64
	if hasOWD {
		fwdQ = uint16(clampInt32(hp.rxOWD.QueueMs(), 0, 65000))
		fwdSlope = hp.rxOWD.SlopeMsPerSec()
	}
	hp.lastOOBSentNs.Store(nowNs)
	hp.lastOOBReportedPermille.Store(permille)
	hp.mu.Unlock()

	pkt := encodeLossReportOOB(uint16(permille), burstFlags, exp, lost, fwdQ, fwdSlope, hasOWD)
	_ = target.SendOOB(pkt[:])
}

// HostMaxFECPct returns the active upper FEC ceiling (%) for addr.
func (p *PacedPacketConn) HostMaxFECPct(addr net.Addr) int {
	if !p.fecEnabled {
		return 0
	}
	if addr == nil {
		return p.maxFECPct
	}
	return p.maxFECPctForHost(p.findHost(addr))
}

// SetHostInitialFECPct applies a negotiated initial FEC overhead percentage for addr.
func (p *PacedPacketConn) SetHostInitialFECPct(addr net.Addr, pct int, fromMemory bool) int {
	if !p.fecEnabled || !p.autoFEC || addr == nil {
		return p.maxFECPct
	}
	now := time.Now()
	p.peersMu.Lock()
	hp := p.getHostLocked(addr, now)
	p.peersMu.Unlock()

	hp.mu.Lock()
	oldPct := int(hp.activeFECPct.Load())
	pct = clampInt(pct, 0, p.maxFECPctForHost(hp))
	p.setActiveFECLocked(hp, pct)
	if fromMemory {
		hp.fecWarmupDone = true
		hp.fecColdFastConverge = false
		hp.fecDownSince = now
	} else {
		hp.fecWarmupDone = false
		hp.fecColdFastConverge = true
		hp.fecDownSince = time.Time{}
	}
	if hp.ceilingTargetBps > 0 {
		p.updateWireBpsLocked(hp)
	}
	hk := hp.hostKey
	loss := hp.lossEWMA
	hp.mu.Unlock()
	if fromMemory && oldPct != pct {
		p.logFECTransition(hk, oldPct, pct, "negotiated", loss)
	}
	return pct
}

// HostActiveFECPct returns the host's current live local->remote FEC percentage.
func (p *PacedPacketConn) HostActiveFECPct(addr net.Addr) (int, bool) {
	if !p.fecEnabled || addr == nil {
		return 0, false
	}
	hp := p.findHost(addr)
	if hp == nil {
		return 0, false
	}
	return int(hp.activeFECPct.Load()), true
}

// HostFECMemorySample returns the host's steady-state bulk local->remote (upPct) and
// observed bulk remote->local (downPct) FEC percentages for persistent memory.
func (p *PacedPacketConn) HostFECMemorySample(addr net.Addr) (upPct, downPct int, hasUp, hasDown bool) {
	if !p.fecEnabled || addr == nil {
		return 0, 0, false, false
	}
	hp := p.findHost(addr)
	if hp == nil {
		return 0, 0, false, false
	}
	if bulkUp := int(hp.bulkActiveFECPct.Load()); bulkUp >= 0 {
		upPct = bulkUp
		hasUp = true
	}
	if obs := int(hp.rxObservedFECPct.Load()); obs >= 0 {
		downPct = obs
		hasDown = true
	}
	return upPct, downPct, hasUp, hasDown
}
