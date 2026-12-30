package tunnel

import (
	"math"
	"time"
)

func (hp *hostPacer) computeBBRDrainTimingLocked(reason string, netSRTT int32, srttInflated, fromStartup, wasColdBulkResume bool) (gain float64, drainDur, cruiseDur time.Duration) {
	excessMs := max(netSRTT-hp.minSRTTMs, 30)
	gentlePolicerDrain := !srttInflated && (reason == "loss-overload" || reason == "policer-down" || reason == "burst-policer")
	switch {
	case gentlePolicerDrain:
		gain = 0.85
		drainDur = 300 * time.Millisecond
		if hp.minSRTTMs > 0 {
			drainDur = time.Duration(hp.minSRTTMs) * 2 * time.Millisecond
		}
		drainDur = clampDuration(drainDur, 250*time.Millisecond, 450*time.Millisecond)
	case hp.minSRTTMs > 0 && netSRTT > hp.minSRTTMs*3:
		gain = 0.25
		drainDur = clampDuration(time.Duration(excessMs)*2*time.Millisecond+300*time.Millisecond, 500*time.Millisecond, 2500*time.Millisecond)
	case hp.minSRTTMs > 0 && netSRTT > hp.minSRTTMs*2:
		gain = 0.50
		drainDur = clampDuration(time.Duration(excessMs)*2*time.Millisecond+200*time.Millisecond, 400*time.Millisecond, 2000*time.Millisecond)
	default:
		gain = 0.75
		drainDur = clampDuration(time.Duration(excessMs)*2*time.Millisecond+150*time.Millisecond, 300*time.Millisecond, 1500*time.Millisecond)
	}
	if !gentlePolicerDrain {
		if hp.minSRTTMs > 0 {
			if minDrain := time.Duration(hp.minSRTTMs) * 3 * time.Millisecond; drainDur < minDrain {
				drainDur = minDrain
			}
		}
		drainDur = clampDuration(drainDur, 350*time.Millisecond, 2500*time.Millisecond)
	}
	if reason == "burst-policer" {
		cruiseDur = clampDuration(drainDur+time.Duration(hp.capConfirmCount)*5*time.Second, 10*time.Second, 20*time.Second)
	} else if fromStartup || wasColdBulkResume {
		cruiseDur = clampDuration(drainDur+2500*time.Millisecond, 3*time.Second, 5*time.Second)
	} else {
		cruiseDur = clampDuration(drainDur+time.Duration(hp.capConfirmCount)*4*time.Second, 5*time.Second, 16*time.Second)
	}
	return gain, drainDur, cruiseDur
}

func (hp *hostPacer) resolveBBRDrainBottleneckLocked(w *windowState, reason string, bottle float64, allowPeakFallback, fromStartup, wasIdleResetStartup, wasColdBulkResume bool) (resolved float64, validBottle, originLimitedBloat bool) {
	validBottle = bottle >= w.floorBps
	if !validBottle {
		switch {
		case allowPeakFallback && hp.peakDelivWireBps >= w.floorBps:
			bottle = hp.peakDelivWireBps
			validBottle = true
		case allowPeakFallback && hp.startupBestDeliv >= w.floorBps:
			bottle = hp.startupBestDeliv
			validBottle = true
		default:
			bottle = hp.effectiveTargetBps * 0.85
		}
	}
	if validBottle && (reason == "loss-overload" || reason == "policer-down" || reason == "policer-overrun" || reason == "burst-policer") {
		hp.bwFilter.Reset(w.now, bottle)
		hp.peakDelivWireBps = bottle
		hp.peakDelivAt = w.now
	}
	if validBottle && hp.peakDelivWireBps >= w.floorBps && bottle < hp.peakDelivWireBps*0.70 {
		bottle = hp.peakDelivWireBps * 0.90
	}
	if fromStartup && hp.effectiveTargetBps > w.floorBps {
		if w.sampleLoss < 0.05 {
			startFloorFrac := 0.25
			if w.sampleLoss < 0.01 && !w.srttSevere && !w.rtoDominated && hp.minSRTTMs >= 120 && hp.startupBestDeliv < hp.effectiveTargetBps*0.35 {
				startFloorFrac = 0.50
			}
			bottle = max(bottle, hp.effectiveTargetBps*startFloorFrac)
		}
		if wasIdleResetStartup && !w.srttSevere && !w.rtoDominated && hp.startupBestDeliv < hp.effectiveTargetBps*0.35 {
			bottle = max(bottle, hp.effectiveTargetBps*0.45)
		}
	} else if wasColdBulkResume {
		bottle = max(bottle, hp.effectiveTargetBps*0.45)
	}
	originLimitedBloat = !fromStartup && w.originLimited && (reason == "queue-bloat" || reason == "rtt-bloat")
	if originLimitedBloat && hp.effectiveTargetBps > w.floorBps {
		bottle = max(bottle, hp.effectiveTargetBps*0.85)
	}
	return bottle, validBottle, originLimitedBloat
}

func (p *PacedPacketConn) enterBBRDrainLocked(hp *hostPacer, w *windowState, reason string, bottle float64, allowPeakFallback, coldBulkResume bool, tuneChg *autoTuneChange) {
	fromStartup := hp.bbrState == bbrStartup
	wasIdleResetStartup := hp.idleResetStartup
	wasColdBulkResume := !fromStartup && coldBulkResume && reason == "queue-bloat" &&
		!w.srttSevere && !w.rtoDominated && hp.effectiveTargetBps > w.floorBps &&
		hp.peakDelivWireBps < hp.effectiveTargetBps*0.45

	hp.idleResetStartup = false
	hp.drainFromStartup = fromStartup && (reason == "queue-bloat" || reason == "rtt-bloat")
	if hp.drainFromStartup {
		hp.drainPreStartupCapBps = max(hp.startupCapBps, hp.effectiveTargetBps)
	} else {
		hp.drainPreStartupCapBps = 0
	}
	hp.bbrState = bbrDrain
	hp.probeSubState = probeCruise
	hp.probeAcceptStreak = 0
	hp.startupCapBps = 0
	hp.startupFullRounds = 0
	hp.startupOverrunRounds = 0

	var validBottle, originLimitedBloat bool
	bottle, validBottle, originLimitedBloat = hp.resolveBBRDrainBottleneckLocked(w, reason, bottle, allowPeakFallback, fromStartup, wasIdleResetStartup, wasColdBulkResume)

	isBurstPolicer := reason == "burst-policer"
	strongPolicer := isBurstPolicer || (reason == "policer-overrun" &&
		(w.retransLoss >= 0.15 || w.sampleLoss >= 0.15 || (w.peerLossFresh && hp.peerRawLoss >= 0.25)))
	pinCap := validBottle && !wasColdBulkResume && !originLimitedBloat &&
		(strongPolicer || !(fromStartup && hp.ceilingTargetBps > 0 && bottle < hp.ceilingTargetBps*0.25))
	if pinCap {
		if isBurstPolicer {
			if hp.capConfirmCount < 4 {
				hp.capConfirmCount++
			}
			if hp.capConfirmCount < 2 {
				hp.capConfirmCount = 2
			}
		} else if hp.knownWireCapBps > 0 && bottle >= hp.knownWireCapBps*0.85 && bottle <= hp.knownWireCapBps*1.15 {
			if hp.capConfirmCount < 4 {
				hp.capConfirmCount++
			}
		} else if hp.capConfirmCount == 0 {
			hp.capConfirmCount = 1
		}
	} else if (fromStartup || wasColdBulkResume) && validBottle {
		hp.capConfirmCount = 0
	}

	targetScale := 0.98
	if isBurstPolicer {
		targetScale = 0.95
	}
	newTarget := clampFloat64(bottle*targetScale, w.floorBps, w.probeMax)
	oldMbps := bpsToMbps(hp.effectiveTargetBps)
	newMbps := bpsToMbps(newTarget)
	hp.effectiveTargetBps = newTarget
	if pinCap {
		hp.knownWireCapBps = clampFloat64(bottle, w.floorBps, w.probeMax)
	} else if fromStartup && validBottle {
		hp.knownWireCapBps = 0
	}

	gain, drainDur, cruiseDur := hp.computeBBRDrainTimingLocked(reason, w.netSRTT, w.srttInflated, fromStartup, wasColdBulkResume)
	hp.drainGain = gain
	hp.drainStartAt = w.now
	hp.drainMinSRTTMs = w.netSRTT
	hp.drainLateMinSRTTMs = 0
	hp.drainStartSRTTMs = w.netSRTT
	hp.drainUntil = w.now.Add(drainDur)
	hp.congested = true
	hp.probingUp = false
	hp.plateauStreak = 0
	hp.kneeStreak = 0
	hp.rttBloatStreak = 0
	hp.clearFECProbeLocked()
	hp.backoffUntil = hp.drainUntil
	hp.backoffSRTTMs = w.netSRTT
	hp.cruiseUntil = w.now.Add(cruiseDur)
	hp.nextDownCheckAt = w.now.Add(10 * time.Second)
	hp.fecHoldUntil = w.now.Add(max(drainDur+time.Second, 2*time.Second))
	if hp.tokens > 0 {
		hp.tokens = 0
	}
	p.updateWireBpsLocked(hp)
	p.syncKCPBucketLocked(hp, true)
	hp.lastLoggedTargetMbps = newMbps
	if reason != "queue-bloat" || newMbps < oldMbps-0.5 {
		*tuneChg = autoTuneChange{
			oldMbps: oldMbps, newMbps: newMbps, reason: reason,
			srttMs: hp.lastSRTTMs, delivMbps: bpsToMbps(w.deliveredBps), loss: w.sampleLoss,
		}
	}
}

func (p *PacedPacketConn) tryStartupResumeRetreatLocked(hp *hostPacer, w *windowState, tuneChg *autoTuneChange) bool {
	if !hp.resumeActive || hp.resumeMinRTTMs <= 0 || w.netSRTT <= 0 {
		return false
	}
	rttMuchHigher := w.netSRTT > (hp.resumeMinRTTMs*135)/100+20
	rttMuchLowerBulk := w.netSRTT < hp.resumeMinRTTMs/2 && !w.smallPktWin && w.deliveredBps >= w.floorBps
	if !rttMuchHigher && !rttMuchLowerBulk {
		if hp.startupBestDeliv >= w.floorBps {
			hp.resumeActive = false
		}
		return false
	}
	oldMbps := bpsToMbps(hp.startupCapBps)
	hp.resumeActive = false
	hp.resumeWireBps = 0
	hp.resumeMinRTTMs = 0
	retreatCap := max(mbpsToBps(startupInitMbps*2.0), w.estBottleWireBps*1.25)
	retreatCap = clampFloat64(min(retreatCap, hp.startupCapBps), w.floorBps, w.probeMax)
	hp.startupCapBps = retreatCap
	hp.effectiveTargetBps = retreatCap
	hp.rttBloatStreak = 0
	hp.minSRTTMs = w.netSRTT
	hp.minSRTTMsAtomic.Store(hp.minSRTTMs)
	hp.minSRTTAt = w.now
	hp.srttElevatedSince = time.Time{}
	hp.srttElevatedMinMs = 0
	hp.rttTrend.Reset()
	settleDur := clampDuration(time.Duration(w.netSRTT)*5*time.Millisecond, 1000*time.Millisecond, 2000*time.Millisecond)
	hp.resumeRetreatSettleUntil = w.now.Add(settleDur)
	newMbps := bpsToMbps(retreatCap)
	hp.lastLoggedTargetMbps = newMbps
	*tuneChg = autoTuneChange{
		oldMbps: oldMbps, newMbps: newMbps, reason: "resume-retreat",
		srttMs: hp.lastSRTTMs, delivMbps: bpsToMbps(w.deliveredBps), loss: w.sampleLoss,
	}
	p.updateWireBpsLocked(hp)
	p.syncKCPBucketLocked(hp, true)
	return true
}

func (p *PacedPacketConn) growBBRStartupCapLocked(hp *hostPacer, w *windowState, estBottleSendBps float64, tuneChg *autoTuneChange) {
	oldMbps := bpsToMbps(hp.startupCapBps)
	growMult := 2.0
	if w.sampleLoss >= 0.04 && !hp.randomLossProven {
		growMult = 1.25
	}
	nextCap := hp.startupCapBps * growMult
	if hp.startupFullRounds > 0 && w.estBottleWireBps > 0 && hp.startupCapBps > w.estBottleWireBps*1.5 && w.curSentWireBps > estBottleSendBps*1.15 {
		nextCap = hp.startupCapBps
	} else if growMult >= 2.0 {
		nextCap = max(nextCap, w.estBottleWireBps*2.0)
	}
	delivRef := max(hp.startupBestDeliv, w.estBottleWireBps)
	if delivRef > 0 {
		if !w.losslessRate && hp.minSRTTMs > 0 && w.netSRTT > hp.minSRTTMs+10 && hp.startupCapBps > delivRef*1.6 {
			nextCap = hp.startupCapBps
		} else {
			mult := 2.2
			if !w.losslessRate && hp.minSRTTMs > 0 && w.netSRTT > hp.minSRTTMs+8 {
				mult = 1.75
			}
			capByDeliv := max(max(delivRef*mult, mbpsToBps(32.0)), hp.startupCapBps)
			nextCap = min(nextCap, capByDeliv)
		}
	}
	nextCap = clampFloat64(nextCap, w.floorBps, w.probeMax)
	hp.startupCapBps = nextCap
	if nextCap > hp.effectiveTargetBps {
		hp.effectiveTargetBps = nextCap
	}
	newMbps := bpsToMbps(nextCap)
	if newMbps-oldMbps >= 50.0 || (nextCap >= w.probeMax*0.999 && oldMbps < newMbps-1.0) {
		hp.lastLoggedTargetMbps = newMbps
		*tuneChg = autoTuneChange{
			oldMbps: oldMbps, newMbps: newMbps, reason: "startup",
			srttMs: hp.lastSRTTMs, delivMbps: bpsToMbps(w.deliveredBps), loss: w.sampleLoss,
		}
	}
}

func (p *PacedPacketConn) finishBBRStartupExitLocked(hp *hostPacer, w *windowState, hystartExit, overrunExit, coldBulkResume bool, fecChg *fecChange, tuneChg *autoTuneChange) bool {
	reason := "startup-exit"
	if hystartExit {
		reason = "queue-bloat"
	} else if overrunExit {
		reason = "policer-overrun"
	}
	bottle := w.estBottleWireBps
	if (reason != "policer-overrun" || bottle < w.floorBps) && (!w.srttInflated || bottle < w.floorBps) && hp.peakDelivWireBps > bottle {
		bottle = hp.peakDelivWireBps
	}
	severePolicerOverdrive := overrunExit && !hp.randomLossProven && bottle >= w.floorBps && w.curSentWireBps > bottle*2.0
	if overrunExit && (severePolicerOverdrive || !(w.peerLossFresh && hp.peerRawLoss >= 0.20)) {
		hp.policerCapActive = true
		hp.fecPolicerCapUntil = w.now.Add(15 * time.Second)
		capPct := policerFECCapPctLocked(hp)
		hp.fecPolicerCapPct = capPct
		if curPct := int(hp.activeFECPct.Load()); curPct > capPct {
			p.setActiveFECLocked(hp, capPct)
			*fecChg = fecChange{oldPct: curPct, newPct: capPct, reason: "policer-cap", loss: w.sampleLoss}
		}
	}
	transientLossStorm := !severePolicerOverdrive && hp.extFEC.Load() && w.peerLossFresh && hp.peerRawLoss >= 0.35 &&
		hp.burstLearnedBps > bottle*1.35 && !hp.burstLearnedAt.IsZero() && w.now.Sub(hp.burstLearnedAt) <= 5*time.Minute
	p.enterBBRDrainLocked(hp, w, reason, bottle, reason != "policer-overrun", coldBulkResume, tuneChg)
	if reason == "policer-overrun" && transientLossStorm {
		hp.knownWireCapBps = 0
		hp.capConfirmCount = 0
	}
	return true
}

func (p *PacedPacketConn) evaluateStartupOverrunAndPlateauLocked(hp *hostPacer, w *windowState, obsSamples, obsLost uint64) (overrunExit, plateauExit bool) {
	fecSettleDur := 400 * time.Millisecond
	if hp.lastSRTTMs > 0 {
		fecSettleDur = clampDuration(time.Duration(hp.lastSRTTMs)*3*time.Millisecond+80*time.Millisecond, 400*time.Millisecond, 900*time.Millisecond)
	}
	fecStartupSettling := hp.extFEC.Load() && (hp.fecExtUpStreak > 0 ||
		(!hp.fecExtUpAt.IsZero() && w.now.Sub(hp.fecExtUpAt) <= fecSettleDur) ||
		(!hp.peerRawLossValid && !hp.hasCleanBaseline && !w.srttInflated && int(hp.activeFECPct.Load()) < p.maxFECPctForHost(hp)))

	var obsLossFrac float64
	if obsSamples > 0 {
		obsLossFrac = float64(obsLost) / float64(obsSamples)
	}
	overrunThresh := 0.25
	if hp.randomLossProven && hp.randomLossEst+0.15 > overrunThresh {
		overrunThresh = hp.randomLossEst + 0.15
	}
	rtoOverrun := w.rtoDominated && w.retransLoss >= 0.10
	kcpOverrun := w.isBulkWindow && (rtoOverrun || (w.sampleLoss >= 0.18 && w.deltaLost >= 8)) &&
		hp.startupBestDeliv > 0 && (w.estBottleWireBps <= hp.startupBestDeliv*1.10 || hp.startupCapBps > hp.startupBestDeliv*1.8)
	rawOverrun := w.isBulkWindow && obsSamples >= 16 && obsLossFrac > overrunThresh &&
		(w.sampleLoss >= 0.05 || w.rtoDominated) &&
		hp.startupBestDeliv > 0 && w.estBottleWireBps <= hp.startupBestDeliv*1.10
	severeStartupOverdrive := !hp.randomLossProven && hp.startupBestDeliv >= w.floorBps &&
		hp.startupCapBps > hp.startupBestDeliv*2.5 &&
		w.estBottleWireBps >= w.floorBps && w.estBottleWireBps <= hp.startupBestDeliv*1.10 &&
		w.curSentWireBps > w.estBottleWireBps*2.2

	if fecStartupSettling && !severeStartupOverdrive {
		hp.startupOverrunRounds = 0
	} else if rawOverrun || kcpOverrun {
		hp.startupOverrunRounds++
	} else {
		hp.startupOverrunRounds = 0
	}
	overrunExit = hp.startupOverrunRounds >= 2

	if fecStartupSettling {
		hp.startupBestDeliv = max(hp.startupBestDeliv, w.estBottleWireBps)
		hp.startupFullRounds = 0
	} else if w.estBottleWireBps > hp.startupBestDeliv*1.25 {
		hp.startupBestDeliv = w.estBottleWireBps
		hp.startupFullRounds = 0
	} else if w.estBottleWireBps > hp.startupBestDeliv {
		hp.startupBestDeliv = w.estBottleWireBps
		if w.isBulkWindow && w.curSentWireBps >= hp.wireBps*0.72 {
			hp.startupFullRounds++
		}
	} else if w.isBulkWindow && w.curSentWireBps >= hp.wireBps*0.72 && hp.startupBestDeliv > 0 {
		hp.startupFullRounds++
	}
	plateauExit = hp.startupFullRounds >= 3
	return overrunExit, plateauExit
}

func (p *PacedPacketConn) stepBBRStartupLocked(hp *hostPacer, w *windowState, estBottleSendBps float64, obsSamples, obsLost uint64, cleanCond, coldBulkResume bool, fecChg *fecChange, tuneChg *autoTuneChange) bool {
	if p.tryStartupResumeRetreatLocked(hp, w, tuneChg) {
		return false
	}
	inResumeSettle := !hp.resumeRetreatSettleUntil.IsZero() && w.now.Before(hp.resumeRetreatSettleUntil)
	if inResumeSettle && !w.rtoDominated && w.sampleLoss < 0.05 && w.netSRTT > hp.minSRTTMs {
		hp.minSRTTMs = w.netSRTT
		hp.minSRTTMsAtomic.Store(hp.minSRTTMs)
		hp.minSRTTAt = w.now
		hp.srttElevatedSince = time.Time{}
		hp.srttElevatedMinMs = 0
		hp.rttBloatStreak = 0
		hp.rttTrend.Reset()
		if w.netSRTT >= 100 {
			hp.sizeSplitFloorMs = w.netSRTT
			hp.sizeSplitFloorAt = w.now
		}
		w.srttInflated = false
		w.srttSevere = false
	}
	if cleanCond {
		hp.hasCleanBaseline = true
		hp.cleanLossStreak = 0
	}
	resumeBloat := hp.resumeActive && hp.resumeMinRTTMs > 0 &&
		hp.startupCapBps > mbpsToBps(startupInitMbps*2.0) &&
		w.netSRTT > (hp.resumeMinRTTMs*125)/100+15
	if hp.idleResetStartup && hp.startupBestDeliv >= hp.effectiveTargetBps*0.35 {
		hp.idleResetStartup = false
	}
	lossyStartup := (hp.peerRawLossValid && hp.peerRawLoss >= 0.10) || (hp.randomLossProven && hp.randomLossEst >= 0.08)
	srttTrigger := w.netSRTT > (hp.minSRTTMs*112)/100+8+w.varPad && (w.estBottleWireBps == 0 || w.curSentWireBps > estBottleSendBps*1.10)
	if (lossyStartup || hp.idleResetStartup) && hp.rttBloatStreak < 2 {
		srttTrigger = false
	}
	hasDelivForExit := w.estBottleWireBps >= w.floorBps || hp.startupBestDeliv >= w.floorBps || hp.peakDelivWireBps >= w.floorBps || (w.curSentWireBps >= hp.wireBps*0.25 && hp.rttBloatStreak >= 2)
	startupSaturated := w.curSentWireBps >= hp.wireBps*0.45 && (w.estBottleWireBps >= w.floorBps || hp.startupBestDeliv >= w.floorBps)
	bufferedStartupExit := w.srttSevere && hp.minSRTTMs > 0 && w.estBottleWireBps >= w.floorBps && w.curSentWireBps > estBottleSendBps*1.20
	hystartExit := !inResumeSettle &&
		(!w.losslessRate || bufferedStartupExit || (w.srttSevere && w.estBottleWireBps < w.floorBps && hp.peakDelivWireBps >= w.floorBps)) &&
		hasDelivForExit && hp.minSRTTMs > 0 && w.isBulkWindow && w.continuousFlow &&
		((startupSaturated || hp.rttBloatStreak >= 2) && (w.srttSevere || resumeBloat || srttTrigger))

	overrunExit, plateauExit := p.evaluateStartupOverrunAndPlateauLocked(hp, w, obsSamples, obsLost)
	if plateauExit && !hystartExit && !overrunExit && !w.srttInflated && w.sampleLoss < 0.03 && !w.rtoDominated {
		hp.bbrState = bbrProbeBW
		hp.idleResetStartup = false
		hp.probeSubState = probeCruise
		hp.startupCapBps = 0
		hp.startupFullRounds = 0
		hp.startupOverrunRounds = 0
		hp.probeGain = 1.0
		p.updateWireBpsLocked(hp)
		return false
	}
	if hystartExit || overrunExit || plateauExit {
		return p.finishBBRStartupExitLocked(hp, w, hystartExit, overrunExit, coldBulkResume, fecChg, tuneChg)
	}
	if w.isBulkWindow && hp.startupOverrunRounds == 0 && w.sampleLoss < 0.12 && !w.rtoDominated && (w.curSentWireBps >= hp.wireBps*0.60 || w.deliveredBps > 0) {
		p.growBBRStartupCapLocked(hp, w, estBottleSendBps, tuneChg)
	}
	return false
}

func (p *PacedPacketConn) stepBBRDrainLocked(hp *hostPacer, w *windowState, tuneChg *autoTuneChange) bool {
	drainElapsed := w.now.Sub(hp.drainStartAt)
	if w.netSRTT > 0 {
		if hp.drainMinSRTTMs == 0 || w.netSRTT < hp.drainMinSRTTMs {
			hp.drainMinSRTTMs = w.netSRTT
		}
		if drainElapsed >= 300*time.Millisecond && (hp.drainLateMinSRTTMs == 0 || w.netSRTT < hp.drainLateMinSRTTMs) {
			hp.drainLateMinSRTTMs = w.netSRTT
		}
	}
	rebaseMs := hp.drainLateMinSRTTMs
	if rebaseMs == 0 {
		rebaseMs = hp.drainMinSRTTMs
	}
	rebaseWait := clampDuration(time.Duration(rebaseMs)*4*time.Millisecond, 800*time.Millisecond, 1500*time.Millisecond)
	flatUnloadedShift := w.srttInflated &&
		rebaseMs > 0 && hp.minSRTTMs > 0 &&
		rebaseMs > (hp.minSRTTMs*125)/100+25 &&
		!w.rtoDominated && w.sampleLoss < 0.08 &&
		(!w.hasTrend || (w.rttSlope > -6.0 && w.rttSlope < 15.0)) &&
		(hp.drainStartSRTTMs == 0 || rebaseMs >= (hp.drainStartSRTTMs*85)/100)
	fastDrainRebase := flatUnloadedShift && drainElapsed >= rebaseWait

	if w.srttInflated && drainElapsed < 3*time.Second && !fastDrainRebase {
		switch {
		case hp.minSRTTMs > 0 && w.netSRTT > (hp.minSRTTMs*5)/2:
			hp.drainGain = 0.25
		case w.srttSevere || (hp.backoffSRTTMs > 0 && w.netSRTT > hp.backoffSRTTMs+30):
			hp.drainGain = 0.50
		default:
			hp.drainGain = 0.75
		}
		hp.drainUntil = w.now.Add(400 * time.Millisecond)
		hp.backoffUntil = hp.drainUntil
		if w.netSRTT > hp.backoffSRTTMs {
			hp.backoffSRTTMs = w.netSRTT
		}
		hp.rttBloatStreak = 0
		if hp.tokens > 0 {
			hp.tokens = 0
		}
		p.updateWireBpsLocked(hp)
		p.syncKCPBucketLocked(hp, true)
		return true
	}
	if (!w.inDrain || fastDrainRebase) && (!w.srttInflated || drainElapsed >= 3*time.Second || fastDrainRebase) {
		rebased := false
		stableForRebase := fastDrainRebase || (drainElapsed >= 3*time.Second &&
			!w.rtoDominated && w.sampleLoss < 0.08 &&
			w.deliveredBps > 0 &&
			(w.netSRTT == 0 || w.netSRTT <= (rebaseMs*140)/100+50) &&
			(!w.hasTrend || (w.rttSlope > -6.0 && w.rttSlope < 15.0)) &&
			(hp.drainStartSRTTMs == 0 || rebaseMs >= (hp.drainStartSRTTMs*85)/100) &&
			rebaseMs <= hp.minSRTTMs*4+200)
		if w.srttInflated && stableForRebase &&
			rebaseMs > 0 && hp.minSRTTMs > 0 && rebaseMs > (hp.minSRTTMs*125)/100+25 {
			rebased = true
			oldMbps := bpsToMbps(hp.effectiveTargetBps)
			hp.minSRTTMs = rebaseMs
			hp.minSRTTMsAtomic.Store(hp.minSRTTMs)
			hp.minSRTTAt = w.now
			hp.sizeSplitFloorMs = rebaseMs
			hp.sizeSplitFloorAt = w.now
			hp.srttElevatedSince = time.Time{}
			hp.srttElevatedMinMs = 0
			hp.knownWireCapBps = 0
			hp.capConfirmCount = 0
			hp.rttTrend.Reset()
			hp.rttBloatStreak = 0
			newMbps := oldMbps
			if hp.drainFromStartup {
				nextCap := max(hp.effectiveTargetBps*2.0, hp.drainPreStartupCapBps*0.50)
				if hp.drainPreStartupCapBps > 0 && nextCap > hp.drainPreStartupCapBps {
					nextCap = hp.drainPreStartupCapBps
				}
				nextCap = clampFloat64(nextCap, w.floorBps, w.probeMax)
				hp.bbrState = bbrStartup
				hp.startupCapBps = nextCap
				hp.effectiveTargetBps = nextCap
				hp.startupFullRounds = 0
				hp.startupOverrunRounds = 0
				newMbps = bpsToMbps(nextCap)
			} else {
				hp.cruiseUntil = w.now.Add(500 * time.Millisecond)
			}
			hp.lastLoggedTargetMbps = newMbps
			*tuneChg = autoTuneChange{
				oldMbps: oldMbps, newMbps: newMbps, reason: "drain-rtt-rebase",
				srttMs: hp.lastSRTTMs, delivMbps: bpsToMbps(w.deliveredBps), loss: w.sampleLoss,
			}
		}
		hp.drainMinSRTTMs = 0
		hp.drainLateMinSRTTMs = 0
		hp.drainStartSRTTMs = 0
		wasFromStartup := hp.drainFromStartup
		hp.drainFromStartup = false
		hp.drainPreStartupCapBps = 0
		if !(rebased && wasFromStartup) {
			hp.bbrState = bbrProbeBW
		}
		hp.idleResetStartup = false
		hp.probeSubState = probeCruise
		hp.drainUntil = time.Time{}
		hp.drainGain = 1.0
		hp.congested = false
		p.updateWireBpsLocked(hp)
	}
	return false
}

func (hp *hostPacer) tryEnterCruiseProbeRTTLocked(w *windowState) bool {
	fastWait := clampDuration(4*time.Duration(hp.minSRTTMs)*time.Millisecond, 600*time.Millisecond, 1200*time.Millisecond)
	if w.losslessRate {
		fastWait = 4 * time.Second
	}
	flatSevereShift := w.srttSevere && !w.rtoDominated && w.sampleLoss < 0.05 && (!w.hasTrend || math.Abs(w.rttSlope) < 4.0)
	fastRTTCheck := w.isBulkWindow && w.continuousFlow && !w.reverseOnlyRTT &&
		w.srttInflated && (!w.srttSevere || w.losslessRate || flatSevereShift) && !hp.srttElevatedSince.IsZero() &&
		w.now.Sub(hp.srttElevatedSince) >= fastWait &&
		(!w.hasTrend || math.Abs(w.rttSlope) < 4.0) &&
		(hp.lastProbeRTTAt.IsZero() || w.now.Sub(hp.lastProbeRTTAt) >= 12*time.Second)
	periodicRTTCheck := !w.srttInflated && w.continuousFlow && hp.minSRTTMs > 0 &&
		(hp.lastNearMinRTTAt.IsZero() || w.now.Sub(hp.lastNearMinRTTAt) >= 30*time.Second) &&
		!hp.minSRTTAt.IsZero() && w.now.Sub(hp.minSRTTAt) >= 30*time.Second &&
		(hp.lastProbeRTTAt.IsZero() || w.now.Sub(hp.lastProbeRTTAt) >= 30*time.Second) &&
		hp.effectiveTargetBps > w.floorBps*2
	if !fastRTTCheck && !periodicRTTCheck {
		return false
	}
	hp.probeSubState = probeRTT
	hp.probingUp = false
	if fastRTTCheck {
		hp.probeGain = 0.70
		hp.probeRTTReason = 1
	} else {
		hp.probeGain = 0.50
		hp.probeRTTReason = 0
	}
	hp.probeStartAt = w.now
	hp.probeRTTMinMs = w.netSRTT
	hp.lastProbeRTTAt = w.now
	hp.rttBloatStreak = 0
	hp.cruiseOverloadStreak = 0
	return true
}

func (hp *hostPacer) tryEnterCruiseUrgentProbeDownLocked(w *windowState, peerFresh bool, obsLoss float64) bool {
	// F3 Recovery-blind CC: when FEC is cleanly absorbing proven baseline random loss
	// (negligible post-FEC retransmissions, no RTO dominance, no RTT inflation), do not
	// fire an urgent probeDown rate slash solely from pre-FEC peerRawLoss.
	fecCleanlyAbsorbed := w.fecCovered && hp.randomLossProven && !w.srttInflated && !w.rtoDominated &&
		w.sampleLoss < 0.03 && hp.lossEWMA < 0.04 &&
		(!peerFresh || hp.peerRawLoss < hp.randomLossEst+0.12)
	if fecCleanlyAbsorbed {
		hp.cruiseOverloadStreak = 0
		return false
	}
	liveLossHigh := obsLoss >= 0.15 && (w.sampleLoss >= 0.08 || hp.lossEWMA >= 0.08 || (peerFresh && hp.peerRawLoss >= 0.15))
	pushed := hp.wireBps > 0 && w.curSentWireBps >= hp.wireBps*0.65
	delivGap := w.estBottleWireBps > 0 && w.curSentWireBps > w.estBottleWireBps*1.45
	severeCruiseOverdrive := !hp.randomLossProven && delivGap && w.curSentWireBps > w.estBottleWireBps*2.2 &&
		obsLoss >= 0.25 && w.sampleLoss >= 0.15 && (hp.drainUntil.IsZero() || w.now.After(hp.drainUntil))
	cruiseReady := w.now.After(hp.cruiseUntil) || severeCruiseOverdrive
	if !cruiseReady || hp.effectiveTargetBps <= mbpsToBps(16.0) ||
		!w.isBulkWindow || !w.continuousFlow || !pushed || !delivGap || !liveLossHigh ||
		(w.srttInflated && !severeCruiseOverdrive) || hp.fecProbeActive {
		hp.cruiseOverloadStreak = 0
		return false
	}
	hp.cruiseOverloadStreak++
	if hp.cruiseOverloadStreak < 2 {
		return false
	}
	hp.cruiseOverloadStreak = 0
	gain := 0.80
	if hp.effectiveTargetBps > 0 {
		gain = (w.estBottleWireBps * 0.90) / hp.effectiveTargetBps
	}
	minGain := 0.35
	if severeCruiseOverdrive {
		minGain = 0.20
	}
	gain = clampFloat64(gain, minGain, 0.80)
	hp.probeSubState = probeDown
	hp.probingUp = false
	hp.probeDownGain = gain
	hp.probeGain = gain
	hp.probeDownUrgent = true
	hp.probeDownBaseLoss = obsLoss
	hp.probeDownBaseDeliv = w.estBottleWireBps
	hp.probeDownDelivSum = 0
	hp.probeDownDelivCnt = 0
	hp.probeStartAt = w.now
	hp.fate.ResetDown()
	return true
}

func (p *PacedPacketConn) stepProbeCruiseLocked(hp *hostPacer, w *windowState) {
	if w.estBottleWireBps > 0 && w.isBulkWindow {
		if hp.probeCruiseDelivEWMA == 0 {
			hp.probeCruiseDelivEWMA = w.estBottleWireBps
		} else {
			hp.probeCruiseDelivEWMA = 0.70*hp.probeCruiseDelivEWMA + 0.30*w.estBottleWireBps
		}
	}
	if hp.tryEnterCruiseProbeRTTLocked(w) {
		return
	}

	peerFresh := hp.peerRawLossValid && !hp.peerRawLastAt.IsZero() && w.now.Sub(hp.peerRawLastAt) <= 3*time.Second
	obsLoss := w.sampleLoss
	if peerFresh {
		if hp.peerSteadyHasSample {
			obsLoss = hp.peerSteadyLoss
		} else {
			obsLoss = hp.peerRawLoss
		}
	}
	if hp.tryEnterCruiseUrgentProbeDownLocked(w, peerFresh, obsLoss) {
		return
	}

	if w.now.After(hp.cruiseUntil) && w.isBulkWindow && (!w.srttInflated || w.losslessRate) {
		if (hp.randomLossEst >= 0.02 || (peerFresh && hp.peerRawLoss >= 0.02)) && w.now.After(hp.nextDownCheckAt) {
			hp.probeSubState = probeDown
			hp.probeDownGain = 0.85
			hp.probeGain = 0.85
			hp.probeDownUrgent = false
			hp.probeDownBaseLoss = obsLoss
			hp.probeDownBaseDeliv = w.estBottleWireBps
			hp.probeDownDelivSum = 0
			hp.probeDownDelivCnt = 0
			hp.probeStartAt = w.now
		} else if w.now.After(hp.stripeProbeHoldUntil) && hp.effectiveTargetBps < w.probeMax && (!hp.explicitMax || hp.effectiveTargetBps < w.probeMax*0.97) {
			hp.probeSubState = probeUp
			hp.probingUp = true
			hp.probeGain = 1.20
			if hp.knownWireCapBps > 0 {
				if hp.ceilingTargetBps > 0 && hp.effectiveTargetBps < hp.ceilingTargetBps*0.25 {
					hp.probeGain = 1.25
				} else {
					hp.probeGain = 1.12
				}
			}
			if hp.explicitMax && hp.probeMaxBps > 0 && hp.effectiveTargetBps > 0 {
				hp.probeGain = min(hp.probeGain, hp.probeMaxBps/hp.effectiveTargetBps)
			}
			hp.probeStartAt = w.now
			hp.probeUpDelivSum = 0
			hp.probeUpDelivCnt = 0
			hp.probeUpMaxSentBps = 0
			hp.fate.ResetProbe()
			hp.burstPolicer.resetEpisode()
			hp.burstPolicer.episodeActive = true
			hp.burstPolicer.episodeStartAt = w.now
		}
	}
}

func (p *PacedPacketConn) stepProbeDownLocked(hp *hostPacer, w *windowState, coldBulkResume bool, fecChg *fecChange, tuneChg *autoTuneChange) bool {
	skipDur := 60 * time.Millisecond
	if hp.lastSRTTMs > 0 {
		skipDur = clampDuration(time.Duration(hp.lastSRTTMs)*time.Millisecond, 60*time.Millisecond, 200*time.Millisecond)
	}
	if w.estBottleWireBps > 0 && w.isBulkWindow && w.now.Sub(hp.probeStartAt) >= skipDur {
		hp.probeDownDelivSum += w.estBottleWireBps
		hp.probeDownDelivCnt++
	}
	var downDur time.Duration
	if hp.probeDownUrgent {
		downDur = 350 * time.Millisecond
		if hp.lastSRTTMs > 0 {
			downDur = clampDuration(time.Duration(hp.lastSRTTMs)*3*time.Millisecond, 350*time.Millisecond, 600*time.Millisecond)
		}
	} else {
		downDur = 250 * time.Millisecond
		if hp.lastSRTTMs > 0 {
			downDur = clampDuration(time.Duration(hp.lastSRTTMs)*2*time.Millisecond, 250*time.Millisecond, 400*time.Millisecond)
		}
	}
	if w.now.Sub(hp.probeStartAt) < downDur {
		return false
	}

	downDeliv := w.estBottleWireBps
	if hp.probeDownDelivCnt > 0 {
		downDeliv = hp.probeDownDelivSum / float64(hp.probeDownDelivCnt)
	}
	downGain := hp.probeDownGain
	if downGain <= 0 {
		downGain = 0.85
	}
	pDown := 1.0
	hasDownRate := hp.fate.down.samples >= 16 && !hp.fate.down.lastAt.IsZero() && w.now.Sub(hp.fate.down.lastAt) <= phaseFreshWindow
	if hasDownRate {
		pDown = hp.fate.down.rate()
	}
	policerConfirmed, randomConfirmed := hp.fate.JudgeDown(downGain, downDeliv, hp.probeDownBaseDeliv, hp.probeDownBaseLoss, w.now)
	urgent := hp.probeDownUrgent
	baseDeliv := hp.probeDownBaseDeliv

	hp.probeSubState = probeCruise
	hp.probeGain = 1.0
	hp.probeDownGain = 0.85
	hp.probeDownUrgent = false
	hp.nextDownCheckAt = w.now.Add(12 * time.Second)
	if randomConfirmed && !policerConfirmed && hp.knownWireCapBps > 0 && hp.effectiveTargetBps < w.probeMax*0.85 {
		hp.knownWireCapBps = 0
		hp.policerCapActive = false
		hp.capConfirmCount = 0
		hp.cruiseUntil = w.now.Add(500 * time.Millisecond)
	}
	if urgent && policerConfirmed {
		bottle := clampFloat64(max(downDeliv, baseDeliv), w.floorBps, max(w.floorBps, hp.effectiveTargetBps*0.85))
		if !hasDownRate || pDown < 0.12 || (!hp.randomLossProven && hp.effectiveTargetBps > bottle*2.0) {
			hp.policerCapActive = true
			hp.fecPolicerCapUntil = w.now.Add(15 * time.Second)
			capPct := policerFECCapPctLocked(hp)
			hp.fecPolicerCapPct = capPct
			if curPct := int(hp.activeFECPct.Load()); curPct > capPct {
				p.setActiveFECLocked(hp, capPct)
				*fecChg = fecChange{oldPct: curPct, newPct: capPct, reason: "policer-cap", loss: w.sampleLoss}
			}
		}
		p.enterBBRDrainLocked(hp, w, "policer-down", bottle, true, coldBulkResume, tuneChg)
		if minCruise := w.now.Add(8 * time.Second); hp.cruiseUntil.Before(minCruise) {
			hp.cruiseUntil = minCruise
		}
		return true
	}
	if urgent {
		hp.cruiseUntil = w.now.Add(6 * time.Second)
		hp.nextDownCheckAt = w.now.Add(15 * time.Second)
	}
	return false
}

func (p *PacedPacketConn) stepProbeRTTLocked(hp *hostPacer, w *windowState, tuneChg *autoTuneChange) {
	if w.netSRTT > 0 && (hp.probeRTTMinMs == 0 || w.netSRTT < hp.probeRTTMinMs) {
		hp.probeRTTMinMs = w.netSRTT
	}
	var rttDur time.Duration
	if hp.probeRTTReason == 1 {
		refMs := w.netSRTT
		if refMs <= 0 {
			refMs = hp.minSRTTMs
		}
		rttDur = clampDuration(time.Duration(refMs*12/10)*time.Millisecond, 160*time.Millisecond, 360*time.Millisecond)
	} else {
		rttDur = 200 * time.Millisecond
		if hp.minSRTTMs > 0 {
			rttDur = clampDuration(time.Duration(hp.minSRTTMs)*2*time.Millisecond, 200*time.Millisecond, 500*time.Millisecond)
		}
	}
	if w.now.Sub(hp.probeStartAt) < rttDur {
		return
	}
	hp.probeSubState = probeCruise
	hp.probeGain = 1.0
	hp.rttBloatStreak = 0

	if hp.probeRTTMinMs > 0 && (hp.minSRTTMs == 0 || hp.probeRTTMinMs <= hp.minSRTTMs) {
		hp.minSRTTMs = hp.probeRTTMinMs
		hp.minSRTTMsAtomic.Store(hp.minSRTTMs)
		hp.minSRTTAt = w.now
		hp.srttElevatedSince = time.Time{}
		hp.srttElevatedMinMs = 0
		return
	}
	if hp.probeRTTMinMs > 0 && hp.probeRTTReason == 1 {
		if hp.probeRTTMinMs > (hp.minSRTTMs*112)/100+10 {
			curMbps := bpsToMbps(hp.effectiveTargetBps)
			hp.minSRTTMs = hp.probeRTTMinMs
			hp.minSRTTMsAtomic.Store(hp.minSRTTMs)
			hp.minSRTTAt = w.now
			hp.sizeSplitFloorMs = hp.probeRTTMinMs
			hp.sizeSplitFloorAt = w.now
			hp.srttElevatedSince = time.Time{}
			hp.srttElevatedMinMs = 0
			hp.knownWireCapBps = 0
			hp.capConfirmCount = 0
			hp.cruiseUntil = w.now.Add(500 * time.Millisecond)
			hp.rttTrend.Reset()
			*tuneChg = autoTuneChange{
				oldMbps: curMbps, newMbps: curMbps, reason: "route-rtt-rebase",
				srttMs: hp.lastSRTTMs, delivMbps: bpsToMbps(w.deliveredBps), loss: w.sampleLoss,
			}
		} else if w.losslessRate {
			hp.minSRTTAt = w.now
			hp.srttElevatedSince = time.Time{}
			hp.srttElevatedMinMs = 0
		} else {
			oldMbps := bpsToMbps(hp.effectiveTargetBps)
			newEff := max(hp.effectiveTargetBps*0.94, w.floorBps)
			hp.minSRTTAt = w.now
			hp.srttElevatedSince = time.Time{}
			hp.srttElevatedMinMs = 0
			hp.effectiveTargetBps = newEff
			hp.cruiseUntil = w.now.Add(4 * time.Second)
			newMbps := bpsToMbps(newEff)
			hp.lastLoggedTargetMbps = newMbps
			*tuneChg = autoTuneChange{
				oldMbps: oldMbps, newMbps: newMbps, reason: "standing-queue",
				srttMs: hp.lastSRTTMs, delivMbps: bpsToMbps(w.deliveredBps), loss: w.sampleLoss,
			}
		}
		return
	}
	if hp.probeRTTMinMs > 0 {
		hp.minSRTTAt = w.now
		if hp.probeRTTMinMs > (hp.minSRTTMs*120)/100+15 {
			hp.minSRTTMs = hp.probeRTTMinMs
			hp.minSRTTMsAtomic.Store(hp.minSRTTMs)
			hp.srttElevatedSince = time.Time{}
			hp.srttElevatedMinMs = 0
		}
	}
}

func (p *PacedPacketConn) acceptProbeUpLocked(hp *hostPacer, w *windowState, avgUp float64, tuneChg *autoTuneChange) {
	oldEff := hp.effectiveTargetBps
	oldMbps := bpsToMbps(oldEff)
	if hp.knownWireCapBps > 0 && avgUp > hp.knownWireCapBps*1.04 {
		hp.knownWireCapBps = 0
	}
	nextEff := oldEff
	cruiseGap := 1500 * time.Millisecond
	if avgUp > 0 && oldEff > avgUp*1.4 {
		hp.probeAcceptStreak = 0
		cruiseGap = 2500 * time.Millisecond
	} else {
		hp.probeAcceptStreak++
		grow := 1.12
		if hp.knownWireCapBps == 0 {
			if hp.probeAcceptStreak >= 3 {
				grow = 1.60
				cruiseGap = 750 * time.Millisecond
			} else if hp.probeAcceptStreak >= 2 {
				grow = 1.35
				cruiseGap = 750 * time.Millisecond
			}
		}
		nextEff = max(oldEff*grow, avgUp)
		if avgUp > 0 {
			nextEff = min(nextEff, avgUp*1.5)
		}
		nextEff = clampFloat64(nextEff, oldEff, w.probeMax)
	}
	hp.effectiveTargetBps = nextEff
	hp.capConfirmCount = 0
	hp.policerCapActive = false
	hp.cruiseUntil = w.now.Add(cruiseGap)
	newMbps := bpsToMbps(nextEff)
	if nextEff > oldEff && (newMbps-oldMbps >= 20.0 || nextEff >= w.probeMax*0.999) {
		hp.lastLoggedTargetMbps = newMbps
		*tuneChg = autoTuneChange{
			oldMbps: oldMbps, newMbps: newMbps, reason: "probe-accept",
			srttMs: hp.lastSRTTMs, delivMbps: bpsToMbps(w.deliveredBps), loss: w.sampleLoss,
		}
	}
}

func (p *PacedPacketConn) rejectProbeUpLocked(hp *hostPacer, w *windowState, avgUp float64, rttCongested, isPolicer, highPhysLoss, recentFECDown, coldBulkResume bool, tuneChg *autoTuneChange) bool {
	hp.probeAcceptStreak = 0
	if !rttCongested && !isPolicer && hp.probeUpMaxSentBps > 0 && hp.probeUpMaxSentBps < hp.effectiveTargetBps*0.85 {
		hp.cruiseUntil = w.now.Add(4 * time.Second)
		return false
	}
	if hp.capConfirmCount < 4 {
		hp.capConfirmCount++
	}
	holdSecs := 4 * (1 << uint(hp.capConfirmCount-1))
	if hp.ceilingTargetBps > 0 && hp.effectiveTargetBps < hp.ceilingTargetBps*0.25 {
		holdSecs = min(holdSecs, 8)
	} else {
		holdSecs = min(holdSecs, 28)
	}
	holdCruise := !rttCongested && !isPolicer && ((w.sampleLoss < 0.02 && (hp.lossEWMA < 0.02 || (w.fecCovered && !w.rtoDominated))) || highPhysLoss || recentFECDown)
	if holdCruise {
		hp.cruiseUntil = w.now.Add(time.Duration(holdSecs) * time.Second)
		return false
	}
	capBase := max(hp.probeCruiseDelivEWMA, hp.peakDelivWireBps)
	if capBase <= 0 {
		capBase = avgUp
	}
	if isPolicer && avgUp >= w.floorBps && avgUp < capBase*0.70 {
		capBase = avgUp
	}
	capBase = clampFloat64(capBase, w.floorBps, w.probeMax)
	if hp.effectiveTargetBps > 0 && capBase > hp.effectiveTargetBps {
		capBase = hp.effectiveTargetBps
	}
	oldMbps := bpsToMbps(hp.effectiveTargetBps)
	hp.knownWireCapBps = capBase
	hp.effectiveTargetBps = max(capBase*0.98, w.floorBps)
	hp.cruiseUntil = w.now.Add(time.Duration(holdSecs) * time.Second)
	if isPolicer {
		hp.policerCapActive = true
		hp.fecPolicerCapUntil = w.now.Add(15 * time.Second)
		hp.fecPolicerCapPct = policerFECCapPctLocked(hp)
	}
	if rttCongested {
		p.enterBBRDrainLocked(hp, w, "rtt-bloat", capBase, true, coldBulkResume, tuneChg)
		return true
	}
	newMbps := bpsToMbps(hp.effectiveTargetBps)
	reason := "plateau"
	if isPolicer {
		reason = "policer-knee"
	}
	hp.lastLoggedTargetMbps = newMbps
	*tuneChg = autoTuneChange{
		oldMbps: oldMbps, newMbps: newMbps, reason: reason,
		srttMs: hp.lastSRTTMs, delivMbps: bpsToMbps(w.deliveredBps), loss: w.sampleLoss,
	}
	return false
}

func (p *PacedPacketConn) stepProbeUpLocked(hp *hostPacer, w *windowState, coldBulkResume bool, tuneChg *autoTuneChange) bool {
	if w.curSentWireBps > hp.probeUpMaxSentBps {
		hp.probeUpMaxSentBps = w.curSentWireBps
	}
	skipDur := 60 * time.Millisecond
	if hp.lastSRTTMs > 0 {
		skipDur = clampDuration(time.Duration(hp.lastSRTTMs)*time.Millisecond, 60*time.Millisecond, 200*time.Millisecond)
	}
	if w.estBottleWireBps > 0 && w.isBulkWindow && w.now.Sub(hp.probeStartAt) >= skipDur {
		hp.probeUpDelivSum += w.estBottleWireBps
		hp.probeUpDelivCnt++
	}
	upDur := 350 * time.Millisecond
	if hp.lastSRTTMs > 0 {
		upDur = clampDuration(time.Duration(hp.lastSRTTMs)*3*time.Millisecond, 350*time.Millisecond, 1000*time.Millisecond)
	}
	if hp.burstPolicer.detected && hp.knownWireCapBps > 0 && w.now.Sub(hp.burstPolicer.detectedAt) < 5*time.Minute {
		probeWire := hp.effectiveTargetBps * hp.probeGain
		if probeWire > hp.burstPolicer.steadyCapBps*1.05 {
			extra := max(probeWire-hp.burstPolicer.steadyCapBps, 1)
			drainSec := hp.burstPolicer.estBucketBytes / extra
			minUp := clampDuration(time.Duration(drainSec*1000)*time.Millisecond, 500*time.Millisecond, 2500*time.Millisecond)
			if minUp > upDur {
				upDur = minUp
			}
		}
	}
	rttCongested := w.srttInflated && !w.losslessRate && !w.reverseOnlyRTT
	if !rttCongested && w.now.Sub(hp.probeStartAt) < upDur {
		return false
	}

	avgUp := w.estBottleWireBps
	if hp.probeUpDelivCnt > 0 {
		avgUp = hp.probeUpDelivSum / float64(hp.probeUpDelivCnt)
	}
	accepted, isPolicer := hp.fate.JudgeProbe(hp.probeGain, avgUp, hp.probeCruiseDelivEWMA, rttCongested, w.now)
	pushedTarget := hp.probeUpMaxSentBps > 0 && hp.probeUpMaxSentBps >= hp.effectiveTargetBps*0.85
	highPhysLoss := w.peerLossFresh && hp.peerRawLoss >= 0.15
	fecSaturatedRandom := hp.extFEC.Load() && hp.randomLossProven && hp.randomLossEst >= 0.30 &&
		int(hp.activeFECPct.Load()) >= p.maxFECPctForHost(hp)-5 &&
		!w.rtoDominated && (!highPhysLoss || hp.peerRawLoss < hp.randomLossEst+0.12)
	sampleLossBad := w.sampleLoss >= 0.12
	if fecSaturatedRandom {
		sampleLossBad = w.sampleLoss >= 0.45
	}
	probeLossBad := w.rtoDominated || sampleLossBad ||
		(!fecSaturatedRandom && w.retransLoss >= 0.15 && (!hp.randomLossProven || w.retransLoss > hp.randomLossEst+0.08))
	recentFECDown := hp.extFEC.Load() && !hp.lastFECDownAt.IsZero() && w.now.Sub(hp.lastFECDownAt) <= 5*time.Second
	if accepted && probeLossBad {
		accepted = false
		if !rttCongested && pushedTarget && !highPhysLoss && !recentFECDown && (w.rtoDominated || w.sampleLoss >= 0.20 || w.retransLoss >= 0.15) {
			isPolicer = true
		}
	}
	appLimitedUp := hp.probeUpMaxSentBps > 0 && hp.probeUpMaxSentBps < hp.effectiveTargetBps*0.85
	noisyHighLossUp := hp.extFEC.Load() && hp.randomLossProven && hp.randomLossEst >= 0.12 && highPhysLoss && hp.peerRawLoss < hp.randomLossEst+0.15
	if isPolicer && (appLimitedUp || recentFECDown || noisyHighLossUp) {
		isPolicer = false
	}

	hp.probingUp = false
	hp.probeSubState = probeCruise
	hp.probeGain = 1.0
	if accepted {
		p.acceptProbeUpLocked(hp, w, avgUp, tuneChg)
		return false
	}
	return p.rejectProbeUpLocked(hp, w, avgUp, rttCongested, isPolicer, highPhysLoss, recentFECDown, coldBulkResume, tuneChg)
}

func (p *PacedPacketConn) stepBBRProbeBWLocked(hp *hostPacer, w *windowState, estBottleSendBps float64, cleanCond, coldBulkResume bool, fecChg *fecChange, tuneChg *autoTuneChange) bool {
	if cleanCond {
		hp.hasCleanBaseline = true
		hp.cleanLossStreak = 0
	}
	srttFalling := hp.prevNetSRTTMs > 0 && w.netSRTT > 0 && w.netSRTT < hp.prevNetSRTTMs-10
	alreadyBelowBottle := w.curSentWireBps > 0 && w.estBottleWireBps > 0 && w.curSentWireBps <= w.estBottleWireBps*0.95
	canBackoff := !srttFalling && !alreadyBelowBottle
	hasLoadForBackoff := w.continuousFlow && (w.estBottleWireBps > 0 || w.curSentWireBps >= w.floorBps)
	coldNoAckBurst := (w.estBottleWireBps < w.floorBps || (w.curSentWireBps > 0 && w.estBottleWireBps < w.curSentWireBps*0.15)) && w.sampleLoss < 0.05 && !w.rtoDominated
	lossyExtLink := hp.extFEC.Load() && w.peerLossFresh && hp.peerRawLoss >= 0.15
	mildBloatTrigger := hp.rttBloatStreak >= 2 && (w.estBottleWireBps == 0 || w.curSentWireBps > estBottleSendBps*1.04)
	if lossyExtLink || coldBulkResume {
		mildBloatTrigger = hp.rttBloatStreak >= 4 && (w.estBottleWireBps == 0 || w.curSentWireBps > estBottleSendBps*1.25 || (w.hasTrend && w.rttSlope > 8.0))
	}
	if !w.losslessRate && !w.originLimited && hp.probeSubState != probeRTT && hp.probeSubState != probeDown &&
		w.isBulkWindow && hasLoadForBackoff && canBackoff &&
		(!coldNoAckBurst || hp.rttBloatStreak >= 3) &&
		((w.srttSevere && (w.estBottleWireBps == 0 || w.curSentWireBps > estBottleSendBps*1.12)) || mildBloatTrigger) {
		if coldNoAckBurst && w.estBottleWireBps < w.floorBps {
			p.enterBBRDrainLocked(hp, w, "queue-bloat", 0, false, coldBulkResume, tuneChg)
		} else {
			bottle := w.estBottleWireBps
			if (!w.srttInflated || bottle < w.floorBps) && hp.peakDelivWireBps > bottle {
				bottle = hp.peakDelivWireBps
			}
			p.enterBBRDrainLocked(hp, w, "queue-bloat", bottle, true, coldBulkResume, tuneChg)
		}
		return true
	}

	switch hp.probeSubState {
	case probeCruise:
		p.stepProbeCruiseLocked(hp, w)
	case probeDown:
		return p.stepProbeDownLocked(hp, w, coldBulkResume, fecChg, tuneChg)
	case probeRTT:
		p.stepProbeRTTLocked(hp, w, tuneChg)
	case probeUp:
		return p.stepProbeUpLocked(hp, w, coldBulkResume, tuneChg)
	}
	return false
}

func (hp *hostPacer) observeBurstPolicerLocked(w *windowState, obsSamples, obsLost uint64) (triggered bool, steadyCapBps float64) {
	ep := &hp.burstPolicer
	inProbeUp := hp.bbrState == bbrProbeBW && hp.probeSubState == probeUp
	inStartup := hp.bbrState == bbrStartup
	inCruiseEp := hp.bbrState == bbrProbeBW && hp.probeSubState == probeCruise && ep.episodeActive
	if !inStartup && !inProbeUp && !inCruiseEp {
		return false, 0
	}

	obsLoss := max(w.retransLoss, w.sampleLoss)
	if obsSamples >= 16 {
		if f := float64(obsLost) / float64(obsSamples); f > obsLoss {
			obsLoss = f
		}
	}
	if w.peerLossFresh && hp.peerRawLoss > obsLoss {
		obsLoss = hp.peerRawLoss
	}
	stepLoss := obsLoss
	if hp.randomLossProven {
		stepLoss = max(obsLoss-hp.randomLossEst, 0)
	}

	// Phase 1: Track short high-delivery burst episode while loss stays below the step threshold.
	if stepLoss < 0.15 && w.isBulkWindow && w.estBottleWireBps >= w.floorBps {
		if !ep.episodeActive {
			ep.episodeActive = true
			ep.episodeStartAt = w.now
			ep.peakDelivBps = w.estBottleWireBps
			ep.peakDelivAt = w.now
			ep.peakSendBps = w.curSentWireBps
			ep.burstBytes = w.estBottleWireBps * w.elapsedSec
			ep.cliffStreak = 0
			ep.cliffDelivSum = 0
			ep.cliffDelivCnt = 0
			ep.cliffStartAt = time.Time{}
			return false, 0
		}
		if w.now.Sub(ep.episodeStartAt) > 4*time.Second && ep.cliffStreak == 0 {
			// High rate sustained cleanly >4s: genuine high-bandwidth path, not a burst bucket.
			ep.resetEpisode()
			return false, 0
		}
		if w.estBottleWireBps > ep.peakDelivBps {
			ep.peakDelivBps = w.estBottleWireBps
			ep.peakDelivAt = w.now
		}
		if w.curSentWireBps > ep.peakSendBps {
			ep.peakSendBps = w.curSentWireBps
		}
		ep.burstBytes += w.estBottleWireBps * w.elapsedSec
		ep.cliffStreak = 0
		ep.cliffDelivSum = 0
		ep.cliffDelivCnt = 0
		ep.cliffStartAt = time.Time{}
		return false, 0
	}

	// Phase 2: Detect step physical loss (>15%) + >=2.0x delivery cliff after burst exhaustion.
	if !ep.episodeActive || ep.peakDelivBps < w.floorBps*2.0 {
		return false, 0
	}
	inWindow := w.now.Sub(ep.episodeStartAt) >= 250*time.Millisecond && w.now.Sub(ep.peakDelivAt) <= 3500*time.Millisecond
	highSend := (w.isBulkWindow || w.retransLoss >= 0.35) &&
		w.curSentWireBps >= w.estBottleWireBps*1.45 &&
		(w.curSentWireBps >= hp.wireBps*0.60 || (ep.peakSendBps > 0 && w.curSentWireBps >= ep.peakSendBps*0.60))
	stepCliff := stepLoss > 0.15 &&
		(w.sampleLoss >= 0.12 || w.retransLoss >= 0.15 || (w.peerLossFresh && hp.peerRawLoss > 0.15)) &&
		w.estBottleWireBps <= ep.peakDelivBps/2.0
	if !inWindow || !highSend || !stepCliff {
		if w.now.Sub(ep.peakDelivAt) > 3500*time.Millisecond {
			ep.resetEpisode()
		}
		return false, 0
	}
	if ep.cliffStreak == 0 {
		ep.cliffStartAt = w.now
	}
	ep.cliffStreak++
	steadySample := max(w.estBottleWireBps, w.floorBps)
	ep.cliffDelivSum += steadySample
	ep.cliffDelivCnt++
	if ep.cliffStreak < 2 {
		return false, 0
	}

	steadyCap := ep.cliffDelivSum / float64(ep.cliffDelivCnt)
	if w.estBottleWireBps >= w.floorBps && steadySample < steadyCap {
		// The first cliff window often straddles burst-bucket exhaustion (mixing
		// burst-rate tail with steady-rate delivery); prefer the lower settled
		// post-exhaustion sample when it carries real delivery.
		steadyCap = steadySample
	}
	steadyCap = clampFloat64(steadyCap, w.floorBps, w.probeMax)
	burstDur := ep.cliffStartAt.Sub(ep.episodeStartAt).Seconds()
	if burstDur <= 0 {
		burstDur = ep.peakDelivAt.Sub(ep.episodeStartAt).Seconds()
	}
	if burstDur < 0.1 {
		burstDur = 0.1
	}
	estBucket := max(ep.burstBytes-steadyCap*burstDur, (ep.peakDelivBps-steadyCap)*burstDur)
	ep.detected = true
	ep.steadyCapBps = steadyCap
	ep.estBucketBytes = clampFloat64(estBucket, 64*1024, 128*1024*1024)
	ep.detectedAt = w.now
	ep.confirmCount++
	ep.resetEpisode()
	return true, steadyCap
}

func (p *PacedPacketConn) runBBRStateMachineLocked(hp *hostPacer, w *windowState, cleanCond bool, fecChg *fecChange, tuneChg *autoTuneChange) {
	var obsSamples, obsLost uint64
	if hp.peerRawLossValid && hp.peerWinInit {
		dExp := hp.peerRawExp - hp.peerWinExp
		dLost := hp.peerRawLost - hp.peerWinLost
		if dExp >= 16 && dExp < 1_000_000 {
			if int32(dLost) < 0 {
				dLost = 0
			} else if dLost > dExp {
				dLost = dExp
			}
			obsSamples = uint64(dExp)
			obsLost = uint64(dLost)
			hp.peerWinExp = hp.peerRawExp
			hp.peerWinLost = hp.peerRawLost
		}
	}
	if obsSamples == 0 && !hp.peerRawLossValid && !w.isQueueCongested {
		obsSamples = w.total
		obsLost = w.snap.winRetrans
	}
	var curPhase pacePhase = phaseCruise
	switch {
	case w.wasInDrain || w.inDrain || hp.probeSubState == probeDown:
		curPhase = phaseDown
	case hp.bbrState == bbrStartup || hp.probeSubState == probeUp || hp.probingUp:
		curPhase = phaseUp
	}
	if obsSamples > 0 {
		hp.fate.Record(curPhase, obsSamples, obsLost, w.now)
	}
	hp.randomLossEst, hp.randomLossProven = hp.fate.RandomLoss(w.now)
	if !hp.randomLossProven && hp.bbrState == bbrStartup && hp.peerRawLossValid && !w.srttInflated && !hp.congested {
		hp.randomLossEst = hp.peerRawLoss
	}
	estBottleSendBps := w.estBottleWireBps
	if w.curSentWireBps > 0 && estBottleSendBps > w.curSentWireBps*1.05 {
		estBottleSendBps = w.curSentWireBps * 1.05
	}
	warmDur := 1200 * time.Millisecond
	if hp.minSRTTMs > 0 {
		warmDur = clampDuration(time.Duration(hp.minSRTTMs)*8*time.Millisecond, 1200*time.Millisecond, 2500*time.Millisecond)
	}
	coldBulkResume := !hp.bulkResumedAt.IsZero() && w.now.Sub(hp.bulkResumedAt) < warmDur

	if triggered, steadyCap := hp.observeBurstPolicerLocked(w, obsSamples, obsLost); triggered {
		hp.bwFilter.Reset(w.now, steadyCap)
		hp.peakDelivWireBps = steadyCap
		hp.peakDelivAt = w.now
		hp.probeCruiseDelivEWMA = steadyCap
		if hp.burstLearnedBps > steadyCap {
			hp.burstLearnedBps = steadyCap
		}
		if hp.maxDeliveredBps > steadyCap {
			hp.maxDeliveredBps = steadyCap
		}
		hp.policerCapActive = true
		hp.fecPolicerCapUntil = w.now.Add(20 * time.Second)
		capPct := policerFECCapPctLocked(hp)
		hp.fecPolicerCapPct = capPct
		if curPct := int(hp.activeFECPct.Load()); curPct > capPct {
			p.setActiveFECLocked(hp, capPct)
			*fecChg = fecChange{oldPct: curPct, newPct: capPct, reason: "policer-cap", loss: w.sampleLoss}
		}
		p.enterBBRDrainLocked(hp, w, "burst-policer", steadyCap, false, coldBulkResume, tuneChg)
		return
	}

	var queueBackedOff bool
	switch hp.bbrState {
	case bbrStartup:
		queueBackedOff = p.stepBBRStartupLocked(hp, w, estBottleSendBps, obsSamples, obsLost, cleanCond, coldBulkResume, fecChg, tuneChg)
	case bbrDrain:
		queueBackedOff = p.stepBBRDrainLocked(hp, w, tuneChg)
	case bbrProbeBW:
		queueBackedOff = p.stepBBRProbeBWLocked(hp, w, estBottleSendBps, cleanCond, coldBulkResume, fecChg, tuneChg)
	}
	if !queueBackedOff {
		p.updateWireBpsLocked(hp)
	}
}

func (p *PacedPacketConn) tryLegacyQueueBackoffLocked(hp *hostPacer, w *windowState, tuneChg *autoTuneChange) bool {
	srttFalling := hp.prevNetSRTTMs > 0 && w.netSRTT > 0 && w.netSRTT < hp.prevNetSRTTMs-10
	alreadyBelowBottle := w.curSentWireBps > 0 && w.estBottleWireBps > 0 && w.curSentWireBps <= w.estBottleWireBps*0.95
	canBackoff := (!w.inDrain || (hp.backoffSRTTMs > 0 && w.netSRTT > hp.backoffSRTTMs+50)) && !srttFalling && !alreadyBelowBottle
	overConfiguredCold := w.hasSessTelemetry && hp.appliedWnd >= 512 && hp.lossEWMA < 0.15 && w.estBottleWireBps > 0 &&
		w.curSentWireBps > w.estBottleWireBps*1.55 && hp.minSRTTMs > 0 && w.netSRTT > hp.minSRTTMs+60+w.varPad

	if w.losslessRate || !w.isBulkWindow || !canBackoff ||
		!((w.srttSevere && (w.estBottleWireBps == 0 || w.curSentWireBps > w.estBottleWireBps*1.12)) ||
			overConfiguredCold ||
			(hp.rttBloatStreak >= 2 && (w.estBottleWireBps == 0 || w.curSentWireBps > w.estBottleWireBps*1.02))) {
		return false
	}

	if w.inDrain && hp.backoffSRTTMs > 0 && w.netSRTT > hp.backoffSRTTMs+50 {
		hp.drainGain = 0.25
		hp.drainUntil = w.now.Add(1500 * time.Millisecond)
		hp.backoffUntil = hp.drainUntil
		hp.backoffSRTTMs = w.netSRTT
		hp.rttBloatStreak = 0
		if hp.tokens > 0 {
			hp.tokens = 0
		}
		p.updateWireBpsLocked(hp)
		p.syncKCPBucketLocked(hp, true)
		return true
	}
	if w.srttSevere && !hp.backoffUntil.IsZero() && w.now.Sub(hp.backoffUntil) < 1500*time.Millisecond {
		if hp.minSRTTMs > 0 && w.netSRTT > hp.minSRTTMs*3 {
			hp.drainGain = 0.25
		} else {
			hp.drainGain = 0.50
		}
		hp.drainUntil = w.now.Add(800 * time.Millisecond)
		hp.backoffUntil = hp.drainUntil
		hp.backoffSRTTMs = w.netSRTT
		hp.rttBloatStreak = 0
		if hp.tokens > 0 {
			hp.tokens = 0
		}
		p.updateWireBpsLocked(hp)
		p.syncKCPBucketLocked(hp, true)
		return true
	}

	refWire := max(hp.peakDelivWireBps, w.estBottleWireBps)
	if refWire <= 0 {
		refWire = hp.effectiveTargetBps * 0.85
	}
	if hp.knownWireCapBps > 0 && refWire >= hp.knownWireCapBps*0.85 && refWire <= hp.knownWireCapBps*1.15 {
		if hp.capConfirmCount < 3 {
			hp.capConfirmCount++
		}
	} else {
		hp.capConfirmCount = 1
	}
	newTarget := refWire * 0.98
	if newTarget >= hp.effectiveTargetBps*0.98 {
		newTarget = hp.effectiveTargetBps * 0.96
	}
	newTarget = max(newTarget, w.floorBps)
	oldMbps := bpsToMbps(hp.effectiveTargetBps)
	newMbps := bpsToMbps(newTarget)
	hp.effectiveTargetBps = newTarget
	hp.knownWireCapBps = max(refWire, w.floorBps)

	gain, drainDur, _ := hp.computeBBRDrainTimingLocked("queue-bloat", w.netSRTT, w.srttInflated, false, false)
	hp.drainGain = gain
	hp.drainUntil = w.now.Add(drainDur)
	hp.congested = true
	hp.probingUp = false
	hp.plateauStreak = 0
	hp.kneeStreak = 0
	hp.rttBloatStreak = 0
	hp.clearFECProbeLocked()
	hp.backoffUntil = hp.drainUntil
	hp.backoffSRTTMs = w.netSRTT
	hp.cruiseUntil = w.now.Add(clampDuration(drainDur+time.Duration(hp.capConfirmCount)*6*time.Second, 6*time.Second, 14*time.Second))
	hp.fecHoldUntil = w.now.Add(max(drainDur+time.Second, 2*time.Second))
	if hp.tokens > 0 {
		hp.tokens = 0
	}
	p.updateWireBpsLocked(hp)
	p.syncKCPBucketLocked(hp, true)
	hp.lastLoggedTargetMbps = newMbps
	if newMbps < oldMbps-0.5 {
		*tuneChg = autoTuneChange{
			oldMbps: oldMbps, newMbps: newMbps, reason: "queue-bloat",
			srttMs: hp.lastSRTTMs, delivMbps: bpsToMbps(w.deliveredBps), loss: w.sampleLoss,
		}
	}
	return true
}

func (p *PacedPacketConn) stepLegacyCleanProbeLocked(hp *hostPacer, w *windowState, settleDur time.Duration, maxDeliveredWireBps float64, cleanCond bool, tuneChg *autoTuneChange) {
	if cleanCond {
		hp.hasCleanBaseline = true
		hp.cleanLossStreak = 0
	}
	hp.kneeStreak = 0
	if !w.now.After(hp.cruiseUntil) {
		return
	}
	effDeliv := max(w.deliveredBps, hp.deliveryEWMA)
	capSettled := false
	if hp.knownWireCapBps > 0 && hp.probingUp && !hp.lastProbeAt.IsZero() && w.now.Sub(hp.lastProbeAt) >= settleDur {
		if w.estBottleWireBps > hp.knownWireCapBps*1.03 && (hp.minSRTTMs == 0 || w.netSRTT <= (hp.minSRTTMs*112)/100+10) {
			hp.knownWireCapBps = 0
			hp.capConfirmCount = 0
		} else if (hp.effectiveTargetBps > hp.knownWireCapBps*1.02 && hp.minSRTTMs > 0 && w.netSRTT > (hp.minSRTTMs*112)/100+12) ||
			(hp.effectiveTargetBps > hp.knownWireCapBps*1.15 && w.estBottleWireBps > 0 && w.estBottleWireBps <= hp.knownWireCapBps*1.03) {
			hp.effectiveTargetBps = max(hp.knownWireCapBps*0.96, w.floorBps)
			hp.probingUp = false
			if hp.capConfirmCount < 3 {
				hp.capConfirmCount++
			}
			hp.cruiseUntil = w.now.Add(10 * time.Second)
			p.updateWireBpsLocked(hp)
			capSettled = true
		}
	} else if hp.knownWireCapBps == 0 && hp.probingUp && !hp.lastProbeAt.IsZero() && w.now.Sub(hp.lastProbeAt) >= settleDur {
		if hp.minSRTTMs > 0 && w.netSRTT > (hp.minSRTTMs*112)/100+12 && (hp.prevProbeDelivBps <= 0 || effDeliv <= hp.prevProbeDelivBps*1.04) {
			snapped := hp.prevSafeTargetBps
			if w.estBottleWireBps > 0 {
				if botCap := w.estBottleWireBps * 0.96; snapped <= 0 || botCap < snapped {
					snapped = botCap
				}
			}
			hp.effectiveTargetBps = max(snapped, w.floorBps)
			hp.knownWireCapBps = max(hp.effectiveTargetBps, w.estBottleWireBps) * 1.02
			hp.capConfirmCount = 1
			hp.probingUp = false
			hp.cruiseUntil = w.now.Add(8 * time.Second)
			p.updateWireBpsLocked(hp)
			capSettled = true
		}
	}
	probeSpacing := settleDur / 2
	if hp.knownWireCapBps > 0 {
		probeSpacing = max(settleDur*2, time.Second)
	} else if hp.probingUp && hp.prevProbeDelivBps > 0 && (effDeliv <= hp.prevProbeDelivBps*1.04 || (hp.minSRTTMs > 0 && w.netSRTT > (hp.minSRTTMs*108)/100+8)) {
		probeSpacing = settleDur
	}
	if !capSettled && cleanCond && w.isBulkWindow && hp.probingUp && !hp.lastProbeAt.IsZero() && w.now.Sub(hp.lastProbeAt) >= settleDur &&
		maxDeliveredWireBps > 0 && hp.effectiveTargetBps > maxDeliveredWireBps*1.20 {
		hp.plateauStreak++
		if hp.plateauStreak >= 3 {
			locked := clampFloat64(maxDeliveredWireBps*1.05, w.floorBps, w.probeMax)
			oldMbps := bpsToMbps(hp.effectiveTargetBps)
			newMbps := bpsToMbps(locked)
			hp.effectiveTargetBps = locked
			hp.probingUp = false
			hp.plateauStreak = 0
			hp.cruiseUntil = w.now.Add(4 * time.Second)
			hp.knownWireCapBps = maxDeliveredWireBps * 1.02
			hp.lastLoggedTargetMbps = newMbps
			*tuneChg = autoTuneChange{
				oldMbps: oldMbps, newMbps: newMbps, reason: "plateau",
				srttMs: hp.lastSRTTMs, delivMbps: bpsToMbps(w.deliveredBps), loss: w.sampleLoss,
			}
		}
	} else if !capSettled && effDeliv >= w.admitRef*0.78 && hp.effectiveTargetBps < w.probeMax &&
		(hp.lastProbeAt.IsZero() || w.now.Sub(hp.lastProbeAt) >= probeSpacing) {
		hp.plateauStreak = 0
		hp.prevSafeTargetBps = hp.effectiveTargetBps
		gain := 1.08
		if hp.knownWireCapBps == 0 {
			if !cleanCond {
				gain = 1.15
			} else if maxDeliveredWireBps == 0 || hp.effectiveTargetBps <= maxDeliveredWireBps*1.12 {
				gain = 1.22
			}
		}
		nextEff := min(hp.effectiveTargetBps*gain, w.probeMax)
		if nextEff > hp.effectiveTargetBps {
			oldMbps := bpsToMbps(hp.effectiveTargetBps)
			newMbps := bpsToMbps(nextEff)
			hp.effectiveTargetBps = nextEff
			hp.probingUp = true
			hp.policerCapActive = false
			hp.lastProbeAt = w.now
			hp.prevProbeDelivBps = effDeliv
			if hp.knownWireCapBps > 0 && w.estBottleWireBps > hp.knownWireCapBps*1.04 {
				hp.knownWireCapBps = 0
			}
			if hp.lastLoggedTargetMbps == 0 || newMbps-hp.lastLoggedTargetMbps >= 50.0 || nextEff >= w.probeMax*0.999 {
				hp.lastLoggedTargetMbps = newMbps
				*tuneChg = autoTuneChange{
					oldMbps: oldMbps, newMbps: newMbps, reason: "probe",
					srttMs: hp.lastSRTTMs, delivMbps: bpsToMbps(w.deliveredBps), loss: w.sampleLoss,
				}
			}
		}
	} else if hp.lastProbeAt.IsZero() || w.now.Sub(hp.lastProbeAt) >= settleDur {
		hp.plateauStreak = 0
	}
}

func (p *PacedPacketConn) stepLegacyKneeBackoffLocked(hp *hostPacer, w *windowState, maxDeliveredWireBps float64, tuneChg *autoTuneChange) {
	hp.kneeStreak++
	if hp.kneeStreak < 2 {
		return
	}
	hp.kneeStreak = 0
	isRTTOnly := w.srttInflated && w.sampleLoss < 0.02
	kneeBps := hp.effectiveTargetBps * 0.90
	if !isRTTOnly {
		kneeBps = hp.effectiveTargetBps * 0.88
		if maxDeliveredWireBps > 0 {
			kneeBps = min(kneeBps, maxDeliveredWireBps*0.92)
		} else if hp.prevSafeTargetBps > 0 {
			kneeBps = min(kneeBps, hp.prevSafeTargetBps*0.92)
		}
	}
	kneeBps = max(kneeBps, hp.effectiveTargetBps*0.78)
	if hp.peakDelivWireBps > 0 {
		if peakFloor := hp.peakDelivWireBps * 0.88; peakFloor < hp.effectiveTargetBps && kneeBps < peakFloor {
			kneeBps = peakFloor
		}
	}
	kneeFloor := w.floorBps
	if !w.srttInflated && !(w.deliveredBps > 0 && w.deliveredBps < hp.ceilingTargetBps*0.85) &&
		hp.effectiveTargetBps >= hp.ceilingTargetBps && hp.ceilingTargetBps > kneeFloor {
		kneeFloor = hp.ceilingTargetBps
	}
	kneeBps = clampFloat64(kneeBps, kneeFloor, w.probeMax)

	oldMbps := bpsToMbps(hp.effectiveTargetBps)
	newMbps := bpsToMbps(kneeBps)
	hp.effectiveTargetBps = kneeBps
	if maxDeliveredWireBps > hp.effectiveTargetBps {
		if w.hasSessTelemetry && w.frameFac*w.fecFac > 0 {
			hp.maxDeliveredBps = hp.effectiveTargetBps / (w.frameFac * w.fecFac)
		} else {
			hp.maxDeliveredBps = hp.effectiveTargetBps
		}
	}
	hp.probingUp = false
	hp.plateauStreak = 0
	hp.cleanLossStreak = 0
	hp.lastCleanLossAt = w.now
	if hp.tokens > 0 {
		hp.tokens = 0
	}
	reason := "policer-knee"
	if isRTTOnly {
		reason = "rtt-bloat"
		hp.cruiseUntil = w.now.Add(2 * time.Second)
		hp.fecHoldUntil = w.now.Add(1 * time.Second)
	} else {
		if hp.capConfirmCount < 3 {
			hp.capConfirmCount++
		}
		hp.cruiseUntil = w.now.Add(min(time.Duration(hp.capConfirmCount)*4*time.Second, 12*time.Second))
		hp.fecHoldUntil = w.now.Add(1500 * time.Millisecond)
		hp.knownWireCapBps = max(kneeBps, maxDeliveredWireBps) * 1.02
	}
	p.updateWireBpsLocked(hp)
	p.syncKCPBucketLocked(hp, true)
	hp.lastLoggedTargetMbps = newMbps
	*tuneChg = autoTuneChange{
		oldMbps: oldMbps, newMbps: newMbps, reason: reason,
		srttMs: hp.lastSRTTMs, delivMbps: bpsToMbps(w.deliveredBps), loss: w.sampleLoss,
	}
}

func (p *PacedPacketConn) runLegacyAutoTuneLocked(hp *hostPacer, w *windowState, cleanCond bool, tuneChg *autoTuneChange) bool {
	settleDur := 350 * time.Millisecond
	if hp.lastSRTTMs > 0 {
		settleDur = clampDuration(time.Duration(hp.lastSRTTMs)*2*time.Millisecond, 350*time.Millisecond, 750*time.Millisecond)
	}
	if p.tryLegacyQueueBackoffLocked(hp, w, tuneChg) {
		return true
	}
	maxDeliveredWireBps := hp.maxDeliveredBps
	if w.hasSessTelemetry {
		maxDeliveredWireBps *= w.frameFac * w.fecFac
	}
	lossyProbeCond := !w.inDrain && w.hasSessTelemetry && hp.minSRTTMs > 0 && (!w.srttInflated || w.losslessRate) && !hp.congested && !hp.policerCapActive &&
		w.sampleLoss < 0.25 && hp.lossEWMA < 0.25 && w.continuousFlow && w.deliveredBps > 0 && w.now.After(hp.cruiseUntil)

	if cleanCond || lossyProbeCond {
		p.stepLegacyCleanProbeLocked(hp, w, settleDur, maxDeliveredWireBps, cleanCond, tuneChg)
		return false
	}
	if !w.inDrain && w.now.After(hp.cruiseUntil) && w.isBulkWindow && hp.hasCleanBaseline &&
		(hp.probingUp || (hp.effectiveTargetBps > hp.ceilingTargetBps && (hp.lastCleanLossAt.IsZero() || w.now.Sub(hp.lastCleanLossAt) >= max(settleDur*2, 1200*time.Millisecond)))) &&
		(w.sampleLoss >= 0.02 || (w.srttInflated && !w.losslessRate)) {
		p.stepLegacyKneeBackoffLocked(hp, w, maxDeliveredWireBps, tuneChg)
		return false
	}
	hp.kneeStreak = 0
	if hp.hasCleanBaseline && w.isBulkWindow && !hp.probingUp && w.sampleLoss >= 0.02 {
		needStreak := 3
		if w.sampleLoss >= 0.05 {
			needStreak = 2
		}
		if (hp.fecHoldUntil.IsZero() || !w.now.Before(hp.fecHoldUntil)) &&
			(hp.lastCleanLossAt.IsZero() || w.now.Sub(hp.lastCleanLossAt) >= 250*time.Millisecond) {
			hp.lastCleanLossAt = w.now
			hp.cleanLossStreak++
			if hp.cleanLossStreak >= needStreak {
				hp.hasCleanBaseline = false
				if !hp.policerCapActive && hp.capConfirmCount == 0 {
					hp.knownWireCapBps = 0
				}
			}
		}
	}
	return false
}
