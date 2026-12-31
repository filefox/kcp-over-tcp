package tunnel

import (
	"math"
	"time"

	kcp "github.com/xtaci/kcp-go/v5"
)

func sampleSessionsTelemetry(sessBuf []*kcp.UDPSession, activeMask []bool, teleBuf []kcp.SessionTelemetry) (avgSRTT, maxRTTVar int32) {
	var sumSRTT, cntSRTT int64
	var activeSRTTs [16]int32
	var activeRTTVars [16]int32
	var cntActiveSRTT int
	var minActiveSRTT, maxActiveSRTT int32
	for i, sess := range sessBuf {
		tm := sess.GetTelemetry()
		teleBuf[i] = tm
		if tm.SRTTMs <= 0 {
			continue
		}
		sumSRTT += int64(tm.SRTTMs)
		cntSRTT++
		if tm.RTTVarMs > maxRTTVar {
			maxRTTVar = tm.RTTVarMs
		}
		if activeMask[i] && cntActiveSRTT < len(activeSRTTs) {
			activeSRTTs[cntActiveSRTT] = tm.SRTTMs
			activeRTTVars[cntActiveSRTT] = tm.RTTVarMs
			if minActiveSRTT == 0 || tm.SRTTMs < minActiveSRTT {
				minActiveSRTT = tm.SRTTMs
			}
			if tm.SRTTMs > maxActiveSRTT {
				maxActiveSRTT = tm.SRTTMs
			}
			cntActiveSRTT++
		}
	}
	if cntActiveSRTT > 0 {
		outlierCut := (minActiveSRTT*175)/100 + 40
		excludeOutliers := cntActiveSRTT >= 2 && minActiveSRTT > 0 && maxActiveSRTT > outlierCut
		var sumGood, cntGood int64
		var maxGoodVar int32
		for i := 0; i < cntActiveSRTT; i++ {
			if excludeOutliers && activeSRTTs[i] > outlierCut {
				continue
			}
			sumGood += int64(activeSRTTs[i])
			cntGood++
			if activeRTTVars[i] > maxGoodVar {
				maxGoodVar = activeRTTVars[i]
			}
		}
		if cntGood > 0 {
			return int32(sumGood / cntGood), maxGoodVar
		}
	}
	if cntSRTT > 0 {
		avgSRTT = int32(sumSRTT / cntSRTT)
	}
	return avgSRTT, maxRTTVar
}

type sessTelemetryTotals struct {
	deltaAckedBytes uint64
	deltaAckedSegs  uint64
	deltaLost       uint64
	deltaFast       uint64
	deltaEarly      uint64
	totalSenderQ    uint64
	maxQueueWaitMs  int32
}

func (hp *hostPacer) syncSessionPeerMetricsLocked(s *kcp.UDPSession, cur kcp.SessionTelemetry, dBytes, dSegs, dSessLost, dSessFast uint64, elapsedSec float64, now time.Time) {
	if elapsedSec > 0 {
		sessBps := float64(dBytes) / elapsedSec
		prevBps := hp.sessTxBps[s]
		if sessBps > prevBps {
			hp.sessTxBps[s] = sessBps
		} else {
			hp.sessTxBps[s] = 0.70*prevBps + 0.30*sessBps
		}
	}
	if ps := hp.sessPeer[s]; ps != nil {
		nowNs := now.UnixNano()
		if cur.SRTTMs > 0 {
			ps.srttMsAtomic.Store(cur.SRTTMs)
			if dBytes > 0 || dSegs > 0 {
				ps.srttSampleAtNs.Store(nowNs)
			}
		}
		if cur.RTTVarMs > 0 {
			ps.rttVarMsAtomic.Store(cur.RTTVarMs)
		}
		ps.delivBpsAtomic.Store(int64(hp.sessTxBps[s]))
		ps.stalledAtomic.Store(cur.DeadLink || (cur.InFlight > 0 && cur.MaxXmit >= 5))
		if segTot := dSegs + dSessLost + dSessFast; segTot > 0 {
			ps.txLossAccSegs += segTot
			ps.txLossAccLost += dSessLost + dSessFast
			lastAt := ps.lossSampleAtNs.Load()
			if ps.txLossAccSegs >= 16 || (ps.txLossAccSegs >= 4 && nowNs-lastAt >= int64(2*time.Second)) {
				sampleMilli := clampInt32(int32((ps.txLossAccLost*1000)/ps.txLossAccSegs), 0, 1000)
				if prevMilli := ps.lossMilliAtomic.Load(); prevMilli == 0 {
					ps.lossMilliAtomic.Store(sampleMilli)
				} else {
					ps.lossMilliAtomic.Store((prevMilli*7 + sampleMilli*3) / 10)
				}
				ps.lossSampleAtNs.Store(nowNs)
				ps.txLossAccSegs = 0
				ps.txLossAccLost = 0
			}
		}
	}
	if dBytes > 0 || dSegs > 0 || cur.SenderQueueLen > 0 {
		hp.sessLastActive[s] = now
	}
	if dBytes >= 8192 || dSegs >= 8 || cur.SenderQueueLen > 0 {
		hp.sessLastBulkAt[s] = now
	}
	hp.sessTelemetry[s] = cur
}

func (hp *hostPacer) refreshActiveSessionCountLocked(now time.Time) {
	activeSess, activeHeavy := 0, 0
	for s := range hp.sessions {
		if t := hp.sessLastActive[s]; !t.IsZero() && now.Sub(t) <= 2*time.Second {
			activeSess++
		}
		if t := hp.sessLastBulkAt[s]; !t.IsZero() && now.Sub(t) <= 2*time.Second {
			activeHeavy++
		}
	}
	switch {
	case activeHeavy > 0:
		hp.activeSessCount = activeHeavy
	case activeSess > 0:
		hp.activeSessCount = activeSess
	case hp.activeSessCount > len(hp.sessions):
		hp.activeSessCount = len(hp.sessions)
	}
}

func (hp *hostPacer) collectWindowSessionDeltasLocked(now time.Time, elapsedSec float64, sessBuf []*kcp.UDPSession, teleBuf []kcp.SessionTelemetry) sessTelemetryTotals {
	nSess := len(sessBuf)
	healthySessCount := 0
	for i, s := range sessBuf {
		if _, still := hp.sessions[s]; !still {
			continue
		}
		cur := teleBuf[i]
		if !cur.DeadLink && !(cur.InFlight > 0 && cur.MaxXmit >= 8) {
			healthySessCount++
		}
	}

	var tot sessTelemetryTotals
	for i, s := range sessBuf {
		if _, still := hp.sessions[s]; !still {
			continue
		}
		cur := teleBuf[i]
		deadOrStalled := cur.DeadLink || (cur.InFlight > 0 && cur.MaxXmit >= 8)
		if cur.SenderQueueLen > 0 {
			tot.totalSenderQ += uint64(cur.SenderQueueLen)
		}
		if cur.QueueWaitMs > tot.maxQueueWaitMs {
			tot.maxQueueWaitMs = cur.QueueWaitMs
		}
		var dBytes, dSegs, dSessLost, dSessFast uint64
		if prev, ok := hp.sessTelemetry[s]; ok {
			if cur.AckedBytes >= prev.AckedBytes {
				dBytes = cur.AckedBytes - prev.AckedBytes
			}
			if cur.AckedSegs >= prev.AckedSegs {
				dSegs = cur.AckedSegs - prev.AckedSegs
			}
			if cur.LostSegs >= prev.LostSegs {
				dSessLost = cur.LostSegs - prev.LostSegs
			}
			if cur.FastRetransSegs >= prev.FastRetransSegs {
				dSessFast = cur.FastRetransSegs - prev.FastRetransSegs
			}
			if cur.EarlyRetransSegs >= prev.EarlyRetransSegs {
				tot.deltaEarly += cur.EarlyRetransSegs - prev.EarlyRetransSegs
			}
		} else {
			dBytes = cur.AckedBytes
			dSegs = cur.AckedSegs
			dSessLost = cur.LostSegs
			dSessFast = cur.FastRetransSegs
			tot.deltaEarly += cur.EarlyRetransSegs
		}
		tot.deltaAckedBytes += dBytes
		tot.deltaAckedSegs += dSegs
		if !(nSess > 1 && healthySessCount > 0 && deadOrStalled && dSegs == 0 && dBytes == 0) {
			tot.deltaLost += dSessLost
		}
		tot.deltaFast += dSessFast
		hp.syncSessionPeerMetricsLocked(s, cur, dBytes, dSegs, dSessLost, dSessFast, elapsedSec, now)
	}
	hp.refreshActiveSessionCountLocked(now)
	return tot
}

type windowState struct {
	now              time.Time
	nowNs            int64
	snap             txWindowSnap
	total            uint64
	elapsedSec       float64
	hasSessTelemetry bool
	avgSRTT          int32
	netSRTT          int32
	maxRTTVar        int32
	varPad           int32
	rttSlope         float64
	hasTrend         bool
	smallPktWin      bool
	srttInflated     bool
	srttSevere       bool
	wasInDrain       bool
	inDrain          bool
	curTxBps         float64
	curSentWireBps   float64
	deliveredBps     float64
	ewmaDelivWireBps float64
	estBottleWireBps float64
	frameFac         float64
	fecFac           float64
	retransLoss      float64
	sampleLoss       float64
	overloadLossSamp float64
	deltaLost        uint64
	rtoDominated     bool
	peerLossFresh    bool
	losslessRTT      bool
	fecCovered       bool
	losslessRate     bool
	reverseOnlyRTT   bool
	isQueueCongested bool
	isPureEOFDrain   bool
	isBulkWindow     bool
	isAppLimited     bool
	originLimited    bool
	continuousFlow   bool
	floorBps         float64
	probeMax         float64
	admitRef         float64
}

func (hp *hostPacer) computeRTTVariancePadLocked(prevMinSRTT, maxRTTVar int32) int32 {
	if maxRTTVar <= 0 {
		return 0
	}
	if hp.lossEWMA >= 0.15 || (hp.peerRawLossValid && hp.peerRawLoss >= 0.10) {
		maxPad := int32(45)
		if prevMinSRTT > 135 {
			maxPad = min(prevMinSRTT/3, 85)
		}
		return min(maxRTTVar, maxPad)
	}
	if maxRTTVar > 20 {
		maxPad := int32(30)
		if prevMinSRTT > 150 {
			maxPad = min(prevMinSRTT/5, 50)
		}
		return min(maxRTTVar/3, maxPad)
	}
	return 0
}

func (p *PacedPacketConn) evaluateWindowRTTLocked(hp *hostPacer, w *windowState, totalSenderQ uint64) {
	var localQueueMs int32
	if totalSenderQ > 0 && hp.wireBps > 0 {
		pktWireB := p.segPayloadB + float64(kcpMinHeader) + float64(wireOverheadForHost(hp.hostKey))
		if p.fecEnabled {
			pktWireB += 8
		}
		pktWireB *= p.fecFactorForHost(hp, int(hp.activeFECPct.Load()))
		localQueueMs = int32((float64(totalSenderQ) * pktWireB / hp.wireBps) * 1000.0)
	}
	if localQueueMs < 0 {
		localQueueMs = 0
	}
	w.netSRTT = w.avgSRTT - localQueueMs
	if w.avgSRTT > 0 {
		floorSRTT := hp.minSRTTMs
		if floorSRTT > 0 && w.avgSRTT < floorSRTT {
			floorSRTT = w.avgSRTT
		}
		if floorSRTT > 0 && w.netSRTT < floorSRTT {
			w.netSRTT = floorSRTT
		} else if w.netSRTT < 1 {
			w.netSRTT = 1
		}
	}

	prevMinSRTT := hp.minSRTTMs
	w.smallPktWin = (w.total > 0 && w.snap.winWireBytes < w.total*700) || w.snap.elapsedWin > time.Second
	sizeSplitActive := hp.sizeSplitFloorMs > 0 && !hp.sizeSplitFloorAt.IsZero() && w.now.Sub(hp.sizeSplitFloorAt) < 10*time.Minute
	smallPktDipBlocked := sizeSplitActive && w.smallPktWin && w.avgSRTT > 0 && w.avgSRTT < (hp.sizeSplitFloorMs*80)/100
	if w.avgSRTT <= 0 {
		return
	}
	if prevMinSRTT > 0 && w.avgSRTT < prevMinSRTT && !smallPktDipBlocked {
		prevMinSRTT = w.avgSRTT
	}
	if prevMinSRTT > 0 && w.netSRTT < prevMinSRTT && !smallPktDipBlocked {
		w.netSRTT = prevMinSRTT
	}
	if w.netSRTT > 0 {
		hp.rttTrend.Observe(w.now, w.netSRTT)
		if w.total > 0 {
			avgWire := int(w.snap.winWireBytes / w.total)
			hp.sizeProfile.observePassive(avgWire, w.netSRTT, w.now)
		}
	}
	w.rttSlope, w.hasTrend = hp.rttTrend.SlopeMsPerSec(w.now)
	w.varPad = hp.computeRTTVariancePadLocked(prevMinSRTT, w.maxRTTVar)
	w.srttInflated = prevMinSRTT > 0 && w.netSRTT > (prevMinSRTT*125)/100+15+w.varPad
	w.srttSevere = prevMinSRTT > 0 && w.netSRTT > (prevMinSRTT*150)/100+35+w.varPad

	if w.srttInflated && hp.bbrState != bbrDrain {
		if hp.srttElevatedSince.IsZero() {
			hp.srttElevatedSince = w.now
			hp.srttElevatedMinMs = w.netSRTT
		} else if w.netSRTT < hp.srttElevatedMinMs {
			hp.srttElevatedMinMs = w.netSRTT
		}
		if w.now.Sub(hp.srttElevatedSince) >= 12*time.Second &&
			hp.srttElevatedMinMs > hp.minSRTTMs &&
			(!w.hasTrend || w.rttSlope < 4.0) &&
			(hp.wireBps <= hp.effectiveTargetBps*1.05 || w.maxRTTVar < 25) {
			hp.minSRTTMs = hp.srttElevatedMinMs
			hp.minSRTTMsAtomic.Store(hp.minSRTTMs)
			hp.minSRTTAt = w.now
			hp.srttElevatedSince = time.Time{}
			hp.srttElevatedMinMs = 0
			w.srttInflated = false
			w.srttSevere = false
		}
	} else {
		hp.srttElevatedSince = time.Time{}
		hp.srttElevatedMinMs = 0
	}

	hp.lastSRTTMs = w.netSRTT
	hp.lastRTTVarMs = w.maxRTTVar
	if hp.minSRTTMs > 0 && w.netSRTT > 0 {
		slack := clampInt32(hp.minSRTTMs/16, 3, 8)
		if w.netSRTT <= hp.minSRTTMs+slack {
			hp.lastNearMinRTTAt = w.now
			hp.minSRTTAt = w.now
		}
	}
	if hp.minSRTTMs == 0 || (w.avgSRTT < hp.minSRTTMs && !smallPktDipBlocked) ||
		(!w.srttInflated && !smallPktDipBlocked && w.now.Sub(hp.minSRTTAt) >= 60*time.Second) ||
		w.now.Sub(hp.minSRTTAt) >= 180*time.Second {
		if (w.avgSRTT < hp.minSRTTMs && !smallPktDipBlocked) || hp.minSRTTMs == 0 {
			hp.minSRTTMs = w.avgSRTT
		} else if !smallPktDipBlocked {
			hp.minSRTTMs = w.netSRTT
		}
		if sizeSplitActive && !w.smallPktWin && w.avgSRTT > 0 && w.avgSRTT < hp.sizeSplitFloorMs {
			hp.sizeSplitFloorMs = w.avgSRTT
			hp.sizeSplitFloorAt = w.now
		}
		hp.minSRTTMsAtomic.Store(hp.minSRTTMs)
		hp.minSRTTAt = w.now
		hp.lastNearMinRTTAt = w.now
	}
}

func (p *PacedPacketConn) estimateWindowBottleneckLocked(hp *hostPacer, w *windowState, tot sessTelemetryTotals, winFECFac float64, rawLossless bool) {
	if !w.hasSessTelemetry {
		w.ewmaDelivWireBps = hp.deliveryEWMA
		w.estBottleWireBps = w.deliveredBps
		return
	}
	w.ewmaDelivWireBps = hp.deliveryEWMA * w.frameFac * winFECFac
	if hp.bbrStarted {
		nonRTOLoss := 0.0
		if !w.srttInflated && w.total > 0 {
			nonRTOLoss = min(float64(tot.deltaFast+tot.deltaEarly)/float64(w.total), 0.15)
		}
		w.estBottleWireBps = w.deliveredBps * w.frameFac * winFECFac / (1.0 - nonRTOLoss)
	} else {
		nonRTOLoss := 0.0
		if w.total > 0 {
			nonRTOLoss = min(float64(tot.deltaFast+tot.deltaEarly)/float64(w.total), 0.35)
		}
		w.estBottleWireBps = w.deliveredBps * w.frameFac * w.fecFac / (1.0 - nonRTOLoss)
	}
	if w.curSentWireBps > 0 && w.estBottleWireBps > w.curSentWireBps*1.10 {
		w.estBottleWireBps = w.curSentWireBps * 1.10
	}
	losslessRatePre := rawLossless || (w.retransLoss < 0.03 && !w.rtoDominated && ((!w.peerLossFresh || hp.peerRawLoss < 0.15) || w.fecCovered))
	if !losslessRatePre && hp.prevNetSRTTMs > 0 && w.netSRTT > hp.prevNetSRTTMs+5 && w.elapsedSec > 0 && w.curSentWireBps > 0 {
		qCap := w.curSentWireBps * w.elapsedSec / (w.elapsedSec + float64(w.netSRTT-hp.prevNetSRTTMs)/1000.0)
		if qCap > 0 && w.estBottleWireBps > qCap {
			w.estBottleWireBps = qCap
		}
	}
}

func (p *PacedPacketConn) checkMTUBlackholeLocked(hp *hostPacer, w *windowState, deltaAckedSegs uint64) int {
	if hp.mtuBlackholeClamped || p.cfgMTU <= 1200 {
		return 0
	}
	if w.snap.winRetrans >= 12 && w.total > 0 && w.snap.winWireBytes >= w.total*1000 && deltaAckedSegs == 0 && w.curTxBps > 0 && !hp.lastRxAt.IsZero() && w.now.Sub(hp.lastRxAt) <= 500*time.Millisecond {
		hp.blackholeStreak++
		if hp.blackholeStreak >= 6 {
			hp.mtuBlackholeClamped = true
			hp.blackholeStreak = 0
			return 1200
		}
	} else if deltaAckedSegs > 0 || w.snap.winRetrans < 12 || hp.lastRxAt.IsZero() || w.now.Sub(hp.lastRxAt) > 500*time.Millisecond {
		hp.blackholeStreak = 0
	}
	return 0
}

func (p *PacedPacketConn) classifyWindowLoadAndQueueLocked(hp *hostPacer, w *windowState, tot sessTelemetryTotals, rawLossless bool) {
	w.reverseOnlyRTT = w.srttInflated && (hp.bbrState != bbrStartup || (hp.idleResetStartup && !w.srttSevere && hp.minSRTTMs >= 120)) &&
		hp.peerOWDValid && !hp.peerOWDAt.IsZero() && w.now.Sub(hp.peerOWDAt) <= 5*time.Second &&
		hp.peerFwdQueueMs >= 0 && hp.peerFwdQueueMs < 12 && hp.peerFwdSlope <= 3.0
	w.isQueueCongested = (w.srttInflated && !w.reverseOnlyRTT) || (w.rtoDominated && hp.deliveryEWMA > 0 && w.curSentWireBps > w.ewmaDelivWireBps*1.25)

	w.sampleLoss = w.retransLoss
	if w.hasSessTelemetry && w.isQueueCongested {
		w.sampleLoss = float64(tot.deltaFast+tot.deltaEarly) / float64(w.total)
	}
	if w.retransLoss < 0.01 && w.sampleLoss < 0.01 && !w.rtoDominated {
		if hp.cleanRetransStreak < 16 {
			hp.cleanRetransStreak++
		}
	} else {
		hp.cleanRetransStreak = 0
	}
	w.losslessRTT = rawLossless && w.sampleLoss < 0.01
	w.losslessRate = w.losslessRTT || (w.retransLoss < 0.03 && w.sampleLoss < 0.03 && !w.rtoDominated && ((!w.peerLossFresh || hp.peerRawLoss < 0.15) || w.fecCovered))

	if w.isQueueCongested {
		hp.rttBloatStreak++
		hp.rttCleanStreak = 0
		if !p.autoTune && !w.losslessRate {
			hp.congested = true
		}
	} else if !w.srttInflated && !w.inDrain && (hp.minSRTTMs == 0 || hp.lastSRTTMs <= (hp.minSRTTMs*115)/100+10) {
		hp.rttBloatStreak = 0
		hp.rttCleanStreak++
		if hp.rttCleanStreak >= 2 {
			hp.congested = false
		}
	} else {
		hp.rttBloatStreak = 0
	}

	w.admitRef = hp.kcpBucketBps
	if w.admitRef <= 0 {
		w.admitRef = hp.effectiveTargetBps
	}
	expectedWinSegs := 0.0
	if w.admitRef > 0 && p.segPayloadB > 0 {
		expectedWinSegs = (w.admitRef * w.elapsedSec) / p.segPayloadB
	}
	w.isPureEOFDrain = p.autoTune && hp.hasCleanBaseline && expectedWinSegs >= 128 && w.snap.winNew == 0
	w.isBulkWindow = expectedWinSegs < 128 || float64(w.snap.winNew) >= expectedWinSegs*0.25
	w.isAppLimited = !w.isBulkWindow || (hp.wireBps > 0 && w.curSentWireBps < hp.wireBps*0.75)
	w.originLimited = w.hasSessTelemetry && w.isAppLimited && tot.totalSenderQ == 0 && !w.rtoDominated &&
		hp.wireBps > 0 && w.curSentWireBps < hp.wireBps*0.55
}

func (p *PacedPacketConn) evaluateWindowDeliveryAndLossLocked(hp *hostPacer, w *windowState, tot sessTelemetryTotals) (blackholeClampMTU int) {
	w.wasInDrain = hp.bbrState == bbrDrain
	w.inDrain = !hp.drainUntil.IsZero() && w.now.Before(hp.drainUntil)
	if !hp.drainUntil.IsZero() {
		drainElapsed := w.now.Sub(hp.drainStartAt)
		earlyClean := drainElapsed >= 150*time.Millisecond && hp.minSRTTMs > 0 && w.netSRTT > 0 &&
			w.netSRTT <= (hp.minSRTTMs*112)/100+8 && (w.avgSRTT <= 0 || w.avgSRTT <= (hp.minSRTTMs*115)/100+10)
		timedOut := !w.inDrain && (!w.wasInDrain || !w.srttInflated || drainElapsed >= 3*time.Second)
		if earlyClean || timedOut {
			hp.drainUntil = time.Time{}
			hp.drainGain = 1.0
			hp.congested = false
			w.inDrain = false
			p.updateWireBpsLocked(hp)
		}
	}

	w.retransLoss = float64(w.snap.winRetrans) / float64(w.total)
	hp.retransEWMA = 0.7*hp.retransEWMA + 0.3*w.retransLoss
	w.overloadLossSamp = w.retransLoss

	ackedSegs := hp.winAckedSegs.Swap(0)
	if w.hasSessTelemetry && tot.deltaAckedBytes > 0 && w.elapsedSec > 0 {
		w.deliveredBps = float64(tot.deltaAckedBytes) / w.elapsedSec
		if tot.deltaAckedSegs > ackedSegs {
			ackedSegs = tot.deltaAckedSegs
		}
	} else if ackedSegs > 0 && w.elapsedSec > 0 {
		w.deliveredBps = float64(ackedSegs) * p.segPayloadB / w.elapsedSec
	}
	if w.deliveredBps > 0 {
		if hp.deliveryEWMA == 0 {
			hp.deliveryEWMA = w.deliveredBps
		} else {
			hp.deliveryEWMA = 0.65*hp.deliveryEWMA + 0.35*w.deliveredBps
		}
		if ackedSegs >= w.snap.winNew/2 && w.total > 0 {
			delivRatio := min(float64(ackedSegs)/float64(w.total), 1.0)
			if delivLoss := 1.0 - delivRatio; delivLoss < w.overloadLossSamp {
				w.overloadLossSamp = 0.6*delivLoss + 0.4*w.retransLoss
			}
		}
	}

	w.frameFac = p.frameOverheadFactor(hp.hostKey)
	w.fecFac = p.fecFactorForHost(hp, int(hp.activeFECPct.Load()))
	winFECFac := w.fecFac
	if hp.bbrStarted && w.snap.winStartFECPct >= 0 {
		if wf := p.fecFactorForHost(hp, w.snap.winStartFECPct); wf < winFECFac {
			winFECFac = 0.5 * (wf + winFECFac)
		}
	}
	if w.elapsedSec > 0 {
		w.curSentWireBps = float64(w.snap.winWireBytes) / w.elapsedSec
	}
	kcpRetransTotal := tot.deltaLost + tot.deltaFast + tot.deltaEarly
	w.deltaLost = tot.deltaLost
	rtoLossFrac := 0.0
	if w.total > 0 {
		rtoLossFrac = float64(tot.deltaLost) / float64(w.total)
	}
	w.rtoDominated = w.hasSessTelemetry && kcpRetransTotal >= 8 &&
		float64(tot.deltaLost)/float64(kcpRetransTotal) >= 0.70 &&
		rtoLossFrac >= 0.05
	w.peerLossFresh = hp.peerRawLossValid && !hp.peerRawLastAt.IsZero() && w.now.Sub(hp.peerRawLastAt) <= 5*time.Second
	rawLossless := w.retransLoss < 0.01 && hp.lossEWMA < 0.015 && !w.rtoDominated && (!w.peerLossFresh || hp.peerRawLoss < 0.02)
	// F3 Recovery-blind CC: recognize StreamFEC-covered random loss even at 15-29% FEC
	// whenever post-FEC KCP retransmissions remain negligible (<2.5%, non-RTO, non-severe RTT).
	activeFEC := int(hp.activeFECPct.Load())
	fecCoversLoss := activeFEC >= 30 || (hp.streamFEC.Load() && activeFEC >= 15 && w.retransLoss < 0.025 && !w.rtoDominated)
	w.fecCovered = hp.extFEC.Load() && fecCoversLoss && !w.srttSevere && (!w.peerLossFresh || hp.peerRawLoss < 0.45)

	p.estimateWindowBottleneckLocked(hp, w, tot, winFECFac, rawLossless)
	blackholeClampMTU = p.checkMTUBlackholeLocked(hp, w, tot.deltaAckedSegs)
	p.classifyWindowLoadAndQueueLocked(hp, w, tot, rawLossless)
	p.updateWindowBandwidthFilterLocked(hp, w, ackedSegs)
	return blackholeClampMTU
}

func (p *PacedPacketConn) updateWindowBandwidthFilterLocked(hp *hostPacer, w *windowState, ackedSegs uint64) {
	if w.estBottleWireBps > 0 {
		if ackedSegs >= 24 && w.retransLoss < 0.02 && !w.srttInflated {
			stepCap := max(hp.burstLearnedBps*2.5, mbpsToBps(startupInitMbps)*2.5)
			cand := min(w.estBottleWireBps, stepCap)
			if hp.probeMaxBps > 0 && cand > hp.probeMaxBps {
				cand = hp.probeMaxBps
			}
			if cand > hp.burstLearnedBps || (!hp.burstLearnedAt.IsZero() && w.now.Sub(hp.burstLearnedAt) > 5*time.Minute) {
				hp.burstLearnedBps = cand
			}
			hp.burstLearnedAt = w.now
		}
		if !hp.bwFilter.HasSample(w.now, txBWFilterWindow) && hp.peakDelivWireBps > 0 && (hp.peakDelivAt.IsZero() || w.now.Sub(hp.peakDelivAt) <= txBWFilterWindow) {
			seedAt := hp.peakDelivAt
			if seedAt.IsZero() {
				seedAt = w.now
			}
			hp.bwFilter.Reset(seedAt, hp.peakDelivWireBps)
		}
		if !w.isAppLimited || w.estBottleWireBps >= hp.bwFilter.Max(w.now, txBWFilterWindow) {
			hp.bwFilter.Update(w.now, w.estBottleWireBps, txBWFilterWindow)
		}
		if m := hp.bwFilter.Max(w.now, txBWFilterWindow); m > 0 {
			hp.peakDelivWireBps = m
			if w.estBottleWireBps >= m {
				hp.peakDelivAt = w.now
			}
		}
	} else if hp.bwFilter.HasSample(w.now, txBWFilterWindow) {
		hp.peakDelivWireBps = hp.bwFilter.Max(w.now, txBWFilterWindow)
	}
}

func (hp *hostPacer) updatePeerSteadyLossLocked() {
	if !hp.peerRawLossValid || !hp.peerSteadyInit {
		return
	}
	dExp := hp.peerRawExp - hp.peerSteadyExp
	dLost := hp.peerRawLost - hp.peerSteadyLost
	if dExp >= 1_000_000 {
		hp.peerSteadyExp = hp.peerRawExp
		hp.peerSteadyLost = hp.peerRawLost
		hp.peerSteadyHasSample = false
		hp.peerSteadyLoss = 0
		hp.peerSteadySeen = 0
		return
	}
	if dExp < 64 {
		return
	}
	if int32(dLost) < 0 {
		dLost = 0
	} else if dLost > dExp {
		dLost = dExp
	}
	winObsLoss := float64(dLost) / float64(dExp)
	if !hp.peerSteadyHasSample {
		hp.peerSteadyLoss = winObsLoss
		hp.peerSteadyHasSample = true
		hp.peerSteadySeen = min(int(dExp), 512)
	} else {
		pVar := max(hp.peerSteadyLoss, 0.015)
		sigma := math.Sqrt(pVar * (1.0 - pVar) / float64(dExp))
		diff := winObsLoss - hp.peerSteadyLoss
		switch {
		case diff > 3.0*sigma:
			// Fast snap UP so real loss spikes get immediate FEC protection.
			hp.peerSteadyLoss = winObsLoss
			hp.peerSteadySeen = min(int(dExp), 512)
		case -diff > 3.0*sigma:
			// Guard against a single small clean gap between bursts snapping loss down
			// and triggering ext-down <-> ext-loss oscillation.
			if dExp >= 128 || -diff > 4.0*sigma {
				hp.peerSteadyLoss = winObsLoss
				hp.peerSteadySeen = min(int(dExp), 512)
			} else {
				hp.peerSteadyLoss = 0.60*hp.peerSteadyLoss + 0.40*winObsLoss
				hp.peerSteadySeen = min(hp.peerSteadySeen+int(dExp), 512)
			}
		case hp.peerSteadySeen >= 256:
			// Calmer EWMA once steady-state loss is established to prevent upward
			// ratcheting from routine 1-2 sigma binomial fluctuations.
			hp.peerSteadyLoss = 0.85*hp.peerSteadyLoss + 0.15*winObsLoss
			hp.peerSteadySeen = min(hp.peerSteadySeen+int(dExp), 512)
		default:
			hp.peerSteadyLoss = 0.75*hp.peerSteadyLoss + 0.25*winObsLoss
			hp.peerSteadySeen = min(hp.peerSteadySeen+int(dExp), 512)
		}
	}
	hp.peerSteadyExp = hp.peerRawExp
	hp.peerSteadyLost = hp.peerRawLost
}

func (p *PacedPacketConn) runOverloadProtectionLocked(hp *hostPacer, w *windowState, fecChg *fecChange, tuneChg *autoTuneChange) {
	if hp.policerCapActive && w.isBulkWindow && w.now.After(hp.cruiseUntil) {
		if w.sampleLoss < 0.05 && hp.knownWireCapBps > 0 && hp.effectiveTargetBps < hp.ceilingTargetBps {
			hp.knownWireCapBps *= 1.08
			hp.effectiveTargetBps = min(hp.effectiveTargetBps*1.08, hp.ceilingTargetBps)
			hp.cruiseUntil = w.now.Add(1500 * time.Millisecond)
			p.syncKCPBucketLocked(hp, false)
		} else if w.sampleLoss >= 0.12 && hp.knownWireCapBps > 0 {
			minCap := w.floorBps * p.fecFactorForHost(hp, int(hp.activeFECPct.Load()))
			nextCap := max(hp.knownWireCapBps*0.94, minCap)
			hp.knownWireCapBps = nextCap
			if nextCap < hp.effectiveTargetBps {
				hp.effectiveTargetBps = max(nextCap, w.floorBps)
			}
			hp.cruiseUntil = w.now.Add(3 * time.Second)
			p.syncKCPBucketLocked(hp, true)
		}
	}

	if w.overloadLossSamp > p.maxLoss+0.05 && hp.deliveryEWMA > 0 && hp.wireBps > w.ewmaDelivWireBps*1.40 {
		hp.overloadStreak++
		hp.recoverStreak = 0
		if hp.overloadStreak < 3 {
			return
		}
		oldMbps := bpsToMbps(hp.effectiveTargetBps)
		adjFloor := max(w.floorBps, w.ewmaDelivWireBps*0.85)
		newEff := max(hp.effectiveTargetBps*0.85, adjFloor)
		if newEff < hp.effectiveTargetBps {
			hp.effectiveTargetBps = newEff
		}
		if hp.effectiveTargetBps <= w.ewmaDelivWireBps*1.25 {
			curFEC := int(hp.activeFECPct.Load())
			rbFEC := curFEC
			if rbFEC > 20 {
				rbFEC = 20
				p.setActiveFECLocked(hp, rbFEC)
				if fecChg.oldPct == fecChg.newPct {
					*fecChg = fecChange{oldPct: curFEC, newPct: rbFEC, reason: "overload-cap", loss: w.sampleLoss}
				}
			}
			rbFac := p.fecFactorForHost(hp, rbFEC)
			estCap := hp.deliveryEWMA * rbFac * 0.92
			if w.hasSessTelemetry {
				estCap *= w.frameFac
			}
			estCap = max(estCap, w.floorBps*rbFac)
			hp.knownWireCapBps = estCap
			hp.policerCapActive = true
			hp.fecFloorPct = 0
			hp.fecFloorUntil = time.Time{}
			hp.fecWarmupDone = true
			hp.fecDownSince = w.now
			hp.fecPolicerCapPct = rbFEC
			hp.fecPolicerCapUntil = w.now.Add(15 * time.Second)
			hp.fecHoldUntil = w.now.Add(3 * time.Second)
			hp.cruiseUntil = w.now.Add(1500 * time.Millisecond)
			if estCap < hp.effectiveTargetBps {
				hp.effectiveTargetBps = max(estCap, w.floorBps)
			}
			if hp.lossEWMA > 0.01 {
				hp.lossEWMA = 0.01
			}
			if hp.tokens > 0 {
				hp.tokens = 0
			}
			newMbps := bpsToMbps(hp.effectiveTargetBps)
			if tuneChg.reason == "" && newMbps < oldMbps-0.5 {
				hp.lastLoggedTargetMbps = newMbps
				*tuneChg = autoTuneChange{
					oldMbps: oldMbps, newMbps: newMbps, reason: "overload-cap",
					srttMs: hp.lastSRTTMs, delivMbps: bpsToMbps(w.deliveredBps), loss: w.sampleLoss,
				}
			}
		}
		p.syncKCPBucketLocked(hp, true)
		hp.overloadStreak = 0
		return
	}

	if !hp.policerCapActive && hp.knownWireCapBps == 0 && !w.inDrain && w.now.After(hp.cruiseUntil) && w.sampleLoss < 0.32 && hp.effectiveTargetBps < hp.ceilingTargetBps {
		hp.recoverStreak++
		hp.overloadStreak = 0
		if hp.recoverStreak >= 3 {
			hp.effectiveTargetBps = min(hp.effectiveTargetBps*1.15, hp.ceilingTargetBps)
			p.syncKCPBucketLocked(hp, false)
			hp.recoverStreak = 0
		}
		return
	}
	hp.overloadStreak = 0
	hp.recoverStreak = 0
}

func (p *PacedPacketConn) stepWindowAutoFECLocked(hp *hostPacer, w *windowState, allowScaleDown bool, fecChg *fecChange, tuneChg *autoTuneChange) (policerRolledBack bool) {
	savedWinNew := hp.winNew
	hp.winNew = w.snap.winNew
	if rbFEC, rbTune := p.verifyFECProbeLocked(hp, w.now, w.sampleLoss, w.deliveredBps, w.curTxBps, w.isBulkWindow, w.floorBps, w.hasSessTelemetry); rbFEC.oldPct != rbFEC.newPct || rbTune.reason != "" {
		policerRolledBack = true
		if rbFEC.oldPct != rbFEC.newPct {
			*fecChg = rbFEC
		}
		if rbTune.reason != "" {
			*tuneChg = rbTune
		}
	} else {
		preWireBps := hp.wireBps
		if chg := p.updateAutoFECLocked(hp, w.now, w.sampleLoss, allowScaleDown, w.srttInflated && !w.losslessRTT && !w.reverseOnlyRTT, w.isBulkWindow); chg.oldPct != chg.newPct {
			*fecChg = chg
			if chg.newPct > chg.oldPct && (chg.reason == "loss" || chg.reason == "ext-loss") {
				p.armFECProbeLocked(hp, w.now, chg.oldPct, preWireBps, w.sampleLoss, w.deliveredBps)
			}
		}
	}
	hp.winNew = savedWinNew
	if w.isBulkWindow && w.snap.winNew >= 16 && !hp.fecProbeActive {
		hp.bulkActiveFECPct.Store(hp.activeFECPct.Load())
	}
	return policerRolledBack
}

func (p *PacedPacketConn) processClosedWindowLocked(hp *hostPacer, w *windowState, sessBuf []*kcp.UDPSession, teleBuf []kcp.SessionTelemetry, fecChg *fecChange, tuneChg *autoTuneChange) (blackholeClampMTU int, sendPathRTTMs int32, sendPathRTTSess *kcp.UDPSession) {
	if w.elapsedSec > 0 {
		w.curTxBps = float64(w.total) * p.segPayloadB / w.elapsedSec
		if prevEWMA := hp.txRateEWMAAtomic.Load(); prevEWMA <= 0 {
			hp.txRateEWMAAtomic.Store(int64(w.curTxBps))
		} else {
			hp.txRateEWMAAtomic.Store(int64(0.6*float64(prevEWMA) + 0.4*w.curTxBps))
		}
	}
	tot := hp.collectWindowSessionDeltasLocked(w.now, w.elapsedSec, sessBuf, teleBuf)
	p.evaluateWindowRTTLocked(hp, w, tot.totalSenderQ)
	blackholeClampMTU = p.evaluateWindowDeliveryAndLossLocked(hp, w, tot)

	if !w.isPureEOFDrain {
		if (!p.autoTune || !hp.hasCleanBaseline || w.isBulkWindow || w.sampleLoss < 0.01) &&
			(!w.isQueueCongested || w.sampleLoss > hp.lossEWMA) {
			hp.lossEWMA = 0.7*hp.lossEWMA + 0.3*w.sampleLoss
		}
		w.floorBps = mbpsToBps(overloadFloorMbps)
		if hp.ceilingTargetBps > 0 && hp.ceilingTargetBps < w.floorBps {
			w.floorBps = hp.ceilingTargetBps
		}
		w.continuousFlow = w.snap.elapsedWin <= time.Second
		allowScaleDown := w.continuousFlow && (!w.srttInflated || w.losslessRTT || w.reverseOnlyRTT) && !hp.congested && (!w.isQueueCongested || w.losslessRTT) && !w.inDrain
		if w.continuousFlow {
			hp.lastFlowAt = w.now
			if w.isBulkWindow && (w.curSentWireBps >= w.floorBps || w.estBottleWireBps >= w.floorBps) {
				if !hp.lastBulkFlowAt.IsZero() && w.now.Sub(hp.lastBulkFlowAt) >= 5*time.Second {
					hp.bulkResumedAt = w.now
				}
				hp.lastBulkFlowAt = w.now
			}
			hp.lastFlowNs.Store(w.nowNs)
		}
		if p.autoTune && w.deliveredBps > 0 {
			maxAllowedDeliv := hp.wireBps * 1.05
			if w.hasSessTelemetry && w.frameFac*w.fecFac > 0 {
				maxAllowedDeliv = (hp.wireBps * 1.05) / (w.frameFac * w.fecFac)
			}
			sampleDeliv := w.deliveredBps
			if hp.wireBps > 0 && sampleDeliv > maxAllowedDeliv {
				sampleDeliv = maxAllowedDeliv
			}
			if w.sampleLoss < 0.03 {
				if sampleDeliv > hp.maxDeliveredBps {
					hp.maxDeliveredBps = sampleDeliv
				} else if w.continuousFlow && hp.maxDeliveredBps > sampleDeliv {
					hp.maxDeliveredBps = max(hp.maxDeliveredBps*0.995, sampleDeliv)
				}
			}
		}
		hp.updatePeerSteadyLossLocked()

		policerRolledBack := p.stepWindowAutoFECLocked(hp, w, allowScaleDown, fecChg, tuneChg)
		if hp.ceilingTargetBps > 0 && !policerRolledBack {
			w.probeMax = hp.probeMaxBps
			if w.probeMax <= 0 {
				w.probeMax = hp.ceilingTargetBps
			}
			cleanCond := !w.inDrain && w.continuousFlow && w.deliveredBps > 0 && w.sampleLoss < 0.005 && hp.lossEWMA < 0.006 && (!w.srttInflated || w.losslessRate)
			if p.autoTune && w.hasSessTelemetry && hp.bbrStarted {
				p.runBBRStateMachineLocked(hp, w, cleanCond, fecChg, tuneChg)
			} else {
				queueBackedOff := false
				if p.autoTune {
					queueBackedOff = p.runLegacyAutoTuneLocked(hp, w, cleanCond, tuneChg)
				}
				if !queueBackedOff && (!p.autoTune || !hp.hasCleanBaseline) && !hp.fecProbeActive {
					p.runOverloadProtectionLocked(hp, w, fecChg, tuneChg)
				}
				p.updateWireBpsLocked(hp)
			}
		}
	}

	if w.netSRTT > 0 {
		hp.prevNetSRTTMs = w.netSRTT
	}
	if p.autoTune && p.fecEnabled && len(sessBuf) > 0 && !w.smallPktWin && w.isBulkWindow && hp.minSRTTMs > 0 &&
		(tuneChg.reason == "drain-rtt-rebase" || tuneChg.reason == "route-rtt-rebase" ||
			hp.lastPathRTTOOBAt.IsZero() || w.now.Sub(hp.lastPathRTTOOBAt) >= 2*time.Second) {
		hp.lastPathRTTOOBAt = w.now
		sendPathRTTMs = hp.minSRTTMs
		sendPathRTTSess = sessBuf[0]
	}
	return blackholeClampMTU, sendPathRTTMs, sendPathRTTSess
}
