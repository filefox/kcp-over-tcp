package tunnel

import (
	"time"

	kcp "github.com/xtaci/kcp-go/v5"
)

func (p *PacedPacketConn) computeDesiredKCPWindows(avgSRTT, curMinSRTT int32, curWireBps, curLossEWMA float64, nPipes int, hasWireCap, inStartup bool) (wantSnd, wantRcv int) {
	refSRTT := avgSRTT
	if curLossEWMA >= 0.04 {
		if curMinSRTT > 0 && refSRTT > curMinSRTT*2 {
			refSRTT = curMinSRTT * 2
		}
	} else {
		maxLosslessRef := max(int32(500), curMinSRTT*2)
		if refSRTT > maxLosslessRef {
			refSRTT = maxLosslessRef
		}
	}
	refMs := max(refSRTT, int32(30))
	bdpMult := 2.4
	if inStartup {
		bdpMult = 2.2
	}
	bdpSegs := 0
	if curWireBps > 0 && p.segPayloadB > 0 {
		bdpSegs = int((curWireBps * (float64(refMs) / 1000.0) * bdpMult) / p.segPayloadB)
	}
	perPipeBDP := (bdpSegs + nPipes - 1) / nPipes
	switch {
	case inStartup:
		wantSnd = max(perPipeBDP, max(128/nPipes, 64))
	case hasWireCap:
		wantSnd = max(perPipeBDP, max(192/nPipes, 64))
	default:
		wantSnd = max(max(p.baseSndWnd, perPipeBDP), max(1024/nPipes, 512))
	}
	wantSnd = min(wantSnd, maxSafeKCPWindow)
	wantRcv = clampInt(max(max(p.baseRcvWnd, bdpSegs), wantSnd), 8192, maxSafeKCPWindow)
	return wantSnd, wantRcv
}

func (p *PacedPacketConn) updateHostIntervalAndACKLocked(hp *hostPacer, now time.Time, avgSRTT int32, txBps, curLossEWMA float64) (wantInt int, needInt bool, wantACKNoDelay bool, needACK bool) {
	hp.lastTxBps = txBps
	hp.lastTxAt = now
	if txBps >= 256*1024 {
		if hp.bulkRateStreak < 4 {
			hp.bulkRateStreak++
		}
	} else {
		hp.bulkRateStreak = 0
	}

	bulkInt := clampInt(int(avgSRTT)/6, 15, 25)
	enterBulk := txBps >= 4*1024*1024 && avgSRTT >= 50 && curLossEWMA < 0.035
	stayBulk := hp.appliedInterval > 10 && avgSRTT >= 40 && curLossEWMA < 0.05

	wantInt = hp.appliedInterval
	if !p.fixedInterval {
		switch {
		case enterBulk:
			hp.lowTxStreak = 0
			wantInt = bulkInt
		case stayBulk:
			switch {
			case txBps < 256*1024:
				hp.lowTxStreak = 2
			case txBps < 1024*1024:
				hp.lowTxStreak++
			default:
				hp.lowTxStreak = 0
			}
			if hp.lowTxStreak >= 2 {
				wantInt = 10
				hp.lowTxStreak = 0
			}
		default:
			hp.lowTxStreak = 0
			wantInt = 10
		}
	}
	needInt = !p.fixedInterval && wantInt > 0 && wantInt != hp.appliedInterval
	if needInt {
		hp.appliedInterval = wantInt
	}

	wantACKNoDelay = hp.appliedACKNoDelay
	if !p.fixedACKNoDelay && p.autoTune {
		recentRxBps := 0.0
		if !hp.lastRxAt.IsZero() && now.Sub(hp.lastRxAt) <= 1500*time.Millisecond {
			recentRxBps = hp.lastRxBps
		}
		if wantInt > 10 || txBps >= 512*1024 || recentRxBps >= 512*1024 {
			hp.lowACKStreak = 0
			wantACKNoDelay = false
		} else if txBps < 128*1024 && recentRxBps < 128*1024 {
			if txBps < 32*1024 {
				hp.lowACKStreak = 2
			} else {
				hp.lowACKStreak++
			}
			if hp.lowACKStreak >= 2 {
				wantACKNoDelay = true
				hp.lowACKStreak = 0
			}
		} else {
			hp.lowACKStreak = 0
		}
		if wantACKNoDelay != hp.appliedACKNoDelay {
			hp.appliedACKNoDelay = wantACKNoDelay
			needACK = true
		}
	}
	return wantInt, needInt, wantACKNoDelay, needACK
}

func (p *PacedPacketConn) collectSessionIntervalUpdatesLocked(hp *hostPacer, sessions []*kcp.UDPSession, nowNs int64, wantInt int, needInt bool, wantACKNoDelay bool, needACK bool, intUpdates *[16]int, ackUpdates *[16]bool, needIntSess *[16]bool, needACKSess *[16]bool) bool {
	if len(sessions) == 1 {
		s := sessions[0]
		any := false
		if needInt {
			hp.sessAppliedInt[s] = wantInt
			intUpdates[0] = wantInt
			needIntSess[0] = true
			any = true
		}
		if needACK {
			hp.sessAppliedACK[s] = wantACKNoDelay
			ackUpdates[0] = wantACKNoDelay
			needACKSess[0] = true
			any = true
		}
		return any
	}
	any := false
	nLim := min(len(sessions), len(intUpdates))
	for i := 0; i < nLim; i++ {
		s := sessions[i]
		peerRx := peerRxBpsFromPS(hp.sessPeer[s], nowNs)
		sBulk := hp.sessTxBps[s] >= 512*1024 || peerRx >= 512*1024
		if !p.fixedInterval {
			sInt := p.baseInterval
			if sBulk {
				sInt = wantInt
			}
			if sInt > 0 {
				if prevInt, ok := hp.sessAppliedInt[s]; !ok || prevInt != sInt {
					hp.sessAppliedInt[s] = sInt
					intUpdates[i] = sInt
					needIntSess[i] = true
					any = true
				}
			}
		}
		if !p.fixedACKNoDelay && p.autoTune {
			sACK := true
			if sBulk {
				sACK = wantACKNoDelay
			}
			if prevACK, ok := hp.sessAppliedACK[s]; !ok || prevACK != sACK {
				hp.sessAppliedACK[s] = sACK
				ackUpdates[i] = sACK
				needACKSess[i] = true
				any = true
			}
		}
	}
	return any
}

func (p *PacedPacketConn) applyKCPWindowAndInterval(hp *hostPacer, sessions []*kcp.UDPSession, avgSRTT, _ int32, curWireBps, txBps, curLossEWMA float64, curMinSRTT int32, curAppliedWnd, _ int, hasWireCap, inStartup bool) {
	hp.mu.Lock()
	nPipes := activePipesForHostLocked(hp, len(sessions))
	hp.mu.Unlock()

	wantSnd, wantRcv := p.computeDesiredKCPWindows(avgSRTT, curMinSRTT, curWireBps, curLossEWMA, nPipes, hasWireCap, inStartup)

	diffWnd := wantSnd - curAppliedWnd
	if diffWnd < 0 {
		diffWnd = -diffWnd
	}
	minThresh := 128
	if inStartup {
		minThresh = 64
	}
	wndThresh := clampInt(curAppliedWnd/4, minThresh, 1024)
	needWnd := curAppliedWnd == 0 || diffWnd >= wndThresh

	now := time.Now()
	var intUpdates [16]int
	var ackUpdates [16]bool
	var needIntSess [16]bool
	var needACKSess [16]bool

	hp.mu.Lock()
	wantInt, needInt, wantACK, needACK := p.updateHostIntervalAndACKLocked(hp, now, avgSRTT, txBps, curLossEWMA)
	wantTailPolicer := hp.policerCapActive || hp.congested
	needTailPolicer := wantTailPolicer != hp.appliedTailPolicer
	if needTailPolicer {
		hp.appliedTailPolicer = wantTailPolicer
	}
	if needWnd {
		hp.appliedWnd = wantSnd
		hp.appliedRcvWnd = wantRcv
	}
	sessUpdated := p.collectSessionIntervalUpdatesLocked(hp, sessions, now.UnixNano(), wantInt, needInt, wantACK, needACK, &intUpdates, &ackUpdates, &needIntSess, &needACKSess)
	anySessUpdate := needWnd || sessUpdated || needTailPolicer
	hp.mu.Unlock()

	if !anySessUpdate {
		return
	}
	for i, s := range sessions {
		if needWnd {
			s.SetWindowSize(wantSnd, wantRcv)
		}
		if i < len(needIntSess) && needIntSess[i] {
			s.SetNoDelay(1, intUpdates[i], p.baseResend, 1)
		}
		if i < len(needACKSess) && needACKSess[i] {
			s.SetACKNoDelay(ackUpdates[i])
		}
		if needTailPolicer {
			s.SetFECTailPolicerMode(wantTailPolicer)
		}
	}
}

func (p *PacedPacketConn) recordRxSRTTSampleLocked(hp *hostPacer, nowRx time.Time, avgSRTT int32, rxBps float64) {
	isBulkRx := rxBps >= 2_000_000
	hp.lastSRTTMs = avgSRTT
	if isBulkRx && (hp.rxBulkMinSRTTMs == 0 || avgSRTT < hp.rxBulkMinSRTTMs || nowRx.Sub(hp.rxBulkMinSRTTAt) >= 60*time.Second) {
		hp.rxBulkMinSRTTMs = avgSRTT
		hp.rxBulkMinSRTTAt = nowRx
	}
	rxSplitBlocked := !isBulkRx && hp.sizeSplitFloorMs > 0 && !hp.sizeSplitFloorAt.IsZero() &&
		nowRx.Sub(hp.sizeSplitFloorAt) < 10*time.Minute && avgSRTT < (hp.sizeSplitFloorMs*80)/100
	if hp.minSRTTMs == 0 || (avgSRTT < hp.minSRTTMs && !rxSplitBlocked) {
		hp.minSRTTMs = avgSRTT
		hp.minSRTTMsAtomic.Store(hp.minSRTTMs)
		hp.minSRTTAt = nowRx
	}
}

func (p *PacedPacketConn) maybeExpandRxWindow(hp *hostPacer, rxBps float64) {
	var sessBuf [16]*kcp.UDPSession
	nSess := 0
	hp.mu.Lock()
	for s := range hp.sessions {
		sessBuf[nSess] = s
		nSess++
		if nSess == len(sessBuf) {
			break
		}
	}
	curAppliedWnd := hp.appliedWnd
	curAppliedRcv := hp.appliedRcvWnd
	if curAppliedRcv <= 0 {
		curAppliedRcv = p.baseRcvWnd
	}
	curWireBps := hp.wireBps
	minSRTT := hp.minSRTTMs
	hp.mu.Unlock()
	if nSess == 0 {
		return
	}

	var sumSRTT, cntSRTT int64
	for _, s := range sessBuf[:nSess] {
		if srtt := s.GetSRTT(); srtt > 0 {
			sumSRTT += int64(srtt)
			cntSRTT++
		}
	}
	avgSRTT := minSRTT
	if cntSRTT > 0 {
		avgSRTT = int32(sumSRTT / cntSRTT)
		if avgSRTT > 0 {
			nowRx := time.Now()
			hp.mu.Lock()
			p.recordRxSRTTSampleLocked(hp, nowRx, avgSRTT, rxBps)
			hp.mu.Unlock()
		}
	}
	if avgSRTT <= 0 {
		return
	}
	refBps := max(rxBps, curWireBps)
	if refBps <= 0 || p.segPayloadB <= 0 {
		return
	}
	bdpSegs := int((refBps * (float64(avgSRTT) / 1000.0) * 3.0) / p.segPayloadB)
	curSnd := curAppliedWnd
	if curSnd <= 0 {
		curSnd = 1024
	}
	wantRcv := min(max(max(p.baseRcvWnd, bdpSegs), curSnd), maxSafeKCPWindow)
	if wantRcv <= curAppliedRcv+256 {
		return
	}

	hp.mu.Lock()
	if wantRcv > hp.appliedRcvWnd {
		hp.appliedRcvWnd = wantRcv
	}
	hp.mu.Unlock()
	for _, s := range sessBuf[:nSess] {
		s.SetWindowSize(curSnd, wantRcv)
	}
}
