package tunnel

import (
	"math"
	"time"
)

const (
	lossRingSize     = 64
	phaseMaxSamples  = 512.0
	phaseMinSamples  = 24.0
	phaseFreshWindow = 30 * time.Second
)

// lossTracker maintains a 64-packet sliding-window loss estimator with
// 3-sigma step-change detection and unbiased bootstrap.
// Callers must synchronize access externally (e.g. via hostPacer.mu).
type lossTracker struct {
	totalExp   uint64
	totalLost  uint64
	lastPubExp uint64

	ring       [lossRingSize]uint8
	ringPos    int
	ringLen    int
	ringLost   int
	sinceBlend int
	seen       int
	settle     int
	snapDir    int8 // +1 after upward changepoint, -1 after downward changepoint
	dnSoftHits uint8

	slowLoss       float64
	hasSample      bool
	burstCountdown uint8
	condBurstEWMA  float64
}

func (lt *lossTracker) pushOutcome(isLost uint8) {
	if lt.burstCountdown > 0 {
		obs := float64(isLost)
		if lt.condBurstEWMA == 0 {
			lt.condBurstEWMA = obs
		} else {
			lt.condBurstEWMA = 0.85*lt.condBurstEWMA + 0.15*obs
		}
		if isLost == 0 {
			lt.burstCountdown--
		} else {
			lt.burstCountdown = 3
		}
	} else if isLost != 0 {
		lt.burstCountdown = 3
	}
	if lt.ringLen == lossRingSize {
		if lt.ring[lt.ringPos] != 0 {
			lt.ringLost--
		}
	} else {
		lt.ringLen++
	}
	lt.ring[lt.ringPos] = isLost
	if isLost != 0 {
		lt.ringLost++
	}
	lt.ringPos = (lt.ringPos + 1) % lossRingSize
	lt.sinceBlend++
}

// Observe records lost and delivered packet outcomes (lost precedes delivered
// so a gap immediately before an arriving packet preserves temporal ordering).
func (lt *lossTracker) Observe(delivered, lost uint64) {
	if delivered == 0 && lost == 0 {
		return
	}
	step := delivered + lost
	lt.totalExp += step
	lt.totalLost += lost
	if step >= 512 || uint64(lt.seen)+step >= 512 {
		lt.seen = 512
	} else {
		lt.seen += int(step)
	}

	// For unusually large jumps, only the newest lossRingSize outcomes fit in the ring.
	if delivered+lost > lossRingSize {
		if delivered >= lossRingSize {
			for range lossRingSize {
				lt.pushOutcome(0)
			}
		} else {
			ones := uint64(lossRingSize) - delivered
			if ones > lost {
				ones = lost
			}
			// Interleave losses and deliveries proportionally so a large jump
			// does not synthesize an artificial consecutive burst in condBurstEWMA.
			var errAcc uint64
			pushedOnes := uint64(0)
			for i := uint64(0); i < lossRingSize; i++ {
				errAcc += ones
				if pushedOnes < ones && errAcc >= lossRingSize {
					errAcc -= lossRingSize
					lt.pushOutcome(1)
					pushedOnes++
				} else {
					lt.pushOutcome(0)
				}
			}
			for pushedOnes < ones {
				lt.pushOutcome(1)
				pushedOnes++
			}
		}
	} else {
		for range lost {
			lt.pushOutcome(1)
		}
		for range delivered {
			lt.pushOutcome(0)
		}
	}

	if lt.ringLen < lossRingSize {
		if lt.totalExp >= 16 && (!lt.hasSample || lt.totalExp-lt.lastPubExp >= 8) {
			lt.slowLoss = float64(lt.totalLost) / float64(lt.totalExp)
			if lt.slowLoss > 1.0 {
				lt.slowLoss = 1.0
			}
			lt.hasSample = true
			lt.lastPubExp = lt.totalExp
		}
		return
	}

	recentP := float64(lt.ringLost) / float64(lossRingSize)
	if !lt.hasSample {
		lt.slowLoss = recentP
		lt.hasSample = true
		lt.sinceBlend = 0
		lt.seen = lossRingSize
		lt.lastPubExp = lt.totalExp
		return
	}
	pVar := lt.slowLoss
	if pVar < 0.015 {
		pVar = 0.015
	}
	sigma := math.Sqrt(pVar * (1.0 - pVar) / float64(lossRingSize))
	diff := recentP - lt.slowLoss
	up := diff > 3.0*sigma && lt.ringLost >= 3
	dnHard := -diff > 4.0*sigma || (recentP == 0 && -diff > 3.0*sigma)
	dnSoft := -diff > 3.0*sigma && !dnHard
	if up || dnHard || (dnSoft && lt.dnSoftHits >= 1 && lt.sinceBlend >= 16) {
		lt.slowLoss = recentP
		lt.sinceBlend = 0
		lt.seen = lossRingSize
		lt.lastPubExp = lt.totalExp
		lt.settle = lossRingSize
		lt.dnSoftHits = 0
		if up {
			lt.snapDir = 1
		} else {
			lt.snapDir = -1
		}
		return
	}
	if dnSoft {
		// Smoothly blend the first moderate 3-4 sigma drop; snap only if a
		// second sustained window (>=16 packets later) confirms the improvement.
		if lt.dnSoftHits == 0 {
			lt.slowLoss = 0.60*lt.slowLoss + 0.40*recentP
			lt.sinceBlend = 0
			lt.dnSoftHits = 1
			lt.lastPubExp = lt.totalExp
		}
		return
	}
	lt.dnSoftHits = 0
	if lt.settle > 0 {
		if step >= uint64(lt.settle) {
			lt.settle = 0
			lt.snapDir = 0
		} else {
			lt.settle -= int(step)
			if (lt.snapDir > 0 && recentP > lt.slowLoss) || (lt.snapDir < 0 && recentP < lt.slowLoss) {
				lt.slowLoss = recentP
				lt.sinceBlend = 0
				lt.seen = lossRingSize
				lt.lastPubExp = lt.totalExp
			}
			return
		}
	}
	if lt.sinceBlend >= 16 {
		lt.slowLoss = 0.75*lt.slowLoss + 0.25*recentP
		lt.sinceBlend = 0
		lt.lastPubExp = lt.totalExp
	}
}

// SubtractReorder deducts packets that arrived slightly out-of-order within the
// reorder window from both cumulative totals and recent ring loss entries.
func (lt *lossTracker) SubtractReorder(n uint64) {
	if n == 0 {
		return
	}
	if n >= lt.totalLost {
		lt.totalLost = 0
	} else {
		lt.totalLost -= n
	}
	rem := n
	for step := 1; step <= lt.ringLen && rem > 0; step++ {
		idx := (lt.ringPos - step + lossRingSize) % lossRingSize
		if lt.ring[idx] != 0 {
			lt.ring[idx] = 0
			lt.ringLost--
			rem--
		}
	}
	if lt.ringLen < lossRingSize && lt.hasSample && lt.totalExp > 0 {
		lt.slowLoss = float64(lt.totalLost) / float64(lt.totalExp)
		if lt.slowLoss > 1.0 {
			lt.slowLoss = 1.0
		}
	}
}

func (lt *lossTracker) Loss() float64 {
	return lt.slowLoss
}

func (lt *lossTracker) HasSample() bool {
	return lt.hasSample
}

func (lt *lossTracker) Totals() (exp, lost uint32) {
	return uint32(lt.totalExp), uint32(lt.totalLost)
}

func (lt *lossTracker) Seen() int {
	return lt.seen
}

// ConditionalBurstLoss returns a Gilbert-Elliott-inspired conditional loss upper
// estimate combining the steady loss rate, the EWMA loss probability inside the
// 3-packet window following a prior loss, and the peak 16-packet sub-window loss
// in the 64-packet ring. Clamped to [Loss(), 0.75].
func (lt *lossTracker) ConditionalBurstLoss() float64 {
	base := lt.slowLoss
	if base < 0 {
		base = 0
	} else if base > 0.75 {
		base = 0.75
	}
	est := base
	if lt.condBurstEWMA > est {
		est = lt.condBurstEWMA
	}
	if lt.ringLen >= 16 {
		const subSz = 16
		nSubs := lt.ringLen / subSz
		maxSub := 0.0
		for s := 0; s < nSubs; s++ {
			lost := 0
			for j := 0; j < subSz; j++ {
				idx := (lt.ringPos - 1 - s*subSz - j + lossRingSize*2) % lossRingSize
				if lt.ring[idx] != 0 {
					lost++
				}
			}
			p := float64(lost) / float64(subSz)
			if p > maxSub {
				maxSub = p
			}
		}
		if scaled := maxSub * 0.85; scaled > est {
			est = scaled
		}
	}
	if est < base {
		est = base
	}
	if est > 0.75 {
		est = 0.75
	}
	return est
}

func (lt *lossTracker) BurstLevel() uint8 {
	if lt.ringLen < lossRingSize || lt.ringLost < 6 || lt.ringLost >= lossRingSize/2 {
		return 0
	}
	bothLost := 0
	prev := lt.ring[lt.ringPos]
	for i := 1; i < lossRingSize; i++ {
		cur := lt.ring[(lt.ringPos+i)%lossRingSize]
		if prev != 0 && cur != 0 {
			bothLost++
		}
		prev = cur
	}
	p := float64(lt.ringLost) / float64(lossRingSize)
	q := p
	if q < 0.05 {
		q = 0.05
	}
	nPairs := float64(lt.ringLost - 1)
	p11 := float64(bothLost) / nPairs
	if bothLost < 2 || p11 <= q+3.0*math.Sqrt(q*(1.0-q)/nPairs) {
		return 0
	}
	if p11 >= 0.55 {
		return 2
	}
	return 1
}

type pacePhase uint8

const (
	phaseDown pacePhase = iota
	phaseCruise
	phaseUp
)

type phaseBucket struct {
	samples float64
	lost    float64
	lastAt  time.Time
}

func (b *phaseBucket) add(samples, lost uint64, now time.Time) {
	if samples == 0 {
		return
	}
	b.samples += float64(samples)
	b.lost += float64(lost)
	if b.lost > b.samples {
		b.lost = b.samples
	}
	if b.samples > phaseMaxSamples {
		scale := phaseMaxSamples / b.samples
		b.samples *= scale
		b.lost *= scale
	}
	b.lastAt = now
}

func (b *phaseBucket) fresh(now time.Time) bool {
	return b.samples >= phaseMinSamples && !b.lastAt.IsZero() && now.Sub(b.lastAt) <= phaseFreshWindow
}

func (b *phaseBucket) rate() float64 {
	if b.samples <= 0 {
		return 0
	}
	return b.lost / b.samples
}

func twoPropSE(s1, l1, s2, l2 float64) float64 {
	if s1 <= 0 || s2 <= 0 {
		return 1.0
	}
	p := (l1 + l2) / (s1 + s2)
	if p < 0.015 {
		p = 0.015
	}
	if p > 0.985 {
		p = 0.985
	}
	return math.Sqrt(p * (1.0 - p) * (1.0/s1 + 1.0/s2))
}

// pacePhaseStats buckets observed loss by pacing-gain phase (down / cruise / up) to
// distinguish genuine random link loss from congestion or policer drops.
type pacePhaseStats struct {
	down   phaseBucket
	cruise phaseBucket
	up     phaseBucket
}

func (pf *pacePhaseStats) bucket(phase pacePhase) *phaseBucket {
	switch phase {
	case phaseDown:
		return &pf.down
	case phaseUp:
		return &pf.up
	default:
		return &pf.cruise
	}
}

func (pf *pacePhaseStats) Record(phase pacePhase, samples, lost uint64, now time.Time) {
	if samples == 0 {
		return
	}
	pf.bucket(phase).add(samples, lost, now)
}

func (pf *pacePhaseStats) ResetDown() {
	pf.down = phaseBucket{}
}

func (pf *pacePhaseStats) ResetProbe() {
	pf.up = phaseBucket{}
}

// JudgeDown evaluates a completed ProbeDown window against pre-down baseline
// delivery and loss to distinguish bufferless policers from constant random loss.
func (pf *pacePhaseStats) JudgeDown(downGain, downDeliv, baseDeliv, baseLoss float64, now time.Time) (policerConfirmed bool, randomConfirmed bool) {
	if downGain <= 0 || downGain >= 0.95 {
		return false, false
	}
	hasDownLoss := pf.down.samples >= 16 && !pf.down.lastAt.IsZero() && now.Sub(pf.down.lastAt) <= phaseFreshWindow
	// PCC Vivace delivery-invariance test (tightened against noisy constant random loss).
	if hasDownLoss {
		if downGain <= 0.80 && baseLoss >= 0.15 && baseDeliv > 0 && downDeliv >= baseDeliv*0.88 && pf.down.rate() < baseLoss-0.04 {
			return true, false
		}
	} else if downGain <= 0.65 && baseLoss >= 0.20 && baseDeliv > 0 && downDeliv >= baseDeliv*0.90 {
		return true, false
	}
	if hasDownLoss {
		pDown := pf.down.rate()
		pVar := pDown
		if pVar < 0.015 {
			pVar = 0.015
		}
		if pVar > 0.985 {
			pVar = 0.985
		}
		margin := 2.0 * math.Sqrt(pVar*(1.0-pVar)/pf.down.samples)
		if margin < 0.08 {
			margin = 0.08
		}
		if baseLoss > 0 && pDown+margin < baseLoss && (baseDeliv <= 0 || downDeliv >= baseDeliv*0.78) {
			return true, false
		}
		if pf.down.samples >= phaseMinSamples && pDown >= baseLoss-0.06 && (baseDeliv <= 0 || downDeliv <= baseDeliv*(downGain+0.14)) {
			return false, true
		}
	}
	return false, false
}

func (pf *pacePhaseStats) HasDown(now time.Time) bool {
	return pf.down.fresh(now)
}

// RandomLoss returns the estimated random (non-congestion) loss floor.
// proven is true when a fresh low-rate (phaseDown) baseline exists.
func (pf *pacePhaseStats) RandomLoss(now time.Time) (loss float64, proven bool) {
	if !pf.down.fresh(now) {
		return 0, false
	}
	pDown := pf.down.rate()
	if pf.cruise.fresh(now) {
		pCruise := pf.cruise.rate()
		se := twoPropSE(pf.down.samples, pf.down.lost, pf.cruise.samples, pf.cruise.lost)
		margin := 2.0 * se
		if margin < 0.03 {
			margin = 0.03
		}
		if pCruise <= pDown+margin {
			if pCruise < pDown {
				return pCruise, true
			}
			return pDown, true
		}
	}
	return pDown, true
}

// JudgeProbe decides whether a completed ProbeUp cycle increased delivered rate
// cleanly without triggering queue bloat or 2-sigma excess (policer/congestion) loss.
func (pf *pacePhaseStats) JudgeProbe(probeGain, upDeliv, cruiseDeliv float64, srttInflated bool, now time.Time) (accepted bool, isPolicer bool) {
	if srttInflated {
		return false, false
	}
	gainDelta := probeGain - 1.0
	if gainDelta < 0 {
		gainDelta = 0
	}
	var base *phaseBucket
	if pf.down.fresh(now) {
		base = &pf.down
	} else if pf.cruise.fresh(now) {
		base = &pf.cruise
	}
	if base != nil && pf.up.fresh(now) {
		pUp := pf.up.rate()
		pBase := base.rate()
		se := twoPropSE(pf.up.samples, pf.up.lost, base.samples, base.lost)
		margin := 2.0 * se
		if margin < 0.03 {
			margin = 0.03
		}
		if pUp > pBase+margin && (cruiseDeliv <= 0 || upDeliv < cruiseDeliv*(1.0+0.5*gainDelta)) {
			return false, true
		}
		severeMargin := 3.0 * se
		if severeMargin < 0.10 {
			severeMargin = 0.10
		}
		if pUp > pBase+severeMargin && (pUp-pBase) > gainDelta {
			return false, true
		}
	}
	if cruiseDeliv > 0 && upDeliv < cruiseDeliv*(1.0+0.45*gainDelta) {
		return false, false
	}
	return true, false
}

const (
	rxSeenWindowBits = 256
	rxMaxReorderDist = 240
)

// rxSeenWindow tracks arrival presence for [maxSN-255 .. maxSN] where bit 0 is maxSN.
type rxSeenWindow struct {
	w [4]uint64
}

func (m *rxSeenWindow) Reset() {
	m.w = [4]uint64{1, 0, 0, 0}
}

func (m *rxSeenWindow) Has(d int) bool {
	if d < 0 || d >= rxSeenWindowBits {
		return false
	}
	return m.w[d>>6]&(uint64(1)<<uint(d&63)) != 0
}

func (m *rxSeenWindow) Set(d int) {
	if d < 0 || d >= rxSeenWindowBits {
		return
	}
	m.w[d>>6] |= uint64(1) << uint(d&63)
}

func (m *rxSeenWindow) Shift(d int) {
	if d <= 0 {
		return
	}
	if d >= rxSeenWindowBits {
		m.Reset()
		return
	}
	ws := d >> 6
	bs := uint(d & 63)
	for i := 3; i >= 0; i-- {
		src := i - ws
		var v uint64
		if src >= 0 {
			v = m.w[src] << bs
			if bs > 0 && src-1 >= 0 {
				v |= m.w[src-1] >> (64 - bs)
			}
		}
		m.w[i] = v
	}
	m.w[0] |= 1
}
