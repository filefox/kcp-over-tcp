package tunnel

import (
	"encoding/binary"
	"math"
	"time"
)

const (
	lossRingSize     = 64
	phaseMaxSamples  = 512.0
	phaseMinSamples  = 24.0
	phaseFreshWindow = 30 * time.Second

	lossReportOOBLen  = 14
	lossReportMagic0  = 'R'
	lossReportMagic1  = 'L'
	lossReportVersion = 1
)

// lossTracker maintains a 64-packet sliding-window loss estimator with
// 3-sigma binomial step-change detection and unbiased bootstrap.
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

	slowLoss  float64
	hasSample bool
}

func (lt *lossTracker) pushOutcome(isLost uint8) {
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
	lt.totalExp += delivered + lost
	lt.totalLost += lost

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
			for range ones {
				lt.pushOutcome(1)
			}
			for range delivered {
				lt.pushOutcome(0)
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
	pVar := lt.slowLoss
	if pVar < 0.015 {
		pVar = 0.015
	}
	sigma := math.Sqrt(pVar * (1.0 - pVar) / float64(lossRingSize))
	if !lt.hasSample || math.Abs(recentP-lt.slowLoss) > 3.0*sigma {
		lt.slowLoss = recentP
		lt.hasSample = true
		lt.sinceBlend = 0
		lt.lastPubExp = lt.totalExp
	} else if lt.sinceBlend >= 16 {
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

// phaseFate buckets observed loss by pacing-gain phase (down / cruise / up) to
// distinguish genuine random link loss from congestion or policer drops.
type phaseFate struct {
	down   phaseBucket
	cruise phaseBucket
	up     phaseBucket
}

func (pf *phaseFate) bucket(phase pacePhase) *phaseBucket {
	switch phase {
	case phaseDown:
		return &pf.down
	case phaseUp:
		return &pf.up
	default:
		return &pf.cruise
	}
}

func (pf *phaseFate) Record(phase pacePhase, samples, lost uint64, now time.Time) {
	if samples == 0 {
		return
	}
	pf.bucket(phase).add(samples, lost, now)
}

func (pf *phaseFate) ResetDown() {
	pf.down = phaseBucket{}
}

func (pf *phaseFate) ResetProbe() {
	pf.up = phaseBucket{}
}

// JudgeDown evaluates a completed ProbeDown window against pre-down baseline
// delivery and loss to distinguish bufferless policers from constant random loss.
func (pf *phaseFate) JudgeDown(downGain, downDeliv, baseDeliv, baseLoss float64, now time.Time) (policerConfirmed bool, randomConfirmed bool) {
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

func (pf *phaseFate) HasDown(now time.Time) bool {
	return pf.down.fresh(now)
}

// RandomLoss returns the estimated random (non-congestion) loss floor.
// proven is true when a fresh low-rate (phaseDown) baseline exists.
func (pf *phaseFate) RandomLoss(now time.Time) (loss float64, proven bool) {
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
func (pf *phaseFate) JudgeProbe(probeGain, upDeliv, cruiseDeliv float64, srttInflated bool, now time.Time) (accepted bool, isPolicer bool) {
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

// encodeLossReportOOB encodes a 14-byte receiver->sender physical loss report
// transmitted unreliably via KCP OOB frames.
func encodeLossReportOOB(lossPermille uint16, flags byte, rxExpected, rxLost uint32) [lossReportOOBLen]byte {
	var buf [lossReportOOBLen]byte
	buf[0] = lossReportMagic0
	buf[1] = lossReportMagic1
	buf[2] = lossReportVersion
	buf[3] = flags
	binary.BigEndian.PutUint16(buf[4:6], lossPermille)
	binary.BigEndian.PutUint32(buf[6:10], rxExpected)
	binary.BigEndian.PutUint32(buf[10:14], rxLost)
	return buf
}

// decodeLossReportOOB parses a 14-byte OOB loss report.
func decodeLossReportOOB(data []byte) (lossPermille uint16, flags byte, rxExpected, rxLost uint32, ok bool) {
	if len(data) != lossReportOOBLen || data[0] != lossReportMagic0 || data[1] != lossReportMagic1 || data[2] != lossReportVersion {
		return 0, 0, 0, 0, false
	}
	return binary.BigEndian.Uint16(data[4:6]), data[3], binary.BigEndian.Uint32(data[6:10]), binary.BigEndian.Uint32(data[10:14]), true
}

type winMaxSample struct {
	t time.Time
	v float64
}

// winMaxFilter implements a zero-allocation 3-sample Kathleen Nichols /
// Van Jacobson windowed max-filter (modeled on Linux kernel win_minmax).
type winMaxFilter struct {
	s [3]winMaxSample
}

func (f *winMaxFilter) Reset(now time.Time, v float64) {
	if v <= 0 || now.IsZero() {
		f.s = [3]winMaxSample{}
		return
	}
	sample := winMaxSample{t: now, v: v}
	f.s[0] = sample
	f.s[1] = sample
	f.s[2] = sample
}

func (f *winMaxFilter) Update(now time.Time, v float64, win time.Duration) float64 {
	if v <= 0 {
		return f.Max(now, win)
	}
	val := winMaxSample{t: now, v: v}
	if f.s[0].t.IsZero() || v >= f.s[0].v || now.Sub(f.s[2].t) > win {
		f.Reset(now, v)
		return v
	} else if v >= f.s[1].v {
		f.s[1] = val
		f.s[2] = val
	} else if v >= f.s[2].v {
		f.s[2] = val
	}
	dt := now.Sub(f.s[0].t)
	if dt > win {
		f.s[0] = f.s[1]
		f.s[1] = f.s[2]
		f.s[2] = val
		if now.Sub(f.s[0].t) > win {
			f.s[0] = f.s[1]
			f.s[1] = f.s[2]
			f.s[2] = val
		}
	} else if f.s[1].t.Equal(f.s[0].t) && dt > win/4 {
		f.s[1] = val
		f.s[2] = val
	} else if f.s[2].t.Equal(f.s[1].t) && dt > win/2 {
		f.s[2] = val
	}
	return f.s[0].v
}

func (f *winMaxFilter) Max(now time.Time, win time.Duration) float64 {
	for i := range f.s {
		if !f.s[i].t.IsZero() && now.Sub(f.s[i].t) <= win {
			return f.s[i].v
		}
	}
	return 0
}

func (f *winMaxFilter) HasSample(now time.Time, win time.Duration) bool {
	return f.Max(now, win) > 0
}

const rttTrendRingSize = 8

type rttTrendSample struct {
	t     time.Time
	rttMs float64
}

// rttTrendEstimator tracks recent SRTT samples for GCC-style delay-gradient
// slope estimation and Copa-style standing-RTT lookup.
type rttTrendEstimator struct {
	buf [rttTrendRingSize]rttTrendSample
	pos int
	len int
}

func (e *rttTrendEstimator) Observe(now time.Time, rttMs int32) {
	if rttMs <= 0 || now.IsZero() {
		return
	}
	e.buf[e.pos] = rttTrendSample{t: now, rttMs: float64(rttMs)}
	e.pos = (e.pos + 1) % rttTrendRingSize
	if e.len < rttTrendRingSize {
		e.len++
	}
}

func (e *rttTrendEstimator) Reset() {
	e.pos = 0
	e.len = 0
}

func (e *rttTrendEstimator) SlopeMsPerSec(now time.Time) (float64, bool) {
	var xs [rttTrendRingSize]float64
	var ys [rttTrendRingSize]float64
	n := 0
	minX := 0.0
	maxX := 0.0
	var t0 time.Time
	for i := 0; i < e.len; i++ {
		s := e.buf[i]
		if s.t.IsZero() || now.Sub(s.t) > 4*time.Second {
			continue
		}
		if n == 0 || s.t.Before(t0) {
			t0 = s.t
		}
		n++
	}
	if n < 4 {
		return 0, false
	}
	n = 0
	for i := 0; i < e.len; i++ {
		s := e.buf[i]
		if s.t.IsZero() || now.Sub(s.t) > 4*time.Second {
			continue
		}
		x := s.t.Sub(t0).Seconds()
		xs[n] = x
		ys[n] = s.rttMs
		if n == 0 || x < minX {
			minX = x
		}
		if n == 0 || x > maxX {
			maxX = x
		}
		n++
	}
	if n < 4 || maxX-minX < 0.4 {
		return 0, false
	}
	var sumX, sumY float64
	for i := 0; i < n; i++ {
		sumX += xs[i]
		sumY += ys[i]
	}
	mx := sumX / float64(n)
	my := sumY / float64(n)
	var num, den float64
	for i := 0; i < n; i++ {
		dx := xs[i] - mx
		num += dx * (ys[i] - my)
		den += dx * dx
	}
	if den <= 1e-9 {
		return 0, false
	}
	return num / den, true
}

func (e *rttTrendEstimator) StandingRTTMs(now time.Time, win time.Duration) (int32, bool) {
	found := false
	minRTT := 0.0
	for i := 0; i < e.len; i++ {
		s := e.buf[i]
		if s.t.IsZero() || now.Sub(s.t) > win {
			continue
		}
		if !found || s.rttMs < minRTT {
			minRTT = s.rttMs
			found = true
		}
	}
	if !found {
		return 0, false
	}
	return int32(minRTT), true
}
