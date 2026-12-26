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

	lossReportOOBLen        = 14
	lossReportOOBV2Len      = 18
	lossReportMagic0        = 'R'
	lossReportMagic1        = 'L'
	lossReportVersion       = 1
	lossReportVersionV2     = 2
	lossReportFlagBurstMask = byte(0x03)
	owdQueueInvalid         = uint16(0xFFFF)
	owdMinFilterWindow      = 30 * time.Second
	owdBucketDuration       = 200 * time.Millisecond
	owdGradRingSize         = 8

	binomLossAlarm = 5e-4
)

var owdRefTime = time.Now()

func owdNowMs() uint32 {
	return uint32(time.Since(owdRefTime) / time.Millisecond)
}

var logFactorials [1200]float64

func init() {
	for i := range logFactorials {
		logFactorials[i], _ = math.Lgamma(float64(i) + 1.0)
	}
}

func logFact(x int) float64 {
	if x >= 0 && x < len(logFactorials) {
		return logFactorials[x]
	}
	v, _ := math.Lgamma(float64(x) + 1.0)
	return v
}

func binomTailUpper(n, k int, q float64) float64 {
	if k <= 0 {
		return 1.0
	}
	if k > n || q <= 0 {
		return 0.0
	}
	if q >= 1 {
		return 1.0
	}
	t := math.Exp(logFact(n) - logFact(k) - logFact(n-k) + float64(k)*math.Log(q) + float64(n-k)*math.Log1p(-q))
	sum, odds := t, q/(1-q)
	for i := k; i < n && sum < binomLossAlarm && t > sum*1e-17; i++ {
		t *= float64(n-i) / float64(i+1) * odds
		sum += t
	}
	return sum
}

func binomTooMany(n, k int, q float64) bool {
	if n <= 0 || k <= 0 {
		return false
	}
	if q <= 0 {
		return k >= 3
	}
	if q >= 1 {
		return false
	}
	d := float64(k) - float64(n)*q
	if d <= 0 || d*d <= 4*float64(n)*q*(1-q) {
		return false
	}
	return binomTailUpper(n, k, q) < binomLossAlarm
}

func binomTooFew(n, k int, q float64) bool {
	if n <= 0 || k >= n || q <= 0 {
		return false
	}
	if q >= 1 {
		return k <= n-3
	}
	return binomTooMany(n, n-k, 1-q)
}

func binomChanged(n, k int, q float64) bool {
	qLo := q
	if qLo < 0.002 {
		qLo = 0.002
	}
	return binomTooMany(n, k, qLo) || binomTooFew(n, k, q)
}

func fisherMoreThan(n1, k1, n2, k2 int) float64 {
	if n1 <= 0 || n2 <= 0 {
		return 1.0
	}
	if k1 < 0 {
		k1 = 0
	} else if k1 > n1 {
		k1 = n1
	}
	if k2 < 0 {
		k2 = 0
	} else if k2 > n2 {
		k2 = n2
	}
	if k1 <= 0 {
		return 1.0
	}
	n, k := n1+n2, k1+k2
	lc := func(a, b int) float64 { return logFact(a) - logFact(b) - logFact(a-b) }
	all := lc(n, n1)
	maxX := k
	if n1 < maxX {
		maxX = n1
	}
	sum := 0.0
	for x := k1; x <= maxX; x++ {
		if k-x > n2 {
			continue
		}
		t := math.Exp(lc(k, x) + lc(n-k, n1-x) - all)
		sum += t
		if t < sum*1e-12 {
			break
		}
	}
	if sum > 1.0 {
		return 1.0
	}
	return sum
}

func wilsonUpperLoss(p float64, seen int, z float64) float64 {
	if p <= 0 || seen <= 0 || z <= 0 {
		return p
	}
	if p >= 0.75 {
		return 0.75
	}
	n := float64(seen)
	z2 := z * z
	denom := 1.0 + z2/n
	center := p + z2/(2*n)
	rad := z * math.Sqrt(p*(1-p)/n+z2/(4*n*n))
	u := (center + rad) / denom
	if u < p {
		return p
	}
	if u > 0.75 {
		return 0.75
	}
	return u
}

// lossTracker maintains a 64-packet sliding-window loss estimator with
// exact binomial tail changepoint detection and unbiased bootstrap.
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
	if !lt.hasSample {
		lt.slowLoss = recentP
		lt.hasSample = true
		lt.sinceBlend = 0
		lt.seen = lossRingSize
		lt.lastPubExp = lt.totalExp
		return
	}
	qLo := lt.slowLoss
	if qLo < 0.002 {
		qLo = 0.002
	}
	up := binomTooMany(lossRingSize, lt.ringLost, qLo)
	dn := binomTooFew(lossRingSize, lt.ringLost, lt.slowLoss)
	if up || dn {
		lt.slowLoss = recentP
		lt.sinceBlend = 0
		lt.seen = lossRingSize
		lt.lastPubExp = lt.totalExp
		lt.settle = lossRingSize
		if up {
			lt.snapDir = 1
		} else {
			lt.snapDir = -1
		}
		return
	}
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
	if !binomTooMany(lt.ringLost-1, bothLost, q) {
		return 0
	}
	p11 := float64(bothLost) / float64(lt.ringLost-1)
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

func bucketCounts(b *phaseBucket) (n, k int) {
	n = int(math.Round(b.samples))
	if n < 0 {
		n = 0
	}
	k = int(math.Round(b.lost))
	if k < 0 {
		k = 0
	} else if k > n {
		k = n
	}
	return n, k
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
		nDown, kDown := bucketCounts(&pf.down)
		if ((baseLoss > 0 && pDown+0.06 < baseLoss && binomTooFew(nDown, kDown, baseLoss)) ||
			(baseLoss > 0 && pDown+margin < baseLoss)) && (baseDeliv <= 0 || downDeliv >= baseDeliv*0.78) {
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
		nCruise, kCruise := bucketCounts(&pf.cruise)
		nDown, kDown := bucketCounts(&pf.down)
		if pCruise <= pDown+0.03 || fisherMoreThan(nCruise, kCruise, nDown, kDown) >= 0.01 {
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
		nUp, kUp := bucketCounts(&pf.up)
		nBase, kBase := bucketCounts(base)
		pMore := fisherMoreThan(nUp, kUp, nBase, kBase)
		if pUp > pBase+0.03 && pMore < 0.01 && (cruiseDeliv <= 0 || upDeliv < cruiseDeliv*(1.0+0.5*gainDelta)) {
			return false, true
		}
		if pUp > pBase+0.10 && (pUp-pBase) > gainDelta && pMore < binomLossAlarm {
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

// encodeLossReportOOBV2 encodes an 18-byte receiver->sender physical loss + OWD report.
func encodeLossReportOOBV2(lossPermille uint16, flags byte, rxExpected, rxLost uint32, fwdQueueMs uint16, fwdSlopeMsPerSec float64, hasOWD bool) [lossReportOOBV2Len]byte {
	var buf [lossReportOOBV2Len]byte
	buf[0] = lossReportMagic0
	buf[1] = lossReportMagic1
	buf[2] = lossReportVersionV2
	buf[3] = flags
	binary.BigEndian.PutUint16(buf[4:6], lossPermille)
	binary.BigEndian.PutUint32(buf[6:10], rxExpected)
	binary.BigEndian.PutUint32(buf[10:14], rxLost)
	if hasOWD {
		binary.BigEndian.PutUint16(buf[14:16], fwdQueueMs)
		scaled := math.Round(fwdSlopeMsPerSec * 10.0)
		if scaled < -3000 {
			scaled = -3000
		} else if scaled > 3000 {
			scaled = 3000
		}
		binary.BigEndian.PutUint16(buf[16:18], uint16(int16(scaled)))
	} else {
		binary.BigEndian.PutUint16(buf[14:16], owdQueueInvalid)
		binary.BigEndian.PutUint16(buf[16:18], 0)
	}
	return buf
}

// decodeLossReportOOBAny decodes either a v1 (14B) or v2 (18B) OOB loss report.
func decodeLossReportOOBAny(data []byte) (lossPermille uint16, flags byte, rxExpected, rxLost uint32, fwdQueueMs int32, fwdSlope float64, hasOWD bool, ok bool) {
	if len(data) == lossReportOOBLen {
		p, fl, exp, lost, valid := decodeLossReportOOB(data)
		return p, fl, exp, lost, 0, 0, false, valid
	}
	if len(data) != lossReportOOBV2Len || data[0] != lossReportMagic0 || data[1] != lossReportMagic1 || data[2] != lossReportVersionV2 {
		return 0, 0, 0, 0, 0, 0, false, false
	}
	lossPermille = binary.BigEndian.Uint16(data[4:6])
	flags = data[3]
	rxExpected = binary.BigEndian.Uint32(data[6:10])
	rxLost = binary.BigEndian.Uint32(data[10:14])
	rawQ := binary.BigEndian.Uint16(data[14:16])
	if rawQ != owdQueueInvalid {
		fwdQueueMs = int32(rawQ)
		fwdSlope = float64(int16(binary.BigEndian.Uint16(data[16:18]))) / 10.0
		hasOWD = true
	}
	return lossPermille, flags, rxExpected, rxLost, fwdQueueMs, fwdSlope, hasOWD, true
}

type owdMinSample struct {
	t time.Time
	v int32
}

type owdGradSample struct {
	t time.Time
	v float64
}

// owdTracker estimates relative forward one-way queueing delay and GCC-style
// inter-arrival gradient using KCP's existing 32-bit sender timestamp (`ts`).
// It stays clock-offset invariant and immune to NTP jumps (monotonic rx clock),
// and relies on brutal.go's bidirectional RTT cross-guard against oscillator drift.
type owdTracker struct {
	hasAnchor    bool
	anchor       uint32
	minWin       [3]owdMinSample
	queueEWMA    float64
	hasSample    bool
	bucketStart  time.Time
	bucketMinRel int32
	bucketHas    bool
	gradBuf      [owdGradRingSize]owdGradSample
	gradPos      int
	gradLen      int
	lastSlope    float64
}

func (o *owdTracker) Reset() {
	*o = owdTracker{}
}

func (o *owdTracker) resetMinWin(now time.Time, v int32) {
	s := owdMinSample{t: now, v: v}
	o.minWin[0] = s
	o.minWin[1] = s
	o.minWin[2] = s
}

func (o *owdTracker) updateMinWin(now time.Time, v int32) int32 {
	val := owdMinSample{t: now, v: v}
	if o.minWin[0].t.IsZero() || v <= o.minWin[0].v || now.Sub(o.minWin[2].t) > owdMinFilterWindow {
		o.resetMinWin(now, v)
		return v
	} else if v <= o.minWin[1].v {
		o.minWin[1] = val
		o.minWin[2] = val
	} else if v <= o.minWin[2].v {
		o.minWin[2] = val
	}
	dt := now.Sub(o.minWin[0].t)
	if dt > owdMinFilterWindow {
		o.minWin[0] = o.minWin[1]
		o.minWin[1] = o.minWin[2]
		o.minWin[2] = val
		if now.Sub(o.minWin[0].t) > owdMinFilterWindow {
			o.minWin[0] = o.minWin[1]
			o.minWin[1] = o.minWin[2]
			o.minWin[2] = val
		}
	} else if o.minWin[1].t.Equal(o.minWin[0].t) && dt > owdMinFilterWindow/4 {
		o.minWin[1] = val
		o.minWin[2] = val
	} else if o.minWin[2].t.Equal(o.minWin[1].t) && dt > owdMinFilterWindow/2 {
		o.minWin[2] = val
	}
	return o.minWin[0].v
}

func (o *owdTracker) computeSlopeLocked(now time.Time) {
	var xs [owdGradRingSize]float64
	var ys [owdGradRingSize]float64
	n := 0
	var t0 time.Time
	for i := 0; i < o.gradLen; i++ {
		s := o.gradBuf[i]
		if s.t.IsZero() || now.Sub(s.t) > 4*time.Second {
			continue
		}
		if n == 0 || s.t.Before(t0) {
			t0 = s.t
		}
		n++
	}
	if n < 4 {
		o.lastSlope = 0
		return
	}
	minX, maxX := 0.0, 0.0
	n = 0
	for i := 0; i < o.gradLen; i++ {
		s := o.gradBuf[i]
		if s.t.IsZero() || now.Sub(s.t) > 4*time.Second {
			continue
		}
		x := s.t.Sub(t0).Seconds()
		xs[n] = x
		ys[n] = s.v
		if n == 0 || x < minX {
			minX = x
		}
		if n == 0 || x > maxX {
			maxX = x
		}
		n++
	}
	if n < 4 || maxX-minX < 0.4 {
		o.lastSlope = 0
		return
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
		o.lastSlope = 0
		return
	}
	o.lastSlope = num / den
}

func (o *owdTracker) Observe(now time.Time, rxNowMs, pktTS uint32) {
	if now.IsZero() || pktTS == 0 {
		return
	}
	raw := rxNowMs - pktTS
	if !o.hasAnchor {
		o.anchor = raw
		o.hasAnchor = true
		o.resetMinWin(now, 0)
	}
	rel := int32(raw - o.anchor)
	if rel < -60_000 || rel > 60_000 {
		o.Reset()
		o.anchor = raw
		o.hasAnchor = true
		o.resetMinWin(now, 0)
		rel = 0
	}
	minBase := o.updateMinWin(now, rel)
	q := rel - minBase
	if q < 0 {
		q = 0
	} else if q > 5000 {
		q = 5000
	}
	if !o.hasSample {
		o.queueEWMA = float64(q)
		o.hasSample = true
	} else {
		o.queueEWMA = 0.75*o.queueEWMA + 0.25*float64(q)
	}
	if !o.bucketHas {
		o.bucketStart = now
		o.bucketMinRel = rel
		o.bucketHas = true
		return
	}
	if rel < o.bucketMinRel {
		o.bucketMinRel = rel
	}
	if now.Sub(o.bucketStart) >= owdBucketDuration {
		o.gradBuf[o.gradPos] = owdGradSample{t: now, v: float64(o.bucketMinRel)}
		o.gradPos = (o.gradPos + 1) % owdGradRingSize
		if o.gradLen < owdGradRingSize {
			o.gradLen++
		}
		o.computeSlopeLocked(now)
		o.bucketStart = now
		o.bucketMinRel = rel
	}
}

func (o *owdTracker) HasSample() bool {
	return o.hasSample
}

func (o *owdTracker) QueueMs() int32 {
	if !o.hasSample {
		return 0
	}
	q := int32(math.Round(o.queueEWMA))
	if q < 0 {
		return 0
	}
	return q
}

func (o *owdTracker) SlopeMsPerSec() float64 {
	return o.lastSlope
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
