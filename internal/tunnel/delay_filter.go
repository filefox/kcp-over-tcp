package tunnel

import (
	"math"
	"time"
)

const (
	owdMinFilterWindow = 30 * time.Second
	owdBucketDuration  = 200 * time.Millisecond
	owdGradRingSize    = 8
	rttTrendRingSize   = 8
)

var owdRefTime = time.Now()

func owdNowMs() uint32 {
	return uint32(time.Since(owdRefTime) / time.Millisecond)
}

type timeFloatSample struct {
	t time.Time
	v float64
}

// linearSlopeMsPerSec computes the OLS slope (units/sec) over samples within the
// last 4 seconds, requiring at least 4 samples spanning >= 0.4s. Zero allocations.
func linearSlopeMsPerSec(samples []timeFloatSample, now time.Time) (float64, bool) {
	var xs [rttTrendRingSize]float64
	var ys [rttTrendRingSize]float64
	n := 0
	var t0 time.Time
	for i := 0; i < len(samples); i++ {
		s := samples[i]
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
	minX, maxX := 0.0, 0.0
	n = 0
	for i := 0; i < len(samples) && n < len(xs); i++ {
		s := samples[i]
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

type owdMinSample struct {
	t time.Time
	v int32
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
	gradBuf      [owdGradRingSize]timeFloatSample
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
		o.gradBuf[o.gradPos] = timeFloatSample{t: now, v: float64(o.bucketMinRel)}
		o.gradPos = (o.gradPos + 1) % owdGradRingSize
		if o.gradLen < owdGradRingSize {
			o.gradLen++
		}
		if slope, ok := linearSlopeMsPerSec(o.gradBuf[:o.gradLen], now); ok {
			o.lastSlope = slope
		} else {
			o.lastSlope = 0
		}
		o.bucketStart = now
		o.bucketMinRel = rel
	}
}

func (o *owdTracker) HasSample() bool { return o.hasSample }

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

func (o *owdTracker) SlopeMsPerSec() float64 { return o.lastSlope }

// winMaxFilter implements a zero-allocation 3-sample Kathleen Nichols /
// Van Jacobson windowed max-filter (modeled on Linux kernel win_minmax).
type winMaxFilter struct {
	s [3]timeFloatSample
}

func (f *winMaxFilter) Reset(now time.Time, v float64) {
	if v <= 0 || now.IsZero() {
		f.s = [3]timeFloatSample{}
		return
	}
	sample := timeFloatSample{t: now, v: v}
	f.s[0] = sample
	f.s[1] = sample
	f.s[2] = sample
}

func (f *winMaxFilter) Update(now time.Time, v float64, win time.Duration) float64 {
	if v <= 0 {
		return f.Max(now, win)
	}
	val := timeFloatSample{t: now, v: v}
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

// rttTrendEstimator tracks recent SRTT samples for GCC-style delay-gradient
// slope estimation and Copa-style standing-RTT lookup.
type rttTrendEstimator struct {
	buf [rttTrendRingSize]timeFloatSample
	pos int
	len int
}

func (e *rttTrendEstimator) Observe(now time.Time, rttMs int32) {
	if rttMs <= 0 || now.IsZero() {
		return
	}
	e.buf[e.pos] = timeFloatSample{t: now, v: float64(rttMs)}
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
	return linearSlopeMsPerSec(e.buf[:e.len], now)
}

func (e *rttTrendEstimator) StandingRTTMs(now time.Time, win time.Duration) (int32, bool) {
	found := false
	minRTT := 0.0
	for i := 0; i < e.len; i++ {
		s := e.buf[i]
		if s.t.IsZero() || now.Sub(s.t) > win {
			continue
		}
		if !found || s.v < minRTT {
			minRTT = s.v
			found = true
		}
	}
	if !found {
		return 0, false
	}
	return int32(minRTT), true
}
