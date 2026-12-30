package tunnel

import (
	"sync"
	"time"
)

type portStats struct {
	ewmaSRTTMs    float64
	ewmaLoss      float64
	samples       int
	failStreak    int
	cooldownUntil time.Time
	lastTriedAt   time.Time
}

func (st *portStats) isReady(now time.Time) bool {
	return st != nil && (st.cooldownUntil.IsZero() || !now.Before(st.cooldownUntil))
}

type portTracker struct {
	mu    sync.Mutex
	ports []uint16
	stats map[uint16]*portStats
}

func newPortTracker(ports []uint16) *portTracker {
	pt := &portTracker{
		ports: append([]uint16(nil), ports...),
		stats: make(map[uint16]*portStats, len(ports)),
	}
	for _, p := range ports {
		pt.stats[p] = &portStats{}
	}
	return pt
}

func (pt *portTracker) observe(port uint16, srttMs int32, loss float64, now time.Time) {
	if pt == nil || port == 0 || srttMs <= 0 {
		return
	}
	pt.mu.Lock()
	defer pt.mu.Unlock()
	st, ok := pt.stats[port]
	if !ok {
		return
	}
	loss = clampFloat64(loss, 0, 1)
	if st.samples == 0 {
		st.ewmaSRTTMs = float64(srttMs)
		st.ewmaLoss = loss
	} else {
		st.ewmaSRTTMs = 0.70*st.ewmaSRTTMs + 0.30*float64(srttMs)
		st.ewmaLoss = 0.70*st.ewmaLoss + 0.30*loss
	}
	st.samples++
	st.failStreak = 0
	st.cooldownUntil = time.Time{}
	st.lastTriedAt = now
}

func (pt *portTracker) recordSuccess(port uint16, now time.Time) {
	if pt == nil || port == 0 {
		return
	}
	pt.mu.Lock()
	defer pt.mu.Unlock()
	if st, ok := pt.stats[port]; ok {
		st.failStreak = 0
		st.cooldownUntil = time.Time{}
		st.lastTriedAt = now
	}
}

func (pt *portTracker) recordFail(port uint16, now time.Time) {
	if pt == nil || port == 0 {
		return
	}
	pt.mu.Lock()
	defer pt.mu.Unlock()
	if st, ok := pt.stats[port]; ok {
		st.failStreak++
		shift := min(st.failStreak-1, 4)
		cooldown := min((15*time.Second)<<uint(shift), 5*time.Minute)
		st.cooldownUntil = now.Add(cooldown)
		st.lastTriedAt = now
	}
}

func (pt *portTracker) pickUntriedPortLocked(slotIdx int, excludePort uint16, now time.Time) uint16 {
	if slotIdx >= 0 && excludePort == 0 {
		cand := pt.ports[slotIdx%len(pt.ports)]
		if st := pt.stats[cand]; st.isReady(now) && st.samples == 0 {
			st.lastTriedAt = now
			return cand
		}
	}
	for _, p := range pt.ports {
		if p == excludePort {
			continue
		}
		if st := pt.stats[p]; st.isReady(now) && st.samples == 0 {
			st.lastTriedAt = now
			return p
		}
	}
	return 0
}

func (pt *portTracker) pickStaleAlternateLocked(excludePort uint16, now time.Time) uint16 {
	if excludePort == 0 {
		return 0
	}
	for _, p := range pt.ports {
		if p == excludePort {
			continue
		}
		st := pt.stats[p]
		if st.isReady(now) && !st.lastTriedAt.IsZero() && now.Sub(st.lastTriedAt) >= 2*time.Minute {
			st.lastTriedAt = now
			return p
		}
	}
	return 0
}

func (pt *portTracker) pickBestScoredPortLocked(excludePort uint16, skipExclude bool, now time.Time) uint16 {
	var bestPort uint16
	bestScore := 1e18
	for _, p := range pt.ports {
		if skipExclude && p == excludePort {
			continue
		}
		st := pt.stats[p]
		if !st.isReady(now) {
			continue
		}
		score := st.ewmaSRTTMs * (1.0 + 5.0*st.ewmaLoss)
		if st.samples == 0 {
			score = 150.0
		}
		if score < bestScore {
			bestScore = score
			bestPort = p
		}
	}
	return bestPort
}

func (pt *portTracker) pickPort(slotIdx int, excludePort uint16, now time.Time) uint16 {
	if pt == nil {
		return 0
	}
	pt.mu.Lock()
	defer pt.mu.Unlock()
	if len(pt.ports) == 0 {
		return 0
	}
	if len(pt.ports) == 1 {
		return pt.ports[0]
	}

	if slotIdx == 0 && excludePort == 0 {
		p0 := pt.ports[0]
		if st0 := pt.stats[p0]; st0.isReady(now) && st0.samples < 3 {
			st0.lastTriedAt = now
			return p0
		}
	}
	if p := pt.pickUntriedPortLocked(slotIdx, excludePort, now); p != 0 {
		return p
	}
	if p := pt.pickStaleAlternateLocked(excludePort, now); p != 0 {
		return p
	}
	if p := pt.pickBestScoredPortLocked(excludePort, excludePort != 0, now); p != 0 {
		pt.stats[p].lastTriedAt = now
		return p
	}
	if p := pt.pickBestScoredPortLocked(excludePort, false, now); p != 0 {
		pt.stats[p].lastTriedAt = now
		return p
	}
	// All ports are in cooldown: rotate to the least recently tried port so
	// retries never stay pinned to a single dead port.
	best := pt.ports[0]
	var bestTime time.Time
	if st := pt.stats[best]; st != nil {
		bestTime = st.lastTriedAt
	}
	for _, p := range pt.ports[1:] {
		var t time.Time
		if st := pt.stats[p]; st != nil {
			t = st.lastTriedAt
		}
		if t.Before(bestTime) {
			best = p
			bestTime = t
		}
	}
	if st := pt.stats[best]; st != nil {
		st.lastTriedAt = now
	}
	return best
}
