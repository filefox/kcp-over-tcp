package tunnel

import (
	"crypto/rand"
	"encoding/binary"
	"sync"
	"time"

	"kot/internal/config"
)

const maxTrackedPorts = 128

type portStats struct {
	ewmaSRTTMs    float64
	ewmaLoss      float64
	samples       int
	failStreak    int
	cooldownUntil time.Time
	lastTriedAt   time.Time
}

func (st *portStats) isReady(now time.Time) bool {
	return st == nil || st.cooldownUntil.IsZero() || !now.Before(st.cooldownUntil)
}

type portTracker struct {
	mu      sync.Mutex
	primary uint16
	ranges  []config.PortRange
	total   int
	ports   []uint16 // populated only when total <= 64 for fast ordered hunting
	stats   map[uint16]*portStats
}

func newPortTracker(ports []uint16) *portTracker {
	if len(ports) == 0 {
		return &portTracker{stats: make(map[uint16]*portStats)}
	}
	raw := make([]config.PortRange, len(ports))
	for i, p := range ports {
		raw[i] = config.PortRange{Start: p, End: p}
	}
	return newPortTrackerRanges(raw, ports[0])
}

func newPortTrackerRanges(ranges []config.PortRange, primary uint16) *portTracker {
	coalesced := config.CoalescePortRanges(ranges)
	total := config.TotalPortsInRanges(coalesced)
	if primary == 0 && len(coalesced) > 0 {
		primary = coalesced[0].Start
	}
	pt := &portTracker{
		primary: primary,
		ranges:  coalesced,
		total:   total,
		stats:   make(map[uint16]*portStats, min(total, maxTrackedPorts)),
	}
	if total > 0 && total <= 64 {
		pt.ports = make([]uint16, 0, total)
		if primary != 0 {
			pt.ports = append(pt.ports, primary)
		}
		for _, r := range coalesced {
			for p := uint32(r.Start); p <= uint32(r.End); p++ {
				up := uint16(p)
				if up != primary {
					pt.ports = append(pt.ports, up)
				}
			}
		}
		for _, p := range pt.ports {
			pt.stats[p] = &portStats{}
		}
	}
	return pt
}

func (pt *portTracker) TotalPorts() int {
	if pt == nil {
		return 0
	}
	pt.mu.Lock()
	n := pt.total
	pt.mu.Unlock()
	return n
}

func (pt *portTracker) ensureStatLocked(port uint16, now time.Time) *portStats {
	st := pt.stats[port]
	if st != nil {
		return st
	}
	if len(pt.stats) >= maxTrackedPorts {
		var oldestP uint16
		var oldestAt time.Time
		for p, s := range pt.stats {
			if oldestP == 0 || s.lastTriedAt.Before(oldestAt) {
				oldestP = p
				oldestAt = s.lastTriedAt
			}
		}
		if oldestP != 0 {
			delete(pt.stats, oldestP)
		}
	}
	st = &portStats{lastTriedAt: now}
	pt.stats[port] = st
	return st
}

func cryptoRandIntn(n int) int {
	if n <= 1 {
		return 0
	}
	var b [4]byte
	_, _ = rand.Read(b[:])
	return int(binary.BigEndian.Uint32(b[:]) % uint32(n))
}

func (pt *portTracker) observe(port uint16, srttMs int32, loss float64, now time.Time) {
	if pt == nil || port == 0 || srttMs <= 0 {
		return
	}
	pt.mu.Lock()
	defer pt.mu.Unlock()
	st := pt.ensureStatLocked(port, now)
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
	st := pt.ensureStatLocked(port, now)
	st.failStreak = 0
	st.cooldownUntil = time.Time{}
	st.lastTriedAt = now
}

func (pt *portTracker) recordFail(port uint16, now time.Time) {
	if pt == nil || port == 0 {
		return
	}
	pt.mu.Lock()
	defer pt.mu.Unlock()
	st := pt.ensureStatLocked(port, now)
	st.failStreak++
	shift := min(st.failStreak-1, 4)
	cooldown := min((15*time.Second)<<uint(shift), 5*time.Minute)
	st.cooldownUntil = now.Add(cooldown)
	st.lastTriedAt = now
}

func (pt *portTracker) pickUntriedPortLocked(slotIdx int, excludePort uint16, now time.Time) uint16 {
	if slotIdx >= 0 && excludePort == 0 && len(pt.ports) > 0 {
		cand := pt.ports[slotIdx%len(pt.ports)]
		if st := pt.stats[cand]; st.isReady(now) && (st == nil || st.samples == 0) {
			pt.ensureStatLocked(cand, now).lastTriedAt = now
			return cand
		}
	}
	for _, p := range pt.ports {
		if p == excludePort {
			continue
		}
		if st := pt.stats[p]; st.isReady(now) && (st == nil || st.samples == 0) {
			pt.ensureStatLocked(p, now).lastTriedAt = now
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
		if st != nil && st.isReady(now) && !st.lastTriedAt.IsZero() && now.Sub(st.lastTriedAt) >= 2*time.Minute {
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
		score := 150.0
		if st != nil && st.samples > 0 {
			score = st.ewmaSRTTMs * (1.0 + 5.0*st.ewmaLoss)
		}
		if score < bestScore {
			bestScore = score
			bestPort = p
		}
	}
	return bestPort
}

func (pt *portTracker) pickRandomFromRangesLocked(excludePort uint16, now time.Time) uint16 {
	if pt.total <= 0 {
		return pt.primary
	}
	for attempt := 0; attempt < 16; attempt++ {
		idx := cryptoRandIntn(pt.total)
		p, ok := config.PortAtIndex(pt.ranges, idx)
		if !ok || p == 0 {
			continue
		}
		if pt.total > 1 && p == excludePort {
			continue
		}
		if st := pt.stats[p]; st != nil && !st.isReady(now) {
			continue
		}
		pt.ensureStatLocked(p, now).lastTriedAt = now
		return p
	}
	if p, ok := config.PortAtIndex(pt.ranges, cryptoRandIntn(pt.total)); ok && p != 0 {
		return p
	}
	return pt.primary
}

func (pt *portTracker) pickHopPort(excludePort uint16, now time.Time) uint16 {
	cands := pt.pickHopCandidates(excludePort, 1, now)
	if len(cands) == 0 {
		return 0
	}
	return cands[0]
}

// pickHopCandidates returns up to maxCount ready alternate ports (excluding excludePort)
// for proactive port hopping so a blocked hop port (e.g. transparent proxy on :8443)
// can be cooled down and bypassed cleanly without falling back to a worse tier.
func (pt *portTracker) pickHopCandidates(excludePort uint16, maxCount int, now time.Time) []uint16 {
	if pt == nil || maxCount <= 0 {
		return nil
	}
	pt.mu.Lock()
	defer pt.mu.Unlock()
	if pt.total <= 1 {
		if pt.primary != 0 && pt.primary != excludePort {
			return []uint16{pt.primary}
		}
		return nil
	}
	out := make([]uint16, 0, min(maxCount, pt.total))
	seen := make(map[uint16]struct{}, min(maxCount, 16))
	if len(pt.ports) > 0 && len(pt.ports) <= 16 {
		start := cryptoRandIntn(len(pt.ports))
		for i := 0; i < len(pt.ports) && len(out) < maxCount; i++ {
			p := pt.ports[(start+i)%len(pt.ports)]
			if p == excludePort {
				continue
			}
			if st := pt.stats[p]; st.isReady(now) {
				pt.ensureStatLocked(p, now).lastTriedAt = now
				out = append(out, p)
				seen[p] = struct{}{}
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	for attempt := 0; attempt < maxCount*4 && len(out) < maxCount; attempt++ {
		p := pt.pickRandomFromRangesLocked(excludePort, now)
		if p == 0 || p == excludePort {
			continue
		}
		if _, dup := seen[p]; dup {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	return out
}

func (pt *portTracker) pickPortLocked(slotIdx int, excludePort uint16, now time.Time) uint16 {
	if pt.total == 0 {
		return 0
	}
	if pt.total == 1 {
		return pt.primary
	}
	if len(pt.ports) == 0 {
		return pt.pickRandomFromRangesLocked(excludePort, now)
	}
	if slotIdx == 0 && excludePort == 0 {
		p0 := pt.ports[0]
		if st0 := pt.stats[p0]; st0.isReady(now) && (st0 == nil || st0.samples < 3) {
			pt.ensureStatLocked(p0, now).lastTriedAt = now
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
		pt.ensureStatLocked(p, now).lastTriedAt = now
		return p
	}
	if p := pt.pickBestScoredPortLocked(excludePort, false, now); p != 0 {
		pt.ensureStatLocked(p, now).lastTriedAt = now
		return p
	}
	// All ports are in cooldown: rotate to the least recently tried port so
	// retries never stay pinned to a single dead port (e.g. Caddy on UDP :443).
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
	pt.ensureStatLocked(best, now).lastTriedAt = now
	return best
}

func (pt *portTracker) pickPort(slotIdx int, excludePort uint16, now time.Time) uint16 {
	if pt == nil {
		return 0
	}
	pt.mu.Lock()
	defer pt.mu.Unlock()
	return pt.pickPortLocked(slotIdx, excludePort, now)
}

// candidatePorts returns an ordered list of candidate ports for tier-first
// multi-port hunting: best/ready ports come first, followed by cooldown ports
// as a last resort so Tier-1 exhausts all configured ports before falling back
// to Tier-2 UDP or Tier-3 XHTTP.
func (pt *portTracker) candidatePorts(slotIdx int, excludePort uint16, maxCount int, now time.Time) []uint16 {
	if pt == nil {
		return nil
	}
	pt.mu.Lock()
	defer pt.mu.Unlock()
	if pt.total == 0 {
		return nil
	}
	if pt.total == 1 {
		return []uint16{pt.primary}
	}
	limit := maxCount
	if len(pt.ports) > 0 && len(pt.ports) <= 16 {
		limit = len(pt.ports)
	} else if limit <= 0 {
		limit = 6
	}

	first := pt.pickPortLocked(slotIdx, excludePort, now)
	if first == 0 {
		return nil
	}
	out := make([]uint16, 0, min(limit, pt.total))
	seen := make(map[uint16]struct{}, min(limit, 16))
	out = append(out, first)
	seen[first] = struct{}{}

	if len(pt.ports) > 0 {
		var readyRest []uint16
		var coolRest []uint16
		for _, p := range pt.ports {
			if _, ok := seen[p]; ok || p == excludePort {
				continue
			}
			if st := pt.stats[p]; st.isReady(now) {
				readyRest = append(readyRest, p)
			} else {
				coolRest = append(coolRest, p)
			}
		}
		for _, p := range readyRest {
			if len(out) >= limit {
				break
			}
			seen[p] = struct{}{}
			out = append(out, p)
		}
		for _, p := range coolRest {
			if len(out) >= limit {
				break
			}
			seen[p] = struct{}{}
			out = append(out, p)
		}
		if excludePort != 0 && len(out) < limit {
			if _, ok := seen[excludePort]; !ok {
				out = append(out, excludePort)
			}
		}
		return out
	}

	if pt.primary != 0 && pt.primary != excludePort {
		if _, ok := seen[pt.primary]; !ok {
			if st := pt.stats[pt.primary]; st.isReady(now) {
				out = append([]uint16{pt.primary}, out...)
				seen[pt.primary] = struct{}{}
				if len(out) > limit {
					out = out[:limit]
				}
			}
		}
	}
	for attempt := 0; attempt < limit*4 && len(out) < limit; attempt++ {
		p := pt.pickRandomFromRangesLocked(excludePort, now)
		if p == 0 {
			continue
		}
		if _, ok := seen[p]; ok {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	return out
}
