package tunnel

import (
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	fecMemFreshAge     = 30 * time.Minute
	fecMemMediumAge    = 24 * time.Hour
	fecMemMaxAge       = 7 * 24 * time.Hour
	diurnalPriorMinAge = 12 * time.Hour
	diurnalBucketHours = 4
	// Cap cold-start seeded FEC so a transient past spike (e.g. 95%) never blasts
	// 1.95x wire overhead from packet #1 and triggers instant queue-bloat collapse.
	// Live auto-fec can still climb to 95% if sustained loss proves it necessary.
	fecMemMaxInitPct = 60
)

// DiurnalSlot stores EWMA-smoothed path metrics for a 4-hour time-of-day window.
type DiurnalSlot struct {
	DownBWMbps int   `json:"down_bw_mbps,omitempty"`
	MinRTTMs   int   `json:"min_rtt_ms,omitempty"`
	DownFECPct int   `json:"down_fec_pct,omitempty"`
	LossPct    *int  `json:"loss_pct,omitempty"`
	Samples    int   `json:"samples,omitempty"`
	UpdatedAt  int64 `json:"updated_at,omitempty"`
}

// NodeFECMemory persists the last observed steady-state downlink (server->client)
// and uplink (client->server) FEC percentages and optional downlink loss percentage
// for a remote server endpoint.
type NodeFECMemory struct {
	DownFECPct int                    `json:"down_fec_pct"`
	UpFECPct   int                    `json:"up_fec_pct"`
	LossPct    *int                   `json:"loss_pct,omitempty"`
	DownBWMbps int                    `json:"down_bw_mbps,omitempty"`
	MinRTTMs   int                    `json:"min_rtt_ms,omitempty"`
	Diurnal    map[string]DiurnalSlot `json:"diurnal,omitempty"`
	UpdatedAt  int64                  `json:"updated_at"`
}

func diurnalBucketKey(t time.Time) string {
	start := (t.Hour() / diurnalBucketHours) * diurnalBucketHours
	switch start {
	case 0:
		return "00-04"
	case 4:
		return "04-08"
	case 8:
		return "08-12"
	case 12:
		return "12-16"
	case 16:
		return "16-20"
	default:
		return "20-24"
	}
}

func blendDiurnalInt(prev, sample int, prevUpdatedAt int64, now time.Time) int {
	if prev > 0 && prevUpdatedAt > 0 && now.Sub(time.Unix(prevUpdatedAt, 0)) <= fecMemMaxAge {
		return int(math.Round(0.65*float64(prev) + 0.35*float64(sample)))
	}
	return sample
}

// FECMemoryStore stores per-node FEC memory on disk using atomic temp-file renames.
type FECMemoryStore struct {
	mu    sync.Mutex
	path  string
	nodes map[string]NodeFECMemory
	dirty bool
}

var (
	sharedFECMemMu     sync.Mutex
	sharedFECMemStores = make(map[string]*FECMemoryStore)
)

// DefaultFECMemoryPath returns the default cross-platform persistent file path
// for client-side per-node FEC memory. Under Linux systemd services running as
// root without $HOME/$XDG_CACHE_HOME, uses /var/lib/kcp-over-tcp/fec-memory.json
// so learned memory survives reboots.
func DefaultFECMemoryPath() string {
	if dir, err := os.UserCacheDir(); err == nil && dir != "" {
		return filepath.Join(dir, "kcp-over-tcp", "fec-memory.json")
	}
	if runtime.GOOS == "linux" && os.Geteuid() == 0 {
		return "/var/lib/kcp-over-tcp/fec-memory.json"
	}
	return filepath.Join(os.TempDir(), "kcp-over-tcp-fec-memory.json")
}

// SharedFECMemoryStore returns a process-wide shared FECMemoryStore for path so
// multi-endpoint clients safely share one JSON file without clobbering writes.
// Passing "none" or "off" disables persistence and returns nil.
func SharedFECMemoryStore(path string) *FECMemoryStore {
	trimmed := strings.TrimSpace(path)
	if strings.EqualFold(trimmed, "none") || strings.EqualFold(trimmed, "off") || strings.EqualFold(trimmed, "false") {
		return nil
	}
	if trimmed == "" {
		if testing.Testing() {
			return nil
		}
		trimmed = DefaultFECMemoryPath()
	}
	clean := filepath.Clean(trimmed)
	sharedFECMemMu.Lock()
	defer sharedFECMemMu.Unlock()
	if st, ok := sharedFECMemStores[clean]; ok {
		return st
	}
	st := OpenFECMemoryStore(clean)
	sharedFECMemStores[clean] = st
	return st
}

// OpenFECMemoryStore loads an existing FEC memory JSON file or initializes an
// empty store if the file does not exist or cannot be parsed.
func OpenFECMemoryStore(path string) *FECMemoryStore {
	st := &FECMemoryStore{
		path:  path,
		nodes: make(map[string]NodeFECMemory),
	}
	if path == "" {
		return st
	}
	data, err := os.ReadFile(path)
	if err != nil || len(data) == 0 {
		return st
	}
	var parsed map[string]NodeFECMemory
	if err := json.Unmarshal(data, &parsed); err == nil && parsed != nil {
		st.nodes = parsed
	}
	return st
}

func decayFECMemoryPct(pct int, age time.Duration, maxPct int) int {
	if pct < 0 {
		pct = 0
	}
	switch {
	case age <= fecMemFreshAge:
		// Recent sample: trust directly (skip warmup on proven clean or lossy links).
	case age <= fecMemMediumAge:
		// Older sample (30m..24h): add gentle cushion on low values to protect against
		// peak-hour loss transitions while keeping high-loss memories intact.
		capFloor := 20
		if pct > capFloor {
			capFloor = pct
		}
		if pct+10 < capFloor {
			pct += 10
		} else {
			pct = capFloor
		}
	default:
		// Stale sample (24h..7d): add wider cushion up to 25%.
		capFloor := 25
		if pct > capFloor {
			capFloor = pct
		}
		if pct+15 < capFloor {
			pct += 15
		} else {
			pct = capFloor
		}
	}
	if maxPct > 0 && pct > maxPct {
		pct = maxPct
	}
	return pct
}

func diurnalPriorSlot(entry NodeFECMemory, now time.Time) (DiurnalSlot, bool) {
	if entry.Diurnal == nil {
		return DiurnalSlot{}, false
	}
	slot, ok := entry.Diurnal[diurnalBucketKey(now)]
	if !ok || slot.UpdatedAt <= 0 {
		return DiurnalSlot{}, false
	}
	slotAge := now.Sub(time.Unix(slot.UpdatedAt, 0))
	if slotAge < diurnalPriorMinAge || slotAge > fecMemMaxAge {
		return DiurnalSlot{}, false
	}
	return slot, true
}

func (s *FECMemoryStore) mutateNodeLocked(
	serverAddr string,
	now time.Time,
	updateDiurnal bool,
	shouldWrite func(prev NodeFECMemory, exists bool, slot DiurnalSlot, slotExists bool, stale, slotStale bool) bool,
	apply func(next *NodeFECMemory, slot *DiurnalSlot),
) {
	prev, exists := s.nodes[serverAddr]
	nowUnix := now.Unix()
	staleTs := !exists || nowUnix-prev.UpdatedAt >= 300
	bk := diurnalBucketKey(now)
	slot, slotExists := prev.Diurnal[bk]
	slotStale := !slotExists || nowUnix-slot.UpdatedAt >= 300
	if !shouldWrite(prev, exists, slot, slotExists, staleTs, slotStale) {
		return
	}
	next := prev
	apply(&next, &slot)
	if updateDiurnal {
		if next.Diurnal == nil {
			next.Diurnal = make(map[string]DiurnalSlot)
		}
		slot.Samples++
		slot.UpdatedAt = nowUnix
		next.Diurnal[bk] = slot
	}
	next.UpdatedAt = nowUnix
	s.nodes[serverAddr] = next
	s.dirty = true
}

// ResolveInitial returns the time-decayed initial (downPct, upPct) FEC recommendation
// for serverAddr, or hasMem=false if no valid non-expired entry exists.
func (s *FECMemoryStore) ResolveInitial(serverAddr string, now time.Time, maxPct int) (downPct, upPct int, hasMem bool) {
	if s == nil || serverAddr == "" {
		return 0, 0, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, ok := s.nodes[serverAddr]
	if !ok || entry.UpdatedAt <= 0 {
		return 0, 0, false
	}
	age := now.Sub(time.Unix(entry.UpdatedAt, 0))
	if age < 0 {
		age = 0
	}
	if age > fecMemMaxAge {
		return 0, 0, false
	}
	if maxPct <= 0 || maxPct > fecMemMaxInitPct {
		maxPct = fecMemMaxInitPct
	}
	downPct = decayFECMemoryPct(entry.DownFECPct, age, maxPct)
	upPct = decayFECMemoryPct(entry.UpFECPct, age, maxPct)
	if age > fecMemFreshAge {
		if slot, ok := diurnalPriorSlot(entry, now); ok && slot.DownFECPct > downPct {
			downPct = min(slot.DownFECPct, maxPct)
		}
	}
	// Sanity-bound remembered downlink FEC against observed physical loss so legacy
	// poisoned entries (e.g. down_fec_pct=81 with loss_pct=0..1 from idle tail-flushes)
	// cannot blast 60% wire bloat on cold start.
	if entry.LossPct != nil && age <= fecMemMediumAge {
		lp := *entry.LossPct
		switch {
		case lp == 0 && downPct > 20:
			downPct = 20
		case lp <= 2 && downPct > 30:
			downPct = 30
		}
	}
	return downPct, upPct, true
}

// Update records observed steady-state downlink and/or uplink FEC percentages for serverAddr.
func (s *FECMemoryStore) Update(serverAddr string, downPct, upPct int, hasDown, hasUp bool, now time.Time) {
	if s == nil || serverAddr == "" || (!hasDown && !hasUp) {
		return
	}
	clampedDown := clampInt(downPct, 0, extMaxFECPct)
	clampedUp := clampInt(upPct, 0, extMaxFECPct)

	s.mu.Lock()
	defer s.mu.Unlock()
	s.mutateNodeLocked(serverAddr, now, hasDown,
		func(prev NodeFECMemory, exists bool, slot DiurnalSlot, slotExists bool, stale, slotStale bool) bool {
			nextDown, nextUp := prev.DownFECPct, prev.UpFECPct
			if hasDown {
				nextDown = clampedDown
			}
			if hasUp {
				nextUp = clampedUp
			}
			changed := !exists || nextDown != prev.DownFECPct || nextUp != prev.UpFECPct
			slotChanged := hasDown && (!slotExists || slot.DownFECPct != nextDown)
			return changed || stale || (hasDown && (slotStale || slotChanged))
		},
		func(next *NodeFECMemory, slot *DiurnalSlot) {
			if hasDown {
				next.DownFECPct = clampedDown
				slot.DownFECPct = blendDiurnalInt(slot.DownFECPct, clampedDown, slot.UpdatedAt, now)
			}
			if hasUp {
				next.UpFECPct = clampedUp
			}
		},
	)
}

// ResolveInitialLoss returns a recently remembered pre-FEC downlink loss ratio
// (only for fresh entries <= fecMemFreshAge so stale peak-hour loss never mis-stripes).
func (s *FECMemoryStore) ResolveInitialLoss(serverAddr string, now time.Time) (float64, bool) {
	if s == nil || serverAddr == "" {
		return 0, false
	}
	s.mu.Lock()
	entry, ok := s.nodes[serverAddr]
	s.mu.Unlock()
	if !ok || entry.UpdatedAt <= 0 || entry.LossPct == nil {
		return 0, false
	}
	age := now.Sub(time.Unix(entry.UpdatedAt, 0))
	if age < 0 {
		age = 0
	}
	if age > fecMemFreshAge {
		return 0, false
	}
	pct := *entry.LossPct
	if pct < 0 {
		pct = 0
	}
	if pct > 80 {
		pct = 80
	}
	return float64(pct) / 100.0, true
}

// UpdateLoss records an observed pre-FEC downlink loss percentage (0..100) for serverAddr.
func (s *FECMemoryStore) UpdateLoss(serverAddr string, lossPct int, now time.Time) {
	if s == nil || serverAddr == "" {
		return
	}
	val := clampInt(lossPct, 0, 100)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.mutateNodeLocked(serverAddr, now, true,
		func(prev NodeFECMemory, exists bool, slot DiurnalSlot, slotExists bool, stale, slotStale bool) bool {
			changed := !exists || prev.LossPct == nil || *prev.LossPct != val
			slotChanged := !slotExists || slot.LossPct == nil || *slot.LossPct != val
			return changed || stale || slotStale || slotChanged
		},
		func(next *NodeFECMemory, slot *DiurnalSlot) {
			v := val
			next.LossPct = &v
			blended := val
			if slot.LossPct != nil {
				blended = blendDiurnalInt(*slot.LossPct, val, slot.UpdatedAt, now)
			}
			slot.LossPct = &blended
		},
	)
}

// UpdatePathResume records observed downlink bandwidth (Mbps) and minimum RTT (ms)
// for Careful Resume on subsequent connections.
func (s *FECMemoryStore) UpdatePathResume(serverAddr string, downBWMbps, minRTTMs int, now time.Time) {
	if s == nil || serverAddr == "" || downBWMbps < 10 || minRTTMs <= 0 {
		return
	}
	downBWMbps = clampInt(downBWMbps, 10, 10000)
	minRTTMs = clampInt(minRTTMs, 1, 5000)
	s.mu.Lock()
	defer s.mu.Unlock()
	if prev, exists := s.nodes[serverAddr]; exists && prev.LossPct != nil && *prev.LossPct >= 50 && downBWMbps < 30 {
		// Avoid persisting a transient heavy-loss stall as the node's remembered capacity.
		return
	}
	s.mutateNodeLocked(serverAddr, now, true,
		func(prev NodeFECMemory, exists bool, slot DiurnalSlot, slotExists bool, stale, slotStale bool) bool {
			changed := !exists || prev.DownBWMbps != downBWMbps || prev.MinRTTMs != minRTTMs
			slotChanged := !slotExists || slot.DownBWMbps != downBWMbps || slot.MinRTTMs != minRTTMs
			return changed || stale || slotStale || slotChanged
		},
		func(next *NodeFECMemory, slot *DiurnalSlot) {
			next.DownBWMbps = downBWMbps
			next.MinRTTMs = minRTTMs
			slot.DownBWMbps = blendDiurnalInt(slot.DownBWMbps, downBWMbps, slot.UpdatedAt, now)
			slot.MinRTTMs = blendDiurnalInt(slot.MinRTTMs, minRTTMs, slot.UpdatedAt, now)
		},
	)
}

// ResolveResume returns cached (downBWMbps, minRTTMs) if fresh (<= fecMemFreshAge),
// or a diurnal time-of-day prior from a previous day (12h <= age <= 7d).
func (s *FECMemoryStore) ResolveResume(serverAddr string, now time.Time) (downBWMbps, minRTTMs int, ok bool) {
	if s == nil || serverAddr == "" {
		return 0, 0, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, exists := s.nodes[serverAddr]
	if !exists || entry.UpdatedAt <= 0 {
		return 0, 0, false
	}
	age := now.Sub(time.Unix(entry.UpdatedAt, 0))
	if age < 0 {
		age = 0
	}
	if age <= fecMemFreshAge && entry.DownBWMbps >= 10 && entry.MinRTTMs > 0 {
		return entry.DownBWMbps, entry.MinRTTMs, true
	}
	if slot, ok := diurnalPriorSlot(entry, now); ok && slot.DownBWMbps >= 10 && slot.MinRTTMs > 0 {
		return slot.DownBWMbps, slot.MinRTTMs, true
	}
	return 0, 0, false
}

// Save atomically persists dirty memory entries to disk.
func (s *FECMemoryStore) Save() error {
	if s == nil || s.path == "" {
		return nil
	}
	s.mu.Lock()
	if !s.dirty {
		s.mu.Unlock()
		return nil
	}
	snapshot := make(map[string]NodeFECMemory, len(s.nodes))
	for k, v := range s.nodes {
		cp := v
		if v.LossPct != nil {
			lp := *v.LossPct
			cp.LossPct = &lp
		}
		if v.Diurnal != nil {
			dm := make(map[string]DiurnalSlot, len(v.Diurnal))
			for bk, slot := range v.Diurnal {
				sc := slot
				if slot.LossPct != nil {
					slp := *slot.LossPct
					sc.LossPct = &slp
				}
				dm[bk] = sc
			}
			cp.Diurnal = dm
		}
		snapshot[k] = cp
	}
	s.dirty = false
	s.mu.Unlock()

	data, err := json.MarshalIndent(snapshot, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".fec-memory-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, s.path); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}
