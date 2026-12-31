package routing

import (
	"context"
	"errors"
	"math"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"kot/internal/tunnel"
	"kot/internal/tunnelproto"
)

const (
	baseFailCooldownDuration = 3 * time.Second
	maxFailCooldownDuration  = 30 * time.Second
	maxCandidateFailoverWait = 4 * time.Second
	defaultCandidateNoDLWait = 5 * time.Second
)

// ErrNoEndpoints is returned when no proxy endpoints are configured.
var ErrNoEndpoints = errors.New("routing: no proxy endpoints available")

// EndpointHandle abstracts a tunnel ClientPool for channel-aware selection.
type EndpointHandle struct {
	Name         string
	Group        string
	OpenStream   func(context.Context) (net.Conn, error)
	OpenDatagram func(context.Context) (tunnelproto.DatagramSession, error)
	Status       func() tunnel.EndpointStatus
}

// EndpointScore captures the real-time score computed for an endpoint.
type EndpointScore struct {
	Name         string  `json:"name"`
	Score        float64 `json:"score"`
	SRTTMs       int32   `json:"srtt_ms"`
	LossPct      float64 `json:"loss_pct"`
	EffectiveMB  float64 `json:"effective_mbps"`
	HealthySlots int     `json:"healthy_slots"`
}

// BalancerStatus captures live routing & balancer telemetry for /status.json.
type BalancerStatus struct {
	Strategy string          `json:"balancer"`
	Selected string          `json:"selected,omitempty"`
	Scores   []EndpointScore `json:"scores,omitempty"`
}

// Balancer selects the optimal endpoint using lock-free real-time channel
// telemetry (SRTT, residual loss, effective throughput) with zero probe overhead.
type Balancer struct {
	mu         sync.RWMutex
	strategy   string
	handles    []EndpointHandle
	failUntil  map[string]time.Time
	failStreak map[string]int
	rrIdx      atomic.Uint64
}

// NewBalancer creates a channel-aware Balancer.
func NewBalancer(strategy string, handles []EndpointHandle) *Balancer {
	b := &Balancer{
		failUntil:  make(map[string]time.Time, len(handles)),
		failStreak: make(map[string]int, len(handles)),
	}
	b.Update(strategy, handles)
	return b
}

// Update atomically replaces the strategy and endpoint handles on startup or SIGHUP reload.
func (b *Balancer) Update(strategy string, handles []EndpointHandle) {
	s := strings.ToLower(strings.TrimSpace(strategy))
	if s == "" {
		s = "auto"
	}
	cp := make([]EndpointHandle, len(handles))
	copy(cp, handles)
	b.mu.Lock()
	b.strategy = s
	b.handles = cp
	b.mu.Unlock()
}

// ScoreEndpoint computes the channel-aware cost (lower is better):
// Score = SRTT * (1 + 4.0 * LossPct/100) + 2000.0 / max(EffectiveMbps, 1)
func ScoreEndpoint(st tunnel.EndpointStatus, failedRecently bool) float64 {
	const (
		alpha          = 4.0
		beta           = 2000.0
		coldStartSRTT  = 180.0
		coldStartMbps  = 50.0
		unhealthyCost  = 1e6
		recentFailCost = 1e5
	)
	if st.HealthySlots <= 0 {
		// Distinguish cold/idle endpoints (no healthy slots yet) from actively failed ones.
		score := unhealthyCost
		if failedRecently {
			score += recentFailCost
		}
		return score
	}
	srtt := float64(st.SRTTMs)
	if srtt <= 0 {
		srtt = coldStartSRTT
	}
	eff := st.EffectiveMbps
	if eff <= 0 {
		eff = coldStartMbps
	}
	lossRatio := st.LossPct / 100.0
	if lossRatio < 0 {
		lossRatio = 0
	}
	score := srtt*(1.0+alpha*lossRatio) + beta/math.Max(eff, 1.0)
	if failedRecently {
		score += recentFailCost
	}
	return score
}

func (b *Balancer) rankHandles(strategy string, handles []EndpointHandle, failCopy map[string]time.Time, now time.Time) []EndpointHandle {
	if len(handles) <= 1 {
		return handles
	}
	switch strategy {
	case "fallback":
		return handles
	case "round-robin":
		start := int(b.rrIdx.Add(1)-1) % len(handles)
		out := make([]EndpointHandle, 0, len(handles))
		for i := 0; i < len(handles); i++ {
			out = append(out, handles[(start+i)%len(handles)])
		}
		return out
	default: // "auto" channel-aware scoring
		type scored struct {
			h     EndpointHandle
			score float64
		}
		items := make([]scored, len(handles))
		for i, h := range handles {
			var st tunnel.EndpointStatus
			if h.Status != nil {
				st = h.Status()
			}
			until := failCopy[h.Name]
			recentFail := !until.IsZero() && now.Before(until)
			items[i] = scored{h: h, score: ScoreEndpoint(st, recentFail)}
		}
		// Insertion sort (small slice) preserves declaration order on exact ties.
		for i := 1; i < len(items); i++ {
			cur := items[i]
			j := i - 1
			for j >= 0 && items[j].score > cur.score {
				items[j+1] = items[j]
				j--
			}
			items[j+1] = cur
		}
		out := make([]EndpointHandle, len(items))
		for i := range items {
			out[i] = items[i].h
		}
		return out
	}
}

func matchPreferredHandle(h EndpointHandle, preferred string) bool {
	if strings.HasPrefix(preferred, "@") {
		grp := strings.TrimSpace(preferred[1:])
		return grp != "" && strings.EqualFold(strings.TrimSpace(h.Group), grp)
	}
	if strings.Contains(preferred, "|") {
		for _, tok := range strings.Split(preferred, "|") {
			tok = strings.TrimSpace(tok)
			if tok == "" {
				continue
			}
			if strings.HasPrefix(tok, "@") {
				if strings.EqualFold(strings.TrimSpace(h.Group), strings.TrimSpace(tok[1:])) {
					return true
				}
			} else if strings.EqualFold(h.Name, tok) {
				return true
			}
		}
		return false
	}
	return strings.EqualFold(h.Name, preferred)
}

func (b *Balancer) orderedHandles(preferredName string) (strategy string, ordered []EndpointHandle) {
	now := time.Now()
	b.mu.RLock()
	strategy = b.strategy
	handles := make([]EndpointHandle, len(b.handles))
	copy(handles, b.handles)
	failCopy := make(map[string]time.Time, len(b.failUntil))
	for k, v := range b.failUntil {
		failCopy[k] = v
	}
	b.mu.RUnlock()

	if len(handles) == 0 {
		return strategy, nil
	}
	pref := strings.TrimSpace(preferredName)
	if pref != "" {
		var match, rest []EndpointHandle
		for _, h := range handles {
			if matchPreferredHandle(h, pref) {
				match = append(match, h)
			} else {
				rest = append(rest, h)
			}
		}
		if len(match) > 0 {
			rankedMatch := b.rankHandles(strategy, match, failCopy, now)
			rankedRest := b.rankHandles(strategy, rest, failCopy, now)
			return strategy, append(rankedMatch, rankedRest...)
		}
	}
	return strategy, b.rankHandles(strategy, handles, failCopy, now)
}

func (b *Balancer) markFailed(name string) {
	b.mu.Lock()
	streak := b.failStreak[name] + 1
	if streak > 4 {
		streak = 4
	}
	b.failStreak[name] = streak
	cooldown := baseFailCooldownDuration << uint(streak-1)
	if cooldown > maxFailCooldownDuration {
		cooldown = maxFailCooldownDuration
	}
	b.failUntil[name] = time.Now().Add(cooldown)
	b.mu.Unlock()
}

func (b *Balancer) markOK(name string) {
	b.mu.Lock()
	delete(b.failUntil, name)
	delete(b.failStreak, name)
	b.mu.Unlock()
}

// candidateContext bounds a non-final failover candidate's dial time so a
// single blackholed/dead endpoint cannot consume the caller's entire timeout
// and starve healthy sibling endpoints.
func candidateContext(parent context.Context, isLast bool) (context.Context, context.CancelFunc) {
	if isLast {
		return parent, func() {}
	}
	if dl, ok := parent.Deadline(); ok {
		rem := time.Until(dl)
		if rem <= 400*time.Millisecond {
			return parent, func() {}
		}
		budget := rem / 2
		if budget > maxCandidateFailoverWait {
			budget = maxCandidateFailoverWait
		}
		if budget < 400*time.Millisecond {
			budget = 400 * time.Millisecond
		}
		return context.WithTimeout(parent, budget)
	}
	return context.WithTimeout(parent, defaultCandidateNoDLWait)
}

// OpenStream opens a proxy TCP stream on the best available endpoint with automatic failover.
func (b *Balancer) OpenStream(ctx context.Context, preferred string) (net.Conn, string, error) {
	_, ordered := b.orderedHandles(preferred)
	if len(ordered) == 0 {
		return nil, "", ErrNoEndpoints
	}
	var lastErr error
	for i, h := range ordered {
		if h.OpenStream == nil {
			continue
		}
		attemptCtx, cancel := candidateContext(ctx, i == len(ordered)-1)
		conn, err := h.OpenStream(attemptCtx)
		cancel()
		if err == nil {
			b.markOK(h.Name)
			return conn, h.Name, nil
		}
		lastErr = err
		b.markFailed(h.Name)
		if ctx.Err() != nil {
			return nil, "", ctx.Err()
		}
	}
	if lastErr == nil {
		lastErr = ErrNoEndpoints
	}
	return nil, "", lastErr
}

// OpenDatagram opens a native datagram session on the best available endpoint with failover.
func (b *Balancer) OpenDatagram(ctx context.Context, preferred string) (tunnelproto.DatagramSession, string, error) {
	_, ordered := b.orderedHandles(preferred)
	if len(ordered) == 0 {
		return nil, "", ErrNoEndpoints
	}
	var lastErr error
	for i, h := range ordered {
		if h.OpenDatagram == nil {
			continue
		}
		attemptCtx, cancel := candidateContext(ctx, i == len(ordered)-1)
		dg, err := h.OpenDatagram(attemptCtx)
		cancel()
		if err == nil {
			b.markOK(h.Name)
			return dg, h.Name, nil
		}
		lastErr = err
		if errors.Is(err, tunnelproto.ErrDatagramUnsupported) {
			return nil, "", err
		}
		b.markFailed(h.Name)
		if ctx.Err() != nil {
			return nil, "", ctx.Err()
		}
	}
	if lastErr == nil {
		lastErr = ErrNoEndpoints
	}
	return nil, "", lastErr
}

// Snapshot returns live scoring and selected-endpoint telemetry for /status.json.
func (b *Balancer) Snapshot() BalancerStatus {
	now := time.Now()
	b.mu.RLock()
	strat := b.strategy
	handles := make([]EndpointHandle, len(b.handles))
	copy(handles, b.handles)
	failCopy := make(map[string]time.Time, len(b.failUntil))
	for k, v := range b.failUntil {
		failCopy[k] = v
	}
	b.mu.RUnlock()

	st := BalancerStatus{Strategy: strat, Scores: make([]EndpointScore, 0, len(handles))}
	bestScore := math.MaxFloat64
	for _, h := range handles {
		var es tunnel.EndpointStatus
		if h.Status != nil {
			es = h.Status()
		}
		until := failCopy[h.Name]
		recentFail := !until.IsZero() && now.Before(until)
		sc := ScoreEndpoint(es, recentFail)
		st.Scores = append(st.Scores, EndpointScore{
			Name:         h.Name,
			Score:        math.Round(sc*10) / 10,
			SRTTMs:       es.SRTTMs,
			LossPct:      es.LossPct,
			EffectiveMB:  es.EffectiveMbps,
			HealthySlots: es.HealthySlots,
		})
		if sc < bestScore {
			bestScore = sc
			st.Selected = h.Name
		}
	}
	return st
}
