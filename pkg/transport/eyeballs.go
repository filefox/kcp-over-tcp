package transport

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultEyeballsStagger  = 650 * time.Millisecond
	defaultEyeballsSticky   = 5 * time.Minute
	defaultPortHuntStagger  = 450 * time.Millisecond
	minPortHuntStagger      = 150 * time.Millisecond
	defaultTierPhaseTimeout = 4500 * time.Millisecond
)

// Candidate describes one ranked transport option for HappyEyeballsDialer.
type Candidate struct {
	Name      string
	MultiPort bool // when true, DialPorts probes all candidate ports on this tier before falling back
	Preflight func() error
	Dial      func(ctx context.Context, port uint16) (*DialResult, error)
}

// HappyEyeballsDialer races ranked transport candidates with staggered start,
// instant preflight skipping for unprivileged/unavailable backends, and sticky
// caching of the last working transport.
type HappyEyeballsDialer struct {
	name       string
	candidates []Candidate
	stagger    time.Duration
	stickyTTL  time.Duration

	mu          sync.Mutex
	stickyName  string
	stickyUntil time.Time
	activeName  atomic.Pointer[string]
	onSelect    atomic.Pointer[func(winner string)]
}

var (
	_ Dialer          = (*HappyEyeballsDialer)(nil)
	_ MultiPortDialer = (*HappyEyeballsDialer)(nil)
	_ TierDialer      = (*HappyEyeballsDialer)(nil)
)

// NewHappyEyeballsDialer constructs a cross-transport Happy Eyeballs v3 racer.
func NewHappyEyeballsDialer(name string, candidates []Candidate, stagger time.Duration) *HappyEyeballsDialer {
	if name == "" {
		name = "auto"
	}
	if stagger <= 0 {
		stagger = defaultEyeballsStagger
	}
	return &HappyEyeballsDialer{
		name:       name,
		candidates: append([]Candidate(nil), candidates...),
		stagger:    stagger,
		stickyTTL:  defaultEyeballsSticky,
	}
}

func (d *HappyEyeballsDialer) Name() string { return d.name }

// ActiveTransport returns the name of the most recently won transport.
func (d *HappyEyeballsDialer) ActiveTransport() string {
	if p := d.activeName.Load(); p != nil {
		return *p
	}
	return ""
}

// Preflight succeeds if at least one candidate passes its own preflight check.
func (d *HappyEyeballsDialer) Preflight() error {
	var lastErr error
	for _, c := range d.candidates {
		if c.Preflight == nil {
			return nil
		}
		if err := c.Preflight(); err == nil {
			return nil
		} else {
			lastErr = err
		}
	}
	if lastErr == nil {
		return errors.New("happy-eyeballs: no transport candidates configured")
	}
	return lastErr
}

func (d *HappyEyeballsDialer) orderedCandidates() []Candidate {
	var eligible []Candidate
	for _, c := range d.candidates {
		if c.Preflight != nil {
			if err := c.Preflight(); err != nil {
				continue
			}
		}
		eligible = append(eligible, c)
	}
	d.mu.Lock()
	sticky := d.stickyName
	valid := sticky != "" && time.Now().Before(d.stickyUntil)
	d.mu.Unlock()
	if !valid || len(eligible) <= 1 {
		return eligible
	}
	for i, c := range eligible {
		if c.Name == sticky {
			if i > 0 {
				copy(eligible[1:i+1], eligible[0:i])
				eligible[0] = c
			}
			break
		}
	}
	return eligible
}

func (d *HappyEyeballsDialer) clearSticky(name string) {
	d.mu.Lock()
	if d.stickyName == name {
		d.stickyName = ""
		d.stickyUntil = time.Time{}
	}
	d.mu.Unlock()
}

// SetOnSelect registers an optional callback invoked whenever the active winning
// transport changes (initial selection or fallback transition).
func (d *HappyEyeballsDialer) SetOnSelect(fn func(winner string)) {
	if fn == nil {
		d.onSelect.Store(nil)
		return
	}
	d.onSelect.Store(&fn)
}

func (d *HappyEyeballsDialer) setWinner(name string) {
	d.mu.Lock()
	prev := d.stickyName
	d.stickyName = name
	d.stickyUntil = time.Now().Add(d.stickyTTL)
	d.mu.Unlock()
	cp := name
	d.activeName.Store(&cp)
	if prev != name {
		if fnPtr := d.onSelect.Load(); fnPtr != nil && *fnPtr != nil {
			(*fnPtr)(name)
		}
	}
}

// Dial launches eligible candidates with staggered start, returns the first
// successful DialResult, and cancels/closes all losing attempts cleanly.
func (d *HappyEyeballsDialer) Dial(ctx context.Context, port uint16) (*DialResult, error) {
	eligible := d.orderedCandidates()
	if len(eligible) == 0 {
		return nil, ErrPrivilegeUnavailable
	}
	type attempt struct {
		name string
		res  *DialResult
		err  error
	}
	raceCtx, cancelRace := context.WithCancel(ctx)
	defer cancelRace()

	resCh := make(chan attempt, len(eligible))
	launched := 0
	var lastErr error
	launch := func(idx int) {
		cand := eligible[idx]
		launched++
		go func() {
			res, err := cand.Dial(raceCtx, port)
			resCh <- attempt{name: cand.Name, res: res, err: err}
		}()
	}

	launch(0)
	var staggerTimer *time.Timer
	var staggerCh <-chan time.Time
	scheduleNext := func() {
		if launched >= len(eligible) {
			staggerCh = nil
			return
		}
		if staggerTimer != nil {
			staggerTimer.Stop()
		}
		staggerTimer = time.NewTimer(d.stagger)
		staggerCh = staggerTimer.C
	}
	scheduleNext()
	defer func() {
		if staggerTimer != nil {
			staggerTimer.Stop()
		}
	}()

	completed := 0
	for completed < launched || launched < len(eligible) {
		select {
		case <-ctx.Done():
			cancelRace()
			go func(rem int) {
				for i := 0; i < rem; i++ {
					a := <-resCh
					if a.res != nil {
						_ = a.res.Close()
					}
				}
			}(launched - completed)
			return nil, ctx.Err()
		case <-staggerCh:
			launch(launched)
			scheduleNext()
		case a := <-resCh:
			completed++
			if a.err == nil && a.res != nil {
				d.setWinner(a.name)
				cancelRace()
				// Ensure any losing attempts still in flight close their resources promptly.
				if rem := launched - completed; rem > 0 {
					go func(pending int) {
						for i := 0; i < pending; i++ {
							loser := <-resCh
							if loser.res != nil {
								_ = loser.res.Close()
							}
						}
					}(rem)
				}
				return a.res, nil
			}
			lastErr = a.err
			d.clearSticky(a.name)
			// If all currently running attempts failed and more candidates remain, launch next immediately.
			if completed == launched && launched < len(eligible) {
				launch(launched)
				scheduleNext()
			}
		}
	}
	if lastErr != nil {
		return nil, fmt.Errorf("happy-eyeballs: all %d transports failed: %w", len(eligible), lastErr)
	}
	return nil, errors.New("happy-eyeballs: all transports failed")
}

func dedupPorts(ports []uint16) []uint16 {
	if len(ports) <= 1 {
		if len(ports) == 1 && ports[0] != 0 {
			return ports
		}
		return nil
	}
	seen := make(map[uint16]struct{}, len(ports))
	out := make([]uint16, 0, len(ports))
	for _, p := range ports {
		if p == 0 {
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

func tierPhaseContext(parent context.Context, remTiers int) (context.Context, context.CancelFunc) {
	if remTiers <= 0 {
		return parent, func() {}
	}
	if dl, ok := parent.Deadline(); ok {
		rem := time.Until(dl)
		if rem <= 400*time.Millisecond {
			return parent, func() {}
		}
		budget := (rem * 55) / 100
		if budget > defaultTierPhaseTimeout {
			budget = defaultTierPhaseTimeout
		}
		if budget < 400*time.Millisecond {
			budget = 400 * time.Millisecond
		}
		return context.WithTimeout(parent, budget)
	}
	return context.WithTimeout(parent, defaultTierPhaseTimeout)
}

func (d *HappyEyeballsDialer) portHuntStagger(ctx context.Context, portCount int) time.Duration {
	step := defaultPortHuntStagger
	if d.stagger > 0 && d.stagger < step {
		step = d.stagger
	}
	if dl, ok := ctx.Deadline(); ok && portCount > 1 {
		rem := time.Until(dl)
		if rem > 0 {
			maxStep := rem / time.Duration(portCount+2)
			if maxStep < step {
				floor := minPortHuntStagger
				if d.stagger > 0 && d.stagger < floor {
					floor = d.stagger
				}
				if maxStep < floor {
					maxStep = floor
				}
				if maxStep < step {
					step = maxStep
				}
			}
		}
	}
	if step <= 0 {
		step = 10 * time.Millisecond
	}
	return step
}

func (d *HappyEyeballsDialer) dialCandidatePorts(parentCtx, tierCtx context.Context, cand Candidate, ports []uint16) (*DialResult, []uint16, error) {
	type portAttempt struct {
		port uint16
		res  *DialResult
		err  error
	}
	// Derive raceCtx from parentCtx (not tierCtx) and cancel it when tierCtx
	// expires so canceled multi-port probes see context.Canceled rather than a
	// burst of N simultaneous DeadlineExceeded timeouts (which would falsely
	// trigger Fake-TCP mux rebuild recovery during a clean tier fallback).
	raceCtx, cancelRace := context.WithCancel(parentCtx)
	defer cancelRace()

	resCh := make(chan portAttempt, len(ports))
	launched := 0
	launch := func(idx int) {
		p := ports[idx]
		launched++
		go func() {
			res, err := cand.Dial(raceCtx, p)
			resCh <- portAttempt{port: p, res: res, err: err}
		}()
	}

	step := d.portHuntStagger(tierCtx, len(ports))
	var staggerTimer *time.Timer
	var staggerCh <-chan time.Time
	scheduleNext := func() {
		if launched >= len(ports) {
			staggerCh = nil
			return
		}
		if staggerTimer != nil {
			staggerTimer.Stop()
		}
		staggerTimer = time.NewTimer(step)
		staggerCh = staggerTimer.C
	}
	defer func() {
		if staggerTimer != nil {
			staggerTimer.Stop()
		}
	}()

	launch(0)
	scheduleNext()

	completed := 0
	var lastErr error
	var failedPorts []uint16
	for completed < launched || launched < len(ports) {
		select {
		case <-tierCtx.Done():
			cancelRace()
			go func(rem int) {
				for i := 0; i < rem; i++ {
					a := <-resCh
					if a.res != nil {
						_ = a.res.Close()
					}
				}
			}(launched - completed)
			if lastErr != nil {
				return nil, failedPorts, lastErr
			}
			return nil, failedPorts, tierCtx.Err()
		case <-staggerCh:
			launch(launched)
			scheduleNext()
		case a := <-resCh:
			completed++
			if a.err == nil && a.res != nil {
				if a.res.Port == 0 {
					a.res.Port = a.port
				}
				cancelRace()
				if rem := launched - completed; rem > 0 {
					go func(pending int) {
						for i := 0; i < pending; i++ {
							loser := <-resCh
							if loser.res != nil {
								_ = loser.res.Close()
							}
						}
					}(rem)
				}
				return a.res, failedPorts, nil
			}
			lastErr = a.err
			if tierCtx.Err() == nil {
				failedPorts = append(failedPorts, a.port)
			}
			// Fast-fail (e.g. transparent proxy RST on :443/:8443): advance immediately
			// to the next candidate port without waiting for stagger.
			if completed == launched && launched < len(ports) {
				launch(launched)
				scheduleNext()
			}
		}
	}
	if lastErr != nil {
		return nil, failedPorts, lastErr
	}
	return nil, failedPorts, errors.New("happy-eyeballs: all candidate ports failed")
}

// DialPorts enforces strict tier-first fallback across multiple candidate ports:
// a higher transport tier (e.g. Tier-1 Fake-TCP) exhausts all candidate ports
// before falling back to lower tiers (Tier-2 UDP -> Tier-3 XHTTP).
func (d *HappyEyeballsDialer) DialPorts(ctx context.Context, ports []uint16, onPortFail func(port uint16)) (*DialResult, error) {
	uniq := dedupPorts(ports)
	if len(uniq) == 0 {
		return d.Dial(ctx, 0)
	}
	if len(uniq) == 1 {
		return d.Dial(ctx, uniq[0])
	}
	eligible := d.orderedCandidates()
	if len(eligible) == 0 {
		return nil, ErrPrivilegeUnavailable
	}

	var lastErr error
	var lastFailedPorts []uint16
	for idx, cand := range eligible {
		if ctx.Err() != nil {
			break
		}
		remTiers := len(eligible) - 1 - idx
		tierCtx, cancelTier := tierPhaseContext(ctx, remTiers)

		var (
			res         *DialResult
			failedPorts []uint16
			err         error
		)
		if cand.MultiPort {
			res, failedPorts, err = d.dialCandidatePorts(ctx, tierCtx, cand, uniq)
		} else {
			res, err = cand.Dial(tierCtx, uniq[0])
		}
		cancelTier()

		if err == nil && res != nil {
			if onPortFail != nil {
				for _, fp := range failedPorts {
					onPortFail(fp)
				}
			}
			d.setWinner(cand.Name)
			return res, nil
		}
		lastErr = err
		if len(failedPorts) > 0 {
			lastFailedPorts = failedPorts
		}
		d.clearSticky(cand.Name)
	}
	if onPortFail != nil && ctx.Err() == nil {
		for _, fp := range lastFailedPorts {
			onPortFail(fp)
		}
	}
	if lastErr != nil {
		return nil, fmt.Errorf("happy-eyeballs: all %d transports failed across %d ports: %w", len(eligible), len(uniq), lastErr)
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return nil, errors.New("happy-eyeballs: all transports failed")
}

// DialTier dials a specific port using only eligible candidates with tier <= maxTier,
// without falling back to worse tiers or mutating sticky transport state.
func (d *HappyEyeballsDialer) DialTier(ctx context.Context, port uint16, maxTier int) (*DialResult, error) {
	var eligible []Candidate
	for _, c := range d.candidates {
		if c.Preflight != nil {
			if err := c.Preflight(); err != nil {
				continue
			}
		}
		if maxTier > 0 {
			t := TierForName(c.Name)
			if t == 0 || t > maxTier {
				continue
			}
		}
		eligible = append(eligible, c)
	}
	if len(eligible) == 0 {
		return nil, ErrUnsupported
	}
	if len(eligible) == 1 {
		res, err := eligible[0].Dial(ctx, port)
		if err != nil {
			return nil, err
		}
		if res != nil && res.Port == 0 {
			res.Port = port
		}
		return res, nil
	}
	sub := NewHappyEyeballsDialer(d.name, eligible, d.stagger)
	return sub.Dial(ctx, port)
}
