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
)

// Candidate describes one ranked transport option for HappyEyeballsDialer.
type Candidate struct {
	Name      string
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

var _ Dialer = (*HappyEyeballsDialer)(nil)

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
