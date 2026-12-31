package rawlink

import (
	"context"
	"time"
)

// NetChangeReason classifies what triggered a local network roaming event.
type NetChangeReason uint8

const (
	NetChangeOSNotify NetChangeReason = iota + 1
	NetChangeSleepWake
	NetChangeNeighbor
)

func (r NetChangeReason) String() string {
	switch r {
	case NetChangeOSNotify:
		return "os-notify"
	case NetChangeSleepWake:
		return "sleep-wake"
	case NetChangeNeighbor:
		return "neighbor"
	default:
		return "unknown"
	}
}

// NetChangeEvent represents a debounced local network change notification.
type NetChangeEvent struct {
	Reason NetChangeReason
	At     time.Time
}

// NetWatcherOptions configures debouncing and sleep/wake detection for WatchNetChanges.
type NetWatcherOptions struct {
	Debounce         time.Duration // quiet window before emitting (default 200ms)
	MaxDebounceWait  time.Duration // upper bound on coalescing bursts (default 600ms)
	SleepCheckPeriod time.Duration // tick period for suspend/resume detection (default 1s)
	SleepJumpThresh  time.Duration // wall/monotonic jump beyond SleepCheckPeriod (default 3s)
	PollFallback     time.Duration // optional periodic poll event (0 disables)
}

func (o NetWatcherOptions) withDefaults() NetWatcherOptions {
	if o.Debounce <= 0 {
		o.Debounce = 200 * time.Millisecond
	}
	if o.MaxDebounceWait <= 0 {
		o.MaxDebounceWait = 600 * time.Millisecond
	}
	if o.MaxDebounceWait < o.Debounce {
		o.MaxDebounceWait = o.Debounce
	}
	if o.SleepCheckPeriod <= 0 {
		o.SleepCheckPeriod = time.Second
	}
	if o.SleepJumpThresh <= 0 {
		o.SleepJumpThresh = 3 * time.Second
	}
	return o
}

// WatchNetChanges subscribes to OS network interface/IP/route/neighbor changes and
// system sleep/wake transitions, returning a debounced stream of NetChangeEvents
// that closes cleanly when ctx is canceled.
func WatchNetChanges(ctx context.Context, opts NetWatcherOptions) (<-chan NetChangeEvent, error) {
	return watchNetChangesWithHooks(ctx, opts, watchOSNetEvents, time.Now)
}

func mergeNetChangeReason(cur, next NetChangeReason) NetChangeReason {
	if cur == NetChangeSleepWake || next == NetChangeSleepWake {
		return NetChangeSleepWake
	}
	if cur == NetChangeOSNotify || next == NetChangeOSNotify {
		return NetChangeOSNotify
	}
	if next != 0 {
		return next
	}
	return cur
}

func stopAndDrainTimer(t *time.Timer) {
	if !t.Stop() {
		select {
		case <-t.C:
		default:
		}
	}
}

func watchNetChangesWithHooks(
	ctx context.Context,
	opts NetWatcherOptions,
	osWatch func(context.Context, chan<- NetChangeReason) error,
	nowFn func() time.Time,
) (<-chan NetChangeEvent, error) {
	opts = opts.withDefaults()
	rawCh := make(chan NetChangeReason, 64)
	if osWatch != nil {
		if err := osWatch(ctx, rawCh); err != nil {
			return nil, err
		}
	}

	outCh := make(chan NetChangeEvent, 8)
	go runNetWatcherLoop(ctx, opts, rawCh, outCh, nowFn)
	return outCh, nil
}

func emitNetChangeNonBlock(ch chan NetChangeEvent, ev NetChangeEvent) {
	select {
	case ch <- ev:
	default:
		select {
		case <-ch:
		default:
		}
		select {
		case ch <- ev:
		default:
		}
	}
}

func runNetWatcherLoop(
	ctx context.Context,
	opts NetWatcherOptions,
	rawCh <-chan NetChangeReason,
	outCh chan NetChangeEvent,
	nowFn func() time.Time,
) {
	defer close(outCh)

	sleepTicker := time.NewTicker(opts.SleepCheckPeriod)
	defer sleepTicker.Stop()

	var pollC <-chan time.Time
	if opts.PollFallback > 0 {
		pt := time.NewTicker(opts.PollFallback)
		defer pt.Stop()
		pollC = pt.C
	}

	debounceTimer := time.NewTimer(time.Hour)
	stopAndDrainTimer(debounceTimer)
	defer stopAndDrainTimer(debounceTimer)

	prevWall := nowFn().Round(0)
	prevMono := nowFn()

	var pending bool
	var pendingReason NetChangeReason
	var firstPendingAt time.Time

	schedule := func(reason NetChangeReason, now time.Time) {
		if !pending {
			pending = true
			pendingReason = reason
			firstPendingAt = now
			stopAndDrainTimer(debounceTimer)
			debounceTimer.Reset(opts.Debounce)
			return
		}
		pendingReason = mergeNetChangeReason(pendingReason, reason)
		elapsed := now.Sub(firstPendingAt)
		if elapsed >= opts.MaxDebounceWait {
			stopAndDrainTimer(debounceTimer)
			debounceTimer.Reset(0)
			return
		}
		wait := opts.Debounce
		if rem := opts.MaxDebounceWait - elapsed; rem < wait {
			wait = rem
		}
		stopAndDrainTimer(debounceTimer)
		debounceTimer.Reset(wait)
	}

	for {
		select {
		case <-ctx.Done():
			return
		case reason := <-rawCh:
			schedule(reason, nowFn())
		case <-sleepTicker.C:
			now := nowFn()
			wallNow := now.Round(0)
			wallDelta := wallNow.Sub(prevWall)
			monoDelta := now.Sub(prevMono)
			prevWall = wallNow
			prevMono = now
			jumpCut := opts.SleepCheckPeriod + opts.SleepJumpThresh
			if wallDelta >= jumpCut || monoDelta >= jumpCut {
				schedule(NetChangeSleepWake, now)
			}
		case <-pollC:
			schedule(NetChangeOSNotify, nowFn())
		case <-debounceTimer.C:
			if !pending {
				continue
			}
			ev := NetChangeEvent{Reason: pendingReason, At: nowFn()}
			pending = false
			pendingReason = 0
			emitNetChangeNonBlock(outCh, ev)
		}
	}
}
