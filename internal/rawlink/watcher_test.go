package rawlink

import (
	"context"
	"runtime"
	"sync"
	"syscall"
	"testing"
	"time"
)

func TestNetWatcherDebounceCoalescesBursts(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var rawCh chan<- NetChangeReason
	ch, err := watchNetChangesWithHooks(ctx, NetWatcherOptions{
		Debounce:         80 * time.Millisecond,
		MaxDebounceWait:  200 * time.Millisecond,
		SleepCheckPeriod: time.Hour,
	}, func(_ context.Context, c chan<- NetChangeReason) error {
		rawCh = c
		return nil
	}, time.Now)
	if err != nil {
		t.Fatalf("watchNetChangesWithHooks: %v", err)
	}

	start := time.Now()
	// Rapid burst of 5 events should coalesce into a single emitted event after debounce.
	for i := 0; i < 5; i++ {
		rawCh <- NetChangeNeighbor
		time.Sleep(15 * time.Millisecond)
	}

	select {
	case ev, ok := <-ch:
		if !ok {
			t.Fatal("channel closed unexpectedly")
		}
		elapsed := time.Since(start)
		if elapsed < 70*time.Millisecond || elapsed > 400*time.Millisecond {
			t.Fatalf("debounce elapsed=%v, want within [70ms, 400ms]", elapsed)
		}
		if ev.Reason != NetChangeNeighbor {
			t.Fatalf("reason=%v, want neighbor", ev.Reason)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for debounced event")
	}

	select {
	case extra := <-ch:
		t.Fatalf("expected single coalesced event, got extra: %+v", extra)
	case <-time.After(120 * time.Millisecond):
	}
}

func TestNetWatcherMaxDebounceCapAndSleepWake(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var mu sync.Mutex
	fakeNow := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return fakeNow
	}

	ch, err := watchNetChangesWithHooks(ctx, NetWatcherOptions{
		Debounce:         20 * time.Millisecond,
		MaxDebounceWait:  60 * time.Millisecond,
		SleepCheckPeriod: 25 * time.Millisecond,
		SleepJumpThresh:  500 * time.Millisecond,
	}, nil, nowFn)
	if err != nil {
		t.Fatalf("watchNetChangesWithHooks: %v", err)
	}

	// Simulate a 10-second suspend/resume jump in wall clock.
	time.Sleep(10 * time.Millisecond)
	mu.Lock()
	fakeNow = fakeNow.Add(10 * time.Second)
	mu.Unlock()

	select {
	case ev, ok := <-ch:
		if !ok {
			t.Fatal("channel closed unexpectedly")
		}
		if ev.Reason != NetChangeSleepWake {
			t.Fatalf("reason=%v, want sleep-wake", ev.Reason)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for sleep-wake event")
	}
}

func TestNetWatcherMaxWaitPreventsStarvation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var rawCh chan<- NetChangeReason
	ch, err := watchNetChangesWithHooks(ctx, NetWatcherOptions{
		Debounce:         60 * time.Millisecond,
		MaxDebounceWait:  120 * time.Millisecond,
		SleepCheckPeriod: time.Hour,
	}, func(_ context.Context, c chan<- NetChangeReason) error {
		rawCh = c
		return nil
	}, time.Now)
	if err != nil {
		t.Fatalf("watchNetChangesWithHooks: %v", err)
	}

	stopFeed := make(chan struct{})
	defer close(stopFeed)
	go func() {
		tk := time.NewTicker(20 * time.Millisecond)
		defer tk.Stop()
		for {
			select {
			case <-stopFeed:
				return
			case <-tk.C:
				select {
				case rawCh <- NetChangeOSNotify:
				default:
				}
			}
		}
	}()

	start := time.Now()
	select {
	case ev := <-ch:
		if ev.Reason != NetChangeOSNotify {
			t.Fatalf("reason=%v, want os-notify", ev.Reason)
		}
		if elapsed := time.Since(start); elapsed > 400*time.Millisecond {
			t.Fatalf("MaxDebounceWait did not cap event delivery: elapsed=%v", elapsed)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for capped burst event")
	}
}

func TestNetWatcherOSLifecycleAndLinuxFilter(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux Netlink watcher test")
	}
	ctx, cancel := context.WithCancel(context.Background())
	ch, err := WatchNetChanges(ctx, NetWatcherOptions{
		Debounce:         50 * time.Millisecond,
		MaxDebounceWait:  150 * time.Millisecond,
		SleepCheckPeriod: time.Second,
	})
	if err != nil {
		t.Fatalf("WatchNetChanges failed: %v", err)
	}
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case _, ok := <-ch:
		if ok {
			for range ch {
			}
		}
	case <-time.After(time.Second):
		t.Fatal("WatchNetChanges channel did not close promptly after cancel")
	}

	// Verify Netlink message classification ignores noisy INCOMPLETE/PROBE/DELAY states.
	if _, ok := classifyLinuxNetlinkMsg(syscall.NetlinkMessage{
		Header: syscall.NlMsghdr{Type: 28}, // RTM_NEWNEIGH
		Data:   []byte{2, 0, 0, 0, 1, 0, 0, 0, 0x01, 0x00, 0, 0}, // NUD_INCOMPLETE
	}); ok {
		t.Fatal("expected NUD_INCOMPLETE to be ignored")
	}
	if r, ok := classifyLinuxNetlinkMsg(syscall.NetlinkMessage{
		Header: syscall.NlMsghdr{Type: 28}, // RTM_NEWNEIGH
		Data:   []byte{2, 0, 0, 0, 1, 0, 0, 0, 0x02, 0x00, 0, 0}, // NUD_REACHABLE
	}); !ok || r != NetChangeNeighbor {
		t.Fatalf("expected NUD_REACHABLE -> neighbor, got (%v, %v)", r, ok)
	}
}
