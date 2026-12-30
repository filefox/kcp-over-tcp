package main

import (
	"context"
	"errors"
	"io"
	"log"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"kot/internal/config"
	"kot/internal/faketcp"
	"kot/internal/rawlink"
	"kot/internal/stats"
)

func TestRebuildManagedMuxPartialFailureRestoresOldMuxAndRetriesOnDead(t *testing.T) {
	origCooldown := muxDeadRebuildMinInterval
	muxDeadRebuildMinInterval = 60 * time.Millisecond
	t.Cleanup(func() { muxDeadRebuildMinInterval = origCooldown })

	ep1 := &config.Config{
		Name:              "ep1",
		Mode:              "client",
		Transport:         "faketcp",
		ServerAddr:        "198.51.100.1:443",
		PSK:               "0123456789abcdef0123456789abcdef",
		Interface:         "wan",
		ConnNum:           1,
		StripeConns:       1,
		PendingTimeout:    120 * time.Millisecond,
		KeepaliveInterval: 10 * time.Second,
	}
	ep2 := *ep1
	ep2.Name = "ep2"
	ep2.ServerAddr = "198.51.100.2:443"
	vc := false
	ep2.VerifyChecksum = &vc // force a second muxGroup!

	env := &rawlink.NetEnv{
		InterfaceName: "wan",
		LocalIP:       netip.MustParseAddr("192.0.2.10"),
		LocalMAC:      [6]byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x01},
		GatewayMAC:    [6]byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x02},
	}

	var calls atomic.Int32
	var failSecond atomic.Bool
	failSecond.Store(true)

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	rt := newClientRuntime(ep1, "", false, "", &stats.Counters{}, log.New(io.Discard, "", 0))
	rt.rootCtx = ctx
	rt.openLiveFn = func(_ string, _ rawlink.FilterSpec) (rawlink.RawLink, error) {
		c := calls.Add(1)
		if failSecond.Load() && c == 2 {
			return nil, errors.New("simulated second group openLive failure")
		}
		return newControllableRawLink(), nil
	}
	rt.discoverNetEnvFn = func(netip.Addr, string, string, string) (*rawlink.NetEnv, error) {
		cp := *env
		return &cp, nil
	}

	oldLink := newControllableRawLink()
	oldMM := &managedClientMux{
		mux:  faketcp.NewClientMux(oldLink, false),
		refs: 2,
	}
	rt.attachMuxRecovery(oldMM)
	rt.activeMuxes[oldMM] = struct{}{}

	i1 := &resolvedClientEndpoint{
		ep:               ep1,
		useFakeTCP:       true,
		env:              env,
		serverIP:         netip.MustParseAddr("198.51.100.1"),
		serverPort:       443,
		serverPorts:      []uint16{443},
		serverPortRanges: []config.PortRange{{Start: 443, End: 443}},
		mux:              oldMM,
	}
	i2 := &resolvedClientEndpoint{
		ep:               &ep2,
		useFakeTCP:       true,
		env:              env,
		serverIP:         netip.MustParseAddr("198.51.100.2"),
		serverPort:       443,
		serverPorts:      []uint16{443},
		serverPortRanges: []config.PortRange{{Start: 443, End: 443}},
		mux:              oldMM,
	}
	rt.resolved = []*resolvedClientEndpoint{i1, i2}
	t.Cleanup(rt.closeResources)

	// 1. Partial failure must restore BOTH items back to oldMM (never orphaned on closed newMM1).
	rt.rebuildManagedMux(ctx, oldMM, "test partial failure", true)
	if i1.mux != oldMM || i2.mux != oldMM {
		t.Fatalf("expected rollback to oldMM after partial failure, got i1=%p i2=%p want=%p", i1.mux, i2.mux, oldMM)
	}

	// 2. Subsequent OnDead firing during cooldown must defer and recover automatically once openLive succeeds.
	failSecond.Store(false)
	oldLink.errCh <- errors.New("simulated dead readLoop")

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		rt.stateMu.RLock()
		m1, m2 := i1.mux, i2.mux
		rt.stateMu.RUnlock()
		if m1 != oldMM && m2 != oldMM && m1 != nil && m2 != nil && !m1.mux.IsClosed() && !m2.mux.IsClosed() {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for deferred OnDead mux rebuild (calls=%d)", calls.Load())
}
