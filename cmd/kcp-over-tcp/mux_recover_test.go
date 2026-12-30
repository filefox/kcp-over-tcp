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

	"kcp-over-tcp/internal/config"
	"kcp-over-tcp/internal/faketcp"
	"kcp-over-tcp/internal/rawlink"
	"kcp-over-tcp/internal/stats"
	"kcp-over-tcp/internal/tunnel"
)

type controllableRawLink struct {
	errCh  chan error
	closed atomic.Bool
}

func newControllableRawLink() *controllableRawLink {
	return &controllableRawLink{errCh: make(chan error, 1)}
}

func (l *controllableRawLink) ZeroCopyReadPacketData() ([]byte, error) {
	return nil, <-l.errCh
}

func (l *controllableRawLink) WritePacketData(_ []byte) error {
	if l.closed.Load() {
		return rawlink.ErrLinkClosed
	}
	return nil
}

func (l *controllableRawLink) Close() error {
	if l.closed.Swap(true) {
		return nil
	}
	select {
	case l.errCh <- io.EOF:
	default:
	}
	return nil
}

func newMuxRecoverTestRuntime(t *testing.T, openFn func(string, rawlink.FilterSpec) (rawlink.RawLink, error)) (*clientRuntime, *resolvedClientEndpoint) {
	t.Helper()
	ep := &config.Config{
		Name:              "direct",
		Mode:              "client",
		ServerAddr:        "198.51.100.1:443",
		PSK:               "0123456789abcdef0123456789abcdef",
		Interface:         "wan",
		ConnNum:           1,
		StripeConns:       1,
		PendingTimeout:    120 * time.Millisecond,
		KeepaliveInterval: 10 * time.Second,
	}
	env := &rawlink.NetEnv{
		InterfaceName: "wan",
		LocalIP:       netip.MustParseAddr("192.0.2.10"),
		LocalMAC:      [6]byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x01},
		GatewayMAC:    [6]byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x02},
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	rt := &clientRuntime{
		cfg:         ep,
		counters:    &stats.Counters{},
		logger:      log.New(io.Discard, "", 0),
		rootCtx:     ctx,
		activeMuxes: make(map[*managedClientMux]struct{}),
		openLiveFn:  openFn,
		discoverNetEnvFn: func(netip.Addr, string, string, string) (*rawlink.NetEnv, error) {
			cp := *env
			return &cp, nil
		},
	}

	item := &resolvedClientEndpoint{
		ep:          ep,
		env:         env,
		serverIP:    netip.MustParseAddr("198.51.100.1"),
		serverPort:  443,
		serverPorts: []uint16{443},
	}
	rt.resolved = []*resolvedClientEndpoint{item}
	if err := rt.initSharedMuxes(); err != nil {
		t.Fatalf("initSharedMuxes: %v", err)
	}
	if err := rt.initPool(item); err != nil {
		t.Fatalf("initPool: %v", err)
	}
	t.Cleanup(rt.closeResources)
	return rt, item
}

func TestClientRuntimeRebuildsMuxOnDeadReadLoop(t *testing.T) {
	origCooldown := muxDeadRebuildMinInterval
	muxDeadRebuildMinInterval = 50 * time.Millisecond
	t.Cleanup(func() { muxDeadRebuildMinInterval = origCooldown })

	var opened atomic.Int32
	firstLink := newControllableRawLink()
	secondLink := newControllableRawLink()

	rt, item := newMuxRecoverTestRuntime(t, func(string, rawlink.FilterSpec) (rawlink.RawLink, error) {
		if opened.Add(1) == 1 {
			return firstLink, nil
		}
		return secondLink, nil
	})

	oldMM := item.mux
	firstLink.errCh <- errors.New("simulated ENETDOWN")

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		rt.stateMu.RLock()
		curMM := item.mux
		rt.stateMu.RUnlock()
		if curMM != nil && curMM != oldMM {
			if !oldMM.mux.IsClosed() {
				t.Fatal("expected old mux to be closed after rebuild")
			}
			if opened.Load() != 2 {
				t.Fatalf("opened links = %d, want 2", opened.Load())
			}
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for mux rebuild after readLoop error (opened=%d)", opened.Load())
}

func TestClientRuntimeRebuildsMuxOnConsecutiveSYNACKTimeouts(t *testing.T) {
	origCooldown := muxRebuildCooldown
	origThresh := muxRebuildTimeoutThreshold
	muxRebuildCooldown = 50 * time.Millisecond
	muxRebuildTimeoutThreshold = 2
	t.Cleanup(func() {
		muxRebuildCooldown = origCooldown
		muxRebuildTimeoutThreshold = origThresh
	})

	var opened atomic.Int32
	rt, item := newMuxRecoverTestRuntime(t, func(string, rawlink.FilterSpec) (rawlink.RawLink, error) {
		opened.Add(1)
		return newControllableRawLink(), nil
	})

	oldMM := item.mux
	dialFn := makeDialFn(item, oldMM, *item.env, item.serverIP, item.serverPort)
	for i := 0; i < 2; i++ {
		_, err := dialFn(context.Background())
		if !errors.Is(err, faketcp.ErrSYNACKTimeout) {
			t.Fatalf("dial %d err = %v, want ErrSYNACKTimeout", i+1, err)
		}
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		rt.stateMu.RLock()
		curMM := item.mux
		rt.stateMu.RUnlock()
		if curMM != nil && curMM != oldMM {
			if !oldMM.mux.IsClosed() {
				t.Fatal("expected old mux to be closed after timeout rebuild")
			}
			if curMM.mux.IsClosed() {
				t.Fatal("expected rebuilt mux to be alive")
			}
			if item.pool == nil {
				t.Fatal("expected pool to remain non-nil after rebuild")
			}
			if _, err := item.pool.OpenStream(closedCtx()); errors.Is(err, tunnel.ErrPoolClosed) {
				t.Fatal("expected pool to remain open after rebuild")
			}
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for mux rebuild after consecutive SYN-ACK timeouts (opened=%d)", opened.Load())
}

func closedCtx() context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return ctx
}
