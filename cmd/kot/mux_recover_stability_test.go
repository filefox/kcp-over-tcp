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
	"kot/internal/packet"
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

type injectableRawLink struct {
	pktCh  chan []byte
	errCh  chan error
	closed atomic.Bool
}

func newInjectableRawLink() *injectableRawLink {
	return &injectableRawLink{
		pktCh: make(chan []byte, 4),
		errCh: make(chan error, 1),
	}
}

func (l *injectableRawLink) ZeroCopyReadPacketData() ([]byte, error) {
	select {
	case p := <-l.pktCh:
		return p, nil
	case err := <-l.errCh:
		return nil, err
	}
}

func (l *injectableRawLink) WritePacketData(_ []byte) error {
	if l.closed.Load() {
		return rawlink.ErrLinkClosed
	}
	return nil
}

func (l *injectableRawLink) Close() error {
	if l.closed.Swap(true) {
		return nil
	}
	select {
	case l.errCh <- io.EOF:
	default:
	}
	return nil
}

func buildMinimalTCPACKFrame(dstPort uint16) []byte {
	// Ethernet (14) + IPv4 (20) + TCP (20) = 54 bytes
	f := make([]byte, 54)
	f[12], f[13] = 0x08, 0x00 // IPv4
	f[14] = 0x45              // v4, IHL=5
	f[16], f[17] = 0x00, 40   // total len = 40
	f[22] = 64                // TTL
	f[23] = 6                 // TCP
	srcIP := [4]byte{198, 51, 100, 1}
	dstIP := [4]byte{192, 0, 2, 10}
	copy(f[26:30], srcIP[:])
	copy(f[30:34], dstIP[:])
	ipSum := packet.IPv4Checksum(f[14:34])
	f[24], f[25] = byte(ipSum>>8), byte(ipSum)
	f[34], f[35] = 0x01, 0xbb // src port 443
	f[36], f[37] = byte(dstPort>>8), byte(dstPort)
	f[46] = 0x50 // data offset = 5 (20 bytes)
	f[47] = 0x10 // ACK
	tcpSum := packet.TCPChecksum(packet.PseudoHeaderSum(srcIP, dstIP, 6), f[34:54])
	f[50], f[51] = byte(tcpSum>>8), byte(tcpSum)
	return f
}

func TestMuxRecoveryGuardsAgainstFalseStorms(t *testing.T) {
	origCooldown := muxRebuildCooldown
	origDead := muxDeadRebuildMinInterval
	origThresh := muxRebuildTimeoutThreshold
	origGrace := muxAliveRXGrace
	muxRebuildCooldown = 20 * time.Millisecond
	muxDeadRebuildMinInterval = 20 * time.Millisecond
	muxRebuildTimeoutThreshold = 2
	muxAliveRXGrace = 5 * time.Second
	t.Cleanup(func() {
		muxRebuildCooldown = origCooldown
		muxDeadRebuildMinInterval = origDead
		muxRebuildTimeoutThreshold = origThresh
		muxAliveRXGrace = origGrace
	})

	link := newInjectableRawLink()
	var opened atomic.Int32
	_, item := newMuxRecoverTestRuntime(t, func(string, rawlink.FilterSpec) (rawlink.RawLink, error) {
		if opened.Add(1) == 1 {
			return link, nil
		}
		return newControllableRawLink(), nil
	})
	oldMM := item.mux

	// 1. Single-connection ErrConnClosed while mux is still alive must NOT rebuild.
	oldMM.onDialResult(faketcp.ErrConnClosed)
	oldMM.onDialResult(faketcp.ErrConnClosed)
	time.Sleep(120 * time.Millisecond)
	if opened.Load() != 1 || item.mux != oldMM || oldMM.mux.IsClosed() {
		t.Fatalf("alive mux rebuilt on single-conn ErrConnClosed: opened=%d same=%v closed=%v",
			opened.Load(), item.mux == oldMM, oldMM.mux.IsClosed())
	}

	// 2. Caller-canceled SYN-ACK timeouts (e.g. Happy Eyeballs losing race) must NOT rebuild.
	canceledTimeout := context.Canceled
	oldMM.onDialResult(errors.Join(faketcp.ErrSYNACKTimeout, canceledTimeout))
	oldMM.onDialResult(errors.Join(faketcp.ErrSYNACKTimeout, canceledTimeout))
	time.Sleep(120 * time.Millisecond)
	if opened.Load() != 1 || item.mux != oldMM || oldMM.mux.IsClosed() {
		t.Fatalf("alive mux rebuilt on canceled SYN-ACK timeouts: opened=%d same=%v closed=%v",
			opened.Load(), item.mux == oldMM, oldMM.mux.IsClosed())
	}

	// 3. Real SYN-ACK timeouts while mux is still receiving valid packets must NOT rebuild.
	var gotFrame atomic.Bool
	port, err := oldMM.mux.AllocatePort(func(_ *packet.ParsedFrame) { gotFrame.Store(true) })
	if err != nil {
		t.Fatalf("AllocatePort: %v", err)
	}
	link.pktCh <- buildMinimalTCPACKFrame(port)
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) && (!gotFrame.Load() || oldMM.mux.LastRxTime().IsZero()) {
		time.Sleep(5 * time.Millisecond)
	}
	if oldMM.mux.LastRxTime().IsZero() {
		t.Fatal("expected mux.LastRxTime() to be populated after valid packet")
	}
	oldMM.onDialResult(errors.Join(faketcp.ErrSYNACKTimeout, context.DeadlineExceeded))
	oldMM.onDialResult(errors.Join(faketcp.ErrSYNACKTimeout, context.DeadlineExceeded))
	time.Sleep(120 * time.Millisecond)
	if opened.Load() != 1 || item.mux != oldMM || oldMM.mux.IsClosed() {
		t.Fatalf("mux rebuilt despite recent valid RX traffic: opened=%d same=%v closed=%v",
			opened.Load(), item.mux == oldMM, oldMM.mux.IsClosed())
	}
}
