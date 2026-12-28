package tunnel

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	kcp "github.com/xtaci/kcp-go/v5"

	"kcp-over-tcp/internal/config"
)

func TestAsymmetricHighLossInteractiveFECAndAckDup(t *testing.T) {
	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 241), Port: 443}
	mc := newFakeAckPacketConn(peer)
	defer mc.Close()

	cfg := config.KCPConfig{
		Mode:          "brutal",
		MTU:           1350,
		DataShards:    10,
		ParityShards:  3,
		BandwidthMbps: 600,
	}
	pacer := WrapBrutalPacketConn(mc, cfg).(*PacedPacketConn)
	defer pacer.Close()

	sess, err := kcp.NewConn2(peer, nil, 10, 3, mc)
	if err != nil {
		t.Fatalf("NewConn2: %v", err)
	}
	defer sess.Close()
	pacer.RegisterKCPSession(peer, sess)
	pacer.EnableSessionFECCaps(peer, sess, true, true, true)
	pacer.AttachSessionOOB(peer, sess)

	ps := pacer.getPeer(peer)
	hp := ps.host
	hp.mu.Lock()
	hp.activeFECPct.Store(30)
	hp.rxRawLossEWMA = 0.01 // clean uplink (client -> server)
	hp.rxLossHasSample.Store(true)
	hp.mu.Unlock()

	// Deliver OOB report indicating 35% forward (server -> client) loss on a low-rate browsing link.
	pkt := encodeLossReportOOB(350, 0, 40, 14, 0, 0, false)
	if err := sess.SendOOB(pkt[:]); err != nil {
		t.Fatalf("SendOOB: %v", err)
	}
	select {
	case wire := <-mc.txCh:
		mc.rxCh <- wire
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for OOB wire frame")
	}
	dl := time.Now().Add(time.Second)
	for hp.activeFECPct.Load() < 50 && time.Now().Before(dl) {
		time.Sleep(5 * time.Millisecond)
	}

	if got := hp.activeFECPct.Load(); got < 50 {
		t.Fatalf("expected interactive OOB boost to raise FEC >= 50%% at 35%% loss, got %d%%", got)
	}
	if got := hp.ackDupCount.Load(); got < 2 {
		t.Fatalf("expected ackDupCount >= 2 at 35%% forward peerRawLoss, got %d", got)
	}
	hp.mu.Lock()
	tailP := pacer.tailLossPermilleLocked(hp)
	hp.mu.Unlock()
	if tailP < 350 {
		t.Fatalf("expected tailLossPermille >= 350 at 35%% peerRawLoss, got %d", tailP)
	}

	// Simulate 12s idle reset followed by clean uplink RX packets (0% uplink loss).
	// Reverse-direction rxRawLossEWMA must NOT silently drag forward TX FEC back down to 30%.
	hp.mu.Lock()
	hp.lastFlowAt = time.Now().Add(-20 * time.Second)
	hp.lastFlowNs.Store(hp.lastFlowAt.UnixNano())
	pacer.resetIdleFECLocked(hp, time.Now())
	hp.mu.Unlock()

	for i := uint32(1); i <= 40; i++ {
		rxPkt := makeKCPPkt(true, kcpCmdPush, i, 200)
		una, hasUNA, isFECData, isFECParity, isBypass, isPush, pushSN := pacer.inspectIncoming(rxPkt)
		pacer.recordIncomingPacketForPeer(ps, una, len(rxPkt), hasUNA, isFECData, isFECParity, isBypass, isPush, pushSN)
	}

	if got := hp.activeFECPct.Load(); got < 50 {
		t.Fatalf("clean uplink RX after 12s idle dragged forward TX FEC down to %d%%, want >= 50%%", got)
	}
	hp.mu.Lock()
	tailAfterIdle := pacer.tailLossPermilleLocked(hp)
	hp.mu.Unlock()
	if tailAfterIdle < 300 {
		t.Fatalf("tailLossPermille after 12s idle dropped to %d, want >= 300", tailAfterIdle)
	}
}

func TestInteractiveDupPolicyAndFirstThreeChunksDup(t *testing.T) {
	stub := &stubPacketConn{}
	cfg := config.KCPConfig{
		Mode:          "brutal",
		MTU:           1350,
		DataShards:    10,
		ParityShards:  3,
		BandwidthMbps: 60, // narrow home broadband uplink (< 150 Mbps)
	}
	pacer := WrapBrutalPacketConn(stub, cfg).(*PacedPacketConn)
	defer pacer.Close()

	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 242), Port: 443}
	ps := pacer.getPeer(peer)
	hp := ps.host
	hp.mu.Lock()
	hp.knownWireCapBps = 60.0 * 1_000_000.0 / 8.0
	hp.rxRawLossEWMA = 0.20
	hp.rxLossHasSample.Store(true)
	hp.congested = false
	hp.mu.Unlock()

	// Bulk ReinjectPolicy remains gated below 150 Mbps, while InteractiveDupPolicy stays enabled.
	if allow, _ := pacer.ReinjectPolicy(peer); allow {
		t.Fatal("expected bulk ReinjectPolicy=false at 60 Mbps")
	}
	if !pacer.InteractiveDupPolicy(peer) {
		t.Fatal("expected InteractiveDupPolicy=true at 60 Mbps with 20%% loss")
	}

	// Verify StripedConn duplicates seq 0, 1, 2 (e.g. stream hdr + TLS ClientHello + HTTP GET / DNS query)
	// when InteractiveDupPolicy is true even if bulk ReinjectPolicy returns false.
	d1a, d1b := net.Pipe()
	d2a, d2b := net.Pipe()
	var seen1, seen2 atomic.Int32
	var wg sync.WaitGroup
	drain := func(c net.Conn, cnt *atomic.Int32) {
		defer wg.Done()
		var hdr [8]byte
		for {
			if _, err := io.ReadFull(c, hdr[:]); err != nil {
				return
			}
			plen := binary.BigEndian.Uint32(hdr[4:8])
			if plen == 0 || plen == stripeChunkRST {
				continue
			}
			tmp := make([]byte, plen)
			if _, err := io.ReadFull(c, tmp); err != nil {
				return
			}
			cnt.Add(1)
		}
	}
	wg.Add(2)
	go drain(d1b, &seen1)
	go drain(d2b, &seen2)

	sc := NewStripedConn([]net.Conn{d1a, d2a})
	sc.SetReinjectPolicy(func() (bool, time.Duration) { return pacer.ReinjectPolicy(peer) })
	sc.SetInteractiveDupPolicy(func() bool { return pacer.InteractiveDupPolicy(peer) })
	sc.SetReinject(true)

	// Write 4 small chunks: seq 0, 1, 2 should be duplicated (6 frames total), seq 3 should not (1 frame).
	for i := 0; i < 4; i++ {
		if _, err := sc.Write(bytes.Repeat([]byte("H"), 256)); err != nil {
			t.Fatalf("Write #%d: %v", i, err)
		}
	}
	time.Sleep(50 * time.Millisecond)
	_ = sc.Close()
	_ = d1b.Close()
	_ = d2b.Close()
	wg.Wait()

	totalSeen := seen1.Load() + seen2.Load()
	if totalSeen != 7 || sc.ReinjectCount() != 3 {
		t.Fatalf("expected 3 duplicated chunks (totalSeen=7, reinj=3), got totalSeen=%d (p1=%d p2=%d) reinj=%d",
			totalSeen, seen1.Load(), seen2.Load(), sc.ReinjectCount())
	}
}

func TestPeerPipeMetricsCapturesPerPipeRXLoss(t *testing.T) {
	stub := &stubPacketConn{}
	cfg := config.KCPConfig{
		Mode:          "brutal",
		MTU:           1350,
		DataShards:    10,
		ParityShards:  3,
		BandwidthMbps: 300,
	}
	pacer := WrapBrutalPacketConn(stub, cfg).(*PacedPacketConn)
	defer pacer.Close()

	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 243), Port: 40443}
	ps := pacer.getPeer(peer)

	// Simulate 40% downlink packet drops on this single pipe with 0% TX loss.
	for i := uint32(1); i <= 60; i++ {
		if i%5 == 1 || i%5 == 3 {
			continue
		}
		rxPkt := makeKCPPkt(true, kcpCmdPush, i, 200)
		una, hasUNA, isFECData, isFECParity, isBypass, isPush, pushSN := pacer.inspectIncoming(rxPkt)
		pacer.recordIncomingPacketForPeer(ps, una, len(rxPkt), hasUNA, isFECData, isFECParity, isBypass, isPush, pushSN)
	}

	m := pacer.PeerPipeMetrics(peer.String())
	if m.LossRate < 0.25 {
		t.Fatalf("expected PeerPipeMetrics.LossRate >= 0.25 on 40%% RX-loss pipe, got %.3f", m.LossRate)
	}
}

func TestInteractiveExtOOBHoldAndReconnectRestore(t *testing.T) {
	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 244), Port: 40443}
	mc := newFakeAckPacketConn(peer)
	defer mc.Close()

	cfg := config.KCPConfig{
		Mode:          "brutal",
		MTU:           1350,
		DataShards:    10,
		ParityShards:  3,
		BandwidthMbps: 600,
	}
	pacer := WrapBrutalPacketConn(mc, cfg).(*PacedPacketConn)
	defer pacer.Close()

	sess, err := kcp.NewConn2(peer, nil, 10, 3, mc)
	if err != nil {
		t.Fatalf("NewConn2: %v", err)
	}
	defer sess.Close()
	pacer.RegisterKCPSession(peer, sess)
	pacer.EnableSessionFECCaps(peer, sess, true, true, true)
	pacer.AttachSessionOOB(peer, sess)

	ps := pacer.getPeer(peer)
	hp := ps.host
	hp.mu.Lock()
	hp.activeFECPct.Store(30)
	hp.peerSteadyHasSample = true
	hp.peerSteadyLoss = 0.45
	hp.mu.Unlock()

	sendOOB := func(permille uint16, exp, lost uint32) {
		pkt := encodeLossReportOOB(permille, 0, exp, lost, 0, 0, false)
		if err := sess.SendOOB(pkt[:]); err != nil {
			t.Fatalf("SendOOB: %v", err)
		}
		select {
		case wire := <-mc.txCh:
			mc.rxCh <- wire
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for OOB wire frame")
		}
	}

	// 1. Severe 45% forward OOB loss raises activeFECPct well above fecMemMaxInitPct (60%).
	sendOOB(450, 40, 18)
	dl := time.Now().Add(time.Second)
	for hp.activeFECPct.Load() < 80 && time.Now().Before(dl) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := hp.activeFECPct.Load(); got < 80 {
		t.Fatalf("expected ext-oob >= 80%% at 45%% loss, got %d%%", got)
	}

	// 2. A brief 100ms calm OOB sample (0% loss) + clean reverse RX packets MUST NOT
	// silently chop activeFECPct back to 60% or 30% during the 45s interactive hold.
	sendOOB(0, 44, 18)
	time.Sleep(25 * time.Millisecond)
	for i := uint32(1); i <= 32; i++ {
		rxPkt := makeKCPPkt(true, kcpCmdPush, i, 200)
		una, hasUNA, isFECData, isFECParity, isBypass, isPush, pushSN := pacer.inspectIncoming(rxPkt)
		pacer.recordIncomingPacketForPeer(ps, una, len(rxPkt), hasUNA, isFECData, isFECParity, isBypass, isPush, pushSN)
	}
	if got := hp.activeFECPct.Load(); got < 80 {
		t.Fatalf("ReadFrom chopped interactive ext-oob FEC down to %d%%, want >= 80%%", got)
	}

	// 3. Full slot disconnect & reconnect: after UnregisterKCPSession + RegisterKCPSession +
	// EnableSessionFECCaps, the new session immediately restores high ext-FEC from recentPeerRawLoss.
	pacer.UnregisterKCPSession(peer, sess)
	sess2, err := kcp.NewConn2(peer, nil, 10, 3, mc)
	if err != nil {
		t.Fatalf("NewConn2 sess2: %v", err)
	}
	defer sess2.Close()
	pacer.RegisterKCPSession(peer, sess2)
	pacer.EnableSessionFECCaps(peer, sess2, true, true, true)
	if got := hp.activeFECPct.Load(); got < 70 {
		t.Fatalf("expected reconnect EnableSessionFECCaps to restore ext-FEC >= 70%%, got %d%%", got)
	}
}

func TestInteractiveStallReinjectBelowBulkThreshold(t *testing.T) {
	a0, b0 := net.Pipe()
	a1, b1 := net.Pipe()
	p0Delay := &delayedWriteConn{Conn: a0, delay: 220 * time.Millisecond}
	p1Fast := &delayedWriteConn{Conn: a1, delay: 1 * time.Millisecond}

	var loadMu sync.Mutex
	inFlight0 := 0
	inFlight1 := 0
	loadFns := []func() int{
		func() int { loadMu.Lock(); defer loadMu.Unlock(); return inFlight0 },
		func() int { loadMu.Lock(); defer loadMu.Unlock(); return inFlight1 },
	}

	scSend := NewStripedConnWithLoad([]net.Conn{p0Delay, p1Fast}, loadFns)
	scSend.SetReinjectPolicy(func() (bool, time.Duration) { return true, 100 * time.Millisecond })
	scSend.SetInteractiveDupPolicy(func() bool { return false }) // isolate stall reinject, not dupFirst
	scSend.SetReinject(true)
	scRecv := NewStripedConn([]net.Conn{b0, b1})
	defer scSend.Close()
	defer scRecv.Close()

	// Write a 12 KiB interactive webpage chunk -> lands on pipe 0 (delayed 220ms).
	chunk0 := bytes.Repeat([]byte("WEB-HTML-CHUNK0-"), 768)
	if _, err := scSend.Write(chunk0); err != nil {
		t.Fatalf("write chunk0: %v", err)
	}
	// Simulate pipe 0 stalling with small interactive inFlight=12 (well below bulk 256 threshold).
	time.Sleep(130 * time.Millisecond)
	loadMu.Lock()
	inFlight0 = 12
	inFlight1 = 0
	loadMu.Unlock()

	chunk1 := bytes.Repeat([]byte("WEB-HTML-CHUNK1-"), 768)
	if _, err := scSend.Write(chunk1); err != nil {
		t.Fatalf("write chunk1: %v", err)
	}
	go func() { _ = scSend.CloseWrite() }()

	got, err := io.ReadAll(scRecv)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	want := append(append([]byte(nil), chunk0...), chunk1...)
	if !bytes.Equal(got, want) {
		t.Fatalf("payload mismatch: got %d bytes, want %d bytes", len(got), len(want))
	}
	if scSend.ReinjectCount() == 0 {
		t.Fatal("expected interactive stall reinject to fire at inFlight=12 (<256 bulk threshold)")
	}
}
