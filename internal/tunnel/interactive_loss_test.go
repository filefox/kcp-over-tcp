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
