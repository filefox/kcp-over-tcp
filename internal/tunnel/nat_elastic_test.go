package tunnel

import (
	"bytes"
	"io"
	"net"
	"testing"
	"time"

	"kcp-over-tcp/internal/config"
)

func TestNATClientIsolationByInstanceID(t *testing.T) {
	stub := &stubPacketConn{}
	cfg := config.KCPConfig{
		Mode:          "brutal",
		BandwidthMbps: 300,
	}
	pacer := WrapBrutalPacketConn(stub, cfg).(*PacedPacketConn)
	defer pacer.Close()

	// Two independent client devices behind the exact same public NAT IP.
	devA := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 77), Port: 50001}
	devB := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 77), Port: 50002}
	devA2 := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 77), Port: 50003}

	kA := pacer.SetPeerClientID(devA, 0x1111222233334444, nil)
	kB := pacer.SetPeerClientID(devB, 0xaaaabbbbccccdddd, nil)
	kA2 := pacer.SetPeerClientID(devA2, 0x1111222233334444, nil)
	if kA == kB {
		t.Fatalf("distinct NAT clients must get distinct host keys: %q", kA)
	}
	if kA != kA2 {
		t.Fatalf("same client's multiple pipes must share host key: %q vs %q", kA, kA2)
	}

	pacer.SetHostTargetMbps(devA, 25)
	pacer.SetHostTargetMbps(devB, 250)
	if got := bpsToMbps(pacer.findHost(devA).effectiveTargetBps); got < 24 || got > 26 {
		t.Fatalf("devA target = %.1f Mbps, want 25 Mbps", got)
	}
	if got := bpsToMbps(pacer.findHost(devA2).effectiveTargetBps); got < 24 || got > 26 {
		t.Fatalf("devA2 target = %.1f Mbps, want 25 Mbps (shared with devA)", got)
	}
	if got := bpsToMbps(pacer.findHost(devB).effectiveTargetBps); got < 249 || got > 251 {
		t.Fatalf("devB target = %.1f Mbps, want 250 Mbps (isolated from devA)", got)
	}
}

func TestElasticSubflowJoinOrderedTransfer(t *testing.T) {
	hub := newStripeHub()
	defer hub.close()

	c1, s1 := net.Pipe()
	c2, s2 := net.Pipe()
	flowID := uint64(0xdeadbeefcafebabe)

	srvConn := hub.addPipe(flowID, 1, 0, s1, nil)
	if srvConn == nil {
		t.Fatal("expected count=1 addPipe to return ready StripedConn")
	}
	cliConn := NewStripedConn([]net.Conn{c1})
	defer cliConn.Close()
	defer srvConn.Close()

	// Upgrade both ends dynamically mid-stream from 1 pipe -> 2 pipes.
	if !hub.joinPipe(flowID, s2, nil, nil) {
		t.Fatal("server hub.joinPipe failed")
	}
	if !cliConn.AddPipe(c2, nil, nil) {
		t.Fatal("client AddPipe failed")
	}
	if cliConn.PipeCount() != 2 || srvConn.PipeCount() != 2 {
		t.Fatalf("pipe counts = (cli=%d, srv=%d), want (2, 2)", cliConn.PipeCount(), srvConn.PipeCount())
	}

	payload := bytes.Repeat([]byte("0123456789abcdef"), 32*1024) // 512 KiB
	done := make(chan []byte, 1)
	go func() {
		got, _ := io.ReadAll(srvConn)
		done <- got
	}()
	if _, err := cliConn.Write(payload); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if err := cliConn.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}
	got := <-done
	if !bytes.Equal(got, payload) {
		t.Fatalf("elastic join payload mismatch: got %d bytes, want %d bytes", len(got), len(payload))
	}
}

func TestNATClientIDSurvivesIdleEviction(t *testing.T) {
	stub := &stubPacketConn{}
	cfg := config.KCPConfig{
		Mode:          "brutal",
		BandwidthMbps: 300,
	}
	pacer := WrapBrutalPacketConn(stub, cfg).(*PacedPacketConn)
	defer pacer.Close()

	dev := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 88), Port: 50123}
	wantKey := pacer.SetPeerClientID(dev, 0x1234567890abcdef, nil)
	origHP := pacer.findHost(dev)
	if origHP == nil || origHP.hostKey != wantKey {
		t.Fatalf("initial host = %v, want key %q", origHP, wantKey)
	}

	// Simulate >2 min idle GC sweep while KCP session is still alive.
	pacer.evictInactivePeers(origHP.lastActiveNs.Load() + 1_000_000_000_000)

	if got := pacer.getPeer(dev).host; got != origHP {
		t.Fatalf("after idle eviction getPeer().host changed (%v -> %v), split-brain!", origHP.hostKey, got.hostKey)
	}
	if got := pacer.findHost(dev); got != origHP {
		t.Fatalf("after idle eviction findHost() changed (%v -> %v)", origHP.hostKey, got.hostKey)
	}
}

func TestSteadyLossAsymmetricSnap(t *testing.T) {
	hp := &hostPacer{
		peerRawLossValid:    true,
		peerSteadyInit:      true,
		peerSteadyHasSample: true,
		peerSteadyLoss:      0.20,
		peerSteadySeen:      300,
		peerSteadyExp:       1000,
		peerSteadyLost:      200,
	}

	// Small 64-pkt clean gap (~3.2 sigma drop: 20% -> 4%, sigma=5%): must blend instead of snapping.
	hp.peerRawExp = 1064
	hp.peerRawLost = 203 // 3/64 = 4.69%
	hp.updatePeerSteadyLossLocked()
	if hp.peerSteadyLoss < 0.12 || hp.peerSteadyLoss > 0.16 {
		t.Fatalf("small burst-gap drop should blend (0.60*0.20+0.40*0.047≈0.139), got %.4f", hp.peerSteadyLoss)
	}

	// Large 128-pkt real improvement (14% -> 0%): must snap down promptly.
	hp.peerRawExp = hp.peerSteadyExp + 128
	hp.peerRawLost = hp.peerSteadyLost
	hp.updatePeerSteadyLossLocked()
	if hp.peerSteadyLoss != 0 {
		t.Fatalf("sustained 128-pkt drop should snap down to 0, got %.4f", hp.peerSteadyLoss)
	}

	// Sudden real loss spike on 64 pkts (0% -> 25%): must snap UP immediately.
	hp.peerRawExp = hp.peerSteadyExp + 64
	hp.peerRawLost = hp.peerSteadyLost + 16
	hp.updatePeerSteadyLossLocked()
	if hp.peerSteadyLoss != 0.25 {
		t.Fatalf("sudden loss spike should snap UP immediately to 0.25, got %.4f", hp.peerSteadyLoss)
	}
}

func TestStreamFECOvershootTrim(t *testing.T) {
	stub := &stubPacketConn{}
	autoFEC := true
	cfg := config.KCPConfig{
		Mode:          "brutal",
		BandwidthMbps: 150,
		DataShards:    10,
		ParityShards:  3,
		AutoFEC:       &autoFEC,
	}
	pacer := WrapBrutalPacketConn(stub, cfg).(*PacedPacketConn)
	defer pacer.Close()

	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 99), Port: 40443}
	pacer.EnableHostDynamicFEC(peer)
	hp := pacer.getPeer(peer).host

	t0 := time.Now()
	hp.mu.Lock()
	defer hp.mu.Unlock()
	hp.extFEC.Store(true)
	hp.streamFEC.Store(true)
	hp.activeFECPct.Store(30)
	hp.peerRawLossValid = true
	hp.peerRawLastAt = t0
	hp.peerSteadyHasSample = true
	hp.peerSteadySeen = 300
	hp.peerSteadyLoss = 0.10 // k=44 @ 95% -> 21% (gap = 9%, < 10%)
	hp.fecExtUpAt = t0
	hp.fecExtDownBackoff = 0
	hp.winNew = 128

	// Within 8s of ext-loss escalation, 9% overshoot trim must hold.
	for i := 0; i < 4; i++ {
		at := t0.Add(time.Duration(5000+i*100) * time.Millisecond)
		hp.peerRawLastAt = at
		if chg := pacer.updateAutoFECLocked(hp, at, 0.0, true, false, true); chg.newPct != 0 {
			t.Fatalf("overshoot trim fired before 8s hold: %+v", chg)
		}
	}

	// After 8s hold, 4 steady windows trim 30% -> 21%.
	var last fecChange
	for i := 0; i < 4; i++ {
		at := t0.Add(time.Duration(8500+i*100) * time.Millisecond)
		hp.peerRawLastAt = at
		last = pacer.updateAutoFECLocked(hp, at, 0.0, true, false, true)
	}
	if last.reason != "ext-down" || last.newPct != 21 {
		t.Fatalf("expected steady overshoot trim 30->21, got %+v", last)
	}

	// With downBackoff > 0 (flapping link), conservative 10% deadband must stay active.
	hp.activeFECPct.Store(30)
	hp.fecExtDownBackoff = 1
	hp.fecExtUpAt = t0
	hp.fecDownSince = time.Time{}
	for i := 0; i < 8; i++ {
		at := t0.Add(time.Duration(20000+i*100) * time.Millisecond)
		hp.peerRawLastAt = at
		if chg := pacer.updateAutoFECLocked(hp, at, 0.0, true, false, true); chg.newPct != 0 {
			t.Fatalf("overshoot trim must stay disabled when downBackoff>0, got %+v", chg)
		}
	}
}
