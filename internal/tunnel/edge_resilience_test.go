package tunnel

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	kcp "github.com/xtaci/kcp-go/v5"
	"github.com/xtaci/smux"

	"kot/internal/config"
	"kot/internal/crypto"
	"kot/internal/faketcp"
	"kot/internal/rawlink"
	"kot/internal/socks5"
	"kot/internal/tunnelproto"
	"kot/pkg/transport"
)

type portDropLink struct {
	rawlink.RawLink
	dropDstPort atomic.Uint32
	dropSrcPort atomic.Uint32
	srcSeen     atomic.Uint64
}

func (l *portDropLink) WritePacketData(data []byte) error {
	// Ethernet (14B) + IPv4 (20B) + TCP srcPort(0:2) dstPort(2:4)
	if len(data) >= 38 && binary.BigEndian.Uint16(data[12:14]) == 0x0800 && data[23] == 6 {
		ihl := int(data[14]&0x0f) * 4
		if len(data) >= 14+ihl+4 {
			srcPort := binary.BigEndian.Uint16(data[14+ihl : 14+ihl+2])
			dstPort := binary.BigEndian.Uint16(data[14+ihl+2 : 14+ihl+4])
			if sp := uint16(l.dropSrcPort.Load()); sp != 0 && srcPort == sp {
				l.srcSeen.Add(1)
			}
			if dp := uint16(l.dropDstPort.Load()); dp != 0 && dstPort == dp {
				return nil
			}
		}
	}
	return l.RawLink.WritePacketData(data)
}

func TestClientPoolAvoidsSilentSuspectSlotAndProbesKeepalive(t *testing.T) {
	origStall, origDead := slotStallNoRx, slotDeadNoRx
	origSuspect, origSilentStall, origSilentDead := slotSuspectNoRx, slotSilentStallNoRx, slotSilentDeadNoRx
	slotStallNoRx = 80 * time.Millisecond
	slotSuspectNoRx = 140 * time.Millisecond
	slotSilentStallNoRx = 2 * time.Second
	slotDeadNoRx = 3 * time.Second
	slotSilentDeadNoRx = 5 * time.Second
	t.Cleanup(func() {
		slotStallNoRx = origStall
		slotDeadNoRx = origDead
		slotSuspectNoRx = origSuspect
		slotSilentStallNoRx = origSilentStall
		slotSilentDeadNoRx = origSilentDead
	})

	cliLinkRaw, srvLinkRaw := rawlink.NewMockPair()
	cliLink := &portDropLink{RawLink: cliLinkRaw}
	srvLink := &portDropLink{RawLink: srvLinkRaw}

	cliEnv := rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       netip.MustParseAddr("192.168.100.41"),
		LocalMAC:      [6]byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x77},
		GatewayMAC:    [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x77},
	}
	srvEnv := rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       netip.MustParseAddr("203.0.113.41"),
		LocalMAC:      [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x77},
	}

	srvTLSOpts := crypto.TLSOptions{Enabled: true, ServerNames: []string{"www.example.com"}}
	cliTLSOpts := crypto.TLSOptions{Enabled: true, SNI: "www.example.com", Fingerprint: "chrome"}
	tlsCfg := config.TLSConfig{Enabled: true, SNI: "www.example.com", ServerNames: []string{"www.example.com"}, Fingerprint: "chrome"}
	srvCfg, err := config.Parse([]byte("psk: suspect-slot-psk\nserver_addr: 203.0.113.41:443\nlisten_addr: 203.0.113.41:443\n"))
	if err != nil {
		t.Fatalf("config.Parse server: %v", err)
	}
	srvCfg.TLS = tlsCfg
	srvCfg.KCP.Mode = "brutal"
	srvCfg.KCP.DataShards = 10
	srvCfg.KCP.ParityShards = 3

	srvConn, err := faketcp.ListenServer(srvLink, faketcp.ServerConfig{
		Env:            srvEnv,
		ListenPort:     443,
		PSK:            []byte(srvCfg.PSK),
		Cipher:         srvCfg.Cipher,
		TLS:            srvTLSOpts,
		VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("ListenServer: %v", err)
	}
	srv, err := NewServer(srvConn, srvCfg, func(stream net.Conn) {
		defer stream.Close()
		_, _ = io.Copy(stream, stream)
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.Serve(ctx) }()
	defer srv.Close()

	mux := faketcp.NewClientMux(cliLink, true)
	defer mux.Close()
	defer srvLinkRaw.Close()

	dialFn := func(dctx context.Context) (*faketcp.ClientConn, error) {
		return faketcp.DialClientOnMux(dctx, mux, faketcp.ClientConfig{
			Env:              cliEnv,
			ServerIP:         srvEnv.LocalIP,
			ServerPort:       443,
			PSK:              []byte(srvCfg.PSK),
			Cipher:           srvCfg.Cipher,
			TLS:              cliTLSOpts,
			VerifyChecksum:   true,
			HandshakeTimeout: 3 * time.Second,
		})
	}

	cliCfg, err := config.Parse([]byte("psk: suspect-slot-psk\nserver_addr: 203.0.113.41:443\nconn_num: 2\nstripe_conns: 1\n"))
	if err != nil {
		t.Fatalf("config.Parse client: %v", err)
	}
	cliCfg.TLS = tlsCfg
	cliCfg.KCP.Mode = "brutal"
	cliCfg.KCP.DataShards = 10
	cliCfg.KCP.ParityShards = 3

	pool, err := NewClientPool(dialFn, cliCfg, nil)
	if err != nil {
		t.Fatalf("NewClientPool: %v", err)
	}
	defer pool.Close()

	// Ensure both slots are dialed and healthy.
	for i := 0; i < 2; i++ {
		if err := pool.ensureSlotDialed(ctx, pool.slots[i]); err != nil {
			t.Fatalf("ensureSlotDialed(%d): %v", i, err)
		}
	}

	pool.slots[0].mu.Lock()
	slot0Port := pool.slots[0].fakeConn.LocalAddr().(*faketcp.PeerAddr).Port
	slot0Conn := pool.slots[0].fakeConn
	slot0Sess := pool.slots[0].smuxSess
	pool.slots[0].mu.Unlock()

	// Blackhole server->client traffic to slot 0 only, keeping slot 1 fresh.
	srvLink.dropDstPort.Store(uint32(slot0Port))
	cliLink.dropSrcPort.Store(uint32(slot0Port))

	// Wait past slotSuspectNoRx while keeping slot 1 active with an echo exchange.
	time.Sleep(170 * time.Millisecond)
	s1, _, _, _, _, ok := pool.slots[1].tryOpenExistingStream()
	if !ok {
		t.Fatal("expected slot 1 to remain healthy")
	}
	_, _ = s1.Write([]byte("keepfresh"))
	buf := make([]byte, 9)
	_ = s1.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := io.ReadFull(s1, buf); err != nil {
		t.Fatalf("slot 1 echo failed: %v", err)
	}
	_ = s1.Close()

	// Verify warm entry pinned to silent-suspect slot 0 is rejected by isValid().
	beforeProbe := cliLink.srcSeen.Load()
	warmPipe0, err := slot0Sess.OpenStream()
	if err != nil {
		t.Fatalf("slot0 OpenStream for warm test: %v", err)
	}
	we := warmStreamEntry{
		pipes:     []net.Conn{warmPipe0},
		sessions:  []*smux.Session{slot0Sess},
		conns:     []transport.PacketSession{slot0Conn},
		slots:     []*poolSlot{pool.slots[0]},
		createdAt: time.Now(),
	}
	if we.isValid(warmStreamMaxAge) {
		we.closeAll()
		t.Fatal("expected warmStreamEntry on silent-suspect slot 0 to be rejected")
	}
	we.closeAll()

	// Verify async keepalive probe was emitted on slot 0.
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) && cliLink.srcSeen.Load() == beforeProbe {
		time.Sleep(5 * time.Millisecond)
	}
	if cliLink.srcSeen.Load() == beforeProbe {
		t.Fatal("expected ProbeKeepalive to emit a client->server keepalive frame on silent-suspect slot 0")
	}

	// Force round-robin onto slot 0 and verify OpenStream transparently routes to fresh slot 1!
	pool.rr.Store(0)
	st, err := pool.OpenStream(ctx)
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	defer st.Close()
	_ = st.SetDeadline(time.Now().Add(1 * time.Second))
	if _, err := st.Write([]byte("hello-fresh")); err != nil {
		t.Fatalf("Write on routed stream: %v", err)
	}
	reply := make([]byte, len("hello-fresh"))
	if _, err := io.ReadFull(st, reply); err != nil {
		t.Fatalf("Read on routed stream stalled (landed on silent slot 0?): %v", err)
	}
	if string(reply) != "hello-fresh" {
		t.Fatalf("echo mismatch: got %q, want %q", string(reply), "hello-fresh")
	}

	// Also verify fixed stripe_conns=2 avoids bonding the silent-suspect slot 0
	// and transparently dispatches on proven-fresh slot 1 without stalling.
	pool.cfg.StripeConns = 2
	pool.rr.Store(0)
	st2, err := pool.OpenStream(ctx)
	if err != nil {
		t.Fatalf("OpenStream (stripe_conns=2): %v", err)
	}
	defer st2.Close()
	_ = st2.SetDeadline(time.Now().Add(1 * time.Second))
	if _, err := st2.Write([]byte("stripe-fresh")); err != nil {
		t.Fatalf("Write on fixed-stripe routed stream: %v", err)
	}
	reply2 := make([]byte, len("stripe-fresh"))
	if _, err := io.ReadFull(st2, reply2); err != nil {
		t.Fatalf("Read on fixed-stripe routed stream stalled (bonded silent slot 0?): %v", err)
	}
	if string(reply2) != "stripe-fresh" {
		t.Fatalf("fixed-stripe echo mismatch: got %q, want %q", string(reply2), "stripe-fresh")
	}
}

func TestZeroLossStrayRTODoesNotTriggerPolicerOverrun(t *testing.T) {
	const mbps = 1_000_000.0 / 8.0
	mc := &stubPacketConn{}
	peer := &net.UDPAddr{IP: net.IPv4(198, 200, 36, 196), Port: 443}
	cfg := config.KCPConfig{
		Mode:             "brutal",
		MTU:              1300,
		DataShards:       10,
		ParityShards:     3,
		BandwidthMbps:    110,
		MaxBandwidthMbps: 150,
	}
	pacer := WrapBrutalPacketConn(mc, cfg).(*PacedPacketConn)
	defer pacer.Close()
	sess, err := kcp.NewConn2(peer, nil, 10, 3, mc)
	if err != nil {
		t.Fatalf("NewConn2: %v", err)
	}
	defer sess.Close()
	pacer.RegisterKCPSession(peer, sess)
	hp := pacer.getPeer(peer).host

	// Case 1: Stray sibling-slot RTOs (8 RTOs out of 400 packets = 2% RTO fraction,
	// retransLoss = 2%, sampleLoss = 0%) must NOT set rtoDominated or trigger policer-overrun.
	now := time.Now()
	hp.mu.Lock()
	hp.bbrStarted = true
	hp.bbrState = bbrStartup
	hp.startupCapBps = 32 * mbps
	hp.effectiveTargetBps = 32 * mbps
	hp.ceilingTargetBps = 110 * mbps
	hp.probeMaxBps = 150 * mbps
	hp.startupBestDeliv = 10 * mbps
	hp.startupOverrunRounds = 1
	hp.minSRTTMs = 176
	hp.minSRTTMsAtomic.Store(176)
	hp.lastSRTTMs = 176
	hp.srttSeeded.Store(true)
	w := &windowState{
		now:              now,
		total:            400,
		elapsedSec:       0.25,
		retransLoss:      0.02,
		sampleLoss:       0.0,
		curSentWireBps:   32 * mbps,
		estBottleWireBps: 10 * mbps,
		isBulkWindow:     true,
		hasSessTelemetry: true,
		floorBps:         mbpsToBps(2),
	}
	tot := sessTelemetryTotals{deltaLost: 8, deltaFast: 0, deltaEarly: 0}
	w.snap = txWindowSnap{winNew: 392, winRetrans: 8, winWireBytes: uint64(32 * mbps * 0.25), winStartFECPct: 30}
	pacer.evaluateWindowDeliveryAndLossLocked(hp, w, tot)
	if w.rtoDominated {
		hp.mu.Unlock()
		t.Fatalf("expected rtoDominated=false from evaluateWindowDeliveryAndLossLocked for 2%% stray RTOs (8/400), got true")
	}
	overrunExit, _ := pacer.evaluateStartupOverrunAndPlateauLocked(hp, w, 100, 2)
	if overrunExit || hp.startupOverrunRounds != 0 {
		hp.mu.Unlock()
		t.Fatalf("stray 2%% RTOs must not fire policer-overrun: overrunExit=%v rounds=%d", overrunExit, hp.startupOverrunRounds)
	}

	// Even if rtoDominated were true from a small burst with <10% retransLoss,
	// rtoOverrun must NOT fire kcpOverrun.
	w.rtoDominated = true
	w.retransLoss = 0.06
	hp.startupOverrunRounds = 1
	overrunExit, _ = pacer.evaluateStartupOverrunAndPlateauLocked(hp, w, 100, 6)
	if overrunExit || hp.startupOverrunRounds != 0 {
		hp.mu.Unlock()
		t.Fatalf("6%% retransLoss must not fire rtoOverrun policer-overrun: overrunExit=%v rounds=%d", overrunExit, hp.startupOverrunRounds)
	}

	// Case 2: Real hard-policer RTO collapse (40 RTOs / 160 total = 25% retransLoss)
	// MUST still set rtoDominated=true and trigger policer-overrun exit.
	w2 := &windowState{
		now:              now,
		total:            160,
		elapsedSec:       0.25,
		snap:             txWindowSnap{winNew: 120, winRetrans: 40, winWireBytes: uint64(32 * mbps * 0.25), winStartFECPct: 30},
		curSentWireBps:   32 * mbps,
		estBottleWireBps: 10 * mbps,
		isBulkWindow:     true,
		hasSessTelemetry: true,
		floorBps:         mbpsToBps(2),
	}
	tot2 := sessTelemetryTotals{deltaLost: 40, deltaFast: 0, deltaEarly: 0}
	pacer.evaluateWindowDeliveryAndLossLocked(hp, w2, tot2)
	w2.isBulkWindow = true
	w2.estBottleWireBps = 10 * mbps
	hp.startupOverrunRounds = 1
	overrunExit2, _ := pacer.evaluateStartupOverrunAndPlateauLocked(hp, w2, 100, 25)
	hp.mu.Unlock()
	if !w2.rtoDominated || !overrunExit2 {
		t.Fatalf("real 25%% RTO policer collapse must still trigger policer-overrun: rtoDominated=%v overrunExit=%v", w2.rtoDominated, overrunExit2)
	}
}

func TestPeerLossDecayAndDrainAbortBackoff(t *testing.T) {
	now := time.Now()
	nowNs := now.UnixNano()

	if got := decayedLossMilli(479, 0, nowNs); got != 479 {
		t.Fatalf("decayedLossMilli without timestamp = %d, want 479", got)
	}
	if got := decayedLossMilli(479, nowNs-int64(4*time.Second), nowNs); got != 479 {
		t.Fatalf("decayedLossMilli fresh (4s) = %d, want 479", got)
	}
	if got := decayedLossMilli(479, nowNs-int64(15*time.Second), nowNs); got < 230 || got > 250 {
		t.Fatalf("decayedLossMilli 15s (1 half-life past 5s) = %d, want ~239", got)
	}
	if got := decayedLossMilli(479, nowNs-int64(46*time.Second), nowNs); got != 0 {
		t.Fatalf("decayedLossMilli expired (46s) = %d, want 0", got)
	}

	origHold, origMinAge, origCooldown, origAbort, origBackoff := slotOutlierHold, slotOutlierMinAge, slotOutlierCooldown, slotDrainAbortAfter, slotDrainBackoff
	slotOutlierHold = 0
	slotOutlierMinAge = 0
	slotOutlierCooldown = 0
	slotDrainAbortAfter = 50 * time.Millisecond
	slotDrainBackoff = 2 * time.Minute
	t.Cleanup(func() {
		slotOutlierHold, slotOutlierMinAge, slotOutlierCooldown, slotDrainAbortAfter, slotDrainBackoff = origHold, origMinAge, origCooldown, origAbort, origBackoff
	})

	cfg, err := config.Parse([]byte("psk: decay-test\nserver_addr: 203.0.113.10:443\nstripe_conns: 2\n"))
	if err != nil {
		t.Fatal(err)
	}
	pool, err := NewClientPool(func(context.Context) (*faketcp.ClientConn, error) {
		return nil, errors.New("unused")
	}, cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()

	// Spin up a real healthy mock slot pair so isHealthyLocked() returns true.
	cliLink, srvLink := rawlink.NewMockPair()
	defer srvLink.Close()
	cliEnv := rawlink.NetEnv{InterfaceName: "eth0", LocalIP: netip.MustParseAddr("192.168.100.10"), LocalMAC: [6]byte{2, 1, 2, 3, 4, 5}, GatewayMAC: [6]byte{2, 9, 8, 7, 6, 5}}
	srvEnv := rawlink.NetEnv{InterfaceName: "eth0", LocalIP: netip.MustParseAddr("203.0.113.10"), LocalMAC: [6]byte{2, 9, 8, 7, 6, 5}}
	srv, err := faketcp.ListenServer(srvLink, faketcp.ServerConfig{Env: srvEnv, ListenPort: 443, PSK: []byte("decay-test")})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	dctx, dcancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer dcancel()
	fc, err := faketcp.DialClient(dctx, cliLink, faketcp.ClientConfig{Env: cliEnv, ServerIP: srvEnv.LocalIP, ServerPort: 443, PSK: []byte("decay-test")})
	if err != nil {
		t.Fatal(err)
	}
	defer fc.Close()
	ks, err := kcp.NewConn2(fc.RemoteAddr(), nil, 0, 0, fc)
	if err != nil {
		t.Fatal(err)
	}
	defer ks.Close()
	ss, err := smux.Client(ks, NewSmuxConfig(false))
	if err != nil {
		t.Fatal(err)
	}
	defer ss.Close()

	sl0 := pool.slots[0]
	sl1 := pool.slots[1]
	sl1.mu.Lock()
	sl1.pktSess = fc
	sl1.fakeConn = fc
	sl1.kcpSess = ks
	sl1.smuxSess = ss
	sl1.port = 40443
	sl1.dialedAt = now.Add(-time.Minute)
	sl1.mu.Unlock()

	// 1. Idle 0%-loss slot with RTT spread (159ms vs 47ms) must NOT rotate.
	qualsIdle := []slotQualitySample{
		{idx: 0, slot: sl0, port: 443, srttMs: 47, loss: 0, age: time.Minute, numStream: 0, lastActiveNs: nowNs},
		{idx: 1, slot: sl1, port: 40443, srttMs: 159, loss: 0, age: time.Minute, numStream: 0, lastActiveNs: nowNs},
	}
	pool.rotateWorstOutlierSlot(qualsIdle, now)
	if sl1.draining.Load() {
		t.Fatal("idle 0%-loss slot with 159ms vs 47ms RTT spread must not be rotated")
	}

	// 2. Stale slot (>15s inactive) with frozen 47.9% loss must NOT rotate.
	qualsStale := []slotQualitySample{
		{idx: 0, slot: sl0, port: 443, srttMs: 120, loss: 0.05, age: time.Minute, numStream: 2, lastActiveNs: nowNs},
		{idx: 1, slot: sl1, port: 40443, srttMs: 140, loss: 0.479, age: time.Minute, numStream: 2, lastActiveNs: nowNs - int64(20*time.Second)},
	}
	pool.rotateWorstOutlierSlot(qualsStale, now)
	if sl1.draining.Load() {
		t.Fatal("stale (>15s) slot with frozen loss must not be rotated")
	}

	// 3. advanceDrainingSlot abort must install drainBackoffUntil so subsequent rotation skips it.
	st, err := ss.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	sl1.mu.Lock()
	sl1.draining.Store(true)
	sl1.drainSince = now.Add(-100 * time.Millisecond)
	sl1.mu.Unlock()
	pool.advanceDrainingSlot(sl1, 1, 2, now)

	sl1.mu.Lock()
	draining := sl1.draining.Load()
	backoff := sl1.drainBackoffUntil
	sl1.mu.Unlock()
	if draining || !backoff.After(now.Add(time.Minute)) {
		t.Fatalf("expected drain abort with backoff: draining=%v backoff=%v", draining, backoff)
	}
	qualsBackoff := []slotQualitySample{
		{idx: 0, slot: sl0, port: 443, srttMs: 120, loss: 0.05, age: time.Minute, numStream: 2, lastActiveNs: nowNs},
		{idx: 1, slot: sl1, port: 40443, srttMs: 140, loss: 0.479, age: time.Minute, numStream: 2, lastActiveNs: nowNs, drainBackoffUntil: backoff},
	}
	pool.rotateWorstOutlierSlot(qualsBackoff, now)
	if sl1.draining.Load() {
		t.Fatal("slot in drain backoff must not re-enter draining")
	}
}

func TestHandleServerTCPDialFailCleanEOFOnStripedConn(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedAddr := ln.Addr().String()
	_ = ln.Close()

	c0a, c0b := net.Pipe()
	c1a, c1b := net.Pipe()
	scClient := NewStripedConn([]net.Conn{c0a, c1a})
	scServer := NewStripedConn([]net.Conn{c0b, c1b})
	defer scClient.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		socks5.HandleServerStream(context.Background(), scServer, 2*time.Second)
	}()

	if err := tunnelproto.WriteStreamHeader(scClient, tunnelproto.CmdTCP, closedAddr); err != nil {
		t.Fatalf("WriteStreamHeader: %v", err)
	}
	var buf [64]byte
	_, rerr := scClient.Read(buf[:])
	if !errors.Is(rerr, io.EOF) {
		t.Fatalf("expected clean io.EOF when server TCP dial fails on StripedConn, got %v", rerr)
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("HandleServerStream did not exit")
	}
}

func TestDrainRTTRebaseSkippedDuringQueueBloat(t *testing.T) {
	p := &PacedPacketConn{}
	now := time.Now()
	hp := &hostPacer{
		bbrState:              bbrDrain,
		drainFromStartup:      true,
		drainStartAt:          now.Add(-4 * time.Second),
		drainStartSRTTMs:      897,
		drainMinSRTTMs:        450,
		drainLateMinSRTTMs:    450,
		drainPreStartupCapBps: 51 * 1e6 / 8,
		effectiveTargetBps:    42 * 1e6 / 8,
		minSRTTMs:             158,
	}
	hp.minSRTTMsAtomic.Store(158)
	w := &windowState{
		now:          now,
		srttInflated: true,
		srttSevere:   true,
		inDrain:      false,
		netSRTT:      2143,
		deliveredBps: 0,
		floorBps:     4 * 1e6 / 8,
		probeMax:     100 * 1e6 / 8,
	}
	var chg autoTuneChange
	p.stepBBRDrainLocked(hp, w, &chg)
	if chg.reason == "drain-rtt-rebase" {
		t.Fatalf("expected no drain-rtt-rebase during severe bloat/zero delivery, got %+v", chg)
	}
	if hp.bbrState != bbrProbeBW {
		t.Fatalf("expected bbrProbeBW exit without startup double, got state=%d", hp.bbrState)
	}
	if hp.minSRTTMs != 158 {
		t.Fatalf("expected minSRTTMs preserved at 158, got %d", hp.minSRTTMs)
	}
}

func TestCellularLossOutlierGuard(t *testing.T) {
	origHold, origMinAge, origCooldown := slotOutlierHold, slotOutlierMinAge, slotOutlierCooldown
	slotOutlierHold = 0
	slotOutlierMinAge = 0
	slotOutlierCooldown = 0
	t.Cleanup(func() {
		slotOutlierHold, slotOutlierMinAge, slotOutlierCooldown = origHold, origMinAge, origCooldown
	})

	cfg, err := config.Parse([]byte("psk: cell-test\nserver_addr: 203.0.113.10:443\nstripe_conns: 2\n"))
	if err != nil {
		t.Fatal(err)
	}
	pool, err := NewClientPool(func(context.Context) (*faketcp.ClientConn, error) {
		return nil, errors.New("unused")
	}, cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()

	cliLink, srvLink := rawlink.NewMockPair()
	defer srvLink.Close()
	cliEnv := rawlink.NetEnv{InterfaceName: "eth0", LocalIP: netip.MustParseAddr("192.168.100.10"), LocalMAC: [6]byte{2, 1, 2, 3, 4, 5}, GatewayMAC: [6]byte{2, 9, 8, 7, 6, 5}}
	srvEnv := rawlink.NetEnv{InterfaceName: "eth0", LocalIP: netip.MustParseAddr("203.0.113.10"), LocalMAC: [6]byte{2, 9, 8, 7, 6, 5}}
	srv, err := faketcp.ListenServer(srvLink, faketcp.ServerConfig{Env: srvEnv, ListenPort: 443, PSK: []byte("cell-test")})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	dctx, dcancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer dcancel()
	fc, err := faketcp.DialClient(dctx, cliLink, faketcp.ClientConfig{Env: cliEnv, ServerIP: srvEnv.LocalIP, ServerPort: 443, PSK: []byte("cell-test")})
	if err != nil {
		t.Fatal(err)
	}
	defer fc.Close()
	ks, err := kcp.NewConn2(fc.RemoteAddr(), nil, 0, 0, fc)
	if err != nil {
		t.Fatal(err)
	}
	defer ks.Close()
	ss, err := smux.Client(ks, NewSmuxConfig(false))
	if err != nil {
		t.Fatal(err)
	}
	defer ss.Close()

	st, err := ss.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	sl0, sl1 := pool.slots[0], pool.slots[1]
	sl1.mu.Lock()
	sl1.pktSess = fc
	sl1.fakeConn = fc
	sl1.kcpSess = ks
	sl1.smuxSess = ss
	sl1.port = 40443
	sl1.dialedAt = time.Now().Add(-time.Minute)
	sl1.mu.Unlock()

	now := time.Now()
	nowNs := now.UnixNano()
	// Cellular baseline: bestLoss=13.5%, matching SRTT, slot loss=29.1% must NOT rotate.
	pool.rotateWorstOutlierSlot([]slotQualitySample{
		{idx: 0, slot: sl0, port: 443, srttMs: 158, loss: 0.135, age: time.Minute, numStream: 2, lastActiveNs: nowNs},
		{idx: 1, slot: sl1, port: 40443, srttMs: 159, loss: 0.291, age: time.Minute, numStream: 30, lastActiveNs: nowNs},
	}, now)
	if sl1.draining.Load() {
		t.Fatal("cellular 29.1% vs 13.5% loss with matching SRTT must not rotate active slot")
	}

	// Severe loss (45%) must still rotate.
	pool.rotateWorstOutlierSlot([]slotQualitySample{
		{idx: 0, slot: sl0, port: 443, srttMs: 158, loss: 0.135, age: time.Minute, numStream: 2, lastActiveNs: nowNs},
		{idx: 1, slot: sl1, port: 40443, srttMs: 159, loss: 0.45, age: time.Minute, numStream: 30, lastActiveNs: nowNs},
	}, now)
	if !sl1.draining.Load() {
		t.Fatal("severe 45% loss slot should still rotate")
	}
}
