package tunnel

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	kcp "github.com/xtaci/kcp-go/v5"

	"kcp-over-tcp/internal/config"
	"kcp-over-tcp/internal/faketcp"
	"kcp-over-tcp/internal/rawlink"
)

type stubPacketConn struct {
	written int
}

func (s *stubPacketConn) ReadFrom(p []byte) (int, net.Addr, error) { return 0, nil, nil }
func (s *stubPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	s.written += len(p)
	return len(p), nil
}
func (s *stubPacketConn) Close() error                       { return nil }
func (s *stubPacketConn) LocalAddr() net.Addr                { return &net.UDPAddr{} }
func (s *stubPacketConn) SetDeadline(t time.Time) error      { return nil }
func (s *stubPacketConn) SetReadDeadline(t time.Time) error  { return nil }
func (s *stubPacketConn) SetWriteDeadline(t time.Time) error { return nil }

func makeKCPPkt(fec bool, cmd byte, sn uint32, payloadLen int) []byte {
	off := 0
	if fec {
		off = 8 // 4B seqid + 2B typeData + 2B length
	}
	pkt := make([]byte, off+kcpMinHeader+payloadLen)
	if fec {
		binary.LittleEndian.PutUint16(pkt[4:6], fecTypeData)
		binary.LittleEndian.PutUint16(pkt[6:8], uint16(kcpMinHeader+payloadLen+2))
	}
	pkt[off+4] = cmd
	binary.LittleEndian.PutUint32(pkt[off+12:off+16], sn)
	return pkt
}

func TestBrutalPacerACKBypassAndFECLossCompensation(t *testing.T) {
	stub := &stubPacketConn{}
	cfg := config.KCPConfig{
		Mode:          "brutal",
		DataShards:    10,
		ParityShards:  3,
		BandwidthMbps: 10, // 1.25 MB/s goodput target
		BrutalMaxLoss: 0.50,
		BrutalBurstKB: 16,
	}
	wrapped := WrapBrutalPacketConn(stub, cfg)
	pacer, ok := wrapped.(*PacedPacketConn)
	if !ok {
		t.Fatalf("expected *PacedPacketConn, got %T", wrapped)
	}
	defer pacer.Close()

	peer := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 40443}

	// 1. Verify FEC data packet + ACK classification
	ackPkt := makeKCPPkt(true, 82, 10, 0)
	isACK, isPush, _, _, _, _, _, _ := pacer.inspectOutgoing(ackPkt)
	if !isACK || isPush {
		t.Fatalf("expected ACK packet to bypass pacing: isACK=%v isPush=%v", isACK, isPush)
	}
	dataPkt := makeKCPPkt(true, kcpCmdPush, 42, 1200)
	isACK, isPush, sn, _, _, _, _, _ := pacer.inspectOutgoing(dataPkt)
	if isACK || !isPush || sn != 42 {
		t.Fatalf("expected PUSH sn=42: isACK=%v isPush=%v sn=%d", isACK, isPush, sn)
	}

	// 2. ACKs must bypass pacing immediately even in bursts
	t0 := time.Now()
	for i := 0; i < 200; i++ {
		if _, err := pacer.WriteTo(ackPkt, peer); err != nil {
			t.Fatalf("WriteTo ACK: %v", err)
		}
	}
	if time.Since(t0) > 100*time.Millisecond {
		t.Fatalf("ACK burst should not be paced; took %v", time.Since(t0))
	}

	// 3. Simulate 25% retransmissions across >250ms window and verify Brutal wire rate increases
	pp := pacer.getPeer(peer)
	hp := pp.host
	hp.mu.Lock()
	baseWire := hp.wireBps
	hp.winStart = time.Now().Add(-300 * time.Millisecond)
	hp.mu.Unlock()

	for i := uint32(1); i <= 24; i++ {
		_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, i, 64), peer)
		if i%3 == 0 {
			// Retransmit an older sn
			_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, i-1, 64), peer)
		}
	}

	st := pacer.Stats()
	if st.BypassedACKs != 200 {
		t.Errorf("got BypassedACKs=%d, want 200", st.BypassedACKs)
	}
	if st.LossRatio <= 0.01 {
		t.Errorf("expected positive LossRatio after retransmits, got %.4f", st.LossRatio)
	}
	hp.mu.Lock()
	curWire := hp.wireBps
	hp.mu.Unlock()
	if curWire <= baseWire {
		t.Errorf("expected Brutal compensated wireBps (%.0f) > baseWire (%.0f)", curWire, baseWire)
	}

	// 4. Verify sibling striped sessions from the same client IP share one hostPacer & KCPBucket
	//    while maintaining independent per-session maxSN tracking.
	peer2 := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 40444}
	pp2 := pacer.getPeer(peer2)
	if pp2.host != pp.host {
		t.Fatalf("expected sibling ports on same IP to share hostPacer")
	}
	if pacer.KCPBucket(peer) != pacer.KCPBucket(peer2) {
		t.Fatalf("expected sibling ports on same IP to share KCPBucket")
	}
	if pp2 == pp {
		t.Fatalf("expected distinct peerSession per remote port")
	}
}

func TestBrutalOverloadSelfProtectionAndRecovery(t *testing.T) {
	stub := &stubPacketConn{}
	cfg := config.KCPConfig{
		Mode:          "brutal",
		MTU:           1350,
		DataShards:    10,
		ParityShards:  3,
		BandwidthMbps: 200,
		BrutalMaxLoss: 0.50,
		BrutalBurstKB: 48,
	}
	pacer := WrapBrutalPacketConn(stub, cfg).(*PacedPacketConn)
	defer pacer.Close()

	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 10), Port: 50001}
	pp := pacer.getPeer(peer)
	hp := pp.host
	// Seed a low delivery EWMA (~100 Mbps = 12.5 MB/s) vs 200 Mbps target so wireBps > 1.4*delivery.
	hp.mu.Lock()
	hp.deliveryEWMA = 12.5 * 1024 * 1024
	hp.mu.Unlock()

	sn := uint32(1)
	pushWindow := func(newPkts, retransPkts int) {
		for i := 0; i < newPkts; i++ {
			_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, sn, 64), peer)
			sn++
		}
		for i := 0; i < retransPkts-1; i++ {
			_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, sn-1, 64), peer)
		}
		// Advance window past 250ms just before the final packet of the batch closes the window.
		hp.mu.Lock()
		hp.winStart = time.Now().Add(-300 * time.Millisecond)
		hp.mu.Unlock()
		if retransPkts > 0 {
			_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, sn-1, 64), peer)
		} else {
			_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, sn, 64), peer)
			sn++
		}
	}

	// 1. Normal 40% evening-peak loss must NOT trigger overload backoff.
	for w := 0; w < 4; w++ {
		pushWindow(18, 12) // 40% loss
	}
	if eff := pacer.Stats().EffectiveTargetMbps; eff < 199.0 {
		t.Fatalf("normal 40%% loss should not back off: EffectiveTargetMbps=%.1f", eff)
	}

	// 2. Sustained ~65% policer collapse across 3 windows MUST step down EffectiveTargetMbps.
	for w := 0; w < 3; w++ {
		pushWindow(10, 20) // 66.7% loss
	}
	steppedDown := pacer.Stats().EffectiveTargetMbps
	if steppedDown >= 195.0 {
		t.Fatalf("expected overload self-protection backoff below 195 Mbps, got %.1f Mbps", steppedDown)
	}

	// 3. Clean recovery (<32% loss) across 4 windows MUST ramp EffectiveTargetMbps back up.
	for w := 0; w < 4; w++ {
		pushWindow(24, 2) // 7.7% loss
	}
	recovered := pacer.Stats().EffectiveTargetMbps
	if recovered <= steppedDown {
		t.Fatalf("expected recovery ramp above %.1f Mbps, got %.1f Mbps", steppedDown, recovered)
	}
}

func TestBandwidthNegotiationMinServerClient(t *testing.T) {
	cliLink, srvLink := rawlink.NewMockPair()
	cliEnv := rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       netip.MustParseAddr("192.168.100.10"),
		LocalMAC:      [6]byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x55},
		GatewayMAC:    [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
	}
	srvEnv := rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       netip.MustParseAddr("203.0.113.10"),
		LocalMAC:      [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
	}

	srvCfg, err := config.Parse([]byte("psk: bw-neg-psk\nserver_addr: 203.0.113.10:443\nlisten_addr: 203.0.113.10:443\n"))
	if err != nil {
		t.Fatalf("config.Parse server: %v", err)
	}
	srvCfg.KCP.Mode = "brutal"
	srvCfg.KCP.BandwidthMbps = 300

	srvConn, err := faketcp.ListenServer(srvLink, faketcp.ServerConfig{
		Env:            srvEnv,
		ListenPort:     443,
		PSK:            []byte(srvCfg.PSK),
		Cipher:         srvCfg.Cipher,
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
	defer srvLink.Close()

	cliCfg, err := config.Parse([]byte("psk: bw-neg-psk\nserver_addr: 203.0.113.10:443\n"))
	if err != nil {
		t.Fatalf("config.Parse client: %v", err)
	}
	cliCfg.KCP.Mode = "brutal"
	cliCfg.KCP.BandwidthMbps = 120 // lower than server's 300 -> server must negotiate down to 120!

	pool, err := NewClientPool(func(dctx context.Context) (*faketcp.ClientConn, error) {
		return faketcp.DialClientOnMux(dctx, mux, faketcp.ClientConfig{
			Env:              cliEnv,
			ServerIP:         srvEnv.LocalIP,
			ServerPort:       443,
			PSK:              []byte(cliCfg.PSK),
			Cipher:           cliCfg.Cipher,
			VerifyChecksum:   true,
			HandshakeTimeout: 4 * time.Second,
		})
	}, cliCfg, nil)
	if err != nil {
		t.Fatalf("NewClientPool: %v", err)
	}
	defer pool.Close()

	st, err := pool.OpenStream(ctx)
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	defer st.Close()

	// Wait briefly for async 0x03 control negotiation to complete.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		eff := srv.paced.Stats().EffectiveTargetMbps
		if eff > 119.0 && eff < 121.0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("expected server EffectiveTargetMbps negotiated to 120 Mbps, got %.1f Mbps", srv.paced.Stats().EffectiveTargetMbps)
}

func makeFECParityPkt(seqid uint32, size int) []byte {
	pkt := make([]byte, size)
	binary.LittleEndian.PutUint32(pkt[0:4], seqid)
	binary.LittleEndian.PutUint16(pkt[4:6], fecTypeParity)
	return pkt
}

func TestAutoFECParityPruningAndHysteresis(t *testing.T) {
	stub := &stubPacketConn{}
	cfg := config.KCPConfig{
		Mode:          "brutal",
		DataShards:    10,
		ParityShards:  3,
		BandwidthMbps: 100,
		BrutalMaxLoss: 0.50,
		BrutalBurstKB: 48,
	}
	pacer := WrapBrutalPacketConn(stub, cfg).(*PacedPacketConn)
	defer pacer.Close()
	pacer.fecDownWarmup = 30 * time.Millisecond
	pacer.fecDownStep = 10 * time.Millisecond

	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 10), Port: 40443}
	ps := pacer.getPeer(peer)
	hp := ps.host

	// 1. Starts at full configured FEC (30% for 10/3).
	if got := hp.activeFECPct.Load(); got != 30 {
		t.Fatalf("initial activeFECPct=%d, want 30", got)
	}

	// 2. Verify fractional dithering accuracy across 100 FEC groups at 27% and 1% FEC.
	emitted27, emitted1 := 0, 0
	for g := uint32(0); g < 100; g++ {
		for pIdx := 0; pIdx < 3; pIdx++ {
			if pacer.shouldEmitParity(g, pIdx, 27) {
				emitted27++
			}
			if pacer.shouldEmitParity(g, pIdx, 1) {
				emitted1++
			}
		}
	}
	if emitted27 != 270 {
		t.Fatalf("27%% FEC across 100 groups of 10 data shards emitted %d parity shards, want 270", emitted27)
	}
	if emitted1 != 10 {
		t.Fatalf("1%% FEC across 100 groups of 10 data shards emitted %d parity shards, want 10", emitted1)
	}

	// 3. During warm-up hold, activeFECPct stays locked at 30%; after warm-up, steps down 1% per fecDownStep.
	sn := uint32(1)
	sendCleanWindow := func() {
		hp.mu.Lock()
		hp.winStart = time.Now().Add(-300 * time.Millisecond)
		hp.mu.Unlock()
		for i := 0; i < 16; i++ {
			_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, sn, 200), peer)
			sn++
		}
	}
	sendCleanWindow() // starts warm-up timer
	sendCleanWindow() // still inside 30ms warm-up
	if got := hp.activeFECPct.Load(); got != 30 {
		t.Fatalf("should stay at 30%% during warm-up, got %d%%", got)
	}
	// Complete warm-up + step down all 30 percentage points -> 0%.
	hp.mu.Lock()
	hp.fecDownSince = time.Now().Add(-40 * time.Millisecond)
	hp.mu.Unlock()
	sendCleanWindow() // marks warmupDone=true
	if got := hp.activeFECPct.Load(); got != 30 {
		t.Fatalf("warmup boundary should stay 30%% before first step, got %d%%", got)
	}
	for expected := 29; expected >= 0; expected-- {
		hp.mu.Lock()
		hp.fecDownSince = time.Now().Add(-15 * time.Millisecond)
		hp.mu.Unlock()
		sendCleanWindow()
		if got := int(hp.activeFECPct.Load()); got != expected {
			t.Fatalf("step-down activeFECPct=%d%%, want %d%%", got, expected)
		}
	}

	// 4. With activeFECPct == 0, all 3 parity shards (seqid 10, 11, 12 in shardSize=13) must be pruned!
	beforeBytes := stub.written
	for pIdx := uint32(0); pIdx < 3; pIdx++ {
		_, err := pacer.WriteTo(makeFECParityPkt(10+pIdx, 1200), peer)
		if err != nil {
			t.Fatalf("WriteTo parity %d: %v", pIdx, err)
		}
	}
	if stub.written != beforeBytes {
		t.Fatalf("expected 0 parity bytes written when activeFECPct=0, wrote %d", stub.written-beforeBytes)
	}
	if st := pacer.Stats(); st.PrunedFECPackets != 3 || st.ActiveFECPct != 0 || st.ActiveParityShards != 0 {
		t.Fatalf("unexpected stats after pruning: pruned=%d activePct=%d activeParity=%d", st.PrunedFECPackets, st.ActiveFECPct, st.ActiveParityShards)
	}

	// Verify wire rate dropped to ~1.08x (fecFactor=1.00) instead of ~1.404x (fecFactor=1.30).
	if wireMbps := pacer.Stats().WireMbps; wireMbps > 115.0 {
		t.Fatalf("expected wireMbps ~108 Mbps at 0%% FEC, got %.1f Mbps", wireMbps)
	}

	// 5. Sudden heavy loss spike (>=14%): send 8 new + 8 retransmits (50% loss) -> instant jump to 30%!
	hp.mu.Lock()
	hp.winStart = time.Now().Add(-300 * time.Millisecond)
	hp.mu.Unlock()
	for i := 0; i < 8; i++ {
		_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, sn, 200), peer)
		sn++
	}
	for i := 0; i < 8; i++ {
		_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, sn-1, 200), peer) // retransmits -> 50% loss
	}
	if got := hp.activeFECPct.Load(); got != 30 {
		t.Fatalf("expected instant scale-up to activeFECPct=30%% on 50%% loss spike, got %d%%", got)
	}
	beforeBytes = stub.written
	for pIdx := uint32(0); pIdx < 3; pIdx++ {
		_, _ = pacer.WriteTo(makeFECParityPkt(23+pIdx, 1200), peer)
	}
	if stub.written-beforeBytes != 3*1200 {
		t.Fatalf("expected all 3 parity shards sent after scale-up, wrote %d bytes", stub.written-beforeBytes)
	}

	// 6. Verify auto_fec: false disables pruning completely.
	disable := false
	stub2 := &stubPacketConn{}
	cfgStatic := cfg
	cfgStatic.AutoFEC = &disable
	pacerStatic := WrapBrutalPacketConn(stub2, cfgStatic).(*PacedPacketConn)
	defer pacerStatic.Close()
	pacerStatic.fecDownWarmup = 0
	pacerStatic.fecDownStep = time.Millisecond
	hp2 := pacerStatic.getPeer(peer).host
	for w := 0; w < 4; w++ {
		hp2.mu.Lock()
		hp2.winStart = time.Now().Add(-300 * time.Millisecond)
		hp2.fecDownSince = time.Now().Add(-10 * time.Millisecond)
		hp2.mu.Unlock()
		for i := 0; i < 20; i++ {
			_, _ = pacerStatic.WriteTo(makeKCPPkt(true, kcpCmdPush, uint32(w*20+i+1), 200), peer)
		}
	}
	if got := hp2.activeFECPct.Load(); got != 30 {
		t.Fatalf("auto_fec=false should keep activeFECPct=30%%, got %d%%", got)
	}
	before2 := stub2.written
	_, _ = pacerStatic.WriteTo(makeFECParityPkt(10, 1200), peer)
	if stub2.written-before2 != 1200 || pacerStatic.Stats().PrunedFECPackets != 0 {
		t.Fatalf("auto_fec=false must never prune parity packets")
	}
}

func TestAutoFECEndToEndKCPCompat(t *testing.T) {
	// Verify that pruning parity shards down to 0 (10/0) and 1 (10/1) on the sender
	// remains 100% compatible with standard kcp-go FEC 10/3 receiver without triggering
	// any decoder mismatch or data corruption.
	cliLink, srvLink := rawlink.NewMockPair()
	cliEnv := rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       netip.MustParseAddr("192.0.2.10"),
		LocalMAC:      [6]byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x10},
		GatewayMAC:    [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
	}
	srvEnv := rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       netip.MustParseAddr("203.0.113.10"),
		LocalMAC:      [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
	}

	srvCfg, err := config.Parse([]byte("psk: autofec-psk\nserver_addr: 203.0.113.10:443\nlisten_addr: 203.0.113.10:443\n"))
	if err != nil {
		t.Fatalf("config.Parse server: %v", err)
	}
	srvCfg.KCP.Mode = "brutal"
	srvCfg.KCP.DataShards = 10
	srvCfg.KCP.ParityShards = 3
	srvCfg.KCP.BandwidthMbps = 200

	srvConn, err := faketcp.ListenServer(srvLink, faketcp.ServerConfig{
		Env:            srvEnv,
		ListenPort:     443,
		PSK:            []byte(srvCfg.PSK),
		Cipher:         srvCfg.Cipher,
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
	// Force server sender to 0% FEC immediately to verify kcp-go FEC 10/3 decoder compatibility!
	srv.paced.fecDownWarmup = 0
	srv.paced.fecDownStep = time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.Serve(ctx) }()
	defer srv.Close()

	mux := faketcp.NewClientMux(cliLink, true)
	defer mux.Close()
	defer srvLink.Close()

	cliCfg, err := config.Parse([]byte("psk: autofec-psk\nserver_addr: 203.0.113.10:443\n"))
	if err != nil {
		t.Fatalf("config.Parse client: %v", err)
	}
	cliCfg.KCP.Mode = "brutal"
	cliCfg.KCP.DataShards = 10
	cliCfg.KCP.ParityShards = 3
	cliCfg.KCP.BandwidthMbps = 200

	pool, err := NewClientPool(func(dctx context.Context) (*faketcp.ClientConn, error) {
		return faketcp.DialClientOnMux(dctx, mux, faketcp.ClientConfig{
			Env:              cliEnv,
			ServerIP:         srvEnv.LocalIP,
			ServerPort:       443,
			PSK:              []byte(cliCfg.PSK),
			Cipher:           cliCfg.Cipher,
			VerifyChecksum:   true,
			HandshakeTimeout: 4 * time.Second,
		})
	}, cliCfg, nil)
	if err != nil {
		t.Fatalf("NewClientPool: %v", err)
	}
	defer pool.Close()

	st, err := pool.OpenStream(ctx)
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	defer st.Close()

	// Exchange 4-byte ping first so server's AcceptKCP + hostPacer is guaranteed initialized.
	if _, err := st.Write([]byte("PING")); err != nil {
		t.Fatalf("ping write: %v", err)
	}
	var pong [4]byte
	if _, err := io.ReadFull(st, pong[:]); err != nil {
		t.Fatalf("pong read: %v", err)
	}

	// Force server's activeFECPct to 0 (pruning 100% of parity shards while keeping FEC 10/3 framing)
	// and transfer 256 KiB round-trip to verify lossless decoding!
	srv.paced.peersMu.RLock()
	if len(srv.paced.hosts) == 0 {
		srv.paced.peersMu.RUnlock()
		t.Fatal("expected server hostPacer to be registered after ping")
	}
	for _, hp := range srv.paced.hosts {
		hp.activeFECPct.Store(0)
	}
	srv.paced.peersMu.RUnlock()

	payload := bytes.Repeat([]byte("AUTO-FEC-ZERO-PARITY-ROUNDTRIP-"), 8192) // ~256 KiB
	go func() { _, _ = st.Write(payload) }()
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(st, got); err != nil {
		t.Fatalf("io.ReadFull: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("round-trip payload mismatch under pruned FEC")
	}
	if pruned := srv.paced.Stats().PrunedFECPackets; pruned == 0 {
		t.Errorf("expected server to prune FEC parity packets at activeParity=0, got 0")
	}
}

func TestAutoFECIdleRestoreAndSparseProtection(t *testing.T) {
	stub := &stubPacketConn{}
	cfg := config.KCPConfig{
		Mode:          "brutal",
		DataShards:    10,
		ParityShards:  3,
		BandwidthMbps: 100,
		BrutalMaxLoss: 0.50,
		BrutalBurstKB: 48,
	}
	pacer := WrapBrutalPacketConn(stub, cfg).(*PacedPacketConn)
	defer pacer.Close()
	pacer.fecDownWarmup = 0
	pacer.fecDownStep = 5 * time.Millisecond
	pacer.fecIdleReset = 120 * time.Millisecond

	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 20), Port: 40443}
	hp := pacer.getPeer(peer).host

	// 1. Starts at configured 10/3 (30%).
	if got := hp.activeFECPct.Load(); got != 30 {
		t.Fatalf("initial activeFECPct=%d, want 30", got)
	}

	sn := uint32(1)
	// 2. Sparse traffic (>1s window with 16 packets, and <16 packets over >1s) must NEVER scale down.
	for w := 0; w < 3; w++ {
		hp.mu.Lock()
		hp.winStart = time.Now().Add(-1500 * time.Millisecond)
		hp.fecDownSince = time.Now().Add(-50 * time.Millisecond)
		hp.mu.Unlock()
		for i := 0; i < 16; i++ {
			_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, sn, 128), peer)
			sn++
		}
		if got := hp.activeFECPct.Load(); got != 30 {
			t.Fatalf("sparse window %d unexpectedly scaled down activeFECPct=%d%%, want 30%%", w, got)
		}
	}
	// Very sparse smux-like keepalives (<16 pkt/s) must also stay at 30%.
	for w := 0; w < 3; w++ {
		hp.mu.Lock()
		hp.winStart = time.Now().Add(-1500 * time.Millisecond)
		hp.mu.Unlock()
		for i := 0; i < 4; i++ {
			_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, sn, 16), peer)
			sn++
		}
		if got := hp.activeFECPct.Load(); got != 30 {
			t.Fatalf("keepalive-only window %d unexpectedly scaled down activeFECPct=%d%%, want 30%%", w, got)
		}
	}

	// 3. Continuous traffic WITH mild loss (~6.25%, 1 retransmit in 16) must NOT scale down from 30%.
	for w := 0; w < 3; w++ {
		_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, sn, 200), peer)
		sn++
		_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, sn-1, 200), peer) // 1 retransmit early in window
		for i := 0; i < 13; i++ {
			_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, sn, 200), peer)
			sn++
		}
		hp.mu.Lock()
		hp.winStart = time.Now().Add(-300 * time.Millisecond)
		hp.fecDownSince = time.Now().Add(-50 * time.Millisecond)
		hp.mu.Unlock()
		_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, sn, 200), peer)
		sn++
		if got := hp.activeFECPct.Load(); got != 30 {
			t.Fatalf("mild loss window %d unexpectedly scaled down activeFECPct=%d%%, want 30%%", w, got)
		}
	}

	// 4. Continuous clean traffic (0% loss, <=1s windows) smoothly steps down 30% -> 0%.
	for w := 0; w < 40; w++ {
		hp.mu.Lock()
		hp.winStart = time.Now().Add(-300 * time.Millisecond)
		if !hp.fecDownSince.IsZero() {
			hp.fecDownSince = time.Now().Add(-10 * time.Millisecond)
		}
		hp.mu.Unlock()
		for i := 0; i < 16; i++ {
			_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, sn, 200), peer)
			sn++
		}
	}
	if got := hp.activeFECPct.Load(); got != 0 {
		t.Fatalf("expected continuous clean traffic to scale down to 0%%, got %d%%", got)
	}

	// 5. Sustained mild loss (~6.25%) from 0% must scale UP quickly to configured max (30%), never exceeding 30%.
	for w := 0; w < 8; w++ {
		_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, sn, 200), peer)
		sn++
		_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, sn-1, 200), peer)
		for i := 0; i < 13; i++ {
			_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, sn, 200), peer)
			sn++
		}
		hp.mu.Lock()
		hp.winStart = time.Now().Add(-300 * time.Millisecond)
		hp.mu.Unlock()
		_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, sn, 200), peer)
		sn++
	}
	if got := hp.activeFECPct.Load(); got != 30 {
		t.Fatalf("expected sustained mild loss to scale up to configured max 30%%, got %d%%", got)
	}

	// Scale back down to 0% via continuous clean traffic.
	for w := 0; w < 42; w++ {
		hp.mu.Lock()
		hp.winStart = time.Now().Add(-300 * time.Millisecond)
		if !hp.fecDownSince.IsZero() {
			hp.fecDownSince = time.Now().Add(-10 * time.Millisecond)
		}
		hp.mu.Unlock()
		for i := 0; i < 16; i++ {
			_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, sn, 200), peer)
			sn++
		}
	}
	if got := hp.activeFECPct.Load(); got != 0 {
		t.Fatalf("expected activeFECPct=0%% before idle test, got %d%%", got)
	}

	// 6. Idle period >= fecIdleReset (even with periodic smux keepalives) MUST restore activeFECPct
	//    back to configured 30% on the very first outgoing parity or PUSH packet.
	time.Sleep(50 * time.Millisecond)
	_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, sn, 16), peer) // simulated smux keepalive
	sn++
	time.Sleep(90 * time.Millisecond) // total ~140ms >= 120ms fecIdleReset without continuous flow

	// Parity packet arriving right after idle must NOT be pruned and must restore full 10/3 (30%)!
	beforeBytes := stub.written
	for pIdx := uint32(0); pIdx < 3; pIdx++ {
		_, err := pacer.WriteTo(makeFECParityPkt(36+pIdx, 1200), peer)
		if err != nil {
			t.Fatalf("WriteTo parity after idle: %v", err)
		}
	}
	if got := hp.activeFECPct.Load(); got != 30 {
		t.Fatalf("expected idle reset to restore activeFECPct=30%%, got %d%%", got)
	}
	if stub.written-beforeBytes != 3*1200 {
		t.Fatalf("expected all 3 parity shards sent after idle reset, wrote %d bytes", stub.written-beforeBytes)
	}
}

func TestClientPoolSharedHostPacer(t *testing.T) {
	cfg := config.KCPConfig{
		Mode:          "brutal",
		DataShards:    10,
		ParityShards:  3,
		BandwidthMbps: 300,
		BrutalMaxLoss: 0.50,
		BrutalBurstKB: 48,
	}
	shared := NewHostPacerTable()
	p1 := WrapBrutalPacketConnShared(&stubPacketConn{}, cfg, shared).(*PacedPacketConn)
	p2 := WrapBrutalPacketConnShared(&stubPacketConn{}, cfg, shared).(*PacedPacketConn)
	defer p1.Close()
	defer p2.Close()

	srv := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 50), Port: 40443}
	if p1.getPeer(srv).host != p2.getPeer(srv).host {
		t.Fatalf("expected sibling client slots bound to same HostPacerTable to share hostPacer")
	}
	if p1.KCPBucket(srv) != p2.KCPBucket(srv) {
		t.Fatalf("expected sibling client slots bound to same HostPacerTable to share KCPBucket")
	}
	// Updating negotiated bandwidth on slot 1 must immediately reflect on slot 2.
	p1.SetHostTargetMbps(srv, 180)
	if got := p2.Stats().EffectiveTargetMbps; got < 179.0 || got > 181.0 {
		t.Fatalf("expected shared negotiated target 180 Mbps on slot 2, got %.1f", got)
	}
}

func TestAutoTuneCleanRouteProbeAndPolicerKnee(t *testing.T) {
	stub := &stubPacketConn{}
	cfg := config.KCPConfig{
		Mode:             "brutal",
		MTU:              1350,
		DataShards:       10,
		ParityShards:     3,
		BandwidthMbps:    250,
		MaxBandwidthMbps: 1200,
		BrutalBurstKB:    48,
	}
	pacer := WrapBrutalPacketConn(stub, cfg).(*PacedPacketConn)
	defer pacer.Close()

	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 30), Port: 40443}
	hp := pacer.getPeer(peer).host

	sn := uint32(1)
	runWindow := func(newPkts, retransPkts int, ackedMbps float64) {
		if ackedMbps > 0 {
			ackedSegs := uint64((ackedMbps * 1_000_000.0 / 8.0 * 0.300) / pacer.segPayloadB)
			hp.winAckedSegs.Store(ackedSegs)
		} else {
			hp.winAckedSegs.Store(0)
		}
		for i := 0; i < newPkts-1; i++ {
			_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, sn, 64), peer)
			sn++
		}
		for i := 0; i < retransPkts; i++ {
			_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, sn-1, 64), peer)
		}
		// Advance window past 250ms (and simulated lastProbeAt) just before the final packet closes the window.
		hp.mu.Lock()
		hp.winStart = time.Now().Add(-300 * time.Millisecond)
		if !hp.lastProbeAt.IsZero() {
			hp.lastProbeAt = hp.lastProbeAt.Add(-300 * time.Millisecond)
		}
		hp.mu.Unlock()
		_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, sn, 64), peer)
		sn++
	}

	// 1. Clean 0% loss delivery up to a 720 Mbps bottleneck should ramp 250 -> >720 Mbps in 6 windows.
	for w := 0; w < 6; w++ {
		curTarget := pacer.Stats().EffectiveTargetMbps
		acked := curTarget
		if acked > 720.0 {
			acked = 720.0
		}
		runWindow(64, 0, acked)
	}
	ramped := pacer.Stats().EffectiveTargetMbps
	if ramped < 720.0 {
		t.Fatalf("expected auto_tune clean probe to ramp >= 720 Mbps, got %.1f Mbps", ramped)
	}

	// 2. Simulate hitting the 720 Mbps port policer knee across 2 consecutive bulk windows
	//    (6000 new + 400 retransmits = 6.25% loss >= 25% of expected rate).
	//    Must back off cleanly near 0.92 * 720 (~662 Mbps) WITHOUT 1/(1-loss) wire blowup,
	//    without jumping FEC back to 30%, and preserve clean baseline across immediate drain windows!
	hp.mu.Lock()
	hp.activeFECPct.Store(0)
	hp.mu.Unlock()
	runWindow(6000, 400, 720.0)
	runWindow(6000, 400, 720.0)
	st := pacer.Stats()
	if st.EffectiveTargetMbps >= 710.0 || st.EffectiveTargetMbps < 600.0 {
		t.Fatalf("expected policer-knee backoff in [600, 710), got %.1f Mbps", st.EffectiveTargetMbps)
	}
	if st.WireMbps > 960.0 {
		t.Fatalf("expected clean-baseline policer-knee to avoid 1/(1-loss) blowup, got WireMbps=%.1f", st.WireMbps)
	}
	if st.ActiveFECPct != 0 {
		t.Fatalf("expected probe policer-knee to keep FEC at 0%% during drain, got %d%%", st.ActiveFECPct)
	}
	// Immediate post-knee drain window (within fecHoldUntil) must NOT wipe hasCleanBaseline.
	runWindow(6000, 600, 650.0)
	hp.mu.Lock()
	keptClean := hp.hasCleanBaseline
	// Simulate an ACK-compression spike inflating maxDeliveredBps above current target,
	// then trigger another policer knee: target MUST back off monotonically, never jump up.
	preKnee := hp.effectiveTargetBps
	hp.maxDeliveredBps = preKnee * 1.6
	hp.probingUp = true
	hp.mu.Unlock()
	if !keptClean {
		t.Fatalf("expected immediate post-knee drain window to preserve hasCleanBaseline")
	}
	runWindow(6000, 400, 500.0)
	runWindow(6000, 400, 500.0)
	hp.mu.Lock()
	postKnee := hp.effectiveTargetBps
	hp.mu.Unlock()
	if postKnee >= preKnee {
		t.Fatalf("expected monotonic policer-knee backoff below %.1f, got %.1f", preKnee, postKnee)
	}

	// 3. Verify ctrlOpMaxBandwidth negotiation over MockPair (server 1200 vs client 900 -> 900).
	cliLink, srvLink := rawlink.NewMockPair()
	cliEnv := rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       netip.MustParseAddr("192.168.100.11"),
		LocalMAC:      [6]byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x66},
		GatewayMAC:    [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
	}
	srvEnv := rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       netip.MustParseAddr("203.0.113.11"),
		LocalMAC:      [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
	}
	srvCfg, _ := config.Parse([]byte("psk: maxbw-psk\nserver_addr: 203.0.113.11:443\nlisten_addr: 203.0.113.11:443\nkcp:\n  mode: brutal\n  bandwidth_mbps: 250\n  max_bandwidth_mbps: 1200\n"))
	srvConn, err := faketcp.ListenServer(srvLink, faketcp.ServerConfig{
		Env: srvEnv, ListenPort: 443, PSK: []byte(srvCfg.PSK), Cipher: srvCfg.Cipher, VerifyChecksum: true,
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
	defer srvLink.Close()

	cliCfg, _ := config.Parse([]byte("psk: maxbw-psk\nserver_addr: 203.0.113.11:443\nkcp:\n  mode: brutal\n  bandwidth_mbps: 250\n  max_bandwidth_mbps: 900\n"))
	pool, err := NewClientPool(func(dctx context.Context) (*faketcp.ClientConn, error) {
		return faketcp.DialClientOnMux(dctx, mux, faketcp.ClientConfig{
			Env: cliEnv, ServerIP: srvEnv.LocalIP, ServerPort: 443,
			PSK: []byte(cliCfg.PSK), Cipher: cliCfg.Cipher, VerifyChecksum: true, HandshakeTimeout: 4 * time.Second,
		})
	}, cliCfg, nil)
	if err != nil {
		t.Fatalf("NewClientPool: %v", err)
	}
	defer pool.Close()

	stConn, err := pool.OpenStream(ctx)
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	defer stConn.Close()

	wantMaxBps := 900.0 * 1_000_000.0 / 8.0
	dl := time.Now().Add(2 * time.Second)
	gotMaxBps := 0.0
	for time.Now().Before(dl) {
		srv.paced.peersMu.RLock()
		for _, shp := range srv.paced.hosts {
			shp.mu.Lock()
			gotMaxBps = shp.probeMaxBps
			shp.mu.Unlock()
		}
		srv.paced.peersMu.RUnlock()
		if gotMaxBps == wantMaxBps {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if gotMaxBps != wantMaxBps {
		t.Fatalf("expected negotiated server probeMaxBps=%.0f (900M), got %.0f", wantMaxBps, gotMaxBps)
	}
}

func TestAutoTuneFastCleanFECScaleDown(t *testing.T) {
	stub := &stubPacketConn{}
	cfg := config.KCPConfig{
		Mode:          "brutal",
		MTU:           1350,
		DataShards:    10,
		ParityShards:  3,
		BandwidthMbps: 600,
	}
	pacer := WrapBrutalPacketConn(stub, cfg).(*PacedPacketConn)
	defer pacer.Close()

	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 40), Port: 40443}
	hp := pacer.getPeer(peer).host

	sn := uint32(1)
	sendBulkWindow := func() {
		for i := 0; i < 399; i++ {
			_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, sn, 64), peer)
			sn++
		}
		hp.mu.Lock()
		hp.winStart = time.Now().Add(-300 * time.Millisecond)
		hp.mu.Unlock()
		_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, sn, 64), peer)
		sn++
	}

	// Window 1: still 30% (requires 2 high-rate clean windows).
	sendBulkWindow()
	if got := hp.activeFECPct.Load(); got != 30 {
		t.Fatalf("window 1 expected 30%% FEC, got %d%%", got)
	}
	// Windows 2..4: fast -10% per window -> 20% -> 10% -> 0%.
	for _, want := range []int32{20, 10, 0} {
		sendBulkWindow()
		if got := hp.activeFECPct.Load(); got != want {
			t.Fatalf("expected fast clean FEC scale-down to %d%%, got %d%%", want, got)
		}
	}

	// Sudden 20% loss spike must snap right back to 30%.
	for i := 0; i < 16; i++ {
		_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, sn, 64), peer)
		sn++
	}
	for i := 0; i < 3; i++ {
		_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, sn-1, 64), peer)
	}
	hp.mu.Lock()
	hp.winStart = time.Now().Add(-300 * time.Millisecond)
	hp.mu.Unlock()
	_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, sn-1, 64), peer)
	if got := hp.activeFECPct.Load(); got != 30 {
		t.Fatalf("expected loss spike to restore 30%% FEC, got %d%%", got)
	}
	// Subsequent clean-fast windows must stop at fecFloorPct (10%), avoiding 0% oscillation.
	for w := 0; w < 15; w++ {
		sendBulkWindow()
	}
	if got := hp.activeFECPct.Load(); got != 10 {
		t.Fatalf("expected post-loss clean-fast floor at 10%% FEC, got %d%%", got)
	}
}

// delayedRawLink adds a fixed one-way propagation delay while preserving packet order
// (like netem delay without jitter), so lossless test links never see reorder-induced
// spurious KCP fast retransmits.
type delayedRawLink struct {
	rawlink.RawLink
	delay  time.Duration
	once   sync.Once
	mu     sync.Mutex
	closed bool
	q      chan delayedPkt
	done   chan struct{}
}

type delayedPkt struct {
	due  time.Time
	data []byte
}

func (d *delayedRawLink) start() {
	d.q = make(chan delayedPkt, 65536)
	d.done = make(chan struct{})
	go func() {
		defer close(d.done)
		for pkt := range d.q {
			if wait := time.Until(pkt.due); wait > 0 {
				time.Sleep(wait)
			}
			_ = d.RawLink.WritePacketData(pkt.data)
		}
	}()
}

func (d *delayedRawLink) WritePacketData(data []byte) error {
	d.once.Do(d.start)
	cp := append([]byte(nil), data...)
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return nil
	}
	select {
	case d.q <- delayedPkt{due: time.Now().Add(d.delay), data: cp}:
	default: // queue overflow: tail drop like a real bottleneck
	}
	return nil
}

func (d *delayedRawLink) Close() error {
	d.once.Do(d.start)
	err := d.RawLink.Close()
	d.mu.Lock()
	if !d.closed {
		d.closed = true
		close(d.q)
	}
	d.mu.Unlock()
	<-d.done
	return err
}

func TestAutoTuneHighRTTWindowAndIntervalE2E(t *testing.T) {
	cliRaw, srvRaw := rawlink.NewMockPair()
	cliLink := &delayedRawLink{RawLink: cliRaw, delay: 35 * time.Millisecond}
	srvLink := &delayedRawLink{RawLink: srvRaw, delay: 35 * time.Millisecond}

	cliEnv := rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       netip.MustParseAddr("192.168.100.12"),
		LocalMAC:      [6]byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x77},
		GatewayMAC:    [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
	}
	srvEnv := rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       netip.MustParseAddr("203.0.113.12"),
		LocalMAC:      [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
	}

	srvCfg, err := config.Parse([]byte("psk: rtt-tune-psk\nserver_addr: 203.0.113.12:443\nlisten_addr: 203.0.113.12:443\nkcp:\n  mode: brutal\n  bandwidth_mbps: 120\n  data_shards: 10\n  parity_shards: 3\n"))
	if err != nil {
		t.Fatalf("config.Parse server: %v", err)
	}
	srvConn, err := faketcp.ListenServer(srvLink, faketcp.ServerConfig{
		Env: srvEnv, ListenPort: 443, PSK: []byte(srvCfg.PSK), Cipher: srvCfg.Cipher, VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("ListenServer: %v", err)
	}
	srv, err := NewServer(srvConn, srvCfg, func(stream net.Conn) {
		defer stream.Close()
		_, _ = io.Copy(stream, stream)
		if cw, ok := stream.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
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
	defer srvLink.Close()

	cliCfg, _ := config.Parse([]byte("psk: rtt-tune-psk\nserver_addr: 203.0.113.12:443\nkcp:\n  mode: brutal\n  bandwidth_mbps: 120\n  data_shards: 10\n  parity_shards: 3\n"))
	pool, err := NewClientPool(func(dctx context.Context) (*faketcp.ClientConn, error) {
		return faketcp.DialClientOnMux(dctx, mux, faketcp.ClientConfig{
			Env: cliEnv, ServerIP: srvEnv.LocalIP, ServerPort: 443,
			PSK: []byte(cliCfg.PSK), Cipher: cliCfg.Cipher, VerifyChecksum: true, HandshakeTimeout: 4 * time.Second,
		})
	}, cliCfg, nil)
	if err != nil {
		t.Fatalf("NewClientPool: %v", err)
	}
	defer pool.Close()

	st, err := pool.OpenStream(ctx)
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	defer st.Close()

	// Transfer 4 MiB over ~70ms RTT so multiple 250ms auto_tune windows fire and sample SRTT.
	payload := make([]byte, 4*1024*1024)
	_, _ = rand.Read(payload[1:])
	payload[0] = 0x01

	go func() {
		_, _ = st.Write(payload)
		if cw, ok := st.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	got, err := io.ReadAll(st)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("echo payload mismatch: got %d want %d", len(got), len(payload))
	}

	var gotSRTT int32
	var gotInt int
	var gotWnd int
	srv.paced.peersMu.RLock()
	for _, shp := range srv.paced.hosts {
		shp.mu.Lock()
		gotSRTT = shp.minSRTTMs
		gotInt = shp.appliedInterval
		gotWnd = shp.appliedWnd
		shp.mu.Unlock()
	}
	srv.paced.peersMu.RUnlock()

	if gotSRTT < 55 {
		t.Fatalf("expected sampled minSRTTMs >= 55ms on 70ms RTT link, got %dms", gotSRTT)
	}
	if gotInt < 25 || gotInt > 90 {
		t.Fatalf("expected SRTT-tuned bulk KCP interval in [25, 90], got %d", gotInt)
	}
	if gotWnd < 4096 || gotWnd > maxSafeKCPWindow {
		t.Fatalf("expected valid KCP window in [4096, %d], got %d", maxSafeKCPWindow, gotWnd)
	}
}

var _ = kcp.DefaultSnmp
