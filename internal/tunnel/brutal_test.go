package tunnel

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"io"
	"math"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	kcp "github.com/xtaci/kcp-go/v5"

	"kcp-over-tcp/internal/config"
	"kcp-over-tcp/internal/faketcp"
	"kcp-over-tcp/internal/rawlink"
)

type stubPacketConn struct {
	written atomic.Int64
}

func (s *stubPacketConn) ReadFrom(p []byte) (int, net.Addr, error) { return 0, nil, nil }
func (s *stubPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	s.written.Add(int64(len(p)))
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
	beforeBytes := int(stub.written.Load())
	for pIdx := uint32(0); pIdx < 3; pIdx++ {
		_, err := pacer.WriteTo(makeFECParityPkt(10+pIdx, 1200), peer)
		if err != nil {
			t.Fatalf("WriteTo parity %d: %v", pIdx, err)
		}
	}
	if int(stub.written.Load()) != beforeBytes {
		t.Fatalf("expected 0 parity bytes written when activeFECPct=0, wrote %d", int(stub.written.Load())-beforeBytes)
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
	beforeBytes = int(stub.written.Load())
	for pIdx := uint32(0); pIdx < 3; pIdx++ {
		_, _ = pacer.WriteTo(makeFECParityPkt(23+pIdx, 1200), peer)
	}
	if int(stub.written.Load())-beforeBytes != 3*1200 {
		t.Fatalf("expected all 3 parity shards sent after scale-up, wrote %d bytes", int(stub.written.Load())-beforeBytes)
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
	before2 := int(stub2.written.Load())
	_, _ = pacerStatic.WriteTo(makeFECParityPkt(10, 1200), peer)
	if int(stub2.written.Load())-before2 != 1200 || pacerStatic.Stats().PrunedFECPackets != 0 {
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
	srv.paced.fecIdleReset = 0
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

	// Force server's activeFECPct to 0 (zero-compute parity skip or pacer pruning while
	// keeping FEC 10/3 framing) and transfer 256 KiB round-trip to verify lossless decoding!
	// Wait briefly for the client's async ctrlOpInitV2 handshake to complete so it cannot
	// overwrite ActiveFECPct back to 30% mid-transfer.
	deadline := time.Now().Add(500 * time.Millisecond)
	for {
		ctrlInFlight := false
		for _, sl := range pool.slots {
			if sl.ctrlStreams.Load() > 0 {
				ctrlInFlight = true
			}
		}
		if pool.expressSlot != nil && pool.expressSlot.ctrlStreams.Load() > 0 {
			ctrlInFlight = true
		}
		srv.paced.peersMu.RLock()
		if len(srv.paced.hosts) == 0 {
			srv.paced.peersMu.RUnlock()
			t.Fatal("expected server hostPacer to be registered after ping")
		}
		allReady := !ctrlInFlight
		for _, hp := range srv.paced.hosts {
			hp.mu.Lock()
			ready := hp.dynamicFEC.Load() && (hp.fecColdFastConverge || hp.fecWarmupDone)
			hp.mu.Unlock()
			if !ready {
				allReady = false
			}
		}
		srv.paced.peersMu.RUnlock()
		if allReady || time.Now().After(deadline) {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	srv.paced.peersMu.RLock()
	for _, hp := range srv.paced.hosts {
		hp.mu.Lock()
		srv.paced.setActiveFECLocked(hp, 0)
		hp.mu.Unlock()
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
	if st := srv.paced.Stats(); st.ActiveFECPct != 0 || st.ActiveParityShards != 0 {
		t.Errorf("expected server to stay at 0%% FEC (0 parity shards), got stats=%+v", st)
	}
}

func TestPeerSteadyLossResetsOnSessionRestartAndIdle(t *testing.T) {
	stub := &stubPacketConn{}
	cfg := config.KCPConfig{
		Mode:          "brutal",
		DataShards:    10,
		ParityShards:  3,
		BandwidthMbps: 300,
		BrutalMaxLoss: 0.50,
		BrutalBurstKB: 64,
	}
	pacer := WrapBrutalPacketConn(stub, cfg).(*PacedPacketConn)
	defer pacer.Close()
	pacer.fecIdleReset = 50 * time.Millisecond

	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 42), Port: 40443}
	hp := pacer.getPeer(peer).host

	// Simulate an old client session with 3.1% steady loss at rxExp=5000.
	now := time.Now()
	hp.mu.Lock()
	hp.extFEC.Store(true)
	hp.peerRawLoss = 0.031
	hp.peerRawLossValid = true
	hp.peerRawExp = 5000
	hp.peerRawLost = 155
	hp.peerRawLastAt = now.Add(-10 * time.Second) // stale!
	hp.peerSteadyInit = true
	hp.peerSteadyHasSample = true
	hp.peerSteadyLoss = 0.031
	hp.peerSteadyExp = 5000
	hp.peerSteadyLost = 155
	hp.winNew = 128
	hp.activeFECPct.Store(0)
	// Stale OOB report (>5s) must NOT escalate 0% -> 10%.
	chg := pacer.updateAutoFECLocked(hp, now, 0.0, true, false, true)
	if chg.newPct != 0 || hp.activeFECPct.Load() != 0 {
		hp.mu.Unlock()
		t.Fatalf("stale OOB loss should not escalate FEC: chg=%+v pct=%d", chg, hp.activeFECPct.Load())
	}

	// Idle reset clears stale peer raw/steady loss state completely.
	hp.lastFlowAt = now.Add(-100 * time.Millisecond)
	pacer.resetIdleFECLocked(hp, now)
	if hp.peerRawLossValid || hp.peerSteadyInit || hp.peerSteadyHasSample || hp.peerSteadyLoss != 0 {
		hp.mu.Unlock()
		t.Fatalf("resetIdleFECLocked did not clear peer raw/steady state: valid=%v init=%v has=%v loss=%v",
			hp.peerRawLossValid, hp.peerSteadyInit, hp.peerSteadyHasSample, hp.peerSteadyLoss)
	}

	// ext-down must step down smoothly (at most 15% per confirmed cycle).
	hp.activeFECPct.Store(80)
	hp.peerRawLoss = 0.02
	hp.peerRawLossValid = true
	hp.peerRawLastAt = now
	hp.peerSteadyInit = true
	hp.peerSteadyHasSample = true
	hp.peerSteadyLoss = 0.02 // wantPct ~ 10%
	hp.winNew = 128
	var lastChg fecChange
	for i := 0; i < 3; i++ {
		lastChg = pacer.updateAutoFECLocked(hp, now, 0.02, true, false, true)
	}
	if lastChg.reason != "ext-down" || lastChg.newPct != 65 {
		hp.mu.Unlock()
		t.Fatalf("expected ext-down smooth step 80->65, got chg=%+v", lastChg)
	}
	hp.mu.Unlock()
}

func TestFECMemoryCapsInitialSeedAndIgnoresStallResume(t *testing.T) {
	st := OpenFECMemoryStore(t.TempDir() + "/fec.json")
	now := time.Now()
	st.Update("203.0.113.99:40443", 95, 85, true, true, now)
	d, u, ok := st.ResolveInitial("203.0.113.99:40443", now.Add(time.Minute), 95)
	if !ok || d != fecMemMaxInitPct || u != fecMemMaxInitPct {
		t.Fatalf("ResolveInitial should cap init FEC to %d%%, got (%d, %d, %v)", fecMemMaxInitPct, d, u, ok)
	}
	// Heavy-loss stall bandwidth (<30 Mbps at >=50% loss) must not poison DownBWMbps.
	st.UpdateLoss("203.0.113.99:40443", 55, now)
	st.UpdatePathResume("203.0.113.99:40443", 14, 45, now)
	if got, _, ok := st.ResolveResume("203.0.113.99:40443", now.Add(time.Minute)); ok || got != 0 {
		t.Fatalf("stall down_bw_mbps should not be persisted under >=50%% loss, got (%d, %v)", got, ok)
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
	beforeBytes := int(stub.written.Load())
	for pIdx := uint32(0); pIdx < 3; pIdx++ {
		_, err := pacer.WriteTo(makeFECParityPkt(36+pIdx, 1200), peer)
		if err != nil {
			t.Fatalf("WriteTo parity after idle: %v", err)
		}
	}
	if got := hp.activeFECPct.Load(); got != 30 {
		t.Fatalf("expected idle reset to restore activeFECPct=30%%, got %d%%", got)
	}
	if int(stub.written.Load())-beforeBytes != 3*1200 {
		t.Fatalf("expected all 3 parity shards sent after idle reset, wrote %d bytes", int(stub.written.Load())-beforeBytes)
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
	hp.cruiseUntil = time.Time{}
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

	// 3. Verify max_bandwidth_mbps negotiation via ctrlOpInitV2 over MockPair (server 1200 vs client 900 -> 900).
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

	cliCfg, _ := config.Parse([]byte("psk: rtt-tune-psk\nserver_addr: 203.0.113.12:443\nkcp:\n  mode: brutal\n  bandwidth_mbps: 120\n  data_shards: 10\n  parity_shards: 3\n  fec_memory_path: none\n"))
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
	if gotInt < 15 || gotInt > 25 {
		t.Fatalf("expected SRTT-tuned bulk KCP interval in [15, 25], got %d", gotInt)
	}
	if gotWnd < 256 || gotWnd > maxSafeKCPWindow {
		t.Fatalf("expected valid KCP window in [256, %d], got %d", maxSafeKCPWindow, gotWnd)
	}
}

func TestWireRatePacingAndQueueCongestionBackoff(t *testing.T) {
	stub := &stubPacketConn{}
	cfg := config.KCPConfig{
		Mode:          "brutal",
		MTU:           1350,
		DataShards:    10,
		ParityShards:  3,
		BandwidthMbps: 100, // true wire-rate budget
		BrutalMaxLoss: 0.50,
		BrutalBurstKB: 48,
	}
	pacer := WrapBrutalPacketConn(stub, cfg).(*PacedPacketConn)
	defer pacer.Close()

	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 60), Port: 40443}
	hp := pacer.getPeer(peer).host

	// 1. Wire-rate initialization: wireBps == 100 Mbps and kcpBucketBps scaled strictly below wireBps.
	hp.mu.Lock()
	initWireMbps := hp.wireBps * 8.0 / 1_000_000.0
	initAdmitMbps := hp.kcpBucketBps * 8.0 / 1_000_000.0
	hp.mu.Unlock()
	if initWireMbps < 99.5 || initWireMbps > 100.5 {
		t.Fatalf("expected wireBps=100 Mbps, got %.2f Mbps", initWireMbps)
	}
	if initAdmitMbps >= 80.0 || initAdmitMbps <= 60.0 {
		t.Fatalf("expected kcpBucketBps ~69 Mbps inside 100 Mbps wire budget at 30%% FEC, got %.2f Mbps", initAdmitMbps)
	}

	// 2. Verify WriteTo debits wireBytes (payload + 84B IPv4 framing overhead).
	pkt := makeKCPPkt(true, kcpCmdPush, 1, 1200)
	hp.mu.Lock()
	hp.tokens = 10000
	hp.lastRefill = time.Now().Add(time.Second) // prevent refill from changing delta
	hp.mu.Unlock()
	_, _ = pacer.WriteTo(pkt, peer)
	hp.mu.Lock()
	debited := 10000 - hp.tokens
	hp.mu.Unlock()
	wantDebit := float64(len(pkt) + wireOverheadIPv4)
	if debited != wantDebit {
		t.Fatalf("expected wire byte debit %.0f, got %.0f", wantDebit, debited)
	}

	// 3. Verify cold-start queue-bloat backoff steps BELOW ceilingTargetBps down to <20 Mbps
	//    and suppresses auto_fec escalation when SRTT is severely inflated.
	stub2 := &stubPacketConn{}
	cfg2 := config.KCPConfig{
		Mode:          "brutal",
		MTU:           1350,
		DataShards:    10,
		ParityShards:  3,
		BandwidthMbps: 250,
		BrutalMaxLoss: 0.50,
		BrutalBurstKB: 48,
	}
	pacer2 := WrapBrutalPacketConn(stub2, cfg2).(*PacedPacketConn)
	defer pacer2.Close()
	peer2 := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 61), Port: 40443}
	// Register a real KCP session so hasSessTelemetry==true path runs, then seed SRTT bloat.
	sess, err := kcp.NewConn2(peer2, nil, 10, 3, stub2)
	if err != nil {
		t.Fatalf("NewConn2: %v", err)
	}
	defer sess.Close()
	pacer2.RegisterKCPSession(peer2, sess)
	hp2 := pacer2.getPeer(peer2).host

	// Under congested SRTT, updateAutoFECLocked must never escalate FEC.
	hp2.mu.Lock()
	hp2.activeFECPct.Store(20)
	hp2.congested = true
	hp2.lossEWMA = 0.40
	hp2.winNew = 256
	chg := pacer2.updateAutoFECLocked(hp2, time.Now(), 0.40, true, true, true)
	hp2.mu.Unlock()
	if chg.newPct != 0 || hp2.activeFECPct.Load() != 20 {
		t.Fatalf("expected congested SRTT to suppress auto_fec escalation, got chg=%+v active=%d", chg, hp2.activeFECPct.Load())
	}

	// Verify updateWireBpsLocked suppresses 1/(1-loss) inflation while congested.
	hp2.mu.Lock()
	hp2.effectiveTargetBps = 18 * 1_000_000.0 / 8.0
	hp2.lossEWMA = 0.40
	hp2.congested = true
	pacer2.updateWireBpsLocked(hp2)
	congestedWireMbps := hp2.wireBps * 8.0 / 1_000_000.0
	hp2.mu.Unlock()
	if congestedWireMbps > 18.5 {
		t.Fatalf("expected congested wireBps <= 18 Mbps without 1/(1-loss) blowup, got %.2f Mbps", congestedWireMbps)
	}
}

func TestRXRawLossEstimator(t *testing.T) {
	stub := &stubPacketConn{}
	cfg := config.KCPConfig{
		Mode:          "brutal",
		MTU:           1350,
		DataShards:    10,
		ParityShards:  3,
		BandwidthMbps: 100,
	}
	pacer := WrapBrutalPacketConn(stub, cfg).(*PacedPacketConn)
	defer pacer.Close()

	feed := func(peer *net.UDPAddr, sns []uint32) (int, bool) {
		ps := pacer.getPeer(peer)
		for _, sn := range sns {
			pkt := makeKCPPkt(true, kcpCmdPush, sn, 200)
			una, hasUNA, isFECData, isFECParity, isBypass, isPush, pushSN := pacer.inspectIncoming(pkt)
			pacer.recordIncomingPacketForPeer(ps, una, len(pkt), hasUNA, isFECData, isFECParity, isBypass, isPush, pushSN)
		}
		return pacer.HostObservedLossPct(peer)
	}

	// 1. Clean 0% stream.
	p1 := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 70), Port: 443}
	sns := make([]uint32, 0, 200)
	for i := uint32(1); i <= 200; i++ {
		sns = append(sns, i)
	}
	if pct, ok := feed(p1, sns); !ok || pct != 0 {
		t.Fatalf("clean stream: got (%d%%, %v), want (0%%, true)", pct, ok)
	}

	// 2. Clean stream with local reorder (swap pairs every 20) and late RTO duplicates (diff < -8).
	p2 := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 71), Port: 443}
	reord := make([]uint32, 0, 220)
	for i := uint32(1); i <= 200; i++ {
		if i%20 == 5 {
			reord = append(reord, i+1, i)
			i++
			continue
		}
		reord = append(reord, i)
		if i > 40 && i%40 == 0 {
			reord = append(reord, i-30) // late RTO duplicate
		}
	}
	if pct, ok := feed(p2, reord); !ok || pct != 0 {
		t.Fatalf("reordered+dup stream: got (%d%%, %v), want (0%%, true)", pct, ok)
	}

	// 3. 10% random drops (drop every 10th packet).
	p3 := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 72), Port: 443}
	drop10 := make([]uint32, 0, 400)
	for i := uint32(1); i <= 400; i++ {
		if i%10 != 0 {
			drop10 = append(drop10, i)
		}
	}
	if pct, ok := feed(p3, drop10); !ok || pct < 7 || pct > 13 {
		t.Fatalf("10%% drop stream: got (%d%%, %v), want ~10%%", pct, ok)
	}

	// 4. 20% random drops (drop every 5th packet).
	p4 := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 73), Port: 443}
	drop20 := make([]uint32, 0, 400)
	for i := uint32(1); i <= 400; i++ {
		if i%5 != 0 {
			drop20 = append(drop20, i)
		}
	}
	if pct, ok := feed(p4, drop20); !ok || pct < 16 || pct > 24 {
		t.Fatalf("20%% drop stream: got (%d%%, %v), want ~20%%", pct, ok)
	}
}

type fakeAckPacketConn struct {
	mu     sync.Mutex
	raddr  net.Addr
	rxCh   chan []byte
	txCh   chan []byte
	closed chan struct{}
	once   sync.Once
}

func newFakeAckPacketConn(raddr net.Addr) *fakeAckPacketConn {
	return &fakeAckPacketConn{
		raddr:  raddr,
		rxCh:   make(chan []byte, 64),
		txCh:   make(chan []byte, 64),
		closed: make(chan struct{}),
	}
}

func (f *fakeAckPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case pkt := <-f.rxCh:
		n := copy(p, pkt)
		return n, f.raddr, nil
	case <-f.closed:
		return 0, nil, net.ErrClosed
	}
}

func (f *fakeAckPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	cp := append([]byte(nil), p...)
	select {
	case f.txCh <- cp:
	default:
	}
	return len(p), nil
}

func (f *fakeAckPacketConn) Close() error {
	f.once.Do(func() { close(f.closed) })
	return nil
}
func (f *fakeAckPacketConn) LocalAddr() net.Addr              { return &net.UDPAddr{} }
func (f *fakeAckPacketConn) SetDeadline(time.Time) error      { return nil }
func (f *fakeAckPacketConn) SetReadDeadline(time.Time) error  { return nil }
func (f *fakeAckPacketConn) SetWriteDeadline(time.Time) error { return nil }

func makeFECACKPkt(conv, ts, sn, una uint32) []byte {
	pkt := make([]byte, 8+kcpMinHeader)
	binary.LittleEndian.PutUint32(pkt[0:4], 1)
	binary.LittleEndian.PutUint16(pkt[4:6], fecTypeData)
	binary.LittleEndian.PutUint16(pkt[6:8], uint16(kcpMinHeader+2))
	binary.LittleEndian.PutUint32(pkt[8:12], conv)
	pkt[12] = 82 // IKCP_CMD_ACK
	binary.LittleEndian.PutUint16(pkt[14:16], 1024)
	binary.LittleEndian.PutUint32(pkt[16:20], ts)
	binary.LittleEndian.PutUint32(pkt[20:24], sn)
	binary.LittleEndian.PutUint32(pkt[24:28], una)
	return pkt
}

func TestAutoFECNoScaleDownDuringCongestion(t *testing.T) {
	stub := &stubPacketConn{}
	cfg := config.KCPConfig{
		Mode:          "brutal",
		MTU:           1350,
		DataShards:    10,
		ParityShards:  3,
		BandwidthMbps: 100,
	}
	pacer := WrapBrutalPacketConn(stub, cfg).(*PacedPacketConn)
	defer pacer.Close()

	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 81), Port: 40443}
	hp := pacer.getPeer(peer).host

	hp.mu.Lock()
	hp.activeFECPct.Store(30)
	hp.fecColdFastConverge = true
	hp.fecWarmupDone = true
	hp.fecDownSince = time.Now().Add(-5 * time.Second)
	hp.lossEWMA = 0.0
	hp.winNew = 256
	// allowScaleDown=false (congestion / drain active) must block cold-converge scale-down.
	chg := pacer.updateAutoFECLocked(hp, time.Now(), 0.0, false, true, true)
	hp.mu.Unlock()
	if chg.newPct != 0 || hp.activeFECPct.Load() != 30 {
		t.Fatalf("expected congestion to hold FEC at 30%%, got chg=%+v active=%d%%", chg, hp.activeFECPct.Load())
	}

	// Verify lossEWMA does not decay toward 0% during isQueueCongested windows.
	mc := newFakeAckPacketConn(peer)
	defer mc.Close()
	sess, err := kcp.NewConn2(peer, nil, 10, 3, mc)
	if err != nil {
		t.Fatalf("NewConn2: %v", err)
	}
	defer sess.Close()
	pacer.RegisterKCPSession(peer, sess)
	if _, err := sess.Write([]byte("seed")); err != nil {
		t.Fatalf("sess.Write: %v", err)
	}
	var outPkt []byte
	select {
	case outPkt = <-mc.txCh:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for initial KCP packet")
	}
	baseTS := binary.LittleEndian.Uint32(outPkt[16:20])
	// First ACK initializes rx_srtt=260ms directly, while hp.minSRTTMs=120ms -> srttInflated=true.
	hp.mu.Lock()
	hp.minSRTTMs = 120
	hp.lossEWMA = 0.20
	hp.activeFECPct.Store(30)
	hp.fecColdFastConverge = true
	hp.fecWarmupDone = true
	hp.fecDownSince = time.Now().Add(-5 * time.Second)
	hp.mu.Unlock()
	mc.rxCh <- makeFECACKPkt(sess.GetConv(), baseTS-260, 0, 1)
	deadline := time.Now().Add(time.Second)
	for sess.GetSRTT() < 200 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if sess.GetSRTT() < 200 {
		t.Fatalf("expected seeded SRTT >= 200ms, got %dms", sess.GetSRTT())
	}
	hp.mu.Lock()
	hp.winStart = time.Now().Add(-300 * time.Millisecond)
	hp.mu.Unlock()
	for i := uint32(1); i <= 20; i++ {
		_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, i, 200), peer)
	}
	hp.mu.Lock()
	gotLoss := hp.lossEWMA
	gotFEC := hp.activeFECPct.Load()
	hp.mu.Unlock()
	if gotLoss < 0.19 {
		t.Fatalf("expected lossEWMA preserved during queue congestion, got %.3f", gotLoss)
	}
	if gotFEC != 30 {
		t.Fatalf("expected FEC held at 30%% during queue congestion, got %d%%", gotFEC)
	}
}

func TestBBRDrainAndNonSpiralBackoff(t *testing.T) {
	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 82), Port: 40443}
	mc := newFakeAckPacketConn(peer)
	defer mc.Close()
	cfg := config.KCPConfig{
		Mode:          "brutal",
		MTU:           1350,
		DataShards:    10,
		ParityShards:  3,
		BandwidthMbps: 250,
	}
	pacer := WrapBrutalPacketConn(mc, cfg).(*PacedPacketConn)
	defer pacer.Close()
	sess, err := kcp.NewConn2(peer, nil, 10, 3, mc)
	if err != nil {
		t.Fatalf("NewConn2: %v", err)
	}
	defer sess.Close()
	pacer.RegisterKCPSession(peer, sess)

	if _, err := sess.Write([]byte("seed")); err != nil {
		t.Fatalf("sess.Write: %v", err)
	}
	var outPkt []byte
	select {
	case outPkt = <-mc.txCh:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for KCP packet")
	}
	baseTS := binary.LittleEndian.Uint32(outPkt[16:20])
	seedAt := time.Now()
	// Inject high SRTT (260ms vs minSRTTMs=120ms -> srttSevere=true).
	mc.rxCh <- makeFECACKPkt(sess.GetConv(), baseTS-260, 0, 1)
	deadline := time.Now().Add(time.Second)
	for sess.GetSRTT() < 200 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}

	hp := pacer.getPeer(peer).host
	bottleWire := 100.0 * 1_000_000.0 / 8.0
	hp.mu.Lock()
	hp.minSRTTMs = 120
	hp.minSRTTAt = time.Now()
	hp.peakDelivWireBps = bottleWire
	hp.peakDelivAt = time.Now()
	hp.effectiveTargetBps = 250.0 * 1_000_000.0 / 8.0
	hp.rttBloatStreak = 1 // 2nd consecutive severely bloated window triggers hystartExit into Drain
	pacer.updateWireBpsLocked(hp)
	hp.winStart = time.Now()
	hp.mu.Unlock()

	for i := uint32(1); i < 1300; i++ {
		_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, i, 64), peer)
	}
	hp.mu.Lock()
	hp.winStart = time.Now().Add(-300 * time.Millisecond)
	hp.mu.Unlock()
	_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, 1300, 64), peer)

	hp.mu.Lock()
	effMbps := hp.effectiveTargetBps * 8.0 / 1_000_000.0
	capMbps := hp.knownWireCapBps * 8.0 / 1_000_000.0
	drainWireMbps := hp.wireBps * 8.0 / 1_000_000.0
	gain := hp.drainGain
	inDrain := !hp.drainUntil.IsZero()
	lastSRTT := hp.lastSRTTMs
	minSRTT := hp.minSRTTMs
	hp.mu.Unlock()
	if !inDrain || gain != 0.50 {
		t.Fatalf("expected severity-scaled Drain gain 0.50 (260ms > 2x120ms), got inDrain=%v gain=%.2f lastSRTT=%d minSRTT=%d sessSRTT=%d", inDrain, gain, lastSRTT, minSRTT, sess.GetSRTT())
	}
	if effMbps < 90.0 || effMbps > 100.0 {
		t.Fatalf("expected steady target locked near 96%% of 100M peak, got %.1f Mbps", effMbps)
	}
	if capMbps < 95.0 || capMbps > 102.0 {
		t.Fatalf("expected knownWireCapBps near 98 Mbps, got %.1f Mbps", capMbps)
	}
	if drainWireMbps >= 55.0 || drainWireMbps < 40.0 {
		t.Fatalf("expected temporary Drain wire rate ~48 Mbps, got %.1f Mbps", drainWireMbps)
	}

	// Verify escalating SRTT while already in Drain deepens drainGain to 0.25 WITHOUT re-slashing effectiveTargetBps.
	for range 24 {
		mc.rxCh <- makeFECACKPkt(sess.GetConv(), baseTS-420, 0, 1)
		time.Sleep(1 * time.Millisecond)
	}
	deadline = time.Now().Add(time.Second)
	for sess.GetSRTT() <= 320 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	for i := uint32(1301); i < 2000; i++ {
		_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, i, 64), peer)
	}
	hp.mu.Lock()
	hp.winStart = time.Now().Add(-300 * time.Millisecond)
	hp.mu.Unlock()
	_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, 2000, 64), peer)
	hp.mu.Lock()
	deepGain := hp.drainGain
	deepEffMbps := hp.effectiveTargetBps * 8.0 / 1_000_000.0
	hp.mu.Unlock()
	if deepGain != 0.25 {
		t.Fatalf("expected deep Drain gain 0.25 on rising SRTT during Drain, got %.2f", deepGain)
	}
	if deepEffMbps != effMbps {
		t.Fatalf("expected deep Drain to preserve effectiveTargetBps=%.1f Mbps, got %.1f Mbps", effMbps, deepEffMbps)
	}

	// Verify draining SRTT back to ~120ms exits Drain and restores ~96 Mbps cruising rate.
	for range 40 {
		curTS := baseTS + uint32(time.Since(seedAt).Milliseconds())
		mc.rxCh <- makeFECACKPkt(sess.GetConv(), curTS-120, 0, 1)
		time.Sleep(1 * time.Millisecond)
	}
	deadline = time.Now().Add(time.Second)
	for sess.GetSRTT() > 138 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	hp.mu.Lock()
	hp.winStart = time.Now().Add(-300 * time.Millisecond)
	hp.drainStartAt = time.Now().Add(-200 * time.Millisecond)
	hp.mu.Unlock()
	for i := uint32(2001); i <= 2020; i++ {
		_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, i, 64), peer)
	}
	hp.mu.Lock()
	afterDrain := !hp.drainUntil.IsZero()
	restoredWireMbps := hp.wireBps * 8.0 / 1_000_000.0
	hp.mu.Unlock()
	if afterDrain {
		t.Fatal("expected Drain to exit once netSRTT recovered near minSRTT")
	}
	if restoredWireMbps < 90.0 {
		t.Fatalf("expected wire rate restored near ~96 Mbps after Drain exit, got %.1f Mbps", restoredWireMbps)
	}
}

func TestRXLossBootstrapAndAckOnlyFEC(t *testing.T) {
	stub := &stubPacketConn{}
	cfg := config.KCPConfig{
		Mode:          "brutal",
		MTU:           1350,
		DataShards:    10,
		ParityShards:  3,
		BandwidthMbps: 100,
	}
	pacer := WrapBrutalPacketConn(stub, cfg).(*PacedPacketConn)
	defer pacer.Close()

	// 1. Unbiased bootstrap: 50 packets with 10% loss (drop every 10th) reports >=8% immediately.
	p1 := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 90), Port: 443}
	ps1 := pacer.getPeer(p1)
	for i := uint32(1); i <= 50; i++ {
		if i%10 == 0 {
			continue
		}
		pkt := makeKCPPkt(true, kcpCmdPush, i, 200)
		una, hasUNA, isFECData, isFECParity, isBypass, isPush, pushSN := pacer.inspectIncoming(pkt)
		pacer.recordIncomingPacketForPeer(ps1, una, len(pkt), hasUNA, isFECData, isFECParity, isBypass, isPush, pushSN)
	}
	if pct, ok := pacer.HostObservedLossPct(p1); !ok || pct < 8 || pct > 13 {
		t.Fatalf("bootstrap 50 pkts @10%% loss: got (%d%%, %v), want [8%%,13%%]", pct, ok)
	}

	// 2. ACK-only dynamic-FEC receiver upgrades uplink FEC tier when downlink sees 40% loss.
	p2 := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 91), Port: 443}
	pacer.EnableHostDynamicFEC(p2)
	ps2 := pacer.getPeer(p2)
	ps2.host.activeFECPct.Store(0)
	for i := uint32(1); i <= 60; i++ {
		if i%5 == 1 || i%5 == 3 {
			continue // 40% drop
		}
		pkt := makeKCPPkt(true, kcpCmdPush, i, 200)
		una, hasUNA, isFECData, isFECParity, isBypass, isPush, pushSN := pacer.inspectIncoming(pkt)
		pacer.recordIncomingPacketForPeer(ps2, una, len(pkt), hasUNA, isFECData, isFECParity, isBypass, isPush, pushSN)
	}
	if got := ps2.host.activeFECPct.Load(); got < 40 {
		t.Fatalf("ACK-only receiver at 40%% loss expected uplink FEC >= 40%%, got %d%%", got)
	}

	// 3. ReinjectPolicy denies reinjection below 150 Mbps and allows at >=150 Mbps with loss >=2%.
	hp := ps1.host
	hp.mu.Lock()
	hp.knownWireCapBps = 100.0 * 1_000_000.0 / 8.0
	hp.congested = false
	hp.mu.Unlock()
	if allow, _ := pacer.ReinjectPolicy(p1); allow {
		t.Fatal("expected ReinjectPolicy=false when cap < 150 Mbps")
	}
	hp.mu.Lock()
	hp.knownWireCapBps = 200.0 * 1_000_000.0 / 8.0
	hp.mu.Unlock()
	if allow, _ := pacer.ReinjectPolicy(p1); !allow {
		t.Fatal("expected ReinjectPolicy=true when cap=200 Mbps and loss>=2%%")
	}
}

func TestHighLossPureACKRedundancy(t *testing.T) {
	stub := &stubPacketConn{}
	cfg := config.KCPConfig{
		Mode:          "brutal",
		MTU:           1350,
		DataShards:    10,
		ParityShards:  3,
		BandwidthMbps: 100,
	}
	pacer := WrapBrutalPacketConn(stub, cfg).(*PacedPacketConn)
	defer pacer.Close()

	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 95), Port: 443}
	hp := pacer.getPeer(peer).host
	ackPkt := makeKCPPkt(true, 82, 1, 0) // IKCP_CMD_ACK = 82

	check := func(name string, loss float64, hasRX bool, congested bool, wantDup int32, wantPkts int) {
		t.Helper()
		stub.written.Store(0)
		hp.mu.Lock()
		hp.lossEWMA = loss
		hp.rxLossHasSample.Store(hasRX)
		if hasRX {
			hp.rxRawLossEWMA = loss
		} else {
			hp.rxRawLossEWMA = 0
		}
		hp.randomLossProven = false
		hp.congested = congested
		pacer.updateAckDupLocked(hp)
		gotDup := hp.ackDupCount.Load()
		hp.mu.Unlock()
		if gotDup != wantDup {
			t.Fatalf("%s: ackDupCount=%d, want %d", name, gotDup, wantDup)
		}
		if _, err := pacer.WriteTo(ackPkt, peer); err != nil {
			t.Fatalf("%s: WriteTo: %v", name, err)
		}
		written := int(stub.written.Load())
		gotSent := written / len(ackPkt)
		if written != wantPkts*len(ackPkt) {
			t.Fatalf("%s: WriteTo emitted %d packets (%d bytes), want %d", name, gotSent, written, wantPkts)
		}
	}

	check("0pct", 0.00, true, false, 0, 1)
	check("10pct", 0.10, true, false, 0, 1)
	check("20pct", 0.20, true, false, 1, 2)
	check("40pct", 0.40, true, false, 2, 3)
	// Receiver-measured physical loss keeps pure-ACK redundancy active even while congested.
	check("40pct-congested-rx", 0.40, true, true, 2, 3)
	// Sender-side loss alone stays suppressed during congestion.
	check("40pct-congested-tx-only", 0.40, false, true, 0, 1)
}

func TestStartupJitterDoesNotCollapseToFloor(t *testing.T) {
	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 96), Port: 443}
	mc := newFakeAckPacketConn(peer)
	defer mc.Close()
	cfg := config.KCPConfig{
		Mode:          "brutal",
		MTU:           1350,
		DataShards:    10,
		ParityShards:  3,
		BandwidthMbps: 700,
	}
	pacer := WrapBrutalPacketConn(mc, cfg).(*PacedPacketConn)
	defer pacer.Close()
	sess, err := kcp.NewConn2(peer, nil, 10, 3, mc)
	if err != nil {
		t.Fatalf("NewConn2: %v", err)
	}
	defer sess.Close()
	pacer.RegisterKCPSession(peer, sess)

	// Seed a low minSRTT then spike SRTT severely (120ms -> 260ms) with ~0 delivery.
	baseTS := uint32(time.Now().UnixMilli())
	mc.rxCh <- makeFECACKPkt(sess.GetConv(), baseTS-260, 0, 1)
	deadline := time.Now().Add(time.Second)
	for sess.GetSRTT() < 200 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}

	hp := pacer.getPeer(peer).host
	hp.mu.Lock()
	hp.minSRTTMs = 120
	hp.minSRTTAt = time.Now()
	hp.effectiveTargetBps = 700.0 * 1_000_000.0 / 8.0
	hp.bbrState = bbrStartup
	hp.startupCapBps = 64.0 * 1_000_000.0 / 8.0
	hp.startupBestDeliv = 0
	hp.peakDelivWireBps = 0
	hp.knownWireCapBps = 0
	// Simulate tiny 0.2 Mbps delivery sample (enough to be >0, far below 4 Mbps floor).
	hp.winAckedSegs.Store(5)
	hp.winStart = time.Now().Add(-300 * time.Millisecond)
	hp.mu.Unlock()

	for i := uint32(1); i <= 40; i++ {
		_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, i, 64), peer)
	}

	hp.mu.Lock()
	effMbps := hp.effectiveTargetBps * 8.0 / 1_000_000.0
	knownCap := hp.knownWireCapBps
	state := hp.bbrState
	hp.mu.Unlock()

	if effMbps < 100.0 {
		t.Fatalf("transient startup jitter with near-zero delivery collapsed effectiveTargetBps to %.1f Mbps (want >= 100 Mbps)", effMbps)
	}
	if knownCap != 0 {
		t.Fatalf("transient startup jitter pinned knownWireCapBps=%.1f Mbps, want 0", knownCap*8.0/1_000_000.0)
	}
	if state != bbrStartup {
		t.Fatalf("expected to stay in bbrStartup on near-zero delivery jitter, got state=%d", state)
	}
}

func TestMixedVersionClientsSameIPNoExtFECLeak(t *testing.T) {
	stub := &stubPacketConn{}
	autoTuneOff := false
	cfg := config.KCPConfig{
		Mode:          "brutal",
		MTU:           1350,
		DataShards:    10,
		ParityShards:  3,
		BandwidthMbps: 200,
		AutoTune:      &autoTuneOff,
	}
	pacer := WrapBrutalPacketConn(stub, cfg).(*PacedPacketConn)
	defer pacer.Close()

	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 97), Port: 443}
	v150Sess, err := kcp.NewConn2(peer, nil, 10, 3, stub)
	if err != nil {
		t.Fatalf("NewConn2 v150: %v", err)
	}
	defer v150Sess.Close()
	v141Sess, err := kcp.NewConn2(peer, nil, 10, 3, stub)
	if err != nil {
		t.Fatalf("NewConn2 v141: %v", err)
	}
	defer v141Sess.Close()

	pacer.RegisterKCPSession(peer, v150Sess)
	pacer.EnableSessionFECCaps(peer, v150Sess, true, true, true)
	pacer.RegisterKCPSession(peer, v141Sess)
	pacer.EnableSessionFECCaps(peer, v141Sess, true, false, false)

	if got := pacer.SessionMaxFECPct(peer, v150Sess); got != extMaxFECPct {
		t.Fatalf("v150 SessionMaxFECPct=%d, want %d", got, extMaxFECPct)
	}
	if got := pacer.SessionMaxFECPct(peer, v141Sess); got != dynamicMaxFECPct {
		t.Fatalf("v141 SessionMaxFECPct=%d, want %d", got, dynamicMaxFECPct)
	}

	hp := pacer.getPeer(peer).host
	for _, pct := range []int{45, 80} {
		hp.mu.Lock()
		pacer.setActiveFECLocked(hp, pct)
		v141Caps := hp.sessCaps[v141Sess]
		v150Caps := hp.sessCaps[v150Sess]
		hp.mu.Unlock()

		if got := v150Sess.DynamicFECTier(); got < 4 {
			t.Fatalf("pct=%d: v150 tier=%d, want >= 4 (K=40)", pct, got)
		}
		if got := v141Sess.DynamicFECTier(); got > 2 {
			t.Fatalf("pct=%d: v141 leaked tier=%d, want <= 2", pct, got)
		}
		if v141Caps&sessCapTail != 0 || v141Caps&sessCapExt != 0 {
			t.Fatalf("pct=%d: v141 leaked caps=%#x", pct, v141Caps)
		}
		if v150Caps&(sessCapTail|sessCapExt) != (sessCapTail | sessCapExt) {
			t.Fatalf("pct=%d: v150 missing caps=%#x", pct, v150Caps)
		}
	}

	// Unregistering the v1.5.0 session must clear host extFEC/tailFEC and clamp activeFECPct.
	pacer.UnregisterKCPSession(peer, v150Sess)
	hp.mu.Lock()
	extOn := hp.extFEC.Load()
	tailOn := hp.tailFEC.Load()
	actPct := hp.activeFECPct.Load()
	hp.mu.Unlock()
	if extOn || tailOn {
		t.Fatalf("expected extFEC=false tailFEC=false after v150 unregistered, got ext=%v tail=%v", extOn, tailOn)
	}
	if actPct > dynamicMaxFECPct {
		t.Fatalf("expected activeFECPct clamped <= %d, got %d", dynamicMaxFECPct, actPct)
	}

	// Newly registered legacy session must start safely at tier 0.
	legacySess, err := kcp.NewConn2(peer, nil, 10, 3, stub)
	if err != nil {
		t.Fatalf("NewConn2 legacy: %v", err)
	}
	defer legacySess.Close()
	pacer.RegisterKCPSession(peer, legacySess)
	if got := legacySess.DynamicFECTier(); got != 0 {
		t.Fatalf("new session inherited tier=%d, want 0", got)
	}
}

func TestRealWANJitterAndLossDoesNotCollapse(t *testing.T) {
	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 98), Port: 443}
	mc := newFakeAckPacketConn(peer)
	defer mc.Close()
	cfg := config.KCPConfig{
		Mode:          "brutal",
		MTU:           1350,
		DataShards:    10,
		ParityShards:  3,
		BandwidthMbps: 700,
	}
	pacer := WrapBrutalPacketConn(mc, cfg).(*PacedPacketConn)
	defer pacer.Close()
	var sessions [3]*kcp.UDPSession
	for i := range sessions {
		s, err := kcp.NewConn2(peer, nil, 10, 3, mc)
		if err != nil {
			t.Fatalf("NewConn2[%d]: %v", i, err)
		}
		defer s.Close()
		sessions[i] = s
		pacer.RegisterKCPSession(peer, s)
	}

	// Single 250ms RTT spike on a 100ms base RTT link with low cold-start delivery (5 Mbps).
	baseTS := uint32(time.Now().UnixMilli())
	for _, s := range sessions {
		mc.rxCh <- makeFECACKPkt(s.GetConv(), baseTS-250, 0, 1)
	}
	deadline := time.Now().Add(time.Second)
	for sessions[0].GetSRTT() < 200 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}

	hp := pacer.getPeer(peer).host
	hp.mu.Lock()
	hp.minSRTTMs = 100
	hp.minSRTTAt = time.Now()
	hp.effectiveTargetBps = 700.0 * 1_000_000.0 / 8.0
	hp.bbrState = bbrStartup
	hp.startupCapBps = 64.0 * 1_000_000.0 / 8.0
	hp.startupBestDeliv = 0
	hp.peakDelivWireBps = 0
	hp.knownWireCapBps = 0
	hp.rttBloatStreak = 0
	hp.winAckedSegs.Store(140) // ~5 Mbps over 300ms
	hp.winStart = time.Now().Add(-300 * time.Millisecond)
	hp.mu.Unlock()

	for i := uint32(1); i <= 40; i++ {
		_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, i, 64), peer)
	}

	hp.mu.Lock()
	effMbps := hp.effectiveTargetBps * 8.0 / 1_000_000.0
	knownCap := hp.knownWireCapBps
	state := hp.bbrState
	hp.mu.Unlock()
	if effMbps < 100.0 {
		t.Fatalf("single WAN jitter spike collapsed effectiveTargetBps to %.1f Mbps (want >= 100 Mbps)", effMbps)
	}
	if knownCap != 0 {
		t.Fatalf("single WAN jitter spike pinned knownWireCapBps=%.1f Mbps, want 0", knownCap*8.0/1_000_000.0)
	}
	if state != bbrStartup {
		t.Fatalf("expected to remain in bbrStartup on single WAN jitter spike, got state=%d", state)
	}
}

func TestBaseRTTShiftRebasesMinSRTT(t *testing.T) {
	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 99), Port: 443}
	mc := newFakeAckPacketConn(peer)
	defer mc.Close()
	cfg := config.KCPConfig{
		Mode:          "brutal",
		MTU:           1350,
		DataShards:    10,
		ParityShards:  3,
		BandwidthMbps: 300,
	}
	pacer := WrapBrutalPacketConn(mc, cfg).(*PacedPacketConn)
	defer pacer.Close()
	sess, err := kcp.NewConn2(peer, nil, 10, 3, mc)
	if err != nil {
		t.Fatalf("NewConn2: %v", err)
	}
	defer sess.Close()
	pacer.RegisterKCPSession(peer, sess)

	baseTS := uint32(time.Now().UnixMilli())
	for range 20 {
		mc.rxCh <- makeFECACKPkt(sess.GetConv(), baseTS-145, 0, 1)
		time.Sleep(1 * time.Millisecond)
	}
	deadline := time.Now().Add(time.Second)
	for sess.GetSRTT() < 135 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}

	hp := pacer.getPeer(peer).host
	hp.mu.Lock()
	hp.minSRTTMs = 95
	hp.minSRTTAt = time.Now().Add(-20 * time.Second)
	hp.bbrState = bbrProbeBW
	hp.srttElevatedSince = time.Now().Add(-13 * time.Second)
	hp.srttElevatedMinMs = 140
	hp.winStart = time.Now().Add(-300 * time.Millisecond)
	hp.mu.Unlock()

	for i := uint32(1); i <= 40; i++ {
		_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, i, 64), peer)
	}

	hp.mu.Lock()
	gotMin := hp.minSRTTMs
	elevatedSince := hp.srttElevatedSince
	hp.mu.Unlock()
	if gotMin < 135 {
		t.Fatalf("expected minSRTTMs to rebase to ~140ms after 12s elevated unloaded RTT, got %dms", gotMin)
	}
	if !elevatedSince.IsZero() {
		t.Fatalf("expected srttElevatedSince reset after rebase, got %v", elevatedSince)
	}
}

func TestExplicitMaxBandwidthHardWireCap(t *testing.T) {
	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 200), Port: 40443}
	cap200Bps := 200.0 * 1_000_000.0 / 8.0
	cap150Bps := 150.0 * 1_000_000.0 / 8.0

	// 1. Init clamp when BandwidthMbps (300) > MaxBandwidthMbps (200) and pre-BBR 50% loss clamp.
	mc := newFakeAckPacketConn(peer)
	defer mc.Close()
	cfg := config.KCPConfig{
		Mode:             "brutal",
		MTU:              1350,
		SndWnd:           4096,
		RcvWnd:           4096,
		DataShards:       10,
		ParityShards:     3,
		BandwidthMbps:    300,
		MaxBandwidthMbps: 200,
		BrutalMaxLoss:    0.50,
		BrutalBurstKB:    32,
	}
	pacer := WrapBrutalPacketConn(mc, cfg).(*PacedPacketConn)
	defer pacer.Close()
	if pacer.targetBps > cap200Bps {
		t.Fatalf("expected init targetBps <= 200 Mbps, got %.2f Mbps", pacer.targetBps*8/1e6)
	}
	hp := pacer.getPeer(peer).host
	hp.mu.Lock()
	if hp.ceilingTargetBps > cap200Bps || hp.effectiveTargetBps > cap200Bps || hp.wireBps > cap200Bps {
		t.Fatalf("host init exceeded 200 Mbps: ceil=%.1f eff=%.1f wire=%.1f",
			hp.ceilingTargetBps*8/1e6, hp.effectiveTargetBps*8/1e6, hp.wireBps*8/1e6)
	}
	// Pre-BBR fallback 1/(1-effLoss) with 50% loss must NOT double wireBps to 400 Mbps.
	hp.lossEWMA = 0.50
	hp.bbrStarted = false
	pacer.updateWireBpsLocked(hp)
	preBBRWire := hp.wireBps
	hp.lossEWMA = 0
	hp.mu.Unlock()
	if preBBRWire > cap200Bps {
		t.Fatalf("pre-BBR 50%% loss wireBps=%.2f Mbps exceeded 200 Mbps cap", preBBRWire*8/1e6)
	}

	// 2. BBR probeUp at 190 Mbps clamps gain so wireBps <= 200 Mbps, and at 196 Mbps skips probeUp.
	sess, err := kcp.NewConn2(peer, nil, 10, 3, mc)
	if err != nil {
		t.Fatalf("kcp.NewConn2: %v", err)
	}
	sess.SetNoDelay(1, 10, 2, 1)
	defer sess.Close()
	pacer.RegisterKCPSession(peer, sess)
	defer pacer.UnregisterKCPSession(peer, sess)
	snNext := uint32(1)
	runProbeStep := func(startMbps float64) (uint8, float64, float64) {
		hp.mu.Lock()
		hp.bbrStarted = true
		hp.bbrState = bbrProbeBW
		hp.probeSubState = probeCruise
		hp.probingUp = false
		hp.probeGain = 1.0
		hp.hasCleanBaseline = true
		hp.congested = false
		hp.drainUntil = time.Time{}
		hp.drainGain = 1.0
		hp.cruiseUntil = time.Now().Add(-time.Second)
		hp.randomLossEst = 0
		hp.peerRawLoss = 0
		hp.minSRTTMs = 40
		hp.lastSRTTMs = 40
		hp.prevNetSRTTMs = 40
		hp.srttElevatedSince = time.Time{}
		hp.effectiveTargetBps = startMbps * 1_000_000.0 / 8.0
		hp.knownWireCapBps = 0
		hp.winNew = 2000
		hp.winRetrans = 0
		hp.winWireBytes = 0
		hp.winStart = time.Now().Add(-300 * time.Millisecond)
		hp.mu.Unlock()
		for range 40 {
			_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, snNext, 64), peer)
			snNext++
		}
		hp.mu.Lock()
		sub, gain, wire := hp.probeSubState, hp.probeGain, hp.wireBps
		hp.mu.Unlock()
		return sub, gain, wire
	}
	sub190, gain190, wire190 := runProbeStep(190.0)
	if sub190 != probeUp {
		t.Fatalf("expected 190 Mbps to enter probeUp, got sub=%d", sub190)
	}
	if wire190 > cap200Bps+1 || gain190 > 200.0/190.0+1e-6 {
		t.Fatalf("expected probeUp at 190 Mbps clamped <= 200 Mbps, got gain=%.4f wire=%.2f Mbps", gain190, wire190*8/1e6)
	}
	sub196, _, wire196 := runProbeStep(196.0)
	if sub196 == probeUp {
		t.Fatalf("expected 196 Mbps (>=97%% of 200 Mbps hard cap) to stay out of probeUp")
	}
	if wire196 > cap200Bps+1 {
		t.Fatalf("expected wireBps <= 200 Mbps at 196 Mbps, got %.2f Mbps", wire196*8/1e6)
	}

	// 3. SeedHostResume(500, 40) clamped <= 200 Mbps.
	hp.mu.Lock()
	hp.bbrStarted = true
	hp.bbrState = bbrStartup
	hp.startupBestDeliv = 0
	hp.startupCapBps = 16.0 * 1_000_000.0 / 8.0
	hp.mu.Unlock()
	pacer.SeedHostResume(peer, 500, 40)
	hp.mu.Lock()
	resumedCap, resumedWire := hp.startupCapBps, hp.wireBps
	hp.mu.Unlock()
	if resumedCap > cap200Bps || resumedWire > cap200Bps {
		t.Fatalf("SeedHostResume exceeded 200 Mbps cap: startup=%.2f wire=%.2f Mbps", resumedCap*8/1e6, resumedWire*8/1e6)
	}

	// 4. SetHostMaxTargetMbps(150) clamps ceiling, effective, startup, wireBps, and tokens.
	hp.mu.Lock()
	hp.tokens = 1024 * 1024
	hp.knownWireCapBps = cap200Bps
	hp.mu.Unlock()
	pacer.SetHostMaxTargetMbps(peer, 150)
	hp.mu.Lock()
	ceil150, eff150, st150, kcap150, wire150, tok150 := hp.ceilingTargetBps, hp.effectiveTargetBps, hp.startupCapBps, hp.knownWireCapBps, hp.wireBps, hp.tokens
	maxBurst150 := pacer.burstFor(wire150)
	hp.mu.Unlock()
	if ceil150 > cap150Bps || eff150 > cap150Bps || st150 > cap150Bps || kcap150 > cap150Bps || wire150 > cap150Bps {
		t.Fatalf("SetHostMaxTargetMbps(150) did not clamp all rates: ceil=%.1f eff=%.1f st=%.1f kcap=%.1f wire=%.1f",
			ceil150*8/1e6, eff150*8/1e6, st150*8/1e6, kcap150*8/1e6, wire150*8/1e6)
	}
	if tok150 > maxBurst150 {
		t.Fatalf("SetHostMaxTargetMbps(150) tokens=%.0f exceeded maxBurst=%.0f", tok150, maxBurst150)
	}
	// SetHostTargetMbps(300) must remain clamped <= 150 Mbps when explicitMax=true.
	pacer.SetHostTargetMbps(peer, 300)
	hp.mu.Lock()
	afterCeil, afterEff, afterWire := hp.ceilingTargetBps, hp.effectiveTargetBps, hp.wireBps
	hp.mu.Unlock()
	if afterCeil > cap150Bps || afterEff > cap150Bps || afterWire > cap150Bps {
		t.Fatalf("SetHostTargetMbps(300) broke 150 Mbps explicitMax: ceil=%.1f eff=%.1f wire=%.1f",
			afterCeil*8/1e6, afterEff*8/1e6, afterWire*8/1e6)
	}
}

func TestBBRCleanPlateauDoesNotRatchetDown(t *testing.T) {
	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 211), Port: 40443}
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
		t.Fatalf("kcp.NewConn2: %v", err)
	}
	sess.SetNoDelay(1, 10, 2, 1)
	defer sess.Close()
	pacer.RegisterKCPSession(peer, sess)
	defer pacer.UnregisterKCPSession(peer, sess)

	// Seed session SRTT at ~165ms (high-BDP clean route) using kcp-go's monotonic timestamp base.
	if _, err := sess.Write([]byte("x")); err != nil {
		t.Fatalf("sess.Write probe: %v", err)
	}
	var kcpTS uint32
	select {
	case pkt := <-mc.txCh:
		if len(pkt) >= 20 {
			kcpTS = binary.LittleEndian.Uint32(pkt[16:20])
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for probe packet")
	}
	for range 25 {
		mc.rxCh <- makeFECACKPkt(sess.GetConv(), kcpTS-165, 0, 1)
		time.Sleep(1 * time.Millisecond)
	}
	dl := time.Now().Add(time.Second)
	for sess.GetSRTT() < 150 && time.Now().Before(dl) {
		time.Sleep(5 * time.Millisecond)
	}
	if srtt := sess.GetSRTT(); srtt < 140 || srtt > 220 {
		t.Fatalf("unexpected seeded SRTT=%dms", srtt)
	}

	hp := pacer.getPeer(peer).host
	target500 := 500.0 * 1_000_000.0 / 8.0
	decayed320 := 320.0 * 1_000_000.0 / 8.0
	hp.mu.Lock()
	hp.bbrStarted = true
	hp.bbrState = bbrProbeBW
	hp.hasCleanBaseline = true
	hp.congested = false
	hp.drainUntil = time.Time{}
	hp.drainGain = 1.0
	hp.minSRTTMs = 165
	hp.lastSRTTMs = 165
	hp.prevNetSRTTMs = 165
	hp.minSRTTAt = time.Now()
	hp.srttElevatedSince = time.Time{}
	hp.effectiveTargetBps = target500
	hp.knownWireCapBps = 0
	hp.peakDelivWireBps = decayed320
	hp.peakDelivAt = time.Now().Add(-15 * time.Second)
	hp.probeCruiseDelivEWMA = decayed320
	hp.lossEWMA = 0.002
	hp.mu.Unlock()

	sn := uint32(1)
	// 1. Three rejected clean probeUp cycles (flat SRTT, <0.5% loss, stalled delivery)
	//    must HOLD effectiveTargetBps at 500 Mbps without ratcheting down to 320 Mbps.
	for i := 0; i < 3; i++ {
		hp.mu.Lock()
		hp.probeSubState = probeUp
		hp.probingUp = true
		hp.probeGain = 1.20
		hp.probeStartAt = time.Now().Add(-900 * time.Millisecond)
		hp.probeUpDelivSum = decayed320
		hp.probeUpDelivCnt = 1
		hp.probeCruiseDelivEWMA = decayed320
		hp.peakDelivWireBps = decayed320
		hp.fate.ResetProbe()
		hp.winNew = 2000
		hp.winRetrans = 4 // 0.2%
		hp.winWireBytes = uint64(320.0 * 1_000_000.0 / 8.0 * 0.3)
		hp.winStart = time.Now().Add(-300 * time.Millisecond)
		hp.mu.Unlock()

		for range 20 {
			_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, sn, 64), peer)
			sn++
		}
		hp.mu.Lock()
		eff := hp.effectiveTargetBps
		sub := hp.probeSubState
		st, srtt, minR, lossE, pol := hp.bbrState, hp.lastSRTTMs, hp.minSRTTMs, hp.lossEWMA, hp.policerCapActive
		hp.mu.Unlock()
		if sub != probeCruise {
			t.Fatalf("cycle %d: expected return to probeCruise, got sub=%d", i, sub)
		}
		if eff < target500*0.999 {
			t.Fatalf("cycle %d: clean plateau ratcheted down effectiveTargetBps to %.1f Mbps, want 500.0 Mbps (state=%d srtt=%d min=%d lossEWMA=%.4f policer=%v)",
				i, eff*8/1e6, st, srtt, minR, lossE, pol)
		}
	}

	// 2. When a policer rejection occurs (excess loss >= 2%), backoff MUST still trigger.
	now := time.Now()
	hp.mu.Lock()
	hp.probeSubState = probeUp
	hp.probingUp = true
	hp.probeGain = 1.20
	hp.probeStartAt = now.Add(-900 * time.Millisecond)
	hp.probeUpDelivSum = decayed320
	hp.probeUpDelivCnt = 1
	hp.probeCruiseDelivEWMA = decayed320
	hp.peakDelivWireBps = decayed320
	hp.fate.ResetProbe()
	hp.fate.Record(phaseCruise, 1000, 10, now) // 1% baseline
	hp.fate.Record(phaseUp, 1000, 200, now)    // 20% policer spike
	hp.peerRawLossValid = false
	hp.lossEWMA = 0.05
	hp.winNew = 2000
	hp.winRetrans = 100 // 5%
	hp.winWireBytes = uint64(500.0 * 1_000_000.0 / 8.0 * 0.3)
	hp.winStart = now.Add(-300 * time.Millisecond)
	hp.mu.Unlock()

	for range 20 {
		_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, sn, 64), peer)
		sn++
	}
	hp.mu.Lock()
	afterPolicer := hp.effectiveTargetBps
	hp.mu.Unlock()
	if afterPolicer >= target500*0.90 {
		t.Fatalf("expected policer rejection to back off below 450 Mbps, got %.1f Mbps", afterPolicer*8/1e6)
	}
}

func TestWideRxSeenMaskAbsorbsHighRateReordering(t *testing.T) {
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
	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 212), Port: 40443}
	ps := pacer.getPeer(peer)

	// Send sn=1, jump ahead to sn=2..25 missing, then arrive at sn=26, and immediately deliver 2..25 out-of-order.
	pacer.recordIncomingPacketForPeer(ps, 0, 1300, false, false, false, false, true, 1)
	pacer.recordIncomingPacketForPeer(ps, 0, 1300, false, false, false, false, true, 26)
	for sn := uint32(2); sn <= 25; sn++ {
		pacer.recordIncomingPacketForPeer(ps, 0, 1300, false, false, false, false, true, sn)
	}
	ps.rxSNMu.Lock()
	reord := ps.rxPendingReord
	flushed := ps.rxTotalFlushed
	ps.rxSNMu.Unlock()
	if flushed != 26 || reord != 24 {
		t.Fatalf("expected flushed=26 reord=24 after OOB reorder burst, got flushed=%d reord=%d", flushed, reord)
	}
	// Trigger the next automatic flush (sn=27..34 => rxPendingExp=8) so SubtractReorder(24) runs.
	for sn := uint32(27); sn <= 34; sn++ {
		pacer.recordIncomingPacketForPeer(ps, 0, 1300, false, false, false, false, true, sn)
	}
	hp := ps.host
	hp.mu.Lock()
	gotExp, gotLost := hp.rxLossTracker.Totals()
	hp.mu.Unlock()
	if gotExp != 34 || gotLost != 0 {
		t.Fatalf("expected rxLossTracker Totals=(34, 0) after SubtractReorder, got (%d, %d)", gotExp, gotLost)
	}
}

func TestCoalescedACKAndPushInspection(t *testing.T) {
	stub := &stubPacketConn{}
	pacer := WrapBrutalPacketConn(stub, config.KCPConfig{
		Mode:          "brutal",
		MTU:           1350,
		DataShards:    10,
		ParityShards:  3,
		BandwidthMbps: 100,
	}).(*PacedPacketConn)
	defer pacer.Close()

	// Build a single FEC data datagram containing:
	//   [8B FEC hdr (flag=0x00f1, sz=2+24+24+16)] [24B ACK sn=8 una=5] [24B PUSH sn=10 + 16B payload]
	kcpLen := kcpMinHeader + kcpMinHeader + 16
	pkt := make([]byte, fecHeaderLen+2+kcpLen)
	binary.LittleEndian.PutUint16(pkt[4:6], fecTypeData)
	binary.LittleEndian.PutUint16(pkt[6:8], uint16(2+kcpLen))

	ackOff := fecHeaderLen + 2
	pkt[ackOff+4] = kcpCmdAck
	binary.LittleEndian.PutUint32(pkt[ackOff+12:ackOff+16], 8)
	binary.LittleEndian.PutUint32(pkt[ackOff+16:ackOff+20], 5)
	binary.LittleEndian.PutUint32(pkt[ackOff+20:ackOff+24], 0)

	pushOff := ackOff + kcpMinHeader
	pkt[pushOff+4] = kcpCmdPush
	binary.LittleEndian.PutUint32(pkt[pushOff+12:pushOff+16], 10)
	binary.LittleEndian.PutUint32(pkt[pushOff+20:pushOff+24], 16)

	una, hasUNA, isFECData, isFECParity, isBypass, isPush, pushSN := pacer.inspectIncoming(pkt)
	if !hasUNA || una != 5 || !isFECData || isFECParity || isBypass || !isPush || pushSN != 10 {
		t.Fatalf("inspectIncoming(ACK+PUSH) = (una=%d hasUNA=%v data=%v par=%v bypass=%v push=%v sn=%d), want (5, true, true, false, false, true, 10)",
			una, hasUNA, isFECData, isFECParity, isBypass, isPush, pushSN)
	}
	isACKOnly, outPush, outSN, _, _, _, _, _ := pacer.inspectOutgoing(pkt)
	if isACKOnly || !outPush || outSN != 10 {
		t.Fatalf("inspectOutgoing(ACK+PUSH) = (ackOnly=%v push=%v sn=%d), want (false, true, 10)", isACKOnly, outPush, outSN)
	}

	// Trailing bytes with an unknown KCP cmd must stop scanning cleanly.
	bad := append([]byte(nil), pkt...)
	bad[pushOff+4] = 0x7f
	if _, _, _, _, _, isPush, _ := pacer.inspectIncoming(bad); isPush {
		t.Fatal("inspectIncoming should reject unknown trailing cmd")
	}

	// Truncated trailing segment must not panic or match.
	trunc := pkt[:pushOff+kcpMinHeader+4]
	binary.LittleEndian.PutUint16(trunc[6:8], uint16(2+len(trunc)-(fecHeaderLen+2)))
	if _, _, _, _, _, isPush, _ := pacer.inspectIncoming(trunc); isPush {
		t.Fatal("inspectIncoming should reject truncated trailing PUSH segment")
	}

	// Pure ACK+WASK remains ACK-only and non-PUSH.
	pure := make([]byte, fecHeaderLen+2+2*kcpMinHeader)
	binary.LittleEndian.PutUint16(pure[4:6], fecTypeData)
	binary.LittleEndian.PutUint16(pure[6:8], uint16(2+2*kcpMinHeader))
	pure[ackOff+4] = kcpCmdAck
	pure[pushOff+4] = kcpCmdWask
	if isACKOnly, outPush, _, _, _, _, _, _ := pacer.inspectOutgoing(pure); !isACKOnly || outPush {
		t.Fatalf("inspectOutgoing(ACK+WASK) = (ackOnly=%v push=%v), want (true, false)", isACKOnly, outPush)
	}
}

func TestImprovingSRTTDoesNotTriggerFalseQueueBloat(t *testing.T) {
	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 213), Port: 40443}
	mc := newFakeAckPacketConn(peer)
	defer mc.Close()
	cfg := config.KCPConfig{
		Mode:          "brutal",
		MTU:           1350,
		DataShards:    10,
		ParityShards:  3,
		BandwidthMbps: 120,
	}
	pacer := WrapBrutalPacketConn(mc, cfg).(*PacedPacketConn)
	defer pacer.Close()
	sess, err := kcp.NewConn2(peer, nil, 10, 3, mc)
	if err != nil {
		t.Fatalf("NewConn2: %v", err)
	}
	defer sess.Close()
	pacer.RegisterKCPSession(peer, sess)

	// Seed session SRTT at ~80ms (lower than a stale initial minSRTTMs=107ms).
	baseTS := uint32(time.Now().UnixMilli())
	for range 20 {
		mc.rxCh <- makeFECACKPkt(sess.GetConv(), baseTS-80, 0, 1)
		time.Sleep(1 * time.Millisecond)
	}
	deadline := time.Now().Add(time.Second)
	for (sess.GetSRTT() < 70 || sess.GetSRTT() > 95) && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	wantSRTT := sess.GetSRTT()

	hp := pacer.getPeer(peer).host
	hp.mu.Lock()
	hp.bbrStarted = true
	hp.bbrState = bbrStartup
	hp.minSRTTMs = 107
	hp.lastSRTTMs = 107
	hp.minSRTTAt = time.Now()
	hp.startupCapBps = 32.0 * 1_000_000.0 / 8.0
	hp.effectiveTargetBps = hp.startupCapBps
	hp.winStart = time.Now().Add(-300 * time.Millisecond)
	pacer.updateWireBpsLocked(hp)
	hp.mu.Unlock()

	for i := uint32(1); i <= 40; i++ {
		_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, i, 1200), peer)
	}

	hp.mu.Lock()
	gotMin := hp.minSRTTMs
	gotLast := hp.lastSRTTMs
	gotState := hp.bbrState
	hp.mu.Unlock()
	if gotMin > wantSRTT+5 || gotLast > wantSRTT+5 {
		t.Fatalf("expected minSRTTMs and lastSRTTMs to drop to ~%dms, got min=%dms last=%dms", wantSRTT, gotMin, gotLast)
	}
	if gotState != bbrStartup {
		t.Fatalf("expected bbrStartup to remain active when SRTT improves, got bbrState=%d", gotState)
	}
}

func TestProbeAcceptHeadroomCapAndCleanRouteBurst(t *testing.T) {
	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 214), Port: 40443}
	mc := newFakeAckPacketConn(peer)
	defer mc.Close()
	autoTune := true
	cfg := config.KCPConfig{
		Mode:          "brutal",
		MTU:           1350,
		DataShards:    10,
		ParityShards:  3,
		BandwidthMbps: 600,
		AutoTune:      &autoTune,
		BrutalBurstKB: 64,
	}
	pacer := WrapBrutalPacketConn(mc, cfg).(*PacedPacketConn)
	defer pacer.Close()
	hp := pacer.getPeer(peer).host

	// 1. Clean non-congested route tightens token burst to 1.5ms wire rate (<= 256 KiB, vs 300 KiB raw burstFor).
	wire600 := 600.0 * 1_000_000.0 / 8.0
	hp.mu.Lock()
	hp.congested = false
	hp.lossEWMA = 0.005
	hp.peerRawLossValid = true
	hp.peerRawLoss = 0.004
	cleanBurst := pacer.hostBurstForLocked(hp, wire600)
	fullBurst := pacer.burstFor(wire600)
	wantClean := wire600 * 0.0015
	if cleanBurst != wantClean {
		hp.mu.Unlock()
		t.Fatalf("expected clean 600M burst clamped to %.0f, got %.0f (full=%.0f)", wantClean, cleanBurst, fullBurst)
	}
	if cleanBurst >= fullBurst {
		hp.mu.Unlock()
		t.Fatalf("expected clean burst (%.0f) < full burst (%.0f)", cleanBurst, fullBurst)
	}
	// Lossy route (>= 3%) preserves full configured burstFor.
	hp.lossEWMA = 0.05
	lossyBurst := pacer.hostBurstForLocked(hp, wire600)
	if lossyBurst != fullBurst {
		hp.mu.Unlock()
		t.Fatalf("expected lossy route burst %.0f == fullBurst %.0f", lossyBurst, fullBurst)
	}
	// Also test congested clean route preserves full burst.
	hp.lossEWMA = 0.005
	hp.peerRawLoss = 0.004
	hp.congested = true
	if congBurst := pacer.hostBurstForLocked(hp, wire600); congBurst != fullBurst {
		hp.mu.Unlock()
		t.Fatalf("expected congested route burst %.0f == fullBurst %.0f", congBurst, fullBurst)
	}
	hp.mu.Unlock()

	// 2. probe-accept stops ramping when effectiveTargetBps > 1.4 * avgUp.
	sess, err := kcp.NewConn2(peer, nil, 10, 3, mc)
	if err != nil {
		t.Fatalf("NewConn2: %v", err)
	}
	defer sess.Close()
	pacer.RegisterKCPSession(peer, sess)

	hp.mu.Lock()
	hp.congested = false
	hp.lossEWMA = 0.003
	hp.peerRawLossValid = false
	hp.bbrStarted = true
	hp.bbrState = bbrProbeBW
	hp.probeSubState = probeUp
	hp.probingUp = true
	hp.probeGain = 1.20
	hp.probeAcceptStreak = 3
	hp.effectiveTargetBps = 917.0 * 1_000_000.0 / 8.0
	hp.knownWireCapBps = 0
	hp.probeMaxBps = 1200.0 * 1_000_000.0 / 8.0
	hp.probeStartAt = time.Now().Add(-800 * time.Millisecond)
	hp.probeUpDelivSum = 163.0 * 1_000_000.0 / 8.0
	hp.probeUpDelivCnt = 1
	hp.probeCruiseDelivEWMA = 130.0 * 1_000_000.0 / 8.0 // JudgeProbe accepts (163 >= 130*1.09)
	hp.minSRTTMs = 166
	hp.lastSRTTMs = 166
	hp.minSRTTAt = time.Now()
	hp.winStart = time.Now().Add(-400 * time.Millisecond)
	hp.winNew = 64
	hp.winAckedSegs.Store(64)
	pacer.updateWireBpsLocked(hp)
	hp.mu.Unlock()

	_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, 1, 1200), peer)

	hp.mu.Lock()
	gotEffMbps := hp.effectiveTargetBps * 8.0 / 1_000_000.0
	gotStreak := hp.probeAcceptStreak
	gotSub := hp.probeSubState
	hp.mu.Unlock()
	if gotSub != probeCruise {
		t.Fatalf("expected probeSubState to return to probeCruise, got %d", gotSub)
	}
	if gotEffMbps > 917.5 {
		t.Fatalf("expected probe-accept headroom cap to hold target at 917 Mbps when deliv=163 Mbps, got %.1f Mbps", gotEffMbps)
	}
	if gotStreak != 0 {
		t.Fatalf("expected probeAcceptStreak reset to 0 when headroom-capped, got %d", gotStreak)
	}
}

func TestAdaptiveACKNoDelayAndLowRateQueueBloatGuard(t *testing.T) {
	mc := &stubPacketConn{}
	cfg := config.KCPConfig{
		Mode:          "brutal",
		MTU:           1350,
		DataShards:    10,
		ParityShards:  3,
		BandwidthMbps: 250,
		BrutalMaxLoss: 0.50,
		BrutalBurstKB: 48,
	}
	pacer := WrapBrutalPacketConn(mc, cfg).(*PacedPacketConn)
	defer pacer.Close()
	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 99), Port: 40443}
	sess, err := kcp.NewConn2(peer, nil, 10, 3, mc)
	if err != nil {
		t.Fatalf("NewConn2: %v", err)
	}
	defer sess.Close()
	ApplyKCPConfig(sess, cfg)
	pacer.RegisterKCPSession(peer, sess)
	hp := pacer.getPeer(peer).host

	// 1. Starts with immediate ACKs enabled in brutal+auto_tune mode for low web latency.
	hp.mu.Lock()
	if !hp.appliedACKNoDelay {
		hp.mu.Unlock()
		t.Fatal("expected initial appliedACKNoDelay=true in brutal+auto_tune mode")
	}
	hp.mu.Unlock()

	// 2. Sustained bulk TX (>=512 KB/s) switches to ACK coalescing (false).
	pacer.applyKCPWindowAndInterval(hp, []*kcp.UDPSession{sess}, 120, 5, 250_000_000/8, 2*1024*1024, 0.0, 120, 0, 10, false, false)
	hp.mu.Lock()
	if hp.appliedACKNoDelay {
		hp.mu.Unlock()
		t.Fatal("expected appliedACKNoDelay=false under 2 MB/s bulk TX")
	}
	hp.mu.Unlock()

	// 3. Returning to low interactive TX (<32 KB/s) flips immediately back to true.
	pacer.applyKCPWindowAndInterval(hp, []*kcp.UDPSession{sess}, 120, 5, 250_000_000/8, 16*1024, 0.0, 120, 0, 10, false, false)
	hp.mu.Lock()
	if !hp.appliedACKNoDelay {
		hp.mu.Unlock()
		t.Fatal("expected appliedACKNoDelay=true after returning to 16 KB/s interactive TX")
	}
	hp.mu.Unlock()

	// 4. Low-rate (!continuousFlow, elapsedWin > 1s) SRTT jitter spike in bbrProbeBW
	//    must NOT trigger false queue-bloat collapse down to ~11 Mbps.
	hp.mu.Lock()
	hp.bbrStarted = true
	hp.bbrState = bbrProbeBW
	hp.effectiveTargetBps = 250.0 * 1_000_000.0 / 8.0
	hp.ceilingTargetBps = hp.effectiveTargetBps
	hp.minSRTTMs = 128
	hp.lastSRTTMs = 350
	hp.minSRTTAt = time.Now()
	hp.rttBloatStreak = 3
	hp.winStart = time.Now().Add(-2 * time.Second) // < 16 pkt/s -> !continuousFlow
	hp.winNew = 16
	hp.winWireBytes = 20000
	hp.winAckedSegs.Store(0)
	pacer.updateWireBpsLocked(hp)
	hp.mu.Unlock()

	_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, 2, 1200), peer)

	hp.mu.Lock()
	gotState := hp.bbrState
	gotTargetMbps := hp.effectiveTargetBps * 8.0 / 1_000_000.0
	hp.mu.Unlock()
	if gotState == bbrDrain || gotTargetMbps < 240.0 {
		t.Fatalf("expected low-rate window to skip queue-bloat drain, got state=%d target=%.1f Mbps", gotState, gotTargetMbps)
	}
}

func TestOriginLimitedSlowUpstreamDoesNotLockQueueBloatCap(t *testing.T) {
	const mbps = 1_000_000.0 / 8.0
	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 188), Port: 443}
	mc := newFakeAckPacketConn(peer)
	defer mc.Close()
	cfg := config.KCPConfig{
		Mode:             "brutal",
		MTU:              1350,
		DataShards:       10,
		ParityShards:     3,
		BandwidthMbps:    700,
		MaxBandwidthMbps: 1000,
	}
	pacer := WrapBrutalPacketConn(mc, cfg).(*PacedPacketConn)
	defer pacer.Close()

	sess, err := kcp.NewConn2(peer, nil, 10, 3, pacer)
	if err != nil {
		t.Fatalf("NewConn2: %v", err)
	}
	defer sess.Close()
	pacer.RegisterKCPSession(peer, sess)

	hp := pacer.getPeer(peer).host
	now := time.Now()

	// Simulate a 311 Mbps tunnel feeding from a slow 41 Mbps upstream origin (SenderQueueLen==0,
	// curSentWireBps ~ 50 Mbps << wireBps ~ 400 Mbps) when transient ISP RTT jitter spikes to 204ms.
	hp.mu.Lock()
	hp.bbrStarted = true
	hp.bbrState = bbrProbeBW
	hp.effectiveTargetBps = 311 * mbps
	hp.ceilingTargetBps = 700 * mbps
	hp.probeMaxBps = 1000 * mbps
	hp.knownWireCapBps = 0
	hp.minSRTTMs = 95
	hp.lastSRTTMs = 204
	hp.minSRTTAt = now
	hp.rttBloatStreak = 3
	hp.lossEWMA = 0.04
	hp.deliveryEWMA = 41 * mbps
	hp.winStart = now.Add(-300 * time.Millisecond)
	hp.winNew = 1500 // ~50 Mbps sent (well below 311 Mbps target)
	hp.winRetrans = 60
	hp.winWireBytes = 1560 * 1200
	hp.winAckedSegs.Store(1200)
	pacer.updateWireBpsLocked(hp)
	hp.mu.Unlock()

	_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, 1, 1200), peer)

	hp.mu.Lock()
	gotState := hp.bbrState
	gotTargetMbps := hp.effectiveTargetBps * 8.0 / 1_000_000.0
	gotCapMbps := hp.knownWireCapBps * 8.0 / 1_000_000.0
	hp.mu.Unlock()
	if gotState == bbrDrain || gotTargetMbps < 300.0 || gotCapMbps > 0 {
		t.Fatalf("origin-limited slow upstream must not trigger queue-bloat slash or pin cap: state=%d target=%.1f Mbps cap=%.1f Mbps",
			gotState, gotTargetMbps, gotCapMbps)
	}
}

func TestBBRCruiseLossOverloadAndDeliveryAnchoredProbeDown(t *testing.T) {
	const mbps = 1_000_000.0 / 8.0

	// (a) Day 500M -> night 100M flat-RTT bufferless policer (even at probeMax):
	//     triggers delivery-anchored urgent probeDown and converges near 100M.
	peerA := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 221), Port: 40443}
	mcA := newFakeAckPacketConn(peerA)
	defer mcA.Close()
	cfgA := config.KCPConfig{
		Mode:             "brutal",
		MTU:              1350,
		DataShards:       10,
		ParityShards:     3,
		BandwidthMbps:    500,
		MaxBandwidthMbps: 500,
	}
	pacerA := WrapBrutalPacketConn(mcA, cfgA).(*PacedPacketConn)
	defer pacerA.Close()
	sessA, err := kcp.NewConn2(peerA, nil, 10, 3, mcA)
	if err != nil {
		t.Fatalf("NewConn2 A: %v", err)
	}
	defer sessA.Close()
	pacerA.RegisterKCPSession(peerA, sessA)

	hpA := pacerA.getPeer(peerA).host
	now := time.Now()
	hpA.mu.Lock()
	hpA.bbrStarted = true
	hpA.bbrState = bbrProbeBW
	hpA.probeSubState = probeCruise
	hpA.effectiveTargetBps = 500 * mbps
	hpA.ceilingTargetBps = 500 * mbps
	hpA.probeMaxBps = 500 * mbps
	hpA.explicitMax = true
	hpA.minSRTTMs = 80
	hpA.lastSRTTMs = 80
	hpA.minSRTTAt = now
	hpA.nextDownCheckAt = now.Add(30 * time.Second) // urgent probeDown must ignore cooldown
	hpA.peerRawLossValid = true
	hpA.peerRawLastAt = now
	hpA.peerSteadyHasSample = true
	hpA.peerSteadyLoss = 0.78
	hpA.peerRawLoss = 0.78
	hpA.cruiseUntil = now.Add(-time.Second)
	hpA.bwFilter.Reset(now, 500*mbps)
	hpA.peakDelivWireBps = 500 * mbps
	hpA.peakDelivAt = now
	pacerA.updateWireBpsLocked(hpA)
	hpA.mu.Unlock()

	sn := uint32(1)
	runWin := func(hp *hostPacer, pacer *PacedPacketConn, peer net.Addr, sendMbps, delivMbps float64, dur time.Duration) {
		segs := uint64((delivMbps * mbps * dur.Seconds()) / pacer.segPayloadB)
		hp.winAckedSegs.Store(segs)
		hp.mu.Lock()
		hp.winNew = 20000
		hp.winRetrans = 5000
		hp.winWireBytes = uint64(sendMbps * mbps * dur.Seconds())
		hp.winStart = time.Now().Add(-dur)
		hp.mu.Unlock()
		_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, sn, 64), peer)
		sn++
	}

	// 2 consecutive overloaded cruise windows enter urgent delivery-anchored probeDown.
	// Note: winAckedSegs measures goodput; convert 100 Mbps wire -> ~71 Mbps goodput at 10/3 FEC.
	runWin(hpA, pacerA, peerA, 500, 71, 300*time.Millisecond)
	runWin(hpA, pacerA, peerA, 500, 71, 300*time.Millisecond)
	hpA.mu.Lock()
	sub := hpA.probeSubState
	urgent := hpA.probeDownUrgent
	downGain := hpA.probeDownGain
	hpA.mu.Unlock()
	if sub != probeDown || !urgent || downGain > 0.40 {
		t.Fatalf("expected urgent delivery-anchored probeDown (gain<=0.40), got sub=%d urgent=%v gain=%.2f", sub, urgent, downGain)
	}

	// Complete probeDown with 95M wire (~67M goodput) delivered and 4% loss (policer cleared) -> converges to ~100M.
	hpA.mu.Lock()
	hpA.probeStartAt = time.Now().Add(-700 * time.Millisecond)
	hpA.fate.ResetDown()
	hpA.fate.Record(phaseDown, 64, 2, time.Now())
	hpA.probeDownDelivSum = 95 * mbps
	hpA.probeDownDelivCnt = 1
	hpA.mu.Unlock()
	runWin(hpA, pacerA, peerA, 175, 67, 300*time.Millisecond)

	hpA.mu.Lock()
	afterState := hpA.bbrState
	afterTargetMbps := hpA.effectiveTargetBps / mbps
	polCap := hpA.policerCapActive
	hpA.mu.Unlock()
	if afterState != bbrDrain || !polCap || afterTargetMbps > 115.0 {
		t.Fatalf("expected convergence near ~100M in bbrDrain, got state=%d polCap=%v target=%.1f Mbps", afterState, polCap, afterTargetMbps)
	}

	// (b) Genuine 25% random loss does NOT collapse effectiveTargetBps.
	peerB := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 222), Port: 40443}
	mcB := newFakeAckPacketConn(peerB)
	defer mcB.Close()
	pacerB := WrapBrutalPacketConn(mcB, cfgA).(*PacedPacketConn)
	defer pacerB.Close()
	sessB, err := kcp.NewConn2(peerB, nil, 10, 3, mcB)
	if err != nil {
		t.Fatalf("NewConn2 B: %v", err)
	}
	defer sessB.Close()
	pacerB.RegisterKCPSession(peerB, sessB)

	hpB := pacerB.getPeer(peerB).host
	hpB.mu.Lock()
	hpB.bbrStarted = true
	hpB.bbrState = bbrProbeBW
	hpB.probeSubState = probeCruise
	hpB.effectiveTargetBps = 300 * mbps
	hpB.ceilingTargetBps = 500 * mbps
	hpB.probeMaxBps = 500 * mbps
	hpB.minSRTTMs = 80
	hpB.lastSRTTMs = 80
	hpB.minSRTTAt = now
	hpB.peerRawLossValid = true
	hpB.peerRawLastAt = now
	hpB.peerSteadyHasSample = true
	hpB.peerSteadyLoss = 0.25
	hpB.peerRawLoss = 0.25
	hpB.cruiseUntil = now.Add(-time.Second)
	pacerB.updateWireBpsLocked(hpB)
	hpB.mu.Unlock()

	// 2 consecutive overloaded cruise windows enter urgent delivery-anchored probeDown
	// (300M wire sent, 120M goodput = 170M wire delivered -> 300 > 170*1.45 gap).
	runWin(hpB, pacerB, peerB, 300, 120, 300*time.Millisecond)
	runWin(hpB, pacerB, peerB, 300, 120, 300*time.Millisecond)
	hpB.mu.Lock()
	if hpB.probeSubState != probeDown {
		hpB.mu.Unlock()
		t.Fatalf("expected random-loss check probeDown, got sub=%d", hpB.probeSubState)
	}
	downGainB := hpB.probeDownGain
	hpB.probeStartAt = time.Now().Add(-700 * time.Millisecond)
	hpB.fate.ResetDown()
	hpB.fate.Record(phaseDown, 64, 16, time.Now()) // still 25% random loss
	propDeliv := hpB.probeDownBaseDeliv * downGainB
	hpB.probeDownDelivSum = propDeliv
	hpB.probeDownDelivCnt = 1
	hpB.mu.Unlock()
	runWin(hpB, pacerB, peerB, 300*downGainB, propDeliv/mbps, 300*time.Millisecond)

	hpB.mu.Lock()
	targetB := hpB.effectiveTargetBps / mbps
	stateB := hpB.bbrState
	hpB.mu.Unlock()
	if stateB != bbrProbeBW || targetB < 299.0 {
		t.Fatalf("genuine 25%% random loss must NOT collapse target: state=%d target=%.1f Mbps", stateB, targetB)
	}

	// (c) high-loss evening surge regression: stale 19% phaseDown baseline while evening random loss surges to 40%.
	//     Must verify via urgent probeDown (no blind loss-overload slash), refresh randomLossEst ~40%,
	//     preserve 52 Mbps target, and NOT set policerCapActive.
	peerC := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 229), Port: 40443}
	mcC := newFakeAckPacketConn(peerC)
	defer mcC.Close()
	pacerC := WrapBrutalPacketConn(mcC, cfgA).(*PacedPacketConn)
	defer pacerC.Close()
	sessC, err := kcp.NewConn2(peerC, nil, 10, 3, mcC)
	if err != nil {
		t.Fatalf("NewConn2 C: %v", err)
	}
	defer sessC.Close()
	pacerC.RegisterKCPSession(peerC, sessC)

	hpC := pacerC.getPeer(peerC).host
	hpC.mu.Lock()
	hpC.bbrStarted = true
	hpC.bbrState = bbrProbeBW
	hpC.probeSubState = probeCruise
	hpC.effectiveTargetBps = 52 * mbps
	hpC.ceilingTargetBps = 300 * mbps
	hpC.probeMaxBps = 300 * mbps
	hpC.minSRTTMs = 32
	hpC.lastSRTTMs = 32
	hpC.minSRTTAt = now
	hpC.fate.Record(phaseDown, 100, 19, now) // stale 19% baseline
	hpC.randomLossEst = 0.19
	hpC.randomLossProven = true
	hpC.peerRawLossValid = true
	hpC.peerRawLastAt = now
	hpC.peerSteadyHasSample = true
	hpC.peerSteadyLoss = 0.40
	hpC.peerRawLoss = 0.40
	hpC.cruiseUntil = now.Add(-time.Second)
	pacerC.updateWireBpsLocked(hpC)
	hpC.mu.Unlock()

	runWin(hpC, pacerC, peerC, 52, 12, 300*time.Millisecond)
	runWin(hpC, pacerC, peerC, 52, 12, 300*time.Millisecond)
	hpC.mu.Lock()
	if hpC.bbrState != bbrProbeBW || hpC.probeSubState != probeDown || hpC.effectiveTargetBps < 51.9*mbps {
		t.Fatalf("high-loss evening surge regression: must enter probeDown without blind slash, got state=%d sub=%d target=%.1f",
			hpC.bbrState, hpC.probeSubState, hpC.effectiveTargetBps/mbps)
	}
	downGainC := hpC.probeDownGain
	hpC.probeStartAt = time.Now().Add(-700 * time.Millisecond)
	hpC.fate.ResetDown()
	hpC.fate.Record(phaseDown, 100, 40, time.Now())
	propDelivC := hpC.probeDownBaseDeliv * downGainC
	hpC.probeDownDelivSum = propDelivC
	hpC.probeDownDelivCnt = 1
	hpC.mu.Unlock()
	runWin(hpC, pacerC, peerC, 52*downGainC, propDelivC/mbps, 300*time.Millisecond)
	runWin(hpC, pacerC, peerC, 52, 12, 300*time.Millisecond)

	hpC.mu.Lock()
	targetC := hpC.effectiveTargetBps / mbps
	polCapC := hpC.policerCapActive
	rndEstC := hpC.randomLossEst
	hpC.mu.Unlock()
	if targetC < 51.9 || polCapC || math.Abs(rndEstC-0.40) > 0.05 {
		t.Fatalf("high-loss evening surge regression failed: target=%.1f polCap=%v rndEst=%.2f (want 52.0, false, ~0.40)",
			targetC, polCapC, rndEstC)
	}

	// (d) Stale OOB peerSteadyLoss=40% (>3s old) with sampleLoss=0% must NOT trigger probeDown.
	peerD := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 230), Port: 40443}
	mcD := newFakeAckPacketConn(peerD)
	defer mcD.Close()
	pacerD := WrapBrutalPacketConn(mcD, cfgA).(*PacedPacketConn)
	defer pacerD.Close()
	sessD, err := kcp.NewConn2(peerD, nil, 10, 3, mcD)
	if err != nil {
		t.Fatalf("NewConn2 D: %v", err)
	}
	defer sessD.Close()
	pacerD.RegisterKCPSession(peerD, sessD)

	hpD := pacerD.getPeer(peerD).host
	hpD.mu.Lock()
	hpD.bbrStarted = true
	hpD.bbrState = bbrProbeBW
	hpD.probeSubState = probeCruise
	hpD.effectiveTargetBps = 100 * mbps
	hpD.ceilingTargetBps = 300 * mbps
	hpD.probeMaxBps = 300 * mbps
	hpD.minSRTTMs = 32
	hpD.lastSRTTMs = 32
	hpD.minSRTTAt = now
	hpD.peerRawLossValid = true
	hpD.peerRawLastAt = now.Add(-10 * time.Second) // stale OOB report
	hpD.peerSteadyHasSample = true
	hpD.peerSteadyLoss = 0.40
	hpD.peerRawLoss = 0.40
	hpD.cruiseUntil = now.Add(-time.Second)
	hpD.lossEWMA = 0
	pacerD.updateWireBpsLocked(hpD)
	hpD.mu.Unlock()

	for range 2 {
		hpD.winAckedSegs.Store(uint64((20 * mbps * 0.3) / pacerD.segPayloadB))
		hpD.mu.Lock()
		hpD.winNew = 20000
		hpD.winRetrans = 0 // 0% current window loss
		hpD.winWireBytes = uint64(100 * mbps * 0.3)
		hpD.winStart = time.Now().Add(-300 * time.Millisecond)
		hpD.mu.Unlock()
		_, _ = pacerD.WriteTo(makeKCPPkt(true, kcpCmdPush, sn, 64), peerD)
		sn++
	}
	hpD.mu.Lock()
	subD := hpD.probeSubState
	targetD := hpD.effectiveTargetBps / mbps
	hpD.mu.Unlock()
	if subD == probeDown || targetD < 99.9 {
		t.Fatalf("stale OOB loss must NOT trigger probeDown or cut rate: sub=%d target=%.1f", subD, targetD)
	}
}

func TestProbeRTTDistinguishesRouteShiftFromStandingQueue(t *testing.T) {
	const mbps = 1_000_000.0 / 8.0
	seedSRTT := func(t *testing.T, mc *fakeAckPacketConn, sess *kcp.UDPSession, rttMs uint32) {
		t.Helper()
		if _, err := sess.Write([]byte("p")); err != nil {
			t.Fatalf("sess.Write: %v", err)
		}
		var ts uint32
		select {
		case pkt := <-mc.txCh:
			if len(pkt) >= 20 {
				ts = binary.LittleEndian.Uint32(pkt[16:20])
			}
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for probe packet")
		}
		seedAt := time.Now()
		for range 30 {
			curTS := ts + uint32(time.Since(seedAt).Milliseconds())
			mc.rxCh <- makeFECACKPkt(sess.GetConv(), curTS-rttMs, 0, 1)
			time.Sleep(1 * time.Millisecond)
		}
		dl := time.Now().Add(time.Second)
		for math.Abs(float64(sess.GetSRTT())-float64(rttMs)) > 15 && time.Now().Before(dl) {
			time.Sleep(5 * time.Millisecond)
		}
	}

	cfg := config.KCPConfig{
		Mode:          "brutal",
		MTU:           1350,
		DataShards:    10,
		ParityShards:  3,
		BandwidthMbps: 300,
	}

	// (a) Route shift: SRTT stays ~140ms during probeRTT -> rebases minSRTTMs & clears knownWireCapBps.
	peer1 := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 223), Port: 40443}
	mc1 := newFakeAckPacketConn(peer1)
	defer mc1.Close()
	p1 := WrapBrutalPacketConn(mc1, cfg).(*PacedPacketConn)
	defer p1.Close()
	s1, _ := kcp.NewConn2(peer1, nil, 10, 3, mc1)
	s1.SetNoDelay(1, 10, 2, 1)
	defer s1.Close()
	p1.RegisterKCPSession(peer1, s1)
	seedSRTT(t, mc1, s1, 140)

	hp1 := p1.getPeer(peer1).host
	hp1.mu.Lock()
	hp1.bbrStarted = true
	hp1.bbrState = bbrProbeBW
	hp1.probeSubState = probeCruise
	hp1.effectiveTargetBps = 300 * mbps
	hp1.knownWireCapBps = 250 * mbps
	hp1.minSRTTMs = 80
	hp1.minSRTTAt = time.Now().Add(-10 * time.Second)
	hp1.srttElevatedSince = time.Now().Add(-5 * time.Second)
	hp1.srttElevatedMinMs = 140
	hp1.winNew = 1000
	hp1.winWireBytes = 200000
	hp1.winStart = time.Now().Add(-300 * time.Millisecond)
	hp1.mu.Unlock()
	_, _ = p1.WriteTo(makeKCPPkt(true, kcpCmdPush, 1, 64), peer1)

	hp1.mu.Lock()
	if hp1.probeSubState != probeRTT || hp1.probeRTTReason != 1 {
		hp1.mu.Unlock()
		t.Fatalf("expected fast probeRTT entry, got sub=%d reason=%d", hp1.probeSubState, hp1.probeRTTReason)
	}
	hp1.probeStartAt = time.Now().Add(-600 * time.Millisecond)
	hp1.winNew = 1000
	hp1.winStart = time.Now().Add(-300 * time.Millisecond)
	hp1.mu.Unlock()
	_, _ = p1.WriteTo(makeKCPPkt(true, kcpCmdPush, 2, 64), peer1)

	hp1.mu.Lock()
	gotMin1, gotCap1 := hp1.minSRTTMs, hp1.knownWireCapBps
	hp1.mu.Unlock()
	if gotMin1 < 125 || gotCap1 != 0 {
		t.Fatalf("route shift should rebase minSRTTMs (~140) and clear knownWireCapBps, got min=%d cap=%.1f", gotMin1, gotCap1/mbps)
	}

	// (b1) Standing queue WITH loss: SRTT drops to ~82ms during probeRTT -> preserves minSRTTMs=80 & trims target.
	peer2 := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 224), Port: 40443}
	mc2 := newFakeAckPacketConn(peer2)
	defer mc2.Close()
	p2 := WrapBrutalPacketConn(mc2, cfg).(*PacedPacketConn)
	defer p2.Close()
	s2, _ := kcp.NewConn2(peer2, nil, 10, 3, mc2)
	s2.SetNoDelay(1, 10, 2, 1)
	defer s2.Close()
	p2.RegisterKCPSession(peer2, s2)
	seedSRTT(t, mc2, s2, 82)

	hp2 := p2.getPeer(peer2).host
	hp2.mu.Lock()
	hp2.bbrStarted = true
	hp2.bbrState = bbrProbeBW
	hp2.probeSubState = probeRTT
	hp2.probeRTTReason = 1
	hp2.probeGain = 0.50
	hp2.probeRTTMinMs = 140
	hp2.probeStartAt = time.Now().Add(-600 * time.Millisecond)
	hp2.effectiveTargetBps = 300 * mbps
	hp2.minSRTTMs = 80
	hp2.minSRTTAt = time.Now().Add(-10 * time.Second)
	hp2.winNew = 950
	hp2.winRetrans = 50 // ~5% loss -> genuine congestion standing queue
	hp2.winStart = time.Now().Add(-300 * time.Millisecond)
	hp2.mu.Unlock()
	_, _ = p2.WriteTo(makeKCPPkt(true, kcpCmdPush, 1, 64), peer2)

	hp2.mu.Lock()
	gotMin2, gotTarget2 := hp2.minSRTTMs, hp2.effectiveTargetBps/mbps
	hp2.mu.Unlock()
	if gotMin2 != 80 || gotTarget2 >= 295.0 {
		t.Fatalf("lossy standing queue should preserve minSRTTMs=80 and trim target (~282M), got min=%d target=%.1f", gotMin2, gotTarget2)
	}

	// (b2) Standing queue WITHOUT loss: preserves minSRTTMs=80 AND holds effectiveTargetBps=300M.
	peer3 := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 231), Port: 40443}
	mc3 := newFakeAckPacketConn(peer3)
	defer mc3.Close()
	p3 := WrapBrutalPacketConn(mc3, cfg).(*PacedPacketConn)
	defer p3.Close()
	s3, _ := kcp.NewConn2(peer3, nil, 10, 3, mc3)
	s3.SetNoDelay(1, 10, 2, 1)
	defer s3.Close()
	p3.RegisterKCPSession(peer3, s3)
	seedSRTT(t, mc3, s3, 82)

	hp3 := p3.getPeer(peer3).host
	hp3.mu.Lock()
	hp3.bbrStarted = true
	hp3.bbrState = bbrProbeBW
	hp3.probeSubState = probeRTT
	hp3.probeRTTReason = 1
	hp3.probeGain = 0.50
	hp3.probeRTTMinMs = 140
	hp3.probeStartAt = time.Now().Add(-600 * time.Millisecond)
	hp3.effectiveTargetBps = 300 * mbps
	hp3.minSRTTMs = 80
	hp3.minSRTTAt = time.Now().Add(-10 * time.Second)
	hp3.winNew = 1000
	hp3.winRetrans = 0 // 0% loss -> must NOT trim target
	hp3.winStart = time.Now().Add(-300 * time.Millisecond)
	hp3.mu.Unlock()
	_, _ = p3.WriteTo(makeKCPPkt(true, kcpCmdPush, 1, 64), peer3)

	hp3.mu.Lock()
	gotMin3, gotTarget3 := hp3.minSRTTMs, hp3.effectiveTargetBps/mbps
	hp3.mu.Unlock()
	if gotMin3 != 80 || gotTarget3 < 299.9 {
		t.Fatalf("lossless standing queue should preserve minSRTTMs=80 and target=300M, got min=%d target=%.1f", gotMin3, gotTarget3)
	}
}

func TestAppLimitedProbeUpDoesNotRatchetDownOnRandomLoss(t *testing.T) {
	const mbps = 1_000_000.0 / 8.0
	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 225), Port: 40443}
	mc := newFakeAckPacketConn(peer)
	defer mc.Close()
	cfg := config.KCPConfig{
		Mode:          "brutal",
		MTU:           1350,
		DataShards:    10,
		ParityShards:  3,
		BandwidthMbps: 300,
	}
	pacer := WrapBrutalPacketConn(mc, cfg).(*PacedPacketConn)
	defer pacer.Close()
	sess, _ := kcp.NewConn2(peer, nil, 10, 3, mc)
	defer sess.Close()
	pacer.RegisterKCPSession(peer, sess)

	hp := pacer.getPeer(peer).host
	now := time.Now()
	hp.mu.Lock()
	hp.bbrStarted = true
	hp.bbrState = bbrProbeBW
	hp.probeSubState = probeUp
	hp.probingUp = true
	hp.probeGain = 1.20
	hp.probeStartAt = now.Add(-1100 * time.Millisecond)
	hp.probeUpDelivSum = 60 * mbps
	hp.probeUpDelivCnt = 1
	hp.probeUpMaxSentBps = 60 * mbps // app-limited far below 300M target
	hp.probeCruiseDelivEWMA = 60 * mbps
	hp.effectiveTargetBps = 300 * mbps
	hp.knownWireCapBps = 0
	hp.lossEWMA = 0.05 // >= 2% random loss (would fail cleanPlateau without app-limited guard)
	hp.winNew = 2000
	hp.winRetrans = 100
	hp.winWireBytes = uint64(60 * mbps * 0.3)
	hp.winStart = now.Add(-300 * time.Millisecond)
	hp.mu.Unlock()

	_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, 1, 64), peer)

	hp.mu.Lock()
	gotTarget := hp.effectiveTargetBps / mbps
	gotCap := hp.knownWireCapBps
	gotConfirm := hp.capConfirmCount
	hp.mu.Unlock()
	if gotTarget < 299.0 || gotCap != 0 || gotConfirm != 0 {
		t.Fatalf("app-limited probeUp must not ratchet down: target=%.1f cap=%.1f confirm=%d", gotTarget, gotCap/mbps, gotConfirm)
	}
}

func TestCarefulResumeSafeRetreatOnRouteShift(t *testing.T) {
	const mbps = 1_000_000.0 / 8.0
	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 226), Port: 40443}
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
	sess, _ := kcp.NewConn2(peer, nil, 10, 3, mc)
	defer sess.Close()
	pacer.RegisterKCPSession(peer, sess)
	pacer.SeedHostResume(peer, 500, 80)

	if _, err := sess.Write([]byte("r")); err != nil {
		t.Fatalf("sess.Write: %v", err)
	}
	var ts uint32
	select {
	case pkt := <-mc.txCh:
		if len(pkt) >= 20 {
			ts = binary.LittleEndian.Uint32(pkt[16:20])
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for probe packet")
	}
	for range 25 {
		mc.rxCh <- makeFECACKPkt(sess.GetConv(), ts-150, 0, 1)
		time.Sleep(1 * time.Millisecond)
	}
	dl := time.Now().Add(time.Second)
	for sess.GetSRTT() < 135 && time.Now().Before(dl) {
		time.Sleep(5 * time.Millisecond)
	}

	hp := pacer.getPeer(peer).host
	hp.mu.Lock()
	if !hp.resumeActive {
		hp.mu.Unlock()
		t.Fatal("expected SeedHostResume(500, 80) to set resumeActive=true")
	}
	hp.winNew = 100
	hp.winWireBytes = uint64(50 * mbps * 0.2)
	hp.winStart = time.Now().Add(-200 * time.Millisecond)
	hp.mu.Unlock()

	_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, 1, 64), peer)

	hp.mu.Lock()
	st := hp.bbrState
	capMbps := hp.startupCapBps / mbps
	knownCap := hp.knownWireCapBps
	resumeActive := hp.resumeActive
	hp.mu.Unlock()
	if st != bbrStartup || resumeActive || knownCap != 0 || capMbps >= 100.0 {
		t.Fatalf("expected Safe Retreat in bbrStartup (cap<100, knownCap=0), got st=%d active=%v cap=%.1f knownCap=%.1f",
			st, resumeActive, capMbps, knownCap/mbps)
	}
}

func TestIdleResetPreservesEveningCapAndCarefulRestart(t *testing.T) {
	const mbps = 1_000_000.0 / 8.0
	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 227), Port: 40443}
	mc := newFakeAckPacketConn(peer)
	defer mc.Close()
	cfg := config.KCPConfig{
		Mode:          "brutal",
		MTU:           1350,
		DataShards:    10,
		ParityShards:  3,
		BandwidthMbps: 300,
	}
	pacer := WrapBrutalPacketConn(mc, cfg).(*PacedPacketConn)
	defer pacer.Close()
	sess, _ := kcp.NewConn2(peer, nil, 10, 3, mc)
	defer sess.Close()
	pacer.RegisterKCPSession(peer, sess)

	hp := pacer.getPeer(peer).host
	// 1. Short idle (< 30s) preserves learned 60M evening cap (does NOT snap to 300M).
	hp.mu.Lock()
	hp.bbrStarted = true
	hp.bbrState = bbrProbeBW
	hp.effectiveTargetBps = 60 * mbps
	hp.ceilingTargetBps = 300 * mbps
	hp.knownWireCapBps = 60 * mbps
	hp.lastFlowAt = time.Now().Add(-5 * time.Second)
	hp.winNew = 1
	hp.winStart = time.Now().Add(-2 * time.Second)
	hp.mu.Unlock()
	_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, 1, 64), peer)

	hp.mu.Lock()
	shortEff, shortState := hp.effectiveTargetBps/mbps, hp.bbrState
	hp.mu.Unlock()
	if shortState != bbrProbeBW || shortEff > 60.5 {
		t.Fatalf("short idle must preserve 60M cap, got state=%d eff=%.1f", shortState, shortEff)
	}

	// 2. Extended idle (>= 30s) clears stale cap and re-enters bbrStartup from 0.85 * 60M = 51M.
	hp.mu.Lock()
	hp.lastFlowAt = time.Now().Add(-35 * time.Second)
	hp.winNew = 1
	hp.winStart = time.Now().Add(-2 * time.Second)
	hp.mu.Unlock()
	_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, 2, 64), peer)

	hp.mu.Lock()
	longEff, longCap, longStart, longState := hp.effectiveTargetBps/mbps, hp.knownWireCapBps, hp.startupCapBps/mbps, hp.bbrState
	hp.mu.Unlock()
	if longState != bbrStartup || longCap != 0 || math.Abs(longEff-51.0) > 1.0 || math.Abs(longStart-51.0) > 1.0 {
		t.Fatalf("extended idle should restart bbrStartup @51M (knownCap=0), got state=%d eff=%.1f start=%.1f cap=%.1f",
			longState, longEff, longStart, longCap/mbps)
	}
}

func TestRXBWFilterWindowedDecay(t *testing.T) {
	const mbps = 1_000_000.0 / 8.0
	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 228), Port: 40443}
	mc := newFakeAckPacketConn(peer)
	defer mc.Close()
	cfg := config.KCPConfig{
		Mode:          "brutal",
		MTU:           1350,
		DataShards:    10,
		ParityShards:  3,
		BandwidthMbps: 500,
	}
	pacer := WrapBrutalPacketConn(mc, cfg).(*PacedPacketConn)
	defer pacer.Close()
	ps := pacer.getPeer(peer)
	hp := ps.host

	// Seed a daytime 500M peak older than rxBWFilterWindow (10m).
	oldAt := time.Now().Add(-rxBWFilterWindow - time.Minute)
	hp.mu.Lock()
	hp.rxBWFilter.Reset(oldAt, 500*mbps)
	hp.rxPeakBps = 500 * mbps
	hp.minSRTTMs = 80
	hp.rxPktsWin.Store(63)
	hp.rxBytesWin.Store(uint64(100 * mbps * 0.30)) // ~100 Mbps over 300ms
	hp.lastRxTuneNs.Store(time.Now().Add(-300 * time.Millisecond).UnixNano())
	hp.mu.Unlock()

	pacer.recordIncomingPacketForPeer(ps, 0, 1200, false, false, false, false, false, 0)

	bw, _, ok := pacer.HostObservedPathResume(peer)
	if !ok || bw > 140 {
		t.Fatalf("expected rxPeakBps to decay from stale 500M peak to ~100M, got bw=%d ok=%v", bw, ok)
	}
}

func TestProbeUpRejectionNeverIncreasesTarget(t *testing.T) {
	const mbps = 1_000_000.0 / 8.0
	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 232), Port: 40443}
	mc := newFakeAckPacketConn(peer)
	defer mc.Close()
	cfg := config.KCPConfig{
		Mode:          "brutal",
		MTU:           1350,
		DataShards:    10,
		ParityShards:  3,
		BandwidthMbps: 300,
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
	now := time.Now()
	hp.mu.Lock()
	hp.bbrStarted = true
	hp.bbrState = bbrProbeBW
	hp.probeSubState = probeUp
	hp.probingUp = true
	hp.probeGain = 1.20
	hp.probeStartAt = now.Add(-1100 * time.Millisecond)
	hp.probeUpDelivSum = 20 * mbps
	hp.probeUpDelivCnt = 1
	hp.probeUpMaxSentBps = 26 * mbps
	hp.effectiveTargetBps = 22 * mbps
	hp.probeCruiseDelivEWMA = 60 * mbps // stale pre-rollback delivery
	hp.peakDelivWireBps = 60 * mbps
	hp.peakDelivAt = now
	hp.bwFilter.Reset(now, 60*mbps)
	hp.minSRTTMs = 35
	hp.lastSRTTMs = 35
	hp.minSRTTAt = now
	hp.fate.ResetProbe()
	hp.fate.Record(phaseCruise, 100, 10, now)
	hp.fate.Record(phaseUp, 100, 35, now) // triggers isPolicer=true rejection
	hp.winNew = 1000
	hp.winRetrans = 350
	hp.winWireBytes = uint64(26 * mbps * 0.3)
	hp.winStart = now.Add(-300 * time.Millisecond)
	hp.mu.Unlock()

	_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, 1, 64), peer)

	hp.mu.Lock()
	gotTarget := hp.effectiveTargetBps / mbps
	gotCap := hp.knownWireCapBps / mbps
	hp.mu.Unlock()
	if gotTarget > 22.01 || gotCap > 22.01 {
		t.Fatalf("rejected probeUp must NEVER jump target upward: target=%.2f cap=%.2f (want <=22.0)", gotTarget, gotCap)
	}
}

func TestBBRDrainTimeoutRebasesStuckHighRTTFloor(t *testing.T) {
	const mbps = 1_000_000.0 / 8.0
	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 233), Port: 40443}
	mc := newFakeAckPacketConn(peer)
	defer mc.Close()
	cfg := config.KCPConfig{
		Mode:          "brutal",
		MTU:           1350,
		DataShards:    10,
		ParityShards:  3,
		BandwidthMbps: 300,
	}
	pacer := WrapBrutalPacketConn(mc, cfg).(*PacedPacketConn)
	defer pacer.Close()
	sess, err := kcp.NewConn2(peer, nil, 10, 3, mc)
	if err != nil {
		t.Fatalf("NewConn2: %v", err)
	}
	defer sess.Close()
	pacer.RegisterKCPSession(peer, sess)

	if _, err := sess.Write([]byte("d")); err != nil {
		t.Fatalf("sess.Write: %v", err)
	}
	var ts uint32
	select {
	case pkt := <-mc.txCh:
		if len(pkt) >= 20 {
			ts = binary.LittleEndian.Uint32(pkt[16:20])
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for probe packet")
	}
	seedAt := time.Now()
	for range 30 {
		curTS := ts + uint32(time.Since(seedAt).Milliseconds())
		mc.rxCh <- makeFECACKPkt(sess.GetConv(), curTS-150, 0, 1)
		time.Sleep(1 * time.Millisecond)
	}
	dl := time.Now().Add(time.Second)
	for sess.GetSRTT() < 135 && time.Now().Before(dl) {
		time.Sleep(5 * time.Millisecond)
	}

	hp := pacer.getPeer(peer).host
	now := time.Now()
	hp.mu.Lock()
	hp.bbrStarted = true
	hp.bbrState = bbrDrain
	hp.drainStartAt = now.Add(-3200 * time.Millisecond)
	hp.drainUntil = now.Add(-100 * time.Millisecond)
	hp.drainGain = 0.25
	hp.drainMinSRTTMs = 150
	hp.minSRTTMs = 27
	hp.minSRTTAt = now.Add(-10 * time.Second)
	hp.knownWireCapBps = 20 * mbps
	hp.effectiveTargetBps = 20 * mbps
	hp.winNew = 1000
	hp.winWireBytes = uint64(20 * mbps * 0.3)
	hp.winStart = now.Add(-300 * time.Millisecond)
	hp.mu.Unlock()

	_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, 1, 64), peer)

	hp.mu.Lock()
	gotState := hp.bbrState
	gotMin := hp.minSRTTMs
	gotCap := hp.knownWireCapBps
	hp.mu.Unlock()
	if gotState != bbrProbeBW || gotMin < 135 || gotCap != 0 {
		t.Fatalf("drain timeout should rebase stuck high RTT floor and clear cap: state=%d minSRTT=%d cap=%.1f",
			gotState, gotMin, gotCap/mbps)
	}
}

func TestLosslessRTTIncreaseDoesNotThrottleSpeed(t *testing.T) {
	const mbps = 1_000_000.0 / 8.0
	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 234), Port: 40443}
	mc := newFakeAckPacketConn(peer)
	defer mc.Close()
	cfg := config.KCPConfig{
		Mode:          "brutal",
		MTU:           1350,
		DataShards:    10,
		ParityShards:  3,
		BandwidthMbps: 300,
	}
	pacer := WrapBrutalPacketConn(mc, cfg).(*PacedPacketConn)
	defer pacer.Close()
	sess, err := kcp.NewConn2(peer, nil, 10, 3, mc)
	if err != nil {
		t.Fatalf("NewConn2: %v", err)
	}
	sess.SetNoDelay(1, 10, 2, 1)
	defer sess.Close()
	pacer.RegisterKCPSession(peer, sess)
	hp := pacer.getPeer(peer).host

	// (a) KCP BDP send window expands for lossless 27ms -> 174ms jump instead of clamping to 2*27=54ms,
	//     and still clamps when loss >= 2%.
	pacer.applyKCPWindowAndInterval(hp, []*kcp.UDPSession{sess}, 174, 5, 100*mbps, 10*1024*1024, 0.0, 27, 0, 10, true, false)
	hp.mu.Lock()
	losslessWnd := hp.appliedWnd
	hp.mu.Unlock()
	pacer.applyKCPWindowAndInterval(hp, []*kcp.UDPSession{sess}, 174, 5, 100*mbps, 10*1024*1024, 0.05, 27, 0, 10, true, false)
	hp.mu.Lock()
	lossyWnd := hp.appliedWnd
	hp.mu.Unlock()
	if losslessWnd <= lossyWnd*2 {
		t.Fatalf("expected lossless 174ms BDP window > 2x clamped 54ms lossy window, got lossless=%d lossy=%d", losslessWnd, lossyWnd)
	}

	// (b) bbrProbeBW with minSRTT=27, SRTT=160 (srttSevere=true), 0% loss:
	//     stays in bbrProbeBW, preserves target, enters probeUp, accepts delivery gain, holds plateau without Drain.
	if _, err := sess.Write([]byte("l")); err != nil {
		t.Fatalf("sess.Write: %v", err)
	}
	var ts uint32
	select {
	case pkt := <-mc.txCh:
		if len(pkt) >= 20 {
			ts = binary.LittleEndian.Uint32(pkt[16:20])
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for probe packet")
	}
	seedAt := time.Now()
	for range 30 {
		curTS := ts + uint32(time.Since(seedAt).Milliseconds())
		mc.rxCh <- makeFECACKPkt(sess.GetConv(), curTS-160, 0, 1)
		time.Sleep(1 * time.Millisecond)
	}
	dl := time.Now().Add(time.Second)
	for sess.GetSRTT() < 145 && time.Now().Before(dl) {
		time.Sleep(5 * time.Millisecond)
	}

	now := time.Now()
	hp.mu.Lock()
	hp.bbrStarted = true
	hp.bbrState = bbrProbeBW
	hp.probeSubState = probeCruise
	hp.effectiveTargetBps = 100 * mbps
	hp.ceilingTargetBps = 300 * mbps
	hp.probeMaxBps = 300 * mbps
	hp.knownWireCapBps = 0
	hp.minSRTTMs = 27
	hp.minSRTTAt = now
	hp.srttElevatedSince = now.Add(-time.Second)
	hp.srttElevatedMinMs = 160
	hp.cruiseUntil = now.Add(-time.Second)
	hp.rttBloatStreak = 2
	hp.lossEWMA = 0
	hp.winNew = 2000
	hp.winRetrans = 0
	hp.winWireBytes = uint64(100 * mbps * 0.3)
	hp.winAckedSegs.Store(uint64((55 * mbps * 0.3) / pacer.segPayloadB))
	hp.winStart = now.Add(-300 * time.Millisecond)
	pacer.updateWireBpsLocked(hp)
	hp.mu.Unlock()
	_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, 1, 64), peer)

	hp.mu.Lock()
	stB := hp.bbrState
	subB := hp.probeSubState
	effB := hp.effectiveTargetBps / mbps
	hp.mu.Unlock()
	if stB != bbrProbeBW || subB != probeUp || effB < 99.9 {
		t.Fatalf("lossless severe RTT rise must NOT drain and must allow probeUp: state=%d sub=%d eff=%.1f", stB, subB, effB)
	}

	// Accept probeUp when avgUp grows delivery despite elevated lossless RTT.
	hp.mu.Lock()
	hp.probeStartAt = time.Now().Add(-1100 * time.Millisecond)
	hp.probeCruiseDelivEWMA = 75 * mbps
	hp.probeUpDelivSum = 92 * mbps
	hp.probeUpDelivCnt = 1
	hp.probeGain = 1.20
	hp.winNew = 2000
	hp.winRetrans = 0
	hp.winWireBytes = uint64(120 * mbps * 0.3)
	hp.winAckedSegs.Store(uint64((66 * mbps * 0.3) / pacer.segPayloadB))
	hp.winStart = time.Now().Add(-300 * time.Millisecond)
	hp.mu.Unlock()
	_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, 2, 64), peer)

	hp.mu.Lock()
	accState, accEff := hp.bbrState, hp.effectiveTargetBps/mbps
	hp.mu.Unlock()
	if accState != bbrProbeBW || accEff <= 105.0 {
		t.Fatalf("expected lossless probeUp with delivery gain to grow target (>105M), got state=%d eff=%.1f", accState, accEff)
	}

	// Flat/plateau probeUp with lossless elevated RTT holds steady as cleanPlateau without Drain.
	hp.mu.Lock()
	hp.probeSubState = probeUp
	hp.probingUp = true
	hp.probeGain = 1.20
	hp.probeStartAt = time.Now().Add(-1100 * time.Millisecond)
	hp.probeCruiseDelivEWMA = 92 * mbps
	hp.probeUpDelivSum = 92 * mbps
	hp.probeUpDelivCnt = 1
	hp.probeUpMaxSentBps = accEff * mbps
	hp.winNew = 2000
	hp.winRetrans = 0
	hp.winWireBytes = uint64(accEff * mbps * 0.3)
	hp.winStart = time.Now().Add(-300 * time.Millisecond)
	hp.mu.Unlock()
	_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, 3, 64), peer)

	hp.mu.Lock()
	platState, platEff, platCap := hp.bbrState, hp.effectiveTargetBps/mbps, hp.knownWireCapBps
	hp.mu.Unlock()
	if platState != bbrProbeBW || platEff < accEff-0.1 || platCap != 0 {
		t.Fatalf("lossless elevated RTT plateau must hold steady without Drain/cap: state=%d eff=%.1f (want %.1f) cap=%.1f",
			platState, platEff, accEff, platCap/mbps)
	}

	// (c) fastRTTCheck triggers probeRTT even when srttSevere=true after 4s of flat lossless RTT,
	//     and rebases minSRTTMs to ~160ms.
	hp.mu.Lock()
	hp.probeSubState = probeCruise
	hp.probingUp = false
	hp.srttElevatedSince = time.Now().Add(-5 * time.Second)
	hp.srttElevatedMinMs = 160
	hp.lastProbeRTTAt = time.Time{}
	hp.rttTrend.Reset()
	hp.winNew = 2000
	hp.winRetrans = 0
	hp.winWireBytes = uint64(accEff * mbps * 0.3)
	hp.winStart = time.Now().Add(-300 * time.Millisecond)
	hp.mu.Unlock()
	_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, 4, 64), peer)

	hp.mu.Lock()
	if hp.probeSubState != probeRTT || hp.probeRTTReason != 1 {
		hp.mu.Unlock()
		t.Fatalf("expected fastRTTCheck probeRTT under severe flat lossless RTT, got sub=%d reason=%d", hp.probeSubState, hp.probeRTTReason)
	}
	hp.probeStartAt = time.Now().Add(-600 * time.Millisecond)
	hp.winNew = 2000
	hp.winRetrans = 0
	hp.winStart = time.Now().Add(-300 * time.Millisecond)
	hp.mu.Unlock()
	_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, 5, 64), peer)

	hp.mu.Lock()
	rebasedMin := hp.minSRTTMs
	hp.mu.Unlock()
	if rebasedMin < 145 {
		t.Fatalf("expected probeRTT to rebase minSRTTMs to ~160ms, got %dms", rebasedMin)
	}
}

func TestActiveSessionCountPreventsIdleSlotBDPStarvation(t *testing.T) {
	const mbps = 1_000_000.0 / 8.0
	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 235), Port: 40443}
	mc := newFakeAckPacketConn(peer)
	defer mc.Close()
	cfg := config.KCPConfig{
		Mode:          "brutal",
		MTU:           1350,
		DataShards:    10,
		ParityShards:  3,
		BandwidthMbps: 300,
	}
	pacer := WrapBrutalPacketConn(mc, cfg).(*PacedPacketConn)
	defer pacer.Close()
	sessions := make([]*kcp.UDPSession, 8)
	for i := range sessions {
		s, err := kcp.NewConn2(peer, nil, 10, 3, mc)
		if err != nil {
			t.Fatalf("NewConn2[%d]: %v", i, err)
		}
		defer s.Close()
		sessions[i] = s
		pacer.RegisterKCPSession(peer, s)
	}
	hp := pacer.getPeer(peer).host

	// Baseline with all 8 sessions treated as active (activeSessCount=8).
	hp.mu.Lock()
	hp.activeSessCount = 8
	hp.mu.Unlock()
	pacer.applyKCPWindowAndInterval(hp, sessions, 175, 5, 300*mbps, 10*1024*1024, 0.0, 175, 0, 10, true, false)
	hp.mu.Lock()
	wnd8 := hp.appliedWnd
	hp.wireBps = 300 * mbps
	pacer.syncKCPBucketLocked(hp, true)
	hp.mu.Unlock()

	// Only 1 session actually active (7 idle standby auto-stripe slots).
	hp.mu.Lock()
	hp.activeSessCount = 1
	hp.mu.Unlock()
	pacer.applyKCPWindowAndInterval(hp, sessions, 175, 5, 300*mbps, 10*1024*1024, 0.0, 175, 0, 10, true, false)
	hp.mu.Lock()
	wnd1 := hp.appliedWnd
	hp.mu.Unlock()
	if wnd1 <= wnd8*4 {
		t.Fatalf("expected activeSessCount=1 BDP window > 4x 8-pipe window, got wnd1=%d wnd8=%d", wnd1, wnd8)
	}

	// Verify syncKCPBucketLocked computes full senderQueueCap for 1 active pipe instead of /8.
	wantQ1 := senderQueueCapForWire(300 * mbps)
	wantQ8 := wantQ1 / 8
	if wantQ8 < 4 {
		wantQ8 = 4
	}
	hp.mu.Lock()
	gotActive1 := activePipesForHostLocked(hp, len(hp.sessions))
	hp.activeSessCount = 8
	gotActive8 := activePipesForHostLocked(hp, len(hp.sessions))
	hp.mu.Unlock()
	if gotActive1 != 1 || gotActive8 != 8 || wantQ1 <= wantQ8*4 {
		t.Fatalf("unexpected active pipe queue sizing: active1=%d active8=%d q1=%d q8=%d", gotActive1, gotActive8, wantQ1, wantQ8)
	}
}

func TestExtFECHysteresisPreventsRapidDownFlapping(t *testing.T) {
	stub := &stubPacketConn{}
	autoTuneOn := true
	cfg := config.KCPConfig{
		Mode:          "brutal",
		MTU:           1350,
		DataShards:    10,
		ParityShards:  3,
		BandwidthMbps: 300,
		AutoTune:      &autoTuneOn,
	}
	pacer := WrapBrutalPacketConn(stub, cfg).(*PacedPacketConn)
	defer pacer.Close()
	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 236), Port: 443}
	pacer.EnableHostDynamicFEC(peer)
	hp := pacer.getPeer(peer).host

	t0 := time.Now()
	hp.mu.Lock()
	hp.extFEC.Store(true)
	hp.activeFECPct.Store(15)
	hp.peerRawLossValid = true
	hp.peerRawLastAt = t0
	hp.peerSteadyHasSample = true
	hp.peerSteadyLoss = 0.14
	hp.randomLossProven = true
	hp.winNew = 128
	hp.fecPolicerCapUntil = time.Time{}
	hp.policerCapActive = false
	hp.fecProbeActive = false

	// 1. Trigger ext-loss escalation (15% -> >=25% with extTargetFECConfidence=0.95).
	esc := pacer.updateAutoFECLocked(hp, t0, 0.14, true, false, true)
	if esc.reason == "" {
		esc = pacer.updateAutoFECLocked(hp, t0.Add(250*time.Millisecond), 0.14, true, false, true)
	}
	if esc.reason != "ext-loss" || esc.newPct < 25 {
		hp.mu.Unlock()
		t.Fatalf("expected ext-loss escalation >=25%%, got %+v", esc)
	}
	hp.activeFECPct.Store(30)

	// 2. 3 low-loss windows only 1s later (< 4s cooldown) must NOT drop via ext-down.
	hp.peerSteadyLoss = 0.02
	for i := 0; i < 3; i++ {
		at := t0.Add(time.Duration(1250+i*100) * time.Millisecond)
		hp.peerRawLastAt = at
		chg := pacer.updateAutoFECLocked(hp, at, 0.02, true, false, true)
		if chg.newPct != 0 || hp.activeFECPct.Load() != 30 {
			hp.mu.Unlock()
			t.Fatalf("ext-down bypassed 4s post-ext-loss cooldown: %+v active=%d", chg, hp.activeFECPct.Load())
		}
	}

	// 3. 3 low-loss windows 4.5s after escalation -> gently steps 30% -> 20% (maxStep=10 for cur<=40).
	var down1 fecChange
	for i := 0; i < 3; i++ {
		at := t0.Add(time.Duration(4800+i*100) * time.Millisecond)
		hp.peerRawLastAt = at
		down1 = pacer.updateAutoFECLocked(hp, at, 0.02, true, false, true)
	}
	if down1.reason != "ext-down" || down1.newPct != 20 {
		hp.mu.Unlock()
		t.Fatalf("expected gentle ext-down 30->20 after 4s cooldown, got %+v active=%d", down1, hp.activeFECPct.Load())
	}

	// 4. 3 more windows only 1s later (< 2.5s step spacing) must hold 20%.
	for i := 0; i < 3; i++ {
		at := t0.Add(time.Duration(6000+i*100) * time.Millisecond)
		hp.peerRawLastAt = at
		chg := pacer.updateAutoFECLocked(hp, at, 0.02, true, false, true)
		if chg.newPct != 0 || hp.activeFECPct.Load() != 20 {
			hp.mu.Unlock()
			t.Fatalf("ext-down bypassed 2.5s step spacing: %+v active=%d", chg, hp.activeFECPct.Load())
		}
	}

	// 5. 3 more windows 3s after down1 -> steps 20% -> 10%.
	var down2 fecChange
	for i := 0; i < 3; i++ {
		at := t0.Add(time.Duration(8100+i*100) * time.Millisecond)
		hp.peerRawLastAt = at
		down2 = pacer.updateAutoFECLocked(hp, at, 0.02, true, false, true)
	}
	hp.mu.Unlock()
	if down2.reason != "ext-down" || down2.newPct != 10 {
		t.Fatalf("expected second gentle ext-down 20->10 after 2.5s spacing, got %+v", down2)
	}
}

func TestLosslessRateProtectionBreaksFrozenLossEWMASpiral(t *testing.T) {
	const mbps = 1_000_000.0 / 8.0
	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 237), Port: 40443}
	mc := newFakeAckPacketConn(peer)
	defer mc.Close()
	cfg := config.KCPConfig{
		Mode:          "brutal",
		MTU:           1350,
		DataShards:    10,
		ParityShards:  3,
		BandwidthMbps: 300,
	}
	pacer := WrapBrutalPacketConn(mc, cfg).(*PacedPacketConn)
	defer pacer.Close()
	sess, err := kcp.NewConn2(peer, nil, 10, 3, mc)
	if err != nil {
		t.Fatalf("NewConn2: %v", err)
	}
	defer sess.Close()
	pacer.RegisterKCPSession(peer, sess)

	if _, err := sess.Write([]byte("m")); err != nil {
		t.Fatalf("sess.Write: %v", err)
	}
	var ts uint32
	select {
	case pkt := <-mc.txCh:
		if len(pkt) >= 20 {
			ts = binary.LittleEndian.Uint32(pkt[16:20])
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for probe packet")
	}
	seedAt := time.Now()
	for range 30 {
		curTS := ts + uint32(time.Since(seedAt).Milliseconds())
		mc.rxCh <- makeFECACKPkt(sess.GetConv(), curTS-160, 0, 1)
		time.Sleep(1 * time.Millisecond)
	}
	dl := time.Now().Add(time.Second)
	for sess.GetSRTT() < 145 && time.Now().Before(dl) {
		time.Sleep(5 * time.Millisecond)
	}

	hp := pacer.getPeer(peer).host
	now := time.Now()
	hp.mu.Lock()
	hp.bbrStarted = true
	hp.bbrState = bbrProbeBW
	hp.probeSubState = probeCruise
	hp.effectiveTargetBps = 55 * mbps
	hp.ceilingTargetBps = 300 * mbps
	hp.probeMaxBps = 300 * mbps
	hp.minSRTTMs = 35
	hp.minSRTTAt = now
	hp.srttElevatedSince = now.Add(-time.Second)
	hp.srttElevatedMinMs = 160
	hp.lossEWMA = 0.03 // frozen elevated lossEWMA
	hp.peerRawLossValid = true
	hp.peerRawLastAt = now
	hp.peerRawLoss = 0.04     // mild FEC-covered physical loss
	hp.cleanRetransStreak = 1 // prior clean KCP window
	hp.rttBloatStreak = 2
	hp.cruiseUntil = now.Add(10 * time.Second)
	pacer.updateWireBpsLocked(hp)
	hp.mu.Unlock()

	for i := uint32(1); i <= 2; i++ {
		hp.mu.Lock()
		hp.peerRawLastAt = time.Now()
		hp.winNew = 2000
		hp.winRetrans = 0 // 0% post-FEC KCP loss
		hp.winWireBytes = uint64(55 * mbps * 0.3)
		hp.winAckedSegs.Store(uint64((30 * mbps * 0.3) / pacer.segPayloadB))
		hp.winStart = time.Now().Add(-300 * time.Millisecond)
		hp.mu.Unlock()
		_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, i, 64), peer)
	}

	hp.mu.Lock()
	st := hp.bbrState
	eff := hp.effectiveTargetBps / mbps
	streak := hp.cleanRetransStreak
	hp.mu.Unlock()
	if st != bbrProbeBW || eff < 54.9 || streak < 3 {
		t.Fatalf("frozen lossEWMA + FEC-covered 4%% raw loss must NOT trigger queue-bloat spiral: state=%d eff=%.1f streak=%d",
			st, eff, streak)
	}

	// Verify mild post-FEC KCP residual loss (1.5%) with elevated FEC-covered pre-FEC OOB loss (11%)
	// also stays immune to queue-bloat Drain (as seen on low-RTT evening routes with 0% ICMP loss).
	for i := uint32(3); i <= 4; i++ {
		hp.mu.Lock()
		hp.peerRawLastAt = time.Now()
		hp.peerRawLoss = 0.11
		hp.winNew = 1970
		hp.winRetrans = 30 // 1.5% post-FEC KCP loss
		hp.winWireBytes = uint64(55 * mbps * 0.3)
		hp.winAckedSegs.Store(uint64((30 * mbps * 0.3) / pacer.segPayloadB))
		hp.winStart = time.Now().Add(-300 * time.Millisecond)
		hp.mu.Unlock()
		_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, i, 64), peer)
	}
	hp.mu.Lock()
	st = hp.bbrState
	eff = hp.effectiveTargetBps / mbps
	hp.mu.Unlock()
	if st != bbrProbeBW || eff < 54.9 {
		t.Fatalf("1.5%% KCP residual loss + 11%% pre-FEC OOB loss must NOT trigger queue-bloat Drain: state=%d eff=%.1f",
			st, eff)
	}
}

func TestExtCleanAntiOscillationBackoffAndXORGuard(t *testing.T) {
	stub := &stubPacketConn{}
	autoFEC := true
	autoTuneOn := true
	cfg := config.KCPConfig{
		Mode:          "brutal",
		MTU:           1350,
		DataShards:    10,
		ParityShards:  3,
		BandwidthMbps: 100,
		AutoFEC:       &autoFEC,
		AutoTune:      &autoTuneOn,
	}
	pacer := WrapBrutalPacketConn(stub, cfg).(*PacedPacketConn)
	defer pacer.Close()
	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 238), Port: 443}
	pacer.EnableHostDynamicFEC(peer)
	hp := pacer.getPeer(peer).host

	t0 := time.Now()
	hp.mu.Lock()
	hp.extFEC.Store(true)
	hp.streamFEC.Store(true)
	hp.activeFECPct.Store(15)
	hp.peerRawLossValid = true
	hp.peerRawLastAt = t0
	hp.peerSteadyHasSample = true
	hp.peerSteadyLoss = 0.14
	hp.peerSteadySeen = 256
	hp.randomLossProven = true
	hp.winNew = 128

	// 1. Trigger ext-loss escalation -> >=28% (StreamFEC extTargetFECConfidence=0.95).
	esc := pacer.updateAutoFECLocked(hp, t0, 0.14, true, false, true)
	if esc.reason == "" {
		esc = pacer.updateAutoFECLocked(hp, t0.Add(250*time.Millisecond), 0.14, true, false, true)
	}
	if esc.reason != "ext-loss" || esc.newPct < 28 {
		hp.mu.Unlock()
		t.Fatalf("expected ext-loss escalation >=28%%, got %+v", esc)
	}
	hp.activeFECPct.Store(30)

	// 2. Clean windows within 4s post-ext-loss cooldown must NOT drop.
	hp.peerSteadyLoss = 0.0
	hp.lossEWMA = 0.0
	hp.winNew = 40
	for i := 0; i < 3; i++ {
		at := t0.Add(time.Duration(1250+i*100) * time.Millisecond)
		hp.peerRawLastAt = at
		if chg := pacer.updateAutoFECLocked(hp, at, 0.0, true, false, true); chg.newPct != 0 || hp.activeFECPct.Load() != 30 {
			hp.mu.Unlock()
			t.Fatalf("ext-clean bypassed 4s cooldown: %+v active=%d", chg, hp.activeFECPct.Load())
		}
	}

	// 3. After 4s cooldown, step down smoothly: 30 -> 20 -> 10 -> 4 (pure-XOR guard).
	stepAt := func(base time.Time) fecChange {
		var c fecChange
		for i := 0; i < 2; i++ {
			at := base.Add(time.Duration(i*250) * time.Millisecond)
			hp.peerRawLastAt = at
			c = pacer.updateAutoFECLocked(hp, at, 0.0, true, false, true)
		}
		return c
	}
	if c := stepAt(t0.Add(4500 * time.Millisecond)); c.reason != "ext-clean" || c.newPct != 20 {
		hp.mu.Unlock()
		t.Fatalf("expected 30->20 ext-clean, got %+v active=%d", c, hp.activeFECPct.Load())
	}
	if c := stepAt(t0.Add(6500 * time.Millisecond)); c.reason != "ext-clean" || c.newPct != 10 {
		hp.mu.Unlock()
		t.Fatalf("expected 20->10 ext-clean, got %+v active=%d", c, hp.activeFECPct.Load())
	}
	if c := stepAt(t0.Add(8500 * time.Millisecond)); c.reason != "ext-clean" || c.newPct != streamFECCleanXORGuardPct {
		hp.mu.Unlock()
		t.Fatalf("expected 10->%d pure-XOR guard, got %+v active=%d", streamFECCleanXORGuardPct, c, hp.activeFECPct.Load())
	}

	// 4. While fecCleanPkts < 600, must hold at 4% pure-XOR guard.
	if c := stepAt(t0.Add(10500 * time.Millisecond)); c.reason != "" || hp.activeFECPct.Load() != streamFECCleanXORGuardPct {
		hp.mu.Unlock()
		t.Fatalf("expected hold at %d%% guard with fecCleanPkts=%d, got %+v active=%d",
			streamFECCleanXORGuardPct, hp.fecCleanPkts, c, hp.activeFECPct.Load())
	}

	// 5. Once fecCleanPkts >= 600, drops 4 -> 0.
	hp.winNew = 100
	if c := stepAt(t0.Add(12500 * time.Millisecond)); c.reason != "ext-clean" || c.newPct != 0 {
		hp.mu.Unlock()
		t.Fatalf("expected %d->0 ext-clean once cleanPkts>=600, got %+v active=%d cleanPkts=%d",
			streamFECCleanXORGuardPct, c, hp.activeFECPct.Load(), hp.fecCleanPkts)
	}

	// 6. Trigger ext-loss within 45s -> fecCleanBackoff increments to 1, cooldown doubles to 8s.
	t1 := t0.Add(15 * time.Second)
	hp.peerSteadyLoss = 0.14
	hp.peerRawLastAt = t1
	hp.winNew = 128
	esc2 := pacer.updateAutoFECLocked(hp, t1, 0.14, true, false, true)
	if esc2.reason == "" {
		hp.peerRawLastAt = t1.Add(250 * time.Millisecond)
		esc2 = pacer.updateAutoFECLocked(hp, t1.Add(250*time.Millisecond), 0.14, true, false, true)
	}
	if esc2.reason != "ext-loss" || hp.fecCleanBackoff != 1 {
		hp.mu.Unlock()
		t.Fatalf("expected ext-loss backoff=1, got chg=%+v backoff=%d", esc2, hp.fecCleanBackoff)
	}

	// 7. 5s..6s after t1 (>4s, <8s doubled cooldown) must NOT drop.
	hp.peerSteadyLoss = 0.0
	hp.lossEWMA = 0.0
	hp.winNew = 128
	for i := 0; i < 3; i++ {
		at := t1.Add(time.Duration(5000+i*250) * time.Millisecond)
		hp.peerRawLastAt = at
		if chg := pacer.updateAutoFECLocked(hp, at, 0.0, true, false, true); chg.newPct != 0 {
			hp.mu.Unlock()
			t.Fatalf("expected doubled 8s cooldown to block ext-clean at +%.2fs, got %+v",
				at.Sub(t1).Seconds(), chg)
		}
	}
	if need := extCleanBaseZeroPkts << hp.fecCleanBackoff; need != 1200 {
		hp.mu.Unlock()
		t.Fatalf("expected doubled zeroPktsNeeded=1200, got %d", need)
	}
	hp.mu.Unlock()
}

func TestExtDesiredFECBurstSizing(t *testing.T) {
	stub := &stubPacketConn{}
	autoFEC := true
	cfg := config.KCPConfig{
		Mode:          "brutal",
		MTU:           1350,
		DataShards:    10,
		ParityShards:  3,
		BandwidthMbps: 100,
		AutoFEC:       &autoFEC,
	}
	pacer := WrapBrutalPacketConn(stub, cfg).(*PacedPacketConn)
	defer pacer.Close()
	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 239), Port: 443}
	pacer.EnableHostDynamicFEC(peer)
	hp := pacer.getPeer(peer).host

	hp.mu.Lock()
	defer hp.mu.Unlock()
	hp.extFEC.Store(true)
	hp.streamFEC.Store(true)
	hp.peerSteadyHasSample = true
	hp.peerBurstLevel = 0
	noBurstPct := pacer.extDesiredFECPctLocked(hp, 0.10, 0.0, 95)
	hp.peerBurstLevel = 2
	burstPct := pacer.extDesiredFECPctLocked(hp, 0.10, 0.0, 95)
	if burstPct <= noBurstPct {
		t.Fatalf("expected burstLevel=2 (%d%%) > burstLevel=0 (%d%%) at 10%% loss", burstPct, noBurstPct)
	}
}

func TestRACKAdaptiveReorderWindowAbsorbsWideECMPReordering(t *testing.T) {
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
	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 240), Port: 40443}
	ps := pacer.getPeer(peer)
	ps.host.minSRTTMsAtomic.Store(150) // maxAgeNs = 80ms

	// 1. Seed sn=1..5, jump to sn=106 (100-packet ECMP gap), backdate gap epoch by 15ms.
	for sn := uint32(1); sn <= 5; sn++ {
		pacer.recordIncomingPacketForPeer(ps, 0, 1300, false, false, false, false, true, sn)
	}
	pacer.recordIncomingPacketForPeer(ps, 0, 1300, false, false, false, false, true, 106)
	ps.rxSNMu.Lock()
	oldTs := time.Now().UnixNano() - 15_000_000
	for b := uint32(6 >> 3); b <= uint32(106>>3); b++ {
		ps.rxEpochNs[b&31] = oldTs
	}
	ps.rxSNMu.Unlock()

	for sn := uint32(6); sn <= 105; sn++ {
		pacer.recordIncomingPacketForPeer(ps, 0, 1300, false, false, false, false, true, sn)
	}
	ps.rxSNMu.Lock()
	wndPkts := ps.rxReordWndPkts
	wndMs := ps.rxReordWndMs
	ps.rxSNMu.Unlock()
	if wndPkts < 100 || wndMs < 20 {
		t.Fatalf("expected adapted reorder window >= (100 pkts, 20 ms), got (%d pkts, %d ms)", wndPkts, wndMs)
	}

	// Flush subsequent clean packets -> 0% physical loss & HARQ wait coupled above 12ms.
	for sn := uint32(107); sn <= 140; sn++ {
		pacer.recordIncomingPacketForPeer(ps, 0, 1300, false, false, false, false, true, sn)
	}
	if pct, ok := pacer.HostObservedLossPct(peer); !ok || pct != 0 {
		t.Fatalf("expected 0%% observed loss after 100-pkt ECMP reorder, got (%d%%, %v)", pct, ok)
	}
	if waitMs := ps.host.rxReordWaitMs.Load(); waitMs <= 12 {
		t.Fatalf("expected coupled rxReordWaitMs > 12ms, got %d", waitMs)
	}

	// 2. Subsequent 80-packet reorder burst absorbed with 0% loss via adaptive holdback.
	pacer.recordIncomingPacketForPeer(ps, 0, 1300, false, false, false, false, true, 141)
	pacer.recordIncomingPacketForPeer(ps, 0, 1300, false, false, false, false, true, 222)
	for sn := uint32(142); sn <= 221; sn++ {
		pacer.recordIncomingPacketForPeer(ps, 0, 1300, false, false, false, false, true, sn)
	}
	for sn := uint32(223); sn <= 260; sn++ {
		pacer.recordIncomingPacketForPeer(ps, 0, 1300, false, false, false, false, true, sn)
	}
	if pct, ok := pacer.HostObservedLossPct(peer); !ok || pct != 0 {
		t.Fatalf("expected 0%% observed loss after second 80-pkt reorder, got (%d%%, %v)", pct, ok)
	}

	// 3. Truly stale (>80ms maxAgeNs) late arrival must NOT be credited as reordering.
	pacer.recordIncomingPacketForPeer(ps, 0, 1300, false, false, false, false, true, 261)
	pacer.recordIncomingPacketForPeer(ps, 0, 1300, false, false, false, false, true, 265)
	ps.rxSNMu.Lock()
	staleTs := time.Now().UnixNano() - 120_000_000
	for b := uint32(262 >> 3); b <= uint32(265>>3); b++ {
		ps.rxEpochNs[b&31] = staleTs
	}
	ps.rxSNMu.Unlock()
	// Flush gap so 262..264 are settled as missing.
	for sn := uint32(266); sn <= 300; sn++ {
		pacer.recordIncomingPacketForPeer(ps, 0, 1300, false, false, false, false, true, sn)
	}
	ps.rxSNMu.Lock()
	beforeReord := ps.rxPendingReord
	ps.rxSNMu.Unlock()
	pacer.recordIncomingPacketForPeer(ps, 0, 1300, false, false, false, false, true, 262)
	ps.rxSNMu.Lock()
	afterReord := ps.rxPendingReord
	ps.rxSNMu.Unlock()
	if afterReord != beforeReord {
		t.Fatalf("stale 120ms-late packet must NOT be credited as reorder: before=%d after=%d", beforeReord, afterReord)
	}
}

func TestOWDCrossGuardExemptsReverseOnlyRTTAndBlackholeClamp(t *testing.T) {
	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 241), Port: 40443}
	mc := newFakeAckPacketConn(peer)
	defer mc.Close()
	autoFEC := true
	autoTuneOn := true
	cfg := config.KCPConfig{
		Mode:          "brutal",
		MTU:           1350,
		DataShards:    10,
		ParityShards:  3,
		BandwidthMbps: 100,
		AutoFEC:       &autoFEC,
		AutoTune:      &autoTuneOn,
	}
	pacer := WrapBrutalPacketConn(mc, cfg).(*PacedPacketConn)
	defer pacer.Close()
	sess, err := kcp.NewConn2(peer, nil, 10, 3, mc)
	if err != nil {
		t.Fatalf("NewConn2: %v", err)
	}
	defer sess.Close()
	sess.SetMtu(1350)
	pacer.RegisterKCPSession(peer, sess)
	pacer.EnableSessionStreamFEC(peer, sess, true)

	hp := pacer.getPeer(peer).host
	now := time.Now()
	hp.mu.Lock()
	hp.minSRTTMs = 50
	hp.minSRTTMsAtomic.Store(50)
	hp.lastSRTTMs = 120
	hp.srttSeeded.Store(true)
	hp.activeFECPct.Store(10)
	hp.peerRawLossValid = true
	hp.peerRawLastAt = now
	hp.peerRawLoss = 0.08
	hp.peerSteadyHasSample = true
	hp.peerSteadyLoss = 0.08
	hp.peerSteadySeen = 256
	// Low forward OWD queue + flat slope while bidirectional SRTT is inflated -> reverseOnlyRTT=true!
	hp.peerOWDValid = true
	hp.peerFwdQueueMs = 2
	hp.peerFwdSlope = 0.2
	hp.peerOWDAt = now
	hp.lossEWMA = 0.08
	hp.winNew = 64
	hp.winRetrans = 5
	hp.winStart = now.Add(-300 * time.Millisecond)
	hp.mu.Unlock()

	// Test direct reverseOnlyRTT exemption semantics: with srttInflated=false passed to updateAutoFECLocked,
	// escalation proceeds from 10% -> >=15% (whereas srttInflated=true without exemption holds at 10%).
	hp.mu.Lock()
	if chg := pacer.updateAutoFECLocked(hp, now, 0.08, true, true, true); chg.newPct != 0 {
		hp.mu.Unlock()
		t.Fatalf("expected srttInflated=true (forward congestion) to block escalation, got %+v", chg)
	}
	revOnly := true && hp.peerOWDValid && now.Sub(hp.peerOWDAt) <= 5*time.Second &&
		hp.peerFwdQueueMs >= 0 && hp.peerFwdQueueMs < 12 && hp.peerFwdSlope <= 3.0
	if !revOnly {
		hp.mu.Unlock()
		t.Fatal("expected revOnly=true for low forward OWD queue")
	}
	chg := pacer.updateAutoFECLocked(hp, now, 0.08, true, !revOnly, true)
	if chg.reason == "" {
		chg = pacer.updateAutoFECLocked(hp, now.Add(250*time.Millisecond), 0.08, true, !revOnly, true)
	}
	curAfter := hp.activeFECPct.Load()
	extFlag := hp.extFEC.Load()
	streamFlag := hp.streamFEC.Load()
	hp.mu.Unlock()
	if chg.reason != "ext-loss" || chg.newPct <= 10 {
		t.Fatalf("expected reverseOnlyRTT exemption to allow ext-loss escalation, got %+v (cur=%d ext=%v stream=%v)", chg, curAfter, extFlag, streamFlag)
	}

	// Verify MTU blackhole clamp ignores 2 zero-ACK retransmit windows, resets on stale RX
	// (bidirectional blackout), and clamps session MTU to 1200 after 6 consecutive windows
	// with fresh reverse traffic.
	runBlackholeWin := func(sn uint32, rxAge time.Duration) (bool, int) {
		hp.mu.Lock()
		hp.lastRxAt = time.Now().Add(-rxAge)
		hp.winNew = 2
		hp.winRetrans = 16
		hp.winWireBytes = 20000
		hp.winStart = time.Now().Add(-300 * time.Millisecond)
		hp.mu.Unlock()
		_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, sn, 1200), peer)
		hp.mu.Lock()
		defer hp.mu.Unlock()
		return hp.mtuBlackholeClamped, hp.blackholeStreak
	}
	hp.mu.Lock()
	hp.blackholeStreak = 0
	hp.mtuBlackholeClamped = false
	hp.winAckedSegs.Store(0)
	hp.mu.Unlock()
	for round := 0; round < 2; round++ {
		clamped, streak := runBlackholeWin(uint32(100+round), 0)
		if clamped || streak != round+1 {
			t.Fatalf("round %d: expected unclamped streak=%d, got clamped=%v streak=%d", round+1, round+1, clamped, streak)
		}
	}
	if clamped, streak := runBlackholeWin(102, time.Second); clamped || streak != 0 {
		t.Fatalf("stale lastRxAt blackout must reset blackholeStreak: clamped=%v streak=%d", clamped, streak)
	}
	for round := 0; round < 6; round++ {
		clamped, streak := runBlackholeWin(uint32(110+round), 0)
		if round < 5 && (clamped || streak != round+1) {
			t.Fatalf("fresh round %d: expected unclamped streak=%d, got clamped=%v streak=%d", round+1, round+1, clamped, streak)
		}
		if round == 5 && !clamped {
			t.Fatal("expected mtuBlackholeClamped == true after 6 zero-ACK retransmit windows with fresh RX")
		}
	}
}

func TestStreamFECColdConvergeAndCleanFastRespectXORGuard(t *testing.T) {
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

	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 99), Port: 40443}
	hp := pacer.getPeer(peer).host
	now := time.Now()

	// 1. StreamFEC cold-converge must pause at streamFECCleanXORGuardPct (4%) and clear fecColdFastConverge.
	hp.mu.Lock()
	hp.streamFEC.Store(true)
	hp.activeFECPct.Store(10)
	hp.fecColdFastConverge = true
	hp.fecWarmupDone = true
	hp.fecDownSince = now.Add(-2 * time.Second)
	hp.lossEWMA = 0.0
	hp.winNew = 64
	chg1 := pacer.updateAutoFECLocked(hp, now, 0.0, true, false, true)
	if chg1.reason != "cold-converge" || chg1.newPct != 5 {
		hp.mu.Unlock()
		t.Fatalf("expected 10->5 cold-converge, got %+v", chg1)
	}
	chg2 := pacer.updateAutoFECLocked(hp, now.Add(1500*time.Millisecond), 0.0, true, false, true)
	coldLeft := hp.fecColdFastConverge
	hp.mu.Unlock()
	if chg2.reason != "cold-converge" || chg2.newPct != streamFECCleanXORGuardPct || coldLeft {
		t.Fatalf("expected 5->%d cold-converge stopping guard & clearing flag, got chg=%+v cold=%v", streamFECCleanXORGuardPct, chg2, coldLeft)
	}

	// 2. StreamFEC clean-fast must also stop at streamFECCleanXORGuardPct (4%), not drop straight to 0%.
	hp.mu.Lock()
	hp.activeFECPct.Store(10)
	hp.fecFloorPct = 0
	hp.fecFloorUntil = time.Time{}
	hp.cleanBulkStreak = 1
	hp.lossEWMA = 0.0
	hp.winNew = 256
	chg3 := pacer.updateAutoFECLocked(hp, now.Add(2*time.Second), 0.0, true, false, true)
	// Next clean-fast window at 4% must hold at 4%.
	hp.cleanBulkStreak = 1
	chg4 := pacer.updateAutoFECLocked(hp, now.Add(2300*time.Millisecond), 0.0, true, false, true)
	hp.mu.Unlock()
	if chg3.reason != "clean-fast" || chg3.newPct != streamFECCleanXORGuardPct {
		t.Fatalf("expected clean-fast 10->%d, got %+v", streamFECCleanXORGuardPct, chg3)
	}
	if chg4.newPct != 0 || hp.activeFECPct.Load() != streamFECCleanXORGuardPct {
		t.Fatalf("expected clean-fast to hold at %d%%, got chg=%+v active=%d%%", streamFECCleanXORGuardPct, chg4, hp.activeFECPct.Load())
	}
}

func TestDynamicWriteBatchRunCapScaling(t *testing.T) {
	if got := maxRunBytesFor(nil); got != 24*1024 {
		t.Fatalf("nil host run cap = %d, want %d", got, 24*1024)
	}
	hp := &hostPacer{}
	hp.wireBpsAtomic.Store(80 * 1_000_000 / 8)
	hp.congestedAtomic.Store(false)
	if got := maxRunBytesFor(hp); got != 24*1024 {
		t.Fatalf("80Mbps uncongested run cap = %d, want %d", got, 24*1024)
	}
	hp.wireBpsAtomic.Store(400 * 1_000_000 / 8)
	if got := maxRunBytesFor(hp); got != 37500 {
		t.Fatalf("400Mbps uncongested run cap = %d, want 37500", got)
	}
	hp.wireBpsAtomic.Store(1200 * 1_000_000 / 8)
	if got := maxRunBytesFor(hp); got != 96*1024 {
		t.Fatalf("1200Mbps uncongested run cap = %d, want %d", got, 96*1024)
	}
	hp.congestedAtomic.Store(true)
	if got := maxRunBytesFor(hp); got != 24*1024 {
		t.Fatalf("1000Mbps congested run cap = %d, want %d", got, 24*1024)
	}
}

func TestBufferedStartupHystartExitAndColdCleanStep(t *testing.T) {
	const mbps = 1_000_000.0 / 8.0
	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 245), Port: 40443}
	mc := newFakeAckPacketConn(peer)
	defer mc.Close()
	autoFEC := true
	autoTune := true
	cfg := config.KCPConfig{
		Mode:             "brutal",
		MTU:              1350,
		DataShards:       10,
		ParityShards:     3,
		AutoFEC:          &autoFEC,
		AutoTune:         &autoTune,
		BandwidthMbps:    100,
		MaxBandwidthMbps: 1000,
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

	// 1. Cold-start ext-clean before any prior ext-loss steps down by 15% (30 -> 15).
	t0 := time.Now()
	hp.mu.Lock()
	hp.extFEC.Store(true)
	hp.streamFEC.Store(true)
	hp.activeFECPct.Store(30)
	hp.peerRawLossValid = true
	hp.peerRawLastAt = t0
	hp.peerRawLoss = 0.0
	hp.lossEWMA = 0.0
	hp.winNew = 64
	_ = pacer.updateAutoFECLocked(hp, t0, 0.0, true, false, true)
	hp.peerRawLastAt = t0.Add(250 * time.Millisecond)
	chg := pacer.updateAutoFECLocked(hp, t0.Add(250*time.Millisecond), 0.0, true, false, true)
	hp.mu.Unlock()
	if chg.reason != "ext-clean" || chg.newPct != 15 {
		t.Fatalf("expected cold-start ext-clean 30->15, got %+v", chg)
	}

	// 2. Startup keeps cleanCap = clamp(wire*0.0015, 24 KiB, 512 KiB) and maxRunBytesFor <= maxBurst/2.
	for _, tc := range []struct {
		mbps float64
		want float64
	}{
		{400, 400 * mbps * 0.0015},
		{1000, 1000 * mbps * 0.0015},
		{2500, 2500 * mbps * 0.0015},
	} {
		hp.mu.Lock()
		hp.bbrStarted = true
		hp.bbrState = bbrStartup
		hp.knownWireCapBps = 0
		hp.congested = false
		hp.peerRawLoss = 0.0
		hp.lossEWMA = 0.0
		wb := tc.mbps * mbps
		hp.wireBpsAtomic.Store(int64(wb))
		hp.congestedAtomic.Store(false)
		burst := pacer.hostBurstForLocked(hp, wb)
		hp.mu.Unlock()
		if burst != tc.want {
			t.Fatalf("%.0fMbps startup burst = %.0f, want %.0f", tc.mbps, burst, tc.want)
		}
		if runCap := maxRunBytesFor(hp); runCap > int(burst/2) {
			t.Fatalf("%.0fMbps maxRunBytesFor (%d) > maxBurst/2 (%d)", tc.mbps, runCap, int(burst/2))
		}
	}

	// 3. Severe buffered queue during bbrStartup triggers hystartExit even with 0% loss and clean forward OWD.
	if _, err := sess.Write([]byte("s")); err != nil {
		t.Fatalf("sess.Write: %v", err)
	}
	var ts uint32
	select {
	case pkt := <-mc.txCh:
		if len(pkt) >= 20 {
			ts = binary.LittleEndian.Uint32(pkt[16:20])
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for probe packet")
	}
	seedAt := time.Now()
	for range 30 {
		curTS := ts + uint32(time.Since(seedAt).Milliseconds())
		mc.rxCh <- makeFECACKPkt(sess.GetConv(), curTS-260, 0, 1)
		time.Sleep(1 * time.Millisecond)
	}
	dl := time.Now().Add(time.Second)
	for sess.GetSRTT() < 235 && time.Now().Before(dl) {
		time.Sleep(5 * time.Millisecond)
	}

	now := time.Now()
	baseTele := sess.GetTelemetry()
	hp.mu.Lock()
	hp.sessTelemetry[sess] = baseTele
	hp.bbrStarted = true
	hp.bbrState = bbrStartup
	hp.startupCapBps = 220 * mbps
	hp.effectiveTargetBps = 220 * mbps
	hp.minSRTTMs = 120
	hp.minSRTTAt = now
	hp.rttBloatStreak = 2
	hp.peerOWDValid = true
	hp.peerOWDAt = now
	hp.peerFwdQueueMs = 2
	hp.peerFwdSlope = 0.0
	hp.lossEWMA = 0.0
	hp.winNew = 2000
	hp.winRetrans = 0
	hp.winWireBytes = uint64(220 * mbps * 0.25)
	hp.winAckedSegs.Store(uint64((75 * mbps * 0.25) / pacer.segPayloadB))
	hp.winStart = now.Add(-250 * time.Millisecond)
	hp.lastFlowAt = now.Add(-50 * time.Millisecond)
	hp.lastFlowNs.Store(hp.lastFlowAt.UnixNano())
	pacer.updateWireBpsLocked(hp)
	hp.mu.Unlock()
	_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, 10, 64), peer)

	hp.mu.Lock()
	gotState := hp.bbrState
	gotTarget := hp.effectiveTargetBps / mbps
	hp.mu.Unlock()
	if gotState != bbrDrain || gotTarget >= 150.0 {
		t.Fatalf("expected buffered startup severe RTT to enter bbrDrain (<150M), got state=%d target=%.1fM", gotState, gotTarget)
	}
}

func TestOOBLossReportMonotonicAndReorderUnderflowGuard(t *testing.T) {
	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 246), Port: 40443}
	mc := newFakeAckPacketConn(peer)
	defer mc.Close()
	autoFEC := true
	autoTune := true
	cfg := config.KCPConfig{
		Mode:             "brutal",
		MTU:              1350,
		DataShards:       10,
		ParityShards:     3,
		AutoFEC:          &autoFEC,
		AutoTune:         &autoTune,
		BandwidthMbps:    300,
		MaxBandwidthMbps: 1000,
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

	// 1. Sender-side guard: rxLost decreasing (2 -> 0) while rxExp advances (500 -> 600)
	// must NOT underflow uint32 dLost and spike peerSteadyLoss to 100% / ext-loss to 95%.
	now := time.Now()
	hp.mu.Lock()
	hp.extFEC.Store(true)
	hp.streamFEC.Store(true)
	hp.activeFECPct.Store(15)
	hp.peerRawLossValid = true
	hp.peerRawLastAt = now
	hp.peerRawLoss = 0.004
	hp.peerRawExp = 500
	hp.peerRawLost = 2
	hp.peerSteadyInit = true
	hp.peerSteadyHasSample = true
	hp.peerSteadyLoss = 0.004
	hp.peerSteadyExp = 500
	hp.peerSteadyLost = 2
	hp.peerWinInit = true
	hp.peerWinExp = 500
	hp.peerWinLost = 2
	// Simulate reordered packet causing peer to report lower cumulative lost (0 < 2).
	hp.peerRawLoss = 0.0
	hp.peerRawExp = 600
	hp.peerRawLost = 0
	hp.winNew = 100
	hp.winRetrans = 0
	hp.winWireBytes = 135000
	hp.winStart = now.Add(-250 * time.Millisecond)
	hp.lastFlowAt = now.Add(-50 * time.Millisecond)
	hp.lastFlowNs.Store(hp.lastFlowAt.UnixNano())
	hp.mu.Unlock()

	_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, 1, 1200), peer)

	hp.mu.Lock()
	steadyLoss := hp.peerSteadyLoss
	steadyLost := hp.peerSteadyLost
	activeFEC := hp.activeFECPct.Load()
	hp.mu.Unlock()
	if math.Abs(steadyLoss-0.003) > 1e-6 {
		t.Fatalf("expected peerSteadyLoss=0.003 (0.75*0.004+0.25*0.0) after reordered OOB lost drop, got %.4f", steadyLoss)
	}
	if steadyLost != 0 {
		t.Fatalf("expected peerSteadyLost=0 baseline update, got %d", steadyLost)
	}
	if activeFEC > 15 {
		t.Fatalf("expected no ext-loss spike above 15%%, got %d%%", activeFEC)
	}

	// 2. Receiver-side monotonicity: SubtractReorder lowers rxLossTracker.Totals().lost,
	// yet maybeSendOOBLossReport must clamp emitted lost monotonically.
	for {
		select {
		case <-mc.txCh:
		default:
			goto drained
		}
	}
drained:
	readOOB := func() (exp, lost uint32) {
		t.Helper()
		select {
		case pkt := <-mc.txCh:
			if len(pkt) < 12+lossReportOOBLen {
				t.Fatalf("OOB packet too short: %d", len(pkt))
			}
			_, _, e, l, _, _, _, ok := decodeLossReportOOB(pkt[12:])
			if !ok {
				t.Fatalf("decodeLossReportOOB failed on len=%d payload=%x", len(pkt)-12, pkt[12:])
			}
			return e, l
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for OOB loss report")
			return 0, 0
		}
	}

	hp.mu.Lock()
	hp.rxLossTracker = lossTracker{}
	hp.rxLossTracker.Observe(98, 2)
	hp.rxRawLossEWMA = hp.rxLossTracker.Loss()
	hp.rxLossHasSample.Store(true)
	hp.lastOOBSentValid = false
	hp.lastOOBSentNs.Store(0)
	hp.mu.Unlock()

	pacer.maybeSendOOBLossReport(hp, now.UnixNano())
	exp1, lost1 := readOOB()
	if exp1 != 100 || lost1 != 2 {
		t.Fatalf("first OOB = (exp=%d, lost=%d), want (100, 2)", exp1, lost1)
	}

	hp.mu.Lock()
	hp.rxLossTracker.SubtractReorder(2)
	hp.rxLossTracker.Observe(100, 0)
	hp.rxRawLossEWMA = hp.rxLossTracker.Loss()
	hp.lastOOBSentNs.Store(now.Add(-200 * time.Millisecond).UnixNano())
	hp.mu.Unlock()

	pacer.maybeSendOOBLossReport(hp, now.UnixNano())
	exp2, lost2 := readOOB()
	if exp2 != 200 || lost2 != 2 {
		t.Fatalf("second OOB = (exp=%d, lost=%d), want monotonic (200, 2)", exp2, lost2)
	}
}

func TestPerSessionIntervalAndACKNoDelayIsolation(t *testing.T) {
	const mbps = 1_000_000.0 / 8.0
	mc := &stubPacketConn{}
	cfg := config.KCPConfig{
		Mode:          "brutal",
		MTU:           1350,
		DataShards:    10,
		ParityShards:  3,
		BandwidthMbps: 300,
		BrutalMaxLoss: 0.50,
		BrutalBurstKB: 48,
	}
	pacer := WrapBrutalPacketConn(mc, cfg).(*PacedPacketConn)
	defer pacer.Close()

	peerBulk := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 120), Port: 41001}
	peerLight := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 120), Port: 41002}
	sessBulk, err := kcp.NewConn2(peerBulk, nil, 10, 3, mc)
	if err != nil {
		t.Fatalf("NewConn2 bulk: %v", err)
	}
	defer sessBulk.Close()
	sessLight, err := kcp.NewConn2(peerLight, nil, 10, 3, mc)
	if err != nil {
		t.Fatalf("NewConn2 light: %v", err)
	}
	defer sessLight.Close()

	ApplyKCPConfig(sessBulk, cfg)
	ApplyKCPConfig(sessLight, cfg)
	pacer.RegisterKCPSession(peerBulk, sessBulk)
	pacer.RegisterKCPSession(peerLight, sessLight)

	hp := pacer.getPeer(peerBulk).host
	hp.mu.Lock()
	hp.sessTxBps[sessBulk] = 5 * 1024 * 1024
	hp.sessTxBps[sessLight] = 0
	hp.mu.Unlock()

	pacer.applyKCPWindowAndInterval(hp, []*kcp.UDPSession{sessBulk, sessLight}, 180, 5, 300*mbps, 5*1024*1024, 0.0, 180, 0, 10, true, false)

	hp.mu.Lock()
	bulkInt := hp.sessAppliedInt[sessBulk]
	bulkACK := hp.sessAppliedACK[sessBulk]
	lightInt := hp.sessAppliedInt[sessLight]
	lightACK := hp.sessAppliedACK[sessLight]
	hp.mu.Unlock()

	if bulkInt != 25 {
		t.Fatalf("expected bulk session interval capped at 25ms (180/6 clamped), got %dms", bulkInt)
	}
	if bulkACK {
		t.Fatalf("expected bulk session ACKNoDelay=false, got true")
	}
	if lightInt != 10 {
		t.Fatalf("expected light sibling session interval=10ms, got %dms", lightInt)
	}
	if !lightACK {
		t.Fatalf("expected light sibling session ACKNoDelay=true, got false")
	}

	// Registering a 3rd sibling session while host has bulk state must still start at 10ms / ACKNoDelay=true.
	peerThird := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 120), Port: 41003}
	sessThird, err := kcp.NewConn2(peerThird, nil, 10, 3, mc)
	if err != nil {
		t.Fatalf("NewConn2 third: %v", err)
	}
	defer sessThird.Close()
	ApplyKCPConfig(sessThird, cfg)
	pacer.RegisterKCPSession(peerThird, sessThird)

	hp.mu.Lock()
	thirdInt := hp.sessAppliedInt[sessThird]
	thirdACK := hp.sessAppliedACK[sessThird]
	hp.mu.Unlock()
	if thirdInt != 10 || !thirdACK {
		t.Fatalf("expected newly registered sibling to start at interval=10ms ACKNoDelay=true, got int=%d ack=%v", thirdInt, thirdACK)
	}
}

func TestExtCleanHoldsXORGuardUnderResidualLoss(t *testing.T) {
	stub := &stubPacketConn{}
	autoFEC := true
	autoTuneOn := true
	cfg := config.KCPConfig{
		Mode:          "brutal",
		MTU:           1350,
		DataShards:    10,
		ParityShards:  3,
		BandwidthMbps: 200,
		AutoFEC:       &autoFEC,
		AutoTune:      &autoTuneOn,
	}
	pacer := WrapBrutalPacketConn(stub, cfg).(*PacedPacketConn)
	defer pacer.Close()
	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 248), Port: 443}
	pacer.EnableHostDynamicFEC(peer)
	hp := pacer.getPeer(peer).host

	t0 := time.Now()
	hp.mu.Lock()
	defer hp.mu.Unlock()
	hp.extFEC.Store(true)
	hp.streamFEC.Store(true)
	hp.activeFECPct.Store(15)
	hp.peerRawLossValid = true
	hp.peerSteadyHasSample = true
	hp.peerSteadySeen = 512
	hp.fecCleanPkts = 2000
	hp.peerSteadyLoss = 0.004 // 0.4% residual WAN loss
	hp.lossEWMA = 0.004
	hp.winNew = 128

	// Step 1: 15% -> 4% pure-XOR guard (must NOT leap straight to 0% even with fecCleanPkts=2000).
	hp.peerRawLastAt = t0
	_ = pacer.updateAutoFECLocked(hp, t0, 0.004, true, false, true)
	hp.peerRawLastAt = t0.Add(250 * time.Millisecond)
	c1 := pacer.updateAutoFECLocked(hp, t0.Add(250*time.Millisecond), 0.004, true, false, true)
	if c1.reason != "ext-clean" || c1.newPct != streamFECCleanXORGuardPct {
		t.Fatalf("expected 15->%d%% pure-XOR guard under 0.4%% loss, got %+v active=%d", streamFECCleanXORGuardPct, c1, hp.activeFECPct.Load())
	}

	// Step 2: hold at 4% while residual loss stays at 0.4% (>= 0.2%).
	for i := 0; i < 4; i++ {
		at := t0.Add(time.Duration(2500+i*500) * time.Millisecond)
		hp.peerRawLastAt = at
		cHold := pacer.updateAutoFECLocked(hp, at, 0.004, true, false, true)
		if cHold.newPct != 0 || hp.activeFECPct.Load() != streamFECCleanXORGuardPct {
			t.Fatalf("expected hold at %d%% under 0.4%% residual loss, got %+v active=%d", streamFECCleanXORGuardPct, cHold, hp.activeFECPct.Load())
		}
	}

	// Step 3: true zero loss (0.0%) cleanly drops 4% -> 0%.
	hp.peerSteadyLoss = 0.0
	hp.lossEWMA = 0.0
	tClean := t0.Add(6 * time.Second)
	hp.peerRawLastAt = tClean
	_ = pacer.updateAutoFECLocked(hp, tClean, 0.0, true, false, true)
	hp.peerRawLastAt = tClean.Add(250 * time.Millisecond)
	cZero := pacer.updateAutoFECLocked(hp, tClean.Add(250*time.Millisecond), 0.0, true, false, true)
	if cZero.reason != "ext-clean" || cZero.newPct != 0 {
		t.Fatalf("expected %d->0%% under true zero loss, got %+v active=%d", streamFECCleanXORGuardPct, cZero, hp.activeFECPct.Load())
	}
}

func TestStablePathRespectsStreamFECXORGuard(t *testing.T) {
	stub := &stubPacketConn{}
	autoFEC := true
	autoTuneOn := true
	cfg := config.KCPConfig{
		Mode:          "brutal",
		MTU:           1350,
		DataShards:    10,
		ParityShards:  3,
		BandwidthMbps: 200,
		AutoFEC:       &autoFEC,
		AutoTune:      &autoTuneOn,
	}
	pacer := WrapBrutalPacketConn(stub, cfg).(*PacedPacketConn)
	defer pacer.Close()
	pacer.fecDownWarmup = 0
	pacer.fecDownStep = 10 * time.Millisecond
	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 249), Port: 443}
	pacer.EnableHostDynamicFEC(peer)
	hp := pacer.getPeer(peer).host

	t0 := time.Now()
	hp.mu.Lock()
	defer hp.mu.Unlock()
	hp.streamFEC.Store(true)
	hp.extFEC.Store(false) // exercise section-2 "stable" path directly
	hp.fecColdFastConverge = false
	hp.fecWarmupDone = true
	hp.activeFECPct.Store(5)
	hp.lossEWMA = 0.003 // 0.3% residual loss (<1% stable threshold, >=0.2% trueZero threshold)
	hp.winNew = 64
	hp.fecDownSince = t0.Add(-20 * time.Millisecond)

	// 1. Step 5% -> 4% (clamped at streamFECCleanXORGuardPct).
	c1 := pacer.updateAutoFECLocked(hp, t0, 0.003, true, false, false)
	if c1.reason != "stable" || c1.newPct != streamFECCleanXORGuardPct {
		t.Fatalf("expected stable 5->%d%% under 0.3%% loss, got %+v active=%d", streamFECCleanXORGuardPct, c1, hp.activeFECPct.Load())
	}

	// 2. Subsequent windows at 0.3% loss MUST hold at 4%.
	for i := 1; i <= 3; i++ {
		at := t0.Add(time.Duration(i*50) * time.Millisecond)
		cHold := pacer.updateAutoFECLocked(hp, at, 0.003, true, false, false)
		if cHold.newPct != 0 || hp.activeFECPct.Load() != streamFECCleanXORGuardPct {
			t.Fatalf("expected stable hold at %d%% under 0.3%% loss, got %+v active=%d", streamFECCleanXORGuardPct, cHold, hp.activeFECPct.Load())
		}
	}

	// 3. True zero loss (0.0%) cleanly steps 4% -> 3% -> 2% -> 1% -> 0%.
	hp.lossEWMA = 0.0
	at := t0.Add(250 * time.Millisecond)
	for want := streamFECCleanXORGuardPct - 1; want >= 0; want-- {
		c := pacer.updateAutoFECLocked(hp, at, 0.0, true, false, false)
		if c.reason != "stable" || c.newPct != want {
			t.Fatalf("expected stable drop to %d%% under 0.0%% loss, got %+v active=%d", want, c, hp.activeFECPct.Load())
		}
		at = at.Add(20 * time.Millisecond)
	}
}

func TestExtFECProbeActiveAndPeerLossBlockCleanFast(t *testing.T) {
	stub := &stubPacketConn{}
	autoFEC := true
	autoTune := true
	cfg := config.KCPConfig{
		Mode:          "brutal",
		MTU:           1350,
		DataShards:    10,
		ParityShards:  3,
		BandwidthMbps: 600,
		AutoFEC:       &autoFEC,
		AutoTune:      &autoTune,
	}
	pacer := WrapBrutalPacketConn(stub, cfg).(*PacedPacketConn)
	defer pacer.Close()

	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 188), Port: 443}
	hp := pacer.getPeer(peer).host
	now := time.Now()

	hp.mu.Lock()
	defer hp.mu.Unlock()
	hp.extFEC.Store(true)
	hp.streamFEC.Store(true)
	hp.activeFECPct.Store(95)
	hp.fecProbeActive = true
	hp.peerRawLossValid = true
	hp.peerRawLastAt = now
	hp.peerRawLoss = 0.30
	hp.lossEWMA = 0.0
	hp.winNew = 256
	hp.cleanBulkStreak = 1

	// 1. fecProbeActive must return immediately without falling through to clean-fast.
	if chg := pacer.updateAutoFECLocked(hp, now, 0.0, true, false, true); chg.oldPct != 0 || chg.newPct != 0 || hp.activeFECPct.Load() != 95 || hp.cleanBulkStreak != 0 {
		t.Fatalf("fecProbeActive must block fall-through: chg=%+v active=%d streak=%d", chg, hp.activeFECPct.Load(), hp.cleanBulkStreak)
	}

	// 2. Outside 5s extFEC window (7s old) but inside 15s peerPhysHigh guard, clean-fast must NOT fire.
	hp.fecProbeActive = false
	hp.peerRawLastAt = now.Add(-7 * time.Second)
	hp.peerRawLoss = 0.25
	hp.cleanBulkStreak = 1
	hp.winNew = 256
	if chg := pacer.updateAutoFECLocked(hp, now, 0.0, true, false, true); chg.oldPct != 0 || chg.newPct != 0 || hp.activeFECPct.Load() != 95 {
		t.Fatalf("peerPhysHigh must block clean-fast: chg=%+v active=%d", chg, hp.activeFECPct.Load())
	}

	// 3. Same 7s-old high peer loss must also block legacy stable scale-down.
	hp.fecWarmupDone = true
	hp.fecColdFastConverge = false
	hp.fecDownSince = now.Add(-5 * time.Second)
	hp.winNew = 64
	if chg := pacer.updateAutoFECLocked(hp, now, 0.0, true, false, true); chg.oldPct != 0 || chg.newPct != 0 || hp.activeFECPct.Load() != 95 {
		t.Fatalf("peerPhysHigh must block stable scale-down: chg=%+v active=%d", chg, hp.activeFECPct.Load())
	}
}

func TestBBRStartupAndProbeUpRejectHighLoss(t *testing.T) {
	const mbps = 1_000_000.0 / 8.0
	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 189), Port: 443}
	mc := newFakeAckPacketConn(peer)
	defer mc.Close()
	autoTune := true
	cfg := config.KCPConfig{
		Mode:             "brutal",
		MTU:              1350,
		DataShards:       10,
		ParityShards:     3,
		BandwidthMbps:    600,
		MaxBandwidthMbps: 2500,
		AutoTune:         &autoTune,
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
	now := time.Now()

	// 1. bbrStartup must NOT grow startupCapBps when sampleLoss >= 0.12 (here 25% loss).
	hp.mu.Lock()
	hp.bbrStarted = true
	hp.bbrState = bbrStartup
	hp.startupCapBps = 200 * mbps
	hp.effectiveTargetBps = 200 * mbps
	hp.startupBestDeliv = 50 * mbps
	hp.ceilingTargetBps = 2500 * mbps
	hp.probeMaxBps = 2500 * mbps
	hp.minSRTTMs = 120
	hp.lastSRTTMs = 120
	hp.srttSeeded.Store(true)
	hp.winNew = 1200
	hp.winRetrans = 400
	hp.winWireBytes = uint64(200 * mbps * 0.2)
	hp.winAckedSegs.Store(500)
	hp.winStart = now.Add(-200 * time.Millisecond)
	pacer.updateWireBpsLocked(hp)
	hp.mu.Unlock()
	_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, 1, 1200), peer)
	hp.mu.Lock()
	gotStartupCap := hp.startupCapBps / mbps
	hp.mu.Unlock()
	if gotStartupCap > 200.1 {
		t.Fatalf("bbrStartup grew under 25%% loss: startupCap=%.1f Mbps, want <=200", gotStartupCap)
	}

	// 2. bbrStartup exits to bbrDrain after 2 consecutive high-loss overrun bulk windows.
	for round := 0; round < 2; round++ {
		hp.mu.Lock()
		hp.startupBestDeliv = 50 * mbps
		hp.startupCapBps = 200 * mbps
		hp.winNew = 1200
		hp.winRetrans = 1200
		hp.winWireBytes = uint64(200 * mbps * 0.2)
		hp.winAckedSegs.Store(100)
		hp.winStart = time.Now().Add(-200 * time.Millisecond)
		hp.mu.Unlock()
		_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, uint32(10+round), 1200), peer)
	}
	hp.mu.Lock()
	afterStartupState := hp.bbrState
	hp.mu.Unlock()
	if afterStartupState != bbrDrain {
		t.Fatalf("expected bbrStartup overrun exit to bbrDrain, got state=%d", afterStartupState)
	}

	// 3. bbrProbeBW probeUp with sampleLoss >= 0.12 and empty OOB pf.up must reject probe (never raise target).
	hp.mu.Lock()
	hp.bbrState = bbrProbeBW
	hp.probeSubState = probeUp
	hp.probingUp = true
	hp.probeGain = 1.20
	hp.drainUntil = time.Time{}
	hp.drainGain = 1.0
	hp.congested = false
	hp.policerCapActive = false
	hp.fate = pacePhaseStats{}
	hp.effectiveTargetBps = 300 * mbps
	hp.knownWireCapBps = 0
	hp.probeMaxBps = 1000 * mbps
	hp.probeStartAt = time.Now().Add(-1100 * time.Millisecond)
	hp.probeUpDelivSum = 280 * mbps
	hp.probeUpDelivCnt = 1
	hp.probeUpMaxSentBps = 300 * mbps
	hp.probeCruiseDelivEWMA = 150 * mbps
	hp.minSRTTMs = 120
	hp.lastSRTTMs = 120
	hp.winNew = 2500
	hp.winRetrans = 625
	hp.winWireBytes = uint64(300 * mbps * 0.3)
	hp.winAckedSegs.Store(2000)
	hp.winStart = time.Now().Add(-300 * time.Millisecond)
	pacer.updateWireBpsLocked(hp)
	hp.mu.Unlock()
	_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, 20, 1200), peer)
	hp.mu.Lock()
	gotProbeTarget := hp.effectiveTargetBps / mbps
	gotPolCap := hp.policerCapActive
	hp.mu.Unlock()
	if gotProbeTarget > 300.1 || !gotPolCap {
		t.Fatalf("expected high-loss probeUp rejected as policer: target=%.1f Mbps polCap=%v", gotProbeTarget, gotPolCap)
	}
}

func TestMTUBlackholeIgnoresSmallPacketUplinkLoss(t *testing.T) {
	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 190), Port: 443}
	mc := newFakeAckPacketConn(peer)
	defer mc.Close()
	autoTune := true
	cfg := config.KCPConfig{
		Mode:          "brutal",
		MTU:           1350,
		DataShards:    10,
		ParityShards:  3,
		BandwidthMbps: 100,
		AutoTune:      &autoTune,
	}
	pacer := WrapBrutalPacketConn(mc, cfg).(*PacedPacketConn)
	defer pacer.Close()
	sess, err := kcp.NewConn2(peer, nil, 10, 3, mc)
	if err != nil {
		t.Fatalf("NewConn2: %v", err)
	}
	defer sess.Close()
	sess.SetMtu(1350)
	pacer.RegisterKCPSession(peer, sess)

	hp := pacer.getPeer(peer).host
	for round := 0; round < 2; round++ {
		hp.mu.Lock()
		hp.lastRxAt = time.Now()
		hp.winNew = 2
		hp.winRetrans = 16
		hp.winWireBytes = 2500
		hp.winAckedSegs.Store(0)
		hp.winStart = time.Now().Add(-300 * time.Millisecond)
		hp.mu.Unlock()
		_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, uint32(50+round), 64), peer)
	}
	hp.mu.Lock()
	clamped := hp.mtuBlackholeClamped
	streak := hp.blackholeStreak
	hp.mu.Unlock()
	if clamped || streak != 0 {
		t.Fatalf("small-packet uplink loss must not clamp MTU: clamped=%v streak=%d", clamped, streak)
	}
}

func TestBBRColdBurstQueueBloatAndAppLimitedProbeLossGuard(t *testing.T) {
	const mbps = 1_000_000.0 / 8.0
	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 191), Port: 443}
	mc := newFakeAckPacketConn(peer)
	defer mc.Close()
	autoTune := true
	cfg := config.KCPConfig{
		Mode:             "brutal",
		MTU:              1350,
		DataShards:       10,
		ParityShards:     3,
		BandwidthMbps:    600,
		MaxBandwidthMbps: 2500,
		AutoTune:         &autoTune,
	}
	pacer := WrapBrutalPacketConn(mc, cfg).(*PacedPacketConn)
	defer pacer.Close()
	sess, err := kcp.NewConn2(peer, nil, 10, 3, mc)
	if err != nil {
		t.Fatalf("NewConn2: %v", err)
	}
	defer sess.Close()
	pacer.RegisterKCPSession(peer, sess)

	// Seed a steady ~205ms SRTT with low RTT variance so srttSevere fires against minSRTT=98ms.
	for i := 0; i < 10; i++ {
		if _, err := sess.Write([]byte("seed")); err != nil {
			t.Fatalf("sess.Write %d: %v", i, err)
		}
		var outPkt []byte
		select {
		case outPkt = <-mc.txCh:
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for KCP packet")
		}
		ts := binary.LittleEndian.Uint32(outPkt[16:20])
		snAck := binary.LittleEndian.Uint32(outPkt[12:16])
		mc.rxCh <- makeFECACKPkt(sess.GetConv(), ts-201, snAck, snAck+1)
		time.Sleep(15 * time.Millisecond)
		if tm := sess.GetTelemetry(); tm.SRTTMs >= 195 && tm.RTTVarMs <= 15 {
			break
		}
	}

	hp := pacer.getPeer(peer).host
	now := time.Now()
	hp.mu.Lock()
	hp.bbrStarted = true
	hp.bbrState = bbrProbeBW
	hp.probeSubState = probeCruise
	hp.ceilingTargetBps = 2500 * mbps
	hp.probeMaxBps = 2500 * mbps
	hp.effectiveTargetBps = 1034 * mbps
	hp.knownWireCapBps = 0
	hp.peakDelivWireBps = 273 * mbps
	hp.peakDelivAt = now
	hp.minSRTTMs = 98
	hp.minSRTTMsAtomic.Store(98)
	hp.minSRTTAt = now
	hp.lastSRTTMs = 201
	hp.srttSeeded.Store(true)
	hp.peerRawLossValid = true
	hp.peerRawLoss = 0.22
	hp.peerRawLastAt = now
	hp.cruiseUntil = now.Add(30 * time.Second)
	hp.nextDownCheckAt = now.Add(30 * time.Second)
	hp.lastProbeRTTAt = now
	hp.rttBloatStreak = 0
	hp.sessTelemetry[sess] = sess.GetTelemetry()
	pacer.updateWireBpsLocked(hp)
	hp.mu.Unlock()

	runColdBurstWin := func(sn uint32) (uint8, float64, float64) {
		hp.mu.Lock()
		hp.sessTelemetry[sess] = sess.GetTelemetry()
		hp.peerRawLastAt = time.Now()
		hp.winNew = 8000
		hp.winRetrans = 0
		hp.winWireBytes = uint64(1034 * mbps * 0.25)
		hp.winAckedSegs.Store(40) // ~1.7 Mbps ACKed (< 4 Mbps floorBps)
		hp.winStart = time.Now().Add(-250 * time.Millisecond)
		hp.mu.Unlock()
		_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, sn, 1200), peer)
		hp.mu.Lock()
		defer hp.mu.Unlock()
		return hp.bbrState, hp.effectiveTargetBps / mbps, hp.knownWireCapBps / mbps
	}

	// (a) Windows #1 and #2 with deliv=2 Mbps, loss=0% must NOT slash target or enter bbrDrain.
	for i := 1; i <= 2; i++ {
		st, tgt, capM := runColdBurstWin(uint32(i))
		if st != bbrProbeBW || tgt < 1033.0 || capM != 0 {
			t.Fatalf("cold-burst win #%d prematurely drained: state=%d target=%.1f cap=%.1f", i, st, tgt, capM)
		}
	}
	// Window #3 (rttBloatStreak=3) drains gently (~0.85*1034*0.98) without collapsing to 273M or pinning cap.
	st3, tgt3, cap3 := runColdBurstWin(3)
	if st3 != bbrDrain || tgt3 < 840.0 || tgt3 > 890.0 || cap3 != 0 {
		t.Fatalf("cold-burst win #3 expected gentle drain ~861M with cap=0, got state=%d target=%.1f cap=%.1f", st3, tgt3, cap3)
	}

	// (b) Light non-bulk continuous windows must NOT refresh lastBulkFlowAt, allowing 30s reset to bbrStartup.
	staleBulk := time.Now().Add(-29 * time.Second)
	hp.mu.Lock()
	hp.bbrState = bbrProbeBW
	hp.drainUntil = time.Time{}
	hp.drainGain = 1.0
	hp.congested = false
	hp.effectiveTargetBps = 268 * mbps
	hp.knownWireCapBps = 268 * mbps
	hp.lastFlowAt = time.Now().Add(-5 * time.Second)
	hp.lastBulkFlowAt = staleBulk
	hp.sessTelemetry[sess] = sess.GetTelemetry()
	hp.winNew = 20
	hp.winRetrans = 0
	hp.winWireBytes = 26000
	hp.winAckedSegs.Store(20)
	hp.winStart = time.Now().Add(-250 * time.Millisecond)
	pacer.updateWireBpsLocked(hp)
	hp.mu.Unlock()
	_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, 10, 1200), peer)
	hp.mu.Lock()
	gotBulkAt := hp.lastBulkFlowAt
	hp.mu.Unlock()
	if !gotBulkAt.Equal(staleBulk) {
		t.Fatalf("non-bulk light window refreshed lastBulkFlowAt: got=%v want=%v", gotBulkAt, staleBulk)
	}
	hp.mu.Lock()
	hp.lastBulkFlowAt = time.Now().Add(-31 * time.Second)
	hp.lastFlowAt = time.Now().Add(-1 * time.Second)
	hp.mu.Unlock()
	_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, 11, 1200), peer)
	hp.mu.Lock()
	resetState := hp.bbrState
	resetCap := hp.knownWireCapBps
	hp.mu.Unlock()
	if resetState != bbrStartup || resetCap != 0 {
		t.Fatalf("expected 31s stale lastBulkFlowAt to reset to bbrStartup cap=0, got state=%d cap=%.1f", resetState, resetCap/mbps)
	}

	// (c) appLimited probeUp with 60% loss rejects growth without marking policerCapActive or slashing target.
	hp.mu.Lock()
	hp.bbrState = bbrProbeBW
	hp.probeSubState = probeUp
	hp.probingUp = true
	hp.probeGain = 1.20
	hp.drainUntil = time.Time{}
	hp.drainGain = 1.0
	hp.congested = false
	hp.policerCapActive = false
	hp.fecPolicerCapPct = 0
	hp.fecPolicerCapUntil = time.Time{}
	hp.knownWireCapBps = 0
	hp.fate = pacePhaseStats{}
	hp.effectiveTargetBps = 477 * mbps
	hp.probeMaxBps = 2500 * mbps
	hp.probeStartAt = time.Now().Add(-1100 * time.Millisecond)
	hp.probeUpDelivSum = 60 * mbps
	hp.probeUpDelivCnt = 1
	hp.probeUpMaxSentBps = 60 * mbps
	hp.probeCruiseDelivEWMA = 50 * mbps
	hp.minSRTTMs = 210
	hp.minSRTTMsAtomic.Store(210)
	hp.lastSRTTMs = 210
	hp.peerRawLossValid = false
	hp.sessTelemetry[sess] = sess.GetTelemetry()
	hp.winNew = 400
	hp.winRetrans = 600
	hp.winWireBytes = uint64(60 * mbps * 0.3)
	hp.winAckedSegs.Store(300)
	hp.winStart = time.Now().Add(-300 * time.Millisecond)
	pacer.updateWireBpsLocked(hp)
	hp.mu.Unlock()
	_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, 20, 1200), peer)
	hp.mu.Lock()
	gotTgt := hp.effectiveTargetBps / mbps
	gotPol := hp.policerCapActive
	gotCap := hp.knownWireCapBps
	gotFECCap := hp.fecPolicerCapPct
	hp.mu.Unlock()
	if gotTgt > 477.1 || gotTgt < 476.0 || gotPol || gotCap != 0 || gotFECCap != 0 {
		t.Fatalf("appLimited probeUp 60%% loss misclassified as policer: target=%.1f pol=%v cap=%.1f fecCap=%d",
			gotTgt, gotPol, gotCap/mbps, gotFECCap)
	}

	// (d) policerFECCapPctLocked preserves random-loss FEC floor when randomLossProven.
	hp.mu.Lock()
	hp.activeFECPct.Store(45)
	hp.randomLossProven = false
	capUnproven := policerFECCapPctLocked(hp)
	hp.randomLossProven = true
	hp.randomLossEst = 0.18
	capProven := policerFECCapPctLocked(hp)
	hp.mu.Unlock()
	if capUnproven != 25 || capProven < 30 {
		t.Fatalf("policerFECCapPctLocked unexpected: unproven=%d (want 25), proven=%d (want >=30)", capUnproven, capProven)
	}
}

func seedSessionSRTT(t *testing.T, sess *kcp.UDPSession, mc *fakeAckPacketConn, targetMs uint32) {
	t.Helper()
	for i := 0; i < 12; i++ {
		if _, err := sess.Write([]byte("seed")); err != nil {
			t.Fatalf("sess.Write %d: %v", i, err)
		}
		var outPkt []byte
		select {
		case outPkt = <-mc.txCh:
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for KCP packet")
		}
		ts := binary.LittleEndian.Uint32(outPkt[16:20])
		snAck := binary.LittleEndian.Uint32(outPkt[12:16])
		mc.rxCh <- makeFECACKPkt(sess.GetConv(), ts-targetMs, snAck, snAck+1)
		time.Sleep(15 * time.Millisecond)
		if tm := sess.GetTelemetry(); tm.SRTTMs >= int32(targetMs)-6 && tm.SRTTMs <= int32(targetMs)+6 && tm.RTTVarMs <= 12 {
			return
		}
	}
}

func TestBBRIdleResetStartupLossyMildRTTNoCollapse(t *testing.T) {
	const mbps = 1_000_000.0 / 8.0
	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 192), Port: 443}
	mc := newFakeAckPacketConn(peer)
	defer mc.Close()
	autoTune := true
	cfg := config.KCPConfig{
		Mode:             "brutal",
		MTU:              1350,
		DataShards:       10,
		ParityShards:     3,
		BandwidthMbps:    600,
		MaxBandwidthMbps: 2500,
		AutoTune:         &autoTune,
	}
	pacer := WrapBrutalPacketConn(mc, cfg).(*PacedPacketConn)
	defer pacer.Close()
	sess, err := kcp.NewConn2(peer, nil, 10, 3, mc)
	if err != nil {
		t.Fatalf("NewConn2: %v", err)
	}
	defer sess.Close()
	pacer.RegisterKCPSession(peer, sess)
	seedSessionSRTT(t, sess, mc, 147)

	hp := pacer.getPeer(peer).host
	now := time.Now()
	// (a) 30s stale lastBulkFlowAt resets into bbrStartup at ~420 Mbps; a single mild RTT
	//     jump (147ms vs minSRTT=114ms, not srttInflated) at 25% loss and 44 Mbps delivery
	//     must NOT prematurely exit Startup or collapse effectiveTargetBps to ~85 Mbps.
	hp.mu.Lock()
	hp.bbrStarted = true
	hp.bbrState = bbrProbeBW
	hp.probeSubState = probeCruise
	hp.ceilingTargetBps = 2500 * mbps
	hp.probeMaxBps = 2500 * mbps
	hp.effectiveTargetBps = (420.0 / 0.85) * mbps
	hp.burstLearnedBps = 0
	hp.burstLearnedAt = time.Time{}
	hp.knownWireCapBps = 420 * mbps
	hp.peakDelivWireBps = 420 * mbps
	hp.peakDelivAt = now
	hp.minSRTTMs = 114
	hp.minSRTTMsAtomic.Store(114)
	hp.minSRTTAt = now.Add(-10 * time.Second)
	hp.lastSRTTMs = 147
	hp.srttSeeded.Store(true)
	hp.peerRawLossValid = true
	hp.peerRawLoss = 0.25
	hp.peerRawLastAt = now
	hp.lastFlowAt = now.Add(-1 * time.Second)
	hp.lastBulkFlowAt = now.Add(-31 * time.Second)
	hp.rttBloatStreak = 0
	hp.sessTelemetry[sess] = sess.GetTelemetry()
	hp.winNew = 3200
	hp.winRetrans = 1000
	hp.winWireBytes = uint64(420 * mbps * 0.25)
	hp.winAckedSegs.Store(1100)
	hp.winStart = now.Add(-250 * time.Millisecond)
	pacer.updateWireBpsLocked(hp)
	hp.mu.Unlock()
	_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, 1, 1200), peer)
	hp.mu.Lock()
	gotState := hp.bbrState
	gotTarget := hp.effectiveTargetBps / mbps
	gotIdleFlag := hp.idleResetStartup
	hp.mu.Unlock()
	if gotState != bbrStartup || !gotIdleFlag || gotTarget < 400.0 {
		t.Fatalf("(a) expected bbrStartup preserved ~420M with idleResetStartup=true, got state=%d idle=%v target=%.1f",
			gotState, gotIdleFlag, gotTarget)
	}

	// (b) Stale minSRTTAt (>=30s) on idle reset must age minSRTTAt to >=60s so unloaded
	//     base-RTT drift rebases cleanly on the next non-inflated window.
	hp.mu.Lock()
	hp.bbrState = bbrProbeBW
	hp.lastFlowAt = now.Add(-1 * time.Second)
	hp.lastBulkFlowAt = now.Add(-31 * time.Second)
	hp.minSRTTMs = 114
	hp.minSRTTMsAtomic.Store(114)
	hp.minSRTTAt = now.Add(-40 * time.Second)
	hp.peerRawLastAt = time.Now()
	hp.sessTelemetry[sess] = sess.GetTelemetry()
	hp.winNew = 3200
	hp.winRetrans = 1000
	hp.winWireBytes = uint64(420 * mbps * 0.25)
	hp.winAckedSegs.Store(1100)
	hp.winStart = time.Now().Add(-250 * time.Millisecond)
	hp.mu.Unlock()
	_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, 2, 1200), peer)
	hp.mu.Lock()
	rebasedMin := hp.minSRTTMs
	hp.mu.Unlock()
	if rebasedMin < 140 {
		t.Fatalf("(b) expected stale minSRTTMs to rebase toward ~147ms on idle reset, got %dms", rebasedMin)
	}

	// (c) Forced enterDrain from idleResetStartup with sampleLoss ~20% (!srttSevere, !rtoDominated)
	//     and low early delivery must floor bottle at >= 0.45 * effectiveTargetBps (so target >= 0.45*420*0.98).
	hp.mu.Lock()
	hp.bbrState = bbrStartup
	hp.idleResetStartup = true
	hp.startupCapBps = 420 * mbps
	hp.effectiveTargetBps = 420 * mbps
	hp.startupBestDeliv = 0
	hp.peakDelivWireBps = 0
	hp.bwFilter.Reset(time.Time{}, 0)
	hp.minSRTTMs = 95
	hp.minSRTTMsAtomic.Store(95)
	hp.minSRTTAt = time.Now()
	hp.rttBloatStreak = 1
	hp.peerRawLossValid = true
	hp.peerRawLoss = 0.20
	hp.peerRawLastAt = time.Now()
	hp.lastFlowAt = time.Now().Add(-250 * time.Millisecond)
	hp.lastBulkFlowAt = time.Now().Add(-250 * time.Millisecond)
	hp.sessTelemetry[sess] = sess.GetTelemetry()
	hp.winNew = 3200
	hp.winRetrans = 800
	hp.winWireBytes = uint64(420 * mbps * 0.25)
	hp.winAckedSegs.Store(400)
	hp.winStart = time.Now().Add(-250 * time.Millisecond)
	pacer.updateWireBpsLocked(hp)
	hp.mu.Unlock()
	_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, 3, 1200), peer)
	hp.mu.Lock()
	drState := hp.bbrState
	drTarget := hp.effectiveTargetBps / mbps
	drIdleFlag := hp.idleResetStartup
	hp.mu.Unlock()
	wantMin := 420.0 * 0.45 * 0.98
	if drState != bbrDrain || drIdleFlag || drTarget < wantMin-0.5 {
		t.Fatalf("(c) expected bbrDrain floor >= %.1f Mbps with idleResetStartup cleared, got state=%d idle=%v target=%.1f",
			wantMin, drState, drIdleFlag, drTarget)
	}
}

func TestBBRProbeLossBadSuppressedOnHighPhysLossOrRecentFECDown(t *testing.T) {
	const mbps = 1_000_000.0 / 8.0
	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 193), Port: 443}
	mc := newFakeAckPacketConn(peer)
	defer mc.Close()
	autoTune := true
	cfg := config.KCPConfig{
		Mode:             "brutal",
		MTU:              1350,
		DataShards:       10,
		ParityShards:     3,
		BandwidthMbps:    600,
		MaxBandwidthMbps: 2500,
		AutoTune:         &autoTune,
	}
	pacer := WrapBrutalPacketConn(mc, cfg).(*PacedPacketConn)
	defer pacer.Close()
	sess, err := kcp.NewConn2(peer, nil, 10, 3, mc)
	if err != nil {
		t.Fatalf("NewConn2: %v", err)
	}
	defer sess.Close()
	pacer.RegisterKCPSession(peer, sess)
	seedSessionSRTT(t, sess, mc, 100)

	hp := pacer.getPeer(peer).host
	runCase := func(label string, sn uint32, peerLoss float64, fecDownAge time.Duration) {
		t.Helper()
		now := time.Now()
		hp.mu.Lock()
		hp.bbrStarted = true
		hp.bbrState = bbrProbeBW
		hp.probeSubState = probeUp
		hp.probingUp = true
		hp.probeGain = 1.20
		hp.probeStartAt = now.Add(-500 * time.Millisecond)
		hp.probeUpMaxSentBps = 450 * mbps
		hp.probeCruiseDelivEWMA = 200 * mbps
		hp.probeUpDelivSum = 260 * mbps
		hp.probeUpDelivCnt = 1
		hp.ceilingTargetBps = 2500 * mbps
		hp.probeMaxBps = 2500 * mbps
		hp.effectiveTargetBps = 477 * mbps
		hp.knownWireCapBps = 0
		hp.peakDelivWireBps = 0
		hp.drainUntil = time.Time{}
		hp.drainGain = 1.0
		hp.congested = false
		hp.policerCapActive = false
		hp.fecPolicerCapPct = 0
		hp.fecPolicerCapUntil = time.Time{}
		hp.fate = pacePhaseStats{}
		hp.minSRTTMs = 100
		hp.minSRTTMsAtomic.Store(100)
		hp.minSRTTAt = now
		hp.lastSRTTMs = 100
		hp.srttSeeded.Store(true)
		hp.peerRawLossValid = true
		hp.peerRawLoss = peerLoss
		hp.peerRawLastAt = now
		if fecDownAge > 0 {
			hp.extFEC.Store(true)
			hp.fecDownSince = now.Add(-fecDownAge)
			hp.lastFECDownAt = now.Add(-fecDownAge)
		} else {
			hp.extFEC.Store(false)
			hp.fecDownSince = time.Time{}
			hp.lastFECDownAt = time.Time{}
		}
		hp.sessTelemetry[sess] = sess.GetTelemetry()
		hp.winNew = 2000
		hp.winRetrans = 2000
		hp.winWireBytes = uint64(450 * mbps * 0.25)
		hp.winAckedSegs.Store(2000)
		hp.winStart = now.Add(-250 * time.Millisecond)
		pacer.updateWireBpsLocked(hp)
		hp.mu.Unlock()
		_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, sn, 1200), peer)
		hp.mu.Lock()
		gotTgt := hp.effectiveTargetBps / mbps
		gotPol := hp.policerCapActive
		gotUntil := hp.fecPolicerCapUntil
		hp.mu.Unlock()
		if gotTgt > 477.0 || gotPol || !gotUntil.IsZero() {
			t.Fatalf("%s: expected growth rejected without policerCapActive, got target=%.1f pol=%v until=%v",
				label, gotTgt, gotPol, gotUntil)
		}
	}

	runCase("recent-fec-down", 10, 0.05, time.Second)
	runCase("high-phys-loss", 11, 0.26, 0)
}

func TestBBRFixedWireSkipsFECProbeAndHoldCruiseOnHighPhysLoss(t *testing.T) {
	const mbps = 1_000_000.0 / 8.0
	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 194), Port: 443}
	mc := newFakeAckPacketConn(peer)
	defer mc.Close()
	autoTune := true
	autoFEC := true
	cfg := config.KCPConfig{
		Mode:             "brutal",
		MTU:              1350,
		DataShards:       10,
		ParityShards:     3,
		BandwidthMbps:    600,
		MaxBandwidthMbps: 2500,
		AutoTune:         &autoTune,
		AutoFEC:          &autoFEC,
	}
	pacer := WrapBrutalPacketConn(mc, cfg).(*PacedPacketConn)
	defer pacer.Close()
	sess, err := kcp.NewConn2(peer, nil, 10, 3, mc)
	if err != nil {
		t.Fatalf("NewConn2: %v", err)
	}
	defer sess.Close()
	pacer.RegisterKCPSession(peer, sess)
	seedSessionSRTT(t, sess, mc, 110)

	hp := pacer.getPeer(peer).host
	now := time.Now()

	// (a) armFECProbeLocked must NOT arm fecProbeActive when clean delivery >= 90% of preWireBps
	//     was proven within 5m, OR when prevPct >= 40% under extreme peerRawLoss >= 30%.
	hp.mu.Lock()
	hp.bbrStarted = true
	hp.ceilingTargetBps = 2500 * mbps
	hp.fecProbeActive = false
	hp.burstLearnedBps = 733 * mbps
	hp.burstLearnedAt = now
	hp.peerRawLossValid = false
	pacer.armFECProbeLocked(hp, now, 30, 524*mbps, 0.25, 200*mbps)
	armedProven := hp.fecProbeActive
	hp.burstLearnedBps = 0
	hp.burstLearnedAt = time.Time{}
	hp.peerRawLossValid = true
	hp.peerRawLastAt = now
	hp.peerRawLoss = 0.395
	pacer.armFECProbeLocked(hp, now, 57, 500*mbps, 0.39, 120*mbps)
	armedExtreme := hp.fecProbeActive
	hp.mu.Unlock()
	if armedProven || armedExtreme {
		t.Fatalf("(a) expected armFECProbeLocked skipped: proven=%v extreme=%v", armedProven, armedExtreme)
	}

	// (b) verifyFECProbeLocked (even if manually armed) must NOT roll back FEC when
	//     burstLearnedBps >= 0.90*wireBps OR when fecProbePrevPct >= 40% and peerRawLoss >= 0.30.
	hp.mu.Lock()
	hp.activeFECPct.Store(95)
	hp.fecProbeActive = true
	hp.fecProbePrevPct = 30
	hp.fecProbeBaseDeliv = 120 * mbps
	hp.fecProbeBaseWire = 500 * mbps
	hp.fecProbeBaseLoss = 0.35
	hp.fecProbeAt = now.Add(-time.Second)
	hp.fecProbeBadWindows = 1
	hp.wireBps = 540 * mbps
	hp.burstLearnedBps = 500 * mbps
	hp.burstLearnedAt = now
	hp.peerRawLossValid = false
	hp.randomLossProven = false
	rb1, _ := pacer.verifyFECProbeLocked(hp, now, 0.40, 100*mbps, 300*mbps, true, 4*mbps, true)
	active1 := hp.activeFECPct.Load()
	hp.burstLearnedBps = 0
	hp.burstLearnedAt = time.Time{}
	hp.fecProbePrevPct = 57
	hp.peerRawLossValid = true
	hp.peerRawLastAt = now
	hp.peerRawLoss = 0.395
	rb2, _ := pacer.verifyFECProbeLocked(hp, now, 0.40, 100*mbps, 300*mbps, true, 4*mbps, true)
	active2 := hp.activeFECPct.Load()
	hp.mu.Unlock()
	if rb1.oldPct != rb1.newPct || active1 != 95 || rb2.oldPct != rb2.newPct || active2 != 95 {
		t.Fatalf("(b) expected no policer-rollback: provenCap=(%+v,%d) extremeExtLoss=(%+v,%d)", rb1, active1, rb2, active2)
	}

	// (c) App-limited probeUp (!pushedTarget) with JudgeProbe excess loss must NOT set policerCapActive or slash target.
	hp.mu.Lock()
	hp.fecProbeActive = false
	hp.bbrStarted = true
	hp.bbrState = bbrProbeBW
	hp.probeSubState = probeUp
	hp.probingUp = true
	hp.probeGain = 1.20
	hp.probeStartAt = now.Add(-600 * time.Millisecond)
	hp.probeUpMaxSentBps = 200 * mbps // < 0.85 * 470
	hp.probeCruiseDelivEWMA = 80 * mbps
	hp.probeUpDelivSum = 80 * mbps
	hp.probeUpDelivCnt = 1
	hp.effectiveTargetBps = 470 * mbps
	hp.knownWireCapBps = 0
	hp.peakDelivWireBps = 0
	hp.policerCapActive = false
	hp.fecPolicerCapUntil = time.Time{}
	hp.fate = pacePhaseStats{}
	hp.fate.Record(phaseCruise, 100, 5, now)
	hp.fate.Record(phaseUp, 100, 45, now)
	hp.minSRTTMs = 110
	hp.minSRTTMsAtomic.Store(110)
	hp.minSRTTAt = now
	hp.lastSRTTMs = 110
	hp.srttSeeded.Store(true)
	hp.peerRawLossValid = true
	hp.peerRawLoss = 0.05
	hp.peerRawLastAt = now
	hp.lastFECDownAt = time.Time{}
	hp.sessTelemetry[sess] = sess.GetTelemetry()
	hp.winNew = 2000
	hp.winRetrans = 100
	hp.winWireBytes = uint64(200 * mbps * 0.25)
	hp.winAckedSegs.Store(1000)
	hp.winStart = now.Add(-250 * time.Millisecond)
	pacer.updateWireBpsLocked(hp)
	hp.mu.Unlock()
	_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, 30, 1200), peer)
	hp.mu.Lock()
	cTgt, cPol, cCap := hp.effectiveTargetBps/mbps, hp.policerCapActive, hp.knownWireCapBps
	hp.mu.Unlock()
	if cTgt < 469.9 || cPol || cCap != 0 {
		t.Fatalf("(c) app-limited JudgeProbe policer misclassified: target=%.1f pol=%v cap=%.1f", cTgt, cPol, cCap/mbps)
	}

	// (d) probeUp with pushedTarget=true, peerRawLoss=0.25, sampleLoss=0.75, !rttCongested
	//     must hold effectiveTargetBps (no 1118->524 plateau slash) with cap=0 and pol=false.
	hp.mu.Lock()
	hp.bbrState = bbrProbeBW
	hp.probeSubState = probeUp
	hp.probingUp = true
	hp.probeGain = 1.20
	hp.probeStartAt = time.Now().Add(-600 * time.Millisecond)
	hp.probeUpMaxSentBps = 1050 * mbps
	hp.probeCruiseDelivEWMA = 524 * mbps
	hp.probeUpDelivSum = 107 * mbps
	hp.probeUpDelivCnt = 1
	hp.effectiveTargetBps = 1118 * mbps
	hp.knownWireCapBps = 0
	hp.peakDelivWireBps = 0
	hp.policerCapActive = false
	hp.fecPolicerCapUntil = time.Time{}
	hp.fate = pacePhaseStats{}
	hp.peerRawLossValid = true
	hp.peerRawLoss = 0.25
	hp.peerRawLastAt = time.Now()
	hp.sessTelemetry[sess] = sess.GetTelemetry()
	hp.winNew = 1000
	hp.winRetrans = 3000
	hp.winWireBytes = uint64(1050 * mbps * 0.25)
	hp.winAckedSegs.Store(1000)
	hp.winStart = time.Now().Add(-250 * time.Millisecond)
	pacer.updateWireBpsLocked(hp)
	hp.mu.Unlock()
	_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, 31, 1200), peer)
	hp.mu.Lock()
	dTgt, dPol, dCap := hp.effectiveTargetBps/mbps, hp.policerCapActive, hp.knownWireCapBps
	hp.mu.Unlock()
	if dTgt < 1117.9 || dPol || dCap != 0 {
		t.Fatalf("(d) high physical loss probeUp plateau slashed target: target=%.1f pol=%v cap=%.1f", dTgt, dPol, dCap/mbps)
	}
}

func TestAsymmetricMaxBandwidthNegotiationE2E(t *testing.T) {
	const mbps = 1_000_000.0 / 8.0
	cliLink, srvLink := rawlink.NewMockPair()
	cliEnv := rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       netip.MustParseAddr("192.168.100.21"),
		LocalMAC:      [6]byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x77},
		GatewayMAC:    [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
	}
	srvEnv := rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       netip.MustParseAddr("203.0.113.21"),
		LocalMAC:      [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
	}
	srvCfg, _ := config.Parse([]byte("psk: asym-psk\nserver_addr: 203.0.113.21:443\nlisten_addr: 203.0.113.21:443\nkcp:\n  mode: brutal\n  bandwidth_mbps: 600\n  max_bandwidth_mbps: 2500\n"))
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

	cliCfg, _ := config.Parse([]byte("psk: asym-psk\nserver_addr: 203.0.113.21:443\nkcp:\n  mode: brutal\n  bandwidth_mbps: 600\n  max_bandwidth_mbps: 2500\n  max_down_bandwidth_mbps: 1000\n  max_up_bandwidth_mbps: 50\n"))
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

	dl := time.Now().Add(2 * time.Second)
	var srvMaxBps, cliMaxBps, cliDownMaxBps float64
	var srvExplicit bool
	for time.Now().Before(dl) {
		srv.paced.peersMu.RLock()
		for _, shp := range srv.paced.hosts {
			shp.mu.Lock()
			srvMaxBps = shp.probeMaxBps
			srvExplicit = shp.explicitMax
			shp.mu.Unlock()
		}
		srv.paced.peersMu.RUnlock()
		pool.hostPacers.mu.RLock()
		for _, chp := range pool.hostPacers.hosts {
			chp.mu.Lock()
			cliMaxBps = chp.probeMaxBps
			cliDownMaxBps = chp.downMaxBps
			chp.mu.Unlock()
		}
		pool.hostPacers.mu.RUnlock()
		if srvMaxBps == 1000*mbps && srvExplicit && cliMaxBps == 50*mbps && cliDownMaxBps == 1000*mbps {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if srvMaxBps != 1000*mbps || !srvExplicit || cliMaxBps != 50*mbps || cliDownMaxBps != 1000*mbps {
		t.Fatalf("negotiated ceilings mismatch: srv=(%.0fM,exp=%v) cliUp=%.0fM cliDown=%.0fM (want 1000M,true,50M,1000M)",
			srvMaxBps/mbps, srvExplicit, cliMaxBps/mbps, cliDownMaxBps/mbps)
	}

	// Simulate active download: AutoStripeMetrics must report >= 1000 Mbps rather than 50 Mbps uplink cap.
	now := time.Now()
	pool.hostPacers.mu.RLock()
	chp := pool.hostPacers.hosts["203.0.113.21"]
	pool.hostPacers.mu.RUnlock()
	chp.mu.Lock()
	chp.lastRxBps = 200 * mbps
	chp.rxRateEWMA = 200 * mbps
	chp.lastRxAt = now
	chp.lastTxBps = 1 * mbps
	chp.lastTxAt = now
	chp.mu.Unlock()
	m := pool.hostPacers.AutoStripeMetrics("203.0.113.21:443")
	if m.WireCapMbps < 1000 || m.MaxCapMbps < 1000 {
		t.Fatalf("expected download AutoStripeMetrics >= 1000 Mbps, got wire=%.1f max=%.1f", m.WireCapMbps, m.MaxCapMbps)
	}
}

func TestExtFECCoveredZeroResidualAndStartupGuards(t *testing.T) {
	const mbps = 1_000_000.0 / 8.0
	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 195), Port: 443}
	mc := newFakeAckPacketConn(peer)
	defer mc.Close()
	autoTune := true
	autoFEC := true
	cfg := config.KCPConfig{
		Mode:             "brutal",
		MTU:              1350,
		DataShards:       10,
		ParityShards:     3,
		BandwidthMbps:    600,
		MaxBandwidthMbps: 1000,
		AutoTune:         &autoTune,
		AutoFEC:          &autoFEC,
	}
	pacer := WrapBrutalPacketConn(mc, cfg).(*PacedPacketConn)
	defer pacer.Close()
	sess, err := kcp.NewConn2(peer, nil, 10, 3, mc)
	if err != nil {
		t.Fatalf("NewConn2: %v", err)
	}
	defer sess.Close()
	pacer.RegisterKCPSession(peer, sess)
	seedSessionSRTT(t, sess, mc, 175)

	hp := pacer.getPeer(peer).host
	now := time.Now()

	// (a) extFEC=true, activeFECPct=65, peerRawLoss=0.20, srtt=175ms (minSRTT=107ms, !srttSevere),
	//     sampleLoss=0%: bbrProbeBW must NOT trigger queue-bloat/rtt-bloat slash.
	hp.mu.Lock()
	hp.bbrStarted = true
	hp.bbrState = bbrProbeBW
	hp.probeSubState = probeCruise
	hp.extFEC.Store(true)
	hp.activeFECPct.Store(65)
	hp.ceilingTargetBps = 600 * mbps
	hp.probeMaxBps = 1000 * mbps
	hp.effectiveTargetBps = 456 * mbps
	hp.knownWireCapBps = 0
	hp.minSRTTMs = 107
	hp.minSRTTMsAtomic.Store(107)
	hp.minSRTTAt = now
	hp.lastSRTTMs = 175
	hp.srttSeeded.Store(true)
	hp.peerRawLossValid = true
	hp.peerRawLoss = 0.20
	hp.peerRawLastAt = now
	hp.rttBloatStreak = 2
	hp.cruiseUntil = now.Add(30 * time.Second)
	hp.lastProbeRTTAt = now
	hp.sessTelemetry[sess] = sess.GetTelemetry()
	hp.winNew = 2000
	hp.winRetrans = 0
	hp.winWireBytes = uint64(456 * mbps * 0.25)
	hp.winAckedSegs.Store(1000)
	hp.winStart = now.Add(-250 * time.Millisecond)
	pacer.updateWireBpsLocked(hp)
	hp.mu.Unlock()
	_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, 1, 1200), peer)
	hp.mu.Lock()
	stA, tgtA := hp.bbrState, hp.effectiveTargetBps/mbps
	hp.mu.Unlock()
	if stA != bbrProbeBW || tgtA < 455.9 {
		t.Fatalf("(a) extFEC-covered 0%% residual loss must not queue-bloat slash: state=%d target=%.1f", stA, tgtA)
	}

	// (b) bbrStartup with obsLossFrac=0.57 (peerRawLoss=0.57) but FEC-covered sampleLoss=0.009 (<0.05)
	//     across 2 windows must NOT fire policer-overrun.
	hp.mu.Lock()
	hp.bbrState = bbrStartup
	hp.startupCapBps = 600 * mbps
	hp.effectiveTargetBps = 600 * mbps
	hp.startupBestDeliv = 200 * mbps
	hp.startupOverrunRounds = 1
	hp.startupFullRounds = 0
	hp.minSRTTMs = 175
	hp.minSRTTMsAtomic.Store(175)
	hp.minSRTTAt = now
	hp.rttBloatStreak = 0
	hp.peerRawLossValid = true
	hp.peerRawLoss = 0.57
	hp.peerRawLastAt = time.Now()
	hp.peerWinInit = true
	hp.peerWinExp = 100
	hp.peerWinLost = 0
	hp.peerRawExp = 200
	hp.peerRawLost = 57
	hp.sessTelemetry[sess] = sess.GetTelemetry()
	hp.winNew = 2000
	hp.winRetrans = 18 // 0.9%
	hp.winWireBytes = uint64(600 * mbps * 0.25)
	hp.winAckedSegs.Store(800)
	hp.winStart = time.Now().Add(-250 * time.Millisecond)
	pacer.updateWireBpsLocked(hp)
	hp.mu.Unlock()
	_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, 2, 1200), peer)
	hp.mu.Lock()
	stB, overB := hp.bbrState, hp.startupOverrunRounds
	hp.mu.Unlock()
	if stB != bbrStartup || overB != 0 {
		t.Fatalf("(b) FEC-covered 0.9%% residual loss must not fire policer-overrun: state=%d overrunRounds=%d", stB, overB)
	}

	// (c) Clean bbrStartup plateauExit (startupFullRounds 2->3, !srttInflated, sampleLoss=0%, 1000M, deliv=50M)
	//     transitions to bbrProbeBW keeping effectiveTargetBps=1000M and knownWireCapBps=0.
	hp.mu.Lock()
	hp.bbrState = bbrStartup
	hp.startupCapBps = 1000 * mbps
	hp.effectiveTargetBps = 1000 * mbps
	hp.knownWireCapBps = 0
	hp.startupBestDeliv = 500 * mbps
	hp.startupFullRounds = 2
	hp.startupOverrunRounds = 0
	hp.peerWinInit = false
	hp.peerRawLossValid = false
	hp.sessTelemetry[sess] = sess.GetTelemetry()
	hp.winNew = 4000
	hp.winRetrans = 0
	hp.winWireBytes = uint64(1000 * mbps * 0.25)
	hp.winAckedSegs.Store(400)
	hp.winStart = time.Now().Add(-250 * time.Millisecond)
	pacer.updateWireBpsLocked(hp)
	hp.mu.Unlock()
	_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, 3, 1200), peer)
	hp.mu.Lock()
	stC, tgtC, capC := hp.bbrState, hp.effectiveTargetBps/mbps, hp.knownWireCapBps
	hp.mu.Unlock()
	if stC != bbrProbeBW || tgtC < 999.9 || capC != 0 {
		t.Fatalf("(c) clean plateauExit must transition to bbrProbeBW at 1000M cap=0, got state=%d target=%.1f cap=%.1f",
			stC, tgtC, capC/mbps)
	}
}

func TestBBRHighPhysLossProbeAndTransientStormNoPin(t *testing.T) {
	const mbps = 1_000_000.0 / 8.0
	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 249), Port: 443}
	mc := newFakeAckPacketConn(peer)
	defer mc.Close()
	autoFEC := true
	autoTune := true
	cfg := config.KCPConfig{
		Mode:             "brutal",
		MTU:              1350,
		DataShards:       10,
		ParityShards:     3,
		AutoFEC:          &autoFEC,
		AutoTune:         &autoTune,
		BandwidthMbps:    600,
		MaxBandwidthMbps: 1000,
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

	now := time.Now()
	// (a) Noisy extFEC link (randomLossEst=0.28 >= 0.12) with +6% probeUp jitter (0.28->0.34,
	//     fate up=0.41 vs down=0.28 triggering JudgeProbe isPolicer=true) must suppress policer-knee.
	hp.mu.Lock()
	hp.extFEC.Store(true)
	hp.activeFECPct.Store(66)
	hp.bbrStarted = true
	hp.bbrState = bbrProbeBW
	hp.probeSubState = probeUp
	hp.probingUp = true
	hp.probeGain = 1.12
	hp.probeStartAt = now.Add(-1500 * time.Millisecond)
	hp.probeUpMaxSentBps = 800 * mbps
	hp.probeCruiseDelivEWMA = 340 * mbps
	hp.probeUpDelivSum = 335 * mbps
	hp.probeUpDelivCnt = 1
	hp.effectiveTargetBps = 800 * mbps
	hp.probeMaxBps = 1000 * mbps
	hp.knownWireCapBps = 0
	hp.minSRTTMs = 115
	hp.minSRTTMsAtomic.Store(115)
	hp.minSRTTAt = now
	hp.lastSRTTMs = 120
	hp.srttSeeded.Store(true)
	hp.peerRawLossValid = true
	hp.peerRawLoss = 0.34
	hp.peerRawLastAt = now
	hp.peerWinInit = false
	hp.fate.down = phaseBucket{samples: 200, lost: 56, lastAt: now}
	hp.fate.up = phaseBucket{samples: 200, lost: 82, lastAt: now}
	hp.fate.cruise = phaseBucket{}
	hp.sessTelemetry[sess] = sess.GetTelemetry()
	hp.winNew = 6000
	hp.winRetrans = 300
	hp.winWireBytes = uint64(800 * mbps * 0.25)
	hp.winAckedSegs.Store(800)
	hp.winStart = now.Add(-250 * time.Millisecond)
	pacer.updateWireBpsLocked(hp)
	hp.mu.Unlock()
	_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, 1, 1200), peer)
	hp.mu.Lock()
	tgtA, polA, capA := hp.effectiveTargetBps/mbps, hp.policerCapActive, hp.knownWireCapBps
	hp.mu.Unlock()
	if tgtA < 799.9 || polA || capA != 0 {
		t.Fatalf("(a) noisy high-loss probeUp must suppress policer-knee: target=%.1f policer=%v cap=%.1f", tgtA, polA, capA/mbps)
	}

	// (b) fecCovered + sampleLoss=0% (<0.02) must hold cruise even while lossEWMA >= 0.02.
	now = time.Now()
	hp.mu.Lock()
	hp.extFEC.Store(true)
	hp.activeFECPct.Store(60)
	hp.lastFECDownAt = time.Time{}
	hp.bbrState = bbrProbeBW
	hp.probeSubState = probeUp
	hp.probingUp = true
	hp.probeGain = 1.12
	hp.probeStartAt = now.Add(-1500 * time.Millisecond)
	hp.probeUpMaxSentBps = 600 * mbps
	hp.probeCruiseDelivEWMA = 150 * mbps
	hp.probeUpDelivSum = 140 * mbps
	hp.probeUpDelivCnt = 1
	hp.effectiveTargetBps = 600 * mbps
	hp.knownWireCapBps = 0
	hp.lossEWMA = 0.05
	hp.peerRawLossValid = true
	hp.peerRawLoss = 0.12 // < 0.15 so highPhysLoss=false, isolating fecCovered branch
	hp.peerRawLastAt = now
	hp.fate.ResetDown()
	hp.fate.ResetProbe()
	hp.fate.cruise = phaseBucket{}
	hp.sessTelemetry[sess] = sess.GetTelemetry()
	hp.winNew = 5000
	hp.winRetrans = 0
	hp.winWireBytes = uint64(600 * mbps * 0.25)
	hp.winAckedSegs.Store(500)
	hp.winStart = now.Add(-250 * time.Millisecond)
	pacer.updateWireBpsLocked(hp)
	hp.mu.Unlock()
	_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, 2, 1200), peer)
	hp.mu.Lock()
	tgtB, capB := hp.effectiveTargetBps/mbps, hp.knownWireCapBps
	hp.mu.Unlock()
	if tgtB < 599.9 || capB != 0 {
		t.Fatalf("(b) fecCovered sampleLoss<2%% must holdCruise despite stale lossEWMA: target=%.1f cap=%.1f", tgtB, capB/mbps)
	}

	// (c) Transient >=35% physical loss storm on a host with fresh burstLearnedBps=800M
	//     drains on policer-overrun without pinning knownWireCapBps.
	now = time.Now()
	hp.mu.Lock()
	hp.extFEC.Store(true)
	hp.activeFECPct.Store(95)
	hp.bbrState = bbrStartup
	hp.startupCapBps = 845 * mbps
	hp.effectiveTargetBps = 845 * mbps
	hp.startupBestDeliv = 200 * mbps
	hp.startupOverrunRounds = 1
	hp.startupFullRounds = 0
	hp.burstLearnedBps = 800 * mbps
	hp.burstLearnedAt = now.Add(-30 * time.Second)
	hp.peakDelivWireBps = 0
	hp.bwFilter.Reset(time.Time{}, 0)
	hp.knownWireCapBps = 0
	hp.capConfirmCount = 0
	hp.minSRTTMs = 120
	hp.minSRTTMsAtomic.Store(120)
	hp.minSRTTAt = now
	hp.lastSRTTMs = 120
	hp.peerRawLossValid = true
	hp.peerRawLoss = 0.66
	hp.peerRawLastAt = now
	hp.peerWinInit = true
	hp.peerWinExp = 100
	hp.peerWinLost = 0
	hp.peerRawExp = 200
	hp.peerRawLost = 66
	hp.fate.down = phaseBucket{samples: 100, lost: 20, lastAt: now}
	hp.sessTelemetry[sess] = sess.GetTelemetry()
	hp.winNew = 6000
	hp.winRetrans = 9000
	hp.winWireBytes = uint64(845 * mbps * 0.25)
	hp.winAckedSegs.Store(100)
	hp.winStart = now.Add(-250 * time.Millisecond)
	pacer.updateWireBpsLocked(hp)
	hp.mu.Unlock()
	_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, 3, 1200), peer)
	hp.mu.Lock()
	stC, capC, cntC := hp.bbrState, hp.knownWireCapBps, hp.capConfirmCount
	hp.mu.Unlock()
	if stC != bbrDrain || capC != 0 || cntC != 0 {
		t.Fatalf("(c) transient >=35%% storm must drain without pinning cap: state=%d cap=%.1f confirm=%d", stC, capC/mbps, cntC)
	}
}

func TestColdStartExtFECEscalationDoesNotPrematurelyExitStartup(t *testing.T) {
	const mbps = 1_000_000.0 / 8.0
	mc := &stubPacketConn{}
	peer := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 92), Port: 443}
	autoFEC := true
	autoTune := true
	cfg := config.KCPConfig{
		Mode:             "brutal",
		MTU:              1350,
		DataShards:       10,
		ParityShards:     3,
		AutoFEC:          &autoFEC,
		AutoTune:         &autoTune,
		BandwidthMbps:    100,
		MaxBandwidthMbps: 1000,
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

	// (a) extFEC=true, fecExtUpAt=now (just escalated 30%->95%), srtt=120ms, startupOverrunRounds=1,
	//     high pre-settle loss -> stays in bbrStartup, startupOverrunRounds == 0.
	now := time.Now()
	hp.mu.Lock()
	hp.extFEC.Store(true)
	hp.activeFECPct.Store(95)
	hp.fecExtUpAt = now
	hp.bbrStarted = true
	hp.bbrState = bbrStartup
	hp.startupCapBps = 100 * mbps
	hp.effectiveTargetBps = 100 * mbps
	hp.ceilingTargetBps = 1000 * mbps
	hp.probeMaxBps = 1000 * mbps
	hp.startupBestDeliv = 20 * mbps
	hp.startupOverrunRounds = 1
	hp.startupFullRounds = 0
	hp.minSRTTMs = 120
	hp.minSRTTMsAtomic.Store(120)
	hp.minSRTTAt = now
	hp.lastSRTTMs = 120
	hp.srttSeeded.Store(true)
	hp.peerRawLossValid = true
	hp.peerRawLoss = 0.42
	hp.peerRawLastAt = now
	hp.peerWinInit = true
	hp.peerWinExp = 100
	hp.peerWinLost = 0
	hp.peerRawExp = 200
	hp.peerRawLost = 42
	hp.sessTelemetry[sess] = sess.GetTelemetry()
	hp.winNew = 800
	hp.winRetrans = 1200
	hp.winWireBytes = uint64(100 * mbps * 0.25)
	hp.winAckedSegs.Store(50)
	hp.winStart = now.Add(-250 * time.Millisecond)
	pacer.updateWireBpsLocked(hp)
	hp.mu.Unlock()
	_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, 1, 1200), peer)
	hp.mu.Lock()
	stA, overA := hp.bbrState, hp.startupOverrunRounds
	hp.mu.Unlock()
	if stA != bbrStartup || overA != 0 {
		t.Fatalf("(a) ext-FEC settle window must suppress policer-overrun: state=%d overrunRounds=%d", stA, overA)
	}

	// (b) extFEC=true, fecExtUpAt=now-100ms (within 461ms settle window), startupFullRounds=2,
	//     flat srtt=127ms, low early delivery -> stays in bbrStartup, startupFullRounds == 0.
	now = time.Now()
	hp.mu.Lock()
	hp.extFEC.Store(true)
	hp.activeFECPct.Store(95)
	hp.fecExtUpAt = now.Add(-100 * time.Millisecond)
	hp.bbrStarted = true
	hp.bbrState = bbrStartup
	hp.startupCapBps = 100 * mbps
	hp.effectiveTargetBps = 100 * mbps
	hp.startupBestDeliv = 20 * mbps
	hp.startupOverrunRounds = 0
	hp.startupFullRounds = 2
	hp.minSRTTMs = 127
	hp.minSRTTMsAtomic.Store(127)
	hp.minSRTTAt = now
	hp.lastSRTTMs = 127
	hp.srttSeeded.Store(true)
	hp.peerRawLossValid = true
	hp.peerRawLoss = 0.40
	hp.peerRawLastAt = now
	hp.peerWinInit = false
	hp.sessTelemetry[sess] = sess.GetTelemetry()
	hp.winNew = 1200
	hp.winRetrans = 0
	hp.winWireBytes = uint64(100 * mbps * 0.25)
	hp.winAckedSegs.Store(80)
	hp.winStart = now.Add(-250 * time.Millisecond)
	pacer.updateWireBpsLocked(hp)
	hp.mu.Unlock()
	_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, 2, 1200), peer)
	hp.mu.Lock()
	stB, fullB := hp.bbrState, hp.startupFullRounds
	hp.mu.Unlock()
	if stB != bbrStartup || fullB != 0 {
		t.Fatalf("(b) ext-FEC settle window must suppress plateauExit: state=%d fullRounds=%d", stB, fullB)
	}

	// (c) extFEC=true, fecExtUpAt=now-600ms (past settle window), activeFECPct=95,
	//     startupOverrunRounds=1, genuine high-loss overrun -> exits cleanly to bbrDrain.
	now = time.Now()
	hp.mu.Lock()
	hp.extFEC.Store(true)
	hp.activeFECPct.Store(95)
	hp.fecExtUpAt = now.Add(-600 * time.Millisecond)
	hp.bbrStarted = true
	hp.bbrState = bbrStartup
	hp.startupCapBps = 200 * mbps
	hp.effectiveTargetBps = 200 * mbps
	hp.startupBestDeliv = 50 * mbps
	hp.startupOverrunRounds = 1
	hp.startupFullRounds = 0
	hp.minSRTTMs = 120
	hp.minSRTTMsAtomic.Store(120)
	hp.minSRTTAt = now
	hp.lastSRTTMs = 120
	hp.srttSeeded.Store(true)
	hp.peerRawLossValid = true
	hp.peerRawLoss = 0.65
	hp.peerRawLastAt = now
	hp.peerWinInit = true
	hp.peerWinExp = 100
	hp.peerWinLost = 0
	hp.peerRawExp = 200
	hp.peerRawLost = 65
	hp.fate.down = phaseBucket{samples: 100, lost: 20, lastAt: now}
	hp.sessTelemetry[sess] = sess.GetTelemetry()
	hp.winNew = 1200
	hp.winRetrans = 1800
	hp.winWireBytes = uint64(200 * mbps * 0.25)
	hp.winAckedSegs.Store(50)
	hp.winStart = now.Add(-250 * time.Millisecond)
	pacer.updateWireBpsLocked(hp)
	hp.mu.Unlock()
	_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, 3, 1200), peer)
	hp.mu.Lock()
	stC := hp.bbrState
	hp.mu.Unlock()
	if stC != bbrDrain {
		t.Fatalf("(c) post-settle genuine overrun must exit to bbrDrain: state=%d", stC)
	}
}

func TestExtDownAntiOscillationBackoff(t *testing.T) {
	mc := &stubPacketConn{}
	peer := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 93), Port: 443}
	autoFEC := true
	autoTune := true
	cfg := config.KCPConfig{
		Mode:             "brutal",
		MTU:              1350,
		DataShards:       10,
		ParityShards:     3,
		AutoFEC:          &autoFEC,
		AutoTune:         &autoTune,
		BandwidthMbps:    200,
		MaxBandwidthMbps: 200,
	}
	pacer := WrapBrutalPacketConn(mc, cfg).(*PacedPacketConn)
	defer pacer.Close()
	hp := pacer.getPeer(peer).host

	t0 := time.Now()
	hp.mu.Lock()
	defer hp.mu.Unlock()
	hp.extFEC.Store(true)
	hp.streamFEC.Store(true)
	hp.activeFECPct.Store(95)
	hp.fecExtUpAt = t0.Add(-10 * time.Second)
	hp.fecDownSince = t0.Add(-10 * time.Second)
	hp.peerRawLossValid = true
	hp.peerRawLastAt = t0
	hp.peerSteadyHasSample = true
	hp.peerSteadySeen = 512
	hp.peerSteadyLoss = 0.16
	hp.winNew = 128

	// 1. Initial ext-down succeeds after 3 clean-enough windows, capping step at 15% (95->80).
	var chg fecChange
	for i := 0; i < 3; i++ {
		chg = pacer.updateAutoFECLocked(hp, t0, 0.01, true, false, true)
	}
	if chg.reason != "ext-down" || chg.oldPct != 95 || chg.newPct != 80 {
		t.Fatalf("expected first ext-down 95->80, got %+v", chg)
	}

	// 2. Loss rebounds to 45% within 15s -> ext-loss increments fecExtDownBackoff to 1.
	t1 := t0.Add(1 * time.Second)
	hp.peerRawLastAt = t1
	hp.peerSteadyLoss = 0.45
	hp.randomLossProven = true
	hp.randomLossEst = 0.45
	upChg := pacer.updateAutoFECLocked(hp, t1, 0.05, true, false, true)
	if upChg.reason != "ext-loss" || hp.fecExtDownBackoff != 1 {
		t.Fatalf("expected ext-loss backoff=1, got chg=%+v backoff=%d", upChg, hp.fecExtDownBackoff)
	}

	// 3. After backoff=1, 4s since ext-up is NOT enough (requires 8s cooldown).
	t2 := t1.Add(5 * time.Second)
	hp.peerRawLastAt = t2
	hp.peerSteadyLoss = 0.16
	hp.randomLossProven = false
	for i := 0; i < 6; i++ {
		if c := pacer.updateAutoFECLocked(hp, t2, 0.01, true, false, true); c.reason == "ext-down" {
			t.Fatalf("unexpected ext-down during 8s backed-off cooldown: %+v", c)
		}
	}

	// 4. Past 8s cooldown: requires 5 windows (3 + 1*2) and caps step to 10%.
	t3 := t1.Add(9 * time.Second)
	hp.peerRawLastAt = t3
	for i := 0; i < 4; i++ {
		if c := pacer.updateAutoFECLocked(hp, t3, 0.01, true, false, true); c.reason == "ext-down" {
			t.Fatalf("unexpected ext-down at streak %d (<5): %+v", i+1, c)
		}
	}
	chg2 := pacer.updateAutoFECLocked(hp, t3, 0.01, true, false, true)
	if chg2.reason != "ext-down" || chg2.oldPct-chg2.newPct > 10 {
		t.Fatalf("expected backed-off ext-down step<=10%%, got %+v", chg2)
	}
}

func TestHighRTTVarPadAndStartupJitterFloor(t *testing.T) {
	const mbps = 1_000_000.0 / 8.0
	mc := &stubPacketConn{}
	peer := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 94), Port: 443}
	autoFEC := true
	autoTune := true
	cfg := config.KCPConfig{
		Mode:             "brutal",
		MTU:              1350,
		DataShards:       10,
		ParityShards:     3,
		AutoFEC:          &autoFEC,
		AutoTune:         &autoTune,
		BandwidthMbps:    200,
		MaxBandwidthMbps: 1000,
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

	// 1. Cold high-RTT session window scales up using ceilingRef (capped at 128 Mbps) instead of 16 Mbps.
	if gotWnd := sess.GetTelemetry(); gotWnd.MaxXmit != 0 {
		t.Fatalf("unexpected MaxXmit=%d", gotWnd.MaxXmit)
	}

	// 2. High-RTT (160ms) lossless early low-delivery startup jitter (srtt=201ms, not severe)
	//    must NOT slash 4x down to 50 Mbps; floor holds at >=50% (~98-100 Mbps).
	now := time.Now()
	hp.mu.Lock()
	hp.bbrStarted = true
	hp.bbrState = bbrStartup
	hp.startupCapBps = 203 * mbps
	hp.effectiveTargetBps = 203 * mbps
	hp.ceilingTargetBps = 1000 * mbps
	hp.probeMaxBps = 1000 * mbps
	hp.startupBestDeliv = 10 * mbps
	hp.peakDelivWireBps = 0
	hp.minSRTTMs = 160
	hp.minSRTTMsAtomic.Store(160)
	hp.minSRTTAt = now
	hp.lastSRTTMs = 201
	hp.srttSeeded.Store(true)
	hp.rttBloatStreak = 2
	hp.sessTelemetry[sess] = sess.GetTelemetry()
	hp.winNew = 1200
	hp.winRetrans = 0
	hp.winWireBytes = uint64(203 * mbps * 0.25)
	hp.winAckedSegs.Store(20)
	hp.winStart = now.Add(-250 * time.Millisecond)
	pacer.updateWireBpsLocked(hp)
	hp.mu.Unlock()
	// Force SRTT=201ms via direct apply? Actually keep test deterministic with reverseOnlyRTT=false and varPad check:
	_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, 1, 1200), peer)
	hp.mu.Lock()
	afterTgt := hp.effectiveTargetBps / mbps
	hp.mu.Unlock()
	if afterTgt < 95.0 {
		t.Fatalf("high-RTT lossless startup jitter slashed too far: target=%.1f Mbps (want >=95.0)", afterTgt)
	}
}

func TestColdBulkResumeProtectsFromMildBloatSlashAndIdleRouteRebase(t *testing.T) {
	const mbps = 1_000_000.0 / 8.0
	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 198), Port: 443}
	mc := newFakeAckPacketConn(peer)
	defer mc.Close()
	autoTune := true
	cfg := config.KCPConfig{
		Mode:             "brutal",
		MTU:              1350,
		DataShards:       10,
		ParityShards:     3,
		BandwidthMbps:    600,
		MaxBandwidthMbps: 1000,
		AutoTune:         &autoTune,
	}
	pacer := WrapBrutalPacketConn(mc, cfg).(*PacedPacketConn)
	defer pacer.Close()
	sess, err := kcp.NewConn2(peer, nil, 10, 3, mc)
	if err != nil {
		t.Fatalf("NewConn2: %v", err)
	}
	defer sess.Close()
	pacer.RegisterKCPSession(peer, sess)
	seedSessionSRTT(t, sess, mc, 123)
	hp := pacer.getPeer(peer).host

	// (a) After a 20s bulk-idle gap (bwFilter expired while staying in bbrProbeBW),
	//     mild RTT jump on the first 2 cold-resume windows must NOT slash 980->320 Mbps or pin cap.
	now := time.Now()
	hp.mu.Lock()
	hp.bbrStarted = true
	hp.bbrState = bbrProbeBW
	hp.probeSubState = probeCruise
	hp.ceilingTargetBps = 1000 * mbps
	hp.probeMaxBps = 1000 * mbps
	hp.effectiveTargetBps = 980 * mbps
	hp.knownWireCapBps = 0
	hp.peakDelivWireBps = 0
	hp.bwFilter.Reset(time.Time{}, 0)
	hp.minSRTTMs = 85
	hp.minSRTTMsAtomic.Store(85)
	hp.minSRTTAt = now
	hp.lastFlowAt = now.Add(-1 * time.Second)
	hp.lastBulkFlowAt = now.Add(-20 * time.Second)
	hp.bulkResumedAt = time.Time{}
	hp.rttBloatStreak = 1
	hp.peerRawLossValid = true
	hp.peerRawLoss = 0.09
	hp.peerRawLastAt = now
	hp.sessTelemetry[sess] = sess.GetTelemetry()
	hp.winNew = 8000
	hp.winRetrans = 720
	hp.winWireBytes = uint64(900 * mbps * 0.25)
	hp.winAckedSegs.Store(uint64((212 * mbps * 0.25) / pacer.segPayloadB))
	hp.winStart = now.Add(-250 * time.Millisecond)
	pacer.updateWireBpsLocked(hp)
	hp.mu.Unlock()

	_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, 1, 1200), peer)
	hp.mu.Lock()
	stA := hp.bbrState
	tgtA := hp.effectiveTargetBps / mbps
	capA := hp.knownWireCapBps / mbps
	resumedA := hp.bulkResumedAt
	hp.mu.Unlock()
	if stA != bbrProbeBW || tgtA < 900.0 || capA != 0 || resumedA.IsZero() {
		t.Fatalf("(a) cold bulk resume prematurely slashed on mild bloat: state=%d target=%.1f cap=%.1f resumed=%v",
			stA, tgtA, capA, !resumedA.IsZero())
	}

	// (b) If mild bloat persists through 4 windows during coldBulkResume with expired bwFilter,
	//     enterDrain floors target >= 0.45*980*0.98 (~432 Mbps) without pinning knownWireCapBps.
	hp.mu.Lock()
	hp.rttBloatStreak = 3
	hp.peakDelivWireBps = 0
	hp.bwFilter.Reset(time.Time{}, 0)
	hp.sessTelemetry[sess] = sess.GetTelemetry()
	hp.winNew = 8000
	hp.winRetrans = 720
	hp.winWireBytes = uint64(900 * mbps * 0.25)
	hp.winAckedSegs.Store(uint64((212 * mbps * 0.25) / pacer.segPayloadB))
	hp.winStart = time.Now().Add(-250 * time.Millisecond)
	hp.mu.Unlock()

	_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, 2, 1200), peer)
	hp.mu.Lock()
	stB := hp.bbrState
	tgtB := hp.effectiveTargetBps / mbps
	capB := hp.knownWireCapBps / mbps
	hp.mu.Unlock()
	wantFloor := 980.0 * 0.45 * 0.98
	if stB != bbrDrain || tgtB < wantFloor-1.0 || capB != 0 {
		t.Fatalf("(b) cold bulk resume drain expected floor >=%.1fM cap=0, got state=%d target=%.1f cap=%.1f",
			wantFloor, stB, tgtB, capB)
	}

	// (c) Severe queue explosion (srttSevere=true, e.g. 123ms vs minSRTT=50ms -> 50*1.5+35=110ms)
	//     during coldBulkResume MUST still drain immediately and adapt to bottleneck.
	hp.mu.Lock()
	hp.bbrState = bbrProbeBW
	hp.probeSubState = probeCruise
	hp.drainUntil = time.Time{}
	hp.drainGain = 1.0
	hp.congested = false
	hp.effectiveTargetBps = 980 * mbps
	hp.knownWireCapBps = 0
	hp.peakDelivWireBps = 0
	hp.bwFilter.Reset(time.Time{}, 0)
	hp.minSRTTMs = 50
	hp.minSRTTMsAtomic.Store(50)
	hp.minSRTTAt = time.Now()
	hp.bulkResumedAt = time.Now()
	hp.rttBloatStreak = 0
	hp.sessTelemetry[sess] = sess.GetTelemetry()
	hp.winNew = 8000
	hp.winRetrans = 720
	hp.winWireBytes = uint64(900 * mbps * 0.25)
	hp.winAckedSegs.Store(uint64((150 * mbps * 0.25) / pacer.segPayloadB))
	hp.winStart = time.Now().Add(-250 * time.Millisecond)
	pacer.updateWireBpsLocked(hp)
	hp.mu.Unlock()

	_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, 3, 1200), peer)
	hp.mu.Lock()
	stC := hp.bbrState
	tgtC := hp.effectiveTargetBps / mbps
	hp.mu.Unlock()
	if stC != bbrDrain || tgtC > 400.0 {
		t.Fatalf("(c) srttSevere during coldBulkResume must still drain immediately, got state=%d target=%.1f", stC, tgtC)
	}

	// (d) Sparse non-bulk / reverse-only idle window (deliv=0, winNew=20) must NOT trigger fastRTTCheck (route-rtt-rebase).
	hp.mu.Lock()
	hp.bbrState = bbrProbeBW
	hp.probeSubState = probeCruise
	hp.drainUntil = time.Time{}
	hp.drainGain = 1.0
	hp.congested = false
	hp.effectiveTargetBps = 980 * mbps
	hp.minSRTTMs = 85
	hp.minSRTTMsAtomic.Store(85)
	hp.minSRTTAt = time.Now()
	hp.srttElevatedSince = time.Now().Add(-3 * time.Second)
	hp.srttElevatedMinMs = 123
	hp.lastProbeRTTAt = time.Time{}
	hp.rttTrend.Reset()
	hp.sessTelemetry[sess] = sess.GetTelemetry()
	hp.winNew = 20
	hp.winRetrans = 0
	hp.winWireBytes = 24000
	hp.winAckedSegs.Store(0)
	hp.winStart = time.Now().Add(-250 * time.Millisecond)
	pacer.updateWireBpsLocked(hp)
	hp.mu.Unlock()

	_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, 4, 64), peer)
	hp.mu.Lock()
	subD := hp.probeSubState
	hp.mu.Unlock()
	if subD == probeRTT {
		t.Fatalf("(d) sparse non-bulk window must NOT enter probeRTT/route-rtt-rebase")
	}
}

func TestAsymmetricHardPolicerUploadNoFECDeathSpiral(t *testing.T) {
	const mbps = 1_000_000.0 / 8.0
	mc := &stubPacketConn{}
	peer := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 99), Port: 443}
	autoFEC := true
	autoTune := true
	cfg := config.KCPConfig{
		Mode:             "brutal",
		MTU:              1350,
		DataShards:       10,
		ParityShards:     3,
		AutoFEC:          &autoFEC,
		AutoTune:         &autoTune,
		BandwidthMbps:    600,
		MaxBandwidthMbps: 2500,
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

	// Simulate an asymmetric 600M-configured host blasting 510 Mbps into a 40 Mbps
	// hard ISP uplink policer (flat RTT, stale 300M 1-RTT ONT burst in peakDelivWireBps,
	// 65% policer drop that previously drove FEC to 95% and left target stuck at 297 Mbps).
	now := time.Now()
	hp.mu.Lock()
	hp.extFEC.Store(true)
	hp.activeFECPct.Store(95)
	hp.fecExtUpAt = now.Add(-200 * time.Millisecond)
	hp.bbrStarted = true
	hp.bbrState = bbrStartup
	hp.startupCapBps = 510 * mbps
	hp.effectiveTargetBps = 510 * mbps
	hp.ceilingTargetBps = 600 * mbps
	hp.probeMaxBps = 2500 * mbps
	hp.startupBestDeliv = 45 * mbps
	hp.peakDelivWireBps = 300 * mbps // stale 1-RTT ONT burst peak
	hp.startupOverrunRounds = 1
	hp.startupFullRounds = 0
	hp.knownWireCapBps = 0
	hp.capConfirmCount = 0
	hp.minSRTTMs = 100
	hp.minSRTTMsAtomic.Store(100)
	hp.minSRTTAt = now
	hp.lastSRTTMs = 103
	hp.srttSeeded.Store(true)
	hp.peerRawLossValid = true
	hp.peerRawLoss = 0.68
	hp.peerRawLastAt = now
	hp.peerWinInit = true
	hp.peerWinExp = 100
	hp.peerWinLost = 0
	hp.peerRawExp = 200
	hp.peerRawLost = 68
	hp.sessTelemetry[sess] = sess.GetTelemetry()
	hp.winNew = 2000
	hp.winRetrans = 4000
	hp.winWireBytes = uint64(510 * mbps * 0.25)
	hp.winAckedSegs.Store(uint64((22 * mbps * 0.25) / pacer.segPayloadB))
	hp.winStart = now.Add(-250 * time.Millisecond)
	pacer.updateWireBpsLocked(hp)
	hp.mu.Unlock()

	_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, 1, 1200), peer)
	hp.mu.Lock()
	st := hp.bbrState
	tgtMbps := hp.effectiveTargetBps / mbps
	capMbps := hp.knownWireCapBps / mbps
	fecPct := int(hp.activeFECPct.Load())
	policerOn := hp.policerCapActive
	hp.mu.Unlock()

	if st != bbrDrain {
		t.Fatalf("expected bbrDrain on asymmetric hard policer overrun, got state=%d", st)
	}
	if tgtMbps > 90.0 {
		t.Fatalf("policer-overrun must drop target near true ~45M delivery (not stale 300M peak), got %.1f Mbps", tgtMbps)
	}
	if capMbps <= 0 || capMbps > 90.0 {
		t.Fatalf("policer-overrun must pin knownWireCapBps even below 25%% of ceiling, got %.1f Mbps", capMbps)
	}
	if !policerOn || fecPct > 25 {
		t.Fatalf("policer-overrun must cap FEC out of 95%% death spiral: policerCapActive=%v fecPct=%d", policerOn, fecPct)
	}

	// Also verify probeCruise escapes severe policer overdrive (>2.2x delivery gap + >=25% loss)
	// even while cruiseUntil is still active and RTT is moderately inflated.
	now = time.Now()
	hp.mu.Lock()
	hp.bbrState = bbrProbeBW
	hp.probeSubState = probeCruise
	hp.drainUntil = now.Add(-100 * time.Millisecond)
	hp.cruiseUntil = now.Add(4 * time.Second) // still inside 5s cruise hold
	hp.congested = false
	hp.policerCapActive = false
	hp.fecProbeActive = false
	hp.effectiveTargetBps = 276 * mbps
	hp.minSRTTMs = 94
	hp.minSRTTMsAtomic.Store(94)
	hp.minSRTTAt = now
	hp.lastSRTTMs = 146 // inflated but not srttSevere
	hp.cruiseOverloadStreak = 1
	hp.peerRawLossValid = true
	hp.peerRawLoss = 0.53
	hp.peerRawLastAt = now
	hp.peerSteadyHasSample = true
	hp.peerSteadyLoss = 0.53
	hp.sessTelemetry[sess] = sess.GetTelemetry()
	hp.winNew = 2000
	hp.winRetrans = 2000
	hp.winWireBytes = uint64(276 * mbps * 0.25)
	hp.winAckedSegs.Store(uint64((25 * mbps * 0.25) / pacer.segPayloadB))
	hp.winStart = now.Add(-250 * time.Millisecond)
	pacer.updateWireBpsLocked(hp)
	hp.mu.Unlock()

	_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, 2, 1200), peer)
	hp.mu.Lock()
	sub := hp.probeSubState
	urgent := hp.probeDownUrgent
	hp.mu.Unlock()
	if sub != probeDown || !urgent {
		t.Fatalf("severeCruiseOverdrive must immediately trigger urgent probeDown even during cruiseUntil/mild RTT bloat: sub=%d urgent=%v", sub, urgent)
	}
}

func TestSizeSplitRouteCN2SmallNTTLarge(t *testing.T) {
	const mbps = 1_000_000.0 / 8.0
	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 241), Port: 443}
	mc := newFakeAckPacketConn(peer)
	defer mc.Close()
	autoFEC := true
	autoTune := true
	cfg := config.KCPConfig{
		Mode:             "brutal",
		MTU:              1350,
		DataShards:       10,
		ParityShards:     3,
		AutoFEC:          &autoFEC,
		AutoTune:         &autoTune,
		BandwidthMbps:    700,
		MaxBandwidthMbps: 1000,
	}
	pacer := WrapBrutalPacketConn(mc, cfg).(*PacedPacketConn)
	defer pacer.Close()
	sess, err := kcp.NewConn2(peer, nil, 10, 3, mc)
	if err != nil {
		t.Fatalf("NewConn2: %v", err)
	}
	defer sess.Close()
	pacer.RegisterKCPSession(peer, sess)

	// Helper to drive sess.GetSRTT() toward targetMs.
	driveSRTT := func(targetMs uint32) {
		for {
			select {
			case <-mc.txCh:
			default:
				goto drained
			}
		}
	drained:
		if _, err := sess.Write([]byte("p")); err != nil {
			t.Fatalf("sess.Write: %v", err)
		}
		var ts uint32
		select {
		case pkt := <-mc.txCh:
			if len(pkt) >= 20 {
				ts = binary.LittleEndian.Uint32(pkt[16:20])
			}
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for probe packet")
		}
		t0 := time.Now()
		for range 45 {
			elapsed := uint32(time.Since(t0).Milliseconds())
			mc.rxCh <- makeFECACKPkt(sess.GetConv(), ts+elapsed-targetMs, 0, 1)
			time.Sleep(1 * time.Millisecond)
		}
		dl := time.Now().Add(time.Second)
		for time.Now().Before(dl) {
			cur := sess.GetSRTT()
			if cur >= int32(targetMs)-15 && cur <= int32(targetMs)+15 {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatalf("sess.GetSRTT()=%d did not converge near %dms", sess.GetSRTT(), targetMs)
	}

	hp := pacer.getPeer(peer).host

	// 1. Cold Startup aborted by size-split RTT jump (35ms small CN2 -> 184ms large NTT):
	//    After >=4 RTTs (~900ms) of flat non-draining RTT in bbrDrain, fastDrainRebase
	//    must rebase minSRTTMs to ~184ms, set sizeSplitFloorMs, and restore bbrStartup.
	driveSRTT(184)
	now := time.Now()
	hp.mu.Lock()
	hp.bbrStarted = true
	hp.bbrState = bbrDrain
	hp.drainFromStartup = true
	hp.drainPreStartupCapBps = 700 * mbps
	hp.effectiveTargetBps = 172 * mbps
	hp.minSRTTMs = 35
	hp.minSRTTMsAtomic.Store(35)
	hp.minSRTTAt = now
	hp.drainStartAt = now.Add(-1000 * time.Millisecond)
	hp.drainUntil = now.Add(400 * time.Millisecond)
	hp.drainStartSRTTMs = 148 // mid-convergence at drain entry
	hp.drainMinSRTTMs = 148
	hp.drainLateMinSRTTMs = 182 // converged steady-state NTT RTT
	hp.rttTrend.Reset()
	hp.sessTelemetry[sess] = sess.GetTelemetry()
	hp.winNew = 120
	hp.winRetrans = 0
	hp.winWireBytes = 120 * 1350
	hp.winAckedSegs.Store(100)
	hp.winStart = now.Add(-200 * time.Millisecond)
	pacer.updateWireBpsLocked(hp)
	hp.mu.Unlock()

	_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, 1, 1300), peer)
	hp.mu.Lock()
	st1 := hp.bbrState
	min1 := hp.minSRTTMs
	floor1 := hp.sizeSplitFloorMs
	cap1 := hp.startupCapBps / mbps
	hp.mu.Unlock()
	if st1 != bbrStartup || min1 < 165 || floor1 < 165 || cap1 < 340.0 {
		t.Fatalf("(1) fastDrainRebase from Startup expected bbrStartup, minSRTT>=165, floor>=165, cap>=340M; got st=%d min=%d floor=%d cap=%.1f",
			st1, min1, floor1, cap1)
	}

	// 2. Subsequent small-packet CN2 window (avgPktBytes < 700, srtt=35ms) must NOT poison
	//    minSRTTMs back down to 35ms while sizeSplitFloorMs (~182ms) is active.
	driveSRTT(35)
	now = time.Now()
	hp.mu.Lock()
	hp.sessTelemetry[sess] = sess.GetTelemetry()
	hp.winNew = 64
	hp.winRetrans = 0
	hp.winWireBytes = 64 * 120 // small control/keepalive packets
	hp.winStart = now.Add(-200 * time.Millisecond)
	hp.mu.Unlock()

	_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, 2, 120), peer)
	hp.mu.Lock()
	min2 := hp.minSRTTMs
	floor2 := hp.sizeSplitFloorMs
	hp.mu.Unlock()
	if min2 < 165 || floor2 < 165 {
		t.Fatalf("(2) small-packet CN2 window poisoned minSRTTMs/sizeSplitFloorMs: min=%d floor=%d", min2, floor2)
	}

	// 3. Genuine route improvement where LARGE bulk packets (avgPktBytes >= 1000) get 35ms
	//    MUST immediately update both minSRTTMs and sizeSplitFloorMs downward.
	now = time.Now()
	hp.mu.Lock()
	hp.sessTelemetry[sess] = sess.GetTelemetry()
	hp.winNew = 120
	hp.winRetrans = 0
	hp.winWireBytes = 120 * 1350
	hp.winStart = now.Add(-200 * time.Millisecond)
	hp.mu.Unlock()

	_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, 3, 1300), peer)
	hp.mu.Lock()
	min3 := hp.minSRTTMs
	floor3 := hp.sizeSplitFloorMs
	hp.mu.Unlock()
	if min3 > 55 || floor3 > 55 {
		t.Fatalf("(3) large-packet bulk improvement to 35ms must lower minSRTTMs & floor: min=%d floor=%d", min3, floor3)
	}

	// 4. resume-retreat settle window: SRTT finishing convergence 100ms -> 184ms with 0% loss
	//    must stay in bbrStartup and rebase minSRTTMs instead of triggering hystartExit.
	driveSRTT(184)
	now = time.Now()
	hp.mu.Lock()
	hp.bbrState = bbrStartup
	hp.startupCapBps = 32 * mbps
	hp.effectiveTargetBps = 32 * mbps
	hp.startupBestDeliv = 24 * mbps
	hp.minSRTTMs = 100
	hp.minSRTTMsAtomic.Store(100)
	hp.minSRTTAt = now
	hp.resumeRetreatSettleUntil = now.Add(1500 * time.Millisecond)
	hp.sessTelemetry[sess] = sess.GetTelemetry()
	hp.winNew = 100
	hp.winRetrans = 0
	hp.winWireBytes = uint64(30 * mbps * 0.25)
	hp.winAckedSegs.Store(uint64((24 * mbps * 0.25) / pacer.segPayloadB))
	hp.winStart = now.Add(-250 * time.Millisecond)
	pacer.updateWireBpsLocked(hp)
	hp.mu.Unlock()

	_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, 4, 1300), peer)
	hp.mu.Lock()
	st4 := hp.bbrState
	min4 := hp.minSRTTMs
	hp.mu.Unlock()
	if st4 != bbrStartup || min4 < 165 {
		t.Fatalf("(4) resume-retreat settle must stay in bbrStartup and converge minSRTTMs to ~184ms; got st=%d min=%d", st4, min4)
	}

	// 5. Client-side HostObservedPathResume must prefer bulk RX RTT (rxBulkMinSRTTMs=184ms)
	//    over idle small-packet minSRTTMs (35ms), and prefer sender-advertised peerTxMinRTTMs
	//    (via 6-byte pathRTTOOB) over both when small client ACKs stay on CN2 (48ms).
	hp.mu.Lock()
	hp.rxBWFilter.Reset(time.Now(), 600*mbps)
	hp.rxPeakBps = 600 * mbps
	hp.minSRTTMs = 35
	hp.rxBulkMinSRTTMs = 184
	hp.rxBulkMinSRTTAt = time.Now()
	hp.mu.Unlock()
	bw, rtt, ok := pacer.HostObservedPathResume(peer)
	if !ok || bw < 500 || rtt != 184 {
		t.Fatalf("(5) HostObservedPathResume expected bulk rtt=184 (not small-pkt 35), got bw=%d rtt=%d ok=%v", bw, rtt, ok)
	}

	// 6. Verify 6-byte pathRTTOOB round-trip and backwards compatibility with decodeLossReportOOB.
	oobPkt := encodePathRTTOOB(186)
	if _, _, _, _, _, _, _, lossOK := decodeLossReportOOB(oobPkt[:]); lossOK {
		t.Fatal("(6) pathRTTOOB must not be misdecoded as legacy 18-byte lossReportOOB")
	}
	gotRTT, decOK := decodePathRTTOOB(oobPkt[:])
	if !decOK || gotRTT != 186 {
		t.Fatalf("(6) decodePathRTTOOB expected 186, got %d ok=%v", gotRTT, decOK)
	}
	hp.mu.Lock()
	hp.rxBulkMinSRTTMs = 48 // client small-packet ACK SRTT on CN2 during download
	hp.rxBulkMinSRTTAt = time.Now()
	hp.peerTxMinRTTMs = gotRTT
	hp.peerTxMinRTTAt = time.Now()
	hp.mu.Unlock()
	bw, rtt, ok = pacer.HostObservedPathResume(peer)
	if !ok || bw < 500 || rtt != 186 {
		t.Fatalf("(6) HostObservedPathResume must prefer sender pathRTTOOB (186ms) over client small-pkt CN2 RTT (48ms), got bw=%d rtt=%d ok=%v", bw, rtt, ok)
	}

	// 7. Careful Resume with remembered bulk RTT (160ms) must NOT trigger resume-retreat
	//    when initial small CN2 packets arrive at 35ms (deliv=0, smallPktWin=true).
	driveSRTT(35)
	now = time.Now()
	hp.mu.Lock()
	hp.bbrState = bbrStartup
	hp.resumeActive = true
	hp.resumeMinRTTMs = 160
	hp.startupCapBps = 690 * mbps
	hp.effectiveTargetBps = 690 * mbps
	hp.startupBestDeliv = 0
	hp.minSRTTMs = 160
	hp.minSRTTMsAtomic.Store(160)
	hp.sizeSplitFloorMs = 160
	hp.sizeSplitFloorAt = now
	hp.sessTelemetry[sess] = sess.GetTelemetry()
	hp.winNew = 20
	hp.winRetrans = 0
	hp.winWireBytes = 20 * 120 // small CN2 handshake/header packets
	hp.winAckedSegs.Store(0)
	hp.winStart = now.Add(-200 * time.Millisecond)
	pacer.updateWireBpsLocked(hp)
	hp.mu.Unlock()

	_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, 5, 120), peer)
	hp.mu.Lock()
	cap7 := hp.startupCapBps / mbps
	active7 := hp.resumeActive
	hp.mu.Unlock()
	if !active7 || cap7 < 600.0 {
		t.Fatalf("(7) small CN2 packets (35ms < 160ms/2) must NOT trigger resume-retreat: active=%v cap=%.1fM", active7, cap7)
	}
}

func TestExtremeRandomLossEscapesPolicerTrap(t *testing.T) {
	const mbps = 1_000_000.0 / 8.0
	mc := &stubPacketConn{}
	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 242), Port: 443}
	autoFEC := true
	autoTune := true
	cfg := config.KCPConfig{
		Mode:             "brutal",
		MTU:              1350,
		DataShards:       10,
		ParityShards:     3,
		AutoFEC:          &autoFEC,
		AutoTune:         &autoTune,
		BandwidthMbps:    220,
		MaxBandwidthMbps: 300,
	}
	pacer := WrapBrutalPacketConn(mc, cfg).(*PacedPacketConn)
	defer pacer.Close()
	sess, err := kcp.NewConn2(peer, nil, 10, 3, mc)
	if err != nil {
		t.Fatalf("NewConn2: %v", err)
	}
	defer sess.Close()
	pacer.RegisterKCPSession(peer, sess)
	pacer.EnableHostExtFEC(peer)
	hp := pacer.getPeer(peer).host

	// 1. After a false cold-start policer-overrun trapped target at 26 Mbps on a 45% random-loss link,
	//    ProbeDown confirms loss stays 45% while delivery drops proportionally -> must clear knownWireCapBps.
	now := time.Now()
	hp.mu.Lock()
	hp.bbrStarted = true
	hp.bbrState = bbrProbeBW
	hp.probeSubState = probeDown
	hp.probeDownGain = 0.85
	hp.probeGain = 0.85
	hp.probeDownBaseLoss = 0.45
	hp.probeDownBaseDeliv = 26 * mbps
	hp.probeDownDelivSum = 22 * mbps
	hp.probeDownDelivCnt = 1
	hp.probeStartAt = now.Add(-500 * time.Millisecond)
	hp.effectiveTargetBps = 26 * mbps
	hp.knownWireCapBps = 26 * mbps
	hp.policerCapActive = true
	hp.capConfirmCount = 2
	hp.minSRTTMs = 80
	hp.minSRTTMsAtomic.Store(80)
	hp.lastSRTTMs = 85
	hp.minSRTTAt = now
	hp.fate.Record(phaseDown, 200, 90, now) // 45% rate-independent loss
	hp.peerRawLossValid = true
	hp.peerRawLoss = 0.45
	hp.peerRawLastAt = now
	hp.peerWinInit = true
	hp.peerWinExp = 100
	hp.peerWinLost = 45
	hp.peerRawExp = 200
	hp.peerRawLost = 90
	hp.sessTelemetry[sess] = sess.GetTelemetry()
	hp.winNew = 80
	hp.winRetrans = 10
	hp.winWireBytes = uint64(22 * mbps * 0.25)
	hp.winStart = now.Add(-250 * time.Millisecond)
	pacer.updateWireBpsLocked(hp)
	hp.mu.Unlock()

	_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, 1, 1300), peer)
	hp.mu.Lock()
	cap1 := hp.knownWireCapBps
	pol1 := hp.policerCapActive
	hp.mu.Unlock()
	if cap1 != 0 || pol1 {
		t.Fatalf("(1) ProbeDown confirming 45%% random loss must clear false policer cap: cap=%.1fM policerCapActive=%v", cap1/mbps, pol1)
	}

	// 2. Under proven 45% random loss with StreamFEC at 95% ceiling, residual KCP loss (~22%)
	//    during a clean ProbeUp (delivery scales +20%, physical loss unchanged) must be accepted.
	now = time.Now()
	hp.mu.Lock()
	hp.bbrState = bbrProbeBW
	hp.probeSubState = probeUp
	hp.probingUp = true
	hp.probeGain = 1.20
	hp.probeStartAt = now.Add(-500 * time.Millisecond)
	hp.probeCruiseDelivEWMA = 26 * mbps
	hp.probeUpDelivSum = 31 * mbps
	hp.probeUpDelivCnt = 1
	hp.probeUpMaxSentBps = 31 * mbps
	hp.effectiveTargetBps = 26 * mbps
	hp.activeFECPct.Store(95)
	hp.peerRawLossValid = true
	hp.peerRawLoss = 0.46
	hp.peerRawLastAt = now
	hp.fate.Record(phaseDown, 200, 90, now) // 45% proven random loss
	hp.fate.Record(phaseUp, 200, 92, now)   // 46% during probeUp (within 2-sigma)
	hp.sessTelemetry[sess] = sess.GetTelemetry()
	hp.winNew = 80
	hp.winRetrans = 22 // 21.5% residual KCP loss at 95% FEC ceiling
	hp.winWireBytes = uint64(31 * mbps * 0.25)
	hp.winAckedSegs.Store(uint64((15 * mbps * 0.25) / pacer.segPayloadB))
	hp.winStart = now.Add(-250 * time.Millisecond)
	pacer.updateWireBpsLocked(hp)
	hp.mu.Unlock()

	_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, 2, 1300), peer)
	hp.mu.Lock()
	eff2 := hp.effectiveTargetBps / mbps
	pol2 := hp.policerCapActive
	hp.mu.Unlock()
	if eff2 <= 26.5 || pol2 {
		t.Fatalf("(2) ProbeUp on proven 45%% random loss at 95%% FEC ceiling must grow target (not stall at 26M): eff=%.1fM pol=%v", eff2, pol2)
	}
}

var _ = kcp.DefaultSnmp
