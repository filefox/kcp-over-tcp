package tunnel

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	kcp "github.com/xtaci/kcp-go/v5"

	"kcp-over-tcp/internal/config"
	"kcp-over-tcp/internal/crypto"
	"kcp-over-tcp/internal/faketcp"
	"kcp-over-tcp/internal/rawlink"
)

func TestFECMemoryStorePersistenceAndDecay(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fec-memory.json")
	st := OpenFECMemoryStore(path)
	now := time.Unix(1766000000, 0)

	// Cold start: no memory.
	if _, _, ok := st.ResolveInitial("203.0.113.10:443", now, 60); ok {
		t.Fatal("expected cold start (hasMem=false) for unknown node")
	}

	// Save clean node (0%/5%) and lossy node (40%/20%).
	st.Update("203.0.113.10:443", 0, 5, true, true, now)
	st.Update("203.0.113.20:443", 40, 20, true, true, now)
	if err := st.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}

	// Reload from disk.
	reloaded := OpenFECMemoryStore(path)

	// 1. Fresh (10m old): exact values returned.
	d, u, ok := reloaded.ResolveInitial("203.0.113.10:443", now.Add(10*time.Minute), 60)
	if !ok || d != 0 || u != 5 {
		t.Fatalf("fresh clean node = (%d, %d, %v), want (0, 5, true)", d, u, ok)
	}
	d, u, ok = reloaded.ResolveInitial("203.0.113.20:443", now.Add(10*time.Minute), 60)
	if !ok || d != 40 || u != 20 {
		t.Fatalf("fresh lossy node = (%d, %d, %v), want (40, 20, true)", d, u, ok)
	}

	// 2. Medium age (2h old): low values get +10% cushion (capped at 20%), high values preserved.
	d, u, ok = reloaded.ResolveInitial("203.0.113.10:443", now.Add(2*time.Hour), 60)
	if !ok || d != 10 || u != 15 {
		t.Fatalf("2h clean node = (%d, %d, %v), want (10, 15, true)", d, u, ok)
	}
	d, u, ok = reloaded.ResolveInitial("203.0.113.20:443", now.Add(2*time.Hour), 60)
	if !ok || d != 40 || u != 20 {
		t.Fatalf("2h lossy node = (%d, %d, %v), want (40, 20, true)", d, u, ok)
	}

	// 3. Stale (48h old): low values get +15% cushion.
	d, u, ok = reloaded.ResolveInitial("203.0.113.10:443", now.Add(48*time.Hour), 60)
	if !ok || d != 15 || u != 20 {
		t.Fatalf("48h clean node = (%d, %d, %v), want (15, 20, true)", d, u, ok)
	}

	// 4. Expired (8d old): treated as cold start.
	if _, _, ok := reloaded.ResolveInitial("203.0.113.10:443", now.Add(8*24*time.Hour), 60); ok {
		t.Fatal("expected expired 8d entry to return hasMem=false")
	}

	// 5. "none" disables persistence cleanly.
	if SharedFECMemoryStore("none") != nil {
		t.Fatal("expected nil store for path='none'")
	}

	// 6. Legacy poisoned entries (high down_fec_pct with 0-2% observed loss) are sanity-bounded.
	st.Update("203.0.113.30:443", 88, 95, true, true, now)
	st.UpdateLoss("203.0.113.30:443", 0, now)
	d, _, ok = st.ResolveInitial("203.0.113.30:443", now.Add(5*time.Minute), 60)
	if !ok || d > 20 {
		t.Fatalf("loss=0%% poisoned entry should be bounded <=20%%, got (%d, %v)", d, ok)
	}
	st.Update("203.0.113.31:443", 81, 95, true, true, now)
	st.UpdateLoss("203.0.113.31:443", 1, now)
	d, _, ok = st.ResolveInitial("203.0.113.31:443", now.Add(5*time.Minute), 60)
	if !ok || d > 30 {
		t.Fatalf("loss=1%% poisoned entry should be bounded <=30%%, got (%d, %v)", d, ok)
	}
}

func TestFECMemoryIgnoresIdleTailFlushAndAckOnlyPollution(t *testing.T) {
	stub := &stubPacketConn{}
	autoTuneOff := false
	cfg := config.KCPConfig{
		Mode:          "brutal",
		BandwidthMbps: 100,
		DataShards:    10,
		ParityShards:  3,
		AutoTune:      &autoTuneOff,
	}
	pacer := WrapBrutalPacketConn(stub, cfg).(*PacedPacketConn)
	defer pacer.Close()

	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 77), Port: 443}
	ps := pacer.getPeer(peer)
	hp := ps.host

	// 1. Small idle/keepalive packets (pktBytes=120) with 1:1 tail-flush parity (100%)
	//    must NOT set rxObservedFECPct.
	for i := uint32(1); i <= 256; i++ {
		pacer.recordIncomingPacketWithTSForPeer(ps, i, 120, true, true, false, false, true, i, 0)
		pacer.recordIncomingPacketWithTSForPeer(ps, 0, 120, false, false, true, false, false, 0, 0)
	}
	if _, downPct, hasUp, hasDown := pacer.HostFECMemorySample(peer); hasDown || hasUp {
		t.Fatalf("idle small packets must not populate FEC memory: hasUp=%v hasDown=%v downPct=%d", hasUp, hasDown, downPct)
	}

	// 2. Real sustained bulk burst (256 full 1200B PUSH packets at ~20% parity within <600ms)
	//    must accurately record downPct=20%.
	hp.rxLastFECSampleNs.Store(time.Now().Add(-100 * time.Millisecond).UnixNano())
	for i := uint32(257); i <= 512; i++ {
		pacer.recordIncomingPacketWithTSForPeer(ps, i, 1200, true, true, false, false, true, i, 0)
		if (i-257)%5 == 0 {
			pacer.recordIncomingPacketWithTSForPeer(ps, 0, 1200, false, false, true, false, false, 0, 0)
		}
	}
	_, downPct, _, hasDown := pacer.HostFECMemorySample(peer)
	if !hasDown || downPct < 18 || downPct > 22 {
		t.Fatalf("bulk 20%% burst should record ~20%%, got hasDown=%v downPct=%d", hasDown, downPct)
	}

	// 3. Subsequent idle/64KiB tail-flushes (small packets at 100% parity OR slow >600ms arrival)
	//    must NOT overwrite the recorded bulk 20% with 64-95%.
	for i := uint32(513); i <= 768; i++ {
		pacer.recordIncomingPacketWithTSForPeer(ps, i, 96, true, true, false, false, true, i, 0)
		pacer.recordIncomingPacketWithTSForPeer(ps, 0, 96, false, false, true, false, false, 0, 0)
	}
	// Also simulate slow full-sized 64KiB sequential requests (>1s for 256 pkts) with heavy tail repairs.
	hp.rxLastFECSampleNs.Store(time.Now().Add(-2 * time.Second).UnixNano())
	for i := uint32(769); i <= 1024; i++ {
		pacer.recordIncomingPacketWithTSForPeer(ps, i, 1200, true, true, false, false, true, i, 0)
		pacer.recordIncomingPacketWithTSForPeer(ps, 0, 1200, false, false, true, false, false, 0, 0)
	}
	_, downPctAfter, _, hasDownAfter := pacer.HostFECMemorySample(peer)
	if !hasDownAfter || downPctAfter != downPct {
		t.Fatalf("idle tail-flush polluted rxObservedFECPct: before=%d%% after=%d%%", downPct, downPctAfter)
	}

	// 4. Non-bulk ACK-only activeFECPct changes must NOT report hasUp=true.
	hp.mu.Lock()
	pacer.setActiveFECLocked(hp, 60)
	hp.mu.Unlock()
	hp.lastFlowNs.Store(time.Now().UnixNano())
	if upPct, _, hasUp, _ := pacer.HostFECMemorySample(peer); hasUp {
		t.Fatalf("non-bulk activeFECPct must not be persisted as up_fec_pct, got hasUp=true upPct=%d", upPct)
	}

	// 5. Legacy RS fecTypeTailParity packets must not be classified as steady-state parity.
	tailPkt := make([]byte, fecHeaderLen+2+kcpMinHeader)
	binary.LittleEndian.PutUint16(tailPkt[4:6], fecTypeTailParity)
	_, _, _, isParity, _, _, _, _ := pacer.inspectIncomingWithTS(tailPkt)
	if isParity {
		t.Fatal("fecTypeTailParity must not count as steady-state isFECParity")
	}
}

func TestDynamicMultiTierFECScaleUpAndColdFastConverge(t *testing.T) {
	stub := &stubPacketConn{}
	autoTuneOff := false
	cfg := config.KCPConfig{
		Mode:          "brutal",
		BandwidthMbps: 100,
		DataShards:    10,
		ParityShards:  3,
		AutoTune:      &autoTuneOff,
	}
	pacer := WrapBrutalPacketConn(stub, cfg).(*PacedPacketConn)
	defer pacer.Close()

	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 10), Port: 443}
	pacer.EnableHostDynamicFEC(peer)
	if got := pacer.HostMaxFECPct(peer); got != 60 {
		t.Fatalf("HostMaxFECPct = %d, want 60", got)
	}

	ps := pacer.getPeer(peer)
	hp := ps.host
	now := time.Now()

	// 0. EOF tail-drain window (winNew == 0, 100% retrans ratio) MUST NOT escalate above base 30%!
	hp.mu.Lock()
	hp.winNew = 0
	hp.lossEWMA = 0.98
	chg := pacer.updateAutoFECLocked(hp, now, 1.00, true, false, true)
	hp.mu.Unlock()
	if chg.newPct != 0 || hp.activeFECPct.Load() != 30 {
		t.Fatalf("EOF tail-drain (winNew=0) falsely escalated FEC: chg=%+v active=%d", chg, hp.activeFECPct.Load())
	}

	// 1. Sustained 20% bulk loss (2 consecutive bulk windows with winNew >= 32) -> escalates to Tier 1 (40%, 20/8).
	hp.mu.Lock()
	hp.winNew = 128
	hp.lossEWMA = 0.20
	_ = pacer.updateAutoFECLocked(hp, now, 0.20, true, false, true)
	chg = pacer.updateAutoFECLocked(hp, now.Add(300*time.Millisecond), 0.20, true, false, true)
	hp.mu.Unlock()
	if chg.newPct != 40 || hp.activeFECPct.Load() != 40 {
		t.Fatalf("expected sustained 20%% bulk loss to escalate to 40%% (20/8), got chg=%+v active=%d", chg, hp.activeFECPct.Load())
	}
	if tier, ds, pr := pacer.tierForFECPct(40, true); tier != 1 || ds != 20 || pr != 8 {
		t.Fatalf("tierForFECPct(40) = (%d, %d, %d), want (1, 20, 8)", tier, ds, pr)
	}

	// 2. Sustained 35% bulk loss (2 consecutive bulk windows) -> escalates to Tier 2 (60%, 20/12).
	hp.mu.Lock()
	hp.winNew = 128
	hp.lossEWMA = 0.35
	_ = pacer.updateAutoFECLocked(hp, now.Add(time.Second), 0.35, true, false, true)
	chg = pacer.updateAutoFECLocked(hp, now.Add(1300*time.Millisecond), 0.35, true, false, true)
	hp.mu.Unlock()
	if chg.newPct != 60 || hp.activeFECPct.Load() != 60 {
		t.Fatalf("expected sustained 35%% bulk loss to escalate to 60%% (20/12), got chg=%+v active=%d", chg, hp.activeFECPct.Load())
	}
	if tier, ds, pr := pacer.tierForFECPct(60, true); tier != 2 || ds != 20 || pr != 12 {
		t.Fatalf("tierForFECPct(60) = (%d, %d, %d), want (2, 20, 12)", tier, ds, pr)
	}

	// Verify fractional dithering on 20/12 at 50% emits exactly 10 of 12 parity shards.
	emitted := 0
	for pIdx := 0; pIdx < 12; pIdx++ {
		if pacer.shouldEmitParityShards(0, pIdx, 50, 20, 12) {
			emitted++
		}
	}
	if emitted != 10 {
		t.Fatalf("50%% dithering on 20/12 emitted %d parity shards, want 10", emitted)
	}

	// 3. Cold-start fast convergence: after 3s clean warmup, steps down -5%/1s.
	pacer.SetHostInitialFECPct(peer, 30, false)
	hp.mu.Lock()
	hp.lossEWMA = 0
	hp.fecFloorPct = 0
	hp.fecFloorUntil = time.Time{}
	t0 := time.Now()
	_ = pacer.updateAutoFECLocked(hp, t0, 0, true, false, true)                      // starts timer
	_ = pacer.updateAutoFECLocked(hp, t0.Add(3*time.Second), 0, true, false, true)   // completes 3s warmup
	chg = pacer.updateAutoFECLocked(hp, t0.Add(4*time.Second), 0, true, false, true) // -5% step
	hp.mu.Unlock()
	if chg.newPct != 25 || chg.reason != "cold-converge" {
		t.Fatalf("cold fast converge step = %+v, want newPct=25 reason=cold-converge", chg)
	}

	// 4. Warm-start from memory immediately sets 0% with zero-compute parity skip.
	if got := pacer.SetHostInitialFECPct(peer, 0, true); got != 0 {
		t.Fatalf("warm-start SetHostInitialFECPct(0) = %d, want 0", got)
	}
	if hp.activeFECPct.Load() != 0 {
		t.Fatalf("activeFECPct = %d, want 0", hp.activeFECPct.Load())
	}
}

func TestDynamicFECNegotiationMemoryAndHighLossE2E(t *testing.T) {
	cliLink, srvLink := rawlink.NewMockPair()
	defer cliLink.Close()
	defer srvLink.Close()

	cliEnv := rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       netip.MustParseAddr("192.168.100.10"),
		LocalMAC:      [6]byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x55},
		GatewayIP:     netip.MustParseAddr("192.168.100.1"),
		GatewayMAC:    [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
	}
	srvEnv := rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       netip.MustParseAddr("203.0.113.10"),
		LocalMAC:      [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
	}

	autoFEC := true
	srvCfg, err := config.Parse([]byte(`
mode: server
psk: "dyn-fec-psk"
listen_addr: "203.0.113.10:443"
tls:
  enabled: true
  server_names: ["www.microsoft.com"]
kcp:
  mode: brutal
  mtu: 1350
  auto_fec: true
  bandwidth_mbps: 100
`))
	if err != nil {
		t.Fatalf("parse server config: %v", err)
	}
	if srvCfg.KCP.DataShards != 10 || srvCfg.KCP.ParityShards != 3 {
		t.Fatalf("auto_fec without explicit shards gave %d/%d, want 10/3", srvCfg.KCP.DataShards, srvCfg.KCP.ParityShards)
	}

	srvFake, err := faketcp.ListenServer(srvLink, faketcp.ServerConfig{
		Env: srvEnv, ListenPort: 443, PSK: []byte(srvCfg.PSK), Cipher: srvCfg.Cipher,
		TLS: crypto.TLSOptions{Enabled: true, ServerNames: srvCfg.TLS.ServerNames}, VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("ListenServer: %v", err)
	}
	defer srvFake.Close()

	srvCtx, srvCancel := context.WithCancel(context.Background())
	defer srvCancel()
	tunSrv, err := NewServer(srvFake, srvCfg, func(stream net.Conn) {
		defer stream.Close()
		_, _ = io.Copy(stream, stream)
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer tunSrv.Close()
	go func() { _ = tunSrv.Serve(srvCtx) }()

	// Pre-populate client memory with a remembered clean downlink (0%) and uplink (0%).
	memPath := filepath.Join(t.TempDir(), "fec-mem.json")
	memStore := OpenFECMemoryStore(memPath)
	memStore.Update("203.0.113.10:443", 0, 0, true, true, time.Now())
	if err := memStore.Save(); err != nil {
		t.Fatalf("Save memory: %v", err)
	}

	cliCfg := &config.Config{
		Mode:       "client",
		ServerAddr: "203.0.113.10:443",
		PSK:        srvCfg.PSK,
		Cipher:     srvCfg.Cipher,
		ConnNum:    1,
		TLS:        config.TLSConfig{Enabled: true, SNI: "www.microsoft.com", Fingerprint: "chrome"},
		KCP: config.KCPConfig{
			Mode:          "brutal",
			MTU:           1350,
			SndWnd:        2048,
			RcvWnd:        2048,
			DataShards:    10,
			ParityShards:  3,
			AutoFEC:       &autoFEC,
			FECMemoryPath: memPath,
			BandwidthMbps: 100,
		},
	}

	cliMux := faketcp.NewClientMux(cliLink, true)
	defer cliMux.Close()
	pool, err := NewClientPool(func(ctx context.Context) (*faketcp.ClientConn, error) {
		return faketcp.DialClientOnMux(ctx, cliMux, faketcp.ClientConfig{
			Env: cliEnv, ServerIP: srvEnv.LocalIP, ServerPort: 443,
			PSK: []byte(cliCfg.PSK), Cipher: cliCfg.Cipher,
			TLS:            crypto.TLSOptions{Enabled: true, SNI: "www.microsoft.com", Fingerprint: "chrome"},
			VerifyChecksum: true,
		})
	}, cliCfg, nil)
	if err != nil {
		t.Fatalf("NewClientPool: %v", err)
	}
	defer pool.Close()
	pool.SetFECMemoryStore(OpenFECMemoryStore(memPath))

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	st, err := pool.OpenStream(ctx)
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	defer st.Close()

	// Wait briefly for asynchronous ctrlOpInitV2 negotiation to complete.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if tunSrv.paced.Stats().ActiveFECPct == 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if got := tunSrv.paced.Stats().ActiveFECPct; got != 0 {
		t.Fatalf("server did not apply remembered down_fec_pct=0%% via ctrlOpInitV2: got %d%%", got)
	}

	// Verify server unlocked extended K=40 95% ceiling for this client.
	cliPaced := pool.slots[0].paced
	remoteAddr := pool.slots[0].fakeConn.RemoteAddr()
	if got := cliPaced.HostMaxFECPct(remoteAddr); got != extMaxFECPct {
		t.Fatalf("client HostMaxFECPct = %d, want %d after negotiation", got, extMaxFECPct)
	}

	// Exchange a small burst at 0% FEC -> server emits 0x03f1 bypass packets and
	// client RX instantaneously observes downPct=0% without waiting for 64 packets!
	ping := []byte("bypass-0x03f1-check")
	if _, err := st.Write(ping); err != nil {
		t.Fatalf("Write ping at 0%% FEC: %v", err)
	}
	pong := make([]byte, len(ping))
	_ = st.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(st, pong); err != nil || !bytes.Equal(pong, ping) {
		t.Fatalf("echo ping at 0%% FEC failed: %q err=%v", pong, err)
	}
	if _, downPct, _, hasDown := cliPaced.HostFECMemorySample(remoteAddr); !hasDown || downPct != 0 {
		t.Fatalf("expected instant 0x03f1 downlink observation (hasDown=%v, downPct=%d), want (true, 0)", hasDown, downPct)
	}

	// Now force server to Tier 2 (60%, 20/12) and inject 25% downlink packet drops!
	tunSrv.paced.peersMu.RLock()
	for _, hp := range tunSrv.paced.hosts {
		hp.mu.Lock()
		tunSrv.paced.setActiveFECLocked(hp, 60)
		hp.mu.Unlock()
	}
	tunSrv.paced.peersMu.RUnlock()

	var pktIdx atomic.Uint64
	srvLink.SetDropFunc(func(_ []byte) bool {
		// Drop 1 out of every 4 packets (25% loss) on server->client path.
		return pktIdx.Add(1)%4 == 0
	})

	payload := bytes.Repeat([]byte("DYNAMIC-FEC-TIER2-20-12-RECOVERY-"), 1024) // ~33 KiB
	go func() {
		_, _ = st.Write(payload)
	}()
	echoed := make([]byte, len(payload))
	_ = st.SetReadDeadline(time.Now().Add(4 * time.Second))
	if _, err := io.ReadFull(st, echoed); err != nil {
		t.Fatalf("ReadFull under 25%% loss with Tier 2 (20/12) FEC failed: %v", err)
	}
	if !bytes.Equal(echoed, payload) {
		t.Fatal("echoed payload mismatch under 25% loss")
	}

	// Verify client RX observer noticed downlink FEC activity and FlushFECMemory saves it cleanly.
	if err := pool.FlushFECMemory(); err != nil {
		t.Fatalf("FlushFECMemory: %v", err)
	}
}

func TestFECProbeRollbackOnColdStartPolicer(t *testing.T) {
	stub := &stubPacketConn{}
	autoTuneOn := true
	cfg := config.KCPConfig{
		Mode:          "brutal",
		BandwidthMbps: 250, // Over-configured above a 200 Mbps bufferless hard policer
		DataShards:    10,
		ParityShards:  3,
		AutoTune:      &autoTuneOn,
	}
	pacer := WrapBrutalPacketConn(stub, cfg).(*PacedPacketConn)
	defer pacer.Close()

	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 42), Port: 443}
	pacer.EnableHostDynamicFEC(peer)
	hp := pacer.getPeer(peer).host

	const mbps = 1_000_000.0 / 8.0
	now := time.Now()
	floorBps := overloadFloorMbps * mbps

	// Simulate cold-start hitting a 200 Mbps bufferless hard policer (srttInflated=false, hasCleanBaseline=false):
	// At 30% FEC, wireBps ~ 351 Mbps -> policer passes ~200 Mbps wire -> ~148 Mbps goodput & ~25% post-FEC loss.
	hp.mu.Lock()
	hp.winNew = 256
	hp.lossEWMA = 0.25
	hp.deliveryEWMA = 148 * mbps
	pacer.updateWireBpsLocked(hp)
	preWire := hp.wireBps

	// 2 consecutive bulk windows escalate FEC from 30% -> 50% (20/12).
	_ = pacer.updateAutoFECLocked(hp, now, 0.25, true, false, true)
	chg := pacer.updateAutoFECLocked(hp, now.Add(300*time.Millisecond), 0.25, true, false, true)
	if chg.newPct != 50 {
		hp.mu.Unlock()
		t.Fatalf("expected initial escalation 30%%->50%%, got %+v", chg)
	}
	pacer.armFECProbeLocked(hp, now.Add(300*time.Millisecond), chg.oldPct, preWire, 0.25, 148*mbps)
	pacer.updateWireBpsLocked(hp)

	// While probe is active, further escalation (50%->60%) must be suppressed.
	hp.lossEWMA = 0.40
	if stacked := pacer.updateAutoFECLocked(hp, now.Add(400*time.Millisecond), 0.40, true, false, true); stacked.newPct != 0 {
		hp.mu.Unlock()
		t.Fatalf("expected escalation to pause while FEC probe is pending, got %+v", stacked)
	}

	// Post-settle window 1: delivery DROPPED (148 -> 115 Mbps) and loss WORSENED (25% -> 38%) under policer.
	hp.deliveryEWMA = 128 * mbps
	rbFEC1, rbTune1 := pacer.verifyFECProbeLocked(hp, now.Add(700*time.Millisecond), 0.38, 115*mbps, 260*mbps, true, floorBps, false)
	if rbFEC1.reason != "" || rbTune1.reason != "" {
		hp.mu.Unlock()
		t.Fatalf("expected rollback to wait for 2 consecutive failing windows, fired early: %+v %+v", rbFEC1, rbTune1)
	}

	// Post-settle window 2: confirms bufferless hard policer -> immediate rollback + wire cap lock!
	hp.deliveryEWMA = 120 * mbps
	rbFEC2, rbTune2 := pacer.verifyFECProbeLocked(hp, now.Add(1000*time.Millisecond), 0.40, 112*mbps, 260*mbps, true, floorBps, false)
	gotFEC := hp.activeFECPct.Load()
	gotWireMbps := hp.wireBps / mbps
	gotCapMbps := hp.knownWireCapBps / mbps
	gotTargetMbps := hp.effectiveTargetBps / mbps
	// Verify temporary policer cap blocks immediate re-escalation above 20%.
	hp.lossEWMA = 0.35
	_ = pacer.updateAutoFECLocked(hp, now.Add(1500*time.Millisecond), 0.35, true, false, true)
	reEsc := pacer.updateAutoFECLocked(hp, now.Add(1800*time.Millisecond), 0.35, true, false, true)
	hp.mu.Unlock()

	if rbFEC2.reason != "policer-rollback" || gotFEC != 20 {
		t.Fatalf("expected policer-rollback to 20%% FEC, got rbFEC=%+v active=%d", rbFEC2, gotFEC)
	}
	if rbTune2.reason != "policer-rollback" {
		t.Fatalf("expected auto-tune policer-rollback, got %+v", rbTune2)
	}
	if gotCapMbps <= 100 || gotCapMbps >= 200 {
		t.Fatalf("learned knownWireCapBps = %.1f Mbps, want strictly below 200 Mbps policer (100..200)", gotCapMbps)
	}
	if gotWireMbps > gotCapMbps+0.5 || gotWireMbps >= 200 {
		t.Fatalf("post-rollback wireBps = %.1f Mbps must be clamped <= knownWireCapBps (%.1f Mbps) and < 200 Mbps", gotWireMbps, gotCapMbps)
	}
	if gotTargetMbps >= 200 {
		t.Fatalf("post-rollback effectiveTargetBps = %.1f Mbps, expected < 200 Mbps", gotTargetMbps)
	}
	if reEsc.newPct > 20 {
		t.Fatalf("re-escalation above policer cap 20%% should be blocked during cooldown, got %+v", reEsc)
	}
}

func TestFECProbePassesOnGenuineRandomLoss(t *testing.T) {
	stub := &stubPacketConn{}
	autoTuneOn := true
	cfg := config.KCPConfig{
		Mode:          "brutal",
		BandwidthMbps: 250,
		DataShards:    10,
		ParityShards:  3,
		AutoTune:      &autoTuneOn,
	}
	pacer := WrapBrutalPacketConn(stub, cfg).(*PacedPacketConn)
	defer pacer.Close()

	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 43), Port: 443}
	pacer.EnableHostDynamicFEC(peer)
	hp := pacer.getPeer(peer).host

	const mbps = 1_000_000.0 / 8.0
	now := time.Now()
	floorBps := overloadFloorMbps * mbps

	// Genuine 22% random loss on a 600 Mbps link (no policer):
	// Escalate 30% -> 40% (20/8), then parity drops residual loss from 22% -> 7% and lifts goodput 140 -> 195 Mbps.
	hp.mu.Lock()
	hp.winNew = 256
	hp.lossEWMA = 0.22
	hp.deliveryEWMA = 140 * mbps
	pacer.updateWireBpsLocked(hp)
	preWire := hp.wireBps

	_ = pacer.updateAutoFECLocked(hp, now, 0.22, true, false, true)
	chg := pacer.updateAutoFECLocked(hp, now.Add(300*time.Millisecond), 0.22, true, false, true)
	if chg.newPct != 40 {
		hp.mu.Unlock()
		t.Fatalf("expected escalation 30%%->40%%, got %+v", chg)
	}
	pacer.armFECProbeLocked(hp, now.Add(300*time.Millisecond), chg.oldPct, preWire, 0.22, 140*mbps)
	pacer.updateWireBpsLocked(hp)

	// Post-settle window: RS 20/8 recovers packets -> loss drops sharply and goodput rises!
	rbFEC, rbTune := pacer.verifyFECProbeLocked(hp, now.Add(700*time.Millisecond), 0.07, 195*mbps, 250*mbps, true, floorBps, false)
	probeActive := hp.fecProbeActive
	gotFEC := hp.activeFECPct.Load()
	gotCap := hp.knownWireCapBps
	gotTargetMbps := hp.effectiveTargetBps / mbps
	hp.mu.Unlock()

	if rbFEC.reason != "" || rbTune.reason != "" {
		t.Fatalf("genuine random loss must NOT trigger rollback, got rbFEC=%+v rbTune=%+v", rbFEC, rbTune)
	}
	if probeActive {
		t.Fatal("expected fecProbeActive to clear immediately after delivery/loss improved")
	}
	if gotFEC != 40 || gotCap != 0 || gotTargetMbps != 250 {
		t.Fatalf("unexpected state after passing probe: fec=%d cap=%.1f target=%.1f", gotFEC, gotCap, gotTargetMbps)
	}
}

func TestExtFECPolicerProbeRollback(t *testing.T) {
	const mbps = 1_000_000.0 / 8.0
	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 44), Port: 443}
	mc := newFakeAckPacketConn(peer)
	defer mc.Close()
	autoTuneOn := true
	cfg := config.KCPConfig{
		Mode:          "brutal",
		MTU:           1350,
		BandwidthMbps: 300,
		DataShards:    10,
		ParityShards:  3,
		AutoTune:      &autoTuneOn,
	}
	pacer := WrapBrutalPacketConn(mc, cfg).(*PacedPacketConn)
	defer pacer.Close()
	sess, err := kcp.NewConn2(peer, nil, 10, 3, mc)
	if err != nil {
		t.Fatalf("NewConn2: %v", err)
	}
	defer sess.Close()
	pacer.RegisterKCPSession(peer, sess)
	pacer.EnableSessionFECCaps(peer, sess, true, true, false)

	hp := pacer.getPeer(peer).host
	now := time.Now()
	hp.mu.Lock()
	hp.bbrStarted = true
	hp.bbrState = bbrProbeBW
	hp.effectiveTargetBps = 250 * mbps
	hp.deliveryEWMA = 140 * mbps
	hp.peerRawLossValid = true
	hp.peerRawLastAt = now
	hp.peerRawLoss = 0.28
	hp.peerSteadyHasSample = true
	hp.peerSteadyLoss = 0.28
	hp.randomLossProven = true
	hp.randomLossEst = 0.28
	pacer.setActiveFECLocked(hp, 30)
	pacer.updateWireBpsLocked(hp)
	hp.winNew = 2000
	hp.winRetrans = 500
	hp.winWireBytes = uint64(250 * mbps * 0.3)
	hp.winAckedSegs.Store(uint64((140 * mbps * 0.3) / pacer.segPayloadB))
	hp.winStart = now.Add(-300 * time.Millisecond)
	hp.mu.Unlock()

	// Trigger ext-loss escalation through paceWaitBatch -> must arm fecProbeActive.
	_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, 1, 64), peer)

	hp.mu.Lock()
	armed := hp.fecProbeActive
	afterEscFEC := int(hp.activeFECPct.Load())
	hp.mu.Unlock()
	if !armed || afterEscFEC <= 30 {
		t.Fatalf("expected ext-loss escalation (>30%%) to arm fecProbeActive, got armed=%v fec=%d%%", armed, afterEscFEC)
	}

	// Simulate 2 consecutive post-settle stalled/overdriven bulk windows -> policer rollback.
	// At 30%->60% K=40 parity inside a fixed 250M wire cap, parity displaces goodput 140->~114 Mbps.
	sn := uint32(2)
	for range 2 {
		hp.mu.Lock()
		hp.fecProbeAt = time.Now().Add(-time.Second)
		hp.winNew = 4000
		hp.winRetrans = 2000 // 33% residual loss, curTxBps > 1.10 * deliveredBps
		hp.winWireBytes = uint64(250 * mbps * 0.3)
		hp.winAckedSegs.Store(uint64((114 * mbps * 0.3) / pacer.segPayloadB))
		hp.winStart = time.Now().Add(-300 * time.Millisecond)
		hp.mu.Unlock()
		_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, sn, 64), peer)
		sn++
	}

	hp.mu.Lock()
	rbFEC := int(hp.activeFECPct.Load())
	gotCap := hp.knownWireCapBps / mbps
	polCap := hp.policerCapActive
	peakWire := hp.peakDelivWireBps / mbps
	cruiseEWMA := hp.probeCruiseDelivEWMA / mbps
	filterMax := hp.bwFilter.Max(time.Now(), txBWFilterWindow) / mbps
	hp.mu.Unlock()
	if rbFEC > 20 || !polCap || gotCap <= 0 || gotCap >= 250 {
		t.Fatalf("expected ext-loss policer rollback (fec<=20%%, polCap=true, cap in (0,250)), got fec=%d%% polCap=%v cap=%.1f",
			rbFEC, polCap, gotCap)
	}
	if peakWire > gotCap*1.01 || cruiseEWMA > gotCap*1.01 || filterMax > gotCap*1.01 {
		t.Fatalf("expected rollback to reset peak/cruise/bwFilter to <= cap=%.1f, got peak=%.1f cruise=%.1f filter=%.1f",
			gotCap, peakWire, cruiseEWMA, filterMax)
	}
}

func TestExtFECProbePassesWhenParityCutsHighRandomLoss(t *testing.T) {
	const mbps = 1_000_000.0 / 8.0
	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 45), Port: 443}
	mc := newFakeAckPacketConn(peer)
	defer mc.Close()
	autoTuneOn := true
	cfg := config.KCPConfig{
		Mode:          "brutal",
		MTU:           1350,
		BandwidthMbps: 300,
		DataShards:    10,
		ParityShards:  3,
		AutoTune:      &autoTuneOn,
	}
	pacer := WrapBrutalPacketConn(mc, cfg).(*PacedPacketConn)
	defer pacer.Close()
	sess, err := kcp.NewConn2(peer, nil, 10, 3, mc)
	if err != nil {
		t.Fatalf("NewConn2: %v", err)
	}
	defer sess.Close()
	pacer.RegisterKCPSession(peer, sess)
	pacer.EnableSessionFECCaps(peer, sess, true, true, false)

	hp := pacer.getPeer(peer).host
	now := time.Now()
	floorBps := overloadFloorMbps * mbps

	// (a) high-loss evening route regression: 65% -> 95% FEC inside fixed BBR wire budget cuts loss 38.7% -> 27.2%
	//     and retains 21/25 = 84% goodput -> must PASS (no rollback, clear probe).
	hp.mu.Lock()
	hp.bbrStarted = true
	hp.bbrState = bbrProbeBW
	hp.effectiveTargetBps = 60 * mbps
	hp.wireBps = 60 * mbps
	hp.deliveryEWMA = 25 * mbps
	hp.lossEWMA = 0.387
	pacer.setActiveFECLocked(hp, 95)
	pacer.armFECProbeLocked(hp, now, 65, 60*mbps, 0.387, 25*mbps)
	rbFEC, rbTune := pacer.verifyFECProbeLocked(hp, now.Add(700*time.Millisecond), 0.272, 21*mbps, 60*mbps, true, floorBps, true)
	active := hp.fecProbeActive
	gotFEC := int(hp.activeFECPct.Load())
	gotTarget := hp.effectiveTargetBps / mbps
	hp.mu.Unlock()
	if rbFEC.reason != "" || rbTune.reason != "" || active || gotFEC != 95 || gotTarget < 59.9 {
		t.Fatalf("high-loss evening route parity loss-relief must PASS probe: rbFEC=%+v rbTune=%+v active=%v fec=%d%% target=%.1f",
			rbFEC, rbTune, active, gotFEC, gotTarget)
	}

	// (b) Proven high random loss link (fresh phaseDown baseline @38%) must NOT false-rollback
	//     even if 2 post-settle windows see 36% residual loss with >=75% goodput retained.
	hp.mu.Lock()
	hp.fate.ResetDown()
	hp.fate.Record(phaseDown, 100, 38, now)
	hp.randomLossProven = true
	hp.randomLossEst = 0.38
	hp.deliveryEWMA = 25 * mbps
	hp.lossEWMA = 0.38
	pacer.setActiveFECLocked(hp, 95)
	pacer.armFECProbeLocked(hp, now, 65, 60*mbps, 0.38, 25*mbps)
	var lastFEC fecChange
	var lastTune autoTuneChange
	for i := 1; i <= 2; i++ {
		lastFEC, lastTune = pacer.verifyFECProbeLocked(hp, now.Add(time.Duration(600+i*250)*time.Millisecond), 0.36, 20*mbps, 60*mbps, true, floorBps, true)
	}
	gotFEC2 := int(hp.activeFECPct.Load())
	polCap2 := hp.policerCapActive
	hp.mu.Unlock()
	if lastFEC.reason != "" || lastTune.reason != "" || gotFEC2 != 95 || polCap2 {
		t.Fatalf("proven high random loss must NOT false-rollback: rbFEC=%+v rbTune=%+v fec=%d%% polCap=%v",
			lastFEC, lastTune, gotFEC2, polCap2)
	}
}

func TestStreamFECCapNegotiationAndPacketInspection(t *testing.T) {
	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 77), Port: 443}
	mc := newFakeAckPacketConn(peer)
	defer mc.Close()
	autoFEC := true
	autoTune := true
	cfg := config.KCPConfig{
		Mode:          "brutal",
		BandwidthMbps: 200,
		DataShards:    10,
		ParityShards:  3,
		AutoFEC:       &autoFEC,
		AutoTune:      &autoTune,
	}
	pacer := WrapBrutalPacketConn(mc, cfg).(*PacedPacketConn)
	defer pacer.Close()

	// Build synthetic StreamFEC data (0x00f7), proactive repair (0x00f8), and HARQ repair (0x01f8) packets.
	dataPkt := make([]byte, fecHeaderLen+2+24)
	binary.LittleEndian.PutUint32(dataPkt[0:4], 42)
	binary.LittleEndian.PutUint16(dataPkt[4:6], fecTypeStreamData)
	binary.LittleEndian.PutUint16(dataPkt[6:8], 26)
	dataPkt[8+4] = kcpCmdPush
	binary.LittleEndian.PutUint32(dataPkt[8+12:8+16], 1001)
	binary.LittleEndian.PutUint32(dataPkt[8+16:8+20], 999)

	isACK, isPush, sn, isParity, _, _, _, _ := pacer.inspectOutgoing(dataPkt)
	if isACK || !isPush || sn != 1001 || isParity {
		t.Fatalf("inspectOutgoing(0x00f7) = ack=%v push=%v sn=%d parity=%v", isACK, isPush, sn, isParity)
	}
	una, hasUNA, isFECData, isFECParity, isBypass, inPush, pushSN := pacer.inspectIncoming(dataPkt)
	if !hasUNA || una != 999 || !isFECData || isFECParity || isBypass || !inPush || pushSN != 1001 {
		t.Fatalf("inspectIncoming(0x00f7) = una=%d(%v) data=%v parity=%v bypass=%v push=%v(%d)",
			una, hasUNA, isFECData, isFECParity, isBypass, inPush, pushSN)
	}

	repPkt := make([]byte, 20)
	binary.LittleEndian.PutUint16(repPkt[4:6], fecTypeStreamRepair)
	isACK, isPush, _, isParity, _, _, _, _ = pacer.inspectOutgoing(repPkt)
	if isACK || isPush || isParity {
		t.Fatalf("inspectOutgoing(0x00f8) must not be pruned: ack=%v push=%v parity=%v", isACK, isPush, isParity)
	}
	_, _, isFECData, isFECParity, _, _, _ = pacer.inspectIncoming(repPkt)
	if isFECData || !isFECParity {
		t.Fatalf("inspectIncoming(0x00f8) want isFECParity=true, got data=%v parity=%v", isFECData, isFECParity)
	}

	harqPkt := make([]byte, 20)
	binary.LittleEndian.PutUint16(harqPkt[4:6], fecTypeStreamHARQ)
	_, _, isFECData, isFECParity, _, _, _ = pacer.inspectIncoming(harqPkt)
	if isFECData || isFECParity {
		t.Fatalf("inspectIncoming(0x01f8) want data=false parity=false, got data=%v parity=%v", isFECData, isFECParity)
	}

	// Verify per-session EnableSessionStreamFEC unlocks 95% without affecting legacy sibling session.
	sessStream, err := kcp.NewConn2(peer, nil, 10, 3, mc)
	if err != nil {
		t.Fatalf("NewConn2 stream: %v", err)
	}
	defer sessStream.Close()
	sessLegacy, err := kcp.NewConn2(peer, nil, 10, 3, mc)
	if err != nil {
		t.Fatalf("NewConn2 legacy: %v", err)
	}
	defer sessLegacy.Close()

	pacer.RegisterKCPSession(peer, sessStream)
	pacer.RegisterKCPSession(peer, sessLegacy)
	pacer.EnableSessionStreamFEC(peer, sessStream, true)

	if got := pacer.SessionMaxFECPct(peer, sessStream); got != extMaxFECPct {
		t.Fatalf("stream session max FEC = %d%%, want %d%%", got, extMaxFECPct)
	}
	if got := pacer.SessionMaxFECPct(peer, sessLegacy); got != pacer.maxFECPct {
		t.Fatalf("legacy sibling max FEC = %d%%, want %d%%", got, pacer.maxFECPct)
	}
}

func TestSeededRXLossDoesNotLeakIntoOOBOrObservedLoss(t *testing.T) {
	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 88), Port: 443}
	mc := newFakeAckPacketConn(peer)
	defer mc.Close()
	autoFEC := true
	cfg := config.KCPConfig{
		Mode:          "brutal",
		BandwidthMbps: 200,
		DataShards:    10,
		ParityShards:  3,
		AutoFEC:       &autoFEC,
	}
	pacer := WrapBrutalPacketConn(mc, cfg).(*PacedPacketConn)
	defer pacer.Close()

	sess, err := kcp.NewConn2(peer, nil, 10, 3, mc)
	if err != nil {
		t.Fatalf("NewConn2: %v", err)
	}
	defer sess.Close()
	pacer.RegisterKCPSession(peer, sess)

	// Drain any initial session packets.
	for {
		select {
		case <-mc.txCh:
		default:
			goto drainedInit
		}
	}
drainedInit:

	// Seed 15% historical RX loss from persistent node memory.
	pacer.SeedHostRXLoss(peer, 0.15)
	if pct, ok := pacer.HostObservedLossPct(peer); ok {
		t.Fatalf("HostObservedLossPct must not report unverified seeded loss, got (%d%%, %v)", pct, ok)
	}

	ps := pacer.getPeer(peer)
	nowNs := time.Now().UnixNano()

	// First 8 clean packets (< 16 threshold for rxLossTracker.HasSample()):
	// applyFlushedRxLoss runs, but maybeSendOOBLossReport must NOT transmit seeded 15% loss.
	pacer.applyFlushedRxLoss(ps, rxLossFlush{exp: 8, miss: 0}, nowNs)
	if pct, ok := pacer.HostObservedLossPct(peer); ok {
		t.Fatalf("HostObservedLossPct after 8 pkts must still wait for live sample, got (%d%%, %v)", pct, ok)
	}
	select {
	case pkt := <-mc.txCh:
		if len(pkt) >= 12+lossReportOOBLen {
			if permille, _, _, _, _, _, _, ok := decodeLossReportOOB(pkt[12:]); ok {
				t.Fatalf("maybeSendOOBLossReport leaked seeded loss (%d permille) before 16 live packets", permille)
			}
		}
	default:
	}

	// Next 8 clean packets (total 16 >= 16): rxLossTracker now has a real 0% sample.
	pacer.applyFlushedRxLoss(ps, rxLossFlush{exp: 8, miss: 0}, nowNs+200_000_000)
	if pct, ok := pacer.HostObservedLossPct(peer); !ok || pct != 0 {
		t.Fatalf("HostObservedLossPct after 16 clean pkts = (%d%%, %v), want (0%%, true)", pct, ok)
	}
	select {
	case pkt := <-mc.txCh:
		if len(pkt) < 12+lossReportOOBLen {
			t.Fatalf("expected OOB loss report after 16 pkts, got short pkt len=%d", len(pkt))
		}
		permille, _, exp, lost, _, _, _, ok := decodeLossReportOOB(pkt[12:])
		if !ok || permille != 0 || exp != 16 || lost != 0 {
			t.Fatalf("OOB after 16 clean pkts = (permille=%d exp=%d lost=%d ok=%v), want (0, 16, 0, true)", permille, exp, lost, ok)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for OOB loss report after 16 clean packets")
	}
}
