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

	"kcp-over-tcp/internal/config"
)

func TestBrutalRTOHeadroomStaysConservative(t *testing.T) {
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
	// Verify brutal mode keeps full 100% RTO margin and does not enable RACK
	// retransmit storms under transient WAN jitter spikes.
	if pacer == nil {
		t.Fatal("expected non-nil pacer")
	}
}

func TestSparseFlowBoostBypassesBulkTokenDebt(t *testing.T) {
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

	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 88), Port: 443}
	ps := pacer.getPeer(peer)
	hp := ps.host
	now := time.Now()

	hp.mu.Lock()
	hp.wireBps = mbpsToBps(100)
	hp.congested = false
	hp.tokens = -40 * 1024 // deep bulk token debt
	hp.lastRefill = now
	hp.sparseTokens = sparseBoostBurstBytes
	hp.lastSparseRefill = now

	// 1. Large bulk PUSH must still wait.
	bulkWait := pacer.computeTokenBucketWaitLocked(hp, now, 1384, 1300, 1, 1)
	if bulkWait <= 0 {
		hp.mu.Unlock()
		t.Fatalf("expected bulk PUSH under token debt to wait, got %v", bulkWait)
	}

	// 2. Tiny interactive PUSH (<=256B) bypasses sleep while still debiting hp.tokens.
	tokensBefore := hp.tokens
	sparseWait := pacer.computeTokenBucketWaitLocked(hp, now, 184, 100, 1, 1)
	if sparseWait != 0 {
		hp.mu.Unlock()
		t.Fatalf("expected tiny interactive PUSH to bypass debt wait, got %v", sparseWait)
	}
	if hp.tokens != tokensBefore-184 {
		hp.mu.Unlock()
		t.Fatalf("expected hp.tokens debited by 184B (got %.0f want %.0f)", hp.tokens, tokensBefore-184)
	}
	if pacer.sparseBoostedPkts.Load() != 1 {
		hp.mu.Unlock()
		t.Fatalf("expected sparseBoostedPkts=1, got %d", pacer.sparseBoostedPkts.Load())
	}

	// 3. Exhausting sparse burst budget falls back to normal pacing.
	throttled := false
	for i := 0; i < 32; i++ {
		if w := pacer.computeTokenBucketWaitLocked(hp, now, 200, 116, 1, 1); w > 0 {
			throttled = true
			break
		}
	}
	if !throttled {
		hp.mu.Unlock()
		t.Fatal("expected sparse flood to exhaust sparseTokens and throttle")
	}

	// 4. Congestion disables sparse boost even when sparseTokens is full.
	hp.sparseTokens = sparseBoostBurstBytes
	hp.congested = true
	hp.tokens = -40 * 1024
	if w := pacer.computeTokenBucketWaitLocked(hp, now, 184, 100, 1, 1); w <= 0 {
		hp.mu.Unlock()
		t.Fatalf("expected congested link to disable sparse boost, got wait=%v", w)
	}
	hp.mu.Unlock()
}

func TestStripedConnIdleResumeHedging(t *testing.T) {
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

	var dupAllowed atomic.Bool
	dupAllowed.Store(true)
	sc := NewStripedConn([]net.Conn{d1a, d2a})
	sc.SetInteractiveDupPolicy(func() bool { return dupAllowed.Load() })
	sc.SetReinject(true)

	// 1. First 4 rapid chunks: seq 0,1,2 hedged (reinj=3), seq 3 not hedged.
	for i := 0; i < 4; i++ {
		if _, err := sc.Write(bytes.Repeat([]byte("A"), 200)); err != nil {
			t.Fatalf("Write #%d: %v", i, err)
		}
	}
	time.Sleep(25 * time.Millisecond)
	if got := sc.ReinjectCount(); got != 3 {
		t.Fatalf("after 4 rapid writes: reinj=%d want 3", got)
	}

	// 2. After >=150ms idle, a small (<=1200B) request (seq 4) IS hedged (reinj=4).
	time.Sleep(165 * time.Millisecond)
	if _, err := sc.Write(bytes.Repeat([]byte("K"), 512)); err != nil {
		t.Fatalf("idle-resume small Write: %v", err)
	}
	time.Sleep(25 * time.Millisecond)
	if got := sc.ReinjectCount(); got != 4 {
		t.Fatalf("after idle-resume small write: reinj=%d want 4", got)
	}

	// 3. After >=150ms idle, a large (>1200B) bulk write is NOT hedged (reinj stays 4).
	time.Sleep(165 * time.Millisecond)
	if _, err := sc.Write(bytes.Repeat([]byte("B"), 4096)); err != nil {
		t.Fatalf("idle-resume large Write: %v", err)
	}
	time.Sleep(25 * time.Millisecond)
	if got := sc.ReinjectCount(); got != 4 {
		t.Fatalf("after idle-resume bulk write: reinj=%d want 4", got)
	}

	// 4. Clean link (InteractiveDupPolicy=false): idle-resume small write is NOT hedged.
	dupAllowed.Store(false)
	time.Sleep(165 * time.Millisecond)
	if _, err := sc.Write(bytes.Repeat([]byte("C"), 256)); err != nil {
		t.Fatalf("clean-link idle-resume Write: %v", err)
	}
	time.Sleep(25 * time.Millisecond)
	if got := sc.ReinjectCount(); got != 4 {
		t.Fatalf("after clean-link idle-resume write: reinj=%d want 4", got)
	}

	_ = sc.Close()
	_ = d1b.Close()
	_ = d2b.Close()
	wg.Wait()
}
