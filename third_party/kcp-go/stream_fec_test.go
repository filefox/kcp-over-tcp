package kcp

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math/rand"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"github.com/klauspost/reedsolomon"
	libnetip "github.com/xtaci/xlib-go/net/netip"
)

func makeStreamTestDataPkt(seq int, payloadLen int, fill byte) []byte {
	// Include valid minimal KCP header (24 bytes) with PUSH cmd=81 and sn=seq
	// so kcpFrameHasPush / kcpFrameMaxPushSN treat it as a real PUSH packet.
	kcpLen := payloadLen
	if kcpLen < IKCP_OVERHEAD {
		kcpLen = IKCP_OVERHEAD
	}
	b := make([]byte, fecHeaderSize+2+kcpLen)
	frame := b[fecHeaderSize+2:]
	binary.LittleEndian.PutUint32(frame[0:4], 77)
	frame[4] = IKCP_CMD_PUSH
	binary.LittleEndian.PutUint32(frame[12:16], uint32(seq))
	binary.LittleEndian.PutUint32(frame[20:24], uint32(kcpLen-IKCP_OVERHEAD))
	for i := IKCP_OVERHEAD; i < kcpLen; i++ {
		frame[i] = fill ^ byte(i*7+seq)
	}
	return b
}

func makeStreamTestDataPktExact(seq int, kcpPayload []byte) []byte {
	b := make([]byte, fecHeaderSize+2+len(kcpPayload))
	copy(b[fecHeaderSize+2:], kcpPayload)
	return b
}

func copySlices(in [][]byte) [][]byte {
	if len(in) == 0 {
		return nil
	}
	out := make([][]byte, len(in))
	for i := range in {
		out[i] = append([]byte(nil), in[i]...)
	}
	return out
}

func verifyRecoveredPayload(t *testing.T, recs [][]byte, wantBySize map[string]bool) int {
	t.Helper()
	for _, r := range recs {
		if len(r) < 2 {
			t.Fatalf("short recovered slice len=%d", len(r))
		}
		sz := int(binary.LittleEndian.Uint16(r[:2]))
		if sz < 2 || sz > len(r) {
			t.Fatalf("invalid recovered size sz=%d len=%d", sz, len(r))
		}
		if !wantBySize[string(r[:sz])] {
			t.Fatalf("recovered unknown/corrupted payload (sz=%d)", sz)
		}
		delete(wantBySize, string(r[:sz]))
		defaultBufferPool.Put(r)
	}
	return len(recs)
}

func TestStreamFECSingleLossPureXOR(t *testing.T) {
	enc := newStreamFECEncoder(0)
	enc.SetProfile(StreamFECProfileLowCPU)
	enc.SetFECPct(10) // 1 repair every 10 packets, window <= 24 -> disjoint XOR!
	enc.SetAckedKCPSN(0)

	dec := newStreamFECDecoder()
	dec.SetProfile(StreamFECProfileLowCPU)
	defer dec.clear()

	lost := make(map[string]bool)
	totalRecovered := 0

	for i := 0; i < 60; i++ {
		pkt := makeStreamTestDataPkt(i, 1200, byte(i+1))
		reps := copySlices(enc.encode(pkt, maxPacketSize))
		// Advance KCP UNA periodically so each new 10-packet span starts disjoint from prior XOR repair.
		if i%10 == 9 {
			enc.SetAckedKCPSN(uint32(i + 1))
		}
		// Drop packet #3 of every 10-packet group.
		if i%10 == 3 {
			lost[string(pkt[fecHeaderSize:])] = true
		} else {
			recs := dec.decode(fecPacket(pkt))
			totalRecovered += verifyRecoveredPayload(t, recs, lost)
		}
		for _, rep := range reps {
			recs := dec.decode(fecPacket(rep))
			totalRecovered += verifyRecoveredPayload(t, recs, lost)
		}
	}
	if totalRecovered != 6 || len(lost) != 0 {
		t.Fatalf("single-loss pure XOR recovery failed: recovered=%d remaining=%d", totalRecovered, len(lost))
	}
	if enc.xorRepairs.Load() != 6 || enc.cauchyRepairs.Load() != 0 {
		t.Fatalf("expected 6 pure-XOR and 0 Cauchy repairs, got xor=%d cauchy=%d",
			enc.xorRepairs.Load(), enc.cauchyRepairs.Load())
	}
}

func TestStreamFECMultiLossBurstsAndVariableSizes(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	for _, burst := range []int{2, 4, 8, 12} {
		t.Run(fmt.Sprintf("burst_%d", burst), func(t *testing.T) {
			enc := newStreamFECEncoder(0)
			enc.SetProfile(StreamFECProfileFast)
			enc.SetFECPct(0)

			dec := newStreamFECDecoder()
			dec.SetProfile(StreamFECProfileFast)
			defer dec.clear()

			// Send 24 variable-size packets (40..1350B).
			enc.SetFECPct(100) // not allowed directly, clamped to 95; manually flush tail/HARQ repairs too
			var pkts [][]byte
			var reps [][]byte
			for i := 0; i < 24; i++ {
				sz := 40 + rng.Intn(1310)
				pkt := makeStreamTestDataPkt(i, sz, byte(i*11+3))
				r := copySlices(enc.encode(pkt, maxPacketSize))
				pkts = append(pkts, pkt)
				reps = append(reps, r...)
			}
			// Drop `burst` consecutive packets starting at index 5.
			lost := make(map[string]bool)
			for i := 0; i < 24; i++ {
				if i >= 5 && i < 5+burst {
					lost[string(pkts[i][fecHeaderSize:])] = true
					continue
				}
				recs := dec.decode(fecPacket(pkts[i]))
				verifyRecoveredPayload(t, recs, lost)
			}
			// Shuffle repairs to test out-of-order arrival.
			rng.Shuffle(len(reps), func(i, j int) { reps[i], reps[j] = reps[j], reps[i] })
			for _, rep := range reps {
				recs := dec.decode(fecPacket(rep))
				verifyRecoveredPayload(t, recs, lost)
			}
			// Request HARQ repairs if burst exceeds proactive count (e.g. burst=12).
			for guard := 0; len(lost) > 0 && guard < 6; guard++ {
				harq := enc.takeHARQRepairs(5, 4, maxPacketSize)
				if len(harq) == 0 {
					break
				}
				for _, h := range harq {
					recs := dec.decode(fecPacket(h))
					verifyRecoveredPayload(t, recs, lost)
					defaultBufferPool.Put(h)
				}
			}
			if len(lost) != 0 {
				t.Fatalf("burst=%d left %d unrecovered packets", burst, len(lost))
			}
		})
	}
}

func TestStreamFECUnaElasticWindowPruning(t *testing.T) {
	enc := newStreamFECEncoder(0)
	enc.SetProfile(StreamFECProfileFast)
	enc.SetFECPct(25)

	for i := 0; i < 20; i++ {
		pkt := makeStreamTestDataPkt(100+i, 500, byte(i))
		_ = enc.encode(pkt, maxPacketSize)
	}
	if w := enc.activeWindow(); w != 20 {
		t.Fatalf("expected active window 20 before UNA, got %d", w)
	}
	// Acknowledge KCP SNs up through 114 (una=115 => 100..114 evicted).
	enc.SetAckedKCPSN(115)
	pkt := makeStreamTestDataPkt(120, 500, 99)
	_ = enc.encode(pkt, maxPacketSize)
	if w := enc.activeWindow(); w != 6 {
		t.Fatalf("expected active window pruned to 6 (115..120), got %d", w)
	}
}

func TestStreamFECTailFlushAndHARQ(t *testing.T) {
	enc := newStreamFECEncoder(0)
	enc.SetProfile(StreamFECProfileLowCPU)
	enc.SetFECPct(20)
	enc.SetTailFlush(true)
	enc.SetTailLossPermille(200)

	dec := newStreamFECDecoder()
	dec.SetProfile(StreamFECProfileLowCPU)
	defer dec.clear()

	var pkts [][]byte
	for i := 0; i < 3; i++ {
		p := makeStreamTestDataPkt(i, 300, byte(0x40+i))
		_ = enc.encode(p, maxPacketSize)
		pkts = append(pkts, p)
	}
	if !enc.HasPendingTail() {
		t.Fatal("expected HasPendingTail() == true")
	}
	tailReps := copySlices(enc.flushTail(maxPacketSize))
	if len(tailReps) < 2 {
		t.Fatalf("expected >=2 tail repairs for 3 pkts @20%% loss, got %d", len(tailReps))
	}
	if enc.HasPendingTail() {
		t.Fatal("expected HasPendingTail() == false after flushTail")
	}

	lost := make(map[string]bool)
	lost[string(pkts[0][fecHeaderSize:])] = true
	lost[string(pkts[1][fecHeaderSize:])] = true
	dec.decode(fecPacket(pkts[2]))
	for _, r := range tailReps {
		verifyRecoveredPayload(t, dec.decode(fecPacket(r)), lost)
	}
	if len(lost) != 0 {
		t.Fatalf("tail flush left %d packets unrecovered", len(lost))
	}

	// Test OOB HARQ NACK codec.
	nack := EncodeStreamHARQNackOOB(123456, 3)
	seq, miss, ok := DecodeStreamHARQNackOOB(nack[:])
	if !ok || seq != 123456 || miss != 3 {
		t.Fatalf("DecodeStreamHARQNackOOB = (%d, %d, %v)", seq, miss, ok)
	}
	if _, _, ok := DecodeStreamHARQNackOOB(nack[:5]); ok {
		t.Fatal("expected short NACK rejected")
	}
}

func TestStreamFECWraparoundAndMalformed(t *testing.T) {
	enc := newStreamFECEncoder(0)
	enc.SetProfile(StreamFECProfileLowCPU)
	enc.SetFECPct(35)
	enc.nextSeq = 0xfffffff8 // force 32-bit wraparound across 0xffffffff -> 0x00000000

	dec := newStreamFECDecoder()
	dec.SetProfile(StreamFECProfileLowCPU)
	defer dec.clear()

	lost := make(map[string]bool)
	for i := 0; i < 40; i++ {
		p := makeStreamTestDataPkt(i, 400, byte(i+5))
		reps := copySlices(enc.encode(p, maxPacketSize))
		if i == 7 || i == 8 || i == 15 {
			lost[string(p[fecHeaderSize:])] = true
		} else {
			verifyRecoveredPayload(t, dec.decode(fecPacket(p)), lost)
		}
		for _, r := range reps {
			verifyRecoveredPayload(t, dec.decode(fecPacket(r)), lost)
		}
	}
	if len(lost) != 0 {
		t.Fatalf("wraparound recovery left %d unrecovered", len(lost))
	}

	// Malformed packets must return nil without panic.
	badCases := [][]byte{
		{},
		{0, 0, 0, 0, 0xf7, 0},
		{0, 0, 0, 0, 0xf8, 0, 0, 0, 10, 0, 1, 2, 3, 4},
		{0, 0, 0, 0, 0xf8, 0, 200, 0, 2, 0, 2, 0}, // winLen > 128
		{0, 0, 0, 0, 0xf8, 0, 2, 127, 2, 0, 2, 0}, // repairID > 126
		make([]byte, maxPacketSize+1),
	}
	for i, bc := range badCases {
		if r := dec.decode(fecPacket(bc)); len(r) != 0 {
			t.Fatalf("badCase[%d] returned %d recovered packets", i, len(r))
		}
	}
}

func TestStreamFECProfileBounds(t *testing.T) {
	enc := newStreamFECEncoder(0)
	enc.SetProfile(StreamFECProfileScalar)
	enc.SetFECPct(25)

	dec := newStreamFECDecoder()
	dec.SetProfile(StreamFECProfileScalar)
	defer dec.clear()

	// Scalar maxWindow=12, maxSolveUnknowns=10.
	var reps [][]byte
	for i := 0; i < 20; i++ {
		p := makeStreamTestDataPkt(i, 200, byte(i))
		reps = append(reps, copySlices(enc.encode(p, maxPacketSize))...)
	}
	if enc.activeWindow() > 12 {
		t.Fatalf("scalar profile exceeded maxWindow=12: got %d", enc.activeWindow())
	}
	// Feed only repairs with zero known packets -> unknowns > 10 must be skipped.
	for _, r := range reps {
		dec.decode(fecPacket(r))
	}
	if dec.skippedOverCap.Load() == 0 {
		t.Fatal("expected scalar profile to skip equations exceeding maxSolveUnknowns=10")
	}
}

func TestStreamFECSessionSwitchAndRace(t *testing.T) {
	var dropCnt atomic.Int32
	ca, cb := newLossyPair(40*time.Millisecond, func(pkt []byte) bool {
		if len(pkt) < 6 {
			return false
		}
		f := binary.LittleEndian.Uint16(pkt[4:6]) & 0x00ff
		if f == typeOOB {
			return false
		}
		return dropCnt.Add(1)%10 == 0
	})
	defer ca.Close()
	defer cb.Close()

	srv := newUDPSession(99, 10, 3, nil, cb, false, libnetip.AddrInterface{}, nil, ca.local, nil)
	defer srv.Close()
	cli := newUDPSession(99, 10, 3, nil, ca, false, libnetip.AddrInterface{}, nil, cb.local, nil)
	defer cli.Close()

	for _, s := range []*UDPSession{srv, cli} {
		s.SetNoDelay(1, 10, 3, 1)
		s.SetACKNoDelay(true)
		s.SetStreamMode(true)
		s.SetWriteDelay(false)
		s.SetWindowSize(256, 256)
		s.SetHARQEnabled(true)
		s.SetFECBypassMarker(true)
		s.SetFECTailFlush(true)
		s.SetFECTailLossPermille(100)
	}

	// Send initial payload on RS, then switch both ends to StreamFEC mid-session.
	msg1 := bytes.Repeat([]byte("A"), 8*1024)
	msg2 := bytes.Repeat([]byte("B"), 48*1024)
	done := make(chan error, 1)
	go func() {
		buf := make([]byte, len(msg1)+len(msg2))
		off := 0
		for off < len(buf) {
			n, err := cli.Read(buf[off:])
			if err != nil {
				done <- err
				return
			}
			off += n
		}
		if !bytes.Equal(buf[:len(msg1)], msg1) || !bytes.Equal(buf[len(msg1):], msg2) {
			done <- fmt.Errorf("payload mismatch after RS->StreamFEC switch")
			return
		}
		done <- nil
	}()

	if _, err := srv.Write(msg1); err != nil {
		t.Fatalf("srv.Write(msg1): %v", err)
	}
	time.Sleep(150 * time.Millisecond)
	srv.SetStreamFECEnabled(true)
	srv.SetStreamFECPct(30)
	cli.SetStreamFECEnabled(true)
	cli.SetStreamFECPct(30)
	if _, err := srv.Write(msg2); err != nil {
		t.Fatalf("srv.Write(msg2): %v", err)
	}

	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(8 * time.Second):
		t.Fatal("timeout waiting for RS->StreamFEC transfer")
	}

	stSrv := srv.StreamFECStats()
	stCli := cli.StreamFECStats()
	t.Logf("StreamFEC switch stats: srv(xor=%d cauchy=%d tail=%d harq=%d) cli(recovered=%d skipped=%d)",
		stSrv.XORRepairs, stSrv.CauchyRepairs, stSrv.TailRepairs, stSrv.HARQRepairs,
		stCli.RecoveredPkts, stCli.SkippedOverCap)
	if stSrv.XORRepairs+stSrv.CauchyRepairs == 0 {
		t.Fatal("expected StreamFEC repairs emitted after switch")
	}
	if stCli.RecoveredPkts == 0 {
		t.Fatal("expected StreamFEC client to report RecoveredPkts > 0")
	}
}

func TestStreamFECMemoryFootprint(t *testing.T) {
	sEnc := unsafe.Sizeof(streamFECEncoder{})
	sDec := unsafe.Sizeof(streamFECDecoder{})
	sEq := unsafe.Sizeof(streamEq{})
	t.Logf("Static sizes: streamFECEncoder=%d B (~%.1f KiB), streamFECDecoder=%d B (~%.1f KiB), streamEq=%d B (~%.1f KiB)",
		sEnc, float64(sEnc)/1024, sDec, float64(sDec)/1024, sEq, float64(sEq)/1024)
	t.Logf("RS K=40+HARQ baseline: fecEncoder shardCache≈%.1f KiB + harqCache cap=2048.0 KiB + fecDecoder tier caches",
		float64(78*maxPacketSize)/1024)
}

type simResult struct {
	residualPct float64
	waitP50     int
	waitP95     int
	waitMax     int
	xorPct      float64
}

func percentileInt(vals []int, p float64) int {
	if len(vals) == 0 {
		return 0
	}
	cp := append([]int(nil), vals...)
	sort.Ints(cp)
	idx := int(float64(len(cp)-1) * p)
	if idx < 0 {
		idx = 0
	}
	if idx >= len(cp) {
		idx = len(cp) - 1
	}
	return cp[idx]
}

func simulateRSBlock(seed int64, ds, ps int, lossPct float64, burstLen int, totalData int) simResult {
	rng := rand.New(rand.NewSource(seed))
	enc := newFECEncoder(ds, ps, 0)
	dec := newFECDecoderFixed(ds, ps)
	defer dec.clearAllSlots()

	sentAt := make(map[string]int)
	lostTime := make(map[string]int)
	var waits []int
	totalLost := 0
	recovered := 0
	burstRem := 0
	wireIdx := 0

	shouldDrop := func() bool {
		if burstLen <= 1 {
			return rng.Float64() < lossPct
		}
		if burstRem > 0 {
			burstRem--
			return true
		}
		// Start probability chosen so steady-state drop probability matches lossPct.
		pStart := lossPct / (float64(burstLen) * (1.0 - lossPct))
		if rng.Float64() < pStart {
			burstRem = burstLen - 1
			return true
		}
		return false
	}

	for i := 0; i < totalData; i++ {
		pkt := makeStreamTestDataPkt(i, 1200, byte(i))
		parity := copySlices(enc.encode(pkt, 100000))
		key := string(pkt[fecHeaderSize:])
		sentAt[key] = wireIdx
		wireIdx++
		if shouldDrop() {
			totalLost++
			lostTime[key] = sentAt[key]
		} else {
			recs := dec.decode(fecPacket(pkt))
			for _, r := range recs {
				sz := int(binary.LittleEndian.Uint16(r[:2]))
				k := string(r[:sz])
				if t0, ok := lostTime[k]; ok {
					waits = append(waits, wireIdx-1-t0)
					delete(lostTime, k)
					recovered++
				}
				defaultBufferPool.Put(r)
			}
		}
		for _, par := range parity {
			wireIdx++
			if !shouldDrop() {
				recs := dec.decode(fecPacket(par))
				for _, r := range recs {
					sz := int(binary.LittleEndian.Uint16(r[:2]))
					k := string(r[:sz])
					if t0, ok := lostTime[k]; ok {
						waits = append(waits, wireIdx-1-t0)
						delete(lostTime, k)
						recovered++
					}
					defaultBufferPool.Put(r)
				}
			}
		}
	}
	resPct := 0.0
	if totalData > 0 {
		resPct = float64(totalLost-recovered) * 100.0 / float64(totalData)
	}
	return simResult{
		residualPct: resPct,
		waitP50:     percentileInt(waits, 0.50),
		waitP95:     percentileInt(waits, 0.95),
		waitMax:     percentileInt(waits, 1.00),
	}
}

func simulateStreamFEC(seed int64, profile StreamFECProfile, fecPct int, lossPct float64, burstLen int, totalData int, simRTTPkts int) simResult {
	rng := rand.New(rand.NewSource(seed))
	enc := newStreamFECEncoder(0)
	enc.SetProfile(profile)
	enc.SetFECPct(fecPct)
	dec := newStreamFECDecoder()
	dec.SetProfile(profile)
	defer dec.clear()

	sentAt := make(map[string]int)
	lostTime := make(map[string]int)
	var waits []int
	totalLost := 0
	recovered := 0
	burstRem := 0
	wireIdx := 0

	shouldDrop := func() bool {
		if burstLen <= 1 {
			return rng.Float64() < lossPct
		}
		if burstRem > 0 {
			burstRem--
			return true
		}
		pStart := lossPct / (float64(burstLen) * (1.0 - lossPct))
		if rng.Float64() < pStart {
			burstRem = burstLen - 1
			return true
		}
		return false
	}

	for i := 0; i < totalData; i++ {
		if simRTTPkts > 0 && i >= simRTTPkts {
			enc.SetAckedKCPSN(uint32(i - simRTTPkts))
		}
		pkt := makeStreamTestDataPkt(i, 1200, byte(i))
		reps := copySlices(enc.encode(pkt, maxPacketSize))
		key := string(pkt[fecHeaderSize:])
		sentAt[key] = wireIdx
		wireIdx++
		if shouldDrop() {
			totalLost++
			lostTime[key] = sentAt[key]
		} else {
			recs := dec.decode(fecPacket(pkt))
			for _, r := range recs {
				sz := int(binary.LittleEndian.Uint16(r[:2]))
				k := string(r[:sz])
				if t0, ok := lostTime[k]; ok {
					waits = append(waits, wireIdx-1-t0)
					delete(lostTime, k)
					recovered++
				}
				defaultBufferPool.Put(r)
			}
		}
		for _, rep := range reps {
			wireIdx++
			if !shouldDrop() {
				recs := dec.decode(fecPacket(rep))
				for _, r := range recs {
					sz := int(binary.LittleEndian.Uint16(r[:2]))
					k := string(r[:sz])
					if t0, ok := lostTime[k]; ok {
						waits = append(waits, wireIdx-1-t0)
						delete(lostTime, k)
						recovered++
					}
					defaultBufferPool.Put(r)
				}
			}
		}
	}
	totRep := enc.xorRepairs.Load() + enc.cauchyRepairs.Load()
	xorPct := 0.0
	if totRep > 0 {
		xorPct = float64(enc.xorRepairs.Load()) * 100.0 / float64(totRep)
	}
	resPct := 0.0
	if totalData > 0 {
		resPct = float64(totalLost-recovered) * 100.0 / float64(totalData)
	}
	return simResult{
		residualPct: resPct,
		waitP50:     percentileInt(waits, 0.50),
		waitP95:     percentileInt(waits, 0.95),
		waitMax:     percentileInt(waits, 1.00),
		xorPct:      xorPct,
	}
}

func TestCompareBlockRSvsStreamFEC_RecoveryAndPackets(t *testing.T) {
	const totalData = 8000
	t.Log("==== Random Loss Comparison (8000 packets, identical FEC%, wait = wire packets until recovered) ====")
	t.Logf("%-14s %5s %5s %8s %8s %8s %8s %7s", "Scheme", "Loss%", "FEC%", "Resid%", "WaitP50", "WaitP95", "WaitMax", "XOR%")
	randomCases := []struct {
		loss float64
		ds   int
		ps   int
		fec  int
	}{
		{0.01, 40, 4, 10},
		{0.05, 40, 6, 15},
		{0.10, 40, 10, 25},
		{0.20, 40, 18, 45},
		{0.30, 40, 28, 70},
		{0.40, 40, 38, 95},
	}
	for _, tc := range randomCases {
		rs := simulateRSBlock(1234, tc.ds, tc.ps, tc.loss, 1, totalData)
		sfFast := simulateStreamFEC(1234, StreamFECProfileFast, tc.fec, tc.loss, 1, totalData, 40)
		sfLow := simulateStreamFEC(1234, StreamFECProfileLowCPU, tc.fec, tc.loss, 1, totalData, 40)
		t.Logf("%-14s %4.0f%% %4d%% %7.2f%% %8d %8d %8d %7s",
			fmt.Sprintf("RS %d/%d", tc.ds, tc.ps), tc.loss*100, tc.fec, rs.residualPct, rs.waitP50, rs.waitP95, rs.waitMax, "-")
		t.Logf("%-14s %4.0f%% %4d%% %7.2f%% %8d %8d %8d %6.1f%%",
			"Stream-Fast", tc.loss*100, tc.fec, sfFast.residualPct, sfFast.waitP50, sfFast.waitP95, sfFast.waitMax, sfFast.xorPct)
		t.Logf("%-14s %4.0f%% %4d%% %7.2f%% %8d %8d %8d %6.1f%%",
			"Stream-LowCPU", tc.loss*100, tc.fec, sfLow.residualPct, sfLow.waitP50, sfLow.waitP95, sfLow.waitMax, sfLow.xorPct)
	}

	t.Log("==== RS 10/3 vs StreamFEC @ 30% FEC (10% random loss) ====")
	rs10 := simulateRSBlock(5678, 10, 3, 0.10, 1, totalData)
	sf30 := simulateStreamFEC(5678, StreamFECProfileFast, 30, 0.10, 1, totalData, 40)
	t.Logf("%-14s %4.0f%% %4d%% %7.2f%% %8d %8d %8d %7s",
		"RS 10/3", 10.0, 30, rs10.residualPct, rs10.waitP50, rs10.waitP95, rs10.waitMax, "-")
	t.Logf("%-14s %4.0f%% %4d%% %7.2f%% %8d %8d %8d %6.1f%%",
		"Stream-Fast", 10.0, 30, sf30.residualPct, sf30.waitP50, sf30.waitP95, sf30.waitMax, sf30.xorPct)

	t.Log("==== Burst Loss Comparison (burst lengths 2, 4, 8) ====")
	for _, bLen := range []int{2, 4, 8} {
		for _, tc := range []struct {
			loss float64
			ds   int
			ps   int
			fec  int
		}{
			{0.10, 40, 12, 30},
			{0.20, 40, 20, 50},
		} {
			rs := simulateRSBlock(2026+int64(bLen), tc.ds, tc.ps, tc.loss, bLen, totalData)
			sf := simulateStreamFEC(2026+int64(bLen), StreamFECProfileFast, tc.fec, tc.loss, bLen, totalData, 40)
			t.Logf("B=%d %-10s %4.0f%% %4d%% %7.2f%% %8d %8d %8d",
				bLen, fmt.Sprintf("RS %d/%d", tc.ds, tc.ps), tc.loss*100, tc.fec, rs.residualPct, rs.waitP50, rs.waitP95, rs.waitMax)
			t.Logf("B=%d %-10s %4.0f%% %4d%% %7.2f%% %8d %8d %8d",
				bLen, "Stream", tc.loss*100, tc.fec, sf.residualPct, sf.waitP50, sf.waitP95, sf.waitMax)
		}
	}
}

func run64KBLatencySim(t *testing.T, useStream bool, ds, ps, fecPct int, lossProb float64, rtt time.Duration) (p50, p95, maxLat time.Duration, amp float64) {
	t.Helper()
	rng := rand.New(rand.NewSource(42))
	var rngMu sync.Mutex
	var txBytes, payloadBytes atomic.Uint64

	ca, cb := newLossyPair(rtt, func(pkt []byte) bool {
		rngMu.Lock()
		drop := rng.Float64() < lossProb
		rngMu.Unlock()
		return drop
	})
	// Wrap cb to count wire TX bytes.
	origWrite := cb.dropFn
	cb.dropFn = func(pkt []byte) bool {
		txBytes.Add(uint64(len(pkt)))
		return origWrite(pkt)
	}
	defer ca.Close()
	defer cb.Close()

	srv := newUDPSession(101, ds, ps, nil, cb, false, libnetip.AddrInterface{}, nil, ca.local, nil)
	defer srv.Close()
	cli := newUDPSession(101, ds, ps, nil, ca, false, libnetip.AddrInterface{}, nil, cb.local, nil)
	defer cli.Close()

	for _, s := range []*UDPSession{srv, cli} {
		s.SetNoDelay(1, 10, 3, 1)
		s.SetMinRTOMarginPct(100)
		s.SetFastAckMaxStep(1)
		s.SetACKNoDelay(true)
		s.SetStreamMode(true)
		s.SetWriteDelay(false)
		s.SetWindowSize(256, 256)
		s.SetHARQEnabled(true)
		s.SetFECBypassMarker(true)
		s.SetFECTailFlush(true)
		s.SetFECTailLossPermille(uint32(lossProb * 1000))
		if useStream {
			s.SetStreamFECEnabled(true)
			s.SetStreamFECPct(fecPct)
			s.SetStreamFECProfile(StreamFECProfileFast)
		}
	}

	const respSize = 64 * 1024
	go func() {
		req := make([]byte, 8)
		resp := bytes.Repeat([]byte("Z"), respSize)
		for {
			if _, err := srv.Read(req); err != nil {
				return
			}
			_, _ = srv.Write(resp)
		}
	}()

	const trials = 8
	lats := make([]time.Duration, 0, trials)
	buf := make([]byte, respSize)
	for i := 0; i < trials; i++ {
		t0 := time.Now()
		if _, err := cli.Write([]byte("GET64KB!")); err != nil {
			t.Fatalf("cli.Write: %v", err)
		}
		off := 0
		for off < respSize {
			n, err := cli.Read(buf[off:])
			if err != nil {
				t.Fatalf("cli.Read: %v", err)
			}
			off += n
		}
		lats = append(lats, time.Since(t0))
		payloadBytes.Add(respSize)
	}
	sort.Slice(lats, func(i, j int) bool { return lats[i] < lats[j] })
	p50 = lats[len(lats)/2]
	p95 = lats[(len(lats)*95)/100]
	maxLat = lats[len(lats)-1]
	amp = float64(txBytes.Load()) / float64(payloadBytes.Load())
	return p50, p95, maxLat, amp
}

func TestCompareBlockRSvsStreamFEC_120msRTT_64KB(t *testing.T) {
	cases := []struct {
		loss float64
		ds   int
		ps   int
		fec  int
	}{
		{0.05, 40, 6, 15},
		{0.10, 40, 10, 25},
		{0.20, 40, 18, 45},
	}
	t.Log("==== End-to-End 120ms RTT, 64KB Response Comparison (8 trials each) ====")
	for _, tc := range cases {
		rs50, rs95, rsMax, rsAmp := run64KBLatencySim(t, false, tc.ds, tc.ps, tc.fec, tc.loss, 120*time.Millisecond)
		sf50, sf95, sfMax, sfAmp := run64KBLatencySim(t, true, tc.ds, tc.ps, tc.fec, tc.loss, 120*time.Millisecond)
		t.Logf("loss=%2.0f%% FEC=%2d%% | RS %d/%d+HARQ: p50=%v p95=%v max=%v amp=x%.2f | StreamFEC+HARQ: p50=%v p95=%v max=%v amp=x%.2f",
			tc.loss*100, tc.fec, tc.ds, tc.ps, rs50.Round(time.Millisecond), rs95.Round(time.Millisecond), rsMax.Round(time.Millisecond), rsAmp,
			sf50.Round(time.Millisecond), sf95.Round(time.Millisecond), sfMax.Round(time.Millisecond), sfAmp)
	}
}

func BenchmarkFECCompare(b *testing.B) {
	defer func() {
		gf256ForceScalar.Store(false)
		gf256ForceSSSE3.Store(false)
	}()

	const pktPayload = 1350
	rsBenchEncodeOpts := func(ds, ps int, opts ...reedsolomon.Option) func(*testing.B) {
		return func(b *testing.B) {
			enc := newFECEncoder(ds, ps, 0)
			if len(opts) > 0 {
				codec, err := reedsolomon.New(ds, ps, append([]reedsolomon.Option{reedsolomon.WithInversionCache(false)}, opts...)...)
				if err != nil {
					b.Fatalf("reedsolomon.New: %v", err)
				}
				enc.codec = codec
			}
			pkts := make([][]byte, ds)
			for i := 0; i < ds; i++ {
				pkts[i] = makeStreamTestDataPkt(i, pktPayload, byte(i))
			}
			b.SetBytes(pktPayload)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				_ = enc.encode(pkts[i%ds], 100000)
			}
		}
	}

	rsSSSE3Opts := []reedsolomon.Option{
		reedsolomon.WithAVX512(false),
		reedsolomon.WithAVXGFNI(false),
		reedsolomon.WithGFNI(false),
		reedsolomon.WithAVX2(false),
	}
	rsScalarOpts := []reedsolomon.Option{
		reedsolomon.WithAVX512(false),
		reedsolomon.WithAVXGFNI(false),
		reedsolomon.WithGFNI(false),
		reedsolomon.WithAVX2(false),
		reedsolomon.WithSSSE3(false),
		reedsolomon.WithSSE2(false),
	}

	b.Run("Encode_RS_10_3", rsBenchEncodeOpts(10, 3))
	b.Run("Encode_RS_40_10", rsBenchEncodeOpts(40, 10))
	b.Run("Encode_RS_40_10_SSSE3", rsBenchEncodeOpts(40, 10, rsSSSE3Opts...))
	b.Run("Encode_RS_40_10_Scalar", rsBenchEncodeOpts(40, 10, rsScalarOpts...))
	b.Run("Encode_RS_40_28", rsBenchEncodeOpts(40, 28))
	b.Run("Encode_RS_40_28_SSSE3", rsBenchEncodeOpts(40, 28, rsSSSE3Opts...))
	b.Run("Encode_RS_40_28_Scalar", rsBenchEncodeOpts(40, 28, rsScalarOpts...))
	b.Run("Encode_RS_40_38", rsBenchEncodeOpts(40, 38))

	streamBenchEncode := func(pct int, profile StreamFECProfile, scalar, ssse3 bool) func(*testing.B) {
		return func(b *testing.B) {
			if ssse3 && !hasSSSE3() {
				b.Skip("no SSSE3")
			}
			if !scalar && !ssse3 && !hasAVX2() {
				b.Skip("no AVX2")
			}
			gf256ForceScalar.Store(scalar)
			gf256ForceSSSE3.Store(ssse3)
			enc := newStreamFECEncoder(0)
			enc.SetProfile(profile)
			enc.SetFECPct(pct)
			pkts := make([][]byte, 64)
			for i := 0; i < 64; i++ {
				pkts[i] = makeStreamTestDataPkt(i, pktPayload, byte(i))
			}
			b.SetBytes(pktPayload)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				_ = enc.encode(pkts[i&63], maxPacketSize)
			}
		}
	}

	for _, pct := range []int{10, 25, 70, 95} {
		b.Run(fmt.Sprintf("Encode_Stream_%dpct_AVX2", pct), streamBenchEncode(pct, StreamFECProfileFast, false, false))
		b.Run(fmt.Sprintf("Encode_Stream_%dpct_SSSE3", pct), streamBenchEncode(pct, StreamFECProfileLowCPU, false, true))
		b.Run(fmt.Sprintf("Encode_Stream_%dpct_Scalar", pct), streamBenchEncode(pct, StreamFECProfileScalar, true, false))
	}

	// No-loss decode hot path.
	b.Run("Decode_NoLoss_RS_40_10", func(b *testing.B) {
		enc := newFECEncoder(40, 10, 0)
		dec := newFECDecoderFixed(40, 10)
		var wire [][]byte
		for i := 0; i < 40; i++ {
			p := makeStreamTestDataPkt(i, pktPayload, byte(i))
			ps := copySlices(enc.encode(p, 100000))
			wire = append(wire, p)
			wire = append(wire, ps...)
		}
		b.SetBytes(pktPayload)
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			p := wire[i%len(wire)]
			binary.LittleEndian.PutUint32(p[0:4], uint32(i/len(wire)*50+i%len(wire)))
			if r := dec.decode(fecPacket(p)); len(r) > 0 {
				defaultBufferPool.Puts(r)
			}
		}
	})
	b.Run("Decode_NoLoss_Stream", func(b *testing.B) {
		dec := newStreamFECDecoder()
		dec.SetProfile(StreamFECProfileFast)
		pkt := makeStreamTestDataPkt(0, pktPayload, 0x33)
		binary.LittleEndian.PutUint16(pkt[4:6], typeStreamData)
		binary.LittleEndian.PutUint16(pkt[fecHeaderSize:], uint16(len(pkt[fecHeaderSize:])))
		b.SetBytes(pktPayload)
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			binary.LittleEndian.PutUint32(pkt[0:4], uint32(i))
			if r := dec.decode(fecPacket(pkt)); len(r) > 0 {
				defaultBufferPool.Puts(r)
			}
		}
	})

	// Lossy decode comparison (10% and 30% periodic packet drops, normalized per data packet).
	rsBenchDecodeLossOpts := func(ds, ps, dropEvery int, opts ...reedsolomon.Option) func(*testing.B) {
		return func(b *testing.B) {
			enc := newFECEncoder(ds, ps, 0)
			dec := newFECDecoderFixed(ds, ps)
			if len(opts) > 0 {
				codec, err := reedsolomon.New(ds, ps, append([]reedsolomon.Option{reedsolomon.WithInversionCache(false)}, opts...)...)
				if err != nil {
					b.Fatalf("reedsolomon.New: %v", err)
				}
				dec.codec = codec
			}
			var stream [][]byte
			for grp := 0; grp < 8; grp++ {
				for i := 0; i < ds; i++ {
					p := makeStreamTestDataPkt(grp*ds+i, pktPayload, byte(i+grp))
					par := copySlices(enc.encode(p, 100000))
					if i%dropEvery != 0 {
						stream = append(stream, p)
					}
					for _, pr := range par {
						stream = append(stream, pr)
					}
				}
			}
			b.SetBytes(pktPayload)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				idx := i % len(stream)
				if idx == 0 {
					dec.clearAllSlots()
					dec.hasNewest = false
				}
				src := stream[idx]
				if r := dec.decode(fecPacket(src)); len(r) > 0 {
					defaultBufferPool.Puts(r)
				}
			}
		}
	}

	b.Run("Decode_10pctLoss_RS_40_10", rsBenchDecodeLossOpts(40, 10, 10))
	b.Run("Decode_10pctLoss_RS_40_10_SSSE3", rsBenchDecodeLossOpts(40, 10, 10, rsSSSE3Opts...))
	b.Run("Decode_10pctLoss_RS_40_10_Scalar", rsBenchDecodeLossOpts(40, 10, 10, rsScalarOpts...))
	b.Run("Decode_30pctLoss_RS_40_28", rsBenchDecodeLossOpts(40, 28, 3))

	streamBenchDecodeLoss := func(pct, dropEvery int, profile StreamFECProfile, scalar, ssse3 bool) func(*testing.B) {
		return func(b *testing.B) {
			if ssse3 && !hasSSSE3() {
				b.Skip("no SSSE3")
			}
			if !scalar && !ssse3 && !hasAVX2() {
				b.Skip("no AVX2")
			}
			gf256ForceScalar.Store(scalar)
			gf256ForceSSSE3.Store(ssse3)
			enc := newStreamFECEncoder(0)
			enc.SetProfile(profile)
			enc.SetFECPct(pct)
			dec := newStreamFECDecoder()
			dec.SetProfile(profile)
			const nData = 200
			var stream [][]byte
			for i := 0; i < nData; i++ {
				if i >= 40 {
					enc.SetAckedKCPSN(uint32(i - 40))
				}
				p := makeStreamTestDataPkt(i, pktPayload, byte(i))
				reps := copySlices(enc.encode(p, maxPacketSize))
				if i%dropEvery != 0 {
					stream = append(stream, p)
				}
				stream = append(stream, reps...)
			}
			b.SetBytes(pktPayload)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				idx := i % len(stream)
				if idx == 0 {
					dec.clear()
				}
				if r := dec.decode(fecPacket(stream[idx])); len(r) > 0 {
					defaultBufferPool.Puts(r)
				}
			}
		}
	}

	b.Run("Decode_10pctLoss_Stream_AVX2", streamBenchDecodeLoss(25, 10, StreamFECProfileFast, false, false))
	b.Run("Decode_10pctLoss_Stream_SSSE3", streamBenchDecodeLoss(25, 10, StreamFECProfileLowCPU, false, true))
	b.Run("Decode_10pctLoss_Stream_Scalar", streamBenchDecodeLoss(25, 10, StreamFECProfileScalar, true, false))
	b.Run("Decode_30pctLoss_Stream_AVX2", streamBenchDecodeLoss(70, 3, StreamFECProfileFast, false, false))
	b.Run("Decode_30pctLoss_Stream_SSSE3", streamBenchDecodeLoss(70, 3, StreamFECProfileLowCPU, false, true))
	b.Run("Decode_30pctLoss_Stream_Scalar", streamBenchDecodeLoss(70, 3, StreamFECProfileScalar, true, false))
}

func TestStreamFECDecodeZeroLossFastPathAndBypassReset(t *testing.T) {
	enc := newStreamFECEncoder(0)
	enc.SetProfile(StreamFECProfileFast)
	enc.SetBypassMarker(true)
	enc.SetFECPct(30)

	dec := newStreamFECDecoder()
	dec.SetProfile(StreamFECProfileFast)
	defer dec.clear()

	var reps [][]byte
	for i := 0; i < 10; i++ {
		p := makeStreamTestDataPkt(i, 1200, byte(i+1))
		r := copySlices(enc.encode(p, maxPacketSize))
		reps = append(reps, r...)
		if got := dec.decode(fecPacket(p)); len(got) != 0 {
			t.Fatalf("unexpected recovery on clean data pkt %d", i)
		}
	}
	if len(reps) == 0 {
		t.Fatal("expected at least one repair packet at 30% FEC")
	}

	// 1. 0-loss repair packet hits fast pre-scan without allocating equations.
	beforeFull := DefaultSnmp.Copy().FECFullShardSet
	for _, rep := range reps {
		if got := dec.decode(fecPacket(rep)); len(got) != 0 {
			t.Fatalf("expected nil recovery for 0-loss repair, got %d", len(got))
		}
	}
	afterFull := DefaultSnmp.Copy().FECFullShardSet
	if dec.activeEqs != 0 {
		t.Fatalf("expected activeEqs == 0 on 0-loss fast path, got %d", dec.activeEqs)
	}
	if afterFull < beforeFull+uint64(len(reps)) {
		t.Fatalf("expected FECFullShardSet +%d, got before=%d after=%d", len(reps), beforeFull, afterFull)
	}

	// 2. Over-cap missing repair is rejected during pre-scan with activeEqs == 0.
	decCap := newStreamFECDecoder()
	decCap.SetProfile(StreamFECProfileScalar) // maxSolveUnknowns = 10
	defer decCap.clear()
	encCap := newStreamFECEncoder(0)
	encCap.SetProfile(StreamFECProfileFast)
	encCap.SetFECPct(25)
	var capRep []byte
	for i := 0; i < 16; i++ {
		p := makeStreamTestDataPkt(i, 400, byte(0x50+i))
		for _, r := range copySlices(encCap.encode(p, maxPacketSize)) {
			if int(r[6]) >= 12 {
				capRep = r
			}
		}
	}
	if capRep == nil {
		t.Fatal("expected repair covering >=12 packets")
	}
	if got := decCap.decode(fecPacket(capRep)); len(got) != 0 {
		t.Fatal("expected over-cap repair dropped")
	}
	if decCap.activeEqs != 0 || decCap.skippedOverCap.Load() != 1 {
		t.Fatalf("expected activeEqs=0 skippedOverCap=1, got eqs=%d skip=%d",
			decCap.activeEqs, decCap.skippedOverCap.Load())
	}

	// 3. Switching fecPct -> 0 with bypass resets both forward and HARQ windows cleanly.
	enc.SetFECPct(0)
	pBypass := makeStreamTestDataPkt(10, 400, 0xaa)
	if r := enc.encode(pBypass, maxPacketSize); len(r) != 0 {
		t.Fatal("expected no repair in 0% bypass mode")
	}
	enc.mu.Lock()
	wl, hl := enc.winLen, enc.harqLen
	enc.mu.Unlock()
	if wl != 0 || hl != 0 {
		t.Fatalf("expected reset windows on 0%% bypass, got winLen=%d harqLen=%d", wl, hl)
	}
	// Re-enabling starts cleanly from nextSeq with no stale slots.
	enc.SetFECPct(50)
	pNew := makeStreamTestDataPkt(11, 400, 0xbb)
	_ = enc.encode(pNew, maxPacketSize)
	enc.mu.Lock()
	ws, wl2, hl2 := enc.winStart, enc.winLen, enc.harqLen
	enc.mu.Unlock()
	if wl2 != 1 || hl2 != 1 || ws != enc.nextSeq-1 {
		t.Fatalf("expected fresh single-packet window after re-enable, got winStart=%d winLen=%d harqLen=%d nextSeq=%d",
			ws, wl2, hl2, enc.nextSeq)
	}
}

func TestStreamFECHARQ64SlotRetentionAndAdaptiveWait(t *testing.T) {
	enc := newStreamFECEncoder(0)
	enc.SetProfile(StreamFECProfileLowCPU) // maxWindow = 20
	enc.SetFECPct(20)

	dec := newStreamFECDecoder()
	dec.SetProfile(StreamFECProfileLowCPU)
	defer dec.clear()

	var lostData []byte
	for i := 0; i < 50; i++ {
		p := makeStreamTestDataPkt(i, 500, byte(0x20+i))
		_ = enc.encode(p, maxPacketSize)
		if i == 10 {
			lostData = append([]byte(nil), p[fecHeaderSize:]...)
			continue
		}
		_ = dec.decode(fecPacket(p))
	}

	enc.mu.Lock()
	ws, hl := enc.winStart, enc.harqLen
	enc.mu.Unlock()
	if ws <= 10 || hl != 50 {
		t.Fatalf("expected seq=10 evicted from forward window (winStart>10) yet retained in 64-slot HARQ (harqLen=50), got winStart=%d harqLen=%d", ws, hl)
	}

	harq := enc.takeHARQRepairs(10, 2, maxPacketSize)
	if len(harq) != 2 {
		t.Fatalf("expected 2 HARQ repairs from retained 64-slot ring, got %d", len(harq))
	}
	var recovered []byte
	for _, h := range harq {
		recs := dec.decode(fecPacket(h))
		if len(recs) > 0 {
			recovered = append([]byte(nil), recs[0]...)
			defaultBufferPool.Puts(recs)
		}
		defaultBufferPool.Put(h)
	}
	if !bytes.Equal(recovered, lostData) {
		t.Fatalf("HARQ recovery mismatch for seq=10: got len=%d want len=%d", len(recovered), len(lostData))
	}

	// Verify adaptive HARQ tail wait.
	enc2 := newStreamFECEncoder(0)
	enc2.SetProfile(StreamFECProfileLowCPU)
	enc2.SetFECPct(20)
	p0 := makeStreamTestDataPkt(0, 120, 1)
	p1 := makeStreamTestDataPkt(1, 120, 2)
	p2 := makeStreamTestDataPkt(2, 120, 3)
	_ = enc2.encode(p0, maxPacketSize)
	_ = enc2.encode(p1, maxPacketSize)
	_ = enc2.encode(p2, maxPacketSize)
	dec2 := newStreamFECDecoder()
	defer dec2.clear()
	dec2.SetHARQWaitMs(40)
	_ = dec2.decode(fecPacket(p0))
	_ = dec2.decode(fecPacket(p2))
	if reqs := dec2.collectHARQNacks(1000, 100, nil); len(reqs) != 0 {
		t.Fatalf("expected gap arm only at t=1000, got %+v", reqs)
	}
	if reqs := dec2.collectHARQNacks(1020, 100, nil); len(reqs) != 0 {
		t.Fatalf("expected HARQ NACK held at +20ms (<40ms), got %+v", reqs)
	}
	reqs := dec2.collectHARQNacks(1045, 100, nil)
	if len(reqs) != 1 || reqs[0].targetSeq != 1 {
		t.Fatalf("expected HARQ NACK for targetSeq=1 at +45ms, got %+v", reqs)
	}
}

func BenchmarkStreamFECDecodeZeroLossRepair(b *testing.B) {
	enc := newStreamFECEncoder(0)
	enc.SetProfile(StreamFECProfileFast)
	enc.SetFECPct(25)

	dec := newStreamFECDecoder()
	dec.SetProfile(StreamFECProfileFast)
	defer dec.clear()

	var rep []byte
	for i := 0; i < 20; i++ {
		p := makeStreamTestDataPkt(i, 1350, byte(i+7))
		rs := copySlices(enc.encode(p, maxPacketSize))
		if len(rs) > 0 {
			rep = rs[len(rs)-1]
		}
		_ = dec.decode(fecPacket(p))
	}
	if rep == nil {
		b.Fatal("expected repair packet")
	}

	b.SetBytes(1350)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if r := dec.decode(fecPacket(rep)); len(r) > 0 {
			b.Fatal("unexpected recovery")
		}
	}
}

func TestStreamFECDecoderZeroPoolAllocs(t *testing.T) {
	enc := newStreamFECEncoder(0)
	enc.SetProfile(StreamFECProfileFast)
	enc.SetFECPct(25)

	dec := newStreamFECDecoder()
	dec.SetProfile(StreamFECProfileFast)
	defer dec.clear()

	const n = 128
	pkts := make([][]byte, n)
	for i := 0; i < n; i++ {
		p := makeStreamTestDataPkt(i, 1200, byte(i))
		_ = enc.encode(p, maxPacketSize)
		pkts[i] = p
	}
	idx := 0
	allocs := testing.AllocsPerRun(500, func() {
		if r := dec.decode(fecPacket(pkts[idx%n])); len(r) > 0 {
			t.Fatal("unexpected recovery on clean data stream")
		}
		idx++
	})
	if allocs != 0 {
		t.Fatalf("expected 0 allocs/op on flat 64-slot streamFECDecoder data path, got %.2f", allocs)
	}
}

func TestStreamFECDualCauchyEmitMatchesSingle(t *testing.T) {
	enc := newStreamFECEncoder(0)
	enc.SetProfile(StreamFECProfileFast)
	enc.SetFECPct(20)
	enc.SetTailFlush(true)
	enc.SetTailLossPermille(250)

	dec := newStreamFECDecoder()
	dec.SetProfile(StreamFECProfileFast)
	defer dec.clear()

	var pkts [][]byte
	for i := 0; i < 12; i++ {
		p := makeStreamTestDataPkt(i, 500, byte(0x30+i))
		_ = enc.encode(p, maxPacketSize)
		pkts = append(pkts, p)
	}
	harq := enc.takeHARQRepairs(4, 2, maxPacketSize)
	if len(harq) != 2 {
		t.Fatalf("expected 2 HARQ repairs from emit2CauchyRangeLocked, got %d", len(harq))
	}
	lost := make(map[string]bool)
	for i, p := range pkts {
		if i == 4 || i == 7 {
			lost[string(p[fecHeaderSize:])] = true
			continue
		}
		verifyRecoveredPayload(t, dec.decode(fecPacket(p)), lost)
	}
	for _, h := range harq {
		verifyRecoveredPayload(t, dec.decode(fecPacket(h)), lost)
		defaultBufferPool.Put(h)
	}
	if len(lost) != 0 {
		t.Fatalf("dual Cauchy emit failed to recover 2-pkt burst: %d left", len(lost))
	}
}

func TestStreamFECCrossBurstTailRecovery(t *testing.T) {
	enc := newStreamFECEncoder(0)
	enc.SetProfile(StreamFECProfileFast)
	enc.SetFECPct(25)
	enc.SetTailFlush(true)
	enc.SetTailLossPermille(200)

	dec := newStreamFECDecoder()
	dec.SetProfile(StreamFECProfileFast)
	defer dec.clear()

	p0 := makeStreamTestDataPkt(0, 600, 0x11)
	p1 := makeStreamTestDataPkt(1, 600, 0x22)
	_ = enc.encode(p0, maxPacketSize)
	_ = enc.encode(p1, maxPacketSize)

	// Simulate +2ms flushTail being wiped out by a 15ms burst drop, then +22ms cross-burst tail arriving.
	_ = enc.flushTail(maxPacketSize)
	cb := enc.flushCrossBurstTail(maxPacketSize)
	if cb == nil {
		t.Fatalf("expected flushCrossBurstTail to emit 1 Cauchy repair")
	}
	lost := map[string]bool{string(p1[fecHeaderSize:]): true}
	verifyRecoveredPayload(t, dec.decode(fecPacket(p0)), lost)
	verifyRecoveredPayload(t, dec.decode(fecPacket(cb)), lost)
	if len(lost) != 0 {
		t.Fatalf("cross-burst tail failed to recover lost tail packet: %d left", len(lost))
	}
	// If a new packet was encoded after seal, flushCrossBurstTail must stay silent.
	p2 := makeStreamTestDataPkt(2, 600, 0x33)
	_ = enc.encode(p2, maxPacketSize)
	if stale := enc.flushCrossBurstTail(maxPacketSize); stale != nil {
		t.Fatalf("expected nil flushCrossBurstTail after new packet encoded")
	}
}
