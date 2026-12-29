package kcp

import (
	"bytes"
	"net"
	"sync"
	"testing"
	"time"
)

func TestKCPRACKMidWindowRetransmitFasterThanRTO(t *testing.T) {
	var emitted []uint32
	k := NewKCP(1001, func(buf []byte, size int) {
		for len(buf[:size]) >= IKCP_OVERHEAD {
			cmd := buf[4]
			sn := uint32(buf[12]) | uint32(buf[13])<<8 | uint32(buf[14])<<16 | uint32(buf[15])<<24
			length := int(uint32(buf[20]) | uint32(buf[21])<<8 | uint32(buf[22])<<16 | uint32(buf[23])<<24)
			if cmd == IKCP_CMD_PUSH {
				emitted = append(emitted, sn)
			}
			buf = buf[IKCP_OVERHEAD+length:]
			size -= IKCP_OVERHEAD + length
		}
	})
	k.NoDelay(1, 10, 3, 1)
	k.WndSize(128, 128)
	k.rtoMinMarginPct = 100
	k.fastAckMaxStep = 1
	k.rackEnabled = true

	// Seed clean 120ms SRTT, low variance -> RTO = 240ms, RACK wait = 120 + 30 = 150ms.
	k.update_ack(120)
	k.rx_rttvar = 4
	k.update_ack(120)
	if k.rx_rto < 230 {
		t.Fatalf("expected rx_rto >= 230ms with 100%% margin, got %d", k.rx_rto)
	}
	if rw := k.rackWaitMs(); rw < 145 || rw > 165 {
		t.Fatalf("expected rackWaitMs in [145,165], got %d", rw)
	}

	// Queue 6 segments (sn 0..5) and flush initial transmissions.
	for i := 0; i < 6; i++ {
		if rc := k.Send(bytes.Repeat([]byte{byte('a' + i)}, 200)); rc != 0 {
			t.Fatalf("Send(%d) = %d", i, rc)
		}
	}
	k.flush(IKCP_FLUSH_FULL)
	if len(emitted) != 6 {
		t.Fatalf("expected 6 initial pushes, got %d", len(emitted))
	}

	// Simulate mid-window loss of sn=1 while sn=0, 2, 3 are ACKed (so sn=1 has fastack=2 < resend=3,
	// and bufLen-ri = 5 > resend=3 so tail-only early retransmit cannot fire).
	// sn=1 was transmitted 160ms ago (> 150ms RACK wait, < 240ms RTO); sn=2,3 were transmitted
	// 120ms ago (matching the real 120ms RTT so latest_rtt stays 120ms).
	now := currentMs()
	for i := 0; i < k.snd_buf.Len(); i++ {
		seg := k.snd_buf.At(i)
		if seg.sn <= 1 {
			seg.ts = now - 160
		} else {
			seg.ts = now - 120
		}
		seg.resendts = now + 80
	}
	emitted = emitted[:0]

	// Feed ACKs for sn=0, 2, 3 (one packet per ACK so fastAckMaxStep=1 gives fastack=2 on sn=1).
	for _, ackSN := range []uint32{0, 2, 3} {
		var pkt [IKCP_OVERHEAD]byte
		ackTS := now - 120
		if ackSN == 0 {
			ackTS = now - 160
		}
		ackSeg := segment{
			conv: 1001,
			cmd:  IKCP_CMD_ACK,
			wnd:  128,
			ts:   ackTS,
			sn:   ackSN,
			una:  1,
		}
		ackSeg.encode(pkt[:])
		k.Input(pkt[:], IKCP_PACKET_REGULAR, false)
	}

	// Full flush should trigger RACK for sn=1 well before the 240ms RTO.
	k.flush(IKCP_FLUSH_FULL)
	if len(emitted) != 1 || emitted[0] != 1 {
		t.Fatalf("expected single RACK retransmit of sn=1, got %v", emitted)
	}

	// Single-shot guard: immediate follow-up flush must NOT retransmit sn=1 again.
	emitted = emitted[:0]
	k.flush(IKCP_FLUSH_FULL)
	if len(emitted) != 0 {
		t.Fatalf("expected single-shot RACK guard to prevent duplicate retransmit, got %v", emitted)
	}
}

func TestKCPRACKAdaptsToFECRecoveryReorder(t *testing.T) {
	k := NewKCP(1002, func([]byte, int) {})
	k.NoDelay(1, 10, 3, 1)
	k.WndSize(128, 128)
	k.rackEnabled = true
	k.update_ack(120)
	k.rx_rttvar = 3
	k.update_ack(120)

	for i := 0; i < 4; i++ {
		_ = k.Send(bytes.Repeat([]byte{byte(i + 1)}, 100))
	}
	k.flush(IKCP_FLUSH_FULL)

	baseWait := k.rackWaitMs()
	now := currentMs()

	// ACK sn=3 (sent at now-100), then ACK older sn=1 (sent at now-135, e.g. recovered via StreamFEC).
	sendAck := func(sn, ts uint32) {
		var pkt [IKCP_OVERHEAD]byte
		seg := segment{conv: 1002, cmd: IKCP_CMD_ACK, wnd: 128, ts: ts, sn: sn, una: 0}
		seg.encode(pkt[:])
		k.Input(pkt[:], IKCP_PACKET_REGULAR, false)
	}
	sendAck(3, now-100)
	sendAck(1, now-135)

	if k.rackReordMs < 35 {
		t.Fatalf("expected rackReordMs >= 35ms after FEC/reorder span, got %d", k.rackReordMs)
	}
	widened := k.rackWaitMs()
	if widened <= baseWait {
		t.Fatalf("expected rackWaitMs to widen above %dms after FEC recovery reorder, got %dms", baseWait, widened)
	}
}

func TestStreamFECInterleavedRepairEmission(t *testing.T) {
	for _, pct := range []int{40, 50, 70, 95} {
		enc := newStreamFECEncoder(0)
		enc.SetProfile(StreamFECProfileFast)
		enc.SetFECPct(pct)
		enc.SetTailFlush(true)
		enc.SetTailLossPermille(250)

		dec := newStreamFECDecoder()
		dec.SetProfile(StreamFECProfileFast)
		defer dec.clear()

		totalRepairs := 0
		var streamWire [][]byte
		for i := 0; i < 200; i++ {
			p := makeStreamTestDataPkt(i, 600, byte(i))
			repairs := enc.encode(p, maxPacketSize)
			if len(repairs) > 1 {
				t.Fatalf("pct=%d pkt=%d emitted %d back-to-back repairs; expected <=1 (interleaved)", pct, i, len(repairs))
			}
			streamWire = append(streamWire, append([]byte(nil), p...))
			for _, r := range repairs {
				totalRepairs++
				streamWire = append(streamWire, append([]byte(nil), r...))
			}
		}
		tail := enc.flushTail(maxPacketSize)
		for _, r := range tail {
			streamWire = append(streamWire, append([]byte(nil), r...))
		}

		// Verify long-run proactive repair rate stays accurate (within +-3%).
		gotPct := float64(totalRepairs) * 100.0 / 200.0
		if gotPct < float64(pct)-3.5 || gotPct > float64(pct)+3.5 {
			t.Fatalf("pct=%d: proactive repair rate=%.1f%% out of tolerance", pct, gotPct)
		}

		// Verify every emitted repair is valid and recovers correlated 2-packet drops.
		lost := make(map[string]bool)
		dropSet := map[int]bool{30: true, 31: true, 100: true, 101: true}
		dataIdx := 0
		for _, pkt := range streamWire {
			typ := uint16(pkt[4]) | uint16(pkt[5])<<8
			if typ == typeStreamData {
				idx := dataIdx
				dataIdx++
				if dropSet[idx] {
					lost[string(pkt[fecHeaderSize:])] = true
					continue
				}
			}
			verifyRecoveredPayload(t, dec.decode(fecPacket(pkt)), lost)
		}
		if len(lost) != 0 {
			t.Fatalf("pct=%d: interleaved repairs failed to recover 2-pkt burst drops (%d left)", pct, len(lost))
		}
	}
}

type recordPacketConn struct {
	mu      sync.Mutex
	onWrite func(p []byte, at time.Time)
	local   net.Addr
	closed  chan struct{}
}

func (c *recordPacketConn) ReadFrom([]byte) (int, net.Addr, error) {
	<-c.closed
	return 0, nil, net.ErrClosed
}
func (c *recordPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	if c.onWrite != nil {
		cp := append([]byte(nil), p...)
		c.onWrite(cp, time.Now())
	}
	return len(p), nil
}
func (c *recordPacketConn) Close() error {
	c.mu.Lock()
	select {
	case <-c.closed:
	default:
		close(c.closed)
	}
	c.mu.Unlock()
	return nil
}
func (c *recordPacketConn) LocalAddr() net.Addr              { return c.local }
func (c *recordPacketConn) SetDeadline(time.Time) error      { return nil }
func (c *recordPacketConn) SetReadDeadline(time.Time) error  { return nil }
func (c *recordPacketConn) SetWriteDeadline(time.Time) error { return nil }

func TestStreamFECInlineTailFlushZeroMs(t *testing.T) {
	runCase := func(ackNoDelay bool) time.Duration {
		var mu sync.Mutex
		var dataAt, repairAt time.Time
		done := make(chan struct{}, 1)
		conn := &recordPacketConn{
			local:  &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 12345},
			closed: make(chan struct{}),
			onWrite: func(p []byte, at time.Time) {
				if len(p) < 6 {
					return
				}
				typ := uint16(p[4]) | uint16(p[5])<<8
				mu.Lock()
				if typ == typeStreamData && dataAt.IsZero() {
					dataAt = at
				} else if typ == typeStreamRepair && repairAt.IsZero() {
					repairAt = at
					select {
					case done <- struct{}{}:
					default:
					}
				}
				mu.Unlock()
			},
		}
		sess, err := NewConn2(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 54321}, nil, 10, 3, conn)
		if err != nil {
			t.Fatalf("NewConn2: %v", err)
		}
		defer sess.Close()
		sess.SetNoDelay(1, 10, 3, 1)
		sess.SetStreamMode(true)
		sess.SetWriteDelay(false)
		sess.SetACKNoDelay(ackNoDelay)
		sess.SetStreamFECEnabled(true)
		sess.SetStreamFECPct(25)
		sess.SetFECTailFlush(true)
		sess.SetFECTailLossPermille(150)

		if _, err := sess.Write(bytes.Repeat([]byte("X"), 128)); err != nil {
			t.Fatalf("Write: %v", err)
		}
		select {
		case <-done:
		case <-time.After(200 * time.Millisecond):
			t.Fatalf("ackNoDelay=%v: timed out waiting for tail repair", ackNoDelay)
		}
		mu.Lock()
		delta := repairAt.Sub(dataAt)
		mu.Unlock()
		return delta
	}

	inlineDelta := runCase(true)
	timerDelta := runCase(false)
	t.Logf("StreamFEC tail repair delay: interactive(inline)=%v bulk(timer)=%v", inlineDelta, timerDelta)
	if inlineDelta >= 1500*time.Microsecond {
		t.Fatalf("expected inline interactive tail repair < 1.5ms, got %v", inlineDelta)
	}
	if timerDelta < 1500*time.Microsecond {
		t.Fatalf("expected bulk mode (ackNoDelay=false) to wait for 2ms timer, got %v", timerDelta)
	}
}

func TestStreamFECAdaptiveTailConfidenceAndPolicerCap(t *testing.T) {
	enc := newStreamFECEncoder(0)
	enc.SetProfile(StreamFECProfileFast)
	enc.SetFECPct(40)
	enc.SetTailFlush(true)

	// 1. Moderate loss (10%): preserves full 0.999 confidence for m=1.
	enc.SetTailLossPermille(100)
	enc.SetTailPolicerMode(false)
	enc.mu.Lock()
	w10 := enc.tailParityTargetLocked(1)
	enc.mu.Unlock()
	if want10 := MinFECParityForConfidence(1, 0.10, 0.999, streamMaxOutBufs); w10 != want10 {
		t.Fatalf("10%% loss m=1: want %d tail repairs (conf=0.999), got %d", want10, w10)
	}

	// 2. High loss (25%): trims 0.999's 4-repair burst down to 3 (conf=0.992, cap=4).
	enc.SetTailLossPermille(250)
	enc.mu.Lock()
	w25 := enc.tailParityTargetLocked(1)
	enc.mu.Unlock()
	raw25 := MinFECParityForConfidence(1, 0.25, 0.999, streamMaxOutBufs)
	if w25 >= raw25 || w25 < 2 {
		t.Fatalf("25%% loss m=1: expected adaptive tail < raw(%d) and >=2, got %d", raw25, w25)
	}

	// 3. Hard policer / congested path at 30% loss (m=2): caps burst tail at <=3 (vs 6 raw).
	enc.SetTailLossPermille(300)
	enc.SetTailPolicerMode(true)
	enc.mu.Lock()
	wPol := enc.tailParityTargetLocked(2)
	enc.mu.Unlock()
	rawPol := MinFECParityForConfidence(2, 0.30, 0.999, streamMaxOutBufs)
	if wPol > 3 || wPol >= rawPol {
		t.Fatalf("30%% loss policer m=2: expected capped tail <=3 and < raw(%d), got %d", rawPol, wPol)
	}
}

func TestKCPRACKStormGuardCapsPerFlushAndSkipsPostRTO(t *testing.T) {
	var emitted []uint32
	k := NewKCP(1003, func(buf []byte, size int) {
		for len(buf[:size]) >= IKCP_OVERHEAD {
			cmd := buf[4]
			sn := uint32(buf[12]) | uint32(buf[13])<<8 | uint32(buf[14])<<16 | uint32(buf[15])<<24
			length := int(uint32(buf[20]) | uint32(buf[21])<<8 | uint32(buf[22])<<16 | uint32(buf[23])<<24)
			if cmd == IKCP_CMD_PUSH {
				emitted = append(emitted, sn)
			}
			buf = buf[IKCP_OVERHEAD+length:]
			size -= IKCP_OVERHEAD + length
		}
	})
	k.NoDelay(1, 10, 3, 1)
	k.WndSize(128, 128)
	k.rtoMinMarginPct = 100
	k.fastAckMaxStep = 1
	k.rackEnabled = true
	k.update_ack(30)
	k.rx_rttvar = 3
	k.update_ack(30)

	for i := 0; i < 32; i++ {
		_ = k.Send(bytes.Repeat([]byte{byte(i)}, 200))
	}
	k.flush(IKCP_FLUSH_FULL)

	now := currentMs()
	for i := 0; i < k.snd_buf.Len(); i++ {
		seg := k.snd_buf.At(i)
		seg.ts = now - 60
		seg.resendts = now + 100
		if i < 20 {
			seg.fastack = 1
		}
		if i < 5 {
			seg.xmit = 2 // post-RTO segments must never re-trigger RACK
		}
	}
	k.rackHasAck = true
	k.rackXmitTS = now - 30
	k.rackEndSN = 31

	emitted = emitted[:0]
	k.flush(IKCP_FLUSH_FULL)
	if len(emitted) > 4 {
		t.Fatalf("RACK storm guard failed: emitted %d segments in one flush, want <=4", len(emitted))
	}
	for _, sn := range emitted {
		if sn < 5 {
			t.Fatalf("RACK must not re-fire on post-RTO segment sn=%d (xmit>=2)", sn)
		}
	}
}
