package tunnel

import (
	"encoding/binary"
	"net"
	"testing"
	"time"

	"kcp-over-tcp/internal/config"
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
	isACK, isPush, _ := pacer.inspectOutgoing(ackPkt)
	if !isACK || isPush {
		t.Fatalf("expected ACK packet to bypass pacing: isACK=%v isPush=%v", isACK, isPush)
	}
	dataPkt := makeKCPPkt(true, kcpCmdPush, 42, 1200)
	isACK, isPush, sn := pacer.inspectOutgoing(dataPkt)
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
