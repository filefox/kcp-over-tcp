package tunnel

import (
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"github.com/xtaci/smux"

	"kot/internal/config"
)

func buildKCPPushSegment(sn, ts, una uint32, payloadLen int) []byte {
	seg := make([]byte, kcpMinHeader+payloadLen)
	seg[4] = kcpCmdPush
	binary.LittleEndian.PutUint32(seg[8:12], ts)
	binary.LittleEndian.PutUint32(seg[12:16], sn)
	binary.LittleEndian.PutUint32(seg[16:20], una)
	binary.LittleEndian.PutUint32(seg[20:24], uint32(payloadLen))
	return seg
}

func wrapStreamFECDataPacket(seq uint32, kcpPayload []byte) []byte {
	pkt := make([]byte, fecHeaderLen+2+len(kcpPayload))
	binary.LittleEndian.PutUint32(pkt[0:4], seq)
	binary.LittleEndian.PutUint16(pkt[4:6], fecTypeStreamData)
	binary.LittleEndian.PutUint16(pkt[fecHeaderLen:fecHeaderLen+2], uint16(len(kcpPayload)+2))
	copy(pkt[fecHeaderLen+2:], kcpPayload)
	return pkt
}

type slicePacketConn struct {
	net.PacketConn
	pkts [][]byte
	peer net.Addr
	idx  int
}

func (c *slicePacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	if c.idx >= len(c.pkts) {
		return 0, nil, io.EOF
	}
	n := copy(b, c.pkts[c.idx])
	c.idx++
	return n, c.peer, nil
}

func (c *slicePacketConn) WriteTo(b []byte, _ net.Addr) (int, error) { return len(b), nil }
func (c *slicePacketConn) Close() error                              { return nil }
func (c *slicePacketConn) LocalAddr() net.Addr                       { return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 12345} }
func (c *slicePacketConn) SetDeadline(time.Time) error               { return nil }
func (c *slicePacketConn) SetReadDeadline(time.Time) error           { return nil }
func (c *slicePacketConn) SetWriteDeadline(time.Time) error          { return nil }

func TestCoalescedKCPPushNoPhantomRXLoss(t *testing.T) {
	peer := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 20), Port: 2087}
	var pkts [][]byte
	sn := uint32(1)
	fecSeq := uint32(1)

	// Emit 25 coalesced wire packets (3-4 small PUSH segments each, including
	// an occasional leading retransmitted older SN before new SNs).
	for i := 0; i < 25; i++ {
		var combined []byte
		if i > 2 && i%5 == 0 {
			combined = append(combined, buildKCPPushSegment(sn-3, uint32(100+i), 1, 24)...)
		}
		segCnt := 3 + (i % 2) // 3 or 4 coalesced segments per wire packet
		for j := 0; j < segCnt; j++ {
			combined = append(combined, buildKCPPushSegment(sn, uint32(100+i), 1, 32)...)
			sn++
		}
		pkts = append(pkts, wrapStreamFECDataPacket(fecSeq, combined))
		fecSeq++
	}

	rawConn := &slicePacketConn{pkts: pkts, peer: peer}
	autoFECOn := true
	kcpCfg := config.KCPConfig{
		Mode:         "brutal",
		MTU:          1350,
		DataShards:   10,
		ParityShards: 3,
		AutoFEC:      &autoFECOn,
	}
	paced := WrapBrutalPacketConnShared(rawConn, kcpCfg, NewHostPacerTable()).(*PacedPacketConn)
	defer paced.stopGC()

	// Seed peer session so ReadFrom records telemetry for peer.
	_ = paced.getPeer(peer)

	buf := make([]byte, 2048)
	for {
		_, _, err := paced.ReadFrom(buf)
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("ReadFrom: %v", err)
		}
	}

	m := paced.PeerPipeMetrics(peer.String())
	if m.LossRate != 0 {
		t.Fatalf("coalesced lossless KCP PUSH stream reported phantom LossRate=%.3f, want 0", m.LossRate)
	}
	hp := paced.findHost(peer)
	if hp == nil {
		t.Fatal("expected hostPacer for peer")
	}
	hp.mu.Lock()
	rawLoss := hp.rxRawLossEWMA
	hasSample := hp.rxLossTracker.HasSample()
	exp, lost := hp.rxLossTracker.Totals()
	hp.mu.Unlock()
	if !hasSample || exp < 64 {
		t.Fatalf("expected >=64 tracked segments with sample, got hasSample=%v exp=%d lost=%d", hasSample, exp, lost)
	}
	if lost != 0 || rawLoss != 0 {
		t.Fatalf("expected 0 phantom loss on coalesced stream, got lost=%d rawLoss=%.3f", lost, rawLoss)
	}
}

func TestReapDrainingSessionsPreservesHealthyLongLivedStreams(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	srvSess, err := smux.Server(c2, NewSmuxConfig(false))
	if err != nil {
		t.Fatalf("smux.Server: %v", err)
	}
	defer srvSess.Close()
	go func() {
		for {
			st, aerr := srvSess.AcceptStream()
			if aerr != nil {
				return
			}
			go func(s net.Conn) {
				defer s.Close()
				_, _ = io.Copy(s, s)
			}(st)
		}
	}()

	cliSess, err := smux.Client(c1, NewSmuxConfig(false))
	if err != nil {
		t.Fatalf("smux.Client: %v", err)
	}
	defer cliSess.Close()

	longStream, err := cliSess.OpenStream()
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	defer longStream.Close()

	cfg := &config.Config{
		ServerAddr:  "203.0.113.55:443",
		ConnNum:     1,
		StripeConns: 1,
		KCP:         config.KCPConfig{MTU: 1350},
	}
	pool, err := NewClientPoolWithTransport(&fakeStreamDialer{peerKey: cfg.ServerAddr}, cfg, nil)
	if err != nil {
		t.Fatalf("NewClientPoolWithTransport: %v", err)
	}
	defer pool.Close()

	now := time.Now()
	pool.enqueueDrainingSession(drainingSlotSession{
		smuxSess: cliSess,
		since:    now.Add(-10 * time.Minute), // 10x past slotDrainAbortAfter
	})

	// Reaping well past slotDrainAbortAfter MUST NOT kill an active healthy stream.
	pool.reapDrainingSessions(now)
	if cliSess.IsClosed() {
		t.Fatal("reapDrainingSessions force-closed healthy draining session with active long-lived stream")
	}
	if pool.drainingCount() != 1 {
		t.Fatalf("drainingCount = %d, want 1", pool.drainingCount())
	}

	// Verify data still flows cleanly over the long-lived stream.
	msg := []byte("websocket-keepalive-ok")
	if _, err := longStream.Write(msg); err != nil {
		t.Fatalf("longStream.Write: %v", err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(longStream, got); err != nil {
		t.Fatalf("longStream.ReadFull: %v", err)
	}
	if string(got) != string(msg) {
		t.Fatalf("echo = %q, want %q", got, msg)
	}

	// Once the user closes the long-lived stream, reaping cleans up the draining session.
	_ = longStream.Close()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) && cliSess.NumStreams() > 0 {
		time.Sleep(5 * time.Millisecond)
	}
	pool.reapDrainingSessions(time.Now())
	if !cliSess.IsClosed() {
		t.Fatal("expected draining session to close after all streams closed")
	}
	if pool.drainingCount() != 0 {
		t.Fatalf("drainingCount = %d, want 0", pool.drainingCount())
	}
}
