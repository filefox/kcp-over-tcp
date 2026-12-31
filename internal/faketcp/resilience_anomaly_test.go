package faketcp

import (
	"context"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/ipv4"

	"kot/internal/crypto"
	"kot/internal/packet"
	"kot/internal/rawlink"
)

func TestFakeTCPZeroStallCloseOnBlackholedSlotAndACKPrioritization(t *testing.T) {
	cliLink, srvLink := rawlink.NewMockPair()
	defer cliLink.Close()
	defer srvLink.Close()

	cliEnv := rawlink.NetEnv{
		InterfaceName: "lo",
		LocalIP:       netip.MustParseAddr("192.0.2.10"),
		LocalMAC:      [6]byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x01},
		GatewayMAC:    [6]byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x02},
	}
	srvEnv := rawlink.NetEnv{
		InterfaceName: "lo",
		LocalIP:       netip.MustParseAddr("198.51.100.10"),
		LocalMAC:      [6]byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x02},
		GatewayMAC:    [6]byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x01},
	}
	psk := []byte("faketcp-resilience-psk-123456")

	srv, err := ListenServer(srvLink, ServerConfig{
		Env:            srvEnv,
		ListenPort:     443,
		PSK:            psk,
		Cipher:         crypto.CipherAuto,
		TLS:            crypto.TLSOptions{Enabled: true, ServerNames: []string{"www.microsoft.com"}},
		VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("ListenServer: %v", err)
	}
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cli, err := DialClient(ctx, cliLink, ClientConfig{
		Env:            cliEnv,
		ServerIP:       srvEnv.LocalIP,
		ServerPort:     443,
		PSK:            psk,
		Cipher:         crypto.CipherAuto,
		TLS:            crypto.TLSOptions{Enabled: true, SNI: "www.microsoft.com"},
		VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("DialClient: %v", err)
	}

	// 1. Mixed WriteBatch with interleaved 1100B data and 40B ACK frames must
	//    prioritize the tiny ACK frames first (RFC 3449) without losing any frame.
	big := make([]byte, 1100)
	for i := range big {
		big[i] = 'B'
	}
	ack1 := make([]byte, 40)
	copy(ack1, "KCP-ACK-1")
	ack2 := make([]byte, 40)
	copy(ack2, "KCP-ACK-2")
	msgs := []ipv4.Message{
		{Buffers: [][]byte{big}},
		{Buffers: [][]byte{ack1}},
		{Buffers: [][]byte{big}},
		{Buffers: [][]byte{ack2}},
		{Buffers: [][]byte{big}},
	}
	if n, err := cli.WriteBatch(msgs, 0); err != nil || n != len(msgs) {
		t.Fatalf("WriteBatch = (%d, %v), want (%d, nil)", n, err, len(msgs))
	}

	var sizes []int
	rbuf := make([]byte, packet.MaxFrameSize)
	_ = srv.SetReadDeadline(time.Now().Add(2 * time.Second))
	for len(sizes) < len(msgs) {
		n, _, err := srv.ReadFrom(rbuf)
		if err != nil {
			t.Fatalf("srv.ReadFrom after %d/%d frames: %v", len(sizes), len(msgs), err)
		}
		sizes = append(sizes, n)
	}
	if sizes[0] != 40 || sizes[1] != 40 {
		t.Fatalf("expected tiny ACK frames prioritized ahead of bulk data, got arrival sizes=%v", sizes)
	}

	// 2. Simulate a blackholed/dead peer (lastRx > 5s ago): Close() must NOT
	//    block for the 120ms FIN wait!
	cli.lastRxNano.Store(time.Now().Add(-10 * time.Second).UnixNano())
	start := time.Now()
	if err := cli.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 50*time.Millisecond {
		t.Fatalf("Close() on dead/blackholed Fake-TCP slot stalled for %s (want < 50ms)", elapsed)
	}
}

func TestFakeTCPAdaptiveHandshakePTOPreventsHighRTTDupClientHello(t *testing.T) {
	// Wrap wire pair with 115ms one-way delay (230ms RTT) to verify ClientAuth
	// adaptive PTO (~540ms) does NOT fire a premature duplicate ClientHello at 200ms!
	rawCli, rawSrv := rawlink.NewMockPair()
	defer rawCli.Close()
	defer rawSrv.Close()

	var cliTxCount atomic.Int32
	cliLink := &delayedCountingRawLink{inner: rawCli, delay: 115 * time.Millisecond, txCount: &cliTxCount}
	srvLink := &delayedCountingRawLink{inner: rawSrv, delay: 115 * time.Millisecond}

	cliEnv := rawlink.NetEnv{
		InterfaceName: "lo",
		LocalIP:       netip.MustParseAddr("192.0.2.11"),
		LocalMAC:      [6]byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x11},
		GatewayMAC:    [6]byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x12},
	}
	srvEnv := rawlink.NetEnv{
		InterfaceName: "lo",
		LocalIP:       netip.MustParseAddr("198.51.100.11"),
		LocalMAC:      [6]byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x12},
		GatewayMAC:    [6]byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x11},
	}
	psk := []byte("faketcp-pto-test-psk-123456")

	srv, err := ListenServer(srvLink, ServerConfig{
		Env:            srvEnv,
		ListenPort:     443,
		PSK:            psk,
		Cipher:         crypto.CipherAuto,
		TLS:            crypto.TLSOptions{Enabled: true, ServerNames: []string{"www.microsoft.com"}},
		VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("ListenServer: %v", err)
	}
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cli, err := DialClient(ctx, cliLink, ClientConfig{
		Env:            cliEnv,
		ServerIP:       srvEnv.LocalIP,
		ServerPort:     443,
		PSK:            psk,
		Cipher:         crypto.CipherAuto,
		TLS:            crypto.TLSOptions{Enabled: true, SNI: "www.microsoft.com"},
		VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("DialClient on 230ms RTT path failed: %v", err)
	}
	defer cli.Close()

	// Expect SYN (1) + ACK (1) + ClientHello (1-2 segs) + ClientFinished (1) <= 5 packets
	// (without adaptive PTO, a 230ms RTT triggers duplicate SYN + duplicate ClientHello = 8+ pkts).
	if got := cliTxCount.Load(); got > 5 {
		t.Fatalf("expected <=5 client handshake frames on 230ms RTT path with adaptive PTO, got %d", got)
	}
}

type delayedCountingRawLink struct {
	inner   rawlink.RawLink
	delay   time.Duration
	txCount *atomic.Int32
	mu      sync.Mutex
	closed  bool
}

func (d *delayedCountingRawLink) ZeroCopyReadPacketData() ([]byte, error) {
	return d.inner.ZeroCopyReadPacketData()
}

func (d *delayedCountingRawLink) WritePacketData(data []byte) error {
	if d.txCount != nil {
		d.txCount.Add(1)
	}
	cp := append([]byte(nil), data...)
	time.AfterFunc(d.delay, func() {
		d.mu.Lock()
		closed := d.closed
		d.mu.Unlock()
		if !closed {
			_ = d.inner.WritePacketData(cp)
		}
	})
	return nil
}

func (d *delayedCountingRawLink) Close() error {
	d.mu.Lock()
	d.closed = true
	d.mu.Unlock()
	return d.inner.Close()
}
