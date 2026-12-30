package faketcp

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"kot/internal/packet"
	"kot/internal/rawlink"
)

type srvControllableLink struct {
	errCh  chan error
	closed atomic.Bool
	reads  atomic.Int32
}

func newSrvControllableLink() *srvControllableLink {
	return &srvControllableLink{errCh: make(chan error, 1)}
}

func (l *srvControllableLink) ZeroCopyReadPacketData() ([]byte, error) {
	l.reads.Add(1)
	return nil, <-l.errCh
}

func (l *srvControllableLink) WritePacketData(_ []byte) error {
	if l.closed.Load() {
		return rawlink.ErrLinkClosed
	}
	return nil
}

func (l *srvControllableLink) Close() error {
	if l.closed.Swap(true) {
		return nil
	}
	select {
	case l.errCh <- errors.New("closed"):
	default:
	}
	return nil
}

func testServerEnv() rawlink.NetEnv {
	return rawlink.NetEnv{
		InterfaceName: "lo",
		LocalIP:       netip.MustParseAddr("198.51.100.1"),
		LocalMAC:      [6]byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x02},
		GatewayMAC:    [6]byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x01},
	}
}

func TestServerConnCloseClosesLinkAndOnDeadFiresOnlyOnUnexpectedError(t *testing.T) {
	// 1. Graceful Close closes active link and does NOT fire OnDead.
	link1 := newSrvControllableLink()
	srv1, err := ListenServer(link1, ServerConfig{
		Env:        testServerEnv(),
		ListenPort: 443,
		PSK:        []byte("0123456789abcdef0123456789abcdef"),
	})
	if err != nil {
		t.Fatalf("ListenServer: %v", err)
	}
	var deadCalled atomic.Bool
	srv1.SetOnDead(func(error) { deadCalled.Store(true) })

	// Guard nil / same-link swap does not break or duplicate readLoop.
	srv1.SwapListenRangesConfig(nil, []uint16{443}, nil, nil, nil, false, false, nil)
	srv1.SwapListenRangesConfig(link1, []uint16{443}, nil, nil, nil, false, false, nil)
	time.Sleep(30 * time.Millisecond)
	if link1.reads.Load() != 1 {
		t.Fatalf("expected exactly 1 readLoop on same link, got %d", link1.reads.Load())
	}

	_ = srv1.Close()
	if !srv1.IsClosed() || !link1.closed.Load() {
		t.Fatalf("expected srv1 and link1 closed (srv=%v link=%v)", srv1.IsClosed(), link1.closed.Load())
	}
	time.Sleep(40 * time.Millisecond)
	if deadCalled.Load() {
		t.Fatal("OnDead should not fire on graceful Close")
	}

	// 2. Unexpected read error fires OnDead and stores Err().
	link2 := newSrvControllableLink()
	srv2, err := ListenServer(link2, ServerConfig{
		Env:        testServerEnv(),
		ListenPort: 443,
		PSK:        []byte("0123456789abcdef0123456789abcdef"),
	})
	if err != nil {
		t.Fatalf("ListenServer: %v", err)
	}
	deadCh := make(chan error, 1)
	srv2.SetOnDead(func(e error) { deadCh <- e })

	wantErr := errors.New("simulated server ENETDOWN")
	link2.errCh <- wantErr

	select {
	case got := <-deadCh:
		if !errors.Is(got, wantErr) {
			t.Fatalf("OnDead err = %v, want %v", got, wantErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for ServerConn OnDead")
	}
	if !errors.Is(srv2.Err(), wantErr) {
		t.Fatalf("srv2.Err() = %v, want %v", srv2.Err(), wantErr)
	}
}

func TestServerConnSharePortReleasesHeldPacketsOnEvictAndClose(t *testing.T) {
	var mu sync.Mutex
	verdicts := make(map[uint32]int)
	link := newSrvControllableLink()
	srv, err := ListenServer(link, ServerConfig{
		Env:        testServerEnv(),
		ListenPort: 443,
		SharePort:  true,
		PSK:        []byte("0123456789abcdef0123456789abcdef"),
		ShareVerdict: func(id, _, _ uint32) {
			mu.Lock()
			verdicts[id]++
			mu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("ListenServer: %v", err)
	}

	k1 := PeerKey{IP: netip.MustParseAddr("192.0.2.10"), Port: 50001}
	pe1 := &pendingEntry{
		localPort: 443,
		isnC:      100,
		createdAt: time.Now(),
		nfqHeld:   []nfqHeldPkt{{id: 101, seq: 101}, {id: 102, seq: 102}},
	}
	k2 := PeerKey{IP: netip.MustParseAddr("192.0.2.11"), Port: 50002}
	pe2 := &pendingEntry{
		localPort: 443,
		isnC:      200,
		createdAt: time.Now(),
		nfqHeld:   []nfqHeldPkt{{id: 201, seq: 201}},
	}
	srv.mu.Lock()
	srv.pending[k1] = pe1
	srv.pending[k2] = pe2
	srv.mu.Unlock()

	srv.evictPending(k1, pe1)
	_ = srv.Close()

	// Appending to already-evicted pe1 must immediately issue verdict instead of leaking.
	srv.holdShareNFQPacket(k1, pe1, 103, 103, time.Now())

	mu.Lock()
	defer mu.Unlock()
	for _, id := range []uint32{101, 102, 103, 201} {
		if verdicts[id] != 1 {
			t.Fatalf("verdict count for nfqID %d = %d, want 1", id, verdicts[id])
		}
	}
	_ = packet.FlagSYN
}

func TestDeadlineSignalWakesBlockedReaderImmediately(t *testing.T) {
	ds := newDeadlineSignal()
	ch := ds.Chan()

	woke := make(chan struct{})
	go func() {
		<-ch
		close(woke)
	}()

	time.Sleep(15 * time.Millisecond)
	ds.Set(time.Now().Add(-time.Second))

	select {
	case <-woke:
	case <-time.After(1 * time.Second):
		t.Fatal("deadlineSignal.Set with past time did not wake blocked reader")
	}
}

func TestDirectClientCloseClosesExclusiveLink(t *testing.T) {
	link := newSrvControllableLink()
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	_, err := DialClient(ctx, link, ClientConfig{
		Env: rawlink.NetEnv{
			InterfaceName: "lo",
			LocalIP:       netip.MustParseAddr("192.0.2.1"),
			LocalMAC:      [6]byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x01},
			GatewayMAC:    [6]byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x02},
		},
		ServerIP:         netip.MustParseAddr("198.51.100.1"),
		ServerPort:       443,
		PSK:              []byte("0123456789abcdef0123456789abcdef"),
		HandshakeTimeout: 150 * time.Millisecond,
	})
	if !errors.Is(err, ErrHandshakeFail) {
		t.Fatalf("expected handshake failure, got %v", err)
	}
	if !link.closed.Load() {
		t.Fatal("expected direct ClientConn failure/Close to close exclusive RawLink")
	}
}
