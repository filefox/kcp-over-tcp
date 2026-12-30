package faketcp

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"kcp-over-tcp/internal/packet"
	"kcp-over-tcp/internal/rawlink"
)

type failingReadLink struct {
	errCh  chan error
	closed atomic.Bool
}

func newFailingReadLink() *failingReadLink {
	return &failingReadLink{errCh: make(chan error, 1)}
}

func (l *failingReadLink) ZeroCopyReadPacketData() ([]byte, error) {
	err := <-l.errCh
	return nil, err
}

func (l *failingReadLink) WritePacketData(_ []byte) error {
	if l.closed.Load() {
		return rawlink.ErrLinkClosed
	}
	return nil
}

func (l *failingReadLink) Close() error {
	if l.closed.Swap(true) {
		return nil
	}
	select {
	case l.errCh <- errors.New("closed"):
	default:
	}
	return nil
}

type strictFailWriteLink struct {
	done       chan struct{}
	closed     atomic.Bool
	strictErr  error
	strictHits atomic.Int32
}

func newStrictFailWriteLink(strictErr error) *strictFailWriteLink {
	return &strictFailWriteLink{
		done:      make(chan struct{}),
		strictErr: strictErr,
	}
}

func (l *strictFailWriteLink) ZeroCopyReadPacketData() ([]byte, error) {
	<-l.done
	return nil, errors.New("closed")
}

func (l *strictFailWriteLink) WritePacketData(_ []byte) error {
	return nil
}

func (l *strictFailWriteLink) WritePacketDataStrict(_ []byte) error {
	l.strictHits.Add(1)
	return l.strictErr
}

func (l *strictFailWriteLink) Close() error {
	if l.closed.Swap(true) {
		return nil
	}
	close(l.done)
	return nil
}

func TestClientMuxUnexpectedReadLoopExit(t *testing.T) {
	link := newFailingReadLink()
	mux := NewClientMux(link, false)

	deadCh := make(chan error, 1)
	mux.SetOnDead(func(err error) {
		deadCh <- err
	})

	wantErr := errors.New("simulated ENETDOWN")
	link.errCh <- wantErr

	select {
	case <-mux.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("ClientMux did not exit after read error")
	}

	select {
	case got := <-deadCh:
		if !errors.Is(got, wantErr) {
			t.Fatalf("OnDead err = %v, want %v", got, wantErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("OnDead callback was not invoked")
	}

	if !mux.IsClosed() {
		t.Fatal("expected mux.IsClosed() == true after unexpected readLoop exit")
	}
	if !errors.Is(mux.Err(), wantErr) {
		t.Fatalf("mux.Err() = %v, want %v", mux.Err(), wantErr)
	}
	if !link.closed.Load() {
		t.Fatal("expected underlying RawLink to be closed after unexpected readLoop exit")
	}
	if _, err := mux.AllocatePort(func(*packet.ParsedFrame) {}); !errors.Is(err, ErrConnClosed) {
		t.Fatalf("AllocatePort on dead mux = %v, want ErrConnClosed", err)
	}
}

func TestClientSYNACKTimeoutDiagnostics(t *testing.T) {
	env := rawlink.NetEnv{
		InterfaceName: "lo",
		LocalIP:       netip.MustParseAddr("192.0.2.1"),
		LocalMAC:      [6]byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x01},
		GatewayMAC:    [6]byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x02},
	}
	cfg := ClientConfig{
		Env:              env,
		ServerIP:         netip.MustParseAddr("198.51.100.1"),
		ServerPort:       443,
		PSK:              []byte("0123456789abcdef0123456789abcdef"),
		HandshakeTimeout: 350 * time.Millisecond,
	}

	t.Run("tx_congested_enobufs", func(t *testing.T) {
		link := newStrictFailWriteLink(fmt.Errorf("%w: no buffer space available", rawlink.ErrTXCongested))
		mux := NewClientMux(link, false)
		defer mux.Close()

		_, err := DialClientOnMux(context.Background(), mux, cfg)
		if !errors.Is(err, ErrHandshakeFail) || !errors.Is(err, ErrSYNACKTimeout) {
			t.Fatalf("err = %v, want ErrHandshakeFail + ErrSYNACKTimeout", err)
		}
		if !strings.Contains(err.Error(), "tx_sent=0") || !strings.Contains(err.Error(), "tx_drops=") {
			t.Fatalf("err = %q, expected tx_sent=0 and tx_drops diagnostic", err.Error())
		}
		if strings.Contains(err.Error(), "tx_drops=0") {
			t.Fatalf("err = %q, expected non-zero tx_drops", err.Error())
		}
	})

	t.Run("tx_sent_no_synack", func(t *testing.T) {
		link := newStrictFailWriteLink(nil)
		mux := NewClientMux(link, false)
		defer mux.Close()

		_, err := DialClientOnMux(context.Background(), mux, cfg)
		if !errors.Is(err, ErrHandshakeFail) || !errors.Is(err, ErrSYNACKTimeout) {
			t.Fatalf("err = %v, want ErrHandshakeFail + ErrSYNACKTimeout", err)
		}
		if !strings.Contains(err.Error(), "tx_drops=0") || strings.Contains(err.Error(), "tx_sent=0") {
			t.Fatalf("err = %q, expected tx_sent>0 and tx_drops=0 diagnostic", err.Error())
		}
	})
}
