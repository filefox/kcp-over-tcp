package tunnel

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	kcp "github.com/xtaci/kcp-go/v5"
	"github.com/xtaci/smux"

	"kcp-over-tcp/internal/config"
	"kcp-over-tcp/internal/faketcp"
)

var ErrPoolClosed = errors.New("tunnel client pool closed")

type DialFakeTCPFunc func(ctx context.Context) (*faketcp.ClientConn, error)

type poolSlot struct {
	mu       sync.Mutex
	fakeConn *faketcp.ClientConn
	kcpSess  *kcp.UDPSession
	smuxSess *smux.Session
}

func (s *poolSlot) isHealthyLocked() bool {
	if s.fakeConn == nil || s.smuxSess == nil {
		return false
	}
	select {
	case <-s.fakeConn.Done():
		return false
	default:
	}
	return !s.smuxSess.IsClosed()
}

func (s *poolSlot) closeLocked() {
	if s.smuxSess != nil {
		_ = s.smuxSess.Close()
		s.smuxSess = nil
	}
	if s.kcpSess != nil {
		_ = s.kcpSess.Close()
		s.kcpSess = nil
	}
	if s.fakeConn != nil {
		_ = s.fakeConn.Close()
		s.fakeConn = nil
	}
}

type ClientPool struct {
	dialFn      DialFakeTCPFunc
	cfg         *config.Config
	onReconnect func()
	slots       []*poolSlot
	rr          atomic.Uint64

	closeMu sync.Mutex
	closed  bool
	doneCh  chan struct{}
}

func NewClientPool(dialFn DialFakeTCPFunc, cfg *config.Config, onReconnect func()) (*ClientPool, error) {
	if dialFn == nil || cfg == nil {
		return nil, errors.New("dialFn and cfg are required")
	}
	n := cfg.ConnNum
	if n <= 0 {
		n = 1
	}
	slots := make([]*poolSlot, n)
	for i := range slots {
		slots[i] = &poolSlot{}
	}
	return &ClientPool{
		dialFn:      dialFn,
		cfg:         cfg,
		onReconnect: onReconnect,
		slots:       slots,
		doneCh:      make(chan struct{}),
	}, nil
}

func (p *ClientPool) dialSlotLocked(ctx context.Context, slot *poolSlot, isReconnect bool) error {
	slot.closeLocked()

	backoff := 200 * time.Millisecond
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		if p.isClosed() {
			return ErrPoolClosed
		}
		fakeConn, err := p.dialFn(ctx)
		if err != nil {
			lastErr = err
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-p.doneCh:
				return ErrPoolClosed
			case <-time.After(backoff):
				if backoff < 2*time.Second {
					backoff *= 2
				}
				continue
			}
		}

		// Built-in kcp-go BlockCrypt is explicitly disabled (nil); AEAD runs inside faketcp.
		pktConn := WrapBrutalPacketConn(fakeConn, p.cfg.KCP)
		kcpSess, err := kcp.NewConn2(fakeConn.RemoteAddr(), nil, p.cfg.KCP.DataShards, p.cfg.KCP.ParityShards, pktConn)
		if err != nil {
			_ = fakeConn.Close()
			lastErr = err
			continue
		}
		ApplyKCPConfig(kcpSess, p.cfg.KCP)

		smuxSess, err := smux.Client(kcpSess, NewSmuxConfig())
		if err != nil {
			_ = kcpSess.Close()
			_ = fakeConn.Close()
			lastErr = err
			continue
		}

		slot.fakeConn = fakeConn
		slot.kcpSess = kcpSess
		slot.smuxSess = smuxSess

		// Tear down smux/KCP promptly if underlying Fake-TCP receives valid RST or closes.
		go func(fc *faketcp.ClientConn, ks *kcp.UDPSession, ss *smux.Session) {
			select {
			case <-fc.Done():
				_ = ss.Close()
				_ = ks.Close()
			case <-ss.CloseChan():
				_ = ks.Close()
				_ = fc.Close()
			case <-p.doneCh:
			}
		}(fakeConn, kcpSess, smuxSess)

		if isReconnect && p.onReconnect != nil {
			p.onReconnect()
		}
		return nil
	}
	return fmt.Errorf("dial tunnel slot failed: %w", lastErr)
}

// OpenStream opens a multiplexed smux stream, dialing or reconnecting a Fake-TCP+KCP slot as needed.
func (p *ClientPool) OpenStream(ctx context.Context) (net.Conn, error) {
	if p.isClosed() {
		return nil, ErrPoolClosed
	}
	idx := int(p.rr.Add(1)-1) % len(p.slots)
	slot := p.slots[idx]

	slot.mu.Lock()
	defer slot.mu.Unlock()

	if p.isClosed() {
		return nil, ErrPoolClosed
	}

	if slot.isHealthyLocked() {
		if st, err := slot.smuxSess.OpenStream(); err == nil {
			return st, nil
		}
		// Session just died; fall through to reconnect.
		if err := p.dialSlotLocked(ctx, slot, true); err != nil {
			return nil, err
		}
		return slot.smuxSess.OpenStream()
	}

	wasPreviouslyDialed := slot.fakeConn != nil || slot.smuxSess != nil
	if err := p.dialSlotLocked(ctx, slot, wasPreviouslyDialed); err != nil {
		return nil, err
	}
	return slot.smuxSess.OpenStream()
}

func (p *ClientPool) isClosed() bool {
	p.closeMu.Lock()
	c := p.closed
	p.closeMu.Unlock()
	return c
}

func (p *ClientPool) Close() error {
	p.closeMu.Lock()
	if p.closed {
		p.closeMu.Unlock()
		return nil
	}
	p.closed = true
	close(p.doneCh)
	p.closeMu.Unlock()

	for _, slot := range p.slots {
		slot.mu.Lock()
		slot.closeLocked()
		slot.mu.Unlock()
	}
	return nil
}
