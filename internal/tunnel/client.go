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
	paced    *PacedPacketConn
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
	dialFn         DialFakeTCPFunc
	cfg            *config.Config
	onReconnect    func()
	fecLogf        atomic.Pointer[func(string, ...any)]
	hostPacers     *HostPacerTable
	stripeReinject atomic.Bool
	slots          []*poolSlot
	rr             atomic.Uint64

	closeMu sync.Mutex
	closed  bool
	doneCh  chan struct{}
}

func NewClientPool(dialFn DialFakeTCPFunc, cfg *config.Config, onReconnect func()) (*ClientPool, error) {
	if dialFn == nil || cfg == nil {
		return nil, errors.New("dialFn and cfg are required")
	}
	n := cfg.ConnNum
	if cfg.StripeConns > n {
		n = cfg.StripeConns
	}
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
		hostPacers:  NewHostPacerTable(),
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
		// Share a single per-host Brutal token bucket & Auto-FEC state across all slots in this pool.
		pktConn := WrapBrutalPacketConnShared(fakeConn, p.cfg.KCP, p.hostPacers)
		paced, _ := pktConn.(*PacedPacketConn)
		kcpSess, err := kcp.NewConn2(fakeConn.RemoteAddr(), nil, p.cfg.KCP.DataShards, p.cfg.KCP.ParityShards, pktConn)
		if err != nil {
			_ = fakeConn.Close()
			lastErr = err
			continue
		}
		ApplyKCPConfig(kcpSess, p.cfg.KCP)
		if paced != nil {
			if fnPtr := p.fecLogf.Load(); fnPtr != nil && *fnPtr != nil {
				paced.SetLogf(*fnPtr)
			}
			paced.RegisterKCPSession(fakeConn.RemoteAddr(), kcpSess)
		}

		smuxSess, err := smux.Client(kcpSess, NewSmuxConfig())
		if err != nil {
			if paced != nil {
				paced.UnregisterKCPSession(fakeConn.RemoteAddr(), kcpSess)
			}
			_ = kcpSess.Close()
			_ = fakeConn.Close()
			lastErr = err
			continue
		}

		slot.fakeConn = fakeConn
		slot.paced = paced
		slot.kcpSess = kcpSess
		slot.smuxSess = smuxSess

		// Negotiate min(server, client) Brutal bandwidth asynchronously (backwards-compatible).
		if p.cfg.KCP.BandwidthMbps > 0 {
			go negotiateClientBandwidth(smuxSess, p.cfg.KCP.BandwidthMbps, func(_ int, effUpMbps int) {
				if paced != nil && effUpMbps > 0 {
					paced.SetHostTargetMbps(fakeConn.RemoteAddr(), effUpMbps)
				}
			})
		}
		if p.cfg.StripeConns > 1 {
			go negotiateClientCapabilities(smuxSess, capStripeReinject, func(agreed byte) {
				if agreed&capStripeReinject != 0 {
					p.stripeReinject.Store(true)
				}
			})
		}

		// Tear down smux/KCP promptly if underlying Fake-TCP receives valid RST or closes.
		go func(fc *faketcp.ClientConn, pc *PacedPacketConn, ks *kcp.UDPSession, ss *smux.Session) {
			select {
			case <-fc.Done():
				_ = ss.Close()
				_ = ks.Close()
			case <-ss.CloseChan():
				_ = ks.Close()
				_ = fc.Close()
			case <-p.doneCh:
			}
			if pc != nil {
				pc.UnregisterKCPSession(fc.RemoteAddr(), ks)
			}
		}(fakeConn, paced, kcpSess, smuxSess)

		if isReconnect && p.onReconnect != nil {
			p.onReconnect()
		}
		return nil
	}
	return fmt.Errorf("dial tunnel slot failed: %w", lastErr)
}

func (p *ClientPool) openSlotStream(ctx context.Context, slot *poolSlot) (net.Conn, func() int, error) {
	slot.mu.Lock()
	defer slot.mu.Unlock()

	if p.isClosed() {
		return nil, nil, ErrPoolClosed
	}

	makeLoadFn := func() func() int {
		if slot.paced != nil && slot.fakeConn != nil && slot.fakeConn.RemoteAddr() != nil {
			paced := slot.paced
			peerAddr := slot.fakeConn.RemoteAddr().String()
			return func() int { return paced.InFlight(peerAddr) }
		}
		return nil
	}

	if slot.isHealthyLocked() {
		if st, err := slot.smuxSess.OpenStream(); err == nil {
			return st, makeLoadFn(), nil
		}
		// Session just died; fall through to reconnect.
		if err := p.dialSlotLocked(ctx, slot, true); err != nil {
			return nil, nil, err
		}
		st, err := slot.smuxSess.OpenStream()
		return st, makeLoadFn(), err
	}

	wasPreviouslyDialed := slot.fakeConn != nil || slot.smuxSess != nil
	if err := p.dialSlotLocked(ctx, slot, wasPreviouslyDialed); err != nil {
		return nil, nil, err
	}
	st, err := slot.smuxSess.OpenStream()
	return st, makeLoadFn(), err
}

// OpenStream opens a multiplexed smux stream, dialing or reconnecting Fake-TCP+KCP slot(s) as needed.
// When cfg.StripeConns >= 2, it opens N parallel pipes across distinct KCP sessions and returns a
// transparently bonded *StripedConn so a single TCP stream can utilize N tunnels simultaneously.
func (p *ClientPool) OpenStream(ctx context.Context) (net.Conn, error) {
	if p.isClosed() {
		return nil, ErrPoolClosed
	}
	stripeN := p.cfg.StripeConns
	if stripeN < 2 || len(p.slots) < 2 {
		idx := int(p.rr.Add(1)-1) % len(p.slots)
		st, _, err := p.openSlotStream(ctx, p.slots[idx])
		return st, err
	}
	if stripeN > len(p.slots) {
		stripeN = len(p.slots)
	}
	if stripeN > stripeMaxPipes {
		stripeN = stripeMaxPipes
	}

	baseIdx := int(p.rr.Add(1)-1) % len(p.slots)
	flowID := randomFlowID()
	pipes := make([]net.Conn, stripeN)
	loadFns := make([]func() int, stripeN)
	errs := make([]error, stripeN)

	var wg sync.WaitGroup
	for i := 0; i < stripeN; i++ {
		wg.Add(1)
		go func(pipeIdx int) {
			defer wg.Done()
			slot := p.slots[(baseIdx+pipeIdx)%len(p.slots)]
			st, loadFn, err := p.openSlotStream(ctx, slot)
			if err != nil {
				errs[pipeIdx] = err
				return
			}
			if err := writeStripePipeHeader(st, flowID, uint8(stripeN), uint8(pipeIdx)); err != nil {
				_ = st.Close()
				errs[pipeIdx] = err
				return
			}
			pipes[pipeIdx] = st
			loadFns[pipeIdx] = loadFn
		}(i)
	}
	wg.Wait()

	for _, err := range errs {
		if err != nil {
			for _, st := range pipes {
				if st != nil {
					_ = st.Close()
				}
			}
			return nil, err
		}
	}
	sc := NewStripedConnWithLoad(pipes, loadFns)
	if p.stripeReinject.Load() {
		sc.SetReinject(true)
	}
	return sc, nil
}

func (p *ClientPool) isClosed() bool {
	p.closeMu.Lock()
	c := p.closed
	p.closeMu.Unlock()
	return c
}

// SetFECLogger attaches an optional logger for adaptive FEC state transitions across all pool slots.
func (p *ClientPool) SetFECLogger(fn func(string, ...any)) {
	if fn == nil {
		p.fecLogf.Store(nil)
	} else {
		p.fecLogf.Store(&fn)
	}
	for _, slot := range p.slots {
		slot.mu.Lock()
		if slot.paced != nil {
			slot.paced.SetLogf(fn)
		}
		slot.mu.Unlock()
	}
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
