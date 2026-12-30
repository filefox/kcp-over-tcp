package tunnel

import (
	"context"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"kot/internal/tunnelproto"
	"kot/pkg/transport"
)

type clientDatagramMux struct {
	mu       sync.Mutex
	nextID   uint16
	sessions map[uint16]*clientDatagramSession
	reasm    datagramReassembler
	fecDec   *datagramFECDecoder
}

func newClientDatagramMux() *clientDatagramMux {
	return &clientDatagramMux{
		sessions: make(map[uint16]*clientDatagramSession),
		fecDec:   newDatagramFECDecoder(),
	}
}

func (m *clientDatagramMux) alloc(pool *ClientPool, fecMode string) *clientDatagramSession {
	m.mu.Lock()
	var id uint16
	for {
		m.nextID++
		if m.nextID == 0 {
			m.nextID = 1
		}
		if _, exists := m.sessions[m.nextID]; !exists {
			id = m.nextID
			break
		}
	}
	sess := &clientDatagramSession{
		pool:   pool,
		mux:    m,
		id:     id,
		rxCh:   make(chan []byte, 256),
		doneCh: make(chan struct{}),
	}
	if fecMode != "off" {
		sess.fecEnc = newDatagramFECEncoder(
			id,
			fecMode,
			pool.currentRawLoss,
			func(fecFrame []byte) {
				_, _ = pool.writeRawDatagram(transport.FrameKindDatagramFEC, fecFrame)
			},
		)
	}
	m.sessions[id] = sess
	m.mu.Unlock()
	return sess
}

func (m *clientDatagramMux) remove(id uint16) {
	m.mu.Lock()
	delete(m.sessions, id)
	m.mu.Unlock()
	m.fecDec.DeleteSession("cli", id)
}

func (m *clientDatagramMux) activeCount() int {
	m.mu.Lock()
	n := len(m.sessions)
	m.mu.Unlock()
	return n
}

func (m *clientDatagramMux) closeAll() {
	m.mu.Lock()
	var all []*clientDatagramSession
	for k, s := range m.sessions {
		delete(m.sessions, k)
		all = append(all, s)
	}
	m.mu.Unlock()
	for _, s := range all {
		s.closeLocalOnly()
	}
}

func (m *clientDatagramMux) handleIncoming(pool *ClientPool, addr net.Addr, frameKind byte, payload []byte) {
	if len(payload) == 0 {
		return
	}
	now := time.Now()
	if frameKind == transport.FrameKindDatagramFEC {
		if rec, ok := m.fecDec.IngestParity("cli", payload, now); ok {
			m.handleDecodedWire(pool, addr, rec, now, false)
		}
		return
	}
	m.handleDecodedWire(pool, addr, payload, now, true)
}

func (m *clientDatagramMux) handleDecodedWire(pool *ClientPool, addr net.Addr, wire []byte, now time.Time, feedFEC bool) {
	df, err := decodeDatagramFrame(wire)
	if err != nil {
		return
	}
	if df.sessionID == dgramControlSessID {
		if p := pool.primaryPacer(); p != nil {
			p.HandleSizeProbeEcho(addr, wire)
		}
		return
	}
	if df.isClose {
		m.mu.Lock()
		s := m.sessions[df.sessionID]
		m.mu.Unlock()
		if s != nil {
			s.closeLocalOnly()
		}
		return
	}
	if feedFEC && df.fragCount == 1 {
		for _, rec := range m.fecDec.RecordData("cli", df.sessionID, df.datagramID, wire, now) {
			m.handleDecodedWire(pool, addr, rec, now, false)
		}
	}
	body, complete := m.reasm.push("cli", df, now)
	if !complete {
		return
	}
	m.mu.Lock()
	s := m.sessions[df.sessionID]
	m.mu.Unlock()
	if s == nil {
		return
	}
	select {
	case s.rxCh <- body:
	default:
		// Non-blocking tail drop: real-time UDP never stalls the transport RX path.
	}
}

type clientDatagramSession struct {
	pool      *ClientPool
	mux       *clientDatagramMux
	id        uint16
	dgSeq     atomic.Uint32
	fecEnc    *datagramFECEncoder
	rxCh      chan []byte
	doneCh    chan struct{}
	closeOnce sync.Once
	closed    atomic.Bool
}

func (s *clientDatagramSession) Send(ap netip.AddrPort, domain string, payload []byte) error {
	if s.closed.Load() {
		return io.ErrClosedPipe
	}
	s.pool.touchUserActivity()
	body, err := encodeDatagramBody(nil, ap, domain, payload)
	if err != nil {
		return err
	}
	dgID := uint16(s.dgSeq.Add(1))
	maxFrag := defaultDgramFragMax
	if safe := s.pool.currentSafeDgramFrag(); safe > 0 && safe < maxFrag {
		maxFrag = safe
	}
	var firstErr error
	err = splitDatagramFragments(s.id, dgID, body, maxFrag, func(frame []byte) {
		if firstErr != nil {
			return
		}
		if _, werr := s.pool.writeRawDatagram(transport.FrameKindDatagram, frame); werr != nil {
			firstErr = werr
			return
		}
		if s.fecEnc != nil && len(frame) >= dgramHdrLen && frame[5] == 1 {
			if parity, ok := s.fecEnc.Observe(dgID, frame); ok {
				_, _ = s.pool.writeRawDatagram(transport.FrameKindDatagramFEC, parity)
			}
		}
	})
	if err != nil {
		return err
	}
	return firstErr
}

func (s *clientDatagramSession) Receive(buf []byte) (netip.AddrPort, string, []byte, error) {
	select {
	case body := <-s.rxCh:
		ap, dom, payload, err := decodeDatagramBody(body)
		if err != nil {
			return netip.AddrPort{}, "", nil, err
		}
		if len(payload) > len(buf) {
			return netip.AddrPort{}, "", nil, tunnelproto.ErrBufferTooSmall
		}
		n := copy(buf, payload)
		return ap, dom, buf[:n], nil
	case <-s.doneCh:
		return netip.AddrPort{}, "", nil, io.EOF
	}
}

func (s *clientDatagramSession) closeLocalOnly() {
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		if s.fecEnc != nil {
			s.fecEnc.Close()
		}
		close(s.doneCh)
		s.mux.remove(s.id)
		for {
			select {
			case <-s.rxCh:
			default:
				return
			}
		}
	})
}

func (s *clientDatagramSession) Close() error {
	if s.closed.Load() {
		return nil
	}
	var closeFrame [dgramHdrLen]byte
	encodeDatagramFrame(closeFrame[:], s.id, 0, 0, 1, true, nil)
	_, _ = s.pool.writeRawDatagram(transport.FrameKindDatagram, closeFrame[:])
	s.closeLocalOnly()
	return nil
}

func (p *ClientPool) primaryPacer() *PacedPacketConn {
	for _, sl := range p.slots {
		if sl == nil {
			continue
		}
		sl.mu.Lock()
		pc := sl.paced
		healthy := sl.isHealthyLocked()
		sl.mu.Unlock()
		if healthy && pc != nil {
			return pc
		}
	}
	return nil
}

func (p *ClientPool) currentRawLoss() float64 {
	for _, sl := range p.slots {
		if sl == nil {
			continue
		}
		sl.mu.Lock()
		pc := sl.paced
		ps := sl.pktSess
		healthy := sl.isHealthyLocked()
		sl.mu.Unlock()
		if healthy && pc != nil && ps != nil {
			return pc.EffectiveRawLoss(ps.RemoteAddr())
		}
	}
	return 0
}

func (p *ClientPool) currentSafeDgramFrag() int {
	for _, sl := range p.slots {
		if sl == nil {
			continue
		}
		sl.mu.Lock()
		ps := sl.pktSess
		pc := sl.paced
		healthy := sl.isHealthyLocked()
		sl.mu.Unlock()
		if healthy && ps != nil {
			base := ps.SafePayloadMTU(false)
			if pc != nil {
				if adapted := pc.AdaptiveKCPMTU(ps.RemoteAddr()); adapted > 0 && (base == 0 || adapted < base) {
					base = adapted
				}
			}
			if base > dgramHdrLen+64 {
				return base - dgramHdrLen
			}
		}
	}
	return defaultDgramFragMax
}

func (p *ClientPool) writeRawDatagram(frameKind byte, frame []byte) (int, error) {
	for _, sl := range p.slots {
		if sl == nil {
			continue
		}
		sl.mu.Lock()
		healthy := sl.isHealthyLocked()
		pc := sl.paced
		ps := sl.pktSess
		sl.mu.Unlock()
		if !healthy || ps == nil {
			continue
		}
		if pc != nil {
			return pc.WriteDatagram(frameKind, frame, ps.RemoteAddr())
		}
		return ps.WriteDatagram(frameKind, frame)
	}
	return 0, tunnelproto.ErrDatagramUnsupported
}

// OpenDatagram opens a zero-HoL native UDP datagram session over the pool's
// active packet transport. Returns tunnelproto.ErrDatagramUnsupported if the
// active transport is stream-only or the remote server has not negotiated
// cap2NativeDatagram.
func (p *ClientPool) OpenDatagram(ctx context.Context) (tunnelproto.DatagramSession, error) {
	p.touchUserActivity()
	cfg := p.currentCfg()
	if !cfg.Datagram.EnabledOrDefault() {
		return nil, tunnelproto.ErrDatagramUnsupported
	}
	if err := p.ensureSlotDialed(ctx, p.slots[0]); err != nil {
		return nil, err
	}
	// Briefly wait for initial ctrlOpInitV2 caps2 negotiation to settle on fresh slots.
	if !p.caps2Settled.Load() {
		deadline := time.Now().Add(350 * time.Millisecond)
		for !p.caps2Settled.Load() && time.Now().Before(deadline) {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-p.doneCh:
				return nil, ErrPoolClosed
			case <-time.After(5 * time.Millisecond):
			}
		}
	}
	if !p.nativeDgramCap.Load() {
		return nil, tunnelproto.ErrDatagramUnsupported
	}
	p.slots[0].mu.Lock()
	hasPkt := p.slots[0].pktSess != nil && p.slots[0].caps.SupportsDatagram
	p.slots[0].mu.Unlock()
	if !hasPkt {
		return nil, tunnelproto.ErrDatagramUnsupported
	}
	fecMode := cfg.Datagram.FEC
	if !p.dgramFECCap.Load() {
		fecMode = "off"
	}
	return p.dgramMux.alloc(p, fecMode), nil
}
