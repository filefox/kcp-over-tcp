package tunnel

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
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

// DialFakeTCPPortFunc dials a Fake-TCP connection to a specific server port
// (used when multi-port hunting via server_ports is configured).
type DialFakeTCPPortFunc func(ctx context.Context, port uint16) (*faketcp.ClientConn, error)

type portStats struct {
	ewmaSRTTMs    float64
	ewmaLoss      float64
	samples       int
	failStreak    int
	cooldownUntil time.Time
	lastTriedAt   time.Time
}

type portTracker struct {
	mu    sync.Mutex
	ports []uint16
	stats map[uint16]*portStats
}

func newPortTracker(ports []uint16) *portTracker {
	pt := &portTracker{
		ports: append([]uint16(nil), ports...),
		stats: make(map[uint16]*portStats, len(ports)),
	}
	for _, p := range ports {
		pt.stats[p] = &portStats{}
	}
	return pt
}

func (pt *portTracker) observe(port uint16, srttMs int32, loss float64, now time.Time) {
	if pt == nil || port == 0 || srttMs <= 0 {
		return
	}
	pt.mu.Lock()
	defer pt.mu.Unlock()
	st, ok := pt.stats[port]
	if !ok {
		return
	}
	if loss < 0 {
		loss = 0
	} else if loss > 1 {
		loss = 1
	}
	if st.samples == 0 {
		st.ewmaSRTTMs = float64(srttMs)
		st.ewmaLoss = loss
	} else {
		st.ewmaSRTTMs = 0.70*st.ewmaSRTTMs + 0.30*float64(srttMs)
		st.ewmaLoss = 0.70*st.ewmaLoss + 0.30*loss
	}
	st.samples++
	st.failStreak = 0
	st.cooldownUntil = time.Time{}
	st.lastTriedAt = now
}

func (pt *portTracker) recordSuccess(port uint16, now time.Time) {
	if pt == nil || port == 0 {
		return
	}
	pt.mu.Lock()
	defer pt.mu.Unlock()
	if st, ok := pt.stats[port]; ok {
		st.failStreak = 0
		st.cooldownUntil = time.Time{}
		st.lastTriedAt = now
	}
}

func (pt *portTracker) recordFail(port uint16, now time.Time) {
	if pt == nil || port == 0 {
		return
	}
	pt.mu.Lock()
	defer pt.mu.Unlock()
	if st, ok := pt.stats[port]; ok {
		st.failStreak++
		shift := st.failStreak - 1
		if shift > 4 {
			shift = 4
		}
		cooldown := (15 * time.Second) << uint(shift)
		if cooldown > 5*time.Minute {
			cooldown = 5 * time.Minute
		}
		st.cooldownUntil = now.Add(cooldown)
		st.lastTriedAt = now
	}
}

func (pt *portTracker) pickPort(slotIdx int, excludePort uint16, now time.Time) uint16 {
	if pt == nil {
		return 0
	}
	pt.mu.Lock()
	defer pt.mu.Unlock()
	if len(pt.ports) == 0 {
		return 0
	}
	if len(pt.ports) == 1 {
		return pt.ports[0]
	}

	// Primary slot starts on primary port unless it is in failure cooldown or a
	// clearly better alternate port has already been proven.
	if slotIdx == 0 && excludePort == 0 {
		p0 := pt.ports[0]
		st0 := pt.stats[p0]
		if st0 != nil && (st0.cooldownUntil.IsZero() || !now.Before(st0.cooldownUntil)) && st0.samples < 3 {
			st0.lastTriedAt = now
			return p0
		}
	}

	// Initial exploration: spread initial slots across untried ports so every
	// candidate port gets real RTT/loss telemetry quickly.
	if slotIdx >= 0 && excludePort == 0 {
		cand := pt.ports[slotIdx%len(pt.ports)]
		if st := pt.stats[cand]; st != nil && st.samples == 0 && (st.cooldownUntil.IsZero() || !now.Before(st.cooldownUntil)) {
			st.lastTriedAt = now
			return cand
		}
	}
	for _, p := range pt.ports {
		if p == excludePort {
			continue
		}
		st := pt.stats[p]
		if st != nil && st.samples == 0 && (st.cooldownUntil.IsZero() || !now.Before(st.cooldownUntil)) {
			st.lastTriedAt = now
			return p
		}
	}

	// Periodic exploration of stale alternate ports (every 2m) during outlier rotation.
	if excludePort != 0 {
		for _, p := range pt.ports {
			if p == excludePort {
				continue
			}
			st := pt.stats[p]
			if st != nil && (st.cooldownUntil.IsZero() || !now.Before(st.cooldownUntil)) &&
				!st.lastTriedAt.IsZero() && now.Sub(st.lastTriedAt) >= 2*time.Minute {
				st.lastTriedAt = now
				return p
			}
		}
	}

	// Exploitation: pick the lowest-cost healthy port: srtt * (1 + 5*loss).
	pickBest := func(skipExclude bool) uint16 {
		var bestPort uint16
		bestScore := 1e18
		for _, p := range pt.ports {
			if skipExclude && p == excludePort {
				continue
			}
			st := pt.stats[p]
			if st == nil || (!st.cooldownUntil.IsZero() && now.Before(st.cooldownUntil)) {
				continue
			}
			score := st.ewmaSRTTMs * (1.0 + 5.0*st.ewmaLoss)
			if st.samples == 0 {
				score = 150.0
			}
			if score < bestScore {
				bestScore = score
				bestPort = p
			}
		}
		return bestPort
	}

	if p := pickBest(excludePort != 0); p != 0 {
		pt.stats[p].lastTriedAt = now
		return p
	}
	if p := pickBest(false); p != 0 {
		pt.stats[p].lastTriedAt = now
		return p
	}
	// All ports in cooldown: fall back to primary port.
	return pt.ports[0]
}

type poolSlot struct {
	mu            sync.Mutex
	slotIdx       int
	port          uint16
	hasSession    atomic.Bool
	draining      atomic.Bool
	drainSince    time.Time
	outlierSince  time.Time
	fakeConn      *faketcp.ClientConn
	paced         *PacedPacketConn
	kcpSess       *kcp.UDPSession
	smuxSess      *smux.Session
	dialedAt      time.Time
	rotateAfter   time.Duration
	lastStreamAt  atomic.Int64
	attainedBytes atomic.Uint64
	lastServiceNs atomic.Int64
	ctrlStreams   atomic.Int32
}

func (s *poolSlot) decayedAttained(nowNs int64) uint64 {
	b := s.attainedBytes.Load()
	if b == 0 {
		return 0
	}
	prev := s.lastServiceNs.Load()
	if prev <= 0 || nowNs <= prev {
		return b
	}
	shifts := uint((nowNs - prev) / 100_000_000)
	if shifts >= 16 {
		return 0
	}
	return b >> shifts
}

func (s *poolSlot) noteStreamOpen(nowNs int64) {
	s.lastStreamAt.Store(nowNs)
	prev := s.lastServiceNs.Swap(nowNs)
	if prev > 0 && nowNs > prev {
		shifts := uint((nowNs - prev) / 100_000_000)
		for {
			cur := s.attainedBytes.Load()
			next := uint64(0)
			if shifts < 16 {
				next = cur >> shifts
			}
			next += 64 * 1024
			if s.attainedBytes.CompareAndSwap(cur, next) {
				break
			}
		}
		return
	}
	s.attainedBytes.Add(64 * 1024)
}

func nextSlotRotateAfter(minAge time.Duration) time.Duration {
	if minAge <= 0 {
		minAge = 15 * time.Minute
	}
	if minAge < time.Minute {
		return minAge
	}
	var b [4]byte
	_, _ = rand.Read(b[:])
	jitterSec := binary.BigEndian.Uint32(b[:]) % 300 // 0..5 minutes
	return minAge + time.Duration(jitterSec)*time.Second
}

var (
	slotStallNoRx       = 3 * time.Second
	slotDeadNoRx        = 12 * time.Second
	slotSilentStallNoRx = 18 * time.Second
	slotSilentDeadNoRx  = 28 * time.Second
	slotOutlierHold     = 12 * time.Second
	slotOutlierMinAge   = 15 * time.Second
	slotOutlierCooldown = 30 * time.Second
	slotDrainAbortAfter = 60 * time.Second
)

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

func (s *poolSlot) isStalledLocked(nowNs int64) bool {
	if s.fakeConn == nil || s.kcpSess == nil {
		return false
	}
	lastRx := s.fakeConn.LastRxNano()
	if lastRx <= 0 || nowNs-lastRx < int64(slotStallNoRx) {
		return false
	}
	// In TLS v2 mode, keepaliveLoop probes every 7-13s (retrying every 2-4s past 12s).
	// If no authenticated packet or Pong arrived for >= slotSilentStallNoRx (18s),
	// treat the slot as a silently NAT-expired zombie so OpenStream/warmCh never
	// place new user requests onto it while waiting for reapDeadSlots.
	if s.fakeConn.IsTLSMode() && slotSilentStallNoRx > 0 && nowNs-lastRx >= int64(slotSilentStallNoRx) {
		return true
	}
	tm := s.kcpSess.GetTelemetry()
	return tm.DeadLink || (tm.InFlight > 0 && tm.MaxXmit >= 5)
}

func (s *poolSlot) isDeadLocked(nowNs int64) (dead bool, noRx time.Duration, tm kcp.SessionTelemetry) {
	if !s.isHealthyLocked() || s.fakeConn == nil || s.kcpSess == nil {
		return false, 0, tm
	}
	lastRx := s.fakeConn.LastRxNano()
	if lastRx <= 0 {
		return false, 0, tm
	}
	noRx = time.Duration(nowNs - lastRx)
	if noRx < slotDeadNoRx {
		return false, noRx, tm
	}
	tm = s.kcpSess.GetTelemetry()
	if tm.DeadLink || (tm.InFlight > 0 && tm.MaxXmit >= 10) || noRx >= slotSilentDeadNoRx {
		return true, noRx, tm
	}
	return false, noRx, tm
}

func (s *poolSlot) closeLocked() {
	s.hasSession.Store(false)
	s.draining.Store(false)
	s.drainSince = time.Time{}
	s.outlierSince = time.Time{}
	s.port = 0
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

type warmStreamEntry struct {
	pipes     []net.Conn
	loadFns   []func() int
	metricFns []func() PipeMetrics
	sessions  []*smux.Session
	conns     []*faketcp.ClientConn
	slots     []*poolSlot
	createdAt time.Time
}

func (e warmStreamEntry) hasBusySlot() bool {
	for _, sl := range e.slots {
		if sl != nil {
			if _, busy, _ := sl.inspectForBulk(true); busy {
				return true
			}
		}
	}
	return false
}

func (e warmStreamEntry) isValid(maxAge time.Duration) bool {
	if len(e.pipes) == 0 || time.Since(e.createdAt) >= maxAge {
		return false
	}
	nowNs := time.Now().UnixNano()
	for i := range e.pipes {
		if e.pipes[i] == nil || e.sessions[i] == nil || e.sessions[i].IsClosed() || e.conns[i] == nil {
			return false
		}
		select {
		case <-e.conns[i].Done():
			return false
		default:
		}
		if e.conns[i].IsTLSMode() && slotSilentStallNoRx > 0 {
			if lastRx := e.conns[i].LastRxNano(); lastRx > 0 && nowNs-lastRx >= int64(slotSilentStallNoRx) {
				return false
			}
		}
	}
	return true
}

func (e warmStreamEntry) closeAll() {
	for _, st := range e.pipes {
		if st != nil {
			_ = st.Close()
		}
	}
}

func (s *poolSlot) inspect() (healthy bool, busy bool, score int) {
	h, b, sc, _ := s.inspectWithStreams(false)
	return h, b, sc
}

func (s *poolSlot) inspectForBulk(splitBulk bool) (healthy bool, busy bool, score int) {
	h, b, sc, _ := s.inspectWithStreams(splitBulk)
	return h, b, sc
}

func (s *poolSlot) inspectWithStreams(splitBulk bool) (healthy bool, busy bool, score int, numStreams int) {
	if !s.hasSession.Load() || s.draining.Load() {
		return false, false, 0, 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.isHealthyLocked() || s.isStalledLocked(time.Now().UnixNano()) {
		return false, false, 0, 0
	}
	numStreams = s.smuxSess.NumStreams() - int(s.ctrlStreams.Load())
	if numStreams < 0 {
		numStreams = 0
	}
	if s.paced != nil && s.fakeConn != nil && s.fakeConn.RemoteAddr() != nil {
		addr := s.fakeConn.RemoteAddr().String()
		if splitBulk {
			busy = s.paced.IsPeerStripeBulk(addr, numStreams > 0)
		} else {
			busy = s.paced.IsPeerBulk(addr)
		}
		score = s.paced.PeerBusyScore(addr)
	}
	score += numStreams * 4
	// RTT-half-life LAS tie-breaker (1 point per 256 KiB of recent decayed service).
	score += int(s.decayedAttained(time.Now().UnixNano()) >> 18)
	return true, busy, score, numStreams
}

func (s *poolSlot) tryOpenExistingStream() (net.Conn, func() int, func() PipeMetrics, *smux.Session, *faketcp.ClientConn, bool) {
	if s.draining.Load() {
		return nil, nil, nil, nil, nil, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.isHealthyLocked() || s.isStalledLocked(time.Now().UnixNano()) {
		return nil, nil, nil, nil, nil, false
	}
	st, err := s.smuxSess.OpenStream()
	if err != nil {
		return nil, nil, nil, nil, nil, false
	}
	s.noteStreamOpen(time.Now().UnixNano())
	var loadFn func() int
	var metricFn func() PipeMetrics
	if s.paced != nil && s.fakeConn != nil && s.fakeConn.RemoteAddr() != nil {
		paced := s.paced
		peerAddr := s.fakeConn.RemoteAddr().String()
		loadFn = func() int { return paced.InFlight(peerAddr) }
		metricFn = func() PipeMetrics { return paced.PeerPipeMetrics(peerAddr) }
	}
	return st, loadFn, metricFn, s.smuxSess, s.fakeConn, true
}

type poolTarget struct {
	serverAddr string
	dialFn     DialFakeTCPFunc
	dialPortFn DialFakeTCPPortFunc
	ports      *portTracker
}

type ClientPool struct {
	target           atomic.Pointer[poolTarget]
	cfg              *config.Config
	onReconnect      func()
	fecLogf          atomic.Pointer[func(string, ...any)]
	fecMemoryMu      sync.RWMutex
	fecMemory        *FECMemoryStore
	fecNegotiated    atomic.Bool // ensure initial FEC negotiation runs once per pool epoch
	maxBWNegotiated  atomic.Bool
	v2Logged         atomic.Bool
	hostPacers       *HostPacerTable
	stripeReinject   atomic.Bool
	curAutoStripe        atomic.Int32
	autoStripeMu         sync.Mutex
	lastStripeChange     time.Time
	lastStripeBulkAt     time.Time
	bwStripePrevPipes    int
	bwStripePrevRateMbps float64
	bwStripeSteppedAt    time.Time
	bwStripeCeiling      int
	bwStripeCeilingUntil time.Time
	warmStreamCap    atomic.Bool
	warmCh           chan warmStreamEntry
	warmKick         chan struct{}
	slotDialTarget   atomic.Int32
	slotDialKick     chan struct{}
	stripeCheckKick  chan struct{}
	expressSlot      *poolSlot
	expressDialWant  atomic.Bool
	slotRotateMinAge  atomic.Int64
	slotIdleRotate    atomic.Int64
	lastOutlierRotate time.Time
	warmerWG          sync.WaitGroup
	slots             []*poolSlot
	rr               atomic.Uint64

	closeMu sync.Mutex
	closed  bool
	doneCh  chan struct{}
}

// autoStripeMax matches stripeMaxPipes (8). Slots are allocated lazily so idle
// endpoints keep only 1 active pipe until live loss / high-BDP metrics warrant scaling up.
const autoStripeMax = stripeMaxPipes

func NewClientPool(dialFn DialFakeTCPFunc, cfg *config.Config, onReconnect func()) (*ClientPool, error) {
	if dialFn == nil || cfg == nil {
		return nil, errors.New("dialFn and cfg are required")
	}
	n := cfg.ConnNum
	if int(cfg.StripeConns) > n {
		n = int(cfg.StripeConns)
	}
	if cfg.AutoStripeEnabled() && n < autoStripeMax {
		n = autoStripeMax
	}
	if n <= 0 {
		n = 1
	}
	slots := make([]*poolSlot, n)
	for i := range slots {
		slots[i] = &poolSlot{slotIdx: i}
	}
	var fecMem *FECMemoryStore
	if cfg.KCP.AutoFECEnabled() && (cfg.ServerAddr != "" || cfg.KCP.FECMemoryPath != "") {
		fecMem = SharedFECMemoryStore(cfg.KCP.FECMemoryPath)
	}
	var expressSlot *poolSlot
	if cfg.AutoStripeEnabled() {
		expressSlot = &poolSlot{slotIdx: -1}
	}
	p := &ClientPool{
		cfg:         cfg,
		onReconnect: onReconnect,
		fecMemory:   fecMem,
		hostPacers:  NewHostPacerTable(),
		warmCh:          make(chan warmStreamEntry, 2),
		warmKick:        make(chan struct{}, 1),
		slotDialKick:    make(chan struct{}, 1),
		stripeCheckKick: make(chan struct{}, 1),
		expressSlot:     expressSlot,
		slots:           slots,
		doneCh:          make(chan struct{}),
	}
	if cfg.AutoStripeEnabled() {
		p.hostPacers.SetOnStripeHint(p.kickStripeCheck)
	}
	p.target.Store(&poolTarget{
		serverAddr: cfg.ServerAddr,
		dialFn:     dialFn,
	})
	p.slotRotateMinAge.Store(int64(15 * time.Minute))
	p.slotIdleRotate.Store(int64(30 * time.Second))
	p.curAutoStripe.Store(1)
	p.warmerWG.Add(2)
	go p.warmerLoop()
	go p.slotDialerLoop()
	if cfg.KCP.AutoFECEnabled() {
		p.warmerWG.Add(1)
		go p.fecMemoryLoop()
	}
	return p, nil
}

func (p *ClientPool) currentServerAddr() string {
	if t := p.target.Load(); t != nil {
		return t.serverAddr
	}
	return p.cfg.ServerAddr
}

// SetMultiPortDialer attaches a multi-port dialer and candidate port list (with
// primary port at index 0) for automatic multi-port ECMP quality hunting.
func (p *ClientPool) SetMultiPortDialer(ports []uint16, dialPortFn DialFakeTCPPortFunc) {
	if len(ports) <= 1 || dialPortFn == nil {
		return
	}
	cur := p.target.Load()
	if cur == nil {
		return
	}
	p.target.Store(&poolTarget{
		serverAddr: cur.serverAddr,
		dialFn:     cur.dialFn,
		dialPortFn: dialPortFn,
		ports:      newPortTracker(ports),
	})
}

// UpdateTarget atomically replaces the dial target (e.g. after a DNS change),
// flushes FEC memory for the previous server IP, discards pre-warmed streams,
// and closes existing slots so subsequent streams reconnect to the new server.
func (p *ClientPool) UpdateTarget(serverAddr string, newDialFn DialFakeTCPFunc) error {
	return p.UpdateTargetPorts(serverAddr, nil, newDialFn, nil)
}

// UpdateTargetPorts atomically replaces both the dial target and optional multi-port dialer.
func (p *ClientPool) UpdateTargetPorts(serverAddr string, ports []uint16, newDialFn DialFakeTCPFunc, dialPortFn DialFakeTCPPortFunc) error {
	if newDialFn == nil {
		return errors.New("newDialFn is required")
	}
	if p.isClosed() {
		return ErrPoolClosed
	}
	// Flush observed metrics for the previous server address before swapping.
	_ = p.FlushFECMemory()

	var pt *portTracker
	if len(ports) > 1 && dialPortFn != nil {
		pt = newPortTracker(ports)
	}
	p.target.Store(&poolTarget{
		serverAddr: serverAddr,
		dialFn:     newDialFn,
		dialPortFn: dialPortFn,
		ports:      pt,
	})
	p.fecNegotiated.Store(false)
	p.maxBWNegotiated.Store(false)

	p.autoStripeMu.Lock()
	p.curAutoStripe.Store(1)
	p.lastStripeChange = time.Time{}
	p.lastStripeBulkAt = time.Time{}
	p.autoStripeMu.Unlock()
	p.slotDialTarget.Store(0)
	p.expressDialWant.Store(false)

	for {
		select {
		case entry := <-p.warmCh:
			entry.closeAll()
		default:
			goto drained
		}
	}
drained:
	for _, slot := range p.slots {
		slot.mu.Lock()
		slot.closeLocked()
		slot.mu.Unlock()
	}
	if p.expressSlot != nil {
		p.expressSlot.mu.Lock()
		p.expressSlot.closeLocked()
		p.expressSlot.mu.Unlock()
	}
	return nil
}

func (p *ClientPool) dialSlotLocked(ctx context.Context, slot *poolSlot, isReconnect bool) error {
	return p.dialSlotWithExcludeLocked(ctx, slot, isReconnect, 0)
}

func (p *ClientPool) dialSlotWithExcludeLocked(ctx context.Context, slot *poolSlot, isReconnect bool, excludePort uint16) error {
	slot.closeLocked()

	backoff := 200 * time.Millisecond
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		if p.isClosed() {
			return ErrPoolClosed
		}
		target := p.target.Load()
		var fakeConn *faketcp.ClientConn
		var err error
		var dialedPort uint16
		if target.dialPortFn != nil && target.ports != nil {
			dialedPort = target.ports.pickPort(slot.slotIdx, excludePort, time.Now())
			if dialedPort != 0 {
				fakeConn, err = target.dialPortFn(ctx, dialedPort)
				if err != nil {
					target.ports.recordFail(dialedPort, time.Now())
					excludePort = dialedPort // retry a different candidate port next attempt
				} else {
					target.ports.recordSuccess(dialedPort, time.Now())
				}
			}
		}
		if dialedPort == 0 {
			fakeConn, err = target.dialFn(ctx)
		}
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
		if p.target.Load() != target {
			_ = fakeConn.Close()
			continue
		}
		if p.isClosed() {
			_ = fakeConn.Close()
			return ErrPoolClosed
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
		fecOn := p.cfg.KCP.DataShards > 0 && p.cfg.KCP.ParityShards > 0
		if safeMTU := fakeConn.SafeKCPMTU(fecOn); safeMTU > 0 && (p.cfg.KCP.MTU == 0 || safeMTU < p.cfg.KCP.MTU) {
			kcpSess.SetMtu(safeMTU)
		}
		if paced != nil {
			if fnPtr := p.fecLogf.Load(); fnPtr != nil && *fnPtr != nil {
				paced.SetLogf(*fnPtr)
			}
			paced.RegisterKCPSession(fakeConn.RemoteAddr(), kcpSess)
			paced.AttachSessionOOB(fakeConn.RemoteAddr(), kcpSess)
		}

		smuxSess, err := smux.Client(kcpSess, NewSmuxConfig(fakeConn.IsTLSMode()))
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
		slot.port = dialedPort
		slot.draining.Store(false)
		slot.drainSince = time.Time{}
		slot.outlierSince = time.Time{}
		slot.hasSession.Store(true)
		nowDial := time.Now()
		slot.dialedAt = nowDial
		slot.rotateAfter = nextSlotRotateAfter(time.Duration(p.slotRotateMinAge.Load()))
		slot.lastStreamAt.Store(nowDial.UnixNano())

		cliMaxDown := p.cfg.KCP.EffectiveMaxDownBandwidthMbps()
		cliMaxUp := p.cfg.KCP.EffectiveMaxUpBandwidthMbps()
		caps := capWarmStream
		if p.cfg.StripeConns > 1 || p.cfg.AutoStripeEnabled() {
			caps |= capStripeReinject
		}
		if p.cfg.KCP.AutoFECEnabled() {
			caps |= capDynamicFEC | capExtFEC | capTailFEC | capHARQ | capStreamFEC
		}
		remoteAddr := fakeConn.RemoteAddr()

		// Collapse all startup negotiation into a single randomly padded ctrlOpInitV2 stream.
		slot.ctrlStreams.Add(1)
		go func() {
			defer slot.ctrlStreams.Add(-1)
			req := ctrlInitV2Request{
				ReqDownMbps:    p.cfg.KCP.BandwidthMbps,
				ReqUpMbps:      p.cfg.KCP.BandwidthMbps,
				ReqMaxDownMbps: cliMaxDown,
				ReqMaxUpMbps:   cliMaxUp,
				Caps:           caps,
			}
			doFEC := false
			hasMem := false
			memKey := ""
			if p.cfg.KCP.AutoFECEnabled() && paced != nil && p.fecNegotiated.CompareAndSwap(false, true) {
				doFEC = true
				memKey = p.fecMemoryKey(remoteAddr)
				memStore := p.getFECMemoryStore()
				now := time.Now()
				if lossRatio, hasLoss := memStore.ResolveInitialLoss(memKey, now); hasLoss {
					paced.SeedHostRXLoss(remoteAddr, lossRatio)
				}
				if bwMbps, minRTTMs, hasResume := memStore.ResolveResume(memKey, now); hasResume {
					req.ResumeDownMbps = bwMbps
					req.ResumeMinRTTMs = minRTTMs
				}
				downPct, upPct, hm := memStore.ResolveInitial(memKey, now, extMaxFECPct)
				hasMem = hm
				req.WantFEC = true
				req.WantDynamicFEC = true
				req.HasFECMem = hm
				req.FECDownPct = downPct
				req.FECUpPct = upPct
			}
			negotiateClientInitV2(smuxSess, req, func(resp ctrlInitV2Response) {
				if fakeConn.IsTLSMode() && p.v2Logged.CompareAndSwap(false, true) {
					if fnPtr := p.fecLogf.Load(); fnPtr != nil && *fnPtr != nil {
						(*fnPtr)("[v2] node=%s negotiated proto=v2 pq=%v cipher=%s",
							p.currentServerAddr(), fakeConn.UsedPQ(), fakeConn.NegotiatedCipher())
					}
				}
				if paced != nil && resp.EffUpMbps > 0 {
					paced.SetHostTargetMbps(remoteAddr, resp.EffUpMbps)
				}
				if paced != nil {
					if resp.EffMaxUpMbps > 0 {
						paced.SetHostMaxTargetMbps(remoteAddr, resp.EffMaxUpMbps)
					}
					if resp.EffMaxDownMbps > 0 {
						paced.SetHostDownMaxTargetMbps(remoteAddr, resp.EffMaxDownMbps)
					}
				}
				if (resp.EffMaxDownMbps > 0 || resp.EffMaxUpMbps > 0) && p.maxBWNegotiated.CompareAndSwap(false, true) {
					if fnPtr := p.fecLogf.Load(); fnPtr != nil && *fnPtr != nil {
						(*fnPtr)("[auto-tune] node=%s negotiated max_bandwidth_mbps (down=%d up=%d)",
							p.currentServerAddr(), resp.EffMaxDownMbps, resp.EffMaxUpMbps)
					}
				}
				if resp.AgreedCaps&capStripeReinject != 0 {
					p.stripeReinject.Store(true)
				}
				streamFEC := resp.AgreedCaps&capStreamFEC != 0
				if paced != nil {
					paced.EnableSessionFECCaps(remoteAddr, kcpSess,
						resp.AgreedCaps&capDynamicFEC != 0 || (doFEC && resp.DynamicFEC),
						resp.AgreedCaps&capExtFEC != 0,
						resp.AgreedCaps&capTailFEC != 0,
					)
					if streamFEC {
						paced.EnableSessionStreamFEC(remoteAddr, kcpSess, true)
					}
				}
				if kcpSess != nil && resp.AgreedCaps&capHARQ != 0 {
					kcpSess.SetHARQEnabled(true)
				}
				if doFEC && paced != nil {
					appliedUp := paced.SetHostInitialFECPct(remoteAddr, resp.EffFECUp, hasMem)
					if fnPtr := p.fecLogf.Load(); fnPtr != nil && *fnPtr != nil {
						mode := "cold-start"
						if hasMem {
							mode = "memory"
						}
						(*fnPtr)("[auto-fec] node=%s negotiated (%s, dynamic=%v, stream_fec=%v, max=%d%%, init down=%d%% up=%d%%)",
							memKey, mode, resp.DynamicFEC, streamFEC, resp.MaxFECPct, resp.EffFECDown, appliedUp)
					}
				}
				if resp.AgreedCaps&capWarmStream != 0 {
					p.warmStreamCap.Store(true)
					// Defer background warm-stream opening slightly so it does not pile
					// onto the post-ClientFinished initial packet burst.
					time.AfterFunc(80*time.Millisecond, p.kickWarm)
				}
			})
			if p.cfg.AutoStripeEnabled() {
				p.kickStripeCheck()
			}
		}()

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

func (p *ClientPool) openSlotStream(ctx context.Context, slot *poolSlot) (net.Conn, func() int, func() PipeMetrics, error) {
	slot.mu.Lock()
	defer slot.mu.Unlock()

	if p.isClosed() {
		return nil, nil, nil, ErrPoolClosed
	}

	makeFns := func() (func() int, func() PipeMetrics) {
		if slot.paced != nil && slot.fakeConn != nil && slot.fakeConn.RemoteAddr() != nil {
			paced := slot.paced
			peerAddr := slot.fakeConn.RemoteAddr().String()
			return func() int { return paced.InFlight(peerAddr) }, func() PipeMetrics { return paced.PeerPipeMetrics(peerAddr) }
		}
		return nil, nil
	}

	if slot.isHealthyLocked() && !slot.isStalledLocked(time.Now().UnixNano()) {
		if st, err := slot.smuxSess.OpenStream(); err == nil {
			slot.noteStreamOpen(time.Now().UnixNano())
			lf, mf := makeFns()
			return st, lf, mf, nil
		}
		// Session just died; fall through to reconnect.
		if err := p.dialSlotLocked(ctx, slot, true); err != nil {
			return nil, nil, nil, err
		}
		st, err := slot.smuxSess.OpenStream()
		if err == nil {
			slot.noteStreamOpen(time.Now().UnixNano())
		}
		lf, mf := makeFns()
		return st, lf, mf, err
	}

	wasPreviouslyDialed := slot.fakeConn != nil || slot.smuxSess != nil
	if err := p.dialSlotLocked(ctx, slot, wasPreviouslyDialed); err != nil {
		return nil, nil, nil, err
	}
	st, err := slot.smuxSess.OpenStream()
	if err == nil {
		slot.noteStreamOpen(time.Now().UnixNano())
	}
	lf, mf := makeFns()
	return st, lf, mf, err
}

func (p *ClientPool) ensureSlotDialed(ctx context.Context, slot *poolSlot) error {
	slot.mu.Lock()
	defer slot.mu.Unlock()
	if p.isClosed() {
		return ErrPoolClosed
	}
	if slot.isHealthyLocked() {
		return nil
	}
	wasPreviouslyDialed := slot.fakeConn != nil || slot.smuxSess != nil
	return p.dialSlotLocked(ctx, slot, wasPreviouslyDialed)
}

func (p *ClientPool) kickStripeCheck() {
	if p.isClosed() || !p.cfg.AutoStripeEnabled() {
		return
	}
	select {
	case p.stripeCheckKick <- struct{}{}:
	default:
	}
}

func (p *ClientPool) kickDialSlots(want int) {
	if p.isClosed() || want <= 0 {
		return
	}
	if want > len(p.slots) {
		want = len(p.slots)
	}
	for {
		cur := int(p.slotDialTarget.Load())
		if want <= cur {
			break
		}
		if p.slotDialTarget.CompareAndSwap(int32(cur), int32(want)) {
			break
		}
	}
	select {
	case p.slotDialKick <- struct{}{}:
	default:
	}
}

func (p *ClientPool) kickDialExpress() {
	if p.isClosed() || p.expressSlot == nil {
		return
	}
	p.expressDialWant.Store(true)
	select {
	case p.slotDialKick <- struct{}{}:
	default:
	}
}

func (p *ClientPool) drainWarmEntriesForSlot(slot *poolSlot) {
	n := len(p.warmCh)
	for i := 0; i < n; i++ {
		var entry warmStreamEntry
		select {
		case entry = <-p.warmCh:
		default:
			return
		}
		refs := false
		for _, sl := range entry.slots {
			if sl == slot {
				refs = true
				break
			}
		}
		if refs {
			entry.closeAll()
			continue
		}
		select {
		case p.warmCh <- entry:
		default:
			entry.closeAll()
		}
	}
}

// maybeRotateIdleSlots gracefully rotates any healthy slot whose age exceeds
// rotateAfter and which has been stream-idle for >= slotIdleRotate, renewing the
// ephemeral 5-tuple without disturbing active user traffic.
func (p *ClientPool) maybeRotateIdleSlots(ctx context.Context, now time.Time) {
	if p.isClosed() {
		return
	}
	idleMinNs := p.slotIdleRotate.Load()
	nowNs := now.UnixNano()
	checkSlot := func(slot *poolSlot) {
		if slot == nil || p.isClosed() {
			return
		}
		slot.mu.Lock()
		eligible := slot.isHealthyLocked() &&
			!slot.dialedAt.IsZero() &&
			slot.rotateAfter > 0 &&
			now.Sub(slot.dialedAt) >= slot.rotateAfter &&
			(idleMinNs <= 0 || nowNs-slot.lastStreamAt.Load() >= idleMinNs)
		slot.mu.Unlock()
		if !eligible {
			return
		}
		// Release any pre-warmed idle streams pointing at this slot before checking NumStreams.
		p.drainWarmEntriesForSlot(slot)
		slot.mu.Lock()
		stillIdle := slot.isHealthyLocked() &&
			slot.smuxSess.NumStreams() == 0 &&
			!slot.dialedAt.IsZero() &&
			now.Sub(slot.dialedAt) >= slot.rotateAfter &&
			(idleMinNs <= 0 || nowNs-slot.lastStreamAt.Load() >= idleMinNs)
		if !stillIdle {
			slot.mu.Unlock()
			return
		}
		dctx, cancel := context.WithTimeout(ctx, 12*time.Second)
		err := p.dialSlotLocked(dctx, slot, true)
		cancel()
		slot.mu.Unlock()
		if err == nil && !p.isClosed() {
			p.kickWarm()
		}
	}
	for _, slot := range p.slots {
		if p.isClosed() {
			return
		}
		checkSlot(slot)
	}
	if p.expressSlot != nil && !p.isClosed() {
		checkSlot(p.expressSlot)
	}
}

func (p *ClientPool) reapDeadSlots(now time.Time) {
	if p.isClosed() {
		return
	}
	nowNs := now.UnixNano()
	needRedial := false
	redialExpress := false
	target := p.target.Load()
	var pt *portTracker
	if target != nil {
		pt = target.ports
	}

	checkSlot := func(slot *poolSlot) (closed bool, noRx time.Duration, tm kcp.SessionTelemetry) {
		if slot == nil || p.isClosed() {
			return false, 0, tm
		}
		slot.mu.Lock()
		dead, nr, t := slot.isDeadLocked(nowNs)
		slot.mu.Unlock()
		if !dead {
			return false, nr, t
		}
		p.drainWarmEntriesForSlot(slot)
		slot.mu.Lock()
		dead, nr, t = slot.isDeadLocked(nowNs)
		if dead {
			slot.closeLocked()
			closed = true
			noRx = nr
			tm = t
		}
		slot.mu.Unlock()
		return closed, noRx, tm
	}
	wantStripe := int(p.curAutoStripe.Load())
	if !p.cfg.AutoStripeEnabled() && int(p.cfg.StripeConns) > wantStripe {
		wantStripe = int(p.cfg.StripeConns)
	}
	if wantStripe < 1 {
		wantStripe = 1
	}

	type slotQual struct {
		idx       int
		slot      *poolSlot
		port      uint16
		srttMs    int32
		loss      float64
		age       time.Duration
		numStream int
	}
	quals := make([]slotQual, 0, len(p.slots))

	for i, slot := range p.slots {
		if p.isClosed() {
			return
		}
		if closed, noRx, tm := checkSlot(slot); closed {
			if fnPtr := p.fecLogf.Load(); fnPtr != nil && *fnPtr != nil {
				(*fnPtr)("[pool] node=%s closing dead slot (no_rx=%.1fs, inflight=%d, max_xmit=%d)",
					p.currentServerAddr(), noRx.Seconds(), tm.InFlight, tm.MaxXmit)
			}
			if i == 0 || i < wantStripe {
				needRedial = true
			}
			continue
		}

		// Finish rotating any previously marked draining slot ONLY once all active user
		// streams have finished cleanly (never force-kill live user connections).
		if slot.draining.Load() {
			p.drainWarmEntriesForSlot(slot)
			slot.mu.Lock()
			if slot.isHealthyLocked() && slot.draining.Load() {
				userStreams := slot.smuxSess.NumStreams() - int(slot.ctrlStreams.Load())
				if userStreams <= 0 {
					oldPort := slot.port
					slot.closeLocked()
					slot.mu.Unlock()
					if i == 0 || i < wantStripe {
						// Redial immediately in background avoiding the bad port if multi-port.
						go func(sl *poolSlot, exPort uint16) {
							dctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
							defer cancel()
							sl.mu.Lock()
							defer sl.mu.Unlock()
							if p.isClosed() || sl.isHealthyLocked() {
								return
							}
							if p.dialSlotWithExcludeLocked(dctx, sl, true, exPort) == nil && !p.isClosed() {
								p.kickWarm()
							}
						}(slot, oldPort)
					}
					continue
				}
				// If long-lived streams keep this slot busy past slotDrainAbortAfter, cancel
				// the drain gracefully instead of disrupting active connections.
				if !slot.drainSince.IsZero() && now.Sub(slot.drainSince) >= slotDrainAbortAfter {
					slot.draining.Store(false)
					slot.drainSince = time.Time{}
					slot.outlierSince = time.Time{}
				}
			}
			slot.mu.Unlock()
			continue
		}

		// Sample per-slot path quality for portTracker and chronic outlier detection.
		slot.mu.Lock()
		if slot.isHealthyLocked() && slot.paced != nil && slot.fakeConn != nil && slot.fakeConn.RemoteAddr() != nil {
			m := slot.paced.PeerPipeMetrics(slot.fakeConn.RemoteAddr().String())
			if m.SRTTMs <= 0 && slot.kcpSess != nil {
				m.SRTTMs = slot.kcpSess.GetTelemetry().SRTTMs
			}
			if m.SRTTMs > 0 {
				if pt != nil && slot.port != 0 {
					pt.observe(slot.port, m.SRTTMs, m.LossRate, now)
				}
				nStreams := slot.smuxSess.NumStreams() - int(slot.ctrlStreams.Load())
				if nStreams < 0 {
					nStreams = 0
				}
				quals = append(quals, slotQual{
					idx:       i,
					slot:      slot,
					port:      slot.port,
					srttMs:    m.SRTTMs,
					loss:      m.LossRate,
					age:       now.Sub(slot.dialedAt),
					numStream: nStreams,
				})
			}
		}
		slot.mu.Unlock()
	}

	// Chronic outlier slot rotation: when >=2 healthy non-draining slots have live
	// RTT samples, evict at most one persistently degraded ECMP slot (make-before-break
	// drain if busy, immediate redial if idle) so slow/lossy 4-tuples or congested ports
	// are continuously hunted out.
	if len(quals) >= 2 && (p.lastOutlierRotate.IsZero() || now.Sub(p.lastOutlierRotate) >= slotOutlierCooldown) {
		bestSRTT := quals[0].srttMs
		bestLoss := quals[0].loss
		for _, q := range quals[1:] {
			if q.srttMs < bestSRTT {
				bestSRTT = q.srttMs
			}
			if q.loss < bestLoss {
				bestLoss = q.loss
			}
		}
		rttCut := (bestSRTT*175)/100 + 50
		var worst *slotQual
		worstScore := 0.0
		for i := range quals {
			q := &quals[i]
			// Require either significant RTT degradation (> 1.75*best + 50ms) or severe
			// persistent loss (>= 25% and +15% above best) so transient uplink bursts on
			// healthy low-RTT slots never trigger false rotations.
			isOutlier := q.srttMs > rttCut || (q.loss >= 0.25 && q.loss > bestLoss+0.15)
			q.slot.mu.Lock()
			if !isOutlier || q.age < slotOutlierMinAge {
				q.slot.outlierSince = time.Time{}
				q.slot.mu.Unlock()
				continue
			}
			if q.slot.outlierSince.IsZero() {
				q.slot.outlierSince = now
			}
			held := now.Sub(q.slot.outlierSince)
			q.slot.mu.Unlock()
			if held >= slotOutlierHold {
				sc := float64(q.srttMs) * (1.0 + 5.0*q.loss)
				if sc > worstScore {
					worstScore = sc
					worst = q
				}
			}
		}
		if worst != nil {
			p.lastOutlierRotate = now
			p.drainWarmEntriesForSlot(worst.slot)
			worst.slot.mu.Lock()
			if worst.slot.isHealthyLocked() && !worst.slot.draining.Load() {
				userStreams := worst.slot.smuxSess.NumStreams() - int(worst.slot.ctrlStreams.Load())
				oldPort := worst.slot.port
				if fnPtr := p.fecLogf.Load(); fnPtr != nil && *fnPtr != nil {
					(*fnPtr)("[pool] node=%s rotating outlier slot[%d] port=%d (srtt=%dms vs best=%dms, loss=%.1f%% vs best=%.1f%%, streams=%d)",
						p.currentServerAddr(), worst.idx, oldPort, worst.srttMs, bestSRTT, worst.loss*100, bestLoss*100, userStreams)
				}
				if userStreams <= 0 {
					worst.slot.closeLocked()
					worst.slot.mu.Unlock()
					go func(sl *poolSlot, exPort uint16) {
						dctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
						defer cancel()
						sl.mu.Lock()
						defer sl.mu.Unlock()
						if p.isClosed() || sl.isHealthyLocked() {
							return
						}
						if p.dialSlotWithExcludeLocked(dctx, sl, true, exPort) == nil && !p.isClosed() {
							p.kickWarm()
						}
					}(worst.slot, oldPort)
				} else {
					worst.slot.draining.Store(true)
					worst.slot.drainSince = now
					worst.slot.mu.Unlock()
				}
			} else {
				worst.slot.mu.Unlock()
			}
		}
	}

	if p.expressSlot != nil && !p.isClosed() {
		if closed, noRx, tm := checkSlot(p.expressSlot); closed {
			if fnPtr := p.fecLogf.Load(); fnPtr != nil && *fnPtr != nil {
				(*fnPtr)("[pool] node=%s closing dead slot (no_rx=%.1fs, inflight=%d, max_xmit=%d)",
					p.currentServerAddr(), noRx.Seconds(), tm.InFlight, tm.MaxXmit)
			}
			redialExpress = true
		}
	}
	if needRedial && !p.isClosed() {
		want := p.activeStripeConns()
		if want < 1 {
			want = 1
		}
		p.kickDialSlots(want)
	}
	if redialExpress && !p.isClosed() {
		p.kickDialExpress()
	}
}

func (p *ClientPool) slotDialerLoop() {
	defer p.warmerWG.Done()
	bgCtx, bgCancel := context.WithCancel(context.Background())
	defer bgCancel()
	go func() {
		select {
		case <-p.doneCh:
			bgCancel()
		case <-bgCtx.Done():
		}
	}()
	rotTicker := time.NewTicker(30 * time.Second)
	defer rotTicker.Stop()
	healthTicker := time.NewTicker(2 * time.Second)
	defer healthTicker.Stop()
	for {
		select {
		case <-p.doneCh:
			return
		case now := <-healthTicker.C:
			p.reapDeadSlots(now)
			continue
		case now := <-rotTicker.C:
			p.maybeRotateIdleSlots(bgCtx, now)
			continue
		case <-p.stripeCheckKick:
			if p.isClosed() {
				return
			}
			want := p.activeStripeConns()
			if want <= 1 {
				continue
			}
			if want > len(p.slots) {
				want = len(p.slots)
			}
			for {
				cur := int(p.slotDialTarget.Load())
				if want <= cur {
					break
				}
				if p.slotDialTarget.CompareAndSwap(int32(cur), int32(want)) {
					break
				}
			}
		case <-p.slotDialKick:
		}
		if p.isClosed() {
			return
		}
		want := int(p.slotDialTarget.Load())
		if want > len(p.slots) {
			want = len(p.slots)
		}
		var dialed atomic.Bool
		var wg sync.WaitGroup
		for i := 0; i < want; i++ {
			slot := p.slots[i]
			healthy, _, _ := slot.inspect()
			if healthy {
				continue
			}
			wg.Add(1)
			go func(sl *poolSlot) {
				defer wg.Done()
				if p.isClosed() {
					return
				}
				dctx, cancel := context.WithTimeout(bgCtx, 12*time.Second)
				defer cancel()
				if p.ensureSlotDialed(dctx, sl) == nil {
					dialed.Store(true)
				}
			}(slot)
		}
		if p.expressSlot != nil && p.expressDialWant.Swap(false) {
			if healthy, _, _ := p.expressSlot.inspect(); !healthy {
				wg.Add(1)
				go func(sl *poolSlot) {
					defer wg.Done()
					if p.isClosed() {
						return
					}
					dctx, cancel := context.WithTimeout(bgCtx, 12*time.Second)
					defer cancel()
					if p.ensureSlotDialed(dctx, sl) == nil {
						dialed.Store(true)
					}
				}(p.expressSlot)
			}
		}
		wg.Wait()
		if dialed.Load() && !p.isClosed() {
			p.kickWarm()
		}
	}
}

const warmStreamMaxAge = 25 * time.Second

func (p *ClientPool) kickWarm() {
	if !p.warmStreamCap.Load() || p.isClosed() {
		return
	}
	select {
	case p.warmKick <- struct{}{}:
	default:
	}
}

func warmPipe(st net.Conn) bool {
	_ = st.SetDeadline(time.Now().Add(3 * time.Second))
	var req [1]byte
	req[0] = WarmStreamMagic
	if _, err := st.Write(req[:]); err != nil {
		return false
	}
	var ack [1]byte
	if n, err := st.Read(ack[:]); err != nil || n != 1 || ack[0] != 0x00 {
		return false
	}
	_ = st.SetDeadline(time.Time{})
	return true
}

func (p *ClientPool) warmerLoop() {
	defer p.warmerWG.Done()
	for {
		select {
		case <-p.doneCh:
			return
		case <-p.warmKick:
		}
		if !p.warmStreamCap.Load() || p.isClosed() {
			continue
		}
		for len(p.warmCh) < cap(p.warmCh) && !p.isClosed() {
			entry, ok := p.buildWarmEntry()
			if !ok {
				break
			}
			select {
			case p.warmCh <- entry:
			case <-p.doneCh:
				entry.closeAll()
				return
			default:
				entry.closeAll()
			}
		}
	}
}

func nextAutoStripeStep(cur, target int, highBDPRoute bool) int {
	if target <= cur {
		return cur
	}
	if cur == 1 && target >= 3 && highBDPRoute {
		return 3
	}
	ladder := [...]int{1, 2, 3, 4, 6, 8}
	for _, n := range ladder {
		if n > cur {
			if n > target {
				n = target
			}
			if n > autoStripeMax {
				n = autoStripeMax
			}
			return n
		}
	}
	if target > autoStripeMax {
		return autoStripeMax
	}
	return target
}

func (p *ClientPool) activeStripeConns() int {
	if !p.cfg.AutoStripeEnabled() {
		n := int(p.cfg.StripeConns)
		if n > len(p.slots) {
			n = len(p.slots)
		}
		if n > stripeMaxPipes {
			n = stripeMaxPipes
		}
		return n
	}
	serverAddr := p.currentServerAddr()
	m := p.hostPacers.AutoStripeMetrics(serverAddr)
	loss := m.RawLoss
	if m.TxLoss > loss {
		loss = m.TxLoss
	}
	capMbps := m.WireCapMbps
	srttMs := m.SRTTMs
	now := time.Now()

	p.autoStripeMu.Lock()
	defer p.autoStripeMu.Unlock()

	cur := int(p.curAutoStripe.Load())
	if cur < 1 {
		cur = 1
	}

	if !p.bwStripeCeilingUntil.IsZero() && !now.Before(p.bwStripeCeilingUntil) {
		p.bwStripeCeiling = 0
		p.bwStripeCeilingUntil = time.Time{}
	}

	want := 1
	bwReverted := false
	refCap := m.MaxCapMbps
	if refCap <= 0 {
		refCap = capMbps
	}
	if refCap > 1000 {
		refCap = 1000
	}

	if !m.HasSample || m.Congested || m.Interactive || (capMbps > 0 && capMbps < 80) {
		want = 1
		p.bwStripePrevPipes = 0
		p.bwStripePrevRateMbps = 0
	} else {
		lossWant := 1
		switch {
		case (loss >= 0.18 || (cur >= 8 && loss >= 0.13)) && capMbps >= 600:
			lossWant = 8
		case (loss >= 0.14 || (cur >= 6 && loss >= 0.10)) && capMbps >= 450:
			lossWant = 6
		case ((loss >= 0.10 || (cur >= 4 && loss >= 0.07)) && capMbps >= 300) ||
			((loss >= 0.03 || (cur >= 4 && loss >= 0.02)) && capMbps >= 400 && srttMs >= 100) ||
			(loss >= 0.18 && srttMs >= 120 && capMbps >= 150):
			lossWant = 4
		case (loss >= 0.06 && (capMbps == 0 || capMbps >= 150)) ||
			(loss >= 0.045 && capMbps >= 300) ||
			(srttMs >= 100 && capMbps >= 300) ||
			(loss >= 0.15 && srttMs >= 120 && capMbps >= 100):
			lossWant = 3
		case loss >= 0.045:
			if cur >= 3 && loss >= 0.055 && (capMbps == 0 || capMbps >= 120) {
				lossWant = 3
			} else {
				lossWant = 2
			}
		case loss >= 0.025 && cur >= 2:
			lossWant = 2
		default:
			lossWant = 1
		}

		bwWant := 1
		if m.LiveRateMbps >= 16.0 && refCap >= 150 {
			checkBWStep := true
			if p.bwStripePrevPipes > 0 && cur > p.bwStripePrevPipes {
				if now.Sub(p.bwStripeSteppedAt) < 3*time.Second {
					bwWant = cur
					checkBWStep = false
				} else if m.LiveRateMbps >= p.bwStripePrevRateMbps*1.15 {
					p.bwStripePrevPipes = 0
					p.bwStripePrevRateMbps = 0
				} else {
					p.bwStripeCeiling = p.bwStripePrevPipes
					p.bwStripeCeilingUntil = now.Add(60 * time.Second)
					bwWant = p.bwStripePrevPipes
					p.bwStripePrevPipes = 0
					p.bwStripePrevRateMbps = 0
					bwReverted = true
					checkBWStep = false
				}
			}
			if checkBWStep {
				bwWant = cur
				if p.bwStripeCeiling > 0 && bwWant > p.bwStripeCeiling {
					bwWant = p.bwStripeCeiling
				}
				util := m.LiveRateMbps / refCap
				allowBWExpand := srttMs >= 80 || loss < 0.02
				if m.SharedBottleneck && loss < 0.02 && srttMs < 90 {
					allowBWExpand = false
				}
				if allowBWExpand && util < 0.55 &&
					(p.bwStripeCeiling == 0 || cur < p.bwStripeCeiling) &&
					(p.bwStripeSteppedAt.IsZero() || now.Sub(p.bwStripeSteppedAt) >= 4*time.Second) {
					perPipe := m.LiveRateMbps / float64(cur)
					estNeed := int(math.Ceil((refCap * 0.75) / perPipe))
					if srttMs < 80 && estNeed > 3 {
						estNeed = 3
					}
					if p.bwStripeCeiling > 0 && estNeed > p.bwStripeCeiling {
						estNeed = p.bwStripeCeiling
					}
					if estNeed > cur {
						stepped := nextAutoStripeStep(cur, estNeed, srttMs >= 100 && refCap >= 300)
						if stepped > cur {
							p.bwStripePrevPipes = cur
							p.bwStripePrevRateMbps = m.LiveRateMbps
							p.bwStripeSteppedAt = now
							bwWant = stepped
							p.hostPacers.NoteStripeProbe(serverAddr)
						}
					}
				}
			}
		}

		want = lossWant
		if bwWant > want {
			want = bwWant
		}
	}

	if want > len(p.slots) {
		want = len(p.slots)
	}
	if want > autoStripeMax {
		want = autoStripeMax
	}
	if !m.Interactive && !m.Congested && want > 1 {
		p.lastStripeBulkAt = now
	}
	if want != cur {
		shrinkHold := !p.lastStripeChange.IsZero() && now.Sub(p.lastStripeChange) < 15*time.Second
		if !shrinkHold && want == 1 && cur > 1 && m.Interactive && (loss >= 0.08 || srttMs >= 100) && (refCap >= 300 || capMbps >= 300) &&
			!p.lastStripeBulkAt.IsZero() && now.Sub(p.lastStripeBulkAt) < 90*time.Second {
			shrinkHold = true
		}
		if want < cur && !m.Congested && !bwReverted && shrinkHold {
			want = cur
		} else {
			p.curAutoStripe.Store(int32(want))
			p.lastStripeChange = now
			if want > cur && want > 1 {
				p.kickDialSlots(want)
			}
			if fnPtr := p.fecLogf.Load(); fnPtr != nil && *fnPtr != nil {
				(*fnPtr)("[auto-stripe] node=%s pipes=%d->%d (loss=%.1f%%, rate=%.0f/%.0f Mbps, srtt=%dms, congested=%v)",
					serverAddr, cur, want, loss*100, m.LiveRateMbps, refCap, srttMs, m.Congested)
			}
		}
	}
	return want
}

func (p *ClientPool) makeReinjectPolicy(slot *poolSlot) func() (bool, time.Duration) {
	return func() (bool, time.Duration) {
		slot.mu.Lock()
		paced := slot.paced
		var addr net.Addr
		if slot.fakeConn != nil {
			addr = slot.fakeConn.RemoteAddr()
		}
		slot.mu.Unlock()
		if paced == nil || addr == nil {
			return false, stripeReinjectStallAge
		}
		return paced.ReinjectPolicy(addr)
	}
}

func (p *ClientPool) makeInteractiveDupPolicy(slot *poolSlot) func() bool {
	return func() bool {
		slot.mu.Lock()
		paced := slot.paced
		var addr net.Addr
		if slot.fakeConn != nil {
			addr = slot.fakeConn.RemoteAddr()
		}
		slot.mu.Unlock()
		if paced == nil || addr == nil {
			return false
		}
		return paced.InteractiveDupPolicy(addr)
	}
}

func (p *ClientPool) singleSlotLimit() int {
	if p.cfg.AutoStripeEnabled() {
		n := p.cfg.ConnNum
		if n < 1 {
			n = 1
		}
		if n > len(p.slots) {
			n = len(p.slots)
		}
		return n
	}
	return len(p.slots)
}

func (p *ClientPool) buildWarmEntry() (warmStreamEntry, bool) {
	stripeN := p.activeStripeConns()
	if stripeN < 2 || len(p.slots) < 2 {
		poolLen := p.singleSlotLimit()
		baseIdx := int(p.rr.Add(1)-1) % poolLen
		for step := 0; step < poolLen; step++ {
			slot := p.slots[(baseIdx+step)%poolLen]
			st, loadFn, metricFn, ss, fc, ok := slot.tryOpenExistingStream()
			if !ok {
				continue
			}
			if !warmPipe(st) {
				_ = st.Close()
				return warmStreamEntry{}, false
			}
			return warmStreamEntry{
				pipes:     []net.Conn{st},
				loadFns:   []func() int{loadFn},
				metricFns: []func() PipeMetrics{metricFn},
				sessions:  []*smux.Session{ss},
				conns:     []*faketcp.ClientConn{fc},
				slots:     []*poolSlot{slot},
				createdAt: time.Now(),
			}, true
		}
		return warmStreamEntry{}, false
	}

	if stripeN > len(p.slots) {
		stripeN = len(p.slots)
	}
	if stripeN > stripeMaxPipes {
		stripeN = stripeMaxPipes
	}

	if p.cfg.AutoStripeEnabled() {
		cleanCount := 0
		busyCount := 0
		unhealthyCount := 0
		for i := 0; i < stripeN; i++ {
			healthy, busy, _ := p.slots[i].inspectForBulk(true)
			if !healthy {
				unhealthyCount++
			} else if busy {
				busyCount++
			} else {
				cleanCount++
			}
		}
		if unhealthyCount > 0 {
			p.kickDialSlots(stripeN)
			return warmStreamEntry{}, false
		}
		if busyCount > 0 || cleanCount != stripeN {
			return warmStreamEntry{}, false
		}
	}

	baseIdx := 0
	if !p.cfg.AutoStripeEnabled() {
		baseIdx = int(p.rr.Add(1)-1) % len(p.slots)
	}
	entry := warmStreamEntry{
		pipes:     make([]net.Conn, stripeN),
		loadFns:   make([]func() int, stripeN),
		metricFns: make([]func() PipeMetrics, stripeN),
		sessions:  make([]*smux.Session, stripeN),
		conns:     make([]*faketcp.ClientConn, stripeN),
		slots:     make([]*poolSlot, stripeN),
		createdAt: time.Now(),
	}
	for i := 0; i < stripeN; i++ {
		slot := p.slots[(baseIdx+i)%len(p.slots)]
		st, loadFn, metricFn, ss, fc, ok := slot.tryOpenExistingStream()
		if !ok {
			entry.closeAll()
			return warmStreamEntry{}, false
		}
		entry.pipes[i] = st
		entry.loadFns[i] = loadFn
		entry.metricFns[i] = metricFn
		entry.sessions[i] = ss
		entry.conns[i] = fc
		entry.slots[i] = slot
	}

	var warmErr atomic.Bool
	var wg sync.WaitGroup
	for i := 0; i < stripeN; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			if !warmPipe(entry.pipes[idx]) {
				warmErr.Store(true)
			}
		}(i)
	}
	wg.Wait()
	if warmErr.Load() || p.isClosed() {
		entry.closeAll()
		return warmStreamEntry{}, false
	}
	return entry, true
}

func (p *ClientPool) popWarmStream(wantCount int) (net.Conn, bool) {
	if !p.warmStreamCap.Load() {
		return nil, false
	}
	for {
		var entry warmStreamEntry
		select {
		case entry = <-p.warmCh:
		default:
			return nil, false
		}
		if len(entry.pipes) != wantCount || !entry.isValid(warmStreamMaxAge) || (p.cfg.AutoStripeEnabled() && entry.hasBusySlot()) {
			entry.closeAll()
			continue
		}
		p.kickWarm()
		if wantCount < 2 {
			return entry.pipes[0], true
		}
		flowID := randomFlowID()
		var hdrErr atomic.Bool
		var wg sync.WaitGroup
		for i := 0; i < wantCount; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				if err := writeStripePipeHeader(entry.pipes[idx], flowID, uint8(wantCount), uint8(idx)); err != nil {
					hdrErr.Store(true)
				}
			}(i)
		}
		wg.Wait()
		if hdrErr.Load() {
			entry.closeAll()
			return nil, false
		}
		sc := NewStripedConnWithMetrics(entry.pipes, entry.loadFns, entry.metricFns)
		if p.stripeReinject.Load() {
			sc.SetReinjectPolicy(p.makeReinjectPolicy(p.slots[0]))
			sc.SetInteractiveDupPolicy(p.makeInteractiveDupPolicy(p.slots[0]))
			sc.SetReinject(true)
		}
		return sc, true
	}
}

func (p *ClientPool) openStreamsOnSlots(idxs []int) (net.Conn, bool) {
	if len(idxs) == 0 {
		return nil, false
	}
	if len(idxs) == 1 {
		st, _, _, _, _, ok := p.slots[idxs[0]].tryOpenExistingStream()
		return st, ok
	}
	type openRes struct {
		pipe     net.Conn
		loadFn   func() int
		metricFn func() PipeMetrics
		slot     *poolSlot
		ok       bool
	}
	results := make([]openRes, len(idxs))
	var wg sync.WaitGroup
	for i, idx := range idxs {
		wg.Add(1)
		go func(pos, slotIdx int) {
			defer wg.Done()
			sl := p.slots[slotIdx]
			st, loadFn, metricFn, _, _, ok := sl.tryOpenExistingStream()
			if ok {
				results[pos] = openRes{pipe: st, loadFn: loadFn, metricFn: metricFn, slot: sl, ok: true}
			}
		}(i, idx)
	}
	wg.Wait()

	pipes := make([]net.Conn, 0, len(idxs))
	loadFns := make([]func() int, 0, len(idxs))
	metricFns := make([]func() PipeMetrics, 0, len(idxs))
	succSlots := make([]*poolSlot, 0, len(idxs))
	for _, r := range results {
		if r.ok {
			pipes = append(pipes, r.pipe)
			loadFns = append(loadFns, r.loadFn)
			metricFns = append(metricFns, r.metricFn)
			succSlots = append(succSlots, r.slot)
		}
	}
	if len(pipes) == 0 {
		return nil, false
	}
	if len(pipes) == 1 {
		return pipes[0], true
	}
	flowID := randomFlowID()
	var hdrErr atomic.Bool
	for i := range pipes {
		wg.Add(1)
		go func(pipeIdx int) {
			defer wg.Done()
			if err := writeStripePipeHeader(pipes[pipeIdx], flowID, uint8(len(pipes)), uint8(pipeIdx)); err != nil {
				hdrErr.Store(true)
			}
		}(i)
	}
	wg.Wait()
	if hdrErr.Load() {
		for _, st := range pipes {
			_ = st.Close()
		}
		return nil, false
	}
	sc := NewStripedConnWithMetrics(pipes, loadFns, metricFns)
	if p.stripeReinject.Load() {
		sc.SetReinjectPolicy(p.makeReinjectPolicy(succSlots[0]))
		sc.SetInteractiveDupPolicy(p.makeInteractiveDupPolicy(succSlots[0]))
		sc.SetReinject(true)
	}
	return sc, true
}

func sortSlotIdxsByScore(idxs []int, scores []int) {
	for i := 1; i < len(idxs); i++ {
		cur := idxs[i]
		curScore := scores[cur]
		j := i - 1
		for j >= 0 && scores[idxs[j]] > curScore {
			idxs[j+1] = idxs[j]
			j--
		}
		idxs[j+1] = cur
	}
}

// OpenStream opens a multiplexed smux stream, dialing or reconnecting Fake-TCP+KCP slot(s) as needed.
// When stripe_conns is "auto" (0) or >= 2, it dynamically or explicitly bonds N parallel pipes across
// distinct KCP sessions into a transparently ordered *StripedConn.
func (p *ClientPool) OpenStream(ctx context.Context) (net.Conn, error) {
	if p.isClosed() {
		return nil, ErrPoolClosed
	}
	stripeN := p.activeStripeConns()
	if stripeN < 2 || len(p.slots) < 2 {
		if p.cfg.AutoStripeEnabled() && len(p.slots) >= 2 {
			slot0Healthy, slot0Busy, slot0Score := p.slots[0].inspectForBulk(true)
			if slot0Healthy && slot0Busy {
				express := p.slots[1]
				eh, eb, es := express.inspect()
				if eh && (!eb || es < slot0Score) {
					if st, _, _, _, _, ok := express.tryOpenExistingStream(); ok {
						p.kickWarm()
						return st, nil
					}
				} else if !eh {
					p.kickDialSlots(2)
				}
			}
		}
		if st, ok := p.popWarmStream(1); ok {
			return st, nil
		}
		poolLen := p.singleSlotLimit()
		idx := int(p.rr.Add(1)-1) % poolLen
		st, _, _, err := p.openSlotStream(ctx, p.slots[idx])
		if err == nil {
			p.kickWarm()
		}
		return st, err
	}
	if stripeN > len(p.slots) {
		stripeN = len(p.slots)
	}
	if stripeN > stripeMaxPipes {
		stripeN = stripeMaxPipes
	}

	if p.cfg.AutoStripeEnabled() {
		scores := make([]int, stripeN)
		streamCounts := make([]int, stripeN)
		cleanIdxs := make([]int, 0, stripeN)
		busyIdxs := make([]int, 0, stripeN)
		unhealthyCount := 0
		for i := 0; i < stripeN; i++ {
			healthy, busy, score, nStreams := p.slots[i].inspectWithStreams(true)
			if !healthy {
				unhealthyCount++
				continue
			}
			scores[i] = score
			streamCounts[i] = nStreams
			if busy {
				busyIdxs = append(busyIdxs, i)
			} else {
				cleanIdxs = append(cleanIdxs, i)
			}
		}
		if unhealthyCount > 0 {
			p.kickDialSlots(stripeN)
		}
		if len(busyIdxs) > 0 && len(cleanIdxs) > 0 {
			// Proactively warm expressSlot while bulk traffic is active so concurrent
			// interactive requests stay off busy bulk pipes if all striped slots saturate.
			if stripeN >= len(p.slots) && p.expressSlot != nil {
				if eh, _, _ := p.expressSlot.inspect(); !eh {
					p.kickDialExpress()
				}
			}
			if !(stripeN >= 4 && len(cleanIdxs) == 1 && streamCounts[cleanIdxs[0]] >= 2) {
				sortSlotIdxsByScore(cleanIdxs, scores)
				if st, ok := p.openStreamsOnSlots(cleanIdxs); ok {
					p.kickWarm()
					return st, nil
				}
			}
			allIdxs := append(cleanIdxs, busyIdxs...)
			sortSlotIdxsByScore(allIdxs, scores)
			if st, ok := p.openStreamsOnSlots(allIdxs); ok {
				p.kickWarm()
				return st, nil
			}
		} else if len(busyIdxs) > 0 && len(cleanIdxs) == 0 {
			var express *poolSlot
			if stripeN < len(p.slots) {
				express = p.slots[stripeN]
			} else {
				express = p.expressSlot
			}
			if express != nil {
				eh, eb, _, eStreams := express.inspectWithStreams(false)
				if eh && !eb && eStreams < 2 {
					if st, _, _, _, _, ok := express.tryOpenExistingStream(); ok {
						p.kickWarm()
						return st, nil
					}
				} else if !eh {
					if stripeN < len(p.slots) {
						p.kickDialSlots(stripeN + 1)
					} else {
						p.kickDialExpress()
					}
				}
			}
			sortSlotIdxsByScore(busyIdxs, scores)
			if st, ok := p.openStreamsOnSlots(busyIdxs); ok {
				p.kickWarm()
				return st, nil
			}
		} else {
			if len(cleanIdxs) == stripeN {
				if st, ok := p.popWarmStream(stripeN); ok {
					return st, nil
				}
			}
			if len(cleanIdxs) >= 1 {
				sortSlotIdxsByScore(cleanIdxs, scores)
				if st, ok := p.openStreamsOnSlots(cleanIdxs); ok {
					p.kickWarm()
					return st, nil
				}
			}
			// Cold boot: zero healthy slots — dial slot[0] synchronously and let background dialer fill the rest.
			st, _, _, err := p.openSlotStream(ctx, p.slots[0])
			if err == nil {
				p.kickDialSlots(stripeN)
				p.kickWarm()
			}
			return st, err
		}
	}

	if st, ok := p.popWarmStream(stripeN); ok {
		return st, nil
	}

	baseIdx := 0
	if !p.cfg.AutoStripeEnabled() {
		baseIdx = int(p.rr.Add(1)-1) % len(p.slots)
	}
	// If any slot is gracefully draining for outlier rotation and at least 2 non-draining
	// slots are available, bond the non-draining slots so new streams bypass the outlier
	// while active streams on the draining slot finish with zero disruption.
	chosenSlots := make([]*poolSlot, 0, stripeN)
	for i := 0; i < len(p.slots) && len(chosenSlots) < stripeN; i++ {
		sl := p.slots[(baseIdx+i)%len(p.slots)]
		if !sl.draining.Load() {
			chosenSlots = append(chosenSlots, sl)
		}
	}
	if len(chosenSlots) < 2 {
		chosenSlots = chosenSlots[:0]
		for i := 0; i < stripeN; i++ {
			chosenSlots = append(chosenSlots, p.slots[(baseIdx+i)%len(p.slots)])
		}
	}
	useN := len(chosenSlots)
	flowID := randomFlowID()
	pipes := make([]net.Conn, useN)
	loadFns := make([]func() int, useN)
	metricFns := make([]func() PipeMetrics, useN)
	errs := make([]error, useN)

	var wg sync.WaitGroup
	for i := 0; i < useN; i++ {
		wg.Add(1)
		go func(pipeIdx int) {
			defer wg.Done()
			slot := chosenSlots[pipeIdx]
			st, loadFn, metricFn, err := p.openSlotStream(ctx, slot)
			if err != nil {
				errs[pipeIdx] = err
				return
			}
			if err := writeStripePipeHeader(st, flowID, uint8(useN), uint8(pipeIdx)); err != nil {
				_ = st.Close()
				errs[pipeIdx] = err
				return
			}
			pipes[pipeIdx] = st
			loadFns[pipeIdx] = loadFn
			metricFns[pipeIdx] = metricFn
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
	sc := NewStripedConnWithMetrics(pipes, loadFns, metricFns)
	if p.stripeReinject.Load() {
		sc.SetReinjectPolicy(p.makeReinjectPolicy(p.slots[baseIdx]))
		sc.SetInteractiveDupPolicy(p.makeInteractiveDupPolicy(p.slots[baseIdx]))
		sc.SetReinject(true)
	}
	p.kickWarm()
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
	if p.expressSlot != nil {
		p.expressSlot.mu.Lock()
		if p.expressSlot.paced != nil {
			p.expressSlot.paced.SetLogf(fn)
		}
		p.expressSlot.mu.Unlock()
	}
}

// SetFECMemoryStore overrides the per-node FEC memory store used by this ClientPool.
func (p *ClientPool) SetFECMemoryStore(store *FECMemoryStore) {
	p.fecMemoryMu.Lock()
	p.fecMemory = store
	p.fecMemoryMu.Unlock()
}

func (p *ClientPool) getFECMemoryStore() *FECMemoryStore {
	p.fecMemoryMu.RLock()
	st := p.fecMemory
	p.fecMemoryMu.RUnlock()
	return st
}

func (p *ClientPool) fecMemoryKey(remoteAddr net.Addr) string {
	if addr := p.currentServerAddr(); addr != "" {
		return addr
	}
	if remoteAddr != nil {
		return remoteAddr.String()
	}
	return ""
}

// FlushFECMemory records the current observed uplink/downlink FEC percentages into
// the client's persistent memory store and atomically saves it to disk.
func (p *ClientPool) FlushFECMemory() error {
	store := p.getFECMemoryStore()
	if store == nil {
		return nil
	}
	now := time.Now()
	flushFrom := func(slot *poolSlot) bool {
		if slot == nil {
			return false
		}
		slot.mu.Lock()
		paced := slot.paced
		var remoteAddr net.Addr
		if slot.fakeConn != nil {
			remoteAddr = slot.fakeConn.RemoteAddr()
		}
		slot.mu.Unlock()
		if paced == nil || remoteAddr == nil {
			return false
		}
		upPct, downPct, hasUp, hasDown := paced.HostFECMemorySample(remoteAddr)
		key := p.fecMemoryKey(remoteAddr)
		if hasUp || hasDown {
			store.Update(key, downPct, upPct, hasDown, hasUp, now)
		}
		if lossPct, hasLoss := paced.HostObservedLossPct(remoteAddr); hasLoss {
			store.UpdateLoss(key, lossPct, now)
		}
		if bwMbps, minRTTMs, hasResume := paced.HostObservedPathResume(remoteAddr); hasResume {
			store.UpdatePathResume(key, bwMbps, minRTTMs, now)
		}
		return hasUp || hasDown
	}
	flushed := false
	for _, slot := range p.slots {
		if flushFrom(slot) {
			flushed = true
			break
		}
	}
	if !flushed && p.expressSlot != nil {
		flushFrom(p.expressSlot)
	}
	return store.Save()
}

func (p *ClientPool) fecMemoryLoop() {
	defer p.warmerWG.Done()
	ticker := time.NewTicker(3 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-p.doneCh:
			return
		case <-ticker.C:
			_ = p.FlushFECMemory()
		}
	}
}

func (p *ClientPool) Close() error {
	_ = p.FlushFECMemory()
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
	if p.expressSlot != nil {
		p.expressSlot.mu.Lock()
		p.expressSlot.closeLocked()
		p.expressSlot.mu.Unlock()
	}
	p.warmerWG.Wait()
	for {
		select {
		case entry := <-p.warmCh:
			entry.closeAll()
		default:
			return nil
		}
	}
}
