package tunnel

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	kcp "github.com/xtaci/kcp-go/v5"
	"github.com/xtaci/smux"

	"kot/internal/config"
	"kot/internal/faketcp"
	"kot/pkg/transport"
)

// ErrPoolClosed is returned when operations are attempted on a closed ClientPool.
var ErrPoolClosed = errors.New("tunnel client pool closed")

// DialFakeTCPFunc dials a Fake-TCP connection to the configured server endpoint.
type DialFakeTCPFunc func(ctx context.Context) (*faketcp.ClientConn, error)

// DialFakeTCPPortFunc dials a Fake-TCP connection to a specific server port
// when multi-port hunting via server_ports is configured.
type DialFakeTCPPortFunc func(ctx context.Context, port uint16) (*faketcp.ClientConn, error)

type poolSlot struct {
	mu            sync.Mutex
	slotIdx       int
	port          uint16
	hasSession    atomic.Bool
	draining      atomic.Bool
	hopping           atomic.Bool
	drainSince        time.Time
	drainBackoffUntil time.Time
	outlierSince      time.Time
	fakeConn      *faketcp.ClientConn // non-nil only when active transport is Fake-TCP (compat for tests)
	pktSess       transport.PacketSession
	streamSess    transport.StreamSession
	streamMetrics *StreamMetricsTracker
	caps          transport.Capabilities
	transportTier atomic.Int32
	paced         *PacedPacketConn
	kcpSess       *kcp.UDPSession
	smuxSess      *smux.Session
	dialedAt      time.Time
	rotateAfter   time.Duration
	hopAt         time.Time
	hopByteLimit  uint64
	hopBytes      atomic.Uint64
	lastStreamAt  atomic.Int64
	attainedBytes atomic.Uint64
	lastServiceNs atomic.Int64
	ctrlStreams   atomic.Int32
	warmStreams   atomic.Int32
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
	jitterSec := binary.BigEndian.Uint32(b[:]) % 300
	return minAge + time.Duration(jitterSec)*time.Second
}

var (
	slotStallNoRx       = 3 * time.Second
	slotDeadNoRx        = 12 * time.Second
	slotSuspectNoRx     = 10 * time.Second
	slotSilentStallNoRx = 18 * time.Second
	slotSilentDeadNoRx  = 28 * time.Second
	slotOutlierHold     = 12 * time.Second
	slotOutlierMinAge   = 15 * time.Second
	slotOutlierCooldown = 30 * time.Second
	slotDrainAbortAfter = 60 * time.Second
	slotDrainBackoff    = 5 * time.Minute
	slotIdleShrinkAfter = 45 * time.Second
	poolIdleSleepAfter  = 3 * time.Minute
)

func effectiveSilentSuspectNoRx() time.Duration {
	if slotSuspectNoRx <= 0 {
		return 0
	}
	if slotSilentStallNoRx > 0 && slotSilentStallNoRx < slotSuspectNoRx {
		return slotSilentStallNoRx
	}
	return slotSuspectNoRx
}

func (s *poolSlot) transportDoneLocked() <-chan struct{} {
	if s.pktSess != nil {
		return s.pktSess.Done()
	}
	if s.streamSess != nil {
		return s.streamSess.Done()
	}
	return nil
}

func (s *poolSlot) transportRemoteAddrLocked() net.Addr {
	if s.pktSess != nil {
		return s.pktSess.RemoteAddr()
	}
	if s.streamSess != nil {
		return s.streamSess.RemoteAddr()
	}
	return nil
}

func (s *poolSlot) transportLastRxLocked() int64 {
	if s.pktSess != nil {
		return s.pktSess.LastAuthRxUnixNano()
	}
	if s.streamSess != nil {
		return s.streamSess.LastAuthRxUnixNano()
	}
	return 0
}

func (s *poolSlot) transportIsTLSLocked() bool {
	return s.pktSess != nil && s.pktSess.IsTLSMode()
}

func (s *poolSlot) isHealthyLocked() bool {
	if (s.pktSess == nil && s.streamSess == nil) || s.smuxSess == nil {
		return false
	}
	if done := s.transportDoneLocked(); done != nil {
		select {
		case <-done:
			return false
		default:
		}
	}
	return !s.smuxSess.IsClosed()
}

func (s *poolSlot) isStalledLocked(nowNs int64) bool {
	if s.pktSess == nil || s.kcpSess == nil {
		return false
	}
	lastRx := s.pktSess.LastAuthRxUnixNano()
	if lastRx <= 0 {
		return false
	}
	noRx := nowNs - lastRx
	if noRx < int64(slotStallNoRx/2) {
		return false
	}
	tm := s.kcpSess.GetTelemetry()
	if tm.DeadLink || (tm.InFlight > 0 && tm.MaxXmit >= 4) {
		return true
	}
	if noRx < int64(slotStallNoRx) {
		return false
	}
	if s.pktSess.IsTLSMode() && slotSilentStallNoRx > 0 && noRx >= int64(slotSilentStallNoRx) {
		return true
	}
	return false
}

func (s *poolSlot) isDeadLocked(nowNs int64) (dead bool, noRx time.Duration, tm kcp.SessionTelemetry) {
	if !s.isHealthyLocked() || s.pktSess == nil || s.kcpSess == nil {
		return false, 0, tm
	}
	lastRx := s.pktSess.LastAuthRxUnixNano()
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

func (s *poolSlot) detachDrainingLocked(now time.Time) (drainingSlotSession, bool) {
	if !s.draining.Load() || !s.isHealthyLocked() || s.userStreamCountLocked() <= 0 {
		return drainingSlotSession{}, false
	}
	ds := drainingSlotSession{
		pktSess:    s.pktSess,
		streamSess: s.streamSess,
		paced:      s.paced,
		kcpSess:    s.kcpSess,
		smuxSess:   s.smuxSess,
		since:      s.drainSince,
	}
	if ds.since.IsZero() {
		ds.since = now
	}
	s.hasSession.Store(false)
	s.draining.Store(false)
	s.drainSince = time.Time{}
	s.drainBackoffUntil = time.Time{}
	s.outlierSince = time.Time{}
	s.port = 0
	s.smuxSess = nil
	s.kcpSess = nil
	s.paced = nil
	s.pktSess = nil
	s.streamSess = nil
	s.streamMetrics = nil
	s.fakeConn = nil
	s.caps = transport.Capabilities{}
	s.transportTier.Store(0)
	s.hopAt = time.Time{}
	s.hopBytes.Store(0)
	return ds, true
}

func (s *poolSlot) tier() int {
	return int(s.transportTier.Load())
}

func (s *poolSlot) closeLocked() {
	s.hasSession.Store(false)
	s.draining.Store(false)
	s.drainSince = time.Time{}
	s.drainBackoffUntil = time.Time{}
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
	if s.paced != nil {
		s.paced.stopGC()
		s.paced = nil
	}
	if s.pktSess != nil {
		_ = s.pktSess.Close()
		s.pktSess = nil
	}
	if s.streamSess != nil {
		_ = s.streamSess.Close()
		s.streamSess = nil
	}
	s.streamMetrics = nil
	s.fakeConn = nil
	s.caps = transport.Capabilities{}
	s.transportTier.Store(0)
	s.hopAt = time.Time{}
	s.hopBytes.Store(0)
	s.warmStreams.Store(0)
}

func (s *poolSlot) userStreamCountLocked() int {
	return max(s.smuxSess.NumStreams()-int(s.ctrlStreams.Load())-int(s.warmStreams.Load()), 0)
}

func (s *poolSlot) pipeCallbacksLocked() (func() int, func() PipeMetrics) {
	if s.paced != nil && s.pktSess != nil {
		return s.paced.PipeCallbacks(s.pktSess.RemoteAddr())
	}
	if s.streamMetrics != nil && s.streamSess != nil {
		return s.streamMetrics.PipeCallbacks(s.streamSess, s.smuxSess)
	}
	return nil, nil
}

func (s *poolSlot) streamSession() transport.StreamSession {
	s.mu.Lock()
	ss := s.streamSess
	s.mu.Unlock()
	return ss
}

func (s *poolSlot) inspect() (healthy, busy bool, score int) {
	h, b, sc, _ := s.inspectWithStreams(false)
	return h, b, sc
}

func (s *poolSlot) inspectForBulk(splitBulk bool) (healthy, busy bool, score int) {
	h, b, sc, _ := s.inspectWithStreams(splitBulk)
	return h, b, sc
}

func (s *poolSlot) isSilentSuspectLocked(nowNs int64) bool {
	thresh := effectiveSilentSuspectNoRx()
	if s.pktSess == nil || !s.pktSess.IsTLSMode() || thresh <= 0 {
		return false
	}
	lastRx := s.pktSess.LastAuthRxUnixNano()
	return lastRx > 0 && nowNs-lastRx >= int64(thresh)
}

func (s *poolSlot) isSilentSuspect() bool {
	if !s.hasSession.Load() {
		return false
	}
	s.mu.Lock()
	suspect := s.isHealthyLocked() && s.isSilentSuspectLocked(time.Now().UnixNano())
	ps := s.pktSess
	s.mu.Unlock()
	if suspect && ps != nil {
		ps.ProbeKeepalive()
	}
	return suspect
}

func (s *poolSlot) inspectWithStreams(splitBulk bool) (healthy, busy bool, score, numStreams int) {
	h, b, _, sc, ns := s.inspectWithState(splitBulk)
	return h, b, sc, ns
}

func (s *poolSlot) inspectWithState(splitBulk bool) (healthy, busy, suspect bool, score, numStreams int) {
	if !s.hasSession.Load() || s.draining.Load() {
		return false, false, false, 0, 0
	}
	s.mu.Lock()
	nowNs := time.Now().UnixNano()
	if !s.isHealthyLocked() || s.isStalledLocked(nowNs) {
		s.mu.Unlock()
		return false, false, false, 0, 0
	}
	suspect = s.isSilentSuspectLocked(nowNs)
	ps := s.pktSess
	numStreams = s.userStreamCountLocked()
	if s.paced != nil && ps != nil && ps.RemoteAddr() != nil {
		addr := ps.RemoteAddr().String()
		if splitBulk {
			busy = s.paced.IsPeerStripeBulk(addr, numStreams > 0)
		} else {
			busy = s.paced.IsPeerBulk(addr)
		}
		score = s.paced.PeerBusyScore(addr)
	} else if s.streamMetrics != nil && s.streamSess != nil {
		if splitBulk {
			busy = s.streamMetrics.IsPeerStripeBulk(s.streamSess, numStreams > 0)
		} else {
			busy = s.streamMetrics.IsPeerBulk(s.streamSess)
		}
		score = s.streamMetrics.PeerBusyScore(s.streamSess)
	}
	score += numStreams*4 + int(s.decayedAttained(nowNs)>>18)
	s.mu.Unlock()
	if suspect && ps != nil {
		ps.ProbeKeepalive()
	}
	return true, busy, suspect, score, numStreams
}

func (s *poolSlot) tryOpenFreshExistingStream() (net.Conn, func() int, func() PipeMetrics, *smux.Session, transport.PacketSession, bool) {
	if s.draining.Load() {
		return nil, nil, nil, nil, nil, false
	}
	s.mu.Lock()
	nowNs := time.Now().UnixNano()
	if !s.isHealthyLocked() || s.isStalledLocked(nowNs) {
		s.mu.Unlock()
		return nil, nil, nil, nil, nil, false
	}
	if s.isSilentSuspectLocked(nowNs) {
		ps := s.pktSess
		s.mu.Unlock()
		if ps != nil {
			ps.ProbeKeepalive()
		}
		return nil, nil, nil, nil, nil, false
	}
	st, err := s.smuxSess.OpenStream()
	if err != nil {
		s.mu.Unlock()
		return nil, nil, nil, nil, nil, false
	}
	s.noteStreamOpen(nowNs)
	loadFn, metricFn := s.pipeCallbacksLocked()
	ss, ps := s.smuxSess, s.pktSess
	s.mu.Unlock()
	return st, loadFn, metricFn, ss, ps, true
}

func (s *poolSlot) tryOpenExistingStream() (net.Conn, func() int, func() PipeMetrics, *smux.Session, transport.PacketSession, bool) {
	if s.draining.Load() {
		return nil, nil, nil, nil, nil, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	nowNs := time.Now().UnixNano()
	if !s.isHealthyLocked() || s.isStalledLocked(nowNs) {
		return nil, nil, nil, nil, nil, false
	}
	st, err := s.smuxSess.OpenStream()
	if err != nil {
		return nil, nil, nil, nil, nil, false
	}
	s.noteStreamOpen(nowNs)
	loadFn, metricFn := s.pipeCallbacksLocked()
	return st, loadFn, metricFn, s.smuxSess, s.pktSess, true
}

type poolTarget struct {
	serverAddr string
	dialFn     DialFakeTCPFunc
	dialPortFn DialFakeTCPPortFunc
	dialer     transport.Dialer
	ports      *portTracker
}

// ClientPool manages a pool of Fake-TCP + KCP + smux sessions to a server endpoint,
// supporting dynamic auto-stripe bonding, ECMP outlier rotation, multi-port hunting,
// and pre-warmed streams.
type ClientPool struct {
	target               atomic.Pointer[poolTarget]
	cfgMu                sync.RWMutex
	cfg                  *config.Config
	clientID             uint64
	onReconnect          func()
	fecLogf              atomic.Pointer[func(string, ...any)]
	fecMemoryMu          sync.RWMutex
	fecMemory            *FECMemoryStore
	fecNegotiated        atomic.Bool
	maxBWNegotiated      atomic.Bool
	caps2Settled         atomic.Bool
	nativeDgramCap       atomic.Bool
	dgramFECCap          atomic.Bool
	dropWindowCap        atomic.Bool
	v2Logged             atomic.Bool
	dgramMux             *clientDatagramMux
	hostPacers           *HostPacerTable
	streamMetrics        *StreamMetricsTracker
	drainingMu           sync.Mutex
	drainingList         []drainingSlotSession
	stripeReinject       atomic.Bool
	elasticStripeCap     atomic.Bool
	curAutoStripe        atomic.Int32
	autoStripeMu         sync.Mutex
	lastStripeChange     time.Time
	lastStripeBulkAt     time.Time
	bwStripePrevPipes    int
	bwStripePrevRateMbps float64
	bwStripeSteppedAt    time.Time
	bwStripeCeiling      int
	bwStripeCeilingUntil time.Time
	warmStreamCap        atomic.Bool
	warmCh               chan warmStreamEntry
	warmKick             chan struct{}
	slotDialTarget       atomic.Int32
	slotDialKick         chan struct{}
	stripeCheckKick      chan struct{}
	expressSlot          *poolSlot
	expressDialWant      atomic.Bool
	slotRotateMinAge     atomic.Int64
	slotIdleRotate       atomic.Int64
	lastUserActivityNs   atomic.Int64
	idleShrinkAfter      atomic.Int64
	idleSleepAfter       atomic.Int64
	lastOutlierRotate    time.Time
	warmerWG             sync.WaitGroup
	slots                []*poolSlot
	rr                   atomic.Uint64

	closeMu sync.Mutex
	closed  bool
	doneCh  chan struct{}
}

const autoStripeMax = stripeMaxPipes

// NewClientPoolWithTransport creates a ClientPool backed by any transport.Dialer
// (Fake-TCP, UDP/H3-Masquerade, XHTTP, or Happy Eyeballs v3).
func NewClientPoolWithTransport(dialer transport.Dialer, cfg *config.Config, onReconnect func()) (*ClientPool, error) {
	if dialer == nil || cfg == nil {
		return nil, errors.New("dialer and cfg are required")
	}
	p, err := newClientPoolCore(cfg, onReconnect)
	if err != nil {
		return nil, err
	}
	p.target.Store(&poolTarget{
		serverAddr: cfg.ServerAddr,
		dialer:     dialer,
	})
	return p, nil
}

// NewClientPool creates a ClientPool and starts its background slot dialer, stream warmer,
// and optional FEC memory persistence loops.
func NewClientPool(dialFn DialFakeTCPFunc, cfg *config.Config, onReconnect func()) (*ClientPool, error) {
	if dialFn == nil || cfg == nil {
		return nil, errors.New("dialFn and cfg are required")
	}
	p, err := newClientPoolCore(cfg, onReconnect)
	if err != nil {
		return nil, err
	}
	p.target.Store(&poolTarget{
		serverAddr: cfg.ServerAddr,
		dialFn:     dialFn,
	})
	return p, nil
}

func newClientPoolCore(cfg *config.Config, onReconnect func()) (*ClientPool, error) {
	n := max(cfg.ConnNum, int(cfg.StripeConns))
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
	cid := randomFlowID()
	if cid == 0 {
		cid = 1
	}
	p := &ClientPool{
		cfg:             cfg,
		clientID:        cid,
		onReconnect:     onReconnect,
		fecMemory:       fecMem,
		dgramMux:        newClientDatagramMux(),
		hostPacers:      NewHostPacerTable(),
		streamMetrics:   NewStreamMetricsTracker(),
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
		p.streamMetrics.SetOnStripeHint(p.kickStripeCheck)
	}
	p.slotRotateMinAge.Store(int64(15 * time.Minute))
	p.slotIdleRotate.Store(int64(30 * time.Second))
	p.idleShrinkAfter.Store(int64(slotIdleShrinkAfter))
	p.idleSleepAfter.Store(int64(poolIdleSleepAfter))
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

// SetPortRanges configures O(1) server port intervals for port hunting and smooth port hopping.
func (p *ClientPool) SetPortRanges(ranges []config.PortRange, primary uint16) {
	if len(ranges) == 0 {
		return
	}
	cur := p.target.Load()
	if cur == nil {
		return
	}
	p.target.Store(&poolTarget{
		serverAddr: cur.serverAddr,
		dialFn:     cur.dialFn,
		dialPortFn: cur.dialPortFn,
		dialer:     cur.dialer,
		ports:      newPortTrackerRanges(ranges, primary),
	})
}

// UpdateTransportTarget atomically updates the pool's transport.Dialer and optional port ranges.
func (p *ClientPool) UpdateTransportTarget(serverAddr string, ranges []config.PortRange, primary uint16, dialer transport.Dialer, graceful bool) error {
	if dialer == nil {
		return errors.New("dialer is required")
	}
	if p.isClosed() {
		return ErrPoolClosed
	}
	_ = p.FlushFECMemory()
	var pt *portTracker
	if len(ranges) > 0 && config.TotalPortsInRanges(ranges) > 1 {
		pt = newPortTrackerRanges(ranges, primary)
	}
	p.target.Store(&poolTarget{
		serverAddr: serverAddr,
		dialer:     dialer,
		ports:      pt,
	})
	p.resetPoolStateForTarget(graceful)
	return nil
}

// UpdateTransportDialerKeepActive atomically replaces the pool's transport.Dialer
// and optional port ranges for future dials without closing or draining healthy slots.
func (p *ClientPool) UpdateTransportDialerKeepActive(serverAddr string, ranges []config.PortRange, primary uint16, dialer transport.Dialer) error {
	if dialer == nil {
		return errors.New("dialer is required")
	}
	if p.isClosed() {
		return ErrPoolClosed
	}
	var pt *portTracker
	if len(ranges) > 0 && config.TotalPortsInRanges(ranges) > 1 {
		pt = newPortTrackerRanges(ranges, primary)
	}
	p.target.Store(&poolTarget{
		serverAddr: serverAddr,
		dialer:     dialer,
		ports:      pt,
	})
	return nil
}

// SetIdleTimeouts configures excess-stripe contraction (shrinkAfter) and full
// endpoint hibernation (sleepAfter) durations when zero user streams or datagrams
// are active. Values <= 0 disable the corresponding idle reclamation stage.
func (p *ClientPool) SetIdleTimeouts(shrinkAfter, sleepAfter time.Duration) {
	p.idleShrinkAfter.Store(int64(shrinkAfter))
	p.idleSleepAfter.Store(int64(sleepAfter))
}

func (p *ClientPool) touchUserActivity() {
	p.lastUserActivityNs.Store(time.Now().UnixNano())
}

func (p *ClientPool) hasAnyOpenSlot() bool {
	for _, sl := range p.slots {
		if sl != nil && sl.hasSession.Load() {
			return true
		}
	}
	return p.expressSlot != nil && p.expressSlot.hasSession.Load()
}

func (p *ClientPool) hasActiveUserWork() bool {
	if p.dgramMux != nil && p.dgramMux.activeCount() > 0 {
		return true
	}
	for _, sl := range p.slots {
		if sl == nil || !sl.hasSession.Load() {
			continue
		}
		sl.mu.Lock()
		active := sl.isHealthyLocked() && sl.userStreamCountLocked() > 0
		sl.mu.Unlock()
		if active {
			return true
		}
	}
	if p.expressSlot != nil && p.expressSlot.hasSession.Load() {
		p.expressSlot.mu.Lock()
		active := p.expressSlot.isHealthyLocked() && p.expressSlot.userStreamCountLocked() > 0
		p.expressSlot.mu.Unlock()
		if active {
			return true
		}
	}
	return false
}

func (p *ClientPool) isRecentlyUsed(nowNs int64, window time.Duration) bool {
	if p.hasActiveUserWork() {
		p.lastUserActivityNs.Store(nowNs)
		return true
	}
	if window <= 0 {
		return true
	}
	lastAct := p.lastUserActivityNs.Load()
	return lastAct > 0 && nowNs-lastAct < int64(window)
}

func (p *ClientPool) closeIdleSlotIfUnused(slot *poolSlot) bool {
	if slot == nil || !slot.hasSession.Load() {
		return false
	}
	p.drainWarmEntriesForSlot(slot)
	slot.mu.Lock()
	if !slot.hasSession.Load() {
		slot.mu.Unlock()
		return false
	}
	if slot.isHealthyLocked() && slot.userStreamCountLocked() > 0 {
		slot.mu.Unlock()
		return false
	}
	slot.closeLocked()
	slot.mu.Unlock()
	return true
}

func (p *ClientPool) reapIdleSlotsAndHibernate(now time.Time) {
	if p.isClosed() {
		return
	}
	p.pruneExpiredWarmEntries()
	nowNs := now.UnixNano()
	shrinkAfter := time.Duration(p.idleShrinkAfter.Load())
	if p.hasActiveUserWork() {
		p.lastUserActivityNs.Store(nowNs)
		// Even while slot 0 carries a long-lived stream (e.g. SSH/WebSocket),
		// independently close idle excess stripe slots (1..N and expressSlot)
		// that have had zero user streams for >= shrinkAfter.
		if shrinkAfter > 0 {
			closedCount := 0
			for i := 1; i < len(p.slots); i++ {
				sl := p.slots[i]
				if sl == nil || !sl.hasSession.Load() {
					continue
				}
				if ls := sl.lastStreamAt.Load(); ls > 0 && nowNs-ls >= int64(shrinkAfter) {
					if p.closeIdleSlotIfUnused(sl) {
						closedCount++
					}
				}
			}
			if p.expressSlot != nil && p.expressSlot.hasSession.Load() {
				if ls := p.expressSlot.lastStreamAt.Load(); ls > 0 && nowNs-ls >= int64(shrinkAfter) {
					if p.closeIdleSlotIfUnused(p.expressSlot) {
						closedCount++
					}
				}
			}
			if closedCount > 0 {
				p.expressDialWant.Store(false)
			}
		}
		return
	}
	if !p.hasAnyOpenSlot() {
		return
	}
	lastAct := p.lastUserActivityNs.Load()
	if lastAct <= 0 {
		// Seed activity from the most recent slot dial/stream timestamp so slots
		// opened outside OpenStream (e.g. ensureSlotDialed) still respect idle timers.
		var latest int64
		for _, sl := range p.slots {
			if sl == nil || !sl.hasSession.Load() {
				continue
			}
			if ls := sl.lastStreamAt.Load(); ls > latest {
				latest = ls
			}
		}
		if latest <= 0 {
			latest = nowNs
		}
		p.lastUserActivityNs.CompareAndSwap(0, latest)
		lastAct = latest
	}
	idleFor := time.Duration(nowNs - lastAct)

	// Stage 2: Full endpoint hibernation — release all connections, sockets, and
	// KCP/smux/UDP buffers for unused endpoints; wake transparently on next request.
	sleepAfter := time.Duration(p.idleSleepAfter.Load())
	if sleepAfter > 0 && idleFor >= sleepAfter {
		p.drainAllWarmEntries()
		closedCount := 0
		for _, sl := range p.slots {
			if p.closeIdleSlotIfUnused(sl) {
				closedCount++
			}
		}
		if p.closeIdleSlotIfUnused(p.expressSlot) {
			closedCount++
		}
		if closedCount > 0 && !p.hasAnyOpenSlot() {
			p.slotDialTarget.Store(0)
			p.expressDialWant.Store(false)
			p.autoStripeMu.Lock()
			p.curAutoStripe.Store(1)
			p.bwStripePrevPipes = 0
			p.bwStripePrevRateMbps = 0
			p.autoStripeMu.Unlock()
			p.reapDrainingSessions(now)
			if p.fecMemory != nil {
				go func() { _ = p.FlushFECMemory() }()
			}
			p.logf("[pool] node=%s hibernating after %s idle (closed %d slots, 0 active connections)",
				p.currentServerAddr(), idleFor.Truncate(time.Second), closedCount)
		}
		return
	}

	// Stage 1: Excess stripe contraction — keep slot 0 warm for 0ms interactive
	// latency, but release unused overflow/stripe slots (1..N and expressSlot).
	if shrinkAfter > 0 && idleFor >= shrinkAfter {
		closedCount := 0
		for i := 1; i < len(p.slots); i++ {
			if p.closeIdleSlotIfUnused(p.slots[i]) {
				closedCount++
			}
		}
		if p.closeIdleSlotIfUnused(p.expressSlot) {
			closedCount++
		}
		if closedCount > 0 {
			if int(p.slotDialTarget.Load()) > 1 {
				p.slotDialTarget.Store(1)
			}
			p.expressDialWant.Store(false)
			if p.currentCfg().AutoStripeEnabled() {
				p.autoStripeMu.Lock()
				if p.curAutoStripe.Load() > 1 {
					p.curAutoStripe.Store(1)
				}
				p.bwStripePrevPipes = 0
				p.bwStripePrevRateMbps = 0
				p.autoStripeMu.Unlock()
			}
		}
	}
}

// RebindTransportLocalNetwork switches a transport.Dialer-backed pool after a local
// network roaming event or sleep/wake transition. Active pools immediately kick a
// fresh slot dial; unused/hibernated pools update lazily without opening sockets.
func (p *ClientPool) RebindTransportLocalNetwork(serverAddr string, ranges []config.PortRange, primary uint16, dialer transport.Dialer, hardReset bool) error {
	hadLive := p.hasAnyOpenSlot()
	graceful := !hardReset && len(p.slots) > 1
	if err := p.UpdateTransportTarget(serverAddr, ranges, primary, dialer, graceful); err != nil {
		return err
	}
	if !hadLive {
		return nil
	}
	want := max(p.activeStripeConns(), 1)
	if !graceful {
		want = 1
	}
	p.kickDialSlots(want)
	return nil
}

// SetMultiPortDialer attaches a multi-port dialer and candidate port list for ECMP port hunting.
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
		dialer:     cur.dialer,
		ports:      newPortTracker(ports),
	})
}

// UpdateTarget atomically replaces the dial target (e.g. after a DNS change).
func (p *ClientPool) UpdateTarget(serverAddr string, newDialFn DialFakeTCPFunc) error {
	return p.UpdateTargetPorts(serverAddr, nil, newDialFn, nil)
}

func (p *ClientPool) drainAllWarmEntries() {
	for {
		select {
		case entry := <-p.warmCh:
			entry.decWarmCounts()
			entry.closeAll()
		default:
			return
		}
	}
}

func (p *ClientPool) pruneExpiredWarmEntries() {
	n := len(p.warmCh)
	for i := 0; i < n; i++ {
		var entry warmStreamEntry
		select {
		case entry = <-p.warmCh:
		default:
			return
		}
		entry.decWarmCounts()
		if !entry.isValid(warmStreamMaxAge) {
			entry.closeAll()
			continue
		}
		entry.incWarmCounts()
		select {
		case p.warmCh <- entry:
		default:
			entry.decWarmCounts()
			entry.closeAll()
		}
	}
}

func (p *ClientPool) closeAllSlots() {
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
}

// UpdateTargetPorts atomically replaces both the dial target and optional multi-port dialer,
// immediately tearing down existing slots.
func (p *ClientPool) UpdateTargetPorts(serverAddr string, ports []uint16, newDialFn DialFakeTCPFunc, dialPortFn DialFakeTCPPortFunc) error {
	return p.updateTargetPortsMode(serverAddr, ports, newDialFn, dialPortFn, false)
}

// UpdateDialerKeepActive atomically replaces the dial target/port set for
// future dials without closing or draining existing healthy slots (used after
// an in-place gateway MAC patch during AP roaming).
func (p *ClientPool) UpdateDialerKeepActive(serverAddr string, ports []uint16, newDialFn DialFakeTCPFunc, dialPortFn DialFakeTCPPortFunc) error {
	if newDialFn == nil {
		return errors.New("newDialFn is required")
	}
	if p.isClosed() {
		return ErrPoolClosed
	}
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
	return nil
}

// RebindLocalNetwork switches the pool to a new local interface/IP mux after a
// local network roaming event or sleep/wake transition. Active pools immediately
// kick a fresh slot dial; unused/hibernated pools update lazily with 0 sockets.
func (p *ClientPool) RebindLocalNetwork(serverAddr string, ports []uint16, newDialFn DialFakeTCPFunc, dialPortFn DialFakeTCPPortFunc, hardReset bool) error {
	hadLive := p.hasAnyOpenSlot()
	graceful := !hardReset && len(p.slots) > 1
	if err := p.updateTargetPortsMode(serverAddr, ports, newDialFn, dialPortFn, graceful); err != nil {
		return err
	}
	if !hadLive {
		return nil
	}
	want := max(p.activeStripeConns(), 1)
	if !graceful {
		want = 1
	}
	p.kickDialSlots(want)
	return nil
}

// UpdateBandwidthLimits hot-updates bandwidth ceilings across this pool's live
// host pacers and notifies healthy server sessions via ctrlOpInitV2 without
// dropping active streams.
func (p *ClientPool) UpdateBandwidthLimits(kcpCfg config.KCPConfig) {
	if p.isClosed() {
		return
	}
	p.cfgMu.Lock()
	cp := *p.cfg
	cp.KCP.BandwidthMbps = kcpCfg.BandwidthMbps
	cp.KCP.MaxBandwidthMbps = kcpCfg.MaxBandwidthMbps
	cp.KCP.MaxDownBandwidthMbps = kcpCfg.MaxDownBandwidthMbps
	cp.KCP.MaxUpBandwidthMbps = kcpCfg.MaxUpBandwidthMbps
	p.cfg = &cp
	p.cfgMu.Unlock()

	seenPacer := make(map[*PacedPacketConn]struct{})
	for _, slot := range p.slots {
		if slot == nil {
			continue
		}
		slot.mu.Lock()
		paced := slot.paced
		ss := slot.smuxSess
		healthy := slot.isHealthyLocked()
		slot.mu.Unlock()
		if paced != nil {
			if _, ok := seenPacer[paced]; !ok {
				seenPacer[paced] = struct{}{}
				paced.UpdateGlobalLimits(cp.KCP)
			}
		}
		if healthy && ss != nil {
			req := ctrlInitV2Request{
				ReqDownMbps:    cp.KCP.BandwidthMbps,
				ReqUpMbps:      cp.KCP.BandwidthMbps,
				ReqMaxDownMbps: cp.KCP.EffectiveMaxDownBandwidthMbps(),
				ReqMaxUpMbps:   cp.KCP.EffectiveMaxUpBandwidthMbps(),
				ClientID:       p.clientID,
			}
			go negotiateClientInitV2(ss, req, func(resp ctrlInitV2Response) {
				if paced == nil {
					return
				}
				slot.mu.Lock()
				ps := slot.pktSess
				slot.mu.Unlock()
				if ps == nil {
					return
				}
				ra := ps.RemoteAddr()
				if resp.EffUpMbps > 0 {
					paced.SetHostTargetMbps(ra, resp.EffUpMbps)
				}
				if resp.EffMaxUpMbps > 0 {
					paced.SetHostMaxTargetMbps(ra, resp.EffMaxUpMbps)
				}
				if resp.EffMaxDownMbps > 0 {
					paced.SetHostDownMaxTargetMbps(ra, resp.EffMaxDownMbps)
				}
			})
		}
	}
}

func (p *ClientPool) currentCfg() *config.Config {
	p.cfgMu.RLock()
	cfg := p.cfg
	p.cfgMu.RUnlock()
	return cfg
}

// UpdateTargetPortsGraceful switches to a new target/port set using make-before-break:
// idle slots close immediately while slots carrying active user streams are marked
// draining so in-flight transfers finish cleanly on the previous connection.
func (p *ClientPool) UpdateTargetPortsGraceful(serverAddr string, ports []uint16, newDialFn DialFakeTCPFunc, dialPortFn DialFakeTCPPortFunc) error {
	return p.updateTargetPortsMode(serverAddr, ports, newDialFn, dialPortFn, true)
}

func (p *ClientPool) logf(format string, args ...any) {
	if fnPtr := p.fecLogf.Load(); fnPtr != nil && *fnPtr != nil {
		(*fnPtr)(format, args...)
	}
}

func (p *ClientPool) currentServerAddr() string {
	if t := p.target.Load(); t != nil {
		return t.serverAddr
	}
	return p.currentCfg().ServerAddr
}

func (p *ClientPool) resetPoolStateForTarget(graceful bool) {
	p.fecNegotiated.Store(false)
	p.maxBWNegotiated.Store(false)
	p.caps2Settled.Store(false)
	p.nativeDgramCap.Store(false)
	p.dgramFECCap.Store(false)
	p.dropWindowCap.Store(false)
	p.elasticStripeCap.Store(false)

	p.autoStripeMu.Lock()
	p.curAutoStripe.Store(1)
	p.lastStripeChange = time.Time{}
	p.lastStripeBulkAt = time.Time{}
	p.autoStripeMu.Unlock()
	p.slotDialTarget.Store(0)
	p.expressDialWant.Store(false)

	p.drainAllWarmEntries()
	if !graceful {
		p.closeAllSlots()
		return
	}
	now := time.Now()
	drainFn := func(slot *poolSlot) {
		if slot == nil {
			return
		}
		slot.mu.Lock()
		if slot.isHealthyLocked() && slot.userStreamCountLocked() > 0 {
			slot.draining.Store(true)
			slot.drainSince = now
		} else {
			slot.closeLocked()
		}
		slot.mu.Unlock()
	}
	for _, slot := range p.slots {
		drainFn(slot)
	}
	drainFn(p.expressSlot)
}

func (p *ClientPool) updateTargetPortsMode(serverAddr string, ports []uint16, newDialFn DialFakeTCPFunc, dialPortFn DialFakeTCPPortFunc, graceful bool) error {
	if newDialFn == nil {
		return errors.New("newDialFn is required")
	}
	if p.isClosed() {
		return ErrPoolClosed
	}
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
	p.resetPoolStateForTarget(graceful)
	return nil
}

func (p *ClientPool) dialSlotLocked(ctx context.Context, slot *poolSlot, isReconnect bool) error {
	return p.dialSlotWithExcludeLocked(ctx, slot, isReconnect, 0)
}

func (p *ClientPool) dialTargetPort(ctx context.Context, target *poolTarget, port uint16) (*transport.DialResult, error) {
	return p.dialTargetPortMaxTier(ctx, target, port, 0)
}

func (p *ClientPool) dialTargetPortMaxTier(ctx context.Context, target *poolTarget, port uint16, maxTier int) (*transport.DialResult, error) {
	if target.dialer != nil {
		if maxTier > 0 {
			if td, ok := target.dialer.(transport.TierDialer); ok {
				return td.DialTier(ctx, port, maxTier)
			}
		}
		return target.dialer.Dial(ctx, port)
	}
	if target.dialPortFn != nil && port != 0 {
		fc, err := target.dialPortFn(ctx, port)
		if err != nil {
			return nil, err
		}
		return &transport.DialResult{Packet: fc, Caps: fc.Capabilities(), Port: port}, nil
	}
	fc, err := target.dialFn(ctx)
	if err != nil {
		return nil, err
	}
	return &transport.DialResult{Packet: fc, Caps: fc.Capabilities(), Port: port}, nil
}

func dialTargetAttempt(ctx context.Context, target *poolTarget, slotIdx int, excludePort uint16) (*transport.DialResult, uint16, uint16, error) {
	if target.ports != nil && (target.dialer != nil || target.dialPortFn != nil) {
		if target.dialer != nil {
			if mpd, ok := target.dialer.(transport.MultiPortDialer); ok {
				cands := target.ports.candidatePorts(slotIdx, excludePort, 6, time.Now())
				if len(cands) > 1 {
					res, err := mpd.DialPorts(ctx, cands, func(failedPort uint16) {
						target.ports.recordFail(failedPort, time.Now())
					})
					if err != nil {
						return nil, cands[0], cands[0], err
					}
					dialedPort := res.Port
					if dialedPort == 0 {
						dialedPort = cands[0]
					}
					target.ports.recordSuccess(dialedPort, time.Now())
					return res, dialedPort, excludePort, nil
				}
			}
		}
		dialedPort := target.ports.pickPort(slotIdx, excludePort, time.Now())
		if dialedPort != 0 {
			var (
				res *transport.DialResult
				err error
			)
			if target.dialer != nil {
				res, err = target.dialer.Dial(ctx, dialedPort)
			} else {
				var fc *faketcp.ClientConn
				fc, err = target.dialPortFn(ctx, dialedPort)
				if err == nil {
					res = &transport.DialResult{Packet: fc, Caps: fc.Capabilities(), Port: dialedPort}
				}
			}
			if err != nil {
				target.ports.recordFail(dialedPort, time.Now())
				return nil, dialedPort, dialedPort, err
			}
			target.ports.recordSuccess(dialedPort, time.Now())
			if res.Port != 0 {
				dialedPort = res.Port
			}
			return res, dialedPort, excludePort, nil
		}
	}
	if target.dialer != nil {
		res, err := target.dialer.Dial(ctx, 0)
		if err != nil {
			return nil, 0, excludePort, err
		}
		return res, res.Port, excludePort, nil
	}
	fakeConn, err := target.dialFn(ctx)
	if err != nil {
		return nil, 0, excludePort, err
	}
	return &transport.DialResult{Packet: fakeConn, Caps: fakeConn.Capabilities()}, 0, excludePort, nil
}

func (p *ClientPool) buildSlotSessionFromResult(res *transport.DialResult, dialRTT time.Duration) (*PacedPacketConn, *kcp.UDPSession, *smux.Session, error) {
	if res.Stream != nil && res.Caps.Reliable {
		if p.streamMetrics != nil {
			res.Stream = p.streamMetrics.Wrap(p.currentServerAddr(), res.Stream, dialRTT)
		}
		smuxSess, err := smux.Client(res.Stream, NewStreamSmuxConfig())
		if err != nil {
			return nil, nil, nil, err
		}
		return nil, nil, smuxSess, nil
	}
	pktSess := res.Packet
	kcpCfg := p.currentCfg().KCP
	pktConn := WrapBrutalPacketConnShared(pktSess, kcpCfg, p.hostPacers)
	paced, _ := pktConn.(*PacedPacketConn)
	kcpSess, err := kcp.NewConn2(pktSess.RemoteAddr(), nil, kcpCfg.DataShards, kcpCfg.ParityShards, pktConn)
	if err != nil {
		if paced != nil {
			paced.stopGC()
		}
		return nil, nil, nil, err
	}
	ApplyKCPConfig(kcpSess, kcpCfg)
	fecOn := kcpCfg.DataShards > 0 && kcpCfg.ParityShards > 0
	if safeMTU := pktSess.SafePayloadMTU(fecOn); safeMTU > 0 && (kcpCfg.MTU == 0 || safeMTU < kcpCfg.MTU) {
		kcpSess.SetMtu(safeMTU)
	}
	if paced != nil {
		if fnPtr := p.fecLogf.Load(); fnPtr != nil && *fnPtr != nil {
			paced.SetLogf(*fnPtr)
		}
		paced.RegisterKCPSession(pktSess.RemoteAddr(), kcpSess)
		paced.AttachSessionOOB(pktSess.RemoteAddr(), kcpSess)
	}
	if pktSess.Capabilities().SupportsDatagram {
		pktSess.SetDatagramHandler(func(addr net.Addr, frameKind byte, payload []byte) {
			p.dgramMux.handleIncoming(p, addr, frameKind, payload)
		})
	}
	smuxSess, err := smux.Client(kcpSess, NewSmuxConfig(pktSess.IsTLSMode()))
	if err != nil {
		if paced != nil {
			paced.UnregisterKCPSession(pktSess.RemoteAddr(), kcpSess)
			paced.stopGC()
		}
		_ = kcpSess.Close()
		return nil, nil, nil, err
	}
	return paced, kcpSess, smuxSess, nil
}

type slotInitParams struct {
	slot       *poolSlot
	pktSess    transport.PacketSession
	streamSess transport.StreamSession
	paced      *PacedPacketConn
	kcpSess    *kcp.UDPSession
	smuxSess   *smux.Session
	remoteAddr net.Addr
	cliMaxDown int
	cliMaxUp   int
	caps       byte
	caps2      uint16
}

func (p *ClientPool) applyInitV2Response(params slotInitParams, resp ctrlInitV2Response, doFEC, hasMem bool, memKey string) {
	if params.pktSess != nil && params.pktSess.IsTLSMode() && p.v2Logged.CompareAndSwap(false, true) {
		p.logf("[v2] node=%s transport=%s pq=%v cipher=%s",
			p.currentServerAddr(), params.pktSess.Capabilities().Name, params.pktSess.UsedPQ(), params.pktSess.NegotiatedCipher())
	}
	if resp.AgreedCaps2&cap2NativeDatagram != 0 {
		p.nativeDgramCap.Store(true)
	}
	if resp.AgreedCaps2&cap2DatagramFEC != 0 {
		p.dgramFECCap.Store(true)
	}
	if resp.AgreedCaps2&cap2DropWindow != 0 {
		p.dropWindowCap.Store(true)
		if params.paced != nil && params.remoteAddr != nil {
			params.paced.EnableDropWindow(params.remoteAddr, true)
		}
	}
	p.caps2Settled.Store(true)
	if params.paced != nil {
		if resp.EffUpMbps > 0 {
			params.paced.SetHostTargetMbps(params.remoteAddr, resp.EffUpMbps)
		}
		if resp.EffMaxUpMbps > 0 {
			params.paced.SetHostMaxTargetMbps(params.remoteAddr, resp.EffMaxUpMbps)
		}
		if resp.EffMaxDownMbps > 0 {
			params.paced.SetHostDownMaxTargetMbps(params.remoteAddr, resp.EffMaxDownMbps)
		}
	} else if p.streamMetrics != nil && (resp.EffMaxDownMbps > 0 || resp.EffMaxUpMbps > 0) {
		p.streamMetrics.SetHostMaxTargetMbps(p.currentServerAddr(), resp.EffMaxDownMbps, resp.EffMaxUpMbps)
	}
	if (resp.EffMaxDownMbps > 0 || resp.EffMaxUpMbps > 0) && p.maxBWNegotiated.CompareAndSwap(false, true) {
		p.logf("[auto-tune] node=%s negotiated max_bandwidth_mbps (down=%d up=%d)",
			p.currentServerAddr(), resp.EffMaxDownMbps, resp.EffMaxUpMbps)
	}
	if resp.AgreedCaps&capStripeReinject != 0 {
		p.stripeReinject.Store(true)
	}
	if resp.AgreedCaps&capElasticStripe != 0 {
		p.elasticStripeCap.Store(true)
	}
	streamFEC := resp.AgreedCaps&capStreamFEC != 0
	if params.paced != nil {
		params.paced.EnableSessionFECCaps(params.remoteAddr, params.kcpSess,
			resp.AgreedCaps&capDynamicFEC != 0 || (doFEC && resp.DynamicFEC),
			resp.AgreedCaps&capExtFEC != 0,
			resp.AgreedCaps&capTailFEC != 0,
		)
		if streamFEC {
			params.paced.EnableSessionStreamFEC(params.remoteAddr, params.kcpSess, true)
		}
	}
	if params.kcpSess != nil && resp.AgreedCaps&capHARQ != 0 {
		params.kcpSess.SetHARQEnabled(true)
	}
	if doFEC && params.paced != nil {
		appliedUp := params.paced.SetHostInitialFECPct(params.remoteAddr, resp.EffFECUp, hasMem)
		mode := "cold-start"
		if hasMem {
			mode = "memory"
		}
		p.logf("[auto-fec] node=%s negotiated (%s, dynamic=%v, stream_fec=%v, max=%d%%, init down=%d%% up=%d%%)",
			memKey, mode, resp.DynamicFEC, streamFEC, resp.MaxFECPct, resp.EffFECDown, appliedUp)
	}
	if resp.AgreedCaps&capWarmStream != 0 {
		p.warmStreamCap.Store(true)
		time.AfterFunc(80*time.Millisecond, p.kickWarm)
	}
}

func (p *ClientPool) buildSlotInitRequest(params slotInitParams) (req ctrlInitV2Request, doFEC, hasMem bool, memKey string) {
	cfg := p.currentCfg()
	req = ctrlInitV2Request{
		ReqDownMbps:    cfg.KCP.BandwidthMbps,
		ReqUpMbps:      cfg.KCP.BandwidthMbps,
		ReqMaxDownMbps: params.cliMaxDown,
		ReqMaxUpMbps:   params.cliMaxUp,
		Caps:           params.caps,
		Caps2:          params.caps2,
		ClientID:       p.clientID,
	}
	if cfg.KCP.AutoFECEnabled() && params.paced != nil && p.fecNegotiated.CompareAndSwap(false, true) {
		doFEC = true
		memKey = p.fecMemoryKey(params.remoteAddr)
		memStore := p.getFECMemoryStore()
		now := time.Now()
		if lossRatio, hasLoss := memStore.ResolveInitialLoss(memKey, now); hasLoss {
			params.paced.SeedHostRXLoss(params.remoteAddr, lossRatio)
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
	return req, doFEC, hasMem, memKey
}

func (p *ClientPool) runSlotInitNegotiation(params slotInitParams, ctrlStream net.Conn, reqCaps byte, reqCaps2 uint16, doFEC, hasMem bool, memKey string) {
	defer params.slot.ctrlStreams.Add(-1)
	awaitClientInitV2Resp(ctrlStream, reqCaps, reqCaps2, func(resp ctrlInitV2Response) {
		p.applyInitV2Response(params, resp, doFEC, hasMem, memKey)
	})
	p.caps2Settled.Store(true)
	if p.currentCfg().AutoStripeEnabled() {
		p.kickStripeCheck()
	}
}

func (p *ClientPool) watchSlotSessionClose(res *transport.DialResult, pc *PacedPacketConn, ks *kcp.UDPSession, ss *smux.Session) {
	var done <-chan struct{}
	var remoteAddr net.Addr
	if res.Packet != nil {
		done = res.Packet.Done()
		remoteAddr = res.Packet.RemoteAddr()
	} else if res.Stream != nil {
		done = res.Stream.Done()
		remoteAddr = res.Stream.RemoteAddr()
	}
	select {
	case <-done:
		_ = ss.Close()
		if ks != nil {
			_ = ks.Close()
		}
	case <-ss.CloseChan():
		if ks != nil {
			_ = ks.Close()
		}
		_ = res.Close()
	case <-p.doneCh:
	}
	if pc != nil && ks != nil && remoteAddr != nil {
		pc.UnregisterKCPSession(remoteAddr, ks)
	}
}

func (p *ClientPool) launchSlotInitAndWatch(slot *poolSlot, res *transport.DialResult, paced *PacedPacketConn, kcpSess *kcp.UDPSession, smuxSess *smux.Session) {
	cfg := p.currentCfg()
	caps := capWarmStream
	if cfg.StripeConns > 1 || cfg.AutoStripeEnabled() {
		caps |= capStripeReinject | capElasticStripe
	}
	if cfg.KCP.AutoFECEnabled() && res.Packet != nil {
		caps |= capDynamicFEC | capExtFEC | capTailFEC | capHARQ | capStreamFEC
	}
	var caps2 uint16 = cap2PortHop
	if res.Packet != nil && res.Caps.SupportsDatagram && cfg.Datagram.EnabledOrDefault() {
		caps2 |= cap2NativeDatagram
		if cfg.Datagram.FEC != "off" {
			caps2 |= cap2DatagramFEC
		}
	}
	if res.Packet != nil && cfg.DropWindow.EnabledOrDefault() {
		caps2 |= cap2DropWindow
	}
	var remoteAddr net.Addr
	if res.Packet != nil {
		remoteAddr = res.Packet.RemoteAddr()
	} else if res.Stream != nil {
		remoteAddr = res.Stream.RemoteAddr()
	}
	initParams := slotInitParams{
		slot:       slot,
		pktSess:    res.Packet,
		streamSess: res.Stream,
		paced:      paced,
		kcpSess:    kcpSess,
		smuxSess:   smuxSess,
		remoteAddr: remoteAddr,
		cliMaxDown: cfg.KCP.EffectiveMaxDownBandwidthMbps(),
		cliMaxUp:   cfg.KCP.EffectiveMaxUpBandwidthMbps(),
		caps:       caps,
		caps2:      caps2,
	}
	req, doFEC, hasMem, memKey := p.buildSlotInitRequest(initParams)
	ctrlStream, ctrlErr := openAndSendClientInitV2(smuxSess, req)
	if ctrlErr == nil {
		slot.ctrlStreams.Add(1)
		go p.runSlotInitNegotiation(initParams, ctrlStream, req.Caps, req.Caps2, doFEC, hasMem, memKey)
	} else {
		p.caps2Settled.Store(true)
	}
	go p.watchSlotSessionClose(res, paced, kcpSess, smuxSess)
}

func (p *ClientPool) dialSlotWithExcludeLocked(ctx context.Context, slot *poolSlot, isReconnect bool, excludePort uint16) error {
	if ds, ok := slot.detachDrainingLocked(time.Now()); ok {
		p.enqueueDrainingSession(ds)
	} else {
		slot.closeLocked()
	}

	backoff := 200 * time.Millisecond
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		if p.isClosed() {
			return ErrPoolClosed
		}
		target := p.target.Load()
		dialStart := time.Now()
		res, dialedPort, nextExclude, err := dialTargetAttempt(ctx, target, slot.slotIdx, excludePort)
		dialRTT := time.Since(dialStart)
		excludePort = nextExclude
		if err != nil {
			lastErr = err
			if dl, ok := ctx.Deadline(); ok && time.Until(dl) <= backoff+200*time.Millisecond {
				return lastErr
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-p.doneCh:
				return ErrPoolClosed
			case <-time.After(backoff):
				backoff = min(backoff*2, 2*time.Second)
				continue
			}
		}
		if p.target.Load() != target {
			_ = res.Close()
			continue
		}
		if p.isClosed() {
			_ = res.Close()
			return ErrPoolClosed
		}

		paced, kcpSess, smuxSess, err := p.buildSlotSessionFromResult(res, dialRTT)
		if err != nil {
			_ = res.Close()
			lastErr = err
			continue
		}

		nowDial := time.Now()
		slot.pktSess = res.Packet
		slot.streamSess = res.Stream
		if res.Stream != nil {
			slot.streamMetrics = p.streamMetrics
		} else {
			slot.streamMetrics = nil
		}
		slot.caps = res.Caps
		newTier := transport.TierForName(res.Caps.Name)
		slot.transportTier.Store(int32(newTier))
		if fc, ok := res.Packet.(*faketcp.ClientConn); ok {
			slot.fakeConn = fc
		} else {
			slot.fakeConn = nil
		}
		slot.paced = paced
		slot.kcpSess = kcpSess
		slot.smuxSess = smuxSess
		slot.port = dialedPort
		slot.draining.Store(false)
		slot.drainSince = time.Time{}
		slot.drainBackoffUntil = time.Time{}
		slot.outlierSince = time.Time{}
		slot.hasSession.Store(true)
		slot.dialedAt = nowDial
		slot.rotateAfter = nextSlotRotateAfter(time.Duration(p.slotRotateMinAge.Load()))
		slot.hopBytes.Store(0)
		slot.hopAt, slot.hopByteLimit = p.scheduleSlotHop(nowDial)
		slot.lastStreamAt.Store(nowDial.UnixNano())

		p.launchSlotInitAndWatch(slot, res, paced, kcpSess, smuxSess)

		if newTier > 0 {
			go p.drainWorseTierSlots(slot, newTier)
		}

		if isReconnect && p.onReconnect != nil {
			go p.onReconnect()
		}
		return nil
	}
	return fmt.Errorf("dial tunnel slot failed: %w", lastErr)
}

func (p *ClientPool) openSlotStream(ctx context.Context, slot *poolSlot) (net.Conn, func() int, func() PipeMetrics, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, nil, err
	}
	slot.mu.Lock()
	defer slot.mu.Unlock()

	if p.isClosed() {
		return nil, nil, nil, ErrPoolClosed
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, nil, err
	}

	if slot.isHealthyLocked() && !slot.draining.Load() && !slot.isStalledLocked(time.Now().UnixNano()) {
		if st, err := slot.smuxSess.OpenStream(); err == nil {
			slot.noteStreamOpen(time.Now().UnixNano())
			lf, mf := slot.pipeCallbacksLocked()
			return st, lf, mf, nil
		}
		if err := p.dialSlotLocked(ctx, slot, true); err != nil {
			return nil, nil, nil, err
		}
		st, err := slot.smuxSess.OpenStream()
		if err == nil {
			slot.noteStreamOpen(time.Now().UnixNano())
		}
		lf, mf := slot.pipeCallbacksLocked()
		return st, lf, mf, err
	}

	wasPreviouslyDialed := slot.pktSess != nil || slot.streamSess != nil || slot.smuxSess != nil
	if err := p.dialSlotLocked(ctx, slot, wasPreviouslyDialed); err != nil {
		return nil, nil, nil, err
	}
	st, err := slot.smuxSess.OpenStream()
	if err == nil {
		slot.noteStreamOpen(time.Now().UnixNano())
	}
	lf, mf := slot.pipeCallbacksLocked()
	return st, lf, mf, err
}

func (p *ClientPool) ensureSlotDialed(ctx context.Context, slot *poolSlot) error {
	slot.mu.Lock()
	defer slot.mu.Unlock()
	if p.isClosed() {
		return ErrPoolClosed
	}
	if slot.isHealthyLocked() && !slot.draining.Load() {
		return nil
	}
	wasPreviouslyDialed := slot.pktSess != nil || slot.streamSess != nil || slot.smuxSess != nil
	return p.dialSlotLocked(ctx, slot, wasPreviouslyDialed)
}

func (p *ClientPool) raiseSlotDialTarget(want int) {
	want = min(want, len(p.slots))
	for {
		cur := int(p.slotDialTarget.Load())
		if want <= cur || p.slotDialTarget.CompareAndSwap(int32(cur), int32(want)) {
			return
		}
	}
}

func (p *ClientPool) kickStripeCheck() {
	if p.isClosed() || !p.currentCfg().AutoStripeEnabled() {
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
	p.raiseSlotDialTarget(want)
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

func (p *ClientPool) drainWorseTierSlots(winnerSlot *poolSlot, winnerTier int) {
	if p.isClosed() || winnerTier <= 0 {
		return
	}
	now := time.Now()
	drained := 0
	expressDrained := false
	drainSlot := func(sl *poolSlot, isExpress bool) {
		if sl == nil || sl == winnerSlot {
			return
		}
		sl.mu.Lock()
		slTier := int(sl.transportTier.Load())
		if !sl.isHealthyLocked() || sl.draining.Load() || slTier <= winnerTier {
			sl.mu.Unlock()
			return
		}
		sl.draining.Store(true)
		sl.drainSince = now
		sl.outlierSince = time.Time{}
		sl.mu.Unlock()
		p.drainWarmEntriesForSlot(sl)
		drained++
		if isExpress {
			expressDrained = true
		}
	}
	for _, sl := range p.slots {
		drainSlot(sl, false)
	}
	if p.expressSlot != nil {
		drainSlot(p.expressSlot, true)
	}
	if drained > 0 && !p.isClosed() {
		p.logf("[pool] node=%s tier-%d active: draining %d lower-tier slot(s) for transport convergence",
			p.currentServerAddr(), winnerTier, drained)
		p.kickDialSlots(max(p.activeStripeConns(), 1))
		if expressDrained {
			p.kickDialExpress()
		}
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
		entry.decWarmCounts()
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
		entry.incWarmCounts()
		select {
		case p.warmCh <- entry:
		default:
			entry.decWarmCounts()
			entry.closeAll()
		}
	}
}

func (p *ClientPool) maybeRotateSingleIdleSlot(ctx context.Context, slot *poolSlot, now time.Time, nowNs, idleMinNs int64) {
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

func (p *ClientPool) maybeRotateIdleSlots(ctx context.Context, now time.Time) {
	if p.isClosed() {
		return
	}
	nowNs := now.UnixNano()
	if !p.isRecentlyUsed(nowNs, time.Duration(p.idleShrinkAfter.Load())) {
		return
	}
	idleMinNs := p.slotIdleRotate.Load()
	for _, slot := range p.slots {
		if p.isClosed() {
			return
		}
		p.maybeRotateSingleIdleSlot(ctx, slot, now, nowNs, idleMinNs)
	}
	if p.expressSlot != nil && !p.isClosed() {
		p.maybeRotateSingleIdleSlot(ctx, p.expressSlot, now, nowNs, idleMinNs)
	}
}

func (p *ClientPool) redialSlotExcludingPort(slot *poolSlot, excludePort uint16) {
	dctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	slot.mu.Lock()
	defer slot.mu.Unlock()
	if p.isClosed() || slot.isHealthyLocked() {
		return
	}
	if p.dialSlotWithExcludeLocked(dctx, slot, true, excludePort) == nil && !p.isClosed() {
		p.kickWarm()
	}
}

func (p *ClientPool) reapIfSlotDead(slot *poolSlot, nowNs int64) (closed bool, noRx time.Duration, tm kcp.SessionTelemetry) {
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

func (p *ClientPool) advanceDrainingSlot(slot *poolSlot, idx, wantStripe int, now time.Time) {
	p.drainWarmEntriesForSlot(slot)
	slot.mu.Lock()
	if !slot.isHealthyLocked() || !slot.draining.Load() {
		slot.mu.Unlock()
		return
	}
	if slot.userStreamCountLocked() <= 0 {
		oldPort := slot.port
		slot.closeLocked()
		slot.mu.Unlock()
		if idx == 0 || idx < wantStripe {
			go p.redialSlotExcludingPort(slot, oldPort)
		}
		return
	}
	if !slot.drainSince.IsZero() && now.Sub(slot.drainSince) >= slotDrainAbortAfter {
		slot.draining.Store(false)
		slot.drainSince = time.Time{}
		slot.outlierSince = time.Time{}
		slot.drainBackoffUntil = now.Add(slotDrainBackoff)
	}
	slot.mu.Unlock()
}

type slotQualitySample struct {
	idx               int
	slot              *poolSlot
	port              uint16
	srttMs            int32
	loss              float64
	age               time.Duration
	numStream         int
	lastActiveNs      int64
	drainBackoffUntil time.Time
}

func sampleSlotQuality(slot *poolSlot, idx int, pt *portTracker, now time.Time) (slotQualitySample, bool) {
	slot.mu.Lock()
	defer slot.mu.Unlock()
	if !slot.isHealthyLocked() {
		return slotQualitySample{}, false
	}
	var m PipeMetrics
	switch {
	case slot.paced != nil && slot.pktSess != nil && slot.pktSess.RemoteAddr() != nil:
		m = slot.paced.PeerPipeMetrics(slot.pktSess.RemoteAddr().String())
		if m.SRTTMs <= 0 && slot.kcpSess != nil {
			m.SRTTMs = slot.kcpSess.GetTelemetry().SRTTMs
		}
	default:
		// Reliable stream transports (XHTTP) only record one-time dial RTT and have
		// no live per-packet loss/SRTT probe, so skip ECMP outlier rotation for them.
		return slotQualitySample{}, false
	}
	if m.SRTTMs <= 0 {
		return slotQualitySample{}, false
	}
	if pt != nil && slot.port != 0 && (m.LastActiveNs == 0 || now.UnixNano()-m.LastActiveNs <= int64(15*time.Second)) {
		pt.observe(slot.port, m.SRTTMs, m.LossRate, now)
	}
	return slotQualitySample{
		idx:               idx,
		slot:              slot,
		port:              slot.port,
		srttMs:            m.SRTTMs,
		loss:              m.LossRate,
		age:               now.Sub(slot.dialedAt),
		numStream:         slot.userStreamCountLocked(),
		lastActiveNs:      m.LastActiveNs,
		drainBackoffUntil: slot.drainBackoffUntil,
	}, true
}

func (p *ClientPool) rotateWorstOutlierSlot(quals []slotQualitySample, now time.Time) {
	if !p.lastOutlierRotate.IsZero() && now.Sub(p.lastOutlierRotate) < slotOutlierCooldown {
		return
	}
	nowNs := now.UnixNano()
	// Single-pipe multi-port escape: when only 1 pipe is active on a multi-port
	// endpoint and sustained severe loss/latency appears, drain and hop to an
	// alternate port rather than staying pinned to a QoS-throttled port.
	if len(quals) == 1 {
		target := p.target.Load()
		if target == nil || target.ports == nil || len(target.ports.ports) < 2 {
			return
		}
		q := &quals[0]
		inBackoff := !q.drainBackoffUntil.IsZero() && now.Before(q.drainBackoffUntil)
		stale := q.lastActiveNs > 0 && nowNs-q.lastActiveNs > int64(15*time.Second)
		degraded := !inBackoff && !stale && (q.loss >= 0.25 || q.srttMs >= 450)
		q.slot.mu.Lock()
		if !degraded || q.age < slotOutlierMinAge {
			q.slot.outlierSince = time.Time{}
			q.slot.mu.Unlock()
			return
		}
		if q.slot.outlierSince.IsZero() {
			q.slot.outlierSince = now
		}
		held := now.Sub(q.slot.outlierSince)
		q.slot.mu.Unlock()
		if held < slotOutlierHold {
			return
		}
		p.lastOutlierRotate = now
		p.drainWarmEntriesForSlot(q.slot)
		q.slot.mu.Lock()
		if !q.slot.isHealthyLocked() || q.slot.draining.Load() {
			q.slot.mu.Unlock()
			return
		}
		q.slot.draining.Store(true)
		q.slot.drainSince = now
		q.slot.outlierSince = time.Time{}
		q.slot.mu.Unlock()
		p.logf("[port-hunt] node=%s escaping degraded port %d (srtt=%dms loss=%.1f%%)",
			p.currentServerAddr(), q.port, q.srttMs, q.loss*100)
		if target.dialPortFn != nil || target.dialer != nil {
			p.kickDialSlots(max(p.activeStripeConns(), 1))
		}
		return
	}
	if len(quals) < 2 {
		return
	}
	bestSRTT := quals[0].srttMs
	bestLoss := quals[0].loss
	for _, q := range quals[1:] {
		bestSRTT = min(bestSRTT, q.srttMs)
		bestLoss = min(bestLoss, q.loss)
	}
	rttCut := (bestSRTT*175)/100 + 50
	var worst *slotQualitySample
	worstScore := 0.0
	for i := range quals {
		q := &quals[i]
		inBackoff := !q.drainBackoffUntil.IsZero() && now.Before(q.drainBackoffUntil)
		stale := q.lastActiveNs > 0 && nowNs-q.lastActiveNs > int64(15*time.Second)
		rttOutlier := q.srttMs > rttCut && (q.numStream > 0 || q.loss >= 0.15 || q.srttMs >= 450)
		// On lossy cellular links (bestLoss >= 8%), avoid rotating an active slot
		// with matching SRTT on moderate burst loss that FEC is already absorbing.
		lossOutlier := q.loss >= 0.25 && q.loss > bestLoss+0.15 && (bestLoss < 0.08 || q.loss >= 0.40 || q.loss > bestLoss*2.5)
		isOutlier := !inBackoff && !stale && (rttOutlier || lossOutlier)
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
			if sc := float64(q.srttMs) * (1.0 + 5.0*q.loss); sc > worstScore {
				worstScore = sc
				worst = q
			}
		}
	}
	if worst == nil {
		return
	}

	p.lastOutlierRotate = now
	p.drainWarmEntriesForSlot(worst.slot)
	worst.slot.mu.Lock()
	if !worst.slot.isHealthyLocked() || worst.slot.draining.Load() {
		worst.slot.mu.Unlock()
		return
	}
	userStreams := worst.slot.userStreamCountLocked()
	oldPort := worst.slot.port
	p.logf("[pool] node=%s rotating outlier slot[%d] port=%d (srtt=%dms vs best=%dms, loss=%.1f%% vs best=%.1f%%, streams=%d)",
		p.currentServerAddr(), worst.idx, oldPort, worst.srttMs, bestSRTT, worst.loss*100, bestLoss*100, userStreams)
	if userStreams <= 0 {
		worst.slot.closeLocked()
		worst.slot.mu.Unlock()
		go p.redialSlotExcludingPort(worst.slot, oldPort)
		return
	}
	worst.slot.draining.Store(true)
	worst.slot.drainSince = now
	worst.slot.mu.Unlock()
}

func (p *ClientPool) reapDeadSlots(now time.Time) {
	if p.isClosed() {
		return
	}
	nowNs := now.UnixNano()
	needRedial := false
	keepWarm := p.isRecentlyUsed(nowNs, time.Duration(p.idleSleepAfter.Load()))
	var pt *portTracker
	if target := p.target.Load(); target != nil {
		pt = target.ports
	}
	wantStripe := max(int(p.curAutoStripe.Load()), 1)
	if cfg := p.currentCfg(); !cfg.AutoStripeEnabled() && int(cfg.StripeConns) > wantStripe {
		wantStripe = int(cfg.StripeConns)
	}

	quals := make([]slotQualitySample, 0, len(p.slots))
	for i, slot := range p.slots {
		if p.isClosed() {
			return
		}
		if closed, noRx, tm := p.reapIfSlotDead(slot, nowNs); closed {
			p.logf("[pool] node=%s closing dead slot (no_rx=%.1fs, inflight=%d, max_xmit=%d)",
				p.currentServerAddr(), noRx.Seconds(), tm.InFlight, tm.MaxXmit)
			if keepWarm && (i == 0 || i < wantStripe) {
				needRedial = true
			}
			continue
		}
		if slot.draining.Load() {
			p.advanceDrainingSlot(slot, i, wantStripe, now)
			continue
		}
		if q, ok := sampleSlotQuality(slot, i, pt, now); ok {
			quals = append(quals, q)
		}
	}

	p.rotateWorstOutlierSlot(quals, now)

	if p.expressSlot != nil && !p.isClosed() {
		if closed, noRx, tm := p.reapIfSlotDead(p.expressSlot, nowNs); closed {
			p.logf("[pool] node=%s closing dead slot (no_rx=%.1fs, inflight=%d, max_xmit=%d)",
				p.currentServerAddr(), noRx.Seconds(), tm.InFlight, tm.MaxXmit)
		}
	}
	if needRedial && !p.isClosed() {
		p.kickDialSlots(max(p.activeStripeConns(), 1))
	}
}

func (p *ClientPool) cancelContextOnPoolClose(ctx context.Context, cancel context.CancelFunc) {
	select {
	case <-p.doneCh:
		cancel()
	case <-ctx.Done():
	}
}

func (p *ClientPool) dialSlotWorker(bgCtx context.Context, slot *poolSlot, dialed *atomic.Bool, wg *sync.WaitGroup) {
	defer wg.Done()
	if p.isClosed() {
		return
	}
	dctx, cancel := context.WithTimeout(bgCtx, 12*time.Second)
	defer cancel()
	if p.ensureSlotDialed(dctx, slot) == nil {
		dialed.Store(true)
	}
}

func (p *ClientPool) isUDPTransport() bool {
	t := p.target.Load()
	return t != nil && t.dialer != nil && t.dialer.Name() == "udp-h3masq"
}

func (p *ClientPool) dialPendingSlots(bgCtx context.Context) {
	want := min(int(p.slotDialTarget.Load()), len(p.slots))
	stagger := time.Duration(0)
	if p.isUDPTransport() {
		stagger = 45 * time.Millisecond
	}
	var dialed atomic.Bool
	var wg sync.WaitGroup
	launched := 0
	for i := 0; i < want; i++ {
		slot := p.slots[i]
		if healthy, _, _ := slot.inspect(); healthy {
			continue
		}
		if stagger > 0 && launched > 0 {
			select {
			case <-bgCtx.Done():
				wg.Wait()
				return
			case <-time.After(stagger):
			}
		}
		launched++
		wg.Add(1)
		go p.dialSlotWorker(bgCtx, slot, &dialed, &wg)
	}
	if p.expressSlot != nil && p.expressDialWant.Swap(false) {
		if healthy, _, _ := p.expressSlot.inspect(); !healthy {
			wg.Add(1)
			go p.dialSlotWorker(bgCtx, p.expressSlot, &dialed, &wg)
		}
	}
	wg.Wait()
	if dialed.Load() && !p.isClosed() {
		p.kickWarm()
	}
}

func (p *ClientPool) slotDialerLoop() {
	defer p.warmerWG.Done()
	bgCtx, bgCancel := context.WithCancel(context.Background())
	defer bgCancel()
	go p.cancelContextOnPoolClose(bgCtx, bgCancel)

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
			p.reapIdleSlotsAndHibernate(now)
			p.reapDrainingSessions(now)
			p.maybeHopPorts(bgCtx, now)
			if p.dropWindowCap.Load() {
				if sl := p.slots[0]; sl != nil {
					sl.mu.Lock()
					pc := sl.paced
					ps := sl.pktSess
					healthy := sl.isHealthyLocked()
					sl.mu.Unlock()
					if healthy && pc != nil && ps != nil {
						pc.RunSizeProbeIfDue(ps.RemoteAddr())
					}
				}
			}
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
			p.raiseSlotDialTarget(want)
		case <-p.slotDialKick:
		}
		if p.isClosed() {
			return
		}
		p.dialPendingSlots(bgCtx)
	}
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

func (p *ClientPool) flushSlotFECMemory(store *FECMemoryStore, slot *poolSlot, now time.Time) bool {
	if slot == nil {
		return false
	}
	slot.mu.Lock()
	paced := slot.paced
	var remoteAddr net.Addr
	if slot.pktSess != nil {
		remoteAddr = slot.pktSess.RemoteAddr()
	} else if slot.streamSess != nil {
		remoteAddr = slot.streamSess.RemoteAddr()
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

// FlushFECMemory records the current observed uplink/downlink FEC percentages into
// the client's persistent memory store and atomically saves it to disk.
func (p *ClientPool) FlushFECMemory() error {
	store := p.getFECMemoryStore()
	if store == nil {
		return nil
	}
	now := time.Now()
	flushed := false
	for _, slot := range p.slots {
		if p.flushSlotFECMemory(store, slot, now) {
			flushed = true
			break
		}
	}
	if !flushed && p.expressSlot != nil {
		p.flushSlotFECMemory(store, p.expressSlot, now)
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

// Close flushes persistent FEC memory, shuts down all active slots and background
// workers, and drains pre-warmed streams.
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

	p.closeAllSlots()
	p.closeAllDrainingSessions()
	if p.dgramMux != nil {
		p.dgramMux.closeAll()
	}
	p.warmerWG.Wait()
	p.drainAllWarmEntries()
	return nil
}
