package tunnel

import (
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtaci/smux"

	"kot/pkg/transport"
)

const (
	streamSampleIntervalNs = int64(200 * time.Millisecond)
	streamRateStaleNs      = int64(2 * time.Second)
	streamAutoStaleDur     = 3 * time.Second
	streamPeakBucketDur    = 5 * time.Second
	streamPeakBucketCount  = 12 // 60s rolling peak window
	streamWriteStallNs     = int64(250 * time.Millisecond)
)

// TransportMetricsProvider is the unified host-level telemetry interface shared
// by ClientPool auto-stripe decisions across Fake-TCP, UDP/H3-Masquerade, and
// reliable stream (XHTTP) transports.
type TransportMetricsProvider interface {
	AutoStripeMetrics(serverAddr string) HostAutoStripeMetrics
	NoteStripeProbe(serverAddr string)
}

var (
	_ TransportMetricsProvider = (*HostPacerTable)(nil)
	_ TransportMetricsProvider = (*StreamMetricsTracker)(nil)
)

type streamPeakBucket struct {
	epoch int64
	bps   float64
}

type streamHostState struct {
	mu             sync.Mutex
	peers          map[uint64]*meteredStreamConn
	maxDownMbps    float64
	maxUpMbps      float64
	explicitMax    bool
	everSampled    bool
	bulkRateStreak int
	lastHintAtNs   int64
	lastSRTTMs     int32
	peakBuckets    [streamPeakBucketCount]streamPeakBucket
}

func (h *streamHostState) recordPeakLocked(nowNs int64, bps float64) {
	if bps <= 0 {
		return
	}
	epoch := nowNs / int64(streamPeakBucketDur)
	idx := int(epoch % streamPeakBucketCount)
	if h.peakBuckets[idx].epoch != epoch || bps > h.peakBuckets[idx].bps {
		h.peakBuckets[idx] = streamPeakBucket{epoch: epoch, bps: bps}
	}
}

func (h *streamHostState) peakBpsLocked(nowNs int64) float64 {
	minEpoch := nowNs/int64(streamPeakBucketDur) - (streamPeakBucketCount - 1)
	var peak float64
	for i := range h.peakBuckets {
		if h.peakBuckets[i].epoch >= minEpoch && h.peakBuckets[i].bps > peak {
			peak = h.peakBuckets[i].bps
		}
	}
	return peak
}

func (h *streamHostState) aggregateRatesLocked(nowNs int64) (txBps, rxBps float64, hasRate bool, srttMs int32) {
	staleNs := int64(streamAutoStaleDur)
	var srttSum int64
	var srttCnt int64
	for _, mc := range h.peers {
		if mc == nil {
			continue
		}
		if lastTx := mc.lastTxRateNs.Load(); lastTx > 0 && nowNs-lastTx <= staleNs {
			if b := mc.txBpsAtomic.Load(); b > 0 {
				txBps += float64(b)
				hasRate = true
			}
		}
		if lastRx := mc.lastRxRateNs.Load(); lastRx > 0 && nowNs-lastRx <= staleNs {
			if b := mc.rxBpsAtomic.Load(); b > 0 {
				rxBps += float64(b)
				hasRate = true
			}
		}
		if s := mc.srttMsAtomic.Load(); s > 0 {
			srttSum += int64(s)
			srttCnt++
		}
	}
	if srttCnt > 0 {
		srttMs = int32(srttSum / srttCnt)
		h.lastSRTTMs = srttMs
	} else {
		srttMs = h.lastSRTTMs
	}
	return txBps, rxBps, hasRate, srttMs
}

// StreamMetricsTracker implements TransportMetricsProvider and per-pipe
// telemetry for reliable ordered transport.StreamSession backends (such as
// Tier-3 XHTTP) so ClientPool auto-stripe, StripedConn ECF/BLEST scheduling,
// and slot load balancing share the same pipeline as Fake-TCP and UDP.
type StreamMetricsTracker struct {
	mu           sync.RWMutex
	hosts        map[string]*streamHostState
	onStripeHint atomic.Pointer[func()]
	nextPipeID   atomic.Uint64
}

// NewStreamMetricsTracker creates an empty StreamMetricsTracker.
func NewStreamMetricsTracker() *StreamMetricsTracker {
	return &StreamMetricsTracker{
		hosts: make(map[string]*streamHostState),
	}
}

// SetOnStripeHint registers a callback invoked (throttled) when aggregate
// stream throughput crosses the bulk auto-stripe threshold.
func (t *StreamMetricsTracker) SetOnStripeHint(fn func()) {
	if t == nil {
		return
	}
	if fn == nil {
		t.onStripeHint.Store(nil)
		return
	}
	t.onStripeHint.Store(&fn)
}

func (t *StreamMetricsTracker) notifyStripeHint() {
	if fnPtr := t.onStripeHint.Load(); fnPtr != nil && *fnPtr != nil {
		(*fnPtr)()
	}
}

func (t *StreamMetricsTracker) getOrCreateHost(serverAddr string) *streamHostState {
	hk := hostKeyFromAddrString(serverAddr)
	if hk == "" {
		hk = serverAddr
	}
	t.mu.RLock()
	h := t.hosts[hk]
	t.mu.RUnlock()
	if h != nil {
		return h
	}
	t.mu.Lock()
	h = t.hosts[hk]
	if h == nil {
		h = &streamHostState{
			peers: make(map[uint64]*meteredStreamConn),
		}
		t.hosts[hk] = h
	}
	t.mu.Unlock()
	return h
}

func (t *StreamMetricsTracker) getHost(serverAddr string) *streamHostState {
	if t == nil || serverAddr == "" {
		return nil
	}
	hk := hostKeyFromAddrString(serverAddr)
	if hk == "" {
		hk = serverAddr
	}
	t.mu.RLock()
	h := t.hosts[hk]
	t.mu.RUnlock()
	return h
}

// SetHostMaxTargetMbps updates the negotiated or configured upper bandwidth
// ceiling (Mbps) for reliable streams targeting serverAddr.
func (t *StreamMetricsTracker) SetHostMaxTargetMbps(serverAddr string, downMbps, upMbps int) {
	if t == nil || serverAddr == "" || (downMbps <= 0 && upMbps <= 0) {
		return
	}
	h := t.getOrCreateHost(serverAddr)
	h.mu.Lock()
	if downMbps > 0 {
		h.maxDownMbps = float64(downMbps)
	}
	if upMbps > 0 {
		h.maxUpMbps = float64(upMbps)
	}
	h.explicitMax = true
	h.mu.Unlock()
}

type netConnStreamAdapter struct {
	net.Conn
	peerKey string
	done    chan struct{}
	once    sync.Once
}

func (a *netConnStreamAdapter) Capabilities() transport.Capabilities {
	return transport.Capabilities{Name: "xhttp", Reliable: true}
}
func (a *netConnStreamAdapter) PeerKey() string          { return a.peerKey }
func (a *netConnStreamAdapter) LastAuthRxUnixNano() int64 { return 0 }
func (a *netConnStreamAdapter) NegotiatedCipher() string  { return "" }
func (a *netConnStreamAdapter) UsedPQ() bool              { return false }
func (a *netConnStreamAdapter) Done() <-chan struct{}     { return a.done }
func (a *netConnStreamAdapter) Close() error {
	a.once.Do(func() { close(a.done) })
	return a.Conn.Close()
}

// WrapConn wraps a raw reliable net.Conn (such as a server-accepted XHTTP
// stream) with throughput and write-stall metering for StripedConn ECF/BLEST.
func (t *StreamMetricsTracker) WrapConn(hostAddr string, c net.Conn, initialRTT time.Duration) (net.Conn, transport.StreamSession) {
	if t == nil || c == nil {
		return c, nil
	}
	if ss, ok := c.(transport.StreamSession); ok {
		w := t.Wrap(hostAddr, ss, initialRTT)
		return w, w
	}
	adapter := &netConnStreamAdapter{
		Conn:    c,
		peerKey: hostAddr,
		done:    make(chan struct{}),
	}
	w := t.Wrap(hostAddr, adapter, initialRTT)
	return w, w
}

// Wrap wraps inner with lock-free RX/TX throughput metering and per-pipe ID
// tracking scoped to serverAddr. If inner is already wrapped by t, it is
// returned unchanged.
func (t *StreamMetricsTracker) Wrap(serverAddr string, inner transport.StreamSession, dialRTT time.Duration) transport.StreamSession {
	if t == nil || inner == nil {
		return inner
	}
	if existing, ok := inner.(*meteredStreamConn); ok && existing.tracker == t {
		if dialRTT > 0 {
			existing.setInitialRTT(dialRTT)
		}
		return inner
	}
	h := t.getOrCreateHost(serverAddr)
	mc := &meteredStreamConn{
		StreamSession: inner,
		tracker:       t,
		host:          h,
		pipeID:        t.nextPipeID.Add(1),
	}
	nowNs := time.Now().UnixNano()
	mc.lastRxSampleNs.Store(nowNs)
	mc.lastTxSampleNs.Store(nowNs)
	mc.lastActiveNs.Store(nowNs)
	if dialRTT > 0 {
		mc.setInitialRTT(dialRTT)
	}
	h.mu.Lock()
	h.peers[mc.pipeID] = mc
	if ms := mc.srttMsAtomic.Load(); ms > 0 && h.lastSRTTMs == 0 {
		h.lastSRTTMs = ms
	}
	h.mu.Unlock()
	return mc
}

// NoteStripeProbe satisfies TransportMetricsProvider. Reliable stream transports
// do not run a Brutal/BBR pacer that requires probe suppression.
func (t *StreamMetricsTracker) NoteStripeProbe(string) {}

// AutoStripeMetrics computes aggregate host-level throughput, capacity bounds,
// SRTT, and interactive/bulk state for serverAddr.
func (t *StreamMetricsTracker) AutoStripeMetrics(serverAddr string) HostAutoStripeMetrics {
	h := t.getHost(serverAddr)
	if h == nil {
		return HostAutoStripeMetrics{}
	}
	nowNs := time.Now().UnixNano()
	h.mu.Lock()
	defer h.mu.Unlock()

	if !h.everSampled {
		return HostAutoStripeMetrics{}
	}
	txBps, rxBps, hasRate, srttMs := h.aggregateRatesLocked(nowNs)
	maxRate := max(txBps, rxBps)
	if maxRate > 0 {
		h.recordPeakLocked(nowNs, maxRate)
	}
	peakMbps := bpsToMbps(h.peakBpsLocked(nowNs))

	cfgMaxMbps := max(h.maxDownMbps, h.maxUpMbps)
	if cfgMaxMbps <= 0 && !h.explicitMax {
		cfgMaxMbps = defaultAutoMaxMbps
	}
	wireCapMbps := max(peakMbps, cfgMaxMbps)
	maxCapMbps := max(peakMbps, cfgMaxMbps)
	if h.explicitMax && cfgMaxMbps > 0 {
		wireCapMbps = cfgMaxMbps
		maxCapMbps = cfgMaxMbps
	}

	interactive := !hasRate ||
		maxRate < 256*1024 ||
		(maxRate < 1024*1024 && h.bulkRateStreak < 2)

	liveRateMbps := 0.0
	if hasRate {
		liveRateMbps = bpsToMbps(maxRate)
	}
	return HostAutoStripeMetrics{
		HasSample:    true,
		WireCapMbps:  wireCapMbps,
		MaxCapMbps:   maxCapMbps,
		LiveRateMbps: liveRateMbps,
		ExplicitMax:  h.explicitMax,
		SRTTMs:       srttMs,
	Interactive:  interactive,
	}
}

// PipeCallbacks returns lock-free load and telemetry callbacks bound to a
// reliable stream session for StripedConn ECF/BLEST scheduling.
func (t *StreamMetricsTracker) PipeCallbacks(sess transport.StreamSession, smuxSess *smux.Session) (func() int, func() PipeMetrics) {
	if t == nil || sess == nil {
		return nil, nil
	}
	mc, ok := sess.(*meteredStreamConn)
	if !ok {
		return nil, nil
	}
	return func() int {
			streams := 0
			if smuxSess != nil {
				streams = max(smuxSess.NumStreams(), 0)
			}
			return mc.busyScore() + streams
		},
		func() PipeMetrics {
			return mc.pipeMetrics()
		}
}

// PeerBusyScore returns a bidirectional pipe load score for sess.
func (t *StreamMetricsTracker) PeerBusyScore(sess transport.StreamSession) int {
	mc, ok := sess.(*meteredStreamConn)
	if !ok {
		return 0
	}
	return mc.busyScore()
}

// IsPeerBulk reports whether sess is carrying sustained bulk traffic.
func (t *StreamMetricsTracker) IsPeerBulk(sess transport.StreamSession) bool {
	mc, ok := sess.(*meteredStreamConn)
	if !ok {
		return false
	}
	nowNs := time.Now().UnixNano()
	return mc.rxBpsAt(nowNs) >= 2*1024*1024 || mc.txBpsAt(nowNs) >= 1*1024*1024
}

// IsPeerStripeBulk detects direct or split/pulsed bulk traffic on sess.
func (t *StreamMetricsTracker) IsPeerStripeBulk(sess transport.StreamSession, hasActiveStreams bool) bool {
	if t.IsPeerBulk(sess) {
		return true
	}
	mc, ok := sess.(*meteredStreamConn)
	if !ok {
		return false
	}
	nowNs := time.Now().UnixNano()
	if hasActiveStreams {
		if lb := mc.lastBulkRxNs.Load(); lb > 0 && nowNs-lb <= int64(4*time.Second) {
			return true
		}
		if lb := mc.lastBulkTxNs.Load(); lb > 0 && nowNs-lb <= int64(2*time.Second) {
			return true
		}
	}
	return false
}

// PeerPipeMetrics returns the current PipeMetrics snapshot for sess.
func (t *StreamMetricsTracker) PeerPipeMetrics(sess transport.StreamSession) PipeMetrics {
	mc, ok := sess.(*meteredStreamConn)
	if !ok {
		return PipeMetrics{}
	}
	return mc.pipeMetrics()
}

type meteredStreamConn struct {
	transport.StreamSession
	tracker *StreamMetricsTracker
	host    *streamHostState
	pipeID  uint64

	rxBytes        atomic.Uint64
	txBytes        atomic.Uint64
	lastRxSampleNs atomic.Int64
	lastTxSampleNs atomic.Int64
	rxBpsAtomic    atomic.Int64
	txBpsAtomic    atomic.Int64
	lastRxRateNs   atomic.Int64
	lastTxRateNs   atomic.Int64
	lastBulkRxNs     atomic.Int64
	lastBulkTxNs     atomic.Int64
	lastActiveNs     atomic.Int64
	srttMsAtomic     atomic.Int32
	inWriteSinceNs   atomic.Int64
	writeLatMsAtomic atomic.Int32
	closed           atomic.Bool
}

func (m *meteredStreamConn) setInitialRTT(d time.Duration) {
	ms := int32(d / time.Millisecond)
	if ms <= 0 {
		ms = 1
	}
	m.srttMsAtomic.CompareAndSwap(0, ms)
}

func (m *meteredStreamConn) rxBpsAt(nowNs int64) float64 {
	last := m.lastRxRateNs.Load()
	if last == 0 || nowNs-last > streamRateStaleNs {
		return 0
	}
	bps := m.rxBpsAtomic.Load()
	if bps <= 0 {
		return 0
	}
	return float64(bps)
}

func (m *meteredStreamConn) txBpsAt(nowNs int64) float64 {
	last := m.lastTxRateNs.Load()
	if last == 0 || nowNs-last > streamRateStaleNs {
		return 0
	}
	bps := m.txBpsAtomic.Load()
	if bps <= 0 {
		return 0
	}
	return float64(bps)
}

func (m *meteredStreamConn) writeStallPenalty(nowNs int64) (penalty int, stalled bool) {
	since := m.inWriteSinceNs.Load()
	if since <= 0 || nowNs <= since {
		return 0, false
	}
	waitNs := nowNs - since
	if waitNs < int64(30*time.Millisecond) {
		return 0, false
	}
	return int(waitNs / int64(10*time.Millisecond)), waitNs >= streamWriteStallNs
}

func (m *meteredStreamConn) busyScore() int {
	nowNs := time.Now().UnixNano()
	wPen, _ := m.writeStallPenalty(nowNs)
	return int(m.rxBpsAt(nowNs)/16384.0) + int(m.txBpsAt(nowNs)/16384.0) + wPen
}

func (m *meteredStreamConn) pipeMetrics() PipeMetrics {
	nowNs := time.Now().UnixNano()
	deliv := max(m.rxBpsAt(nowNs), m.txBpsAt(nowNs))
	wPen, wStalled := m.writeStallPenalty(nowNs)
	return PipeMetrics{
		SRTTMs:       m.srttMsAtomic.Load(),
		RTTVarMs:     m.writeLatMsAtomic.Load(),
		InFlight:     wPen,
		DelivBps:     deliv,
		Stalled:      m.closed.Load() || wStalled,
		LastActiveNs: m.lastActiveNs.Load(),
	}
}

func (m *meteredStreamConn) recordDir(isRX bool, n int) {
	if n <= 0 {
		return
	}
	nowNs := time.Now().UnixNano()
	m.lastActiveNs.Store(nowNs)
	var (
		bytesCtr  *atomic.Uint64
		samplePtr *atomic.Int64
		bpsPtr    *atomic.Int64
		rateNsPtr *atomic.Int64
		bulkNsPtr *atomic.Int64
		bulkFloor float64
	)
	if isRX {
		bytesCtr = &m.rxBytes
		samplePtr = &m.lastRxSampleNs
		bpsPtr = &m.rxBpsAtomic
		rateNsPtr = &m.lastRxRateNs
		bulkNsPtr = &m.lastBulkRxNs
		bulkFloor = 2 * 1024 * 1024
	} else {
		bytesCtr = &m.txBytes
		samplePtr = &m.lastTxSampleNs
		bpsPtr = &m.txBpsAtomic
		rateNsPtr = &m.lastTxRateNs
		bulkNsPtr = &m.lastBulkTxNs
		bulkFloor = 1 * 1024 * 1024
	}
	bytesCtr.Add(uint64(n))

	prev := samplePtr.Load()
	if nowNs-prev < streamSampleIntervalNs {
		return
	}
	if !samplePtr.CompareAndSwap(prev, nowNs) {
		return
	}
	deltaB := bytesCtr.Swap(0)
	dt := float64(nowNs-prev) / 1e9
	if dt <= 0 || deltaB == 0 {
		return
	}
	inst := float64(deltaB) / dt
	old := float64(bpsPtr.Load())
	ewma := inst
	if old > 0 && nowNs-rateNsPtr.Load() <= streamRateStaleNs {
		ewma = 0.75*old + 0.25*inst
	}
	bpsPtr.Store(int64(ewma))
	rateNsPtr.Store(nowNs)
	if ewma >= bulkFloor {
		bulkNsPtr.Store(nowNs)
	}

	shouldHint := false
	h := m.host
	h.mu.Lock()
	h.everSampled = true
	h.recordPeakLocked(nowNs, ewma)
	txAgg, rxAgg, hasRate, _ := h.aggregateRatesLocked(nowNs)
	maxAgg := max(txAgg, rxAgg)
	if hasRate && maxAgg >= 256*1024 {
		h.bulkRateStreak++
	} else {
		h.bulkRateStreak = 0
	}
	if maxAgg >= mbpsToBps(16.0) && nowNs-h.lastHintAtNs >= int64(2*time.Second) {
		h.lastHintAtNs = nowNs
		shouldHint = true
	}
	h.mu.Unlock()
	if shouldHint {
		m.tracker.notifyStripeHint()
	}
}

func (m *meteredStreamConn) Read(p []byte) (int, error) {
	n, err := m.StreamSession.Read(p)
	if n > 0 {
		m.recordDir(true, n)
	}
	return n, err
}

func (m *meteredStreamConn) Write(p []byte) (int, error) {
	startNs := time.Now().UnixNano()
	m.inWriteSinceNs.Store(startNs)
	n, err := m.StreamSession.Write(p)
	endNs := time.Now().UnixNano()
	m.inWriteSinceNs.Store(0)
	if n > 0 {
		if durMs := int32((endNs - startNs) / int64(time.Millisecond)); durMs > 0 {
			old := m.writeLatMsAtomic.Load()
			if old <= 0 {
				m.writeLatMsAtomic.Store(durMs)
			} else {
				m.writeLatMsAtomic.Store((old*3 + durMs) / 4)
			}
		}
		m.recordDir(false, n)
	}
	return n, err
}

func (m *meteredStreamConn) Close() error {
	if m.closed.CompareAndSwap(false, true) {
		h := m.host
		h.mu.Lock()
		delete(h.peers, m.pipeID)
		h.mu.Unlock()
	}
	return m.StreamSession.Close()
}
