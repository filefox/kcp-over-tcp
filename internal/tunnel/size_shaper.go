package tunnel

import (
	"encoding/binary"
	"net"
	"time"

	kcp "github.com/xtaci/kcp-go/v5"

	"kot/internal/config"
	"kot/pkg/transport"
)

const (
	sizeProbeOpReq   byte = 0x01
	sizeProbeOpEcho  byte = 0x02
	sizeProbeHdrLen       = 10 // [2B SessID=0][1B Op][1B BucketIdx][2B ProbeID][4B TxMonoMs]
	sizeBucketCount       = 4

	sizeSplitRTTStepMs  int32 = 45
	sizeSplitLossStep         = 0.30
	sizeProbeTimeout          = 600 * time.Millisecond
	sizeProbeInterval         = 30 * time.Second
	sizeProbeStableIntv       = 90 * time.Second
	sizeProbeMaxInfly         = 32
	sizeProbeTLSExtra         = 16 // headroom for TLS v2 envelope random padding
)

type sizeBucketSpec struct {
	minWire     int
	maxWire     int
	probeTarget int
}

var sizeBuckets = [sizeBucketCount]sizeBucketSpec{
	{minWire: 64, maxWire: 384, probeTarget: 300},
	{minWire: 385, maxWire: 768, probeTarget: 680},
	{minWire: 769, maxWire: 1100, probeTarget: 960},
	{minWire: 1101, maxWire: 1460, probeTarget: 1320},
}

func sizeBucketForWire(wireBytes int) int {
	for i := range sizeBuckets {
		if wireBytes <= sizeBuckets[i].maxWire {
			return i
		}
	}
	return sizeBucketCount - 1
}

func encodeSizeProbeReq(bucketIdx uint8, probeID uint16, txMonoMs uint32, wireOverhead int) []byte {
	target := sizeBuckets[bucketIdx].probeTarget
	payloadLen := target - wireOverhead
	if payloadLen < sizeProbeHdrLen {
		payloadLen = sizeProbeHdrLen
	}
	buf := make([]byte, payloadLen)
	binary.BigEndian.PutUint16(buf[0:2], dgramControlSessID)
	buf[2] = sizeProbeOpReq
	buf[3] = bucketIdx
	binary.BigEndian.PutUint16(buf[4:6], probeID)
	binary.BigEndian.PutUint32(buf[6:10], txMonoMs)
	return buf
}

func encodeSizeProbeEcho(bucketIdx uint8, probeID uint16, txMonoMs uint32) [sizeProbeHdrLen]byte {
	var buf [sizeProbeHdrLen]byte
	binary.BigEndian.PutUint16(buf[0:2], dgramControlSessID)
	buf[2] = sizeProbeOpEcho
	buf[3] = bucketIdx
	binary.BigEndian.PutUint16(buf[4:6], probeID)
	binary.BigEndian.PutUint32(buf[6:10], txMonoMs)
	return buf
}

func decodeSizeProbe(raw []byte) (op, bucketIdx uint8, probeID uint16, txMonoMs uint32, ok bool) {
	if len(raw) < sizeProbeHdrLen || binary.BigEndian.Uint16(raw[0:2]) != dgramControlSessID {
		return 0, 0, 0, 0, false
	}
	op = raw[2]
	if op != sizeProbeOpReq && op != sizeProbeOpEcho {
		return 0, 0, 0, 0, false
	}
	bucketIdx = raw[3]
	if bucketIdx >= sizeBucketCount {
		return 0, 0, 0, 0, false
	}
	return op, bucketIdx, binary.BigEndian.Uint16(raw[4:6]), binary.BigEndian.Uint32(raw[6:10]), true
}

// handleServerSizeProbe replies to SizeProbeReq with a tiny 10B SizeProbeEcho
// so RTT/loss asymmetry isolates forward-path size-split routing and drop windows.
func handleServerSizeProbe(conn transport.ServerPacketConn, peerAddr net.Addr, raw []byte) {
	op, bucketIdx, probeID, txMonoMs, ok := decodeSizeProbe(raw)
	if !ok || op != sizeProbeOpReq {
		return
	}
	echo := encodeSizeProbeEcho(bucketIdx, probeID, txMonoMs)
	_, _ = conn.WriteDatagram(peerAddr, transport.FrameKindDatagram, echo[:])
}

type sizeBucketStat struct {
	sent       int
	acked      int
	minRTTMs   int32
	lastEchoAt time.Time
}

func (st *sizeBucketStat) lossRate() float64 {
	if st.sent <= 0 {
		return 0
	}
	lost := st.sent - st.acked
	if lost < 0 {
		lost = 0
	}
	return float64(lost) / float64(st.sent)
}

type inflightSizeProbe struct {
	active    bool
	probeID   uint16
	bucketIdx uint8
	sentAt    time.Time
}

type sizeProfileTracker struct {
	enabled         bool
	firstEnabledAt  time.Time
	forceImmediate  bool
	sweepInProgress bool
	sweepStartedAt  time.Time
	initialSweep    bool
	lastSweepAt     time.Time
	sweepTimeout    time.Duration
	stableSweeps    int
	nextProbeID     uint16

	activeWireCeiling int // 0 = unshaped (full base MTU)
	activeKCPMTU      int
	activeBucket      int

	curBuckets  [sizeBucketCount]sizeBucketStat
	lastBuckets [sizeBucketCount]sizeBucketStat
	hasVerdict  bool
	inflight    [sizeProbeMaxInfly]inflightSizeProbe

	passiveSmallMinRTT int32
	passiveLargeMinRTT int32
	passiveSmallAt     time.Time
	passiveLargeAt     time.Time
}

func (t *sizeProfileTracker) passiveSplitDetected(now time.Time) bool {
	return !t.passiveSmallAt.IsZero() && !t.passiveLargeAt.IsZero() &&
		now.Sub(t.passiveSmallAt) <= 15*time.Second &&
		now.Sub(t.passiveLargeAt) <= 15*time.Second &&
		t.passiveLargeMinRTT-t.passiveSmallMinRTT >= sizeSplitRTTStepMs
}

func (t *sizeProfileTracker) shouldStartSweep(now time.Time, allowAutoInitial bool) bool {
	if !t.enabled || t.sweepInProgress {
		return false
	}
	if t.forceImmediate {
		return true
	}
	if !t.initialSweep {
		if t.passiveSplitDetected(now) {
			return true
		}
		return allowAutoInitial && !t.firstEnabledAt.IsZero() && now.Sub(t.firstEnabledAt) >= 5*time.Second
	}
	interval := sizeProbeInterval
	if t.stableSweeps >= 2 && t.activeWireCeiling == 0 {
		interval = sizeProbeStableIntv
	}
	if now.Sub(t.lastSweepAt) >= interval {
		return true
	}
	// Trigger immediate re-probe if passive telemetry spots a sudden large-vs-small RTT split.
	if t.passiveSplitDetected(now) && now.Sub(t.lastSweepAt) >= 8*time.Second {
		return true
	}
	return false
}

func (t *sizeProfileTracker) beginSweep(now time.Time) []struct {
	bucketIdx uint8
	probeID   uint16
} {
	t.sweepInProgress = true
	t.sweepStartedAt = now
	t.initialSweep = true
	t.forceImmediate = false
	t.curBuckets = [sizeBucketCount]sizeBucketStat{}
	t.inflight = [sizeProbeMaxInfly]inflightSizeProbe{}
	const probesPerBucket = 6
	out := make([]struct {
		bucketIdx uint8
		probeID   uint16
	}, 0, sizeBucketCount*probesPerBucket)
	idx := 0
	for rep := 0; rep < probesPerBucket; rep++ {
		for b := uint8(0); b < sizeBucketCount; b++ {
			t.nextProbeID++
			if t.nextProbeID == 0 {
				t.nextProbeID = 1
			}
			pid := t.nextProbeID
			t.curBuckets[b].sent++
			if idx < len(t.inflight) {
				t.inflight[idx] = inflightSizeProbe{
					active:    true,
					probeID:   pid,
					bucketIdx: b,
					sentAt:    now,
				}
				idx++
			}
			out = append(out, struct {
				bucketIdx uint8
				probeID   uint16
			}{bucketIdx: b, probeID: pid})
		}
	}
	return out
}

func (t *sizeProfileTracker) recordEcho(bucketIdx uint8, probeID uint16, rttMs int32, now time.Time) bool {
	if bucketIdx >= sizeBucketCount {
		return false
	}
	matched := false
	for i := range t.inflight {
		if t.inflight[i].active && t.inflight[i].probeID == probeID && t.inflight[i].bucketIdx == bucketIdx {
			t.inflight[i].active = false
			matched = true
			break
		}
	}
	if !matched {
		return false
	}
	st := &t.curBuckets[bucketIdx]
	st.acked++
	st.lastEchoAt = now
	if rttMs < 1 {
		rttMs = 1
	}
	if st.minRTTMs == 0 || rttMs < st.minRTTMs {
		st.minRTTMs = rttMs
	}
	return true
}

func (t *sizeProfileTracker) effectiveTimeout() time.Duration {
	if t.sweepTimeout > 0 {
		return t.sweepTimeout
	}
	return sizeProbeTimeout
}

func (t *sizeProfileTracker) sweepReady(now time.Time) bool {
	if !t.sweepInProgress {
		return false
	}
	if now.Sub(t.sweepStartedAt) >= t.effectiveTimeout() {
		return true
	}
	for i := range t.inflight {
		if t.inflight[i].active {
			return false
		}
	}
	return true
}

func (t *sizeProfileTracker) finalizeSweep(now time.Time, baseMTU, wireOverhead int, fecOn bool, linkRawLoss float64, policerBusy bool) (wireCeiling, kcpMTU int, rttSplit, changed bool) {
	t.sweepInProgress = false
	t.lastSweepAt = now
	t.lastBuckets = t.curBuckets
	t.hasVerdict = true

	baseIdx := -1
	for i := 0; i < 2; i++ {
		if t.lastBuckets[i].acked >= 2 {
			baseIdx = i
			break
		}
	}
	if baseIdx == -1 {
		for i := 0; i < 2; i++ {
			if t.lastBuckets[i].sent < 4 && t.lastBuckets[i].acked >= 1 {
				baseIdx = i
				break
			}
		}
	}
	if baseIdx == -1 {
		return t.activeWireCeiling, t.activeKCPMTU, false, false
	}
	baseRTT := t.lastBuckets[baseIdx].minRTTMs
	baseLoss := t.lastBuckets[baseIdx].lossRate()
	lossFloor := max(baseLoss, linkRawLoss)

	chosenIdx := baseIdx
	degradedFound := false
	rttThresh := sizeSplitRTTStepMs
	if baseRTT/2 > rttThresh {
		rttThresh = baseRTT / 2
	}
	for i := baseIdx + 1; i < sizeBucketCount; i++ {
		b := t.lastBuckets[i]
		if b.sent == 0 {
			continue
		}
		rttDegraded := b.acked >= 2 && baseRTT > 0 && b.minRTTMs-baseRTT >= rttThresh
		hardDrop := b.acked == 0 && b.sent >= 4
		stepLoss := b.sent >= 6 && (b.sent-b.acked) >= 3 && b.lossRate()-lossFloor >= sizeSplitLossStep
		lossDegraded := !policerBusy && linkRawLoss < 0.25 && (hardDrop || stepLoss)
		if rttDegraded || lossDegraded {
			degradedFound = true
			rttSplit = rttDegraded
			break
		}
		chosenIdx = i
	}

	prevCap := t.activeWireCeiling
	prevMTU := t.activeKCPMTU
	if !degradedFound {
		t.activeWireCeiling = 0
		t.activeKCPMTU = baseMTU
		t.activeBucket = sizeBucketCount - 1
		if prevCap == 0 {
			t.stableSweeps++
		} else {
			t.stableSweeps = 0
		}
		return 0, baseMTU, false, prevCap != 0
	}

	t.stableSweeps = 0
	ceiling := sizeBuckets[chosenIdx].maxWire
	fecExtra := 0
	if fecOn {
		fecExtra = config.FECHeaderOverhead + 2
	}
	newMTU := ceiling - wireOverhead - fecExtra - sizeProbeTLSExtra
	if newMTU < config.MinKCPMTU {
		newMTU = config.MinKCPMTU
	}
	if baseMTU > 0 && newMTU > baseMTU {
		newMTU = baseMTU
	}
	t.activeWireCeiling = ceiling
	t.activeKCPMTU = newMTU
	t.activeBucket = chosenIdx
	return ceiling, newMTU, rttSplit, prevCap != ceiling || prevMTU != newMTU
}

func (t *sizeProfileTracker) observePassive(wireBytes int, srttMs int32, now time.Time) {
	if srttMs <= 0 {
		return
	}
	if wireBytes <= sizeBuckets[1].maxWire {
		if t.passiveSmallAt.IsZero() || now.Sub(t.passiveSmallAt) > 15*time.Second || srttMs < t.passiveSmallMinRTT {
			t.passiveSmallMinRTT = srttMs
		}
		t.passiveSmallAt = now
	} else if wireBytes >= sizeBuckets[2].minWire {
		if t.passiveLargeAt.IsZero() || now.Sub(t.passiveLargeAt) > 15*time.Second || srttMs < t.passiveLargeMinRTT {
			t.passiveLargeMinRTT = srttMs
		}
		t.passiveLargeAt = now
	}
}

// EnableDropWindow toggles runtime packet-size drop-window shaping for addr's host.
func (p *PacedPacketConn) EnableDropWindow(addr net.Addr, enabled bool) {
	if addr == nil {
		return
	}
	hp := p.getPeer(addr).host
	hp.mu.Lock()
	if enabled && !hp.sizeProfile.enabled {
		hp.sizeProfile.firstEnabledAt = time.Now()
	} else if !enabled {
		hp.sizeProfile.firstEnabledAt = time.Time{}
		hp.sizeProfile.forceImmediate = false
	}
	hp.sizeProfile.enabled = enabled
	hp.mu.Unlock()
}

// DropWindowEnabled reports whether drop-window shaping is active for addr's host.
func (p *PacedPacketConn) DropWindowEnabled(addr net.Addr) bool {
	hp := p.findHost(addr)
	if hp == nil {
		return false
	}
	hp.mu.Lock()
	on := hp.sizeProfile.enabled
	hp.mu.Unlock()
	return on
}

// AdaptiveWireCeiling returns the active wire-length ceiling for addr (0 = unshaped).
func (p *PacedPacketConn) AdaptiveWireCeiling(addr net.Addr) int {
	hp := p.findHost(addr)
	if hp == nil {
		return 0
	}
	hp.mu.Lock()
	c := hp.sizeProfile.activeWireCeiling
	hp.mu.Unlock()
	return c
}

// AdaptiveKCPMTU returns the active adapted KCP MTU for addr (0 = unshaped).
func (p *PacedPacketConn) AdaptiveKCPMTU(addr net.Addr) int {
	hp := p.findHost(addr)
	if hp == nil {
		return 0
	}
	hp.mu.Lock()
	m := hp.sizeProfile.activeKCPMTU
	hp.mu.Unlock()
	return m
}

// ResetSizeProbeCooldown clears the probe cooldown so a fresh ladder runs immediately.
func (p *PacedPacketConn) ResetSizeProbeCooldown(addr net.Addr) {
	hp := p.findHost(addr)
	if hp == nil {
		return
	}
	hp.mu.Lock()
	hp.sizeProfile.initialSweep = false
	hp.sizeProfile.lastSweepAt = time.Time{}
	hp.sizeProfile.forceImmediate = true
	hp.mu.Unlock()
}

// HandleSizeProbeEcho ingests a decoded SizeProbeEcho control datagram.
func (p *PacedPacketConn) HandleSizeProbeEcho(addr net.Addr, raw []byte) {
	op, bucketIdx, probeID, txMonoMs, ok := decodeSizeProbe(raw)
	if !ok || op != sizeProbeOpEcho {
		return
	}
	hp := p.findHost(addr)
	if hp == nil {
		return
	}
	now := time.Now()
	nowMs := uint32(now.UnixMilli())
	rttMs := int32(nowMs - txMonoMs)
	if rttMs < 1 || rttMs > 10000 {
		rttMs = 1
	}
	hp.mu.Lock()
	hp.sizeProfile.recordEcho(bucketIdx, probeID, rttMs, now)
	ready := hp.sizeProfile.sweepReady(now)
	hp.mu.Unlock()
	if ready {
		p.finalizeSizeProbeForHost(hp, now)
	}
}

func (p *PacedPacketConn) finalizeSizeProbeForHost(hp *hostPacer, now time.Time) {
	baseMTU := p.cfgMTU
	if baseMTU <= 0 {
		baseMTU = config.DefaultKCPMTU
	}
	wireOH := wireOverheadForHost(hp.hostKey)
	var sessBuf [16]*kcp.UDPSession
	nSess := 0

	hp.mu.Lock()
	if !hp.sizeProfile.sweepInProgress {
		hp.mu.Unlock()
		return
	}
	wireCap, newMTU, rttSplit, changed := hp.sizeProfile.finalizeSweep(now, baseMTU, wireOH, p.fecEnabled, func() float64 {
		l := hp.rxRawLossEWMA
		if hp.peerRawLossValid && hp.peerRawLoss > l {
			l = hp.peerRawLoss
		}
		return l
	}(), hp.policerCapActive || hp.burstPolicer.episodeActive || hp.burstPolicer.detected)
	if changed {
		if wireCap > 0 && rttSplit {
			// Rebase RTT floor onto the fast lower bucket so BBR locks onto the fast path
			// without ever inflating an already-lower minSRTTMs observation.
			for i := 0; i <= hp.sizeProfile.activeBucket; i++ {
				if mr := hp.sizeProfile.lastBuckets[i].minRTTMs; mr >= 5 {
					if hp.minSRTTMs == 0 || mr < hp.minSRTTMs {
						hp.minSRTTMs = mr
						hp.minSRTTMsAtomic.Store(mr)
						hp.minSRTTAt = now
					}
					hp.sizeSplitFloorMs = mr
					hp.sizeSplitFloorAt = now
					break
				}
			}
		} else if wireCap == 0 {
			hp.sizeSplitFloorMs = 0
			hp.sizeSplitFloorAt = time.Time{}
		}
		for s := range hp.sessions {
			if nSess < len(sessBuf) {
				sessBuf[nSess] = s
				nSess++
			}
		}
	}
	hk := hp.hostKey
	hp.mu.Unlock()

	if !changed {
		return
	}
	if ps, ok := p.PacketConn.(transport.PacketSession); ok {
		ps.SetWirePayloadCap(wireCap)
	}
	for i := 0; i < nSess; i++ {
		if newMTU > 0 {
			sessBuf[i].SetMtu(newMTU)
		}
	}
	if fnPtr := p.logf.Load(); fnPtr != nil && *fnPtr != nil {
		(*fnPtr)("[drop-window] host=%s wire_cap=%dB kcp_mtu=%d", hk, wireCap, newMTU)
	}
}

// RunSizeProbeIfDue executes a lightweight 4-bucket probe ladder (6 probes/bucket)
// over native FrameKindDatagram SessionID=0 whenever enabled and due.
func (p *PacedPacketConn) RunSizeProbeIfDue(addr net.Addr) {
	hp := p.findHost(addr)
	if hp == nil {
		return
	}
	now := time.Now()
	hp.mu.Lock()
	if hp.sizeProfile.sweepInProgress && hp.sizeProfile.sweepReady(now) {
		hp.mu.Unlock()
		p.finalizeSizeProbeForHost(hp, now)
		return
	}
	allowAutoInitial := hp.bbrState != bbrStartup && !hp.policerCapActive && !hp.burstPolicer.episodeActive
	if !hp.sizeProfile.shouldStartSweep(now, allowAutoInitial) {
		hp.mu.Unlock()
		return
	}
	rttMs := hp.minSRTTMs
	if hp.lastSRTTMs > rttMs {
		rttMs = hp.lastSRTTMs
	}
	timeout := sizeProbeTimeout
	if rttMs > 0 {
		dyn := 24*10*time.Millisecond + 2*time.Duration(rttMs)*time.Millisecond + 300*time.Millisecond
		if dyn > timeout {
			timeout = dyn
		}
		if timeout > 3500*time.Millisecond {
			timeout = 3500 * time.Millisecond
		}
	}
	hp.sizeProfile.sweepTimeout = timeout
	plan := hp.sizeProfile.beginSweep(now)
	wireOH := wireOverheadForHost(hp.hostKey)
	hp.mu.Unlock()

	go func() {
		for _, step := range plan {
			if p.closed.Load() {
				return
			}
			req := encodeSizeProbeReq(step.bucketIdx, step.probeID, uint32(time.Now().UnixMilli()), wireOH)
			switch c := p.PacketConn.(type) {
			case transport.PacketSession:
				_, _ = c.WriteDatagram(transport.FrameKindDatagram, req)
			case transport.ServerPacketConn:
				_, _ = c.WriteDatagram(addr, transport.FrameKindDatagram, req)
			default:
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		time.Sleep(timeout)
		if !p.closed.Load() {
			p.finalizeSizeProbeForHost(hp, time.Now())
		}
	}()
}
