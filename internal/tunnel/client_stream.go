package tunnel

import (
	"context"
	"errors"
	"math"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtaci/smux"

	"kot/pkg/transport"
)

const (
	warmStreamMaxAge    = 25 * time.Second
	streamAutoStripeMax = 4 // cap reliable-stream (XHTTP/CF) auto-stripe below CF Worker isolate concurrency limits
)

type warmStreamEntry struct {
	pipes     []net.Conn
	loadFns   []func() int
	metricFns []func() PipeMetrics
	sessions  []*smux.Session
	conns     []transport.PacketSession
	streams   []transport.StreamSession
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
		var ss transport.StreamSession
		if i < len(e.streams) {
			ss = e.streams[i]
		}
		if e.pipes[i] == nil || e.sessions[i] == nil || e.sessions[i].IsClosed() || (e.conns[i] == nil && ss == nil) {
			return false
		}
		if e.conns[i] != nil {
			select {
			case <-e.conns[i].Done():
				return false
			default:
			}
			if e.conns[i].IsTLSMode() {
				thresh := effectiveSilentSuspectNoRx()
				if thresh <= 0 {
					thresh = slotSilentStallNoRx
				}
				if thresh > 0 {
					if lastRx := e.conns[i].LastAuthRxUnixNano(); lastRx > 0 && nowNs-lastRx >= int64(thresh) {
						e.conns[i].ProbeKeepalive()
						return false
					}
				}
			}
		} else if ss != nil {
			select {
			case <-ss.Done():
				return false
			default:
			}
		}
	}
	return true
}

func (e warmStreamEntry) incWarmCounts() {
	for _, sl := range e.slots {
		if sl != nil {
			sl.warmStreams.Add(1)
		}
	}
}

func (e warmStreamEntry) decWarmCounts() {
	for _, sl := range e.slots {
		if sl != nil {
			if sl.warmStreams.Add(-1) < 0 {
				sl.warmStreams.Store(0)
			}
		}
	}
}

func (e warmStreamEntry) closeAll() {
	for _, st := range e.pipes {
		if st != nil {
			_ = st.Close()
		}
	}
}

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

func warmPipeWorker(pipe net.Conn, failed *atomic.Bool, wg *sync.WaitGroup) {
	defer wg.Done()
	if !warmPipe(pipe) {
		failed.Store(true)
	}
}

func writeStripeHeaderWorker(pipe net.Conn, flowID uint64, total, idx uint8, failed *atomic.Bool, wg *sync.WaitGroup) {
	defer wg.Done()
	_ = pipe.SetWriteDeadline(time.Now().Add(3 * time.Second))
	if err := writeStripePipeHeader(pipe, flowID, total, idx); err != nil {
		failed.Store(true)
	}
	_ = pipe.SetWriteDeadline(time.Time{})
}

func writeStripeHeadersParallel(pipes []net.Conn, flowID uint64) bool {
	var hdrErr atomic.Bool
	var wg sync.WaitGroup
	total := uint8(len(pipes))
	for i := range pipes {
		wg.Add(1)
		go writeStripeHeaderWorker(pipes[i], flowID, total, uint8(i), &hdrErr, &wg)
	}
	wg.Wait()
	return !hdrErr.Load()
}

func (p *ClientPool) attachStripePolicies(sc *StripedConn, anchor *poolSlot) {
	if !p.stripeReinject.Load() || anchor == nil {
		return
	}
	sc.SetReinjectPolicy(p.makeReinjectPolicy(anchor))
	sc.SetInteractiveDupPolicy(p.makeInteractiveDupPolicy(anchor))
	sc.SetReinject(true)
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
			entry.incWarmCounts()
			select {
			case p.warmCh <- entry:
			case <-p.doneCh:
				entry.decWarmCounts()
				entry.closeAll()
				return
			default:
				entry.decWarmCounts()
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
			return min(min(n, target), autoStripeMax)
		}
	}
	return min(target, autoStripeMax)
}

func desiredLossStripePipes(cur int, loss, capMbps float64, srttMs int32) int {
	switch {
	case (loss >= 0.18 || (cur >= 8 && loss >= 0.13)) && capMbps >= 600:
		return 8
	case (loss >= 0.14 || (cur >= 6 && loss >= 0.10)) && capMbps >= 450:
		return 6
	case ((loss >= 0.10 || (cur >= 4 && loss >= 0.07)) && capMbps >= 300) ||
		((loss >= 0.03 || (cur >= 4 && loss >= 0.02)) && capMbps >= 400 && srttMs >= 100) ||
		(loss >= 0.18 && srttMs >= 120 && capMbps >= 150):
		return 4
	case (loss >= 0.06 && (capMbps == 0 || capMbps >= 150)) ||
		(loss >= 0.045 && capMbps >= 300) ||
		(srttMs >= 100 && capMbps >= 300) ||
		(loss >= 0.15 && srttMs >= 120 && capMbps >= 100):
		return 3
	case loss >= 0.045:
		if cur >= 3 && loss >= 0.055 && (capMbps == 0 || capMbps >= 120) {
			return 3
		}
		return 2
	case loss >= 0.025 && cur >= 2:
		return 2
	default:
		return 1
	}
}

func (p *ClientPool) desiredBWStripePipesLocked(serverAddr string, now time.Time, cur int, m HostAutoStripeMetrics, loss, refCap float64) (bwWant int, bwReverted bool) {
	if m.LiveRateMbps < 16.0 || refCap < 150 {
		return 1, false
	}
	evalWait := 3 * time.Second
	if m.SRTTMs > 500 {
		evalWait = min(time.Duration(m.SRTTMs)*6*time.Millisecond, 10*time.Second)
	}
	if p.bwStripePrevPipes > 0 && cur > p.bwStripePrevPipes {
		if now.Sub(p.bwStripeSteppedAt) < evalWait {
			return cur, false
		}
		if m.LiveRateMbps < p.bwStripePrevRateMbps*1.15 {
			p.bwStripeCeiling = p.bwStripePrevPipes
			p.bwStripeCeilingUntil = now.Add(60 * time.Second)
			bwWant = p.bwStripePrevPipes
			p.bwStripePrevPipes = 0
			p.bwStripePrevRateMbps = 0
			return bwWant, true
		}
		p.bwStripePrevPipes = 0
		p.bwStripePrevRateMbps = 0
	}

	bwCap := autoStripeMax
	switch {
	case refCap <= 200:
		bwCap = 3
		if m.SRTTMs >= 150 {
			bwCap = 4
		}
	case refCap <= 400:
		bwCap = 4
	case refCap <= 700:
		bwCap = 6
	}
	bwWant = cur
	if p.bwStripeCeiling > 0 && bwWant > p.bwStripeCeiling {
		bwWant = p.bwStripeCeiling
	}
	util := m.LiveRateMbps / refCap
	allowBWExpand := (m.SRTTMs >= 80 || loss < 0.02) && !(cur >= 4 && m.LiveRateMbps < 28.0)
	if m.SharedBottleneck && loss < 0.02 && m.SRTTMs < 90 {
		allowBWExpand = false
	}
	stepCooldown := 4 * time.Second
	if m.SRTTMs > 500 {
		stepCooldown = min(time.Duration(m.SRTTMs)*5*time.Millisecond, 8*time.Second)
	}
	if allowBWExpand && util < 0.55 &&
		cur < bwCap &&
		(p.bwStripeCeiling == 0 || cur < p.bwStripeCeiling) &&
		(p.bwStripeSteppedAt.IsZero() || now.Sub(p.bwStripeSteppedAt) >= stepCooldown) {
		perPipe := m.LiveRateMbps / float64(cur)
		estNeed := int(math.Ceil((refCap * 0.75) / perPipe))
		if m.SRTTMs < 80 && estNeed > 3 {
			estNeed = 3
		}
		if estNeed > bwCap {
			estNeed = bwCap
		}
		if p.bwStripeCeiling > 0 && estNeed > p.bwStripeCeiling {
			estNeed = p.bwStripeCeiling
		}
		if estNeed > cur {
			if stepped := nextAutoStripeStep(cur, estNeed, m.SRTTMs >= 100 && refCap >= 300); stepped > cur {
				p.bwStripePrevPipes = cur
				p.bwStripePrevRateMbps = m.LiveRateMbps
				p.bwStripeSteppedAt = now
				bwWant = stepped
				p.noteStripeProbe(serverAddr)
			}
		}
	}
	return bwWant, false
}

func (p *ClientPool) hostAutoStripeMetrics(serverAddr string) (HostAutoStripeMetrics, bool) {
	if m := p.hostPacers.AutoStripeMetrics(serverAddr); m.HasSample {
		return m, false
	}
	if p.streamMetrics != nil {
		return p.streamMetrics.AutoStripeMetrics(serverAddr), true
	}
	return HostAutoStripeMetrics{}, false
}

func (p *ClientPool) noteStripeProbe(serverAddr string) {
	p.hostPacers.NoteStripeProbe(serverAddr)
	if p.streamMetrics != nil {
		p.streamMetrics.NoteStripeProbe(serverAddr)
	}
}

func (p *ClientPool) activeStripeConns() int {
	cfg := p.currentCfg()
	if !cfg.AutoStripeEnabled() {
		return min(min(int(cfg.StripeConns), len(p.slots)), stripeMaxPipes)
	}
	serverAddr := p.currentServerAddr()
	m, fromStream := p.hostAutoStripeMetrics(serverAddr)
	loss := max(m.RawLoss, m.TxLoss)
	capMbps := m.WireCapMbps
	srttMs := m.SRTTMs
	now := time.Now()

	p.autoStripeMu.Lock()
	defer p.autoStripeMu.Unlock()

	cur := max(int(p.curAutoStripe.Load()), 1)
	if !p.bwStripeCeilingUntil.IsZero() && !now.Before(p.bwStripeCeilingUntil) {
		p.bwStripeCeiling = 0
		p.bwStripeCeilingUntil = time.Time{}
	}

	refCap := m.MaxCapMbps
	if refCap <= 0 {
		refCap = capMbps
	}
	refCap = min(refCap, 1000)

	want := 1
	bwReverted := false
	if !m.HasSample || m.Congested || m.Interactive || (capMbps > 0 && capMbps < 80) {
		p.bwStripePrevPipes = 0
		p.bwStripePrevRateMbps = 0
	} else {
		lossWant := desiredLossStripePipes(cur, loss, capMbps, srttMs)
		// Step loss-driven expansion gradually once already multi-piped (cur >= 2),
		// and also from cur == 1 on UDP transport (1->3->4->6->8) so a single UDP
		// loss spike never blasts 7 simultaneous handshakes into an ISP flood policer.
		isUDP := p.isUDPTransport()
		if lossWant > cur && (cur >= 2 || isUDP) {
			lossWant = nextAutoStripeStep(cur, lossWant, srttMs >= 100 && refCap >= 300)
		}
		var bwWant int
		bwWant, bwReverted = p.desiredBWStripePipesLocked(serverAddr, now, cur, m, loss, refCap)
		want = max(lossWant, bwWant)
		if isUDP && want > cur && p.bwStripeSteppedAt != now {
			// Avoid immediate double-stepping (e.g. 1->3 then 3->4 in the same second)
			// when lossWant just expanded on UDP.
			p.bwStripeSteppedAt = now
		}
	}

	maxPipes := autoStripeMax
	if fromStream {
		maxPipes = min(maxPipes, streamAutoStripeMax)
	}
	want = min(min(want, len(p.slots)), maxPipes)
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
			p.logf("[auto-stripe] node=%s pipes=%d->%d (loss=%.1f%%, rate=%.0f/%.0f Mbps, srtt=%dms, congested=%v)",
				serverAddr, cur, want, loss*100, m.LiveRateMbps, refCap, srttMs, m.Congested)
		}
	}
	return want
}

func (p *ClientPool) makeReinjectPolicy(slot *poolSlot) func() (bool, time.Duration) {
	return func() (bool, time.Duration) {
		slot.mu.Lock()
		paced := slot.paced
		var addr net.Addr
		if slot.pktSess != nil {
			addr = slot.pktSess.RemoteAddr()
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
		if slot.pktSess != nil {
			addr = slot.pktSess.RemoteAddr()
		}
		slot.mu.Unlock()
		if paced == nil || addr == nil {
			return false
		}
		return paced.InteractiveDupPolicy(addr)
	}
}

func (p *ClientPool) singleSlotLimit() int {
	cfg := p.currentCfg()
	if cfg.AutoStripeEnabled() {
		return clampInt(cfg.ConnNum, 1, len(p.slots))
	}
	return len(p.slots)
}

func (p *ClientPool) buildSingleWarmEntry() (warmStreamEntry, bool) {
	poolLen := p.singleSlotLimit()
	baseIdx := int(p.rr.Add(1)-1) % poolLen
	for pass := 0; pass < 2; pass++ {
		for step := 0; step < poolLen; step++ {
			slot := p.slots[(baseIdx+step)%poolLen]
			var (
				st       net.Conn
				loadFn   func() int
				metricFn func() PipeMetrics
				ss       *smux.Session
				fc       transport.PacketSession
				ok       bool
			)
			if pass == 0 {
				st, loadFn, metricFn, ss, fc, ok = slot.tryOpenFreshExistingStream()
			} else {
				st, loadFn, metricFn, ss, fc, ok = slot.tryOpenExistingStream()
			}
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
				conns:     []transport.PacketSession{fc},
				streams:   []transport.StreamSession{slot.streamSession()},
				slots:     []*poolSlot{slot},
				createdAt: time.Now(),
			}, true
		}
	}
	return warmStreamEntry{}, false
}

func (p *ClientPool) buildWarmEntry() (warmStreamEntry, bool) {
	stripeN := p.activeStripeConns()
	if stripeN < 2 || len(p.slots) < 2 {
		return p.buildSingleWarmEntry()
	}
	stripeN = min(min(stripeN, len(p.slots)), stripeMaxPipes)

	autoStripe := p.currentCfg().AutoStripeEnabled()
	if autoStripe {
		cleanCount, busyCount, unhealthyCount := 0, 0, 0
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
	if !autoStripe {
		baseIdx = int(p.rr.Add(1)-1) % len(p.slots)
	}
	warmBestTier := 0
	warmMixedTier := false
	for i := 0; i < stripeN; i++ {
		t := p.slots[(baseIdx+i)%len(p.slots)].tier()
		if t <= 0 {
			continue
		}
		if warmBestTier == 0 {
			warmBestTier = t
		} else if t != warmBestTier {
			warmMixedTier = true
			if t < warmBestTier {
				warmBestTier = t
			}
		}
	}
	if warmMixedTier {
		go p.drainWorseTierSlots(nil, warmBestTier)
		return warmStreamEntry{}, false
	}
	entry := warmStreamEntry{
		pipes:     make([]net.Conn, stripeN),
		loadFns:   make([]func() int, stripeN),
		metricFns: make([]func() PipeMetrics, stripeN),
		sessions:  make([]*smux.Session, stripeN),
		conns:     make([]transport.PacketSession, stripeN),
		streams:   make([]transport.StreamSession, stripeN),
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
		entry.streams[i] = slot.streamSession()
		entry.slots[i] = slot
	}

	var warmErr atomic.Bool
	var wg sync.WaitGroup
	for i := 0; i < stripeN; i++ {
		wg.Add(1)
		go warmPipeWorker(entry.pipes[i], &warmErr, &wg)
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
		entry.decWarmCounts()
		if len(entry.pipes) != wantCount || !entry.isValid(warmStreamMaxAge) || (p.currentCfg().AutoStripeEnabled() && entry.hasBusySlot()) {
			entry.closeAll()
			continue
		}
		p.kickWarm()
		if wantCount < 2 {
			return entry.pipes[0], true
		}
		if !writeStripeHeadersParallel(entry.pipes, randomFlowID()) {
			entry.closeAll()
			return nil, false
		}
		sc := NewStripedConnWithMetrics(entry.pipes, entry.loadFns, entry.metricFns)
		p.attachStripePolicies(sc, p.slots[0])
		return sc, true
	}
}

type slotOpenResult struct {
	pipe     net.Conn
	loadFn   func() int
	metricFn func() PipeMetrics
	slot     *poolSlot
	ok       bool
}

// selectSameTierResults ensures every pipe in a StripedConn belongs to the same
// transport tier (preferring the lowest non-zero tier when mixed), closing any
// mismatched pipes and reporting the winning tier if a mismatch was detected.
func selectSameTierResults(results []slotOpenResult) (kept []slotOpenResult, bestTier int, hadMismatch bool) {
	kept = make([]slotOpenResult, 0, len(results))
	for _, r := range results {
		if !r.ok || r.slot == nil {
			continue
		}
		if t := r.slot.tier(); t > 0 && (bestTier == 0 || t < bestTier) {
			bestTier = t
		}
	}
	for _, r := range results {
		if !r.ok {
			continue
		}
		if bestTier > 0 && r.slot != nil {
			if t := r.slot.tier(); t > 0 && t != bestTier {
				hadMismatch = true
				_ = r.pipe.Close()
				continue
			}
		}
		kept = append(kept, r)
	}
	return kept, bestTier, hadMismatch
}

func openExistingSlotWorker(slot *poolSlot, dst *slotOpenResult, wg *sync.WaitGroup) {
	defer wg.Done()
	if st, loadFn, metricFn, _, _, ok := slot.tryOpenExistingStream(); ok {
		*dst = slotOpenResult{pipe: st, loadFn: loadFn, metricFn: metricFn, slot: slot, ok: true}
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
	results := make([]slotOpenResult, len(idxs))
	var wg sync.WaitGroup
	for i, idx := range idxs {
		wg.Add(1)
		go openExistingSlotWorker(p.slots[idx], &results[i], &wg)
	}
	wg.Wait()

	kept, bestTier, hadMismatch := selectSameTierResults(results)
	if hadMismatch && bestTier > 0 {
		go p.drainWorseTierSlots(nil, bestTier)
	}
	pipes := make([]net.Conn, 0, len(kept))
	loadFns := make([]func() int, 0, len(kept))
	metricFns := make([]func() PipeMetrics, 0, len(kept))
	succSlots := make([]*poolSlot, 0, len(kept))
	for _, r := range kept {
		pipes = append(pipes, r.pipe)
		loadFns = append(loadFns, r.loadFn)
		metricFns = append(metricFns, r.metricFn)
		succSlots = append(succSlots, r.slot)
	}
	if len(pipes) == 0 {
		return nil, false
	}
	if len(pipes) == 1 {
		return pipes[0], true
	}
	if !writeStripeHeadersParallel(pipes, randomFlowID()) {
		for _, st := range pipes {
			_ = st.Close()
		}
		return nil, false
	}
	sc := NewStripedConnWithMetrics(pipes, loadFns, metricFns)
	p.attachStripePolicies(sc, succSlots[0])
	return sc, true
}

func sortSlotIdxsByScore(idxs, scores []int) {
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

func (p *ClientPool) wrapElasticSinglePipe(slotIdx int, st net.Conn, loadFn func() int, metricFn func() PipeMetrics) net.Conn {
	if !p.currentCfg().AutoStripeEnabled() || !p.elasticStripeCap.Load() || len(p.slots) < 2 {
		return st
	}
	flowID := randomFlowID()
	if err := writeStripePipeHeader(st, flowID, 1, 0); err != nil {
		return st
	}
	var lf []func() int
	if loadFn != nil {
		lf = []func() int{loadFn}
	}
	var mf []func() PipeMetrics
	if metricFn != nil {
		mf = []func() PipeMetrics{metricFn}
	}
	sc := NewStripedConnWithMetrics([]net.Conn{st}, lf, mf)
	sc.flowID = flowID
	p.attachStripePolicies(sc, p.slots[slotIdx])
	var usedSlots sync.Mutex
	joined := map[int]bool{slotIdx: true}
	anchorTier := p.slots[slotIdx].tier()
	sc.SetElasticGrowHook(func(conn *StripedConn) {
		if p.isClosed() {
			return
		}
		want := min(p.activeStripeConns(), len(p.slots))
		if want <= conn.PipeCount() {
			return
		}
		for i, sl := range p.slots {
			if conn.PipeCount() >= want {
				break
			}
			usedSlots.Lock()
			already := joined[i]
			usedSlots.Unlock()
			if already || sl.draining.Load() {
				continue
			}
			if anchorTier > 0 {
				if slTier := sl.tier(); slTier > 0 && slTier != anchorTier {
					continue
				}
			}
			newSt, newLF, newMF, _, _, ok := sl.tryOpenExistingStream()
			if !ok {
				continue
			}
			if err := writeStripeJoinHeader(newSt, flowID); err != nil {
				_ = newSt.Close()
				continue
			}
			if !conn.AddPipe(newSt, newLF, newMF) {
				_ = newSt.Close()
				return
			}
			usedSlots.Lock()
			joined[i] = true
			usedSlots.Unlock()
		}
	})
	return sc
}

func (p *ClientPool) openSinglePipeStream(ctx context.Context) (net.Conn, error) {
	if p.currentCfg().AutoStripeEnabled() && len(p.slots) >= 2 {
		slot0Healthy, slot0Busy, slot0Score := p.slots[0].inspectForBulk(true)
		if slot0Healthy && slot0Busy {
			express := p.slots[1]
			eh, eb, es := express.inspect()
			if eh && (!eb || es < slot0Score) {
				if st, lf, mf, _, _, ok := express.tryOpenExistingStream(); ok {
					p.kickWarm()
					return p.wrapElasticSinglePipe(1, st, lf, mf), nil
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
	if p.slots[idx].isSilentSuspect() {
		// Selected slot has had no RX for >= slotSuspectNoRx (already triggered an
		// async keepalive probe). Prefer any proven-fresh sibling slot before
		// risking a 28s stall on a silently blackholed 5-tuple.
		for off := 1; off < len(p.slots); off++ {
			candIdx := (idx + off) % len(p.slots)
			if st, lf, mf, _, _, ok := p.slots[candIdx].tryOpenFreshExistingStream(); ok {
				p.kickWarm()
				return p.wrapElasticSinglePipe(candIdx, st, lf, mf), nil
			}
		}
		if len(p.slots) >= 2 {
			p.kickDialSlots(2)
		}
	}
	st, lf, mf, err := p.openSlotStream(ctx, p.slots[idx])
	if err == nil {
		p.kickWarm()
		return p.wrapElasticSinglePipe(idx, st, lf, mf), nil
	}
	return st, err
}

func (p *ClientPool) tryOpenAutoStripeFastPath(ctx context.Context, stripeN int) (conn net.Conn, handled bool, err error) {
	type slotSnap struct {
		healthy  bool
		busy     bool
		suspect  bool
		stalled  bool
		score    int
		nStreams int
		loss     float64
	}
	snaps := make([]slotSnap, stripeN)
	scores := make([]int, stripeN)
	streamCounts := make([]int, stripeN)
	minLoss := 1.0
	for i := 0; i < stripeN; i++ {
		healthy, busy, suspect, score, nStreams := p.slots[i].inspectWithState(true)
		if !healthy {
			continue
		}
		stalled, sloss := p.slots[i].stripeHealthMetrics()
		snaps[i] = slotSnap{
			healthy:  true,
			busy:     busy,
			suspect:  suspect,
			stalled:  stalled,
			score:    score,
			nStreams: nStreams,
			loss:     sloss,
		}
		if !stalled && sloss < minLoss {
			minLoss = sloss
		}
	}
	freshCleanIdxs := make([]int, 0, stripeN)
	suspectCleanIdxs := make([]int, 0, stripeN)
	freshBusyIdxs := make([]int, 0, stripeN)
	suspectBusyIdxs := make([]int, 0, stripeN)
	unhealthyCount := 0
	for i := 0; i < stripeN; i++ {
		sn := snaps[i]
		// ECF/BLEST relative outlier rejection: always exclude stalled slots,
		// and exclude high-loss slots only when significantly worse than the
		// healthiest sibling (never collapse all pipes under uniform link loss).
		lossOutlier := sn.loss >= 0.35 && sn.loss >= minLoss+0.15
		if !sn.healthy || sn.stalled || lossOutlier {
			unhealthyCount++
			continue
		}
		scores[i] = sn.score
		streamCounts[i] = sn.nStreams
		if sn.busy {
			if sn.suspect {
				suspectBusyIdxs = append(suspectBusyIdxs, i)
			} else {
				freshBusyIdxs = append(freshBusyIdxs, i)
			}
		} else if sn.suspect {
			suspectCleanIdxs = append(suspectCleanIdxs, i)
		} else {
			freshCleanIdxs = append(freshCleanIdxs, i)
		}
	}
	cleanIdxs := freshCleanIdxs
	if len(cleanIdxs) == 0 {
		cleanIdxs = suspectCleanIdxs
	}
	busyIdxs := freshBusyIdxs
	if len(busyIdxs) == 0 {
		busyIdxs = suspectBusyIdxs
	}
	if unhealthyCount > 0 {
		p.kickDialSlots(stripeN)
	}
	if len(busyIdxs) > 0 && len(cleanIdxs) > 0 {
		if stripeN >= len(p.slots) && p.expressSlot != nil {
			if eh, _, _ := p.expressSlot.inspect(); !eh {
				p.kickDialExpress()
			}
		}
		if !(stripeN >= 4 && len(cleanIdxs) == 1 && streamCounts[cleanIdxs[0]] >= 2) {
			sortSlotIdxsByScore(cleanIdxs, scores)
			if st, ok := p.openStreamsOnSlots(cleanIdxs); ok {
				p.kickWarm()
				return st, true, nil
			}
		}
		allIdxs := append(cleanIdxs, busyIdxs...)
		sortSlotIdxsByScore(allIdxs, scores)
		if st, ok := p.openStreamsOnSlots(allIdxs); ok {
			p.kickWarm()
			return st, true, nil
		}
		return nil, false, nil
	}
	if len(busyIdxs) > 0 {
		var express *poolSlot
		if stripeN < len(p.slots) {
			express = p.slots[stripeN]
		} else {
			express = p.expressSlot
		}
		if express != nil {
			eh, eb, esus, _, eStreams := express.inspectWithState(false)
			if eh && !eb && !esus && eStreams < 2 {
				if st, _, _, _, _, ok := express.tryOpenExistingStream(); ok {
					p.kickWarm()
					return st, true, nil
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
			return st, true, nil
		}
		return nil, false, nil
	}
	if len(freshCleanIdxs) == stripeN {
		if st, ok := p.popWarmStream(stripeN); ok {
			return st, true, nil
		}
	}
	if len(cleanIdxs) >= 1 {
		sortSlotIdxsByScore(cleanIdxs, scores)
		if st, ok := p.openStreamsOnSlots(cleanIdxs); ok {
			p.kickWarm()
			return st, true, nil
		}
	}
	st, _, _, dialErr := p.openSlotStream(ctx, p.slots[0])
	if dialErr == nil {
		p.kickDialSlots(stripeN)
		p.kickWarm()
	}
	return st, true, dialErr
}

func (p *ClientPool) openSlotStreamWorker(ctx context.Context, slot *poolSlot, delay time.Duration, dst *slotOpenResult, errOut *error, wg *sync.WaitGroup) {
	defer wg.Done()
	if delay > 0 {
		select {
		case <-ctx.Done():
			*errOut = ctx.Err()
			return
		case <-p.doneCh:
			*errOut = ErrPoolClosed
			return
		case <-time.After(delay):
		}
	}
	st, loadFn, metricFn, err := p.openSlotStream(ctx, slot)
	if err != nil {
		*errOut = err
		return
	}
	*dst = slotOpenResult{pipe: st, loadFn: loadFn, metricFn: metricFn, slot: slot, ok: true}
}

func (s *poolSlot) stripeHealthMetrics() (stalled bool, loss float64) {
	if !s.hasSession.Load() {
		return false, 0
	}
	s.mu.Lock()
	paced := s.paced
	var addr string
	if s.pktSess != nil && s.pktSess.RemoteAddr() != nil {
		addr = s.pktSess.RemoteAddr().String()
	}
	s.mu.Unlock()
	if paced == nil || addr == "" {
		return false, 0
	}
	m := paced.PeerPipeMetrics(addr)
	return m.Stalled, m.LossRate
}

func (s *poolSlot) isDegradedForStripe() bool {
	stalled, loss := s.stripeHealthMetrics()
	return stalled || loss >= 0.35
}

// OpenStream opens a multiplexed smux stream, dialing or reconnecting Fake-TCP+KCP slot(s) as needed.
func (p *ClientPool) OpenStream(ctx context.Context) (net.Conn, error) {
	if p.isClosed() {
		return nil, ErrPoolClosed
	}
	p.touchUserActivity()
	stripeN := p.activeStripeConns()
	if stripeN < 2 || len(p.slots) < 2 {
		return p.openSinglePipeStream(ctx)
	}
	stripeN = min(min(stripeN, len(p.slots)), stripeMaxPipes)

	autoStripe := p.currentCfg().AutoStripeEnabled()
	if autoStripe {
		if st, handled, err := p.tryOpenAutoStripeFastPath(ctx, stripeN); handled {
			return st, err
		}
	}
	if st, ok := p.popWarmStream(stripeN); ok {
		return st, nil
	}

	baseIdx := 0
	if !autoStripe {
		baseIdx = int(p.rr.Add(1)-1) % len(p.slots)
	}
	freshSlots := make([]*poolSlot, 0, stripeN)
	fallbackSlots := make([]*poolSlot, 0, stripeN)
	for i := 0; i < len(p.slots); i++ {
		sl := p.slots[(baseIdx+i)%len(p.slots)]
		if sl.draining.Load() {
			continue
		}
		if len(fallbackSlots) < stripeN {
			fallbackSlots = append(fallbackSlots, sl)
		}
		if !sl.isSilentSuspect() && !sl.isDegradedForStripe() && len(freshSlots) < stripeN {
			freshSlots = append(freshSlots, sl)
		}
	}
	chosenSlots := freshSlots
	if len(chosenSlots) == 1 {
		// All other candidate slots are silent-suspect (and have already been
		// probed asynchronously). Dispatch directly on the proven-fresh slot
		// instead of bonding a blackholed 5-tuple that would stall the request.
		st, _, _, err := p.openSlotStream(ctx, chosenSlots[0])
		if err == nil {
			p.kickWarm()
			return st, nil
		}
	}
	if len(chosenSlots) < 2 {
		chosenSlots = fallbackSlots
	}
	if len(chosenSlots) < 2 {
		chosenSlots = chosenSlots[:0]
		for i := 0; i < stripeN; i++ {
			chosenSlots = append(chosenSlots, p.slots[(baseIdx+i)%len(p.slots)])
		}
	}

	useN := len(chosenSlots)
	results := make([]slotOpenResult, useN)
	errs := make([]error, useN)
	staggerUDP := p.isUDPTransport()
	coldIdx := 0

	var wg sync.WaitGroup
	for i := 0; i < useN; i++ {
		var delay time.Duration
		if staggerUDP && !chosenSlots[i].hasSession.Load() {
			delay = time.Duration(coldIdx) * 35 * time.Millisecond
			coldIdx++
		}
		wg.Add(1)
		go p.openSlotStreamWorker(ctx, chosenSlots[i], delay, &results[i], &errs[i], &wg)
	}
	wg.Wait()

	kept, bestTier, hadMismatch := selectSameTierResults(results)
	if hadMismatch && bestTier > 0 {
		go p.drainWorseTierSlots(nil, bestTier)
	}
	pipes := make([]net.Conn, 0, len(kept))
	loadFns := make([]func() int, 0, len(kept))
	metricFns := make([]func() PipeMetrics, 0, len(kept))
	succSlots := make([]*poolSlot, 0, len(kept))
	var firstErr error
	for _, err := range errs {
		if err != nil {
			firstErr = err
			break
		}
	}
	for _, r := range kept {
		pipes = append(pipes, r.pipe)
		loadFns = append(loadFns, r.loadFn)
		metricFns = append(metricFns, r.metricFn)
		succSlots = append(succSlots, r.slot)
	}
	if len(pipes) == 0 {
		if firstErr == nil {
			firstErr = errors.New("no stripe slots available")
		}
		return nil, firstErr
	}
	if len(pipes) < useN {
		// Partial success (e.g. ISP UDP policer dropped 1 of 4 cold handshakes):
		// degrade gracefully to the succeeded pipes and redial the rest asynchronously.
		p.kickDialSlots(stripeN)
	}
	if len(pipes) == 1 {
		p.kickWarm()
		return pipes[0], nil
	}
	if !writeStripeHeadersParallel(pipes, randomFlowID()) {
		for _, st := range pipes {
			_ = st.Close()
		}
		return nil, errors.New("stripe pipe header write failed")
	}
	sc := NewStripedConnWithMetrics(pipes, loadFns, metricFns)
	p.attachStripePolicies(sc, succSlots[0])
	p.kickWarm()
	return sc, nil
}
