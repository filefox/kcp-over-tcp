package tunnel

import (
	"context"
	"time"

	kcp "github.com/xtaci/kcp-go/v5"
	"github.com/xtaci/smux"

	"kot/pkg/transport"
)

const maxDrainingSessions = 16

type drainingSlotSession struct {
	pktSess    transport.PacketSession
	streamSess transport.StreamSession
	paced      *PacedPacketConn
	kcpSess    *kcp.UDPSession
	smuxSess   *smux.Session
	since      time.Time
}

func (d *drainingSlotSession) isTransportDead() bool {
	if d.pktSess != nil {
		select {
		case <-d.pktSess.Done():
			return true
		default:
		}
	}
	if d.streamSess != nil {
		select {
		case <-d.streamSess.Done():
			return true
		default:
		}
	}
	if d.kcpSess != nil && d.kcpSess.GetTelemetry().DeadLink {
		return true
	}
	return false
}

func (d *drainingSlotSession) close() {
	if d.smuxSess != nil {
		_ = d.smuxSess.Close()
		d.smuxSess = nil
	}
	if d.kcpSess != nil {
		_ = d.kcpSess.Close()
		d.kcpSess = nil
	}
	if d.paced != nil {
		d.paced.stopGC()
		d.paced = nil
	}
	if d.pktSess != nil {
		_ = d.pktSess.Close()
		d.pktSess = nil
	}
	if d.streamSess != nil {
		_ = d.streamSess.Close()
		d.streamSess = nil
	}
}

func (p *ClientPool) scheduleSlotHop(now time.Time) (hopAt time.Time, byteLimit uint64) {
	cfg := p.currentCfg()
	lo := cfg.PortHop.MinInterval
	hi := cfg.PortHop.MaxInterval
	if lo <= 0 {
		lo = 20 * time.Second
	}
	if hi < lo {
		hi = lo
	}
	dur := lo
	if hi > lo {
		dur += time.Duration(cryptoRandIntn(int((hi-lo)/time.Millisecond)+1)) * time.Millisecond
	}
	hopAt = now.Add(dur)
	mb := cfg.PortHop.MaxBytesMB
	if mb <= 0 {
		mb = 128
	}
	baseBytes := uint64(mb) * 1024 * 1024
	jitter := uint64(75 + cryptoRandIntn(51)) // 75%..125%
	byteLimit = (baseBytes * jitter) / 100
	return hopAt, byteLimit
}

func (p *ClientPool) enqueueDrainingSession(ds drainingSlotSession) {
	if ds.smuxSess == nil || ds.smuxSess.IsClosed() || ds.smuxSess.NumStreams() == 0 {
		ds.close()
		return
	}
	p.drainingMu.Lock()
	p.drainingList = append(p.drainingList, ds)
	p.drainingMu.Unlock()
}

func (p *ClientPool) drainingCount() int {
	p.drainingMu.Lock()
	n := len(p.drainingList)
	p.drainingMu.Unlock()
	return n
}

func (p *ClientPool) reapDrainingSessions(now time.Time) {
	p.drainingMu.Lock()
	if len(p.drainingList) == 0 {
		p.drainingMu.Unlock()
		return
	}
	keep := p.drainingList[:0]
	var toClose []drainingSlotSession
	for _, ds := range p.drainingList {
		// Never force-kill a healthy draining session while it still carries
		// active long-lived streams (e.g. WebSocket/SSE/SSH). smux's own
		// keepalive timeout (45s) and watchSlotSessionClose close dead peers.
		if ds.smuxSess == nil || ds.smuxSess.IsClosed() || ds.smuxSess.NumStreams() == 0 || ds.isTransportDead() {
			toClose = append(toClose, ds)
			continue
		}
		keep = append(keep, ds)
	}
	// Hard safety cap against unbounded draining backlog (e.g. repeated network
	// rebinds): only if we exceed 2*maxDrainingSessions, evict oldest entries
	// that have already outlived slotDrainAbortAfter.
	hardCap := maxDrainingSessions * 2
	if len(keep) > hardCap {
		trimmed := keep[:0]
		excess := len(keep) - hardCap
		for _, ds := range keep {
			if excess > 0 && now.Sub(ds.since) >= slotDrainAbortAfter {
				toClose = append(toClose, ds)
				excess--
				continue
			}
			trimmed = append(trimmed, ds)
		}
		keep = trimmed
	}
	p.drainingList = keep
	p.drainingMu.Unlock()
	for _, ds := range toClose {
		ds.close()
	}
}

func (p *ClientPool) closeAllDrainingSessions() {
	p.drainingMu.Lock()
	all := p.drainingList
	p.drainingList = nil
	p.drainingMu.Unlock()
	for _, ds := range all {
		ds.close()
	}
}

// maybeHopPorts checks active slots for time/byte-triggered port hopping.
// Supports both zero-downtime in-place HopPort (UDP/H3-Masquerade) and
// make-before-break replacement (Fake-TCP) with zero dropped streams.
func (p *ClientPool) maybeHopPorts(ctx context.Context, now time.Time) {
	cfg := p.currentCfg()
	target := p.target.Load()
	if p.isClosed() || target == nil || target.ports == nil {
		return
	}
	if !p.isRecentlyUsed(now.UnixNano(), time.Duration(p.idleShrinkAfter.Load())) {
		return
	}
	totalPorts := target.ports.TotalPorts()
	if totalPorts < 2 || !cfg.PortHop.EffectiveEnabled(totalPorts) {
		return
	}
	for _, slot := range p.slots {
		if p.isClosed() {
			return
		}
		p.maybeHopSingleSlot(ctx, target, slot, now)
	}
}

func (p *ClientPool) maybeHopSingleSlot(ctx context.Context, target *poolTarget, slot *poolSlot, now time.Time) {
	slot.mu.Lock()
	if !slot.isHealthyLocked() || slot.draining.Load() || slot.hopping.Load() {
		slot.mu.Unlock()
		return
	}
	if slot.hopAt.IsZero() {
		slot.hopAt, slot.hopByteLimit = p.scheduleSlotHop(now)
		slot.mu.Unlock()
		return
	}
	dueTime := !now.Before(slot.hopAt)
	dueBytes := slot.hopByteLimit > 0 && slot.hopBytes.Load() >= slot.hopByteLimit
	if !dueTime && !dueBytes {
		slot.mu.Unlock()
		return
	}
	curPort := slot.port
	pktSess := slot.pktSess
	// Stream-based transports (Tier-3 XHTTP / Cloudflare dynamic origin) do not
	// benefit from UDP/Fake-TCP server_ports hopping; hopping them across
	// server_ports churns live streams and causes Tier-1/Tier-3 flapping.
	if slot.streamSess != nil || pktSess == nil {
		slot.mu.Unlock()
		return
	}
	curTier := transport.TierForName(slot.caps.Name)
	canInPlace := slot.caps.SupportsPortHop
	// For make-before-break transports (Fake-TCP), defer proactive hopping when
	// draining sessions already hold long-lived streams at the cap so we never
	// accumulate unbounded sockets or force-cut active WebSocket/SSH streams.
	if !canInPlace && p.drainingCount() >= maxDrainingSessions {
		slot.hopAt, slot.hopByteLimit = p.scheduleSlotHop(now)
		slot.mu.Unlock()
		return
	}
	slot.hopping.Store(true)
	slot.mu.Unlock()

	defer slot.hopping.Store(false)

	hopCands := target.ports.pickHopCandidates(curPort, 3, now)
	if len(hopCands) == 0 {
		return
	}
	nextPort := hopCands[0]
	if nextPort == 0 || nextPort == curPort {
		return
	}

	// Fast path: in-place UDP socket/remote port migration (zero reconnect, zero drain).
	if canInPlace {
		hctx, cancel := context.WithTimeout(ctx, 4*time.Second)
		err := pktSess.HopPort(hctx, nextPort)
		cancel()
		if err == nil {
			target.ports.recordSuccess(nextPort, now)
			slot.mu.Lock()
			if !p.isClosed() && slot.pktSess == pktSess {
				slot.port = nextPort
				slot.hopBytes.Store(0)
				slot.hopAt, slot.hopByteLimit = p.scheduleSlotHop(time.Now())
			}
			slot.mu.Unlock()
			p.logf("[port-hop] node=%s slot[%d] in-place hop %d -> %d", p.currentServerAddr(), slot.slotIdx, curPort, nextPort)
			return
		}
		target.ports.recordFail(nextPort, now)
		// In-place HopPort failed (e.g. port unreachable for UDP); keep the healthy
		// current session instead of tearing it down to fall back to another tier.
		slot.mu.Lock()
		if !p.isClosed() && slot.pktSess == pktSess {
			slot.hopAt, slot.hopByteLimit = p.scheduleSlotHop(time.Now())
		}
		slot.mu.Unlock()
		return
	}

	// Make-Before-Break path (Fake-TCP): dial the replacement session on the same
	// (or better) transport tier only — never falling back to UDP/XHTTP or mutating
	// sticky transport state when a hop port is blocked (e.g. transparent proxy on :8443).
	dctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	var (
		res     *transport.DialResult
		dialRTT time.Duration
	)
	for _, candPort := range hopCands {
		if dctx.Err() != nil {
			break
		}
		dialStart := time.Now()
		candRes, err := p.dialTargetPortMaxTier(dctx, target, candPort, curTier)
		dialRTT = time.Since(dialStart)
		if err != nil {
			target.ports.recordFail(candPort, time.Now())
			continue
		}
		// Defensive check in case a custom dialer does not implement TierDialer.
		newTier := transport.TierForName(candRes.Caps.Name)
		if curTier > 0 && newTier > curTier {
			_ = candRes.Close()
			target.ports.recordFail(candPort, time.Now())
			p.logf("[port-hop] node=%s slot[%d] skipped tier-downgrade hop %d (tier-%d) -> %d (tier-%d)",
				p.currentServerAddr(), slot.slotIdx, curPort, curTier, candPort, newTier)
			continue
		}
		nextPort = candPort
		res = candRes
		break
	}
	cancel()
	if res == nil {
		slot.mu.Lock()
		if !p.isClosed() && slot.pktSess == pktSess {
			slot.hopAt, slot.hopByteLimit = p.scheduleSlotHop(time.Now())
		}
		slot.mu.Unlock()
		return
	}
	target.ports.recordSuccess(nextPort, time.Now())
	if p.isClosed() || p.target.Load() != target {
		_ = res.Close()
		return
	}

	paced, kcpSess, smuxSess, err := p.buildSlotSessionFromResult(res, dialRTT)
	if err != nil {
		_ = res.Close()
		return
	}

	p.drainWarmEntriesForSlot(slot)
	nowSwap := time.Now()
	slot.mu.Lock()
	if p.isClosed() || p.target.Load() != target {
		slot.mu.Unlock()
		if paced != nil {
			paced.stopGC()
		}
		_ = smuxSess.Close()
		if kcpSess != nil {
			_ = kcpSess.Close()
		}
		_ = res.Close()
		return
	}
	old := drainingSlotSession{
		pktSess:    slot.pktSess,
		streamSess: slot.streamSess,
		paced:      slot.paced,
		kcpSess:    slot.kcpSess,
		smuxSess:   slot.smuxSess,
		since:      nowSwap,
	}
	slot.pktSess = res.Packet
	slot.streamSess = res.Stream
	if res.Stream != nil {
		slot.streamMetrics = p.streamMetrics
	} else {
		slot.streamMetrics = nil
	}
	slot.caps = res.Caps
	slot.transportTier.Store(int32(transport.TierForName(res.Caps.Name)))
	slot.paced = paced
	slot.kcpSess = kcpSess
	slot.smuxSess = smuxSess
	slot.port = nextPort
	slot.draining.Store(false)
	slot.drainSince = time.Time{}
	slot.outlierSince = time.Time{}
	slot.hasSession.Store(true)
	slot.dialedAt = nowSwap
	slot.rotateAfter = nextSlotRotateAfter(time.Duration(p.slotRotateMinAge.Load()))
	slot.hopBytes.Store(0)
	slot.hopAt, slot.hopByteLimit = p.scheduleSlotHop(nowSwap)
	slot.lastStreamAt.Store(nowSwap.UnixNano())
	slot.mu.Unlock()

	p.launchSlotInitAndWatch(slot, res, paced, kcpSess, smuxSess)
	p.enqueueDrainingSession(old)
	p.kickWarm()
	p.logf("[port-hop] node=%s slot[%d] make-before-break hop %d -> %d (old_streams=%d)",
		p.currentServerAddr(), slot.slotIdx, curPort, nextPort, safeStreamCount(old.smuxSess))
}

func safeStreamCount(ss *smux.Session) int {
	if ss == nil {
		return 0
	}
	return ss.NumStreams()
}
