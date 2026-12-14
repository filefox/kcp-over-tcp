package tunnel

import (
	"encoding/binary"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/juju/ratelimit"

	"kcp-over-tcp/internal/config"
)

const (
	fecHeaderLen   = 6 // kcp-go FEC header: seqid(4B) + type(2B); followed by 2B payload len
	fecTypeData    = 0x00f1
	fecTypeParity  = 0x00f2
	kcpCmdPush     = 81
	kcpMinHeader   = 24
	ackBypassMaxSz = 160
)

type BrutalStats struct {
	TargetMbps   float64
	WireMbps     float64
	LossRatio    float64
	PacedPackets uint64
	BypassedACKs uint64
}

// peerSession tracks strictly per-KCP-session sequence state (maxSN, rxUNA for InFlight).
type peerSession struct {
	snMu         sync.Mutex
	hasMaxSN     bool
	maxSN        uint32
	txMaxSN      atomic.Uint32
	rxUNA        atomic.Uint32
	hasRxUNA     atomic.Bool
	lastActiveNs atomic.Int64
	host         *hostPacer
}

// hostPacer aggregates Brutal pacing and loss estimation per remote IP across all
// parallel/striped KCP sessions sharing the same physical path. This guarantees that
// N striped pipes share the configured target bandwidth_mbps rather than bursting N*target
// into ISP policers, while allowing healthy pipes to immediately borrow bandwidth when a
// sibling pipe stalls.
type hostPacer struct {
	mu           sync.Mutex
	tokens       float64
	lastRefill   time.Time
	winNew       uint64
	winRetrans   uint64
	winStart     time.Time
	lossEWMA     float64
	wireBps      float64
	kcpBucket    *ratelimit.Bucket
	lastActiveNs atomic.Int64
}

// PacedPacketConn wraps a net.PacketConn with a Hysteria/Brutal-inspired wire pacer:
//   - Pure KCP ACK/control frames bypass pacing completely (zero extra ACK RTT).
//   - Tracks live KCP PUSH sequence numbers per session and aggregates loss/pacing per remote IP.
//   - Smoothly paces outgoing data & FEC packets at:
//       wireRate = 1.08 * targetGoodputBps * fecFactor / (1 - min(lossEWMA, maxLoss))
//     preventing KCP mega-bursts from overflowing ISP queues while maintaining target goodput under loss.
type PacedPacketConn struct {
	net.PacketConn
	targetBps  float64
	fecFactor  float64
	maxLoss    float64
	minBurst   float64
	fecEnabled bool

	peersMu sync.RWMutex
	peers   map[string]*peerSession
	hosts   map[string]*hostPacer

	pacedPkts    atomic.Uint64
	bypassedACKs atomic.Uint64
	closed       atomic.Bool
	doneCh       chan struct{}
}

// WrapBrutalPacketConn wraps base with a Brutal pacer when cfg.BandwidthMbps > 0.
// When BandwidthMbps <= 0, base is returned untouched with zero overhead.
func WrapBrutalPacketConn(base net.PacketConn, cfg config.KCPConfig) net.PacketConn {
	if cfg.BandwidthMbps <= 0 {
		return base
	}
	targetBps := float64(cfg.BandwidthMbps) * 1_000_000.0 / 8.0
	fecEnabled := cfg.DataShards > 0 && cfg.ParityShards > 0
	fecFactor := 1.0
	if fecEnabled {
		fecFactor = float64(cfg.DataShards+cfg.ParityShards) / float64(cfg.DataShards)
	}
	maxLoss := cfg.BrutalMaxLoss
	if maxLoss <= 0 {
		maxLoss = config.DefaultBrutalMaxLoss
	}
	if maxLoss > 0.80 {
		maxLoss = 0.80
	}
	burstKB := cfg.BrutalBurstKB
	if burstKB <= 0 {
		burstKB = config.DefaultBrutalBurstKB
	}

	p := &PacedPacketConn{
		PacketConn: base,
		targetBps:  targetBps,
		fecFactor:  fecFactor,
		maxLoss:    maxLoss,
		minBurst:   float64(burstKB * 1024),
		fecEnabled: fecEnabled,
		peers:      make(map[string]*peerSession),
		hosts:      make(map[string]*hostPacer),
		doneCh:     make(chan struct{}),
	}
	go p.gcLoop()
	return p
}

func hostKey(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	s := addr.String()
	if h, _, err := net.SplitHostPort(s); err == nil && h != "" {
		return h
	}
	return s
}

func (p *PacedPacketConn) gcLoop() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-p.doneCh:
			return
		case now := <-ticker.C:
			cutoff := now.Add(-2 * time.Minute).UnixNano()
			p.peersMu.Lock()
			for k, ps := range p.peers {
				if ps.lastActiveNs.Load() < cutoff {
					delete(p.peers, k)
				}
			}
			for hk, hp := range p.hosts {
				if hp.lastActiveNs.Load() < cutoff {
					delete(p.hosts, hk)
				}
			}
			p.peersMu.Unlock()
		}
	}
}

func (p *PacedPacketConn) newHostPacerLocked(now time.Time) *hostPacer {
	// Keep wire drain rate slightly above application admission (1.08x vs 0.98x) so kcp-go's
	// internal sender.queue never builds backlog and never triggers queueing-induced RTOs.
	const wireHeadroom = 1.08
	initWire := p.targetBps * p.fecFactor * wireHeadroom
	appBps := p.targetBps * 0.98
	kcpCap := int64(appBps * 0.10)
	if kcpCap < 256*1024 {
		kcpCap = 256 * 1024
	}
	hp := &hostPacer{
		tokens:     p.burstFor(initWire),
		lastRefill: now,
		winStart:   now,
		wireBps:    initWire,
		kcpBucket:  ratelimit.NewBucketWithRate(appBps, kcpCap),
	}
	hp.lastActiveNs.Store(now.UnixNano())
	return hp
}

func (p *PacedPacketConn) getHostLocked(addr net.Addr, now time.Time) *hostPacer {
	hk := hostKey(addr)
	if hp, ok := p.hosts[hk]; ok {
		return hp
	}
	hp := p.newHostPacerLocked(now)
	p.hosts[hk] = hp
	return hp
}

// KCPBucket returns the shared application-layer ratelimit.Bucket for all KCP sessions
// belonging to addr's remote IP so striped sessions share the target aggregate rate.
func (p *PacedPacketConn) KCPBucket(addr net.Addr) *ratelimit.Bucket {
	hk := hostKey(addr)
	p.peersMu.RLock()
	hp := p.hosts[hk]
	p.peersMu.RUnlock()
	if hp != nil {
		return hp.kcpBucket
	}
	p.peersMu.Lock()
	hp = p.getHostLocked(addr, time.Now())
	p.peersMu.Unlock()
	return hp.kcpBucket
}

func (p *PacedPacketConn) getPeer(addr net.Addr) *peerSession {
	key := ""
	if addr != nil {
		key = addr.String()
	}
	p.peersMu.RLock()
	ps := p.peers[key]
	p.peersMu.RUnlock()
	if ps != nil {
		return ps
	}
	now := time.Now()
	p.peersMu.Lock()
	if existing, ok := p.peers[key]; ok {
		p.peersMu.Unlock()
		return existing
	}
	hp := p.getHostLocked(addr, now)
	ps = &peerSession{host: hp}
	ps.lastActiveNs.Store(now.UnixNano())
	p.peers[key] = ps
	p.peersMu.Unlock()
	return ps
}

func (p *PacedPacketConn) burstFor(wireBps float64) float64 {
	// Target ~1.5ms of wire rate (min 48 KiB by default, capped at 2x minBurst)
	// so Go's timer resolution never under-delivers high-speed links while still
	// smoothing 2000-packet KCP bursts into tiny micro-bursts.
	b := wireBps * 0.0015
	if b < p.minBurst {
		b = p.minBurst
	}
	maxCap := p.minBurst * 2
	if b > maxCap {
		b = maxCap
	}
	return b
}

// inspectOutgoing classifies a KCP/FEC packet:
//   - isACKOnly: small pure ACK/window-probe frame that should bypass pacing
//   - isPush:    KCP data segment with sequence number sn
func (p *PacedPacketConn) inspectOutgoing(pkt []byte) (isACKOnly bool, isPush bool, sn uint32) {
	off := 0
	if p.fecEnabled {
		if len(pkt) < fecHeaderLen {
			return len(pkt) < ackBypassMaxSz, false, 0
		}
		fecType := binary.LittleEndian.Uint16(pkt[4:6])
		if fecType == fecTypeParity {
			// FEC parity shard: pace normally, not a KCP PUSH segment.
			return false, false, 0
		}
		if fecType == fecTypeData {
			off = fecHeaderLen + 2 // kcp-go FEC data packets prefix 2-byte length before KCP payload
		}
	}
	if len(pkt) < off+kcpMinHeader {
		return len(pkt) < ackBypassMaxSz, false, 0
	}
	cmd := pkt[off+4]
	if cmd == kcpCmdPush {
		return false, true, binary.LittleEndian.Uint32(pkt[off+12 : off+16])
	}
	// Pure ACK / WASK / WINS packet (single or coalesced): bypass pacing so ACKs stay instant.
	return true, false, 0
}

func (p *PacedPacketConn) pace(ps *peerSession, pktLen int, isPush bool, sn uint32) {
	now := time.Now()
	nowNs := now.UnixNano()
	ps.lastActiveNs.Store(nowNs)

	// 1. Classify new vs retransmitted PUSH strictly per KCP session.
	var isNew, isRetrans bool
	if isPush {
		ps.snMu.Lock()
		if !ps.hasMaxSN {
			ps.hasMaxSN = true
			ps.maxSN = sn
			ps.txMaxSN.Store(sn)
			isNew = true
		} else if int32(sn-ps.maxSN) > 0 {
			ps.maxSN = sn
			ps.txMaxSN.Store(sn)
			isNew = true
		} else {
			isRetrans = true
		}
		ps.snMu.Unlock()
	}

	hp := ps.host
	hp.lastActiveNs.Store(nowNs)

	hp.mu.Lock()
	// 2. Update host-level real-time loss estimator (Brutal feedback loop).
	if isNew {
		hp.winNew++
	} else if isRetrans {
		hp.winRetrans++
	}
	if isPush {
		total := hp.winNew + hp.winRetrans
		elapsedWin := now.Sub(hp.winStart)
		if elapsedWin >= 250*time.Millisecond && total >= 16 {
			sampleLoss := float64(hp.winRetrans) / float64(total)
			hp.lossEWMA = 0.7*hp.lossEWMA + 0.3*sampleLoss
			effLoss := hp.lossEWMA
			if effLoss > p.maxLoss {
				effLoss = p.maxLoss
			}
			hp.wireBps = (p.targetBps * p.fecFactor * 1.08) / (1.0 - effLoss)
			hp.winNew = 0
			hp.winRetrans = 0
			hp.winStart = now
		} else if elapsedWin >= time.Second {
			// Idle decay toward zero loss when traffic pauses.
			hp.lossEWMA *= 0.5
			effLoss := hp.lossEWMA
			if effLoss > p.maxLoss {
				effLoss = p.maxLoss
			}
			hp.wireBps = (p.targetBps * p.fecFactor * 1.08) / (1.0 - effLoss)
			hp.winNew = 0
			hp.winRetrans = 0
			hp.winStart = now
		}
	}

	// 3. Shared per-host token-bucket pacing calculation.
	dt := now.Sub(hp.lastRefill).Seconds()
	if dt > 0 {
		hp.tokens += dt * hp.wireBps
		maxBurst := p.burstFor(hp.wireBps)
		if hp.tokens > maxBurst {
			hp.tokens = maxBurst
		}
		hp.lastRefill = now
	}

	need := float64(pktLen)
	var waitDur time.Duration
	if hp.tokens >= need {
		hp.tokens -= need
	} else {
		deficit := need - hp.tokens
		hp.tokens = 0
		waitDur = time.Duration((deficit / hp.wireBps) * float64(time.Second))
		// Clamp individual packet wait so sudden pauses never stall shutdown.
		if waitDur > 50*time.Millisecond {
			waitDur = 50 * time.Millisecond
		}
		hp.lastRefill = now.Add(waitDur)
	}
	hp.mu.Unlock()

	if waitDur > 0 {
		timer := time.NewTimer(waitDur)
		select {
		case <-timer.C:
		case <-p.doneCh:
			timer.Stop()
		}
	}
}

func (p *PacedPacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	if !p.closed.Load() {
		isACK, isPush, sn := p.inspectOutgoing(b)
		if isACK {
			p.bypassedACKs.Add(1)
		} else {
			p.pacedPkts.Add(1)
			p.pace(p.getPeer(addr), len(b), isPush, sn)
		}
	}
	return p.PacketConn.WriteTo(b, addr)
}

func (p *PacedPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, addr, err := p.PacketConn.ReadFrom(b)
	if err == nil && n > 0 && addr != nil {
		if una, ok := p.inspectIncomingUNA(b[:n]); ok {
			p.recordIncomingUNA(addr, una)
		}
	}
	return n, addr, err
}

func (p *PacedPacketConn) inspectIncomingUNA(pkt []byte) (uint32, bool) {
	off := 0
	if p.fecEnabled {
		if len(pkt) < fecHeaderLen {
			return 0, false
		}
		fecType := binary.LittleEndian.Uint16(pkt[4:6])
		if fecType == fecTypeParity {
			return 0, false
		}
		if fecType == fecTypeData {
			off = fecHeaderLen + 2
		}
	}
	if len(pkt) < off+kcpMinHeader {
		return 0, false
	}
	return binary.LittleEndian.Uint32(pkt[off+16 : off+20]), true
}

func (p *PacedPacketConn) recordIncomingUNA(addr net.Addr, una uint32) {
	p.peersMu.RLock()
	ps := p.peers[addr.String()]
	p.peersMu.RUnlock()
	if ps == nil {
		return
	}
	if !ps.hasRxUNA.Load() {
		ps.rxUNA.Store(una)
		ps.hasRxUNA.Store(true)
		return
	}
	for {
		cur := ps.rxUNA.Load()
		if int32(una-cur) <= 0 {
			return
		}
		if ps.rxUNA.CompareAndSwap(cur, una) {
			return
		}
	}
}

// InFlight returns the estimated number of unacknowledged KCP packets currently
// in flight to peer addr (txMaxSN - rxUNA), used by StripedConn to steer chunks
// away from pipes experiencing loss or RTO stalls.
func (p *PacedPacketConn) InFlight(addr string) int {
	p.peersMu.RLock()
	ps := p.peers[addr]
	p.peersMu.RUnlock()
	if ps == nil || !ps.hasRxUNA.Load() {
		return 0
	}
	diff := int32(ps.txMaxSN.Load() - ps.rxUNA.Load())
	if diff <= 0 {
		return 0
	}
	return int(diff)
}

func (p *PacedPacketConn) Close() error {
	if !p.closed.Swap(true) {
		close(p.doneCh)
	}
	return p.PacketConn.Close()
}

// Stats returns aggregate Brutal pacing telemetry across active hosts.
func (p *PacedPacketConn) Stats() BrutalStats {
	s := BrutalStats{
		TargetMbps:   p.targetBps * 8.0 / 1_000_000.0,
		PacedPackets: p.pacedPkts.Load(),
		BypassedACKs: p.bypassedACKs.Load(),
	}
	p.peersMu.RLock()
	for _, hp := range p.hosts {
		hp.mu.Lock()
		if hp.wireBps > s.WireMbps {
			s.WireMbps = hp.wireBps
		}
		if hp.lossEWMA > s.LossRatio {
			s.LossRatio = hp.lossEWMA
		}
		hp.mu.Unlock()
	}
	p.peersMu.RUnlock()
	s.WireMbps = s.WireMbps * 8.0 / 1_000_000.0
	return s
}
