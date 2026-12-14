package tunnel

import (
	"encoding/binary"
	"net"
	"sync"
	"sync/atomic"
	"time"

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

type peerPacer struct {
	mu           sync.Mutex
	tokens       float64
	lastRefill   time.Time
	hasMaxSN     bool
	maxSN        uint32
	winNew       uint64
	winRetrans   uint64
	winStart     time.Time
	lossEWMA     float64
	wireBps      float64
	lastActiveNs atomic.Int64
}

// PacedPacketConn wraps a net.PacketConn with a Hysteria/Brutal-inspired wire pacer:
//   - Pure KCP ACK/control frames bypass pacing completely (zero extra ACK RTT).
//   - Tracks live KCP PUSH sequence numbers per peer to estimate real-time packet loss.
//   - Smoothly paces outgoing data & FEC packets at:
//       wireRate = targetGoodputBps * fecFactor / (1 - min(lossEWMA, maxLoss))
//     preventing KCP mega-bursts from overflowing ISP queues while maintaining target goodput under loss.
type PacedPacketConn struct {
	net.PacketConn
	targetBps  float64
	fecFactor  float64
	maxLoss    float64
	minBurst   float64
	fecEnabled bool

	peersMu sync.RWMutex
	peers   map[string]*peerPacer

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
		peers:      make(map[string]*peerPacer),
		doneCh:     make(chan struct{}),
	}
	go p.gcLoop()
	return p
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
			for k, pp := range p.peers {
				if pp.lastActiveNs.Load() < cutoff {
					delete(p.peers, k)
				}
			}
			p.peersMu.Unlock()
		}
	}
}

func (p *PacedPacketConn) getPeer(addr net.Addr) *peerPacer {
	key := ""
	if addr != nil {
		key = addr.String()
	}
	p.peersMu.RLock()
	pp := p.peers[key]
	p.peersMu.RUnlock()
	if pp != nil {
		return pp
	}
	now := time.Now()
	// Keep wire drain rate slightly above application admission (1.08x) so kcp-go's
	// internal sender.queue never builds backlog and never triggers queueing-induced RTOs.
	const wireHeadroom = 1.08
	initWire := p.targetBps * p.fecFactor * wireHeadroom
	pp = &peerPacer{
		tokens:     p.burstFor(initWire),
		lastRefill: now,
		winStart:   now,
		wireBps:    initWire,
	}
	pp.lastActiveNs.Store(now.UnixNano())
	p.peersMu.Lock()
	if existing, ok := p.peers[key]; ok {
		p.peersMu.Unlock()
		return existing
	}
	p.peers[key] = pp
	p.peersMu.Unlock()
	return pp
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

func (p *PacedPacketConn) pace(pp *peerPacer, pktLen int, isPush bool, sn uint32) {
	now := time.Now()
	pp.lastActiveNs.Store(now.UnixNano())

	pp.mu.Lock()
	// 1. Update real-time KCP retransmission/loss estimator (Brutal feedback loop).
	if isPush {
		if !pp.hasMaxSN {
			pp.hasMaxSN = true
			pp.maxSN = sn
			pp.winNew++
		} else if int32(sn-pp.maxSN) > 0 {
			pp.maxSN = sn
			pp.winNew++
		} else {
			pp.winRetrans++
		}

		total := pp.winNew + pp.winRetrans
		elapsedWin := now.Sub(pp.winStart)
		if elapsedWin >= 250*time.Millisecond && total >= 16 {
			sampleLoss := float64(pp.winRetrans) / float64(total)
			pp.lossEWMA = 0.7*pp.lossEWMA + 0.3*sampleLoss
			effLoss := pp.lossEWMA
			if effLoss > p.maxLoss {
				effLoss = p.maxLoss
			}
			pp.wireBps = (p.targetBps * p.fecFactor * 1.08) / (1.0 - effLoss)
			pp.winNew = 0
			pp.winRetrans = 0
			pp.winStart = now
		} else if elapsedWin >= time.Second {
			// Idle decay toward zero loss when traffic pauses.
			pp.lossEWMA *= 0.5
			effLoss := pp.lossEWMA
			if effLoss > p.maxLoss {
				effLoss = p.maxLoss
			}
			pp.wireBps = (p.targetBps * p.fecFactor * 1.08) / (1.0 - effLoss)
			pp.winNew = 0
			pp.winRetrans = 0
			pp.winStart = now
		}
	}

	// 2. Token-bucket pacing calculation.
	dt := now.Sub(pp.lastRefill).Seconds()
	if dt > 0 {
		pp.tokens += dt * pp.wireBps
		maxBurst := p.burstFor(pp.wireBps)
		if pp.tokens > maxBurst {
			pp.tokens = maxBurst
		}
		pp.lastRefill = now
	}

	need := float64(pktLen)
	var waitDur time.Duration
	if pp.tokens >= need {
		pp.tokens -= need
	} else {
		deficit := need - pp.tokens
		pp.tokens = 0
		waitDur = time.Duration((deficit / pp.wireBps) * float64(time.Second))
		// Clamp individual packet wait so sudden pauses never stall shutdown.
		if waitDur > 50*time.Millisecond {
			waitDur = 50 * time.Millisecond
		}
		pp.lastRefill = now.Add(waitDur)
	}
	pp.mu.Unlock()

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

func (p *PacedPacketConn) Close() error {
	if !p.closed.Swap(true) {
		close(p.doneCh)
	}
	return p.PacketConn.Close()
}

// Stats returns aggregate Brutal pacing telemetry across active peers.
func (p *PacedPacketConn) Stats() BrutalStats {
	s := BrutalStats{
		TargetMbps:   p.targetBps * 8.0 / 1_000_000.0,
		PacedPackets: p.pacedPkts.Load(),
		BypassedACKs: p.bypassedACKs.Load(),
	}
	p.peersMu.RLock()
	for _, pp := range p.peers {
		pp.mu.Lock()
		if pp.wireBps > s.WireMbps {
			s.WireMbps = pp.wireBps
		}
		if pp.lossEWMA > s.LossRatio {
			s.LossRatio = pp.lossEWMA
		}
		pp.mu.Unlock()
	}
	p.peersMu.RUnlock()
	s.WireMbps = s.WireMbps * 8.0 / 1_000_000.0
	return s
}
