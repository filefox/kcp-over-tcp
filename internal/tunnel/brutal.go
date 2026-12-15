package tunnel

import (
	"encoding/binary"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/juju/ratelimit"
	kcp "github.com/xtaci/kcp-go/v5"

	"kcp-over-tcp/internal/config"
)

const (
	fecHeaderLen   = 6 // kcp-go FEC header: seqid(4B) + type(2B); followed by 2B payload len
	fecTypeData    = 0x00f1
	fecTypeParity  = 0x00f2
	kcpCmdPush     = 81
	kcpMinHeader   = 24
	ackBypassMaxSz = 160

	overloadFloorMbps = 20.0
	defaultFECDownHold = 16 // ~4s (16 x 250ms windows) of sustained low loss per 1-shard step-down
)

type BrutalStats struct {
	TargetMbps          float64
	EffectiveTargetMbps float64
	WireMbps            float64
	LossRatio           float64
	PacedPackets        uint64
	BypassedACKs        uint64
	PrunedFECPackets    uint64
	ActiveParityShards  int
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

// hostPacer aggregates Brutal pacing, loss estimation, overload self-protection,
// and negotiated bandwidth ceiling per remote IP across all parallel/striped KCP
// sessions sharing the same physical path.
type hostPacer struct {
	mu                 sync.Mutex
	ceilingTargetBps   float64 // configured or negotiated min(server, client) ceiling
	effectiveTargetBps float64 // overload-guarded active goodput target (<= ceilingTargetBps)
	tokens             float64
	lastRefill         time.Time
	winNew             uint64
	winRetrans         uint64
	winStart           time.Time
	winAckedSegs       atomic.Uint64
	lossEWMA           float64
	deliveryEWMA       float64
	overloadStreak     int
	recoverStreak      int
	activeParity       atomic.Int32 // adaptive FEC parity shards currently emitted (0..maxParity)
	fecUpStreak        int
	fecDownStreak      int
	wireBps            float64
	kcpBucket          *ratelimit.Bucket
	kcpBucketBps       float64
	sessions           map[*kcp.UDPSession]struct{}
	lastActiveNs       atomic.Int64
}

// PacedPacketConn wraps a net.PacketConn with a Hysteria/Brutal-inspired wire pacer:
//   - Pure KCP ACK/control frames bypass pacing completely (zero extra ACK RTT).
//   - Tracks live KCP PUSH sequence numbers per session and aggregates loss/pacing per remote IP.
//   - Supports per-IP negotiated bandwidth caps (min(server, client)) and overload self-protection
//     that gently steps down when sustained >55% loss indicates a hard-policer collapse, then
//     smoothly recovers once loss drops below 32%.
type PacedPacketConn struct {
	net.PacketConn
	targetBps    float64
	fecFactor    float64
	maxLoss      float64
	minBurst     float64
	segPayloadB  float64
	fecEnabled   bool
	autoFEC      bool
	dataShards   int
	parityShards int
	shardSize    int
	fecDownHold  int

	peersMu sync.RWMutex
	peers   map[string]*peerSession
	hosts   map[string]*hostPacer

	pacedPkts     atomic.Uint64
	bypassedACKs  atomic.Uint64
	prunedFECPkts atomic.Uint64
	closed        atomic.Bool
	doneCh        chan struct{}
}

// WrapBrutalPacketConn wraps base with a Brutal wire pacer and/or adaptive FEC parity pruner
// when cfg.BandwidthMbps > 0 or cfg.AutoFECEnabled() is true.
// When neither is active, base is returned untouched with zero overhead.
func WrapBrutalPacketConn(base net.PacketConn, cfg config.KCPConfig) net.PacketConn {
	autoFEC := cfg.AutoFECEnabled()
	if cfg.BandwidthMbps <= 0 && !autoFEC {
		return base
	}
	targetBps := float64(cfg.BandwidthMbps) * 1_000_000.0 / 8.0
	fecEnabled := cfg.DataShards > 0 && cfg.ParityShards > 0
	fecFactor := 1.0
	shardSize := 0
	if fecEnabled {
		fecFactor = float64(cfg.DataShards+cfg.ParityShards) / float64(cfg.DataShards)
		shardSize = cfg.DataShards + cfg.ParityShards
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
	mtu := cfg.MTU
	if mtu <= kcpMinHeader {
		mtu = config.DefaultKCPMTU
	}

	p := &PacedPacketConn{
		PacketConn:   base,
		targetBps:    targetBps,
		fecFactor:    fecFactor,
		maxLoss:      maxLoss,
		minBurst:     float64(burstKB * 1024),
		segPayloadB:  float64(mtu - kcpMinHeader),
		fecEnabled:   fecEnabled,
		autoFEC:      autoFEC,
		dataShards:   cfg.DataShards,
		parityShards: cfg.ParityShards,
		shardSize:    shardSize,
		fecDownHold:  defaultFECDownHold,
		peers:        make(map[string]*peerSession),
		hosts:        make(map[string]*hostPacer),
		doneCh:       make(chan struct{}),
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

func makeKCPBucket(targetBps float64) *ratelimit.Bucket {
	appBps := targetBps * 0.98
	if appBps < 64*1024 {
		appBps = 64 * 1024
	}
	kcpCap := int64(appBps * 0.10)
	if kcpCap < 256*1024 {
		kcpCap = 256 * 1024
	}
	return ratelimit.NewBucketWithRate(appBps, kcpCap)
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
					hp.mu.Lock()
					empty := len(hp.sessions) == 0
					hp.mu.Unlock()
					if empty {
						delete(p.hosts, hk)
					}
				}
			}
			p.peersMu.Unlock()
		}
	}
}

func (p *PacedPacketConn) fecFactorFor(activeParity int) float64 {
	if !p.fecEnabled || p.dataShards <= 0 || activeParity <= 0 {
		return 1.0
	}
	if activeParity > p.parityShards {
		activeParity = p.parityShards
	}
	return float64(p.dataShards+activeParity) / float64(p.dataShards)
}

func (p *PacedPacketConn) desiredParityShards(loss float64) int {
	if !p.fecEnabled || p.parityShards <= 0 {
		return 0
	}
	switch {
	case loss < 0.01:
		return 0
	case loss < 0.05:
		return 1
	case loss < 0.14:
		n := (p.parityShards*2 + 2) / 3
		if n > p.parityShards {
			n = p.parityShards
		}
		return n
	default:
		return p.parityShards
	}
}

func (p *PacedPacketConn) updateAutoFECLocked(hp *hostPacer, sampleLoss float64) {
	if !p.autoFEC {
		return
	}
	cur := int(hp.activeParity.Load())
	upLoss := hp.lossEWMA
	if sampleLoss > upLoss {
		upLoss = sampleLoss
	}
	wantUp := p.desiredParityShards(upLoss)
	wantDown := p.desiredParityShards(hp.lossEWMA)

	if wantUp > cur {
		hp.fecUpStreak++
		hp.fecDownStreak = 0
		// Fast scale-up: immediate on heavy loss spike (>=14%), or after 2 windows (~500ms).
		if sampleLoss >= 0.14 || hp.fecUpStreak >= 2 {
			hp.activeParity.Store(int32(wantUp))
			hp.fecUpStreak = 0
		}
	} else if wantDown < cur {
		hp.fecDownStreak++
		hp.fecUpStreak = 0
		hold := p.fecDownHold
		if hold <= 0 {
			hold = defaultFECDownHold
		}
		// Slow gradual scale-down: step down 1 shard at a time after sustained low loss (~4s).
		if hp.fecDownStreak >= hold {
			hp.activeParity.Store(int32(cur - 1))
			hp.fecDownStreak = 0
		}
	} else {
		hp.fecUpStreak = 0
		hp.fecDownStreak = 0
	}
}

func (p *PacedPacketConn) newHostPacerLocked(now time.Time) *hostPacer {
	// Keep wire drain rate slightly above application admission (1.08x vs 0.98x) so kcp-go's
	// internal sender.queue never builds backlog and never triggers queueing-induced RTOs.
	const wireHeadroom = 1.08
	initWire := 0.0
	var kcpBucket *ratelimit.Bucket
	if p.targetBps > 0 {
		initWire = p.targetBps * p.fecFactor * wireHeadroom
		kcpBucket = makeKCPBucket(p.targetBps)
	}
	hp := &hostPacer{
		ceilingTargetBps:   p.targetBps,
		effectiveTargetBps: p.targetBps,
		tokens:             p.burstFor(initWire),
		lastRefill:         now,
		winStart:           now,
		wireBps:            initWire,
		kcpBucket:          kcpBucket,
		kcpBucketBps:       p.targetBps,
		sessions:           make(map[*kcp.UDPSession]struct{}),
	}
	hp.activeParity.Store(int32(p.parityShards))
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

func (hp *hostPacer) syncKCPBucketLocked(force bool) {
	if !force && hp.kcpBucketBps > 0 {
		diff := hp.effectiveTargetBps - hp.kcpBucketBps
		if diff < 0 {
			diff = -diff
		}
		if diff/hp.kcpBucketBps < 0.05 {
			return
		}
	}
	hp.kcpBucket = makeKCPBucket(hp.effectiveTargetBps)
	hp.kcpBucketBps = hp.effectiveTargetBps
	for sess := range hp.sessions {
		sess.SetBucket(hp.kcpBucket)
	}
}

// RegisterKCPSession attaches a KCP session to its remote IP's shared admission bucket
// so negotiated bandwidth updates and overload self-protection apply live across all pipes.
func (p *PacedPacketConn) RegisterKCPSession(addr net.Addr, sess *kcp.UDPSession) {
	if sess == nil {
		return
	}
	now := time.Now()
	p.peersMu.Lock()
	hp := p.getHostLocked(addr, now)
	p.peersMu.Unlock()

	hp.mu.Lock()
	hp.sessions[sess] = struct{}{}
	b := hp.kcpBucket
	hp.mu.Unlock()
	if b != nil {
		sess.SetBucket(b)
	}
}

// UnregisterKCPSession detaches a closed KCP session from its host pacer.
func (p *PacedPacketConn) UnregisterKCPSession(addr net.Addr, sess *kcp.UDPSession) {
	if sess == nil {
		return
	}
	hk := hostKey(addr)
	p.peersMu.RLock()
	hp := p.hosts[hk]
	p.peersMu.RUnlock()
	if hp == nil {
		return
	}
	hp.mu.Lock()
	delete(hp.sessions, sess)
	hp.mu.Unlock()
}

// SetHostTargetMbps updates the negotiated ceiling bandwidth for all sessions belonging
// to addr's remote IP (e.g. min(server_mbps, client_mbps) negotiated on tunnel startup).
func (p *PacedPacketConn) SetHostTargetMbps(addr net.Addr, mbps int) {
	if mbps <= 0 {
		return
	}
	newBps := float64(mbps) * 1_000_000.0 / 8.0
	now := time.Now()
	p.peersMu.Lock()
	hp := p.getHostLocked(addr, now)
	p.peersMu.Unlock()

	hp.mu.Lock()
	hp.ceilingTargetBps = newBps
	hp.effectiveTargetBps = newBps
	hp.overloadStreak = 0
	hp.recoverStreak = 0
	effLoss := hp.lossEWMA
	if effLoss > p.maxLoss {
		effLoss = p.maxLoss
	}
	fecFac := p.fecFactorFor(int(hp.activeParity.Load()))
	hp.wireBps = (hp.effectiveTargetBps * fecFac * 1.08) / (1.0 - effLoss)
	hp.syncKCPBucketLocked(true)
	hp.mu.Unlock()
}

// KCPBucket returns the shared application-layer ratelimit.Bucket for all KCP sessions
// belonging to addr's remote IP so striped sessions share the target aggregate rate.
func (p *PacedPacketConn) KCPBucket(addr net.Addr) *ratelimit.Bucket {
	hk := hostKey(addr)
	p.peersMu.RLock()
	hp := p.hosts[hk]
	p.peersMu.RUnlock()
	if hp != nil {
		hp.mu.Lock()
		b := hp.kcpBucket
		hp.mu.Unlock()
		return b
	}
	p.peersMu.Lock()
	hp = p.getHostLocked(addr, time.Now())
	p.peersMu.Unlock()
	hp.mu.Lock()
	b := hp.kcpBucket
	hp.mu.Unlock()
	return b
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
//   - isParity:  FEC parity shard with 0-based index parityIdx within its shard group
func (p *PacedPacketConn) inspectOutgoing(pkt []byte) (isACKOnly bool, isPush bool, sn uint32, isParity bool, parityIdx int) {
	off := 0
	if p.fecEnabled {
		if len(pkt) < fecHeaderLen {
			return len(pkt) < ackBypassMaxSz, false, 0, false, -1
		}
		fecType := binary.LittleEndian.Uint16(pkt[4:6])
		if fecType == fecTypeParity {
			seqid := binary.LittleEndian.Uint32(pkt[0:4])
			pIdx := -1
			if p.shardSize > 0 {
				pIdx = int(seqid%uint32(p.shardSize)) - p.dataShards
			}
			return false, false, 0, true, pIdx
		}
		if fecType == fecTypeData {
			off = fecHeaderLen + 2 // kcp-go FEC data packets prefix 2-byte length before KCP payload
		}
	}
	if len(pkt) < off+kcpMinHeader {
		return len(pkt) < ackBypassMaxSz, false, 0, false, -1
	}
	cmd := pkt[off+4]
	if cmd == kcpCmdPush {
		return false, true, binary.LittleEndian.Uint32(pkt[off+12 : off+16]), false, -1
	}
	// Pure ACK / WASK / WINS packet (single or coalesced): bypass pacing so ACKs stay instant.
	return true, false, 0, false, -1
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
	// 2. Update host-level real-time loss estimator + overload self-protection.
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

			ackedSegs := hp.winAckedSegs.Swap(0)
			if ackedSegs > 0 && elapsedWin.Seconds() > 0 {
				deliveredBps := float64(ackedSegs) * p.segPayloadB / elapsedWin.Seconds()
				if hp.deliveryEWMA == 0 {
					hp.deliveryEWMA = deliveredBps
				} else {
					hp.deliveryEWMA = 0.7*hp.deliveryEWMA + 0.3*deliveredBps
				}
			}

			// Adaptive FEC parity pruning: dynamically scale parity shards down on clean
			// links (saving up to 30% wire bandwidth/traffic) and quickly scale back up on loss.
			p.updateAutoFECLocked(hp, sampleLoss)

			// Overload self-protection (only active when Brutal pacing ceiling is configured):
			// Distinguish hard-port policer collapse (>maxLoss+5% sustained with wire rate far
			// above actual ACKed delivery) from normal evening-peak ISP loss (<=maxLoss).
			if hp.ceilingTargetBps > 0 {
				overloadLoss := p.maxLoss + 0.05
				if sampleLoss > overloadLoss && hp.deliveryEWMA > 0 && hp.wireBps > hp.deliveryEWMA*1.40 {
					hp.overloadStreak++
					hp.recoverStreak = 0
					if hp.overloadStreak >= 3 {
						newEff := hp.effectiveTargetBps * 0.85
						floorBps := overloadFloorMbps * 1_000_000.0 / 8.0
						if hp.ceilingTargetBps < floorBps {
							floorBps = hp.ceilingTargetBps
						}
						if delivFloor := hp.deliveryEWMA * 1.15; delivFloor > floorBps {
							floorBps = delivFloor
						}
						if newEff < floorBps {
							newEff = floorBps
						}
						if newEff < hp.effectiveTargetBps {
							hp.effectiveTargetBps = newEff
							hp.syncKCPBucketLocked(false)
						}
						hp.overloadStreak = 0
					}
				} else if sampleLoss < 0.32 && hp.effectiveTargetBps < hp.ceilingTargetBps {
					hp.recoverStreak++
					hp.overloadStreak = 0
					if hp.recoverStreak >= 4 {
						newEff := hp.effectiveTargetBps * 1.10
						if newEff > hp.ceilingTargetBps {
							newEff = hp.ceilingTargetBps
						}
						hp.effectiveTargetBps = newEff
						hp.syncKCPBucketLocked(false)
						hp.recoverStreak = 0
					}
				} else {
					hp.overloadStreak = 0
					hp.recoverStreak = 0
				}

				effLoss := hp.lossEWMA
				if effLoss > p.maxLoss {
					effLoss = p.maxLoss
				}
				fecFac := p.fecFactorFor(int(hp.activeParity.Load()))
				hp.wireBps = (hp.effectiveTargetBps * fecFac * 1.08) / (1.0 - effLoss)
			}
			hp.winNew = 0
			hp.winRetrans = 0
			hp.winStart = now
		} else if elapsedWin >= time.Second {
			// Idle decay toward zero loss and full ceiling when traffic pauses.
			hp.lossEWMA *= 0.5
			hp.overloadStreak = 0
			hp.recoverStreak = 0
			if hp.ceilingTargetBps > 0 {
				if hp.effectiveTargetBps < hp.ceilingTargetBps {
					hp.effectiveTargetBps = hp.ceilingTargetBps
					hp.syncKCPBucketLocked(false)
				}
				effLoss := hp.lossEWMA
				if effLoss > p.maxLoss {
					effLoss = p.maxLoss
				}
				fecFac := p.fecFactorFor(int(hp.activeParity.Load()))
				hp.wireBps = (hp.effectiveTargetBps * fecFac * 1.08) / (1.0 - effLoss)
			}
			hp.winAckedSegs.Store(0)
			hp.winNew = 0
			hp.winRetrans = 0
			hp.winStart = now
		}
	}

	// 3. Shared per-host token-bucket pacing calculation (skipped if bandwidth_mbps == 0).
	if hp.wireBps <= 0 {
		hp.mu.Unlock()
		return
	}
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
		isACK, isPush, sn, isParity, parityIdx := p.inspectOutgoing(b)
		if isParity && p.autoFEC && parityIdx >= 0 {
			ps := p.getPeer(addr)
			if parityIdx >= int(ps.host.activeParity.Load()) {
				p.prunedFECPkts.Add(1)
				return len(b), nil
			}
			p.pacedPkts.Add(1)
			p.pace(ps, len(b), false, 0)
		} else if isACK {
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
		delta := int32(una - cur)
		if delta <= 0 {
			return
		}
		if ps.rxUNA.CompareAndSwap(cur, una) {
			if delta < 65536 {
				ps.host.winAckedSegs.Add(uint64(delta))
			}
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

// Stats returns aggregate Brutal pacing and adaptive FEC telemetry across active hosts.
func (p *PacedPacketConn) Stats() BrutalStats {
	s := BrutalStats{
		TargetMbps:         p.targetBps * 8.0 / 1_000_000.0,
		PacedPackets:       p.pacedPkts.Load(),
		BypassedACKs:       p.bypassedACKs.Load(),
		PrunedFECPackets:   p.prunedFECPkts.Load(),
		ActiveParityShards: p.parityShards,
	}
	p.peersMu.RLock()
	firstHost := true
	for _, hp := range p.hosts {
		hp.mu.Lock()
		if hp.effectiveTargetBps > s.EffectiveTargetMbps {
			s.EffectiveTargetMbps = hp.effectiveTargetBps
		}
		if hp.wireBps > s.WireMbps {
			s.WireMbps = hp.wireBps
		}
		if hp.lossEWMA > s.LossRatio {
			s.LossRatio = hp.lossEWMA
		}
		ap := int(hp.activeParity.Load())
		if firstHost || ap < s.ActiveParityShards {
			s.ActiveParityShards = ap
			firstHost = false
		}
		hp.mu.Unlock()
	}
	p.peersMu.RUnlock()
	s.EffectiveTargetMbps = s.EffectiveTargetMbps * 8.0 / 1_000_000.0
	s.WireMbps = s.WireMbps * 8.0 / 1_000_000.0
	return s
}
