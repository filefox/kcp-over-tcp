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

	overloadFloorMbps    = 20.0
	defaultFECDownWarmup = 10 * time.Second // hold full configured FEC for 10s of clean flow before scaling down
	defaultFECDownStep   = 2 * time.Second  // -1% FEC every 2s after warm-up (30%->20% at 30s, 30%->0% at 70s)
	defaultFECIdleReset  = 12 * time.Second // restore full configured FEC after >=12s without continuous flow
)

type BrutalStats struct {
	TargetMbps          float64
	EffectiveTargetMbps float64
	WireMbps            float64
	LossRatio           float64
	PacedPackets        uint64
	BypassedACKs        uint64
	PrunedFECPackets    uint64
	ActiveFECPct        int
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
	hostKey            string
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
	activeFECPct       atomic.Int32 // adaptive FEC overhead percentage (0..maxFECPct, e.g. 0..30 for 10/3)
	fecUpStreak        int
	fecDownSince       time.Time
	fecWarmupDone      bool
	lastFlowAt         time.Time
	lastFlowNs         atomic.Int64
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
	dataShards    int
	parityShards  int
	shardSize     int
	maxFECPct     int
	fecDownWarmup time.Duration
	fecDownStep   time.Duration
	fecIdleReset  time.Duration
	logf          atomic.Pointer[func(string, ...any)]

	peersMu     sync.RWMutex
	peers       map[string]*peerSession
	hosts       map[string]*hostPacer
	sharedHosts *HostPacerTable

	pacedPkts     atomic.Uint64
	bypassedACKs  atomic.Uint64
	prunedFECPkts atomic.Uint64
	closed        atomic.Bool
	doneCh        chan struct{}
}

// HostPacerTable allows multiple PacedPacketConn instances (e.g. all striped ClientPool
// slots dialing the same remote server IP) to share a single per-host Brutal token bucket,
// KCP admission bucket, delivery estimator, and adaptive FEC state so striped connections
// never multiply aggregate upstream bandwidth by stripe_conns.
type HostPacerTable struct {
	mu    sync.RWMutex
	hosts map[string]*hostPacer
}

func NewHostPacerTable() *HostPacerTable {
	return &HostPacerTable{hosts: make(map[string]*hostPacer)}
}

var paceTimerPool = sync.Pool{
	New: func() any {
		t := time.NewTimer(time.Hour)
		if !t.Stop() {
			select {
			case <-t.C:
			default:
			}
		}
		return t
	},
}

func waitPacingTimer(d time.Duration, doneCh <-chan struct{}) {
	t := paceTimerPool.Get().(*time.Timer)
	t.Reset(d)
	select {
	case <-t.C:
	case <-doneCh:
		if !t.Stop() {
			select {
			case <-t.C:
			default:
			}
		}
	}
	paceTimerPool.Put(t)
}

// WrapBrutalPacketConn wraps base with a Brutal wire pacer and/or adaptive FEC parity pruner
// when cfg.BandwidthMbps > 0 or cfg.AutoFECEnabled() is true.
// When neither is active, base is returned untouched with zero overhead.
func WrapBrutalPacketConn(base net.PacketConn, cfg config.KCPConfig) net.PacketConn {
	return WrapBrutalPacketConnShared(base, cfg, nil)
}

// WrapBrutalPacketConnShared wraps base like WrapBrutalPacketConn, sharing per-host pacing
// and adaptive FEC state across all PacedPacketConn instances bound to the same shared table.
func WrapBrutalPacketConnShared(base net.PacketConn, cfg config.KCPConfig, shared *HostPacerTable) net.PacketConn {
	autoFEC := cfg.AutoFECEnabled()
	if cfg.BandwidthMbps <= 0 && !autoFEC {
		return base
	}
	targetBps := float64(cfg.BandwidthMbps) * 1_000_000.0 / 8.0
	fecEnabled := cfg.DataShards > 0 && cfg.ParityShards > 0
	fecFactor := 1.0
	shardSize := 0
	maxFECPct := 0
	if fecEnabled {
		fecFactor = float64(cfg.DataShards+cfg.ParityShards) / float64(cfg.DataShards)
		shardSize = cfg.DataShards + cfg.ParityShards
		maxFECPct = (cfg.ParityShards*100 + cfg.DataShards - 1) / cfg.DataShards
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
		dataShards:    cfg.DataShards,
		parityShards:  cfg.ParityShards,
		shardSize:     shardSize,
		maxFECPct:     maxFECPct,
		fecDownWarmup: defaultFECDownWarmup,
		fecDownStep:   defaultFECDownStep,
		fecIdleReset:  defaultFECIdleReset,
		peers:         make(map[string]*peerSession),
		hosts:         make(map[string]*hostPacer),
		sharedHosts:   shared,
		doneCh:        make(chan struct{}),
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

// SetLogf sets an optional printf-style logger for adaptive FEC state transitions.
func (p *PacedPacketConn) SetLogf(fn func(string, ...any)) {
	if fn == nil {
		p.logf.Store(nil)
		return
	}
	p.logf.Store(&fn)
}

func (p *PacedPacketConn) logFECTransition(host string, oldPct, newPct int, reason string, loss float64) {
	fnPtr := p.logf.Load()
	if fnPtr == nil || *fnPtr == nil || oldPct == newPct {
		return
	}
	// On gradual 1% scale-down, log the first drop (max->max-1) and every 5% milestone
	// (25%, 20%, 15%, 10%, 5%, 0%) to keep logs clean while remaining fully observable.
	if reason == "stable" && newPct != p.maxFECPct-1 && newPct%5 != 0 {
		return
	}
	(*fnPtr)("[auto-fec] host=%s fec=%d%%->%d%% (%s, loss=%.1f%%)", host, oldPct, newPct, reason, loss*100)
}

func (p *PacedPacketConn) fecFactorFor(fecPct int) float64 {
	if !p.fecEnabled || p.dataShards <= 0 || fecPct <= 0 {
		return 1.0
	}
	shardsX100 := fecPct * p.dataShards
	maxX100 := p.parityShards * 100
	if shardsX100 > maxX100 {
		shardsX100 = maxX100
	}
	return 1.0 + float64(shardsX100)/float64(p.dataShards*100)
}

func (p *PacedPacketConn) parityShardsForPct(fecPct int) int {
	if !p.fecEnabled || p.dataShards <= 0 || fecPct <= 0 {
		return 0
	}
	// Round to nearest whole shard count for telemetry summary.
	n := (fecPct*p.dataShards + 50) / 100
	if n > p.parityShards {
		n = p.parityShards
	}
	return n
}

// shouldEmitParity determines whether parity shard parityIdx in FEC block groupIdx
// should be emitted at the current fractional FEC overhead percentage fecPct (0..maxFECPct).
// Uses deterministic uniform dithering so e.g. 27% on 10/3 emits shards 0 & 1 always and
// shard 2 in 7 out of every 10 groups — 100% compatible with standard kcp-go FEC decoders.
func (p *PacedPacketConn) shouldEmitParity(groupIdx uint32, parityIdx int, fecPct int) bool {
	if !p.fecEnabled || p.dataShards <= 0 || p.parityShards <= 0 || fecPct <= 0 {
		return false
	}
	shardsX100 := fecPct * p.dataShards
	maxX100 := p.parityShards * 100
	if shardsX100 >= maxX100 {
		return parityIdx < p.parityShards
	}
	whole := shardsX100 / 100
	if parityIdx < whole {
		return true
	}
	if parityIdx > whole {
		return false
	}
	frac := uint64(shardsX100 % 100)
	if frac == 0 {
		return false
	}
	g := uint64(groupIdx)
	return ((g+1)*frac)/100 > (g*frac)/100
}

func (p *PacedPacketConn) desiredFECPct(loss float64) int {
	if !p.fecEnabled || p.maxFECPct <= 0 {
		return 0
	}
	switch {
	case loss < 0.01:
		return 0
	case loss < 0.05:
		n := (p.maxFECPct + 2) / 3
		if n > p.maxFECPct {
			n = p.maxFECPct
		}
		return n
	case loss < 0.14:
		n := (p.maxFECPct*2 + 2) / 3
		if n > p.maxFECPct {
			n = p.maxFECPct
		}
		return n
	default:
		return p.maxFECPct
	}
}

type fecChange struct {
	oldPct int
	newPct int
	reason string
	loss   float64
}

func (p *PacedPacketConn) updateAutoFECLocked(hp *hostPacer, now time.Time, sampleLoss float64, allowScaleDown bool) (chg fecChange) {
	if !p.autoFEC {
		return chg
	}
	cur := int(hp.activeFECPct.Load())
	upLoss := hp.lossEWMA
	if sampleLoss > upLoss {
		upLoss = sampleLoss
	}

	// 1. Post-FEC KCP packet loss detected (>=1%): scale UP rapidly, capped at configured maxFECPct.
	if upLoss >= 0.01 && cur < p.maxFECPct {
		wantUp := p.desiredFECPct(upLoss)
		if wantUp < cur+5 {
			wantUp = cur + 5
		}
		if wantUp > p.maxFECPct {
			wantUp = p.maxFECPct
		}
		hp.fecUpStreak++
		hp.fecDownSince = time.Time{}
		hp.fecWarmupDone = false
		// Fast scale-up: immediate jump to max on heavy spike (>=14%), or +5%/tier after 2 windows (~500ms).
		if sampleLoss >= 0.14 || hp.fecUpStreak >= 2 {
			if sampleLoss >= 0.14 {
				wantUp = p.maxFECPct
			}
			hp.activeFECPct.Store(int32(wantUp))
			hp.fecUpStreak = 0
			return fecChange{oldPct: cur, newPct: wantUp, reason: "loss", loss: upLoss}
		}
		return chg
	}

	// 2. Sustained continuous lossless traffic (<1%): hold for fecDownWarmup (default 10s),
	//    then step DOWN smoothly by 1% every fecDownStep (default 2s) down to 0% (10/0).
	//    For 10/3 (30%): stays 30% for 10s, reaches 20% at 30s, 10% at 50s, 0% at 70s.
	if allowScaleDown && sampleLoss < 0.01 && hp.lossEWMA < 0.01 && cur > 0 {
		hp.fecUpStreak = 0
		if hp.fecDownSince.IsZero() {
			hp.fecDownSince = now
			return chg
		}
		if !hp.fecWarmupDone {
			if p.fecDownWarmup > 0 && now.Sub(hp.fecDownSince) < p.fecDownWarmup {
				return chg
			}
			hp.fecWarmupDone = true
			if p.fecDownWarmup > 0 {
				hp.fecDownSince = now
				return chg
			}
		}
		stepDur := p.fecDownStep
		if stepDur <= 0 {
			stepDur = defaultFECDownStep
		}
		if now.Sub(hp.fecDownSince) >= stepDur {
			next := cur - 1
			hp.activeFECPct.Store(int32(next))
			hp.fecDownSince = now
			return fecChange{oldPct: cur, newPct: next, reason: "stable", loss: hp.lossEWMA}
		}
		return chg
	}

	// 3. Otherwise (sparse/intermittent traffic, loss at max, or already at 0%): reset streaks/timers.
	hp.fecUpStreak = 0
	hp.fecDownSince = time.Time{}
	hp.fecWarmupDone = false
	return chg
}

// resetIdleFECLocked restores full configured FEC once continuous traffic has been absent
// for >= fecIdleReset (default 12s), even if background smux keepalives or sparse pings occurred.
func (p *PacedPacketConn) resetIdleFECLocked(hp *hostPacer, now time.Time) (chg fecChange) {
	if !p.autoFEC || p.fecIdleReset <= 0 || hp.lastFlowAt.IsZero() {
		return chg
	}
	if now.Sub(hp.lastFlowAt) < p.fecIdleReset {
		return chg
	}
	oldPct := int(hp.activeFECPct.Load())
	hp.activeFECPct.Store(int32(p.maxFECPct))
	hp.fecUpStreak = 0
	hp.fecDownSince = time.Time{}
	hp.fecWarmupDone = false
	hp.lastFlowAt = time.Time{}
	hp.lastFlowNs.Store(0)
	hp.winNew = 0
	hp.winRetrans = 0
	hp.winStart = now
	if hp.ceilingTargetBps > 0 {
		effLoss := hp.lossEWMA
		if effLoss > p.maxLoss {
			effLoss = p.maxLoss
		}
		fecFac := p.fecFactorFor(p.maxFECPct)
		hp.wireBps = (hp.effectiveTargetBps * fecFac * 1.08) / (1.0 - effLoss)
	}
	if oldPct != p.maxFECPct {
		return fecChange{oldPct: oldPct, newPct: p.maxFECPct, reason: "idle", loss: hp.lossEWMA}
	}
	return chg
}

func (p *PacedPacketConn) newHostPacerLocked(hk string, now time.Time) *hostPacer {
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
		hostKey:            hk,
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
	hp.activeFECPct.Store(int32(p.maxFECPct))
	hp.lastActiveNs.Store(now.UnixNano())
	return hp
}

func (p *PacedPacketConn) getHostLocked(addr net.Addr, now time.Time) *hostPacer {
	hk := hostKey(addr)
	if hp, ok := p.hosts[hk]; ok {
		return hp
	}
	if p.sharedHosts != nil {
		p.sharedHosts.mu.Lock()
		hp, ok := p.sharedHosts.hosts[hk]
		if !ok {
			hp = p.newHostPacerLocked(hk, now)
			p.sharedHosts.hosts[hk] = hp
		}
		p.sharedHosts.mu.Unlock()
		p.hosts[hk] = hp
		return hp
	}
	hp := p.newHostPacerLocked(hk, now)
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
	fecFac := p.fecFactorFor(int(hp.activeFECPct.Load()))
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
//   - isParity:  FEC parity shard in block groupIdx with 0-based index parityIdx
func (p *PacedPacketConn) inspectOutgoing(pkt []byte) (isACKOnly bool, isPush bool, sn uint32, isParity bool, groupIdx uint32, parityIdx int) {
	off := 0
	if p.fecEnabled {
		if len(pkt) < fecHeaderLen {
			return len(pkt) < ackBypassMaxSz, false, 0, false, 0, -1
		}
		fecType := binary.LittleEndian.Uint16(pkt[4:6])
		if fecType == fecTypeParity {
			seqid := binary.LittleEndian.Uint32(pkt[0:4])
			pIdx := -1
			var gIdx uint32
			if p.shardSize > 0 {
				gIdx = seqid / uint32(p.shardSize)
				pIdx = int(seqid%uint32(p.shardSize)) - p.dataShards
			}
			return false, false, 0, true, gIdx, pIdx
		}
		if fecType == fecTypeData {
			off = fecHeaderLen + 2 // kcp-go FEC data packets prefix 2-byte length before KCP payload
		}
	}
	if len(pkt) < off+kcpMinHeader {
		return len(pkt) < ackBypassMaxSz, false, 0, false, 0, -1
	}
	cmd := pkt[off+4]
	if cmd == kcpCmdPush {
		return false, true, binary.LittleEndian.Uint32(pkt[off+12 : off+16]), false, 0, -1
	}
	// Pure ACK / WASK / WINS packet (single or coalesced): bypass pacing so ACKs stay instant.
	return true, false, 0, false, 0, -1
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

	var fecChg fecChange
	hp.mu.Lock()
	// 2. Update host-level real-time loss estimator, adaptive FEC, and overload self-protection.
	if isPush {
		// If continuous traffic has been absent for >= fecIdleReset (default 10s) — including
		// periods with only smux keepalives or sparse pings — immediately restore full configured
		// FEC parity shards BEFORE classifying this burst so the first packets of a new request
		// always enjoy full Reed-Solomon protection.
		fecChg = p.resetIdleFECLocked(hp, now)
	}
	if isNew {
		hp.winNew++
	} else if isRetrans {
		hp.winRetrans++
	}
	if isPush {
		total := hp.winNew + hp.winRetrans
		elapsedWin := now.Sub(hp.winStart)
		if elapsedWin >= 250*time.Millisecond && total >= 16 {
			retransLoss := float64(hp.winRetrans) / float64(total)
			sampleLoss := retransLoss
			overloadSampleLoss := retransLoss

			ackedSegs := hp.winAckedSegs.Swap(0)
			if ackedSegs > 0 && elapsedWin.Seconds() > 0 {
				deliveredBps := float64(ackedSegs) * p.segPayloadB / elapsedWin.Seconds()
				if hp.deliveryEWMA == 0 {
					hp.deliveryEWMA = deliveredBps
				} else {
					hp.deliveryEWMA = 0.7*hp.deliveryEWMA + 0.3*deliveredBps
				}
				// Delivery-backed sanity check for overload self-protection:
				// If ACKed forward progress is healthy despite KCP duplicate retransmits,
				// prevent false overload backoff while keeping full Brutal loss compensation.
				if ackedSegs >= hp.winNew/2 && total > 0 {
					delivRatio := float64(ackedSegs) / float64(total)
					if delivRatio > 1.0 {
						delivRatio = 1.0
					}
					if delivLoss := 1.0 - delivRatio; delivLoss < overloadSampleLoss {
						overloadSampleLoss = 0.6*delivLoss + 0.4*retransLoss
					}
				}
			}
			hp.lossEWMA = 0.7*hp.lossEWMA + 0.3*sampleLoss

			// Adaptive FEC parity pruning: ONLY allow scaling down when traffic is continuous
			// (window completed within <= 1s, i.e. >=16 PUSH pkt/s). Sparse/intermittent traffic
			// resets the scale-down timer and never drops FEC below current level.
			continuousFlow := elapsedWin <= time.Second
			if continuousFlow {
				hp.lastFlowAt = now
				hp.lastFlowNs.Store(nowNs)
			}
			if chg := p.updateAutoFECLocked(hp, now, sampleLoss, continuousFlow); chg.oldPct != chg.newPct {
				fecChg = chg
			}

			// Overload self-protection (only active when Brutal pacing ceiling is configured):
			// Distinguish sustained hard-port policer collapse (>maxLoss+5% for >=3 windows with
			// actual ACKed delivery far below wire rate) from startup bursts or normal ISP loss.
			if hp.ceilingTargetBps > 0 {
				overloadLoss := p.maxLoss + 0.05
				if overloadSampleLoss > overloadLoss && hp.deliveryEWMA > 0 && hp.wireBps > hp.deliveryEWMA*1.40 {
					hp.overloadStreak++
					hp.recoverStreak = 0
					if hp.overloadStreak >= 3 {
						newEff := hp.effectiveTargetBps * 0.85
						floorBps := overloadFloorMbps * 1_000_000.0 / 8.0
						if hp.ceilingTargetBps < floorBps {
							floorBps = hp.ceilingTargetBps
						}
						if delivFloor := hp.deliveryEWMA * 1.25; delivFloor > floorBps {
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
					if hp.recoverStreak >= 3 {
						newEff := hp.effectiveTargetBps * 1.15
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
				fecFac := p.fecFactorFor(int(hp.activeFECPct.Load()))
				hp.wireBps = (hp.effectiveTargetBps * fecFac * 1.08) / (1.0 - effLoss)
			}
			hp.winNew = 0
			hp.winRetrans = 0
			hp.winStart = now
		} else if elapsedWin >= time.Second {
			// Traffic paused or sparse (<16 PUSH/s): never scale FEC down during idle;
			// reset scale-down timer and decay transient loss/overload backoff.
			hp.lossEWMA *= 0.5
			hp.overloadStreak = 0
			hp.recoverStreak = 0
			hp.fecDownSince = time.Time{}
			hp.fecWarmupDone = false
			if hp.ceilingTargetBps > 0 {
				if hp.effectiveTargetBps < hp.ceilingTargetBps {
					hp.effectiveTargetBps = hp.ceilingTargetBps
					hp.syncKCPBucketLocked(false)
				}
				effLoss := hp.lossEWMA
				if effLoss > p.maxLoss {
					effLoss = p.maxLoss
				}
				fecFac := p.fecFactorFor(int(hp.activeFECPct.Load()))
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
		hk := hp.hostKey
		hp.mu.Unlock()
		p.logFECTransition(hk, fecChg.oldPct, fecChg.newPct, fecChg.reason, fecChg.loss)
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
	hk := hp.hostKey
	hp.mu.Unlock()
	p.logFECTransition(hk, fecChg.oldPct, fecChg.newPct, fecChg.reason, fecChg.loss)

	if waitDur > 0 {
		waitPacingTimer(waitDur, p.doneCh)
	}
}

func (p *PacedPacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	if !p.closed.Load() {
		isACK, isPush, sn, isParity, groupIdx, parityIdx := p.inspectOutgoing(b)
		if isParity && p.autoFEC && parityIdx >= 0 {
			ps := p.getPeer(addr)
			// Never prune parity shards after a long idle pause (>= fecIdleReset without
			// continuous flow); restore full configured FEC so first packets of new requests
			// stay protected.
			lastFlow := ps.host.lastFlowNs.Load()
			if lastFlow > 0 && p.fecIdleReset > 0 && (time.Now().UnixNano()-lastFlow) >= p.fecIdleReset.Nanoseconds() {
				ps.host.mu.Lock()
				chg := p.resetIdleFECLocked(ps.host, time.Now())
				hk := ps.host.hostKey
				ps.host.mu.Unlock()
				p.logFECTransition(hk, chg.oldPct, chg.newPct, chg.reason, chg.loss)
			}
			fecPct := int(ps.host.activeFECPct.Load())
			if !p.shouldEmitParity(groupIdx, parityIdx, fecPct) {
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
		ActiveFECPct:       p.maxFECPct,
		ActiveParityShards: p.parityShards,
	}
	now := time.Now()
	p.peersMu.RLock()
	firstHost := true
	for _, hp := range p.hosts {
		hp.mu.Lock()
		chg := p.resetIdleFECLocked(hp, now)
		hk := hp.hostKey
		if hp.effectiveTargetBps > s.EffectiveTargetMbps {
			s.EffectiveTargetMbps = hp.effectiveTargetBps
		}
		if hp.wireBps > s.WireMbps {
			s.WireMbps = hp.wireBps
		}
		if hp.lossEWMA > s.LossRatio {
			s.LossRatio = hp.lossEWMA
		}
		pct := int(hp.activeFECPct.Load())
		if firstHost || pct < s.ActiveFECPct {
			s.ActiveFECPct = pct
			s.ActiveParityShards = p.parityShardsForPct(pct)
			firstHost = false
		}
		hp.mu.Unlock()
		p.logFECTransition(hk, chg.oldPct, chg.newPct, chg.reason, chg.loss)
	}
	p.peersMu.RUnlock()
	s.EffectiveTargetMbps = s.EffectiveTargetMbps * 8.0 / 1_000_000.0
	s.WireMbps = s.WireMbps * 8.0 / 1_000_000.0
	return s
}
