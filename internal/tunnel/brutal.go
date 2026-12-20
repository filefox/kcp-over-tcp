package tunnel

import (
	"encoding/binary"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/juju/ratelimit"
	kcp "github.com/xtaci/kcp-go/v5"
	"golang.org/x/net/ipv4"

	"kcp-over-tcp/internal/config"
)

type packetBatchConn interface {
	ReadBatch(ms []ipv4.Message, flags int) (int, error)
	WriteBatch(ms []ipv4.Message, flags int) (int, error)
}

const (
	fecHeaderLen     = 6 // kcp-go FEC header: seqid(4B) + type(2B); followed by 2B payload len
	fecTypeData      = 0x00f1
	fecTypeParity    = 0x00f2
	fecTypeBypass    = 0x03f1 // explicit 0% FEC bypass data packet (dynamic-FEC peers)
	kcpCmdPush       = 81
	kcpMinHeader   = 24
	ackBypassMaxSz = 160

	overloadFloorMbps    = 20.0
	defaultAutoInitMbps  = 250.0
	defaultAutoMaxMbps   = 1000.0
	hardAutoCapMbps      = 2500.0
	dynamicMaxFECPct     = 60               // max FEC% when dynamic multi-tier FEC (20/8, 20/12) is negotiated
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
	mu                   sync.Mutex
	hostKey              string
	ceilingTargetBps     float64 // configured or negotiated min(server, client) ceiling
	effectiveTargetBps   float64 // overload-guarded / auto-tuned active goodput target
	probeMaxBps          float64 // upper ceiling for auto_tune upward probing
	explicitMax          bool    // true when max_bandwidth_mbps was explicitly configured/negotiated
	knownWireCapBps      float64 // learned port/path wire ceiling to avoid FEC-restore policer collisions
	tokens               float64
	lastRefill           time.Time
	winNew               uint64
	winRetrans           uint64
	winStart             time.Time
	winAckedSegs         atomic.Uint64
	lossEWMA             float64
	deliveryEWMA         float64
	overloadStreak       int
	recoverStreak        int
	activeFECPct         atomic.Int32 // adaptive FEC overhead percentage (0..maxFECPctForHost, e.g. 0..30 legacy, 0..60 dynamic)
	dynamicFEC           atomic.Bool  // true once peer negotiated capDynamicFEC (unlocks 20/8 & 20/12 tiers)
	fecColdFastConverge  bool         // true on cold start without memory: faster clean scale-down after 3s
	fecUpStreak          int
	fecDownSince         time.Time
	fecWarmupDone        bool
	cleanBulkStreak      int
	fecFloorPct          int
	fecFloorUntil        time.Time
	fecProbeActive       bool      // verifying whether a recent FEC scale-up actually reduced loss / lifted delivery
	fecProbePrevPct      int       // FEC% immediately before the scale-up being verified
	fecProbeBaseDeliv    float64   // pre-escalation ACKed delivery rate (bytes/s)
	fecProbeBaseWire     float64   // pre-escalation paced wire rate (bytes/s)
	fecProbeBaseLoss     float64   // pre-escalation loss ratio
	fecProbeAt           time.Time // timestamp when the FEC probe began
	fecProbeWindows      int       // post-settle bulk windows observed for this probe
	fecProbeBadWindows   int       // consecutive post-settle bulk windows confirming policer stall/drop
	fecPolicerCapPct     int       // temporary FEC% ceiling after a policer-rollback
	fecPolicerCapUntil   time.Time // expiry of fecPolicerCapPct & policerCapActive
	policerCapActive     bool      // true while enforcing knownWireCapBps after a cold-start policer rollback
	lastFlowAt           time.Time
	lastFlowNs           atomic.Int64
	rxFECData            atomic.Uint64
	rxFECParity          atomic.Uint64
	rxLastFECData        atomic.Uint64
	rxLastFECParity      atomic.Uint64
	rxObservedFECPct     atomic.Int32 // observed remote->local FEC% (-1 when not enough samples)
	minSRTTMs            int32
	lastSRTTMs           int32
	lastRTTVarMs         int32
	minSRTTAt            time.Time
	maxDeliveredBps      float64
	prevSafeTargetBps    float64
	cruiseUntil          time.Time
	fecHoldUntil         time.Time
	lastCleanLossAt      time.Time
	probingUp            bool
	hasCleanBaseline     bool
	plateauStreak        int
	kneeStreak           int
	cleanLossStreak      int
	appliedWnd           int
	appliedInterval      int
	intBootstrapped      bool
	lowTxStreak          int
	lastProbeAt          time.Time
	lastLoggedTargetMbps float64
	wireBps              float64
	kcpBucket            *ratelimit.Bucket
	kcpBucketBps         float64
	sessions             map[*kcp.UDPSession]struct{}
	lastActiveNs         atomic.Int64
	rxBytesWin           atomic.Uint64
	rxPktsWin            atomic.Uint64
	lastRxTuneNs         atomic.Int64
}

// PacedPacketConn wraps a net.PacketConn with a Hysteria/Brutal-inspired wire pacer:
//   - Pure KCP ACK/control frames bypass pacing completely (zero extra ACK RTT).
//   - Tracks live KCP PUSH sequence numbers per session and aggregates loss/pacing per remote IP.
//   - Supports per-IP negotiated bandwidth caps (min(server, client)) and overload self-protection
//     that gently steps down when sustained >55% loss indicates a hard-policer collapse, then
//     smoothly recovers once loss drops below 32%.
type PacedPacketConn struct {
	net.PacketConn
	batchConn       packetBatchConn
	targetBps       float64
	probeMaxBps     float64
	explicitMaxMbps int
	fecFactor       float64
	maxLoss         float64
	minBurst        float64
	segPayloadB     float64
	fecEnabled      bool
	autoFEC         bool
	autoTune        bool
	baseSndWnd      int
	baseRcvWnd      int
	fixedInterval   bool
	baseInterval    int
	baseResend      int
	dataShards      int
	parityShards    int
	shardSize       int
	maxFECPct       int
	fecDownWarmup   time.Duration
	fecDownStep     time.Duration
	fecIdleReset    time.Duration
	logf            atomic.Pointer[func(string, ...any)]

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
	autoTune := cfg.AutoTuneEnabled()
	if cfg.BandwidthMbps <= 0 && !autoFEC && !autoTune {
		return base
	}
	initMbps := float64(cfg.BandwidthMbps)
	if initMbps <= 0 && autoTune {
		initMbps = defaultAutoInitMbps
	}
	targetBps := initMbps * 1_000_000.0 / 8.0

	var probeMaxBps float64
	if cfg.MaxBandwidthMbps > 0 {
		probeMaxBps = float64(cfg.MaxBandwidthMbps) * 1_000_000.0 / 8.0
	} else if autoTune {
		probeMaxBps = targetBps * 2.0
		if defMax := defaultAutoMaxMbps * 1_000_000.0 / 8.0; defMax > probeMaxBps {
			probeMaxBps = defMax
		}
		if hardMax := hardAutoCapMbps * 1_000_000.0 / 8.0; probeMaxBps > hardMax {
			probeMaxBps = hardMax
		}
	} else {
		probeMaxBps = targetBps
	}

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

	_, baseInt, baseResend, _ := resolvedKCPNoDelay(cfg)
	baseSnd := cfg.SndWnd
	if baseSnd <= 0 {
		baseSnd = config.DefaultSndWnd
	}
	if baseSnd > maxSafeKCPWindow {
		baseSnd = maxSafeKCPWindow
	}
	baseRcv := cfg.RcvWnd
	if baseRcv <= 0 {
		baseRcv = config.DefaultRcvWnd
	}
	if baseRcv > maxSafeKCPWindow {
		baseRcv = maxSafeKCPWindow
	}

	bc, _ := base.(packetBatchConn)
	p := &PacedPacketConn{
		PacketConn:      base,
		batchConn:       bc,
		targetBps:       targetBps,
		probeMaxBps:     probeMaxBps,
		explicitMaxMbps: cfg.MaxBandwidthMbps,
		fecFactor:       fecFactor,
		maxLoss:         maxLoss,
		minBurst:        float64(burstKB * 1024),
		segPayloadB:     float64(mtu - kcpMinHeader),
		fecEnabled:      fecEnabled,
		autoFEC:         autoFEC,
		autoTune:        autoTune,
		baseSndWnd:      baseSnd,
		baseRcvWnd:      baseRcv,
		fixedInterval:   cfg.Interval > 0,
		baseInterval:    baseInt,
		baseResend:      baseResend,
		dataShards:      cfg.DataShards,
		parityShards:    cfg.ParityShards,
		shardSize:       shardSize,
		maxFECPct:       maxFECPct,
		fecDownWarmup:   defaultFECDownWarmup,
		fecDownStep:     defaultFECDownStep,
		fecIdleReset:    defaultFECIdleReset,
		peers:           make(map[string]*peerSession),
		hosts:           make(map[string]*hostPacer),
		sharedHosts:     shared,
		doneCh:          make(chan struct{}),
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

func makeKCPBucket(appTargetBps float64) *ratelimit.Bucket {
	appBps := appTargetBps
	if appBps < 64*1024 {
		appBps = 64 * 1024
	}
	kcpCap := int64(appBps * 0.006)
	if kcpCap < 128*1024 {
		kcpCap = 128 * 1024
	}
	if kcpCap > 384*1024 {
		kcpCap = 384 * 1024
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

func (p *PacedPacketConn) maxFECPctForHost(hp *hostPacer) int {
	if !p.fecEnabled {
		return 0
	}
	if p.autoFEC && hp != nil && hp.dynamicFEC.Load() {
		if dynamicMaxFECPct > p.maxFECPct {
			return dynamicMaxFECPct
		}
	}
	return p.maxFECPct
}

func (p *PacedPacketConn) tierForFECPct(pct int, dynamic bool) (tier uint8, ds, ps int) {
	if !dynamic || pct <= p.maxFECPct {
		return 0, p.dataShards, p.parityShards
	}
	if pct <= 40 {
		return 1, 20, 8
	}
	return 2, 20, 12
}

func (p *PacedPacketConn) fecShardsForTier(tier uint8) (ds, ps int) {
	if tier > 0 {
		if d, pr, ok := kcp.DynamicFECTierShards(tier); ok {
			return d, pr
		}
	}
	return p.dataShards, p.parityShards
}

func (p *PacedPacketConn) fecFactorFor(fecPct int) float64 {
	return p.fecFactorForHost(nil, fecPct)
}

func (p *PacedPacketConn) fecFactorForHost(hp *hostPacer, fecPct int) float64 {
	if !p.fecEnabled || p.dataShards <= 0 || fecPct <= 0 {
		return 1.0
	}
	maxPct := p.maxFECPctForHost(hp)
	if fecPct > maxPct {
		fecPct = maxPct
	}
	return 1.0 + float64(fecPct)/100.0
}

func (p *PacedPacketConn) parityShardsForPct(fecPct int) int {
	if !p.fecEnabled || p.dataShards <= 0 || fecPct <= 0 {
		return 0
	}
	_, ds, ps := p.tierForFECPct(fecPct, fecPct > p.maxFECPct)
	if ds <= 0 || ps <= 0 {
		return 0
	}
	// Round to nearest whole shard count for telemetry summary.
	n := (fecPct*ds + 50) / 100
	if n > ps {
		n = ps
	}
	return n
}

// shouldEmitParity determines whether parity shard parityIdx in FEC block groupIdx
// should be emitted at the current fractional FEC overhead percentage fecPct (0..maxFECPct).
// Uses deterministic uniform dithering so e.g. 27% on 10/3 emits shards 0 & 1 always and
// shard 2 in 7 out of every 10 groups — 100% compatible with standard kcp-go FEC decoders.
func (p *PacedPacketConn) shouldEmitParity(groupIdx uint32, parityIdx int, fecPct int) bool {
	return p.shouldEmitParityShards(groupIdx, parityIdx, fecPct, p.dataShards, p.parityShards)
}

func (p *PacedPacketConn) shouldEmitParityShards(groupIdx uint32, parityIdx int, fecPct int, ds, ps int) bool {
	if !p.fecEnabled || ds <= 0 || ps <= 0 || fecPct <= 0 {
		return false
	}
	shardsX100 := fecPct * ds
	maxX100 := ps * 100
	if shardsX100 >= maxX100 {
		return parityIdx < ps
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
	return p.desiredFECPctForMax(loss, p.maxFECPct)
}

func (p *PacedPacketConn) desiredFECPctForMax(loss float64, maxPct int) int {
	if !p.fecEnabled || maxPct <= 0 {
		return 0
	}
	if maxPct <= 30 {
		switch {
		case loss < 0.01:
			return 0
		case loss < 0.05:
			n := (maxPct + 2) / 3
			if n > maxPct {
				n = maxPct
			}
			return n
		case loss < 0.14:
			n := (maxPct*2 + 2) / 3
			if n > maxPct {
				n = maxPct
			}
			return n
		default:
			return maxPct
		}
	}
	// Dynamic multi-tier mapping (0% -> 10/3 [10..30%] -> 20/8 [40%] -> 20/12 [50..60%]):
	switch {
	case loss < 0.01:
		return 0
	case loss < 0.05:
		return 10
	case loss < 0.11:
		return 20
	case loss < 0.16:
		return 30
	case loss < 0.23:
		if maxPct < 40 {
			return maxPct
		}
		return 40
	case loss < 0.30:
		if maxPct < 50 {
			return maxPct
		}
		return 50
	default:
		return maxPct
	}
}

type fecChange struct {
	oldPct int
	newPct int
	reason string
	loss   float64
}

type autoTuneChange struct {
	oldMbps   float64
	newMbps   float64
	reason    string
	srttMs    int32
	delivMbps float64
	loss      float64
}

func (p *PacedPacketConn) logAutoTune(host string, chg autoTuneChange) {
	fnPtr := p.logf.Load()
	if fnPtr == nil || *fnPtr == nil || chg.reason == "" {
		return
	}
	(*fnPtr)("[auto-tune] host=%s target=%.0f->%.0f Mbps (%s, srtt=%dms, deliv=%.0f Mbps, loss=%.1f%%)",
		host, chg.oldMbps, chg.newMbps, chg.reason, chg.srttMs, chg.delivMbps, chg.loss*100)
}

func (p *PacedPacketConn) updateWireBpsLocked(hp *hostPacer) {
	if hp.effectiveTargetBps <= 0 {
		return
	}
	effLoss := hp.lossEWMA
	if effLoss > p.maxLoss {
		effLoss = p.maxLoss
	}
	headroom := 1.08
	activeFEC := int(hp.activeFECPct.Load())
	if p.autoTune && hp.hasCleanBaseline {
		if effLoss > 0.03 {
			effLoss = 0.03
		}
	}
	fecFac := p.fecFactorForHost(hp, activeFEC)
	hp.wireBps = (hp.effectiveTargetBps * fecFac * headroom) / (1.0 - effLoss)
	if !hp.probingUp && hp.knownWireCapBps > 0 && hp.wireBps > hp.knownWireCapBps {
		if (p.autoTune && hp.hasCleanBaseline && activeFEC > 0) || hp.policerCapActive {
			hp.wireBps = hp.knownWireCapBps
		}
	}
	p.syncKCPBucketLocked(hp, false)
}

// armFECProbeLocked snapshots pre-escalation delivery, wire rate, and loss whenever
// auto_fec scales UP under active pacing so verifyFECProbeLocked can distinguish
// true random loss (parity lowers loss / raises delivery) from a bufferless hard
// policer (raising wire rate into the token bucket stalls/drops delivery).
func (p *PacedPacketConn) armFECProbeLocked(hp *hostPacer, now time.Time, prevPct int, preWireBps float64, sampleLoss float64, deliveredBps float64) {
	if hp.ceilingTargetBps <= 0 || preWireBps <= 0 {
		return
	}
	baseDeliv := deliveredBps
	if hp.deliveryEWMA > baseDeliv {
		baseDeliv = hp.deliveryEWMA
	}
	if baseDeliv <= 0 {
		return
	}
	baseLoss := hp.lossEWMA
	if sampleLoss > baseLoss {
		baseLoss = sampleLoss
	}
	hp.fecProbeActive = true
	hp.fecProbePrevPct = prevPct
	hp.fecProbeBaseDeliv = baseDeliv
	hp.fecProbeBaseWire = preWireBps
	hp.fecProbeBaseLoss = baseLoss
	hp.fecProbeAt = now
	hp.fecProbeWindows = 0
	hp.fecProbeBadWindows = 0
}

// verifyFECProbeLocked checks whether a recent FEC scale-up actually reduced
// residual KCP loss or lifted ACKed goodput. If 2 consecutive post-settle bulk
// windows show stalled/falling delivery and unimproved loss while wire rate is
// over-driving the path (bufferless hard policer), it immediately rolls back FEC
// and locks knownWireCapBps below the inferred port ceiling.
func (p *PacedPacketConn) verifyFECProbeLocked(hp *hostPacer, now time.Time, sampleLoss float64, deliveredBps float64, curTxBps float64, isBulkWindow bool, floorBps float64) (fecChg fecChange, tuneChg autoTuneChange) {
	if !hp.fecPolicerCapUntil.IsZero() && !now.Before(hp.fecPolicerCapUntil) {
		hp.fecPolicerCapUntil = time.Time{}
		hp.fecPolicerCapPct = 0
		hp.policerCapActive = false
	}
	if !hp.fecProbeActive {
		return fecChg, tuneChg
	}
	if now.Sub(hp.fecProbeAt) > 6*time.Second {
		hp.fecProbeActive = false
		hp.fecProbeWindows = 0
		hp.fecProbeBadWindows = 0
		return fecChg, tuneChg
	}
	settleDur := 250 * time.Millisecond
	if hp.lastSRTTMs > 0 {
		if srttDur := time.Duration(hp.lastSRTTMs) * 2 * time.Millisecond; srttDur > settleDur {
			settleDur = srttDur
		}
	}
	if settleDur > 750*time.Millisecond {
		settleDur = 750 * time.Millisecond
	}
	if now.Sub(hp.fecProbeAt) < settleDur {
		return fecChg, tuneChg
	}
	if !isBulkWindow || deliveredBps <= 0 {
		return fecChg, tuneChg
	}
	hp.fecProbeWindows++

	// Pass (genuine random loss): parity clearly lifted goodput, or eliminated loss
	// without losing goodput, or sharply cut loss into a healthy <20% regime.
	if deliveredBps >= hp.fecProbeBaseDeliv*1.06 ||
		(sampleLoss < 0.04 && deliveredBps >= hp.fecProbeBaseDeliv*0.90) ||
		(hp.fecProbeBaseLoss > 0 && sampleLoss <= hp.fecProbeBaseLoss*0.72 && sampleLoss < 0.20 && deliveredBps >= hp.fecProbeBaseDeliv*0.95) {
		hp.fecProbeActive = false
		hp.fecProbeWindows = 0
		hp.fecProbeBadWindows = 0
		return fecChg, tuneChg
	}

	// Failure (over-bandwidth hard policer): actively pushing past delivered rate,
	// wire rate rose without delivery gain (or parity displaced goodput), and loss remained high.
	delivStalled := deliveredBps <= hp.fecProbeBaseDeliv*1.02 &&
		(hp.deliveryEWMA <= 0 || hp.deliveryEWMA <= hp.fecProbeBaseDeliv*1.04)
	lossUnimproved := (sampleLoss >= 0.08 && sampleLoss >= hp.fecProbeBaseLoss*0.88) ||
		(sampleLoss >= 0.25 && deliveredBps <= hp.fecProbeBaseDeliv*0.98)
	wireOverdriven := hp.wireBps > deliveredBps*1.35 &&
		curTxBps > deliveredBps*1.10 &&
		(hp.wireBps >= hp.fecProbeBaseWire*1.03 || deliveredBps < hp.fecProbeBaseDeliv*0.95)

	if delivStalled && lossUnimproved && wireOverdriven {
		hp.fecProbeBadWindows++
		if hp.fecProbeBadWindows < 2 {
			return fecChg, tuneChg
		}
		curPct := int(hp.activeFECPct.Load())
		rollbackPct := hp.fecProbePrevPct
		if rollbackPct > p.maxFECPct {
			rollbackPct = p.maxFECPct
		}
		if rollbackPct > 20 {
			rollbackPct = 20
		}
		if rollbackPct < 0 {
			rollbackPct = 0
		}
		p.setActiveFECLocked(hp, rollbackPct)
		hp.fecProbeActive = false
		hp.fecProbeWindows = 0
		hp.fecProbeBadWindows = 0
		hp.fecUpStreak = 0
		hp.cleanBulkStreak = 0
		hp.fecFloorPct = 0
		hp.fecFloorUntil = time.Time{}
		hp.fecWarmupDone = true
		hp.fecDownSince = now
		hp.fecPolicerCapPct = rollbackPct
		hp.fecPolicerCapUntil = now.Add(15 * time.Second)
		hp.policerCapActive = true
		hp.fecHoldUntil = now.Add(3 * time.Second)
		hp.cruiseUntil = now.Add(1500 * time.Millisecond)
		hp.probingUp = false
		hp.plateauStreak = 0
		hp.kneeStreak = 0

		// Estimate safe wire cap from pre-collapse smoothed delivery (not the
		// post-collapse trough) without multiplying by fecFac so wireBps drops
		// strictly below the hard policer and loss clears to 0% immediately.
		estDeliv := hp.deliveryEWMA
		if hp.fecProbeBaseDeliv > estDeliv {
			estDeliv = hp.fecProbeBaseDeliv
		}
		if estDeliv <= 0 {
			estDeliv = deliveredBps
		}
		// Convert smoothed pre-collapse goodput into wire payload rate at the
		// rolled-back FEC tier with 0.92 margin (accounting for ~6% L2/L3/L4/TLS
		// encapsulation overhead) without double-dividing by fecFac.
		rollbackFecFac := p.fecFactorForHost(hp, rollbackPct)
		estWireCap := estDeliv * rollbackFecFac * 0.92
		if hp.fecProbeBaseWire > 0 && estWireCap > hp.fecProbeBaseWire*0.85 {
			estWireCap = hp.fecProbeBaseWire * 0.85
		}
		minWireCap := floorBps * rollbackFecFac
		if estWireCap < minWireCap {
			estWireCap = minWireCap
		}
		hp.knownWireCapBps = estWireCap

		oldMbps := hp.effectiveTargetBps * 8.0 / 1_000_000.0
		newTarget := estWireCap / (rollbackFecFac * 1.08)
		if maxDrop := hp.effectiveTargetBps * 0.92; newTarget > maxDrop {
			newTarget = maxDrop
		}
		if newTarget < floorBps {
			newTarget = floorBps
		}
		if newTarget < hp.effectiveTargetBps {
			hp.effectiveTargetBps = newTarget
		}
		if hp.maxDeliveredBps == 0 || estDeliv < hp.maxDeliveredBps {
			hp.maxDeliveredBps = estDeliv
		}
		if hp.lossEWMA > 0.01 {
			hp.lossEWMA = 0.01
		}
		if hp.tokens > 0 {
			hp.tokens = 0
		}
		p.updateWireBpsLocked(hp)
		p.syncKCPBucketLocked(hp, true)
		newMbps := hp.effectiveTargetBps * 8.0 / 1_000_000.0
		hp.lastLoggedTargetMbps = newMbps

		if curPct != rollbackPct {
			fecChg = fecChange{oldPct: curPct, newPct: rollbackPct, reason: "policer-rollback", loss: sampleLoss}
		}
		if newMbps < oldMbps-0.5 {
			tuneChg = autoTuneChange{
				oldMbps: oldMbps, newMbps: newMbps, reason: "policer-rollback",
				srttMs: hp.lastSRTTMs, delivMbps: deliveredBps * 8.0 / 1_000_000.0, loss: sampleLoss,
			}
		}
		return fecChg, tuneChg
	}

	// Ambiguous window: clear bad streak and retire probe after 4 post-settle bulk windows.
	hp.fecProbeBadWindows = 0
	if hp.fecProbeWindows >= 4 {
		hp.fecProbeActive = false
		hp.fecProbeWindows = 0
	}
	return fecChg, tuneChg
}

func (p *PacedPacketConn) updateAutoFECLocked(hp *hostPacer, now time.Time, sampleLoss float64, allowScaleDown bool, srttInflated bool, isBulkWindow bool) (chg fecChange) {
	if !p.autoFEC {
		return chg
	}
	cur := int(hp.activeFECPct.Load())
	maxPct := p.maxFECPctForHost(hp)
	if !hp.fecPolicerCapUntil.IsZero() && now.Before(hp.fecPolicerCapUntil) && maxPct > hp.fecPolicerCapPct {
		maxPct = hp.fecPolicerCapPct
	}
	// Never escalate into high-redundancy dynamic tiers (>base 30%) unless:
	//  - we are in a real sustained bulk transfer (isBulkWindow && winNew >= 32, NOT an EOF tail-drain
	//    or connection-reset window where winNew == 0 yields artificial 99%-100% retrans ratios), AND
	//  - queueing delay / policer overload is absent (congested ports need rate backoff, not 60% parity).
	if maxPct > p.maxFECPct && (srttInflated || hp.overloadStreak > 0 || hp.kneeStreak > 0 || !isBulkWindow || hp.winNew < 32) {
		maxPct = p.maxFECPct
	}
	upLoss := hp.lossEWMA
	if sampleLoss > upLoss {
		upLoss = sampleLoss
	}

	// 1. Post-FEC KCP packet loss detected (>=1%): scale UP, capped at maxFECPctForHost
	//    (30% for legacy 10/3 peers, up to 60% [20/12] when capDynamicFEC is negotiated).
	//    When auto_tune is probing a proven clean link (or draining right after a policer-knee
	//    backoff), suppress FEC scale-up so probe-induced policer drops do not multiply wire rate.
	if upLoss >= 0.01 && cur < maxPct {
		if hp.fecProbeActive {
			return chg
		}
		if p.autoTune && hp.hasCleanBaseline && (!isBulkWindow || hp.probingUp || (!hp.fecHoldUntil.IsZero() && now.Before(hp.fecHoldUntil))) {
			return chg
		}
		// Require smoothed EWMA loss (not a single-window tail spike) to authorize >base 30% tiers.
		tierLoss := upLoss
		if cur >= p.maxFECPct {
			tierLoss = hp.lossEWMA
		}
		wantUp := p.desiredFECPctForMax(tierLoss, maxPct)
		if cur < p.maxFECPct {
			if wantUp < cur+5 {
				wantUp = cur + 5
			}
			// Never jump directly past base 30% on a single transient spike; require sustained EWMA >= 16%.
			if wantUp > p.maxFECPct && hp.lossEWMA < 0.16 {
				wantUp = p.maxFECPct
			}
		} else if wantUp <= cur {
			// Already at >=base 30% (10/3): do NOT escalate into high-redundancy Tier 1/2
			// (40%/50%/60%) unless smoothed EWMA loss genuinely exceeds that tier's threshold.
			hp.fecUpStreak = 0
			return chg
		}
		if wantUp > maxPct {
			wantUp = maxPct
		}
		hp.fecUpStreak++
		hp.cleanBulkStreak = 0
		hp.fecColdFastConverge = false
		hp.fecDownSince = time.Time{}
		hp.fecWarmupDone = false
		// Fast scale-up: immediate jump up to base 30% on heavy spike (>=14%) before clean baseline;
		// escalating ABOVE base 30% into 20/8 (40%) or 20/12 (60%) always requires >=2 consecutive
		// bulk windows (~500ms) of sustained loss so EOF tails / brief bursts never waste 60% parity.
		instantJump := cur < p.maxFECPct && sampleLoss >= 0.14 && (!p.autoTune || !hp.hasCleanBaseline)
		if instantJump || hp.fecUpStreak >= 2 {
			if instantJump {
				wantUp = p.maxFECPct
			}
			p.setActiveFECLocked(hp, wantUp)
			hp.fecUpStreak = 0
			floor := cur + 10
			if floor > 20 && maxPct <= 30 {
				floor = 20
			} else if floor > 30 {
				floor = 30
			}
			if floor > maxPct {
				floor = maxPct
			}
			if floor > hp.fecFloorPct {
				hp.fecFloorPct = floor
			}
			hp.fecFloorUntil = now.Add(60 * time.Second)
			return fecChange{oldPct: cur, newPct: wantUp, reason: "loss", loss: tierLoss}
		}
		return chg
	}

	fastFloor := 0
	if !hp.fecFloorUntil.IsZero() && now.Before(hp.fecFloorUntil) {
		fastFloor = hp.fecFloorPct
	} else {
		hp.fecFloorPct = 0
	}

	// 1b. High-rate lossless optimized route fast scale-down:
	//     after >=500ms (2x >=384 PUSH pkt windows) of <0.3% loss and stable RTT,
	//     step down 10% per 250ms window (30% -> 20% -> 10% -> 0% in ~1.25s),
	//     respecting fecFloorPct if real burst loss recently forced a snap-back.
	if p.autoTune && p.fecDownWarmup == defaultFECDownWarmup && p.fecDownStep == defaultFECDownStep &&
		allowScaleDown && hp.winNew >= 384 && sampleLoss < 0.003 && hp.lossEWMA < 0.003 && !srttInflated && cur > fastFloor {
		hp.fecUpStreak = 0
		hp.cleanBulkStreak++
		if hp.cleanBulkStreak >= 2 {
			next := cur - 10
			if next < fastFloor {
				next = fastFloor
			}
			p.setActiveFECLocked(hp, next)
			hp.fecDownSince = now
			hp.fecWarmupDone = true
			if next == 0 {
				hp.fecColdFastConverge = false
			}
			return fecChange{oldPct: cur, newPct: next, reason: "clean-fast", loss: hp.lossEWMA}
		}
		if hp.fecDownSince.IsZero() {
			hp.fecDownSince = now
		}
		return chg
	}
	hp.cleanBulkStreak = 0

	// 2. Sustained continuous lossless traffic (<1%):
	//    - Cold-start without memory (fecColdFastConverge): 3s warm-up, then -5%/1s fast convergence.
	//    - Normal mode: hold for fecDownWarmup (default 10s), then step DOWN smoothly by 1% every
	//      fecDownStep (default 2s) down to 0% (10/0).
	if allowScaleDown && sampleLoss < 0.01 && hp.lossEWMA < 0.01 && cur > 0 {
		hp.fecUpStreak = 0
		if hp.fecDownSince.IsZero() {
			hp.fecDownSince = now
			return chg
		}
		warmup := p.fecDownWarmup
		stepDur := p.fecDownStep
		stepDelta := 1
		reason := "stable"
		if hp.fecColdFastConverge && p.fecDownWarmup == defaultFECDownWarmup && p.fecDownStep == defaultFECDownStep {
			warmup = 3 * time.Second
			stepDur = 1 * time.Second
			stepDelta = 5
			reason = "cold-converge"
		}
		if !hp.fecWarmupDone {
			if warmup > 0 && now.Sub(hp.fecDownSince) < warmup {
				return chg
			}
			hp.fecWarmupDone = true
			if warmup > 0 {
				hp.fecDownSince = now
				return chg
			}
		}
		if stepDur <= 0 {
			stepDur = defaultFECDownStep
		}
		if now.Sub(hp.fecDownSince) >= stepDur {
			next := cur - stepDelta
			if next < 0 {
				next = 0
			}
			p.setActiveFECLocked(hp, next)
			hp.fecDownSince = now
			if next == 0 {
				hp.fecColdFastConverge = false
			}
			return fecChange{oldPct: cur, newPct: next, reason: reason, loss: hp.lossEWMA}
		}
		return chg
	}

	// 3. Otherwise (sparse/intermittent traffic, loss at max, or already at 0%): reset streaks/timers.
	hp.fecUpStreak = 0
	hp.cleanBulkStreak = 0
	hp.fecDownSince = time.Time{}
	hp.fecWarmupDone = false
	return chg
}

// setActiveFECLocked updates the host's active FEC overhead percentage and synchronizes
// both zero-compute parity skipping (0%) and dynamic RS tier (10/3 vs 20/8 vs 20/12)
// across all registered KCP sessions for this host.
func (p *PacedPacketConn) setActiveFECLocked(hp *hostPacer, pct int) {
	maxPct := p.maxFECPctForHost(hp)
	if pct < 0 {
		pct = 0
	}
	if pct > maxPct {
		pct = maxPct
	}
	hp.activeFECPct.Store(int32(pct))
	dyn := hp.dynamicFEC.Load()
	skip := p.autoFEC && pct == 0
	tier, _, _ := p.tierForFECPct(pct, dyn)
	for sess := range hp.sessions {
		sess.SetFECBypassMarker(dyn)
		sess.SetFECParitySkip(skip)
		sess.SetDynamicFECTier(tier)
	}
}

func (p *PacedPacketConn) resetIdleFECLocked(hp *hostPacer, now time.Time) (chg fecChange) {
	if !p.autoFEC || p.fecIdleReset <= 0 || hp.lastFlowAt.IsZero() {
		return chg
	}
	if now.Sub(hp.lastFlowAt) < p.fecIdleReset {
		return chg
	}
	oldPct := int(hp.activeFECPct.Load())
	p.setActiveFECLocked(hp, p.maxFECPct)
	hp.fecUpStreak = 0
	hp.cleanBulkStreak = 0
	hp.fecProbeActive = false
	hp.fecProbeWindows = 0
	hp.fecProbeBadWindows = 0
	hp.fecDownSince = time.Time{}
	hp.fecWarmupDone = false
	hp.lastFlowAt = time.Time{}
	hp.lastFlowNs.Store(0)
	hp.winNew = 0
	hp.winRetrans = 0
	hp.winStart = now
	if hp.ceilingTargetBps > 0 {
		p.updateWireBpsLocked(hp)
	}
	if oldPct != p.maxFECPct {
		return fecChange{oldPct: oldPct, newPct: p.maxFECPct, reason: "idle", loss: hp.lossEWMA}
	}
	return chg
}

func (p *PacedPacketConn) newHostPacerLocked(hk string, now time.Time) *hostPacer {
	// Keep wire drain rate at 1.08x initial headroom so kcp-go's internal sender.queue
	// stays drained and never triggers queueing-induced RTOs.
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
		probeMaxBps:        p.probeMaxBps,
		explicitMax:        p.explicitMaxMbps > 0,
		tokens:             p.burstFor(initWire),
		lastRefill:         now,
		winStart:           now,
		appliedWnd:         p.baseSndWnd,
		appliedInterval:    p.baseInterval,
		wireBps:            initWire,
		kcpBucket:          kcpBucket,
		kcpBucketBps:       p.targetBps,
		sessions:           make(map[*kcp.UDPSession]struct{}),
	}
	hp.activeFECPct.Store(int32(p.maxFECPct))
	hp.rxObservedFECPct.Store(-1)
	hp.lastActiveNs.Store(now.UnixNano())
	return hp
}

// EnableHostDynamicFEC unlocks multi-tier dynamic FEC (0% [0x03f1] <-> 10/3 <-> 20/8 [40%] <-> 20/12 [60%])
// for the remote host once both endpoints have negotiated capDynamicFEC.
func (p *PacedPacketConn) EnableHostDynamicFEC(addr net.Addr) {
	if !p.fecEnabled || !p.autoFEC || addr == nil {
		return
	}
	now := time.Now()
	p.peersMu.Lock()
	hp := p.getHostLocked(addr, now)
	p.peersMu.Unlock()
	hp.dynamicFEC.Store(true)
	hp.mu.Lock()
	for sess := range hp.sessions {
		sess.SetFECBypassMarker(true)
	}
	hp.mu.Unlock()
}

// HostMaxFECPct returns the active upper FEC ceiling (%) for addr (60% when dynamic multi-tier
// FEC is negotiated, otherwise the configured base maxFECPct such as 30%).
func (p *PacedPacketConn) HostMaxFECPct(addr net.Addr) int {
	if !p.fecEnabled {
		return 0
	}
	if addr == nil {
		return p.maxFECPct
	}
	p.peersMu.RLock()
	hp := p.hosts[hostKey(addr)]
	p.peersMu.RUnlock()
	return p.maxFECPctForHost(hp)
}

// SetHostInitialFECPct applies a negotiated initial FEC overhead percentage for addr.
// When fromMemory is true, the host immediately starts from the remembered level and
// skips the initial 10s warmup hold; when false (cold start), it enables faster initial
// lossless convergence after 3s while keeping full initial loss protection.
func (p *PacedPacketConn) SetHostInitialFECPct(addr net.Addr, pct int, fromMemory bool) int {
	if !p.fecEnabled || !p.autoFEC || addr == nil {
		return p.maxFECPct
	}
	now := time.Now()
	p.peersMu.Lock()
	hp := p.getHostLocked(addr, now)
	p.peersMu.Unlock()

	hp.mu.Lock()
	maxPct := p.maxFECPctForHost(hp)
	oldPct := int(hp.activeFECPct.Load())
	if pct < 0 {
		pct = 0
	}
	if pct > maxPct {
		pct = maxPct
	}
	p.setActiveFECLocked(hp, pct)
	if fromMemory {
		hp.fecWarmupDone = true
		hp.fecColdFastConverge = false
		hp.fecDownSince = now
	} else {
		hp.fecWarmupDone = false
		hp.fecColdFastConverge = true
		hp.fecDownSince = time.Time{}
	}
	if hp.ceilingTargetBps > 0 {
		p.updateWireBpsLocked(hp)
	}
	hk := hp.hostKey
	loss := hp.lossEWMA
	hp.mu.Unlock()
	if fromMemory && oldPct != pct {
		p.logFECTransition(hk, oldPct, pct, "negotiated", loss)
	}
	return pct
}

// HostFECMemorySample returns the host's current local->remote (upPct) and observed
// remote->local (downPct) FEC percentages for client-side persistent node memory.
func (p *PacedPacketConn) HostFECMemorySample(addr net.Addr) (upPct int, downPct int, hasUp bool, hasDown bool) {
	if !p.fecEnabled || addr == nil {
		return 0, 0, false, false
	}
	p.peersMu.RLock()
	hp := p.hosts[hostKey(addr)]
	p.peersMu.RUnlock()
	if hp == nil {
		return 0, 0, false, false
	}
	if hp.lastFlowNs.Load() > 0 {
		upPct = int(hp.activeFECPct.Load())
		hasUp = true
	}
	if obs := int(hp.rxObservedFECPct.Load()); obs >= 0 {
		downPct = obs
		hasDown = true
	}
	return upPct, downPct, hasUp, hasDown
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

func (p *PacedPacketConn) syncKCPBucketLocked(hp *hostPacer, force bool) {
	appTarget := hp.effectiveTargetBps
	if appTarget <= 0 {
		return
	}
	if hp.wireBps > 0 {
		fecFac := p.fecFactorForHost(hp, int(hp.activeFECPct.Load()))
		effLoss := hp.lossEWMA
		if effLoss > p.maxLoss {
			effLoss = p.maxLoss
		}
		if p.autoTune && hp.hasCleanBaseline && effLoss > 0.03 {
			effLoss = 0.03
		}
		// Reserve both FEC overhead and retransmit headroom inside wireBps so
		// KCP admission never outruns a capped software wire pacer and causes
		// self-inflicted queueing RTOs.
		if maxApp := hp.wireBps * (1.0 - effLoss) / (fecFac * 1.08); maxApp > 0 && appTarget > maxApp {
			appTarget = maxApp
		}
	}
	if !force && hp.kcpBucketBps > 0 {
		diff := appTarget - hp.kcpBucketBps
		if diff < 0 {
			diff = -diff
		}
		if diff/hp.kcpBucketBps < 0.05 {
			return
		}
	}
	hp.kcpBucket = makeKCPBucket(appTarget)
	hp.kcpBucketBps = appTarget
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
	appliedWnd := hp.appliedWnd
	appliedInt := hp.appliedInterval
	fecPct := int(hp.activeFECPct.Load())
	dyn := hp.dynamicFEC.Load()
	tier, _, _ := p.tierForFECPct(fecPct, dyn)
	hp.mu.Unlock()
	if b != nil {
		sess.SetBucket(b)
	}
	if p.autoFEC {
		sess.SetFECIdleReset(p.fecIdleReset)
		sess.SetFECBypassMarker(dyn)
		sess.SetFECParitySkip(fecPct == 0)
		sess.SetDynamicFECTier(tier)
	}
	if p.autoTune {
		if appliedWnd > p.baseSndWnd && appliedWnd <= maxSafeKCPWindow {
			rcvWnd := appliedWnd
			if p.baseRcvWnd > rcvWnd {
				rcvWnd = p.baseRcvWnd
			}
			sess.SetWindowSize(appliedWnd, rcvWnd)
		}
		if !p.fixedInterval && appliedInt > 0 && appliedInt != p.baseInterval {
			sess.SetNoDelay(1, appliedInt, p.baseResend, 1)
		}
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
	if !hp.explicitMax && p.autoTune {
		candMax := newBps * 2.0
		if defMax := defaultAutoMaxMbps * 1_000_000.0 / 8.0; defMax > candMax {
			candMax = defMax
		}
		if hardMax := hardAutoCapMbps * 1_000_000.0 / 8.0; candMax > hardMax {
			candMax = hardMax
		}
		hp.probeMaxBps = candMax
	}
	if hp.explicitMax && hp.probeMaxBps > 0 && hp.effectiveTargetBps > hp.probeMaxBps {
		hp.effectiveTargetBps = hp.probeMaxBps
	}
	hp.overloadStreak = 0
	hp.recoverStreak = 0
	hp.probingUp = false
	hp.plateauStreak = 0
	hp.kneeStreak = 0
	hp.cleanLossStreak = 0
	hp.cruiseUntil = time.Time{}
	hp.fecHoldUntil = time.Time{}
	hp.lastCleanLossAt = time.Time{}
	hp.lastProbeAt = time.Time{}
	hp.knownWireCapBps = 0
	hp.fecProbeActive = false
	hp.fecProbeWindows = 0
	hp.fecProbeBadWindows = 0
	hp.fecPolicerCapPct = 0
	hp.fecPolicerCapUntil = time.Time{}
	hp.policerCapActive = false
	p.updateWireBpsLocked(hp)
	if hp.tokens < -hp.wireBps*0.050 {
		hp.tokens = -hp.wireBps * 0.050
	}
	p.syncKCPBucketLocked(hp, true)
	hp.mu.Unlock()
}

// SetHostMaxTargetMbps updates the negotiated auto_tune upper probe ceiling for all
// sessions belonging to addr's remote IP.
func (p *PacedPacketConn) SetHostMaxTargetMbps(addr net.Addr, maxMbps int) {
	if maxMbps <= 0 {
		return
	}
	newMaxBps := float64(maxMbps) * 1_000_000.0 / 8.0
	now := time.Now()
	p.peersMu.Lock()
	hp := p.getHostLocked(addr, now)
	p.peersMu.Unlock()

	hp.mu.Lock()
	hp.probeMaxBps = newMaxBps
	hp.explicitMax = true
	if hp.effectiveTargetBps > hp.probeMaxBps {
		hp.effectiveTargetBps = hp.probeMaxBps
		p.updateWireBpsLocked(hp)
		p.syncKCPBucketLocked(hp, true)
		hp.mu.Unlock()
		return
	}
	p.updateWireBpsLocked(hp)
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
	// Target ~4ms of wire rate (min 48 KiB by default, capped at max(2*minBurst, 5ms wire rate)
	// <= 1 MiB) so 1-vCPU timer oversleep never discards refilled tokens at 500-2000M.
	b := wireBps * 0.004
	if b < p.minBurst {
		b = p.minBurst
	}
	maxCap := p.minBurst * 2
	if wireCap := wireBps * 0.005; wireCap > maxCap {
		maxCap = wireCap
	}
	if maxCap > 1024*1024 {
		maxCap = 1024 * 1024
	}
	if b > maxCap {
		b = maxCap
	}
	return b
}

// inspectOutgoing classifies a KCP/FEC packet:
//   - isACKOnly: small pure ACK/window-probe frame that should bypass pacing
//   - isPush:    KCP data segment with sequence number sn
//   - isParity:  FEC parity shard in block groupIdx with 0-based index parityIdx and tier geometry (ds, ps)
func (p *PacedPacketConn) inspectOutgoing(pkt []byte) (isACKOnly bool, isPush bool, sn uint32, isParity bool, groupIdx uint32, parityIdx int, ds int, ps int) {
	off := 0
	if p.fecEnabled {
		if len(pkt) < fecHeaderLen {
			return len(pkt) < ackBypassMaxSz, false, 0, false, 0, -1, 0, 0
		}
		fecRaw := binary.LittleEndian.Uint16(pkt[4:6])
		fecType := fecRaw & 0x00ff
		tier := uint8(fecRaw >> 8)
		if fecType == fecTypeParity {
			seqid := binary.LittleEndian.Uint32(pkt[0:4])
			d, pr := p.fecShardsForTier(tier)
			ss := d + pr
			pIdx := -1
			var gIdx uint32
			if ss > 0 {
				gIdx = seqid / uint32(ss)
				pIdx = int(seqid%uint32(ss)) - d
			}
			return false, false, 0, true, gIdx, pIdx, d, pr
		}
		if fecType == fecTypeData {
			off = fecHeaderLen + 2 // kcp-go FEC data packets prefix 2-byte length before KCP payload
		}
	}
	if len(pkt) < off+kcpMinHeader {
		return len(pkt) < ackBypassMaxSz, false, 0, false, 0, -1, 0, 0
	}
	cmd := pkt[off+4]
	if cmd == kcpCmdPush {
		return false, true, binary.LittleEndian.Uint32(pkt[off+12 : off+16]), false, 0, -1, 0, 0
	}
	// Pure ACK / WASK / WINS packet (single or coalesced): bypass pacing so ACKs stay instant.
	return true, false, 0, false, 0, -1, 0, 0
}

func (p *PacedPacketConn) paceWait(ps *peerSession, pktLen int, isPush bool, sn uint32) time.Duration {
	now := time.Now()
	var newCount, retransCount, pushCount int
	if isPush {
		pushCount = 1
		ps.snMu.Lock()
		if !ps.hasMaxSN {
			ps.hasMaxSN = true
			ps.maxSN = sn
			ps.txMaxSN.Store(sn)
			newCount = 1
		} else if int32(sn-ps.maxSN) > 0 {
			ps.maxSN = sn
			ps.txMaxSN.Store(sn)
			newCount = 1
		} else {
			retransCount = 1
		}
		ps.snMu.Unlock()
	}
	return p.paceWaitBatch(ps, now, pktLen, pushCount, newCount, retransCount)
}

func (p *PacedPacketConn) paceWaitBatch(ps *peerSession, now time.Time, totalBytes int, pushCount, newCount, retransCount int) time.Duration {
	nowNs := now.UnixNano()
	ps.lastActiveNs.Store(nowNs)

	hp := ps.host
	hp.lastActiveNs.Store(nowNs)

	var fecChg fecChange
	var tuneChg autoTuneChange
	var sessBuf [8]*kcp.UDPSession
	nSess := 0
	var winClosed bool
	var curWireBps, curTxBps, curLossEWMA float64
	var curMinSRTT int32
	var curAppliedWnd, curAppliedInt int
	isPush := pushCount > 0

	hp.mu.Lock()
	// 2. Update host-level real-time loss estimator, adaptive FEC, and hybrid auto-tuning.
	if isPush {
		// If continuous traffic has been absent for >= fecIdleReset (default 12s) — including
		// periods with only smux keepalives or sparse pings — immediately restore full configured
		// FEC parity shards BEFORE classifying this burst so the first packets of a new request
		// always enjoy full Reed-Solomon protection.
		fecChg = p.resetIdleFECLocked(hp, now)
	}
	if newCount > 0 {
		hp.winNew += uint64(newCount)
	}
	if retransCount > 0 {
		hp.winRetrans += uint64(retransCount)
	}
	if isPush {
		total := hp.winNew + hp.winRetrans
		elapsedWin := now.Sub(hp.winStart)
		bootstrapReady := p.autoTune && !p.fixedInterval && !hp.intBootstrapped && elapsedWin >= 120*time.Millisecond && total >= 64
		if (elapsedWin >= 250*time.Millisecond && total >= 16) || bootstrapReady {
			winClosed = true
			if bootstrapReady {
				hp.intBootstrapped = true
			}
			if elapsedWin.Seconds() > 0 {
				curTxBps = float64(total) * p.segPayloadB / elapsedWin.Seconds()
			}
			retransLoss := float64(hp.winRetrans) / float64(total)
			sampleLoss := retransLoss
			overloadSampleLoss := retransLoss

			var deliveredBps float64
			ackedSegs := hp.winAckedSegs.Swap(0)
			if ackedSegs > 0 && elapsedWin.Seconds() > 0 {
				deliveredBps = float64(ackedSegs) * p.segPayloadB / elapsedWin.Seconds()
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

			expectedWinSegs := 0.0
			if hp.effectiveTargetBps > 0 && p.segPayloadB > 0 {
				expectedWinSegs = (hp.effectiveTargetBps * elapsedWin.Seconds()) / p.segPayloadB
			}
			// Ignore pure post-EOF tail-drain windows (winNew == 0) on clean high-rate flows, and
			// classify bulk vs app-limited drain windows so partial EOF bursts never trigger
			// false 30% FEC snap-backs or policer-knee rate drops.
			isPureEOFDrain := p.autoTune && hp.hasCleanBaseline && expectedWinSegs >= 128 && hp.winNew == 0
			isBulkWindow := expectedWinSegs < 128 || float64(hp.winNew) >= expectedWinSegs*0.25
			if !isPureEOFDrain {
				if !p.autoTune || !hp.hasCleanBaseline || isBulkWindow || sampleLoss < 0.01 {
					hp.lossEWMA = 0.7*hp.lossEWMA + 0.3*sampleLoss
				}

				// Adaptive FEC parity pruning: ONLY allow scaling down when traffic is continuous
				// (window completed within <= 1s, i.e. >=16 PUSH pkt/s). Sparse/intermittent traffic
				// resets the scale-down timer and never drops FEC below current level.
				continuousFlow := elapsedWin <= time.Second
				if continuousFlow {
					hp.lastFlowAt = now
					hp.lastFlowNs.Store(nowNs)
				}

				if p.autoTune && deliveredBps > 0 {
					sampleDeliv := deliveredBps
					if hp.wireBps > 0 && sampleDeliv > hp.wireBps*1.05 {
						sampleDeliv = hp.wireBps * 1.05
					}
					if sampleLoss < 0.03 {
						if sampleDeliv > hp.maxDeliveredBps {
							hp.maxDeliveredBps = sampleDeliv
						} else if continuousFlow && hp.maxDeliveredBps > sampleDeliv {
							hp.maxDeliveredBps *= 0.995
							if hp.maxDeliveredBps < sampleDeliv {
								hp.maxDeliveredBps = sampleDeliv
							}
						}
					}
				}

				srttInflated := p.autoTune && hp.minSRTTMs > 0 && hp.lastSRTTMs > (hp.minSRTTMs*130)/100+10

				floorBps := overloadFloorMbps * 1_000_000.0 / 8.0
				if hp.ceilingTargetBps > 0 && hp.ceilingTargetBps < floorBps {
					floorBps = hp.ceilingTargetBps
				}

				policerRolledBack := false
				if rbFEC, rbTune := p.verifyFECProbeLocked(hp, now, sampleLoss, deliveredBps, curTxBps, isBulkWindow, floorBps); rbFEC.oldPct != rbFEC.newPct || rbTune.reason != "" {
					policerRolledBack = true
					if rbFEC.oldPct != rbFEC.newPct {
						fecChg = rbFEC
					}
					if rbTune.reason != "" {
						tuneChg = rbTune
					}
				} else {
					preWireBps := hp.wireBps
					if chg := p.updateAutoFECLocked(hp, now, sampleLoss, continuousFlow, srttInflated, isBulkWindow); chg.oldPct != chg.newPct {
						fecChg = chg
						if chg.newPct > chg.oldPct && chg.reason == "loss" {
							p.armFECProbeLocked(hp, now, chg.oldPct, preWireBps, sampleLoss, deliveredBps)
						}
					}
				}

				// Hybrid BBR/Brutal auto-tuning & overload self-protection:
				if hp.ceilingTargetBps > 0 && !policerRolledBack {
					probeMax := hp.probeMaxBps
					if probeMax <= 0 {
						probeMax = hp.ceilingTargetBps
					}

					if p.autoTune {
						settleDur := 350 * time.Millisecond
						if hp.lastSRTTMs > 0 {
							if srttDur := time.Duration(hp.lastSRTTMs) * 2 * time.Millisecond; srttDur > settleDur {
								settleDur = srttDur
							}
						}
						if settleDur > 750*time.Millisecond {
							settleDur = 750 * time.Millisecond
						}

						if continuousFlow && deliveredBps > 0 && sampleLoss < 0.005 && hp.lossEWMA < 0.006 && !srttInflated {
							// Case 1: Clean optimized route — probe upward or lock onto delivery plateau after settle.
							hp.hasCleanBaseline = true
							hp.cleanLossStreak = 0
							hp.kneeStreak = 0
							if now.After(hp.cruiseUntil) {
								effDeliv := deliveredBps
								if hp.deliveryEWMA > effDeliv {
									effDeliv = hp.deliveryEWMA
								}
								if isBulkWindow && hp.probingUp && !hp.lastProbeAt.IsZero() && now.Sub(hp.lastProbeAt) >= settleDur &&
									hp.maxDeliveredBps > 0 && hp.effectiveTargetBps > hp.maxDeliveredBps*1.20 {
									hp.plateauStreak++
									if hp.plateauStreak >= 3 {
										locked := hp.maxDeliveredBps * 1.05
										if locked < floorBps {
											locked = floorBps
										}
										if locked > probeMax {
											locked = probeMax
										}
										oldMbps := hp.effectiveTargetBps * 8.0 / 1_000_000.0
										newMbps := locked * 8.0 / 1_000_000.0
										hp.effectiveTargetBps = locked
										hp.probingUp = false
										hp.plateauStreak = 0
										hp.cruiseUntil = now.Add(4 * time.Second)
										hp.knownWireCapBps = hp.maxDeliveredBps * 1.02
										hp.lastLoggedTargetMbps = newMbps
										tuneChg = autoTuneChange{
											oldMbps: oldMbps, newMbps: newMbps, reason: "plateau",
											srttMs: hp.lastSRTTMs, delivMbps: deliveredBps * 8.0 / 1_000_000.0, loss: sampleLoss,
										}
									}
								} else if effDeliv >= hp.effectiveTargetBps*0.72 && hp.effectiveTargetBps < probeMax &&
									(hp.lastProbeAt.IsZero() || now.Sub(hp.lastProbeAt) >= settleDur/2) {
									hp.plateauStreak = 0
									hp.prevSafeTargetBps = hp.effectiveTargetBps
									gain := 1.08
									if hp.maxDeliveredBps == 0 || hp.effectiveTargetBps <= hp.maxDeliveredBps*1.12 {
										gain = 1.22
									}
									nextEff := hp.effectiveTargetBps * gain
									if nextEff > probeMax {
										nextEff = probeMax
									}
									if nextEff > hp.effectiveTargetBps {
										oldMbps := hp.effectiveTargetBps * 8.0 / 1_000_000.0
										newMbps := nextEff * 8.0 / 1_000_000.0
										hp.effectiveTargetBps = nextEff
										hp.probingUp = true
										hp.policerCapActive = false
										hp.lastProbeAt = now
										if hp.knownWireCapBps > 0 && nextEff > hp.knownWireCapBps {
											hp.knownWireCapBps = 0
										}
										if hp.lastLoggedTargetMbps == 0 || newMbps-hp.lastLoggedTargetMbps >= 50.0 || nextEff >= probeMax*0.999 {
											hp.lastLoggedTargetMbps = newMbps
											tuneChg = autoTuneChange{
												oldMbps: oldMbps, newMbps: newMbps, reason: "probe",
												srttMs: hp.lastSRTTMs, delivMbps: deliveredBps * 8.0 / 1_000_000.0, loss: sampleLoss,
											}
										}
									}
								} else if hp.lastProbeAt.IsZero() || now.Sub(hp.lastProbeAt) >= settleDur {
									hp.plateauStreak = 0
								}
							}
						} else if isBulkWindow && hp.hasCleanBaseline && (hp.probingUp || (hp.effectiveTargetBps > hp.ceilingTargetBps && (hp.lastCleanLossAt.IsZero() || now.Sub(hp.lastCleanLossAt) >= max(settleDur*2, 1200*time.Millisecond)))) && (sampleLoss >= 0.02 || srttInflated) {
							// Case 2: Policer or bottleneck knee detected across 2 consecutive bulk windows — back off monotonically.
							hp.kneeStreak++
							if hp.kneeStreak >= 2 {
								hp.kneeStreak = 0
								isRTTOnly := srttInflated && sampleLoss < 0.02
								kneeBps := hp.effectiveTargetBps * 0.90
								if !isRTTOnly {
									kneeBps = hp.effectiveTargetBps * 0.88
									if hp.maxDeliveredBps > 0 {
										if delivCap := hp.maxDeliveredBps * 0.92; delivCap < kneeBps {
											kneeBps = delivCap
										}
									} else if hp.prevSafeTargetBps > 0 {
										if safeCap := hp.prevSafeTargetBps * 0.92; safeCap < kneeBps {
											kneeBps = safeCap
										}
									}
								}
								kneeFloor := floorBps
								if hp.effectiveTargetBps >= hp.ceilingTargetBps && hp.ceilingTargetBps > kneeFloor {
									kneeFloor = hp.ceilingTargetBps
								}
								if kneeBps < kneeFloor {
									kneeBps = kneeFloor
								}
								if kneeBps > probeMax {
									kneeBps = probeMax
								}
								oldMbps := hp.effectiveTargetBps * 8.0 / 1_000_000.0
								newMbps := kneeBps * 8.0 / 1_000_000.0
								hp.effectiveTargetBps = kneeBps
								if hp.maxDeliveredBps > hp.effectiveTargetBps {
									hp.maxDeliveredBps = hp.effectiveTargetBps
								}
								hp.probingUp = false
								hp.plateauStreak = 0
								hp.cleanLossStreak = 0
								hp.lastCleanLossAt = now
								if hp.tokens > 0 {
									hp.tokens = 0
								}
								reason := "policer-knee"
								if isRTTOnly {
									reason = "rtt-bloat"
									hp.cruiseUntil = now.Add(2 * time.Second)
									hp.fecHoldUntil = now.Add(1 * time.Second)
								} else {
									hp.cruiseUntil = now.Add(4 * time.Second)
									hp.fecHoldUntil = now.Add(1500 * time.Millisecond)
									capBase := kneeBps
									if hp.maxDeliveredBps > capBase {
										capBase = hp.maxDeliveredBps
									}
									hp.knownWireCapBps = capBase * 1.02
								}
								p.updateWireBpsLocked(hp)
								p.syncKCPBucketLocked(hp, true)
								hp.lastLoggedTargetMbps = newMbps
								tuneChg = autoTuneChange{
									oldMbps: oldMbps, newMbps: newMbps, reason: reason,
									srttMs: hp.lastSRTTMs, delivMbps: deliveredBps * 8.0 / 1_000_000.0, loss: sampleLoss,
								}
							}
						} else if isBulkWindow && !hp.probingUp && sampleLoss >= 0.05 {
							// Case 3: Persistent random loss -> hand back to lossy Brutal regime.
							// Guard with fecHoldUntil and >=250ms spacing so draining high-RTT probe
							// bursts cannot wipe hasCleanBaseline inside a single RTT.
							hp.kneeStreak = 0
							if (hp.fecHoldUntil.IsZero() || !now.Before(hp.fecHoldUntil)) &&
								(hp.lastCleanLossAt.IsZero() || now.Sub(hp.lastCleanLossAt) >= 250*time.Millisecond) {
								hp.lastCleanLossAt = now
								hp.cleanLossStreak++
								if hp.cleanLossStreak >= 2 {
									hp.hasCleanBaseline = false
									if !hp.policerCapActive {
										hp.knownWireCapBps = 0
									}
								}
							}
						} else if isBulkWindow && !hp.probingUp && sampleLoss >= 0.02 {
							hp.kneeStreak = 0
							if (hp.fecHoldUntil.IsZero() || !now.Before(hp.fecHoldUntil)) &&
								(hp.lastCleanLossAt.IsZero() || now.Sub(hp.lastCleanLossAt) >= 250*time.Millisecond) {
								hp.lastCleanLossAt = now
								hp.cleanLossStreak++
								if hp.cleanLossStreak >= 3 {
									hp.hasCleanBaseline = false
									if !hp.policerCapActive {
										hp.knownWireCapBps = 0
									}
								}
							}
						} else {
							hp.kneeStreak = 0
						}
					}

					if (!p.autoTune || !hp.hasCleanBaseline) && !hp.fecProbeActive {
						if hp.policerCapActive && isBulkWindow && now.After(hp.cruiseUntil) {
							// While holding a learned cold-start policer wire cap, gently hill-climb
							// when loss is low (<5%) and trim slightly if loss rises (>=12%) so we
							// recover any rollback undershoot without re-triggering a policer avalanche.
							if sampleLoss < 0.05 && hp.knownWireCapBps > 0 && hp.effectiveTargetBps < hp.ceilingTargetBps {
								nextCap := hp.knownWireCapBps * 1.08
								nextEff := hp.effectiveTargetBps * 1.08
								if nextEff > hp.ceilingTargetBps {
									nextEff = hp.ceilingTargetBps
								}
								hp.knownWireCapBps = nextCap
								hp.effectiveTargetBps = nextEff
								hp.cruiseUntil = now.Add(1500 * time.Millisecond)
								p.syncKCPBucketLocked(hp, false)
							} else if sampleLoss >= 0.12 && hp.knownWireCapBps > 0 {
								curFac := p.fecFactorForHost(hp, int(hp.activeFECPct.Load()))
								minCap := floorBps * curFac
								nextCap := hp.knownWireCapBps * 0.94
								if nextCap < minCap {
									nextCap = minCap
								}
								hp.knownWireCapBps = nextCap
								if nextEff := nextCap / (curFac * 1.08); nextEff < hp.effectiveTargetBps {
									if nextEff < floorBps {
										nextEff = floorBps
									}
									hp.effectiveTargetBps = nextEff
								}
								hp.cruiseUntil = now.Add(3 * time.Second)
								p.syncKCPBucketLocked(hp, true)
							}
						}
						overloadLoss := p.maxLoss + 0.05
						if overloadSampleLoss > overloadLoss && hp.deliveryEWMA > 0 && hp.wireBps > hp.deliveryEWMA*1.40 {
							hp.overloadStreak++
							hp.recoverStreak = 0
							if hp.overloadStreak >= 3 {
								oldMbps := hp.effectiveTargetBps * 8.0 / 1_000_000.0
								newEff := hp.effectiveTargetBps * 0.85
								adjFloor := floorBps
								if delivFloor := hp.deliveryEWMA * 0.85; delivFloor > adjFloor {
									adjFloor = delivFloor
								}
								if newEff < adjFloor {
									newEff = adjFloor
								}
								if newEff < hp.effectiveTargetBps {
									hp.effectiveTargetBps = newEff
								}
								// If sustained >55% loss persists even as target nears delivered rate,
								// Brutal's 1/(1-loss)*fecFac inflation is trapping wireBps above a hard
								// policer: shed excess FEC and cap wireBps below inferred port capacity.
								if hp.effectiveTargetBps <= hp.deliveryEWMA*1.25 {
									curFEC := int(hp.activeFECPct.Load())
									rbFEC := curFEC
									if rbFEC > 20 {
										rbFEC = 20
										p.setActiveFECLocked(hp, rbFEC)
										if fecChg.oldPct == fecChg.newPct {
											fecChg = fecChange{oldPct: curFEC, newPct: rbFEC, reason: "overload-cap", loss: sampleLoss}
										}
									}
									rbFac := p.fecFactorForHost(hp, rbFEC)
									estCap := hp.deliveryEWMA * rbFac * 0.92
									if minCap := floorBps * rbFac; estCap < minCap {
										estCap = minCap
									}
									hp.knownWireCapBps = estCap
									hp.policerCapActive = true
									hp.fecFloorPct = 0
									hp.fecFloorUntil = time.Time{}
									hp.fecWarmupDone = true
									hp.fecDownSince = now
									hp.fecPolicerCapPct = rbFEC
									hp.fecPolicerCapUntil = now.Add(15 * time.Second)
									hp.fecHoldUntil = now.Add(3 * time.Second)
									hp.cruiseUntil = now.Add(1500 * time.Millisecond)
									if targetCap := estCap / (rbFac * 1.08); targetCap < hp.effectiveTargetBps {
										if targetCap < floorBps {
											targetCap = floorBps
										}
										hp.effectiveTargetBps = targetCap
									}
									if hp.lossEWMA > 0.01 {
										hp.lossEWMA = 0.01
									}
									if hp.tokens > 0 {
										hp.tokens = 0
									}
									newMbps := hp.effectiveTargetBps * 8.0 / 1_000_000.0
									if tuneChg.reason == "" && newMbps < oldMbps-0.5 {
										hp.lastLoggedTargetMbps = newMbps
										tuneChg = autoTuneChange{
											oldMbps: oldMbps, newMbps: newMbps, reason: "overload-cap",
											srttMs: hp.lastSRTTMs, delivMbps: deliveredBps * 8.0 / 1_000_000.0, loss: sampleLoss,
										}
									}
								}
								p.syncKCPBucketLocked(hp, true)
								hp.overloadStreak = 0
							}
						} else if !hp.policerCapActive && sampleLoss < 0.32 && hp.effectiveTargetBps < hp.ceilingTargetBps {
							hp.recoverStreak++
							hp.overloadStreak = 0
							if hp.recoverStreak >= 3 {
								newEff := hp.effectiveTargetBps * 1.15
								if newEff > hp.ceilingTargetBps {
									newEff = hp.ceilingTargetBps
								}
								hp.effectiveTargetBps = newEff
								p.syncKCPBucketLocked(hp, false)
								hp.recoverStreak = 0
							}
						} else {
							hp.overloadStreak = 0
							hp.recoverStreak = 0
						}
					}

					p.updateWireBpsLocked(hp)
				}
			}

			if p.autoTune {
				for s := range hp.sessions {
					sessBuf[nSess] = s
					nSess++
					if nSess == len(sessBuf) {
						break
					}
				}
				curWireBps = hp.wireBps
				curLossEWMA = hp.lossEWMA
				curMinSRTT = hp.minSRTTMs
				curAppliedWnd = hp.appliedWnd
				curAppliedInt = hp.appliedInterval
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
			hp.cleanLossStreak = 0
			hp.cleanBulkStreak = 0
			hp.plateauStreak = 0
			hp.kneeStreak = 0
			hp.probingUp = false
			hp.fecProbeActive = false
			hp.fecProbeWindows = 0
			hp.fecProbeBadWindows = 0
			if !hp.fecPolicerCapUntil.IsZero() && !now.Before(hp.fecPolicerCapUntil) {
				hp.fecPolicerCapUntil = time.Time{}
				hp.fecPolicerCapPct = 0
				hp.policerCapActive = false
			}
			hp.lastProbeAt = time.Time{}
			hp.fecDownSince = time.Time{}
			hp.fecWarmupDone = false
			if hp.ceilingTargetBps > 0 {
				if p.autoTune && hp.hasCleanBaseline && hp.maxDeliveredBps > hp.ceilingTargetBps {
					learned := hp.maxDeliveredBps * 0.94
					if learned < hp.ceilingTargetBps {
						learned = hp.ceilingTargetBps
					}
					if hp.probeMaxBps > 0 && learned > hp.probeMaxBps {
						learned = hp.probeMaxBps
					}
					if hp.effectiveTargetBps != learned {
						hp.effectiveTargetBps = learned
						p.syncKCPBucketLocked(hp, false)
					}
				} else if hp.effectiveTargetBps < hp.ceilingTargetBps {
					hp.effectiveTargetBps = hp.ceilingTargetBps
					p.syncKCPBucketLocked(hp, false)
				}
				p.updateWireBpsLocked(hp)
			}
			hp.winAckedSegs.Store(0)
			hp.winNew = 0
			hp.winRetrans = 0
			hp.winStart = now
		}
	}

	// 3. Shared per-host token-bucket pacing calculation with 0.5ms debt quantum.
	if hp.wireBps <= 0 {
		hk := hp.hostKey
		hp.mu.Unlock()
		p.logFECTransition(hk, fecChg.oldPct, fecChg.newPct, fecChg.reason, fecChg.loss)
		p.logAutoTune(hk, tuneChg)
		if winClosed && p.autoTune && nSess > 0 {
			p.tuneKCPSessions(hp, sessBuf[:nSess], now, curWireBps, curTxBps, curLossEWMA, curMinSRTT, curAppliedWnd, curAppliedInt)
		}
		return 0
	}
	dt := now.Sub(hp.lastRefill).Seconds()
	maxBurst := p.burstFor(hp.wireBps)
	if dt > 0 {
		hp.tokens += dt * hp.wireBps
		if hp.tokens > maxBurst {
			hp.tokens = maxBurst
		}
		hp.lastRefill = now
	}

	need := float64(totalBytes)
	hp.tokens -= need
	var waitDur time.Duration
	if hp.tokens < 0 {
		// Adaptive micro-batch quantum: ~1.5ms of wire rate (min 8 segments, capped at
		// min(maxBurst/2, 24 KiB)) so 50-300 Mbps links amortize SYS_SENDMMSG syscalls
		// across 8-18 frames without introducing perceptible RTT jitter.
		quantum := hp.wireBps * 0.0015
		if minQ := p.segPayloadB * 8; quantum < minQ {
			quantum = minQ
		}
		if quantum > 24*1024 {
			quantum = 24 * 1024
		}
		if halfBurst := maxBurst * 0.5; halfBurst > 0 && quantum > halfBurst {
			quantum = halfBurst
		}
		if quantum < need && need <= maxBurst {
			quantum = need
		}
		debt := -hp.tokens
		if debt >= quantum {
			waitDur = time.Duration((debt / hp.wireBps) * float64(time.Second))
			// Clamp individual packet wait so sudden pauses never stall shutdown.
			if waitDur > 50*time.Millisecond {
				waitDur = 50 * time.Millisecond
				hp.tokens = -hp.wireBps * 0.050
			}
		}
	}
	hk := hp.hostKey
	hp.mu.Unlock()
	p.logFECTransition(hk, fecChg.oldPct, fecChg.newPct, fecChg.reason, fecChg.loss)
	p.logAutoTune(hk, tuneChg)
	if winClosed && p.autoTune && nSess > 0 {
		p.tuneKCPSessions(hp, sessBuf[:nSess], now, curWireBps, curTxBps, curLossEWMA, curMinSRTT, curAppliedWnd, curAppliedInt)
	}
	return waitDur
}

func (p *PacedPacketConn) tuneKCPSessions(hp *hostPacer, sessions []*kcp.UDPSession, now time.Time, curWireBps, txBps, curLossEWMA float64, curMinSRTT int32, curAppliedWnd, curAppliedInt int) {
	var sumSRTT int64
	var cntSRTT int64
	var maxRTTVar int32
	for _, s := range sessions {
		srtt := s.GetSRTT()
		if srtt > 0 {
			sumSRTT += int64(srtt)
			cntSRTT++
			if rv := s.GetSRTTVar(); rv > maxRTTVar {
				maxRTTVar = rv
			}
		}
	}
	if cntSRTT == 0 {
		return
	}
	avgSRTT := int32(sumSRTT / cntSRTT)
	refSRTT := avgSRTT
	if curMinSRTT > 0 && refSRTT > curMinSRTT*2 {
		refSRTT = curMinSRTT * 2
	}
	bdpSegs := 0
	if curWireBps > 0 && p.segPayloadB > 0 {
		bdpSegs = int((curWireBps * (float64(refSRTT) / 1000.0) * 2.4) / p.segPayloadB)
	}
	wantSnd := p.baseSndWnd
	if bdpSegs > wantSnd {
		wantSnd = bdpSegs
	}
	if wantSnd < 1024 {
		wantSnd = 1024
	}
	if wantSnd > maxSafeKCPWindow {
		wantSnd = maxSafeKCPWindow
	}
	wantRcv := p.baseRcvWnd
	if bdpSegs > wantRcv {
		wantRcv = bdpSegs
	}
	if wantRcv < wantSnd {
		wantRcv = wantSnd
	}
	if wantRcv > maxSafeKCPWindow {
		wantRcv = maxSafeKCPWindow
	}

	bulkInt := int(avgSRTT) / 2
	if bulkInt < 25 {
		bulkInt = 25
	}
	if bulkInt > 90 {
		bulkInt = 90
	}
	enterBulk := txBps >= 4*1024*1024 && avgSRTT >= 50 && curLossEWMA < 0.035
	// Hysteresis: once in bulk mode, a single app-limited/EOF tail window must not snap the
	// interval back to 10ms. Leave bulk only on real loss, RTT collapse, or >=2 consecutive
	// low-rate windows (interactive traffic).
	stayBulkCond := avgSRTT >= 40 && curLossEWMA < 0.05

	diffWnd := wantSnd - curAppliedWnd
	if diffWnd < 0 {
		diffWnd = -diffWnd
	}
	needWnd := curAppliedWnd == 0 || diffWnd >= 1024

	hp.mu.Lock()
	// Re-read the applied interval under lock: concurrent pacing goroutines may have closed
	// adjacent windows and already switched modes since the caller's snapshot.
	curAppliedInt = hp.appliedInterval
	stayBulk := curAppliedInt > 10 && stayBulkCond
	wantInt := curAppliedInt
	if !p.fixedInterval {
		switch {
		case enterBulk:
			hp.lowTxStreak = 0
			wantInt = bulkInt
		case stayBulk:
			if txBps < 1024*1024 {
				hp.lowTxStreak++
			} else {
				hp.lowTxStreak = 0
			}
			if hp.lowTxStreak >= 2 {
				wantInt = 10
				hp.lowTxStreak = 0
			}
		default:
			hp.lowTxStreak = 0
			wantInt = 10
		}
	}
	needInt := !p.fixedInterval && wantInt > 0 && wantInt != curAppliedInt
	hp.lastSRTTMs = avgSRTT
	hp.lastRTTVarMs = maxRTTVar
	if curMinSRTT == 0 || avgSRTT < curMinSRTT || now.Sub(hp.minSRTTAt) >= 60*time.Second {
		hp.minSRTTMs = avgSRTT
		hp.minSRTTAt = now
	}
	if needWnd {
		hp.appliedWnd = wantSnd
	}
	if needInt {
		hp.appliedInterval = wantInt
	}
	hp.mu.Unlock()

	if !needWnd && !needInt {
		return
	}
	for _, s := range sessions {
		if needWnd {
			s.SetWindowSize(wantSnd, wantRcv)
		}
		if needInt {
			s.SetNoDelay(1, wantInt, p.baseResend, 1)
		}
	}
}

func (p *PacedPacketConn) maybeExpandRxWindow(hp *hostPacer, rxBps float64) {
	var sessBuf [8]*kcp.UDPSession
	nSess := 0
	hp.mu.Lock()
	for s := range hp.sessions {
		sessBuf[nSess] = s
		nSess++
		if nSess == len(sessBuf) {
			break
		}
	}
	curAppliedWnd := hp.appliedWnd
	curWireBps := hp.wireBps
	minSRTT := hp.minSRTTMs
	hp.mu.Unlock()
	if nSess == 0 {
		return
	}

	var sumSRTT, cntSRTT int64
	for _, s := range sessBuf[:nSess] {
		if srtt := s.GetSRTT(); srtt > 0 {
			sumSRTT += int64(srtt)
			cntSRTT++
		}
	}
	avgSRTT := minSRTT
	if cntSRTT > 0 {
		avgSRTT = int32(sumSRTT / cntSRTT)
	}
	if avgSRTT <= 0 {
		return
	}
	refBps := rxBps
	if curWireBps > refBps {
		refBps = curWireBps
	}
	if refBps <= 0 || p.segPayloadB <= 0 {
		return
	}
	bdpSegs := int((refBps * (float64(avgSRTT) / 1000.0) * 2.4) / p.segPayloadB)
	wantSnd := p.baseSndWnd
	if bdpSegs > wantSnd {
		wantSnd = bdpSegs
	}
	if wantSnd < 1024 {
		wantSnd = 1024
	}
	if wantSnd > maxSafeKCPWindow {
		wantSnd = maxSafeKCPWindow
	}
	wantRcv := p.baseRcvWnd
	if bdpSegs > wantRcv {
		wantRcv = bdpSegs
	}
	if wantRcv < wantSnd {
		wantRcv = wantSnd
	}
	if wantRcv > maxSafeKCPWindow {
		wantRcv = maxSafeKCPWindow
	}
	if wantRcv <= curAppliedWnd+1024 {
		return
	}

	hp.mu.Lock()
	if wantSnd > hp.appliedWnd {
		hp.appliedWnd = wantSnd
	}
	hp.mu.Unlock()
	for _, s := range sessBuf[:nSess] {
		s.SetWindowSize(wantSnd, wantRcv)
	}
}

func (p *PacedPacketConn) prepareOutgoingPacket(b []byte, addr net.Addr) (bool, time.Duration) {
	if p.closed.Load() {
		return true, 0
	}
	isACK, isPush, sn, isParity, groupIdx, parityIdx, ds, pr := p.inspectOutgoing(b)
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
		if !p.shouldEmitParityShards(groupIdx, parityIdx, fecPct, ds, pr) {
			p.prunedFECPkts.Add(1)
			return false, 0
		}
		p.pacedPkts.Add(1)
		return true, p.paceWait(ps, len(b), false, 0)
	}
	if isACK {
		p.bypassedACKs.Add(1)
		return true, 0
	}
	p.pacedPkts.Add(1)
	return true, p.paceWait(p.getPeer(addr), len(b), isPush, sn)
}

func (p *PacedPacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	send, waitDur := p.prepareOutgoingPacket(b, addr)
	if !send {
		return len(b), nil
	}
	if waitDur > 0 {
		waitPacingTimer(waitDur, p.doneCh)
	}
	return p.PacketConn.WriteTo(b, addr)
}

func (p *PacedPacketConn) flushWriteBatch(msgs []ipv4.Message) error {
	if len(msgs) == 0 {
		return nil
	}
	if p.batchConn != nil {
		for len(msgs) > 0 {
			n, err := p.batchConn.WriteBatch(msgs, 0)
			if err != nil {
				return err
			}
			if n <= 0 {
				break
			}
			msgs = msgs[n:]
		}
		return nil
	}
	var scratch [1600]byte
	for i := range msgs {
		var payload []byte
		if len(msgs[i].Buffers) == 1 {
			payload = msgs[i].Buffers[0]
		} else if len(msgs[i].Buffers) > 1 {
			off := 0
			for _, buf := range msgs[i].Buffers {
				off += copy(scratch[off:], buf)
			}
			payload = scratch[:off]
		}
		if _, err := p.PacketConn.WriteTo(payload, msgs[i].Addr); err != nil {
			return err
		}
	}
	return nil
}

type pacedBatchState struct {
	outBuf  [64]ipv4.Message
	scratch [1600]byte
	snBuf   [64]uint32
}

var pacedBatchPool = sync.Pool{
	New: func() any { return new(pacedBatchState) },
}

func (p *PacedPacketConn) WriteBatch(ms []ipv4.Message, _ int) (int, error) {
	if len(ms) == 0 {
		return 0, nil
	}
	if p.closed.Load() {
		if err := p.flushWriteBatch(ms); err != nil {
			return 0, err
		}
		return len(ms), nil
	}

	st := pacedBatchPool.Get().(*pacedBatchState)
	maxOut := 0
	defer func() {
		for i := 0; i < maxOut; i++ {
			st.outBuf[i] = ipv4.Message{}
		}
		pacedBatchPool.Put(st)
	}()

	now := time.Now()
	nowNs := now.UnixNano()
	const maxRunBytes = 24 * 1024

	var cachedAddr net.Addr
	var cachedPS *peerSession
	outN := 0
	runBytes := 0
	runPkts := 0
	pushN := 0
	prunedN := 0
	bypassedN := 0

	flushRun := func() error {
		if prunedN > 0 {
			p.prunedFECPkts.Add(uint64(prunedN))
			prunedN = 0
		}
		if bypassedN > 0 {
			p.bypassedACKs.Add(uint64(bypassedN))
			bypassedN = 0
		}
		if outN == 0 {
			return nil
		}
		if outN > maxOut {
			maxOut = outN
		}

		var waitDur time.Duration
		if runPkts > 0 && cachedPS != nil {
			p.pacedPkts.Add(uint64(runPkts))
			var newCount, retransCount int
			if pushN > 0 {
				cachedPS.snMu.Lock()
				for j := 0; j < pushN; j++ {
					sn := st.snBuf[j]
					if !cachedPS.hasMaxSN {
						cachedPS.hasMaxSN = true
						cachedPS.maxSN = sn
						newCount++
					} else if int32(sn-cachedPS.maxSN) > 0 {
						cachedPS.maxSN = sn
						newCount++
					} else {
						retransCount++
					}
				}
				if cachedPS.hasMaxSN {
					cachedPS.txMaxSN.Store(cachedPS.maxSN)
				}
				cachedPS.snMu.Unlock()
			}
			waitDur = p.paceWaitBatch(cachedPS, now, runBytes, pushN, newCount, retransCount)
		}

		err := p.flushWriteBatch(st.outBuf[:outN])
		outN = 0
		runBytes = 0
		runPkts = 0
		pushN = 0
		if err != nil {
			return err
		}
		if waitDur > 0 {
			waitPacingTimer(waitDur, p.doneCh)
			now = time.Now()
			nowNs = now.UnixNano()
		}
		return nil
	}

	for i := range ms {
		var payload []byte
		if len(ms[i].Buffers) == 1 {
			payload = ms[i].Buffers[0]
		} else if len(ms[i].Buffers) > 1 {
			off := 0
			for _, buf := range ms[i].Buffers {
				off += copy(st.scratch[off:], buf)
			}
			payload = st.scratch[:off]
		}

		addr := ms[i].Addr
		if cachedPS != nil && addr != cachedAddr && outN > 0 {
			if err := flushRun(); err != nil {
				return i, err
			}
		}

		isACK, isPush, sn, isParity, groupIdx, parityIdx, ds, pr := p.inspectOutgoing(payload)
		if isParity && p.autoFEC && parityIdx >= 0 {
			if cachedPS == nil || addr != cachedAddr {
				cachedPS = p.getPeer(addr)
				cachedAddr = addr
			}
			lastFlow := cachedPS.host.lastFlowNs.Load()
			if lastFlow > 0 && p.fecIdleReset > 0 && (nowNs-lastFlow) >= p.fecIdleReset.Nanoseconds() {
				cachedPS.host.mu.Lock()
				chg := p.resetIdleFECLocked(cachedPS.host, now)
				hk := cachedPS.host.hostKey
				cachedPS.host.mu.Unlock()
				p.logFECTransition(hk, chg.oldPct, chg.newPct, chg.reason, chg.loss)
			}
			fecPct := int(cachedPS.host.activeFECPct.Load())
			if !p.shouldEmitParityShards(groupIdx, parityIdx, fecPct, ds, pr) {
				prunedN++
				continue
			}
			st.outBuf[outN] = ms[i]
			outN++
			runPkts++
			runBytes += len(payload)
		} else if isACK {
			bypassedN++
			st.outBuf[outN] = ms[i]
			outN++
		} else {
			if cachedPS == nil || addr != cachedAddr {
				cachedPS = p.getPeer(addr)
				cachedAddr = addr
			}
			st.outBuf[outN] = ms[i]
			outN++
			runPkts++
			runBytes += len(payload)
			if isPush {
				st.snBuf[pushN] = sn
				pushN++
			}
		}

		if outN == len(st.outBuf) || runBytes >= maxRunBytes {
			if err := flushRun(); err != nil {
				return i, err
			}
		}
	}

	if err := flushRun(); err != nil {
		return len(ms) - outN, err
	}
	return len(ms), nil
}

func (p *PacedPacketConn) ReadBatch(ms []ipv4.Message, flags int) (int, error) {
	if len(ms) == 0 {
		return 0, nil
	}
	var count int
	var err error
	if p.batchConn != nil {
		count, err = p.batchConn.ReadBatch(ms, flags)
	} else {
		var n int
		var addr net.Addr
		n, addr, err = p.PacketConn.ReadFrom(ms[0].Buffers[0])
		if err == nil {
			ms[0].N = n
			ms[0].Addr = addr
			count = 1
		}
	}
	if count > 0 {
		var cachedAddr net.Addr
		var cachedPS *peerSession
		for i := 0; i < count; i++ {
			n := ms[i].N
			addr := ms[i].Addr
			if n <= 0 || addr == nil || len(ms[i].Buffers) == 0 {
				continue
			}
			una, hasUNA, isFECData, isFECParity, isBypass := p.inspectIncoming(ms[i].Buffers[0][:n])
			if !hasUNA && !p.autoTune && !isFECData && !isFECParity && !isBypass {
				continue
			}
			if addr != cachedAddr {
				cachedPS = p.getPeerReadOnly(addr)
				cachedAddr = addr
			}
			if cachedPS != nil {
				p.recordIncomingPacketForPeer(cachedPS, una, n, hasUNA, isFECData, isFECParity, isBypass)
			}
		}
	}
	return count, err
}

func (p *PacedPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, addr, err := p.PacketConn.ReadFrom(b)
	if err == nil && n > 0 && addr != nil {
		una, hasUNA, isFECData, isFECParity, isBypass := p.inspectIncoming(b[:n])
		if hasUNA || p.autoTune || isFECData || isFECParity || isBypass {
			p.recordIncomingPacket(addr, una, n, hasUNA, isFECData, isFECParity, isBypass)
		}
	}
	return n, addr, err
}

func (p *PacedPacketConn) inspectIncoming(pkt []byte) (una uint32, hasUNA bool, isFECData bool, isFECParity bool, isBypass bool) {
	off := 0
	if p.fecEnabled {
		if len(pkt) < fecHeaderLen {
			return 0, false, false, false, false
		}
		fecRaw := binary.LittleEndian.Uint16(pkt[4:6])
		if fecRaw == fecTypeBypass {
			isBypass = true
			off = fecHeaderLen + 2
		} else {
			fecType := fecRaw & 0x00ff
			if fecType == fecTypeParity {
				return 0, false, false, true, false
			}
			if fecType == fecTypeData {
				isFECData = true
				off = fecHeaderLen + 2
			}
		}
	}
	if len(pkt) < off+kcpMinHeader {
		return 0, false, isFECData, false, isBypass
	}
	return binary.LittleEndian.Uint32(pkt[off+16 : off+20]), true, isFECData, false, isBypass
}

func (p *PacedPacketConn) getPeerReadOnly(addr net.Addr) *peerSession {
	p.peersMu.RLock()
	ps := p.peers[addr.String()]
	p.peersMu.RUnlock()
	return ps
}

func (p *PacedPacketConn) recordIncomingPacket(addr net.Addr, una uint32, pktBytes int, hasUNA, isFECData, isFECParity, isBypass bool) {
	ps := p.getPeerReadOnly(addr)
	if ps == nil {
		return
	}
	p.recordIncomingPacketForPeer(ps, una, pktBytes, hasUNA, isFECData, isFECParity, isBypass)
}

func (p *PacedPacketConn) recordIncomingPacketForPeer(ps *peerSession, una uint32, pktBytes int, hasUNA, isFECData, isFECParity, isBypass bool) {
	if isBypass {
		ps.host.rxObservedFECPct.Store(0)
	} else if isFECParity {
		ps.host.rxFECParity.Add(1)
	} else if isFECData {
		dTotal := ps.host.rxFECData.Add(1)
		if dTotal&63 == 0 {
			prevD := ps.host.rxLastFECData.Swap(dTotal)
			pTotal := ps.host.rxFECParity.Load()
			prevP := ps.host.rxLastFECParity.Swap(pTotal)
			if dd := dTotal - prevD; dd >= 32 {
				dp := pTotal - prevP
				pct := int((dp*100 + dd/2) / dd)
				if pct > dynamicMaxFECPct {
					pct = dynamicMaxFECPct
				}
				ps.host.rxObservedFECPct.Store(int32(pct))
			}
		}
	}
	if hasUNA {
		if !ps.hasRxUNA.Load() {
			ps.rxUNA.Store(una)
			ps.hasRxUNA.Store(true)
		} else {
			for {
				cur := ps.rxUNA.Load()
				delta := int32(una - cur)
				if delta <= 0 {
					break
				}
				if ps.rxUNA.CompareAndSwap(cur, una) {
					if delta < 65536 {
						ps.host.winAckedSegs.Add(uint64(delta))
					}
					break
				}
			}
		}
	}
	if p.autoTune && pktBytes > 0 {
		ps.host.rxBytesWin.Add(uint64(pktBytes))
		if ps.host.rxPktsWin.Add(1)&63 == 0 {
			nowNs := time.Now().UnixNano()
			prevNs := ps.host.lastRxTuneNs.Load()
			if prevNs == 0 {
				ps.host.lastRxTuneNs.CompareAndSwap(0, nowNs)
				return
			}
			if nowNs-prevNs >= 250_000_000 && ps.host.lastRxTuneNs.CompareAndSwap(prevNs, nowNs) {
				rxB := ps.host.rxBytesWin.Swap(0)
				rxBps := float64(rxB) / (float64(nowNs-prevNs) / 1e9)
				p.maybeExpandRxWindow(ps.host, rxBps)
			}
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
