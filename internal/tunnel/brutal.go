package tunnel

import (
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	kcp "github.com/xtaci/kcp-go/v5"
	"golang.org/x/net/ipv4"

	"kot/internal/config"
	"kot/pkg/transport"
)

type packetBatchConn interface {
	ReadBatch(ms []ipv4.Message, flags int) (int, error)
	WriteBatch(ms []ipv4.Message, flags int) (int, error)
}

const (
	fecHeaderLen          = 6 // kcp-go FEC header: seqid(4B) + type(2B); followed by 2B payload len
	fecTypeData           = 0x00f1
	fecTypeParity         = 0x00f2
	fecTypeTailParity     = 0x00f4 // shortened-RS tail-closing parity packet (never pruned)
	fecTypeHARQParity     = 0x00f5 // Type-II RS-HARQ repair parity packet (never pruned)
	fecTypeHARQTailParity = 0x00f6 // Type-II RS-HARQ tail repair parity packet (never pruned)
	fecTypeStreamData     = 0x00f7 // sliding-window StreamFEC data packet
	fecTypeStreamRepair   = 0x00f8 // sliding-window StreamFEC repair packet (never pruned)
	fecTypeStreamHARQ     = 0x01f8 // sliding-window StreamFEC on-demand HARQ repair packet (never pruned)
	fecTypeBypass         = 0x03f1 // explicit 0% FEC bypass data packet (dynamic-FEC peers)

	kcpCmdPush     = 81
	kcpCmdAck      = 82
	kcpCmdWask     = 83
	kcpCmdWins     = 84
	kcpMinHeader   = 24
	ackBypassMaxSz = 160

	// Sparse interactive PUSH boost (Q1): bounded FQ-CoDel-style deficit budget
	// letting tiny interactive packets bypass bulk token-bucket sleep without
	// affecting aggregate pacing rate or policer safety.
	sparseBoostMaxPktBytes = 256
	sparseBoostBurstBytes  = 2048.0
	sparseBoostMaxRateBps  = 64.0 * 1024.0
	sparseBoostMinWireMbps = 8.0

	overloadFloorMbps    = 4.0
	startupInitMbps      = 16.0
	wireOverheadIPv4     = 84 // Eth(14)+IPv4(20)+TCP(20)+TLS(13)+AEAD(16) ≈ 83B
	wireOverheadIPv6     = 104
	defaultAutoInitMbps  = 250.0
	defaultAutoMaxMbps   = 1000.0
	hardAutoCapMbps      = 2500.0
	dynamicMaxFECPct     = 60               // max FEC% when dynamic multi-tier FEC (20/8, 20/12) is negotiated
	extMaxFECPct         = 95               // max FEC% when extended K=40 tiers (40/10..40/38) are negotiated
	defaultFECDownWarmup = 10 * time.Second // hold full configured FEC for 10s of clean flow before scaling down
	defaultFECDownStep   = 2 * time.Second  // -1% FEC every 2s after warm-up (30%->20% at 30s, 30%->0% at 70s)
	defaultFECIdleReset  = 12 * time.Second // restore full configured FEC after >=12s without continuous flow

	bbrStartup uint8 = 1
	bbrDrain   uint8 = 2
	bbrProbeBW uint8 = 3

	probeCruise uint8 = 0
	probeDown   uint8 = 1
	probeUp     uint8 = 2
	probeRTT    uint8 = 3

	txBWFilterWindow = 10 * time.Second
	rxBWFilterWindow = 10 * time.Minute

	sessCapDynamic uint8 = 1 << 0
	sessCapExt     uint8 = 1 << 1
	sessCapTail    uint8 = 1 << 2
	sessCapStream  uint8 = 1 << 3

	bpsPerMbps = 1_000_000.0 / 8.0
)

func mbpsToBps(mbps float64) float64 {
	return mbps * bpsPerMbps
}

func bpsToMbps(bps float64) float64 {
	return bps / bpsPerMbps
}

func clampFloat64(v, lo, hi float64) float64 {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func clampInt(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func clampInt32(v, lo, hi int32) int32 {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func clampDuration(v, lo, hi time.Duration) time.Duration {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

// BrutalStats summarizes aggregate pacing and adaptive FEC telemetry across active hosts.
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

type peerTxSeqState struct {
	snMu     sync.Mutex
	hasMaxSN bool
	maxSN    uint32
	txMaxSN  atomic.Uint32
	rxUNA    atomic.Uint32
	hasRxUNA atomic.Bool
}

type peerRxReorderState struct {
	rxSNMu              sync.Mutex
	rxHasMaxSN          bool
	rxMaxSN             uint32
	rxMaxSNTimeNs       int64
	rxSeen              rxSeenWindow
	rxSettledSN         uint32
	rxEpochNs           [32]int64 // arrival timestamp ring indexed by (sn>>3)&31
	rxReordWndPkts      int       // RACK-TLP adaptive reorder holdback (0..192 pkts)
	rxReordWndMs        int32     // RACK-TLP adaptive reorder time window (0..80 ms)
	rxCleanReordFlushes int       // consecutive flushes with 0 observed reorders (for decay)
	rxPendingExp        uint64
	rxPendingMiss       uint64
	rxPendingReord      uint64
	rxTotalFlushed      uint64
	rxHasPendingOWD     bool
	rxPendingOWDRxMs    uint32
	rxPendingOWDPktTS   uint32
	pipeOWD             owdTracker
	qBins               [16]float32
	qBinEpoch           [16]int64
	rxLossAccExp        uint64
	rxLossAccMiss       uint64
}

type peerRateMetrics struct {
	rxBytesWin        atomic.Uint64
	rxRatePkts        atomic.Uint64
	lastRxRateNs      atomic.Int64
	rxBpsAtomic       atomic.Int64
	lastBulkRxNs      atomic.Int64
	txBytesWin        atomic.Uint64
	lastTxRateNs      atomic.Int64
	txBpsAtomic       atomic.Int64
	lastBulkTxNs      atomic.Int64
	lastActiveNs      atomic.Int64
	srttMsAtomic      atomic.Int32
	rttVarMsAtomic    atomic.Int32
	delivBpsAtomic    atomic.Int64
	lossMilliAtomic   atomic.Int32 // smoothed per-session TX loss in [0..1000]
	lossSampleAtNs    atomic.Int64
	rxLossMilliAtomic atomic.Int32 // smoothed per-session RX raw loss in [0..1000]
	rxLossSampleAtNs  atomic.Int64
	srttSampleAtNs    atomic.Int64
	stalledAtomic     atomic.Bool
}

// peerSession tracks per-KCP-session sequence state, RACK-TLP RX gap settlement,
// and lock-free rate metrics used by multipath scheduling.
type peerSession struct {
	peerTxSeqState
	peerRxReorderState
	peerRateMetrics
	txLossAccSegs uint64 // guarded by host.mu
	txLossAccLost uint64 // guarded by host.mu
	host          *hostPacer
}

type hostRateState struct {
	ceilingTargetBps     float64 // configured or negotiated min(server, client) ceiling
	effectiveTargetBps   float64 // overload-guarded / auto-tuned active goodput target
	probeMaxBps          float64 // upper ceiling for auto_tune upward probing
	downMaxBps           float64 // negotiated inbound (RX) ceiling for auto-stripe metrics
	explicitMax          bool    // true when max_bandwidth_mbps was explicitly configured/negotiated
	knownWireCapBps      float64 // learned port/path wire ceiling to avoid FEC-restore policer collisions
	tokens               float64
	lastRefill           time.Time
	sparseTokens         float64
	lastSparseRefill     time.Time
	winNew               uint64
	winRetrans           uint64
	winWireBytes         uint64
	winStart             time.Time
	winStartFECPct       int
	winAckedSegs         atomic.Uint64
	lossEWMA             float64
	retransEWMA          float64
	deliveryEWMA         float64
	overloadStreak       int
	recoverStreak        int
	wireBps              float64
	wireBpsAtomic        atomic.Int64
	congestedAtomic      atomic.Bool
	kcpBucket            *kcp.Bucket
	kcpBucketBps         float64
	lastFlowAt           time.Time
	lastBulkFlowAt       time.Time
	bulkResumedAt        time.Time
	lastFlowNs           atomic.Int64
	lastTxBps            float64
	txRateEWMAAtomic     atomic.Int64
	lastTxAt             time.Time
	lastRxBps            float64
	rxRateEWMA           float64
	rxRateEWMAAtomic     atomic.Int64
	lastRxAt             time.Time
	lastHighRxAt         time.Time
	lastHighRxBps        float64
	rxPeakBps            float64
	bwFilter             winMaxFilter
	rxBWFilter           winMaxFilter
	rxBytesWin           atomic.Uint64
	rxPktsWin            atomic.Uint64
	lastRxTuneNs         atomic.Int64
	lastLoggedTargetMbps float64
}

type hostFECState struct {
	activeFECPct        atomic.Int32 // adaptive FEC overhead percentage (0..maxFECPctForHost)
	dynamicFEC          atomic.Bool  // true once peer negotiated capDynamicFEC (unlocks 20/8 & 20/12 tiers)
	extFEC              atomic.Bool  // true once peer negotiated capExtFEC (unlocks K=40 tiers 4..7)
	streamFEC           atomic.Bool  // true once peer negotiated capStreamFEC (sliding-window StreamFEC)
	tailFEC             atomic.Bool  // true once peer negotiated capTailFEC (unlocks 2ms tail-closing RS parity)
	fecColdFastConverge bool         // true on cold start without memory: faster clean scale-down after 3s
	fecUpStreak         int
	fecExtUpStreak      int
	fecExtDownStreak    int
	fecExtUpAt          time.Time
	fecDownSince        time.Time
	lastFECDownAt       time.Time
	fecCleanPkts        uint64
	fecCleanBackoff     uint8
	fecExtDownBackoff   uint8
	fecLastExtDownAt    time.Time
	fecLastCleanDropAt  time.Time
	fecCleanZeroSince   time.Time
	fecWarmupDone       bool
	cleanBulkStreak     int
	cleanRetransStreak  int
	fecFloorPct         int
	fecFloorUntil       time.Time
	fecHoldUntil        time.Time
	fecProbeActive      bool      // verifying whether a recent FEC scale-up reduced loss / lifted delivery
	fecProbePrevPct     int       // FEC% immediately before the scale-up being verified
	fecProbeBaseDeliv   float64   // pre-escalation ACKed delivery rate (bytes/s)
	fecProbeBaseWire    float64   // pre-escalation paced wire rate (bytes/s)
	fecProbeBaseLoss    float64   // pre-escalation loss ratio
	fecProbeAt          time.Time // timestamp when the FEC probe began
	fecProbeWindows     int       // post-settle bulk windows observed for this probe
	fecProbeBadWindows  int       // consecutive post-settle bulk windows confirming policer stall/drop
	fecPolicerCapPct    int       // temporary FEC% ceiling after a policer-rollback
	fecPolicerCapUntil  time.Time // expiry of fecPolicerCapPct & policerCapActive
	policerCapActive    bool      // true while enforcing knownWireCapBps after a cold-start policer rollback
	bulkActiveFECPct    atomic.Int32
	rxFECData           atomic.Uint64
	rxFECBulkData       atomic.Uint64
	rxFECParity         atomic.Uint64
	rxLastFECData       atomic.Uint64
	rxLastFECBulkData   atomic.Uint64
	rxLastFECParity     atomic.Uint64
	rxLastFECSampleNs   atomic.Int64
	rxObservedFECPct    atomic.Int32
}

type hostRTTState struct {
	srttSeeded          atomic.Bool
	minSRTTMs           int32
	minSRTTMsAtomic     atomic.Int32
	rxReordWaitMs       atomic.Uint32
	lastSRTTMs          int32
	lastRTTVarMs        int32
	prevNetSRTTMs       int32
	minSRTTAt           time.Time
	lastNearMinRTTAt    time.Time
	srttElevatedSince   time.Time
	srttElevatedMinMs   int32
	sizeSplitFloorMs    int32
	sizeSplitFloorAt    time.Time
	rxBulkMinSRTTMs     int32
	rxBulkMinSRTTAt     time.Time
	peerTxMinRTTMs      int32
	peerTxMinRTTAt      time.Time
	lastPathRTTOOBAt    time.Time
	rttTrend            rttTrendEstimator
	rttBloatStreak      int
	rttCleanStreak      int
	congested           bool
	backoffUntil        time.Time
	backoffSRTTMs       int32
	blackholeStreak     int
	mtuBlackholeClamped bool
}

type burstBucketEstimator struct {
	episodeActive  bool
	episodeStartAt time.Time
	peakDelivBps   float64
	peakDelivAt    time.Time
	peakSendBps    float64
	burstBytes     float64
	cliffStreak    int
	cliffDelivSum  float64
	cliffDelivCnt  int
	cliffStartAt   time.Time

	detected       bool
	steadyCapBps   float64
	estBucketBytes float64
	detectedAt     time.Time
	confirmCount   int
}

func (e *burstBucketEstimator) resetEpisode() {
	e.episodeActive = false
	e.episodeStartAt = time.Time{}
	e.peakDelivBps = 0
	e.peakDelivAt = time.Time{}
	e.peakSendBps = 0
	e.burstBytes = 0
	e.cliffStreak = 0
	e.cliffDelivSum = 0
	e.cliffDelivCnt = 0
	e.cliffStartAt = time.Time{}
}

func (e *burstBucketEstimator) reset() {
	*e = burstBucketEstimator{}
}

type hostBBRState struct {
	bbrStarted               bool
	bbrState                 uint8
	burstPolicer             burstBucketEstimator
	startupCapBps            float64
	startupBestDeliv         float64
	startupFullRounds        int
	startupOverrunRounds     int
	idleResetStartup         bool
	probeSubState            uint8
	probeGain                float64
	probeStartAt             time.Time
	probeUpDelivSum          float64
	probeUpDelivCnt          int
	probeUpMaxSentBps        float64
	probeCruiseDelivEWMA     float64
	probeAcceptStreak        int
	nextDownCheckAt          time.Time
	probeDownGain            float64
	probeDownUrgent          bool
	probeDownBaseLoss        float64
	probeDownBaseDeliv       float64
	probeDownDelivSum        float64
	probeDownDelivCnt        int
	probeRTTMinMs            int32
	probeRTTReason           uint8
	lastProbeRTTAt           time.Time
	resumeWireBps            float64
	resumeMinRTTMs           int32
	resumeActive             bool
	resumeRetreatSettleUntil time.Time
	drainStartAt             time.Time
	drainUntil               time.Time
	drainMinSRTTMs           int32
	drainLateMinSRTTMs       int32
	drainStartSRTTMs         int32
	drainFromStartup         bool
	drainPreStartupCapBps    float64
	drainGain                float64
	peakDelivWireBps         float64
	peakDelivAt              time.Time
	burstLearnedBps          float64
	burstLearnedAt           time.Time
	stripeProbeHoldUntil     time.Time
	maxDeliveredBps          float64
	prevSafeTargetBps        float64
	prevProbeDelivBps        float64
	cruiseUntil              time.Time
	lastCleanLossAt          time.Time
	lastProbeAt              time.Time
	probingUp                bool
	hasCleanBaseline         bool
	plateauStreak            int
	kneeStreak               int
	cleanLossStreak          int
	capConfirmCount          int
	cruiseOverloadStreak     int
	fate                     pacePhaseStats
	randomLossEst            float64
	randomLossProven         bool
}

type hostPeerOOBState struct {
	rxRawLossEWMA           float64
	rxLossHasSample         atomic.Bool
	rxLossSeeded            bool
	rxLossTracker           lossTracker
	rxOWD                   owdTracker
	stripeHintSent          bool
	stripeHintNotifiedLoss  float64
	peerRawLoss             float64
	peerRawLossValid        bool
	peerRawExp              uint32
	peerRawLost             uint32
	peerRawLastAt           time.Time
	recentPeerRawLoss       float64
	recentPeerRawAt         time.Time
	peerSteadyLoss          float64
	peerSteadyHasSample     bool
	peerSteadyExp           uint32
	peerSteadyLost          uint32
	peerSteadySeen          int
	peerSteadyInit          bool
	peerBurstLevel          uint8
	peerOWDValid            bool
	peerFwdQueueMs          int32
	peerFwdSlope            float64
	peerOWDAt               time.Time
	peerWinExp              uint32
	peerWinLost             uint32
	peerWinInit             bool
	lastOOBSentNs           atomic.Int64
	lastOOBReportedPermille atomic.Int32
	lastOOBSentValid        bool
	lastOOBSentExp          uint32
	lastOOBSentLost         uint32
}

type hostSessionState struct {
	appliedWnd        int
	appliedRcvWnd     int
	ackDupCount       atomic.Int32
	appliedInterval   int
	intBootstrapped   bool
	lowTxStreak       int
	appliedACKNoDelay  bool
	lowACKStreak       int
	appliedTailPolicer bool
	bulkRateStreak     int
	activeSessCount   int
	sessions          map[*kcp.UDPSession]struct{}
	sessTelemetry     map[*kcp.UDPSession]kcp.SessionTelemetry
	sessLastActive    map[*kcp.UDPSession]time.Time
	sessLastBulkAt    map[*kcp.UDPSession]time.Time
	sessPeer          map[*kcp.UDPSession]*peerSession
	sessTxBps         map[*kcp.UDPSession]float64
	sessAppliedInt    map[*kcp.UDPSession]int
	sessAppliedACK    map[*kcp.UDPSession]bool
	sessCaps          map[*kcp.UDPSession]uint8
}

// hostPacer aggregates Brutal pacing, loss estimation, overload self-protection,
// and negotiated bandwidth ceiling per remote IP across all parallel/striped KCP
// sessions sharing the same physical path.
type hostPacer struct {
	mu           sync.Mutex
	hostKey      string
	lastActiveNs atomic.Int64
	hostRateState
	hostFECState
	hostRTTState
	hostBBRState
	hostPeerOOBState
	hostSessionState
	sizeProfile sizeProfileTracker
}

// PacedPacketConn wraps a net.PacketConn with a Hysteria/Brutal-inspired wire pacer
// and adaptive multi-tier/StreamFEC controller.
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
	fixedACKNoDelay bool
	baseInterval    int
	baseResend      int
	cfgMTU          int
	dataShards      int
	parityShards    int
	maxFECPct       int
	fecDownWarmup   time.Duration
	fecDownStep     time.Duration
	fecIdleReset    time.Duration
	logf            atomic.Pointer[func(string, ...any)]

	peersMu      sync.RWMutex
	peers        map[string]*peerSession
	hosts        map[string]*hostPacer
	peerHostKeys map[string]string // optional peerAddr -> "<ip>#<clientID>" override for NAT client isolation
	sharedHosts  *HostPacerTable

	pacedPkts         atomic.Uint64
	bypassedACKs      atomic.Uint64
	prunedFECPkts     atomic.Uint64
	sparseBoostedPkts atomic.Uint64
	closed            atomic.Bool
	doneCh        chan struct{}
}

// HostPacerTable allows multiple PacedPacketConn instances (e.g. all striped ClientPool
// slots dialing the same remote server IP) to share a single per-host Brutal token bucket,
// KCP admission bucket, delivery estimator, and adaptive FEC state.
type HostPacerTable struct {
	mu           sync.RWMutex
	hosts        map[string]*hostPacer
	onStripeHint atomic.Pointer[func()]
}

// NewHostPacerTable creates an empty shared per-host pacer table.
func NewHostPacerTable() *HostPacerTable {
	return &HostPacerTable{hosts: make(map[string]*hostPacer)}
}

// SetOnStripeHint registers an optional non-blocking callback invoked when a host
// records its first live RX loss sample, seeds loss from memory, or sees loss jump.
func (t *HostPacerTable) SetOnStripeHint(fn func()) {
	if t == nil {
		return
	}
	if fn == nil {
		t.onStripeHint.Store(nil)
		return
	}
	t.onStripeHint.Store(&fn)
}

func (t *HostPacerTable) notifyStripeHint() {
	if t == nil {
		return
	}
	if fnPtr := t.onStripeHint.Load(); fnPtr != nil && *fnPtr != nil {
		(*fnPtr)()
	}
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
// when cfg.BandwidthMbps > 0, cfg.AutoFECEnabled(), or cfg.AutoTuneEnabled() is true.
func WrapBrutalPacketConn(base net.PacketConn, cfg config.KCPConfig) net.PacketConn {
	return WrapBrutalPacketConnShared(base, cfg, nil)
}

func resolveInitialPacingRates(cfg config.KCPConfig, autoTune bool) (targetBps, probeMaxBps float64, txMaxMbps int) {
	initMbps := float64(cfg.BandwidthMbps)
	if initMbps <= 0 && autoTune {
		initMbps = defaultAutoInitMbps
	}
	targetBps = mbpsToBps(initMbps)
	txMaxMbps = cfg.EffectiveMaxUpBandwidthMbps()
	switch {
	case txMaxMbps > 0:
		probeMaxBps = mbpsToBps(float64(txMaxMbps))
		if targetBps > probeMaxBps {
			targetBps = probeMaxBps
		}
	case autoTune:
		probeMaxBps = clampFloat64(targetBps*2.0, mbpsToBps(defaultAutoMaxMbps), mbpsToBps(hardAutoCapMbps))
	default:
		probeMaxBps = targetBps
	}
	return targetBps, probeMaxBps, txMaxMbps
}

func normalizeKCPWindow(wnd, defWnd int) int {
	if wnd <= 0 {
		wnd = defWnd
	}
	return clampInt(wnd, 1, maxSafeKCPWindow)
}

// WrapBrutalPacketConnShared wraps base like WrapBrutalPacketConn, sharing per-host pacing
// and adaptive FEC state across all PacedPacketConn instances bound to shared.
func WrapBrutalPacketConnShared(base net.PacketConn, cfg config.KCPConfig, shared *HostPacerTable) net.PacketConn {
	autoFEC := cfg.AutoFECEnabled()
	autoTune := cfg.AutoTuneEnabled()
	if cfg.BandwidthMbps <= 0 && !autoFEC && !autoTune {
		return base
	}
	targetBps, probeMaxBps, txMaxMbps := resolveInitialPacingRates(cfg, autoTune)

	fecEnabled := cfg.DataShards > 0 && cfg.ParityShards > 0
	fecFactor := 1.0
	maxFECPct := 0
	if fecEnabled {
		fecFactor = float64(cfg.DataShards+cfg.ParityShards) / float64(cfg.DataShards)
		maxFECPct = (cfg.ParityShards*100 + cfg.DataShards - 1) / cfg.DataShards
	}

	maxLoss := cfg.BrutalMaxLoss
	if maxLoss <= 0 {
		maxLoss = config.DefaultBrutalMaxLoss
	}
	maxLoss = clampFloat64(maxLoss, 0, 0.80)

	burstKB := cfg.BrutalBurstKB
	if burstKB <= 0 {
		burstKB = config.DefaultBrutalBurstKB
	}
	mtu := cfg.MTU
	if mtu <= kcpMinHeader {
		mtu = config.DefaultKCPMTU
	}
	_, baseInt, baseResend, _ := resolvedKCPNoDelay(cfg)

	bc, _ := base.(packetBatchConn)
	p := &PacedPacketConn{
		PacketConn:      base,
		batchConn:       bc,
		targetBps:       targetBps,
		probeMaxBps:     probeMaxBps,
		explicitMaxMbps: txMaxMbps,
		fecFactor:       fecFactor,
		maxLoss:         maxLoss,
		minBurst:        float64(burstKB * 1024),
		segPayloadB:     float64(mtu - kcpMinHeader),
		fecEnabled:      fecEnabled,
		autoFEC:         autoFEC,
		autoTune:        autoTune,
		baseSndWnd:      normalizeKCPWindow(cfg.SndWnd, config.DefaultSndWnd),
		baseRcvWnd:      normalizeKCPWindow(cfg.RcvWnd, config.DefaultRcvWnd),
		fixedInterval:   cfg.Interval > 0,
		fixedACKNoDelay: cfg.ACKNoDelay != nil,
		baseInterval:    baseInt,
		baseResend:      baseResend,
		cfgMTU:          cfg.MTU,
		dataShards:      cfg.DataShards,
		parityShards:    cfg.ParityShards,
		maxFECPct:       maxFECPct,
		fecDownWarmup:   defaultFECDownWarmup,
		fecDownStep:     defaultFECDownStep,
		fecIdleReset:    defaultFECIdleReset,
		peers:           make(map[string]*peerSession),
		hosts:           make(map[string]*hostPacer),
		peerHostKeys:    make(map[string]string),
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
	if idx := strings.IndexByte(s, '@'); idx >= 0 {
		s = s[:idx]
	}
	return hostKeyFromAddrString(s)
}

func hostKeyFromAddrString(s string) string {
	if h, _, err := net.SplitHostPort(s); err == nil && h != "" {
		return h
	}
	return s
}

func wireOverheadForHost(hk string) int {
	if idx := strings.IndexByte(hk, '#'); idx >= 0 {
		hk = hk[:idx]
	}
	if strings.Contains(hk, ":") {
		return wireOverheadIPv6
	}
	return wireOverheadIPv4
}

func (p *PacedPacketConn) frameOverheadFactor(hk string) float64 {
	if p.segPayloadB <= 0 {
		return 1.087
	}
	wirePkt := p.segPayloadB + float64(kcpMinHeader) + float64(wireOverheadForHost(hk))
	if p.fecEnabled {
		wirePkt += 8
	}
	return wirePkt / p.segPayloadB
}

func senderQueueCapForWire(wireBps float64) int {
	if wireBps <= 0 {
		return 0
	}
	return clampInt(int((wireBps*0.008)/1400.0), 8, 512)
}

func makeKCPBucket(appTargetBps float64, startEmpty bool) *kcp.Bucket {
	appBps := appTargetBps
	if appBps < 64*1024 {
		appBps = 64 * 1024
	}
	kcpCap := int64(clampFloat64(appBps*0.005, 16*1024, 768*1024))
	b := kcp.NewBucketWithRate(appBps, kcpCap)
	if startEmpty {
		b.TakeAvailable(kcpCap)
	}
	return b
}

func (p *PacedPacketConn) gcLoop() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-p.doneCh:
			return
		case now := <-ticker.C:
			p.evictInactivePeers(now.Add(-2 * time.Minute).UnixNano())
		}
	}
}

func (p *PacedPacketConn) evictInactivePeers(cutoffNs int64) {
	p.peersMu.Lock()
	defer p.peersMu.Unlock()
	for k, ps := range p.peers {
		if ps.lastActiveNs.Load() < cutoffNs {
			// Keep live registered ClientID-isolated peers bound to their hostPacer
			// for the full KCP session lifetime (evicted in UnregisterKCPSession)
			// to prevent split-brain fallback to the un-isolated IP-only hostPacer.
			if p.peerHostKeys[k] != "" {
				continue
			}
			delete(p.peers, k)
		}
	}
	for hk, hp := range p.hosts {
		if hp.lastActiveNs.Load() >= cutoffNs {
			continue
		}
		hp.mu.Lock()
		empty := len(hp.sessions) == 0
		hp.mu.Unlock()
		if empty {
			referenced := false
			for _, phk := range p.peerHostKeys {
				if phk == hk {
					referenced = true
					break
				}
			}
			if !referenced {
				delete(p.hosts, hk)
			}
		}
	}
}

// SetLogf sets an optional printf-style logger for adaptive FEC and auto-tune transitions.
func (p *PacedPacketConn) SetLogf(fn func(string, ...any)) {
	if fn == nil {
		p.logf.Store(nil)
		return
	}
	p.logf.Store(&fn)
}

func (p *PacedPacketConn) newHostPacerLocked(hk string, now time.Time) *hostPacer {
	initWire := 0.0
	var kcpBucket *kcp.Bucket
	var kcpBucketBps float64
	if p.targetBps > 0 {
		initWire = p.targetBps
		frameFac := p.frameOverheadFactor(hk)
		fecFac := p.fecFactor
		if fecFac <= 0 {
			fecFac = 1.0
		}
		kcpBucketBps = initWire / (fecFac * frameFac * 1.03)
		kcpBucket = makeKCPBucket(kcpBucketBps, false)
	}
	initAppliedWnd := p.baseSndWnd
	if p.autoTune {
		initAppliedWnd = 0
	}
	hp := &hostPacer{
		hostKey: hk,
		hostRateState: hostRateState{
			ceilingTargetBps:   p.targetBps,
			effectiveTargetBps: p.targetBps,
			probeMaxBps:        p.probeMaxBps,
			explicitMax:        p.explicitMaxMbps > 0,
			tokens:             p.burstFor(initWire),
			lastRefill:         now,
			sparseTokens:       sparseBoostBurstBytes,
			lastSparseRefill:   now,
			winStart:           now,
			winStartFECPct:     p.maxFECPct,
			wireBps:            initWire,
			kcpBucket:          kcpBucket,
			kcpBucketBps:       kcpBucketBps,
		},
		hostSessionState: hostSessionState{
			appliedWnd:        initAppliedWnd,
			appliedRcvWnd:     p.baseRcvWnd,
			appliedInterval:   p.baseInterval,
			appliedACKNoDelay: !p.fixedACKNoDelay && p.autoTune,
			sessions:          make(map[*kcp.UDPSession]struct{}),
			sessTelemetry:     make(map[*kcp.UDPSession]kcp.SessionTelemetry),
			sessLastActive:    make(map[*kcp.UDPSession]time.Time),
			sessLastBulkAt:    make(map[*kcp.UDPSession]time.Time),
			sessPeer:          make(map[*kcp.UDPSession]*peerSession),
			sessTxBps:         make(map[*kcp.UDPSession]float64),
			sessAppliedInt:    make(map[*kcp.UDPSession]int),
			sessAppliedACK:    make(map[*kcp.UDPSession]bool),
			sessCaps:          make(map[*kcp.UDPSession]uint8),
		},
	}
	hp.activeFECPct.Store(int32(p.maxFECPct))
	hp.bulkActiveFECPct.Store(-1)
	hp.rxObservedFECPct.Store(-1)
	hp.lastActiveNs.Store(now.UnixNano())
	return hp
}

func (p *PacedPacketConn) getHostByKeyLocked(hk string, now time.Time) *hostPacer {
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

func (p *PacedPacketConn) getHostLocked(addr net.Addr, now time.Time) *hostPacer {
	hk := hostKey(addr)
	if addr != nil {
		if override, ok := p.peerHostKeys[addr.String()]; ok && override != "" {
			hk = override
		}
	}
	return p.getHostByKeyLocked(hk, now)
}

func (p *PacedPacketConn) findHost(addr net.Addr) *hostPacer {
	if addr == nil {
		return nil
	}
	p.peersMu.RLock()
	hk := p.peerHostKeys[addr.String()]
	if hk == "" {
		hk = hostKey(addr)
	}
	hp := p.hosts[hk]
	p.peersMu.RUnlock()
	return hp
}

// SetPeerClientID isolates addr's hostPacer by pairing its IP with a random
// per-client instance ID (preventing bandwidth/loss/FEC cross-talk between
// distinct client devices sharing a single CGNAT/home NAT egress IP).
func (p *PacedPacketConn) SetPeerClientID(addr net.Addr, clientID uint64, sess *kcp.UDPSession) string {
	if p == nil || addr == nil || clientID == 0 {
		return hostKey(addr)
	}
	peerKey := addr.String()
	hk := fmt.Sprintf("%s#%016x", hostKey(addr), clientID)
	now := time.Now()

	p.peersMu.Lock()
	oldPS := p.peers[peerKey]
	oldHK := p.peerHostKeys[peerKey]
	if oldHK == hk && oldPS != nil && oldPS.host.hostKey == hk {
		p.peersMu.Unlock()
		return hk
	}
	p.peerHostKeys[peerKey] = hk
	newHP := p.getHostByKeyLocked(hk, now)
	var oldHP *hostPacer
	if oldPS != nil && oldPS.host != newHP {
		oldHP = oldPS.host
	}
	newPS := &peerSession{host: newHP}
	newPS.lastActiveNs.Store(now.UnixNano())
	p.peers[peerKey] = newPS
	p.peersMu.Unlock()

	if oldHP != nil && sess != nil {
		oldHP.mu.Lock()
		delete(oldHP.sessions, sess)
		delete(oldHP.sessTelemetry, sess)
		delete(oldHP.sessLastActive, sess)
		delete(oldHP.sessLastBulkAt, sess)
		delete(oldHP.sessPeer, sess)
		delete(oldHP.sessTxBps, sess)
		delete(oldHP.sessAppliedInt, sess)
		delete(oldHP.sessAppliedACK, sess)
		delete(oldHP.sessCaps, sess)
		p.syncHostCapFlagsLocked(oldHP)
		emptyOld := len(oldHP.sessions) == 0
		oldKey := oldHP.hostKey
		oldHP.mu.Unlock()
		if emptyOld {
			p.peersMu.Lock()
			referenced := false
			for _, ps := range p.peers {
				if ps.host == oldHP {
					referenced = true
					break
				}
			}
			if !referenced && p.hosts[oldKey] == oldHP {
				delete(p.hosts, oldKey)
			}
			p.peersMu.Unlock()
		}
		p.RegisterKCPSession(addr, sess)
	}
	return hk
}

func activePipesForHostLocked(hp *hostPacer, total int) int {
	if total < 1 {
		total = 1
	}
	if hp != nil && hp.activeSessCount > 0 && hp.activeSessCount <= total {
		return hp.activeSessCount
	}
	return total
}

func (p *PacedPacketConn) syncKCPBucketLocked(hp *hostPacer, force bool) {
	admit := hp.effectiveTargetBps
	if hp.wireBps > 0 {
		fecFac := p.fecFactorForHost(hp, int(hp.activeFECPct.Load()))
		frameFac := p.frameOverheadFactor(hp.hostKey)
		retransFrac := clampFloat64(hp.retransEWMA, 0, 0.60)
		margin := 1.03
		if p.autoTune && hp.bbrStarted {
			margin = 1.01
		}
		admit = hp.wireBps * (1.0 - retransFrac) / (fecFac * frameFac * margin)
	}
	if admit <= 0 {
		return
	}
	if !force && hp.kcpBucketBps > 0 {
		diff := admit - hp.kcpBucketBps
		if diff < 0 {
			diff = -diff
		}
		if diff/hp.kcpBucketBps < 0.05 {
			return
		}
	}
	startEmpty := admit < hp.kcpBucketBps || hp.congested || (!hp.drainUntil.IsZero() && hp.drainGain > 0 && hp.drainGain < 1.0)
	hp.kcpBucket = makeKCPBucket(admit, startEmpty)
	hp.kcpBucketBps = admit
	nPipes := activePipesForHostLocked(hp, len(hp.sessions))
	qcap := senderQueueCapForWire(hp.wireBps) / nPipes
	if hp.wireBps > 0 && qcap < 4 {
		qcap = 4
	}
	for sess := range hp.sessions {
		sess.SetBucket(hp.kcpBucket)
		sess.SetSenderQueueCap(qcap)
	}
}

type initialSessionConfig struct {
	bucket       *kcp.Bucket
	wireBps      float64
	appliedWnd   int
	initInt      int
	initACK      bool
	sessionCount int
	fecPct       int
	tailPermille uint32
	refRate      float64
	ceilingRef   float64
	refRTTMs     int32
}

func (p *PacedPacketConn) initHostBBRStartupLocked(hp *hostPacer) {
	hp.bbrStarted = true
	hp.bbrState = bbrStartup
	hp.idleResetStartup = false
	initBps := mbpsToBps(startupInitMbps)
	if hp.ceilingTargetBps > 0 && hp.ceilingTargetBps < initBps {
		initBps = hp.ceilingTargetBps
	}
	if hp.resumeWireBps > 0 {
		resumed := hp.resumeWireBps * 0.75
		if resumed < initBps {
			resumed = initBps
		}
		if hp.probeMaxBps > 0 && resumed > hp.probeMaxBps {
			resumed = hp.probeMaxBps
		}
		hp.startupCapBps = resumed
		hp.resumeActive = resumed > initBps
	} else {
		hp.startupCapBps = initBps
		hp.resumeActive = false
	}
	p.updateWireBpsLocked(hp)
}

func (p *PacedPacketConn) registerSessionLocked(hp *hostPacer, ps *peerSession, sess *kcp.UDPSession) initialSessionConfig {
	hp.sessions[sess] = struct{}{}
	hp.sessPeer[sess] = ps
	hp.sessTxBps[sess] = 0
	// Never inherit host-level dynamic/ext/tail FEC flags onto a new session before ctrlOpInitV2.
	hp.sessCaps[sess] = 0
	if p.autoTune && !hp.bbrStarted {
		p.initHostBBRStartupLocked(hp)
	}
	initInt := hp.appliedInterval
	initACK := hp.appliedACKNoDelay
	if len(hp.sessions) >= 2 {
		initInt = p.baseInterval
		initACK = !p.fixedACKNoDelay && p.autoTune
	}
	hp.sessAppliedInt[sess] = initInt
	hp.sessAppliedACK[sess] = initACK

	refRate := hp.startupCapBps
	if hp.resumeWireBps > refRate {
		refRate = hp.resumeWireBps
	}
	refRTTMs := hp.resumeMinRTTMs
	if refRTTMs <= 0 {
		refRTTMs = hp.minSRTTMs
	}
	return initialSessionConfig{
		bucket:       hp.kcpBucket,
		wireBps:      hp.wireBps,
		appliedWnd:   hp.appliedWnd,
		initInt:      initInt,
		initACK:      initACK,
		sessionCount: activePipesForHostLocked(hp, len(hp.sessions)),
		fecPct:       int(hp.activeFECPct.Load()),
		tailPermille: p.tailLossPermilleLocked(hp),
		refRate:      refRate,
		ceilingRef:   hp.ceilingTargetBps,
		refRTTMs:     refRTTMs,
	}
}

func (p *PacedPacketConn) applyInitialAutoTuneWindow(sess *kcp.UDPSession, cfg initialSessionConfig) {
	if cfg.appliedWnd > 0 && cfg.appliedWnd <= maxSafeKCPWindow {
		rcvWnd := cfg.appliedWnd
		if p.baseRcvWnd > rcvWnd {
			rcvWnd = p.baseRcvWnd
		}
		rcvWnd = clampInt(rcvWnd, 8192, maxSafeKCPWindow)
		sess.SetWindowSize(cfg.appliedWnd, rcvWnd)
		return
	}
	coldSnd := 256 / cfg.sessionCount
	refRTTMs := cfg.refRTTMs
	if refRTTMs <= 0 {
		refRTTMs = 100
	}
	wndRefRate := cfg.refRate
	if cfg.ceilingRef > 0 {
		ceilingRef := clampFloat64(cfg.ceilingRef, 0, mbpsToBps(128.0))
		if ceilingRef > wndRefRate {
			wndRefRate = ceilingRef
		}
	}
	if wndRefRate > 0 && p.segPayloadB > 0 {
		initBDP := int((wndRefRate * (float64(refRTTMs) / 1000.0) * 2.0) / p.segPayloadB)
		perPipe := (initBDP + cfg.sessionCount - 1) / cfg.sessionCount
		if perPipe > coldSnd {
			coldSnd = perPipe
		}
	}
	coldSnd = clampInt(coldSnd, 128, 2048)
	coldRcv := clampInt(p.baseRcvWnd, 8192, maxSafeKCPWindow)
	sess.SetWindowSize(coldSnd, coldRcv)
}

// RegisterKCPSession attaches a KCP session to its remote IP's shared admission bucket
// so negotiated bandwidth updates and overload self-protection apply live across all pipes.
func (p *PacedPacketConn) RegisterKCPSession(addr net.Addr, sess *kcp.UDPSession) {
	if sess == nil {
		return
	}
	ps := p.getPeer(addr)
	hp := ps.host

	hp.mu.Lock()
	cfg := p.registerSessionLocked(hp, ps, sess)
	hp.mu.Unlock()

	if cfg.bucket != nil {
		sess.SetBucket(cfg.bucket)
	}
	if cfg.wireBps > 0 {
		nPipes := cfg.sessionCount
		if nPipes < 1 {
			nPipes = 1
		}
		qcap := senderQueueCapForWire(cfg.wireBps) / nPipes
		if qcap < 4 {
			qcap = 4
		}
		sess.SetSenderQueueCap(qcap)
	}
	if p.autoFEC {
		sess.SetFECIdleReset(p.fecIdleReset)
		sess.SetFECBypassMarker(false)
		sess.SetFECParitySkip(cfg.fecPct == 0)
		sess.SetDynamicFECTier(0)
		sess.SetFECTailFlush(false)
		sess.SetFECTailLossPermille(cfg.tailPermille)
	}
	if p.autoTune {
		p.applyInitialAutoTuneWindow(sess, cfg)
		if !p.fixedInterval && cfg.initInt > 0 && cfg.initInt != p.baseInterval {
			sess.SetNoDelay(1, cfg.initInt, p.baseResend, 1)
		}
		if !p.fixedACKNoDelay {
			sess.SetACKNoDelay(cfg.initACK)
		}
	}
}

// UnregisterKCPSession detaches a closed KCP session from its host pacer.
func (p *PacedPacketConn) UnregisterKCPSession(addr net.Addr, sess *kcp.UDPSession) {
	if sess == nil {
		return
	}
	hp := p.findHost(addr)
	if hp != nil {
		hp.mu.Lock()
		delete(hp.sessions, sess)
		delete(hp.sessTelemetry, sess)
		delete(hp.sessLastActive, sess)
		delete(hp.sessLastBulkAt, sess)
		delete(hp.sessPeer, sess)
		delete(hp.sessTxBps, sess)
		delete(hp.sessAppliedInt, sess)
		delete(hp.sessAppliedACK, sess)
		if hp.activeSessCount > len(hp.sessions) {
			hp.activeSessCount = len(hp.sessions)
		}
		delete(hp.sessCaps, sess)
		p.syncHostCapFlagsLocked(hp)
		hp.mu.Unlock()
	}
	if addr != nil {
		key := addr.String()
		p.peersMu.Lock()
		delete(p.peerHostKeys, key)
		p.peersMu.Unlock()
	}
}

func (hp *hostPacer) resetAutoTuneTrackingLocked() {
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
	hp.congested = false
	hp.rttBloatStreak = 0
	hp.rttCleanStreak = 0
	hp.backoffUntil = time.Time{}
	hp.backoffSRTTMs = 0
	hp.peakDelivWireBps = 0
	hp.peakDelivAt = time.Time{}
	hp.bwFilter.Reset(time.Time{}, 0)
	hp.rttTrend.Reset()
	hp.cruiseOverloadStreak = 0
	hp.resumeActive = false
	hp.prevNetSRTTMs = 0
	hp.drainUntil = time.Time{}
	hp.drainGain = 1.0
	hp.capConfirmCount = 0
	hp.prevProbeDelivBps = 0
	hp.retransEWMA = 0
	hp.fecProbeActive = false
	hp.fecProbeWindows = 0
	hp.fecProbeBadWindows = 0
	hp.fecPolicerCapPct = 0
	hp.fecPolicerCapUntil = time.Time{}
	hp.policerCapActive = false
	hp.burstPolicer.reset()
}

// UpdateGlobalLimits hot-updates pacing and auto-tune bandwidth ceilings across
// all active host pacers on this PacedPacketConn without dropping sessions.
func (p *PacedPacketConn) UpdateGlobalLimits(cfg config.KCPConfig) {
	targetBps, probeMaxBps, txMaxMbps := resolveInitialPacingRates(cfg, p.autoTune)

	p.peersMu.Lock()
	p.targetBps = targetBps
	p.probeMaxBps = probeMaxBps
	p.explicitMaxMbps = txMaxMbps
	hosts := make([]*hostPacer, 0, len(p.hosts))
	for _, hp := range p.hosts {
		hosts = append(hosts, hp)
	}
	p.peersMu.Unlock()

	explicit := txMaxMbps > 0
	for _, hp := range hosts {
		hp.mu.Lock()
		hp.ceilingTargetBps = targetBps
		hp.probeMaxBps = probeMaxBps
		hp.explicitMax = explicit
		if explicit && probeMaxBps > 0 {
			for _, field := range []*float64{&hp.effectiveTargetBps, &hp.startupCapBps, &hp.knownWireCapBps} {
				if *field > probeMaxBps {
					*field = probeMaxBps
				}
			}
		} else if targetBps > 0 && hp.effectiveTargetBps > targetBps && !p.autoTune {
			hp.effectiveTargetBps = targetBps
		}
		p.updateWireBpsLocked(hp)
		p.syncKCPBucketLocked(hp, true)
		hp.mu.Unlock()
	}
}

// SetHostTargetMbps updates the negotiated ceiling bandwidth for all sessions belonging
// to addr's remote IP (e.g. min(server_mbps, client_mbps) negotiated on tunnel startup).
func (p *PacedPacketConn) SetHostTargetMbps(addr net.Addr, mbps int) {
	if mbps <= 0 {
		return
	}
	newBps := mbpsToBps(float64(mbps))
	now := time.Now()
	p.peersMu.Lock()
	hp := p.getHostLocked(addr, now)
	p.peersMu.Unlock()

	hp.mu.Lock()
	defer hp.mu.Unlock()
	if hp.explicitMax && hp.probeMaxBps > 0 && newBps > hp.probeMaxBps {
		newBps = hp.probeMaxBps
	}
	if hp.ceilingTargetBps == newBps {
		return
	}
	hp.ceilingTargetBps = newBps
	hp.effectiveTargetBps = newBps
	if !hp.explicitMax && p.autoTune {
		hp.probeMaxBps = clampFloat64(newBps*2.0, mbpsToBps(defaultAutoMaxMbps), mbpsToBps(hardAutoCapMbps))
	}
	if hp.explicitMax && hp.probeMaxBps > 0 {
		if hp.ceilingTargetBps > hp.probeMaxBps {
			hp.ceilingTargetBps = hp.probeMaxBps
		}
		if hp.effectiveTargetBps > hp.probeMaxBps {
			hp.effectiveTargetBps = hp.probeMaxBps
		}
	}
	if p.autoTune && hp.bbrStarted && hp.bbrState == bbrStartup {
		if hp.startupCapBps > newBps {
			hp.startupCapBps = newBps
		}
		if hp.explicitMax && hp.probeMaxBps > 0 && hp.startupCapBps > hp.probeMaxBps {
			hp.startupCapBps = hp.probeMaxBps
		}
	}
	hp.resetAutoTuneTrackingLocked()
	p.updateWireBpsLocked(hp)
	if hp.tokens < -hp.wireBps*0.050 {
		hp.tokens = -hp.wireBps * 0.050
	}
	p.syncKCPBucketLocked(hp, true)
}

// SetHostMaxTargetMbps updates the negotiated auto_tune upper probe ceiling for all
// sessions belonging to addr's remote IP.
func (p *PacedPacketConn) SetHostMaxTargetMbps(addr net.Addr, maxMbps int) {
	if maxMbps <= 0 {
		return
	}
	newMaxBps := mbpsToBps(float64(maxMbps))
	now := time.Now()
	p.peersMu.Lock()
	hp := p.getHostLocked(addr, now)
	p.peersMu.Unlock()

	hp.mu.Lock()
	prevMaxMbps := int(bpsToMbps(hp.probeMaxBps) + 0.5)
	wasExplicit := hp.explicitMax
	hp.probeMaxBps = newMaxBps
	hp.explicitMax = true
	reduced := false
	for _, field := range []*float64{&hp.ceilingTargetBps, &hp.effectiveTargetBps, &hp.startupCapBps, &hp.knownWireCapBps} {
		if *field > hp.probeMaxBps {
			*field = hp.probeMaxBps
			reduced = true
		}
	}
	p.updateWireBpsLocked(hp)
	if maxBurst := p.hostBurstForLocked(hp, hp.wireBps); hp.tokens > maxBurst {
		hp.tokens = maxBurst
	}
	if reduced {
		p.syncKCPBucketLocked(hp, true)
	}
	hk := hp.hostKey
	hp.mu.Unlock()

	if !wasExplicit || prevMaxMbps != maxMbps {
		if fnPtr := p.logf.Load(); fnPtr != nil && *fnPtr != nil {
			(*fnPtr)("[auto-tune] host=%s negotiated max_bandwidth_mbps=%d", hk, maxMbps)
		}
	}
}

// SetHostDownMaxTargetMbps records the negotiated inbound (RX) bandwidth ceiling
// for addr's remote IP so asymmetric upload caps never shrink download auto-stripe.
func (p *PacedPacketConn) SetHostDownMaxTargetMbps(addr net.Addr, maxMbps int) {
	if maxMbps <= 0 {
		return
	}
	newDownMaxBps := mbpsToBps(float64(maxMbps))
	now := time.Now()
	p.peersMu.Lock()
	hp := p.getHostLocked(addr, now)
	p.peersMu.Unlock()
	hp.mu.Lock()
	hp.downMaxBps = newDownMaxBps
	hp.mu.Unlock()
}

// KCPBucket returns the shared application-layer kcp.Bucket for all KCP sessions
// belonging to addr's remote IP so striped sessions share the target aggregate rate.
func (p *PacedPacketConn) KCPBucket(addr net.Addr) *kcp.Bucket {
	hp := p.findHost(addr)
	if hp == nil {
		p.peersMu.Lock()
		hp = p.getHostLocked(addr, time.Now())
		p.peersMu.Unlock()
	}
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
	defer p.peersMu.Unlock()
	if existing, ok := p.peers[key]; ok {
		return existing
	}
	hp := p.getHostLocked(addr, now)
	ps = &peerSession{host: hp}
	ps.lastActiveNs.Store(now.UnixNano())
	p.peers[key] = ps
	return ps
}

func (p *PacedPacketConn) getPeerReadOnly(addr net.Addr) *peerSession {
	p.peersMu.RLock()
	ps := p.peers[addr.String()]
	p.peersMu.RUnlock()
	return ps
}

// PipeCallbacks returns lock-free load and telemetry callbacks bound to peer addr
// for StripedConn multipath chunk scheduling.
func (p *PacedPacketConn) PipeCallbacks(addr net.Addr) (func() int, func() PipeMetrics) {
	if p == nil || addr == nil {
		return nil, nil
	}
	peerKey := addr.String()
	return func() int { return p.InFlight(peerKey) },
		func() PipeMetrics { return p.PeerPipeMetrics(peerKey) }
}

func (p *PacedPacketConn) burstFor(wireBps float64) float64 {
	maxCap := p.minBurst * 2
	if wireCap := wireBps * 0.005; wireCap > maxCap {
		maxCap = wireCap
	}
	if maxCap > 1024*1024 {
		maxCap = 1024 * 1024
	}
	return clampFloat64(wireBps*0.004, p.minBurst, maxCap)
}

// hostBurstForLocked tightens the token-bucket burst on clean, non-congested links
// to mimic kernel qdisc fq pacing while preserving full burstFor on lossy links.
func (p *PacedPacketConn) hostBurstForLocked(hp *hostPacer, wireBps float64) float64 {
	base := p.burstFor(wireBps)
	if hp == nil {
		return base
	}
	clean := !hp.congested &&
		hp.lossEWMA < 0.03 &&
		(!hp.peerRawLossValid || hp.peerRawLoss < 0.03) &&
		(!hp.rxLossHasSample.Load() || hp.rxRawLossEWMA < 0.03)
	if !clean {
		return base
	}
	cleanCap := clampFloat64(wireBps*0.0015, 24*1024, 512*1024)
	if base > cleanCap {
		return cleanCap
	}
	return base
}

// SetDatagramHandler forwards decrypted native datagram callbacks to the
// underlying transport.PacketSession or transport.ServerPacketConn.
func (p *PacedPacketConn) SetDatagramHandler(fn transport.DatagramHandler) {
	switch c := p.PacketConn.(type) {
	case transport.PacketSession:
		c.SetDatagramHandler(fn)
	case transport.ServerPacketConn:
		c.SetDatagramHandler(fn)
	}
}

// WriteDatagram paces a native datagram against the shared per-host Brutal/BBR
// token bucket without polluting KCP winNew/winRetrans counters, then writes it
// directly via the underlying transport bypassing KCP ARQ.
func (p *PacedPacketConn) WriteDatagram(frameKind byte, payload []byte, addr net.Addr) (int, error) {
	if !p.closed.Load() {
		ps := p.getPeer(addr)
		hp := ps.host
		now := time.Now()
		var waitDur time.Duration
		hp.mu.Lock()
		if hp.wireBps > 0 {
			wireBytes := len(payload) + wireOverheadForHost(hp.hostKey)
			dt := now.Sub(hp.lastRefill).Seconds()
			maxBurst := p.hostBurstForLocked(hp, hp.wireBps)
			if dt > 0 {
				hp.tokens = min(hp.tokens+dt*hp.wireBps, maxBurst)
				hp.lastRefill = now
			}
			hp.tokens -= float64(wireBytes)
			if hp.tokens < 0 {
				isSmall := len(payload) <= 512
				if !isSmall || !p.trySparseBoostLocked(hp, now, wireBytes, 1) {
					waitDur = time.Duration((-hp.tokens / hp.wireBps) * float64(time.Second))
					if waitDur > 50*time.Millisecond {
						waitDur = 50 * time.Millisecond
						hp.tokens = -hp.wireBps * 0.050
					}
				}
			}
		}
		hp.mu.Unlock()
		if waitDur > 0 {
			waitPacingTimer(waitDur, p.doneCh)
		}
	}
	switch c := p.PacketConn.(type) {
	case transport.PacketSession:
		return c.WriteDatagram(frameKind, payload)
	case transport.ServerPacketConn:
		return c.WriteDatagram(addr, frameKind, payload)
	default:
		return 0, transport.ErrUnsupported
	}
}

// EffectiveRawLoss returns the best available physical loss estimate for addr.
func (p *PacedPacketConn) EffectiveRawLoss(addr net.Addr) float64 {
	hp := p.findHost(addr)
	if hp == nil {
		return 0
	}
	hp.mu.Lock()
	loss := hp.lossEWMA
	if hp.peerRawLossValid && hp.peerRawLoss > loss {
		loss = hp.peerRawLoss
	}
	if hp.rxLossHasSample.Load() && hp.rxRawLossEWMA > loss {
		loss = hp.rxRawLossEWMA
	}
	hp.mu.Unlock()
	return loss
}

// stopGC stops the background peer/host garbage-collection goroutine without
// closing the underlying PacketConn (used when the caller owns PacketConn).
func (p *PacedPacketConn) stopGC() {
	if p != nil && !p.closed.Swap(true) {
		close(p.doneCh)
	}
}

// Close shuts down background peer/host garbage collection and closes the underlying PacketConn.
func (p *PacedPacketConn) Close() error {
	p.stopGC()
	return p.PacketConn.Close()
}

// Stats returns aggregate Brutal pacing and adaptive FEC telemetry across active hosts.
func (p *PacedPacketConn) Stats() BrutalStats {
	s := BrutalStats{
		TargetMbps:         bpsToMbps(p.targetBps),
		PacedPackets:       p.pacedPkts.Load(),
		BypassedACKs:       p.bypassedACKs.Load(),
		PrunedFECPackets:   p.prunedFECPkts.Load(),
		ActiveFECPct:       p.maxFECPct,
		ActiveParityShards: p.parityShards,
	}
	now := time.Now()
	p.peersMu.RLock()
	hasActiveHost := false
	for _, hp := range p.hosts {
		hp.mu.Lock()
		n := len(hp.sessions)
		hp.mu.Unlock()
		if n > 0 {
			hasActiveHost = true
			break
		}
	}
	firstHost := true
	for _, hp := range p.hosts {
		hp.mu.Lock()
		if hasActiveHost && len(hp.sessions) == 0 {
			hp.mu.Unlock()
			continue
		}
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
	s.EffectiveTargetMbps = bpsToMbps(s.EffectiveTargetMbps)
	s.WireMbps = bpsToMbps(s.WireMbps)
	return s
}
