package tunnel

import (
	"encoding/binary"
	"math"
	"net"
	"strings"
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
	fecHeaderLen      = 6 // kcp-go FEC header: seqid(4B) + type(2B); followed by 2B payload len
	fecTypeData           = 0x00f1
	fecTypeParity         = 0x00f2
	fecTypeTailParity     = 0x00f4 // shortened-RS tail-closing parity packet (never pruned)
	fecTypeHARQParity     = 0x00f5 // Type-II RS-HARQ repair parity packet (never pruned)
	fecTypeHARQTailParity = 0x00f6 // Type-II RS-HARQ tail repair parity packet (never pruned)
	fecTypeStreamData     = 0x00f7 // sliding-window StreamFEC data packet
	fecTypeStreamRepair   = 0x00f8 // sliding-window StreamFEC repair packet (never pruned)
	fecTypeStreamHARQ     = 0x01f8 // sliding-window StreamFEC on-demand HARQ repair packet (never pruned)
	fecTypeBypass         = 0x03f1 // explicit 0% FEC bypass data packet (dynamic-FEC peers)
	kcpCmdPush        = 81
	kcpCmdAck         = 82
	kcpCmdWask        = 83
	kcpCmdWins        = 84
	kcpMinHeader      = 24
	ackBypassMaxSz    = 160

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

// peerSession tracks strictly per-KCP-session sequence state (maxSN, rxUNA for InFlight,
// and pre-FEC RX PUSH gap tracking for physical wire loss estimation).
type peerSession struct {
	snMu         sync.Mutex
	hasMaxSN     bool
	maxSN        uint32
	txMaxSN      atomic.Uint32
	rxUNA        atomic.Uint32
	hasRxUNA     atomic.Bool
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
	rxBytesWin          atomic.Uint64
	rxRatePkts          atomic.Uint64
	lastRxRateNs        atomic.Int64
	rxBpsAtomic         atomic.Int64
	lastBulkRxNs        atomic.Int64
	txBytesWin          atomic.Uint64
	lastTxRateNs        atomic.Int64
	txBpsAtomic         atomic.Int64
	lastBulkTxNs        atomic.Int64
	lastActiveNs        atomic.Int64
	srttMsAtomic        atomic.Int32
	delivBpsAtomic      atomic.Int64
	lossMilliAtomic     atomic.Int32 // smoothed per-session TX loss in [0..1000]
	rxLossMilliAtomic   atomic.Int32 // smoothed per-session RX raw loss in [0..1000]
	rxLossAccExp        uint64
	rxLossAccMiss       uint64
	stalledAtomic       atomic.Bool
	host                *hostPacer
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
	downMaxBps           float64 // negotiated inbound (RX) ceiling for auto-stripe metrics
	explicitMax          bool    // true when max_bandwidth_mbps was explicitly configured/negotiated
	knownWireCapBps      float64 // learned port/path wire ceiling to avoid FEC-restore policer collisions
	tokens               float64
	lastRefill           time.Time
	winNew               uint64
	winRetrans           uint64
	winStart             time.Time
	winStartFECPct       int
	winAckedSegs         atomic.Uint64
	lossEWMA             float64
	deliveryEWMA         float64
	overloadStreak       int
	recoverStreak        int
	activeFECPct         atomic.Int32 // adaptive FEC overhead percentage (0..maxFECPctForHost, e.g. 0..30 legacy, 0..60 dynamic, 0..95 ext)
	dynamicFEC           atomic.Bool  // true once peer negotiated capDynamicFEC (unlocks 20/8 & 20/12 tiers)
	extFEC               atomic.Bool  // true once peer negotiated capExtFEC (unlocks K=40 tiers 4..7)
	streamFEC            atomic.Bool  // true once peer negotiated capStreamFEC (sliding-window StreamFEC)
	tailFEC              atomic.Bool  // true once peer negotiated capTailFEC (unlocks 2ms tail-closing RS parity)
	fecColdFastConverge  bool         // true on cold start without memory: faster clean scale-down after 3s
	fecUpStreak          int
	fecExtUpStreak       int
	fecExtDownStreak     int
	fecExtUpAt           time.Time
	fecDownSince         time.Time
	lastFECDownAt        time.Time
	fecCleanPkts         uint64
	fecCleanBackoff      uint8
	fecExtDownBackoff    uint8
	fecLastExtDownAt     time.Time
	fecLastCleanDropAt   time.Time
	fecCleanZeroSince    time.Time
	fecWarmupDone        bool
	cleanBulkStreak      int
	cleanRetransStreak   int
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
	lastBulkFlowAt       time.Time
	bulkResumedAt        time.Time
	lastFlowNs           atomic.Int64
	bulkActiveFECPct     atomic.Int32 // steady-state local->remote FEC% observed during bulk windows (-1 until sampled)
	rxFECData            atomic.Uint64
	rxFECBulkData        atomic.Uint64
	rxFECParity          atomic.Uint64
	rxLastFECData        atomic.Uint64
	rxLastFECBulkData    atomic.Uint64
	rxLastFECParity      atomic.Uint64
	rxLastFECSampleNs    atomic.Int64
	rxObservedFECPct     atomic.Int32 // observed remote->local bulk FEC% (-1 when not enough samples)
	stripeHintSent         bool
	stripeHintNotifiedLoss float64
	minSRTTMs              int32
	minSRTTMsAtomic      atomic.Int32
	rxReordWaitMs        atomic.Uint32
	lastSRTTMs           int32
	lastRTTVarMs         int32
	minSRTTAt            time.Time
	lastNearMinRTTAt     time.Time
	burstLearnedBps      float64
	burstLearnedAt       time.Time
	stripeProbeHoldUntil time.Time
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
	appliedRcvWnd        int
	ackDupCount          atomic.Int32
	appliedInterval      int
	intBootstrapped      bool
	lowTxStreak          int
	appliedACKNoDelay    bool
	lowACKStreak         int
	bulkRateStreak       int
	lastTxBps            float64
	txRateEWMAAtomic     atomic.Int64
	lastTxAt             time.Time
	lastRxBps            float64
	rxRateEWMA           float64
	rxRateEWMAAtomic     atomic.Int64
	lastRxAt             time.Time
	lastHighRxAt         time.Time
	lastHighRxBps        float64
	lastProbeAt          time.Time
	lastLoggedTargetMbps float64
	wireBps              float64
	wireBpsAtomic        atomic.Int64
	congestedAtomic      atomic.Bool
	kcpBucket            *ratelimit.Bucket
	kcpBucketBps         float64
	sessions             map[*kcp.UDPSession]struct{}
	sessTelemetry        map[*kcp.UDPSession]kcp.SessionTelemetry
	sessLastActive       map[*kcp.UDPSession]time.Time
	sessLastBulkAt       map[*kcp.UDPSession]time.Time
	sessPeer             map[*kcp.UDPSession]*peerSession
	sessTxBps            map[*kcp.UDPSession]float64
	sessAppliedInt       map[*kcp.UDPSession]int
	sessAppliedACK       map[*kcp.UDPSession]bool
	activeSessCount      int
	sessCaps             map[*kcp.UDPSession]uint8
	srttSeeded           atomic.Bool
	retransEWMA          float64
	winWireBytes         uint64
	congested            bool
	rttBloatStreak       int
	rttCleanStreak       int
	srttElevatedSince    time.Time
	srttElevatedMinMs    int32
	backoffUntil         time.Time
	backoffSRTTMs        int32
	peakDelivWireBps     float64
	peakDelivAt          time.Time
	prevNetSRTTMs        int32
	drainStartAt            time.Time
	drainUntil              time.Time
	drainMinSRTTMs          int32
	drainLateMinSRTTMs      int32
	drainStartSRTTMs        int32
	drainFromStartup        bool
	drainPreStartupCapBps   float64
	drainGain               float64
	sizeSplitFloorMs        int32
	sizeSplitFloorAt        time.Time
	resumeRetreatSettleUntil time.Time
	rxBulkMinSRTTMs         int32
	rxBulkMinSRTTAt         time.Time
	peerTxMinRTTMs          int32
	peerTxMinRTTAt          time.Time
	lastPathRTTOOBAt        time.Time
	capConfirmCount      int
	prevProbeDelivBps    float64
	rxLossInitExp        atomic.Uint64
	rxLossInitMiss       atomic.Uint64
	rxLossInitReord      atomic.Uint64
	rxLossInitLastPub    atomic.Uint64
	rxLossWinExpect      atomic.Uint64
	rxLossWinMissing     atomic.Uint64
	rxLossWinReordered   atomic.Uint64
	rxLossWinStartNs     atomic.Int64
	rxRawLossEWMA           float64
	rxLossHasSample         atomic.Bool
	rxLossSeeded            bool
	rxLossTracker           lossTracker
	fate                    pacePhaseStats
	randomLossEst           float64
	randomLossProven        bool
	peerRawLoss             float64
	peerRawLossValid        bool
	peerRawExp              uint32
	peerRawLost             uint32
	peerRawLastAt           time.Time
	recentPeerRawLoss       float64   // last OOB peer raw loss retained across short idle pauses
	recentPeerRawAt         time.Time
	peerSteadyLoss          float64
	peerSteadyHasSample     bool
	peerSteadyExp           uint32
	peerSteadyLost          uint32
	peerSteadySeen          int
	peerSteadyInit          bool
	peerBurstLevel          uint8
	rxOWD                   owdTracker
	peerOWDValid            bool
	peerFwdQueueMs          int32
	peerFwdSlope            float64
	peerOWDAt               time.Time
	blackholeStreak         int
	mtuBlackholeClamped     bool
	peerWinExp              uint32
	peerWinLost             uint32
	peerWinInit             bool
	lastOOBSentNs           atomic.Int64
	lastOOBReportedPermille atomic.Int32
	lastOOBSentValid        bool
	lastOOBSentExp          uint32
	lastOOBSentLost         uint32
	bbrStarted              bool
	bbrState                uint8
	startupCapBps           float64
	startupBestDeliv        float64
	startupFullRounds       int
	startupOverrunRounds    int
	idleResetStartup        bool
	probeSubState           uint8
	probeGain               float64
	probeStartAt            time.Time
	probeUpDelivSum         float64
	probeUpDelivCnt         int
	probeCruiseDelivEWMA    float64
	probeAcceptStreak       int
	nextDownCheckAt         time.Time
	resumeWireBps           float64
	resumeMinRTTMs          int32
	resumeActive            bool
	rxPeakBps               float64
	bwFilter                winMaxFilter
	rxBWFilter              winMaxFilter
	rttTrend                rttTrendEstimator
	cruiseOverloadStreak    int
	probeDownGain           float64
	probeDownUrgent         bool
	probeDownBaseLoss       float64
	probeDownBaseDeliv      float64
	probeDownDelivSum       float64
	probeDownDelivCnt       int
	probeUpMaxSentBps       float64
	probeRTTMinMs           int32
	probeRTTReason          uint8
	lastProbeRTTAt          time.Time
	lastActiveNs            atomic.Int64
	rxBytesWin              atomic.Uint64
	rxPktsWin               atomic.Uint64
	lastRxTuneNs            atomic.Int64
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
	fixedACKNoDelay bool
	baseInterval    int
	baseResend      int
	cfgMTU          int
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
	mu           sync.RWMutex
	hosts        map[string]*hostPacer
	onStripeHint atomic.Pointer[func()]
}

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

	txMaxMbps := cfg.EffectiveMaxUpBandwidthMbps()
	var probeMaxBps float64
	if txMaxMbps > 0 {
		probeMaxBps = float64(txMaxMbps) * 1_000_000.0 / 8.0
		if targetBps > probeMaxBps {
			targetBps = probeMaxBps
		}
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
		explicitMaxMbps: txMaxMbps,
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
		fixedACKNoDelay: cfg.ACKNoDelay != nil,
		baseInterval:    baseInt,
		baseResend:      baseResend,
		cfgMTU:          cfg.MTU,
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
	if idx := strings.IndexByte(s, '@'); idx >= 0 {
		s = s[:idx]
	}
	if h, _, err := net.SplitHostPort(s); err == nil && h != "" {
		return h
	}
	return s
}

func wireOverheadForHost(hk string) int {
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
	q := int((wireBps * 0.008) / 1400.0)
	if q < 8 {
		q = 8
	}
	if q > 512 {
		q = 512
	}
	return q
}

func makeKCPBucket(appTargetBps float64, startEmpty bool) *ratelimit.Bucket {
	appBps := appTargetBps
	if appBps < 64*1024 {
		appBps = 64 * 1024
	}
	kcpCap := int64(appBps * 0.005)
	if kcpCap < 16*1024 {
		kcpCap = 16 * 1024
	}
	if kcpCap > 768*1024 {
		kcpCap = 768 * 1024
	}
	b := ratelimit.NewBucketWithRate(appBps, kcpCap)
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
	if p.autoFEC && hp != nil {
		if hp.extFEC.Load() {
			if extMaxFECPct > p.maxFECPct {
				return extMaxFECPct
			}
		} else if hp.dynamicFEC.Load() {
			if dynamicMaxFECPct > p.maxFECPct {
				return dynamicMaxFECPct
			}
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

func (p *PacedPacketConn) tierForFECPctHost(hp *hostPacer, pct int) (tier uint8, ds, ps int) {
	if hp != nil && hp.extFEC.Load() {
		switch {
		case pct <= 0:
			return 0, p.dataShards, p.parityShards
		case pct <= 25:
			return 4, 40, 10
		case pct <= 45:
			return 5, 40, 18
		case pct <= 70:
			return 6, 40, 28
		default:
			return 7, 40, 38
		}
	}
	dyn := hp != nil && hp.dynamicFEC.Load()
	return p.tierForFECPct(pct, dyn)
}

func (p *PacedPacketConn) tierForSessionFECPct(caps uint8, pct int) (tier uint8, ds, ps int) {
	if caps&sessCapExt != 0 {
		switch {
		case pct <= 0:
			return 0, p.dataShards, p.parityShards
		case pct <= 25:
			return 4, 40, 10
		case pct <= 45:
			return 5, 40, 18
		case pct <= 70:
			return 6, 40, 28
		default:
			return 7, 40, 38
		}
	}
	if caps&sessCapDynamic != 0 {
		if pct > dynamicMaxFECPct {
			pct = dynamicMaxFECPct
		}
		return p.tierForFECPct(pct, true)
	}
	return 0, p.dataShards, p.parityShards
}

func (p *PacedPacketConn) maxFECPctForCaps(caps uint8) int {
	if !p.fecEnabled {
		return 0
	}
	if p.autoFEC {
		if caps&(sessCapExt|sessCapStream) != 0 {
			if extMaxFECPct > p.maxFECPct {
				return extMaxFECPct
			}
		} else if caps&sessCapDynamic != 0 {
			if dynamicMaxFECPct > p.maxFECPct {
				return dynamicMaxFECPct
			}
		}
	}
	return p.maxFECPct
}

func (p *PacedPacketConn) tailLossPermilleLocked(hp *hostPacer) uint32 {
	if hp == nil {
		return 0
	}
	pct := int(hp.activeFECPct.Load())
	if pct <= 0 && !hp.peerRawLossValid && !hp.rxLossHasSample.Load() {
		return 0
	}
	if hp.peerRawLossValid && hp.peerRawLoss < 0.005 && pct == 0 {
		return 0
	}
	pLoss := 0.0
	hasRecentPeer := !hp.recentPeerRawAt.IsZero() && time.Since(hp.recentPeerRawAt) <= 5*time.Minute && hp.recentPeerRawLoss > 0
	switch {
	case hp.peerRawLossValid:
		pLoss = hp.peerRawLoss
	case hasRecentPeer:
		pLoss = hp.recentPeerRawLoss
		if hp.rxLossHasSample.Load() && hp.rxRawLossEWMA > pLoss {
			pLoss = hp.rxRawLossEWMA
		}
	case hp.rxLossHasSample.Load():
		pLoss = hp.rxRawLossEWMA
	case hp.lossEWMA > 0:
		pLoss = hp.lossEWMA
	case pct > 0:
		pLoss = 0.15
	}
	if pct > 0 && !hp.peerRawLossValid {
		implied := float64(pct) / (100.0 + float64(pct)) * 0.70
		if implied > pLoss {
			pLoss = implied
		}
	}
	if hp.rxLossHasSample.Load() && (!hp.peerRawLossValid || hp.peerRawLoss >= 0.005) {
		burstAware := 0.55*pLoss + 0.45*hp.rxLossTracker.ConditionalBurstLoss()
		if burstAware > pLoss {
			pLoss = burstAware
		}
	}
	switch {
	case hp.peerBurstLevel == 1:
		pLoss *= 1.25
	case hp.peerBurstLevel >= 2:
		pLoss *= 1.45
	}
	if pLoss < 0 {
		pLoss = 0
	} else if pLoss > 0.75 {
		pLoss = 0.75
	}
	return uint32(pLoss*1000.0 + 0.5)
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
	if fecPct > dynamicMaxFECPct {
		ds, ps = 40, 38
	}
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

func (p *PacedPacketConn) updateAckDupLocked(hp *hostPacer) {
	var loss float64
	if hp.rxLossHasSample.Load() && hp.rxRawLossEWMA > loss {
		loss = hp.rxRawLossEWMA
	}
	if hp.peerRawLossValid && !hp.peerRawLastAt.IsZero() && time.Since(hp.peerRawLastAt) <= 15*time.Second && hp.peerRawLoss > loss {
		loss = hp.peerRawLoss
	} else if !hp.congested && !hp.recentPeerRawAt.IsZero() && time.Since(hp.recentPeerRawAt) <= 2*time.Minute && hp.recentPeerRawLoss > loss {
		loss = hp.recentPeerRawLoss
	}
	if hp.randomLossProven && hp.randomLossEst > loss {
		loss = hp.randomLossEst
	}
	if !hp.congested && hp.lossEWMA > loss {
		loss = hp.lossEWMA
	}
	switch {
	case loss >= 0.28:
		hp.ackDupCount.Store(2)
	case loss >= 0.15:
		hp.ackDupCount.Store(1)
	default:
		hp.ackDupCount.Store(0)
	}
}

func (p *PacedPacketConn) updateWireBpsLocked(hp *hostPacer) {
	p.updateAckDupLocked(hp)
	if p.autoTune && hp.bbrStarted {
		base := hp.effectiveTargetBps
		if hp.bbrState == bbrStartup && hp.startupCapBps > 0 {
			base = hp.startupCapBps
		}
		if base <= 0 {
			return
		}
		wire := base
		minWire := overloadFloorMbps * 1_000_000.0 / 8.0 * 0.75
		if hp.bbrState == bbrProbeBW && hp.probeSubState == probeUp && hp.probeGain > 1.0 {
			wire *= hp.probeGain
		} else if hp.bbrState == bbrProbeBW && hp.probeSubState == probeDown {
			downGain := hp.probeDownGain
			if downGain <= 0 || downGain >= 1.0 {
				downGain = 0.85
			}
			wire *= downGain
			if wire < minWire {
				wire = minWire
			}
		} else if hp.bbrState == bbrProbeBW && hp.probeSubState == probeRTT {
			g := hp.probeGain
			if g <= 0 || g >= 1.0 {
				g = 0.50
			}
			wire *= g
			if wire < minWire {
				wire = minWire
			}
		} else if hp.bbrState != bbrStartup && hp.knownWireCapBps > 0 && wire > hp.knownWireCapBps {
			wire = hp.knownWireCapBps
		}
		if hp.drainGain > 0 && hp.drainGain < 1.0 && !hp.drainUntil.IsZero() {
			wire *= hp.drainGain
			if wire < minWire {
				wire = minWire
			}
		}
		if hp.explicitMax && hp.probeMaxBps > 0 && wire > hp.probeMaxBps {
			wire = hp.probeMaxBps
		}
		hp.wireBps = wire
		hp.wireBpsAtomic.Store(int64(wire))
		hp.congestedAtomic.Store(hp.congested)
		p.syncKCPBucketLocked(hp, false)
		return
	}
	if hp.effectiveTargetBps <= 0 {
		return
	}
	effLoss := hp.lossEWMA
	if effLoss > p.maxLoss {
		effLoss = p.maxLoss
	}
	if hp.congested || hp.policerCapActive || hp.knownWireCapBps > 0 || (p.autoTune && hp.hasCleanBaseline && effLoss > 0.03) {
		effLoss = 0
	}
	wire := hp.effectiveTargetBps / (1.0 - effLoss)
	if !hp.probingUp && hp.knownWireCapBps > 0 && wire > hp.knownWireCapBps {
		wire = hp.knownWireCapBps
	}
	if hp.drainGain > 0 && hp.drainGain < 1.0 && !hp.drainUntil.IsZero() {
		wire *= hp.drainGain
		minWire := overloadFloorMbps * 1_000_000.0 / 8.0 * 0.75
		if wire < minWire {
			wire = minWire
		}
	}
	if hp.explicitMax && hp.probeMaxBps > 0 && wire > hp.probeMaxBps {
		wire = hp.probeMaxBps
	}
	hp.wireBps = wire
	hp.wireBpsAtomic.Store(int64(wire))
	hp.congestedAtomic.Store(hp.congested)
	p.syncKCPBucketLocked(hp, false)
}

// armFECProbeLocked snapshots pre-escalation delivery, wire rate, and loss whenever
// auto_fec scales UP under active pacing so verifyFECProbeLocked can distinguish
// true random loss (parity lowers loss / raises delivery) from a bufferless hard
// policer (raising wire rate into the token bucket stalls/drops delivery).
func (p *PacedPacketConn) armFECProbeLocked(hp *hostPacer, now time.Time, prevPct int, preWireBps float64, sampleLoss float64, deliveredBps float64) {
	// Do not arm cold-start policer rollback when this host already proved clean delivery
	// >= 90% of preWireBps within 5m, or is already running heavy ext-FEC (>=40%) under
	// extreme peer physical loss (>=30%).
	if !hp.burstLearnedAt.IsZero() && now.Sub(hp.burstLearnedAt) <= 5*time.Minute && hp.burstLearnedBps >= preWireBps*0.90 {
		return
	}
	if prevPct >= 40 && hp.peerRawLossValid && !hp.peerRawLastAt.IsZero() && now.Sub(hp.peerRawLastAt) <= 5*time.Second && hp.peerRawLoss >= 0.30 {
		return
	}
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
func (p *PacedPacketConn) verifyFECProbeLocked(hp *hostPacer, now time.Time, sampleLoss float64, deliveredBps float64, curTxBps float64, isBulkWindow bool, floorBps float64, hasSessTelemetry bool) (fecChg fecChange, tuneChg autoTuneChange) {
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
	// without losing goodput, or sharply cut loss into a healthy <20% regime,
	// or (under fixed BBR wire budget) cut high loss >=22% while retaining >=75% goodput.
	if deliveredBps >= hp.fecProbeBaseDeliv*1.06 ||
		(sampleLoss < 0.04 && deliveredBps >= hp.fecProbeBaseDeliv*0.90) ||
		(hp.fecProbeBaseLoss > 0 && sampleLoss <= hp.fecProbeBaseLoss*0.72 && sampleLoss < 0.20 && deliveredBps >= hp.fecProbeBaseDeliv*0.95) ||
		(hp.bbrStarted && hp.fecProbeBaseLoss >= 0.20 && sampleLoss <= hp.fecProbeBaseLoss*0.78 && deliveredBps >= hp.fecProbeBaseDeliv*0.75) {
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
		(!hp.bbrStarted && sampleLoss >= 0.25 && deliveredBps <= hp.fecProbeBaseDeliv*0.98)
	if hp.knownWireCapBps > 0 && hp.wireBps <= hp.knownWireCapBps*1.01 {
		delivStalled = deliveredBps < hp.fecProbeBaseDeliv*0.85
		lossUnimproved = sampleLoss >= hp.fecProbeBaseLoss*0.92
	}
	wireOverdriven := hp.wireBps > deliveredBps*1.35 &&
		curTxBps > deliveredBps*1.10 &&
		(hp.wireBps >= hp.fecProbeBaseWire*1.03 || deliveredBps < hp.fecProbeBaseDeliv*0.95)

	provenHighRandom := hp.bbrStarted && hp.randomLossProven && hp.fate.HasDown(now) &&
		hp.randomLossEst >= 0.15 && sampleLoss <= hp.randomLossEst*1.15 &&
		deliveredBps >= hp.fecProbeBaseDeliv*0.75
	provenCapacity := !hp.burstLearnedAt.IsZero() && now.Sub(hp.burstLearnedAt) <= 5*time.Minute && hp.burstLearnedBps >= hp.wireBps*0.90
	extremeExtLoss := hp.fecProbePrevPct >= 40 && hp.peerRawLossValid && !hp.peerRawLastAt.IsZero() && now.Sub(hp.peerRawLastAt) <= 5*time.Second && hp.peerRawLoss >= 0.30 &&
		(hp.randomLossProven || hp.wireBps <= deliveredBps*2.5)
	if delivStalled && lossUnimproved && wireOverdriven && !provenHighRandom && !provenCapacity && !extremeExtLoss {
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
		hp.fecCleanPkts = 0
		hp.fecCleanBackoff = 0
		hp.fecExtDownBackoff = 0
		hp.fecLastExtDownAt = time.Time{}
		hp.fecLastCleanDropAt = time.Time{}
		hp.fecCleanZeroSince = time.Time{}
		hp.fecWarmupDone = true
		hp.fecDownSince = now
		hp.lastFECDownAt = now
		hp.fecPolicerCapPct = rollbackPct
		hp.fecPolicerCapUntil = now.Add(15 * time.Second)
		hp.policerCapActive = true
		hp.fecHoldUntil = now.Add(3 * time.Second)
		hp.cruiseUntil = now.Add(4 * time.Second)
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
		// Convert smoothed pre-collapse goodput into wire rate at the rolled-back FEC tier
		// with 0.92 margin (and L2/L3/L4/TLS framing when backed by KCP session telemetry).
		rollbackFecFac := p.fecFactorForHost(hp, rollbackPct)
		estWireCap := estDeliv * rollbackFecFac * 0.92
		if hasSessTelemetry {
			estWireCap *= p.frameOverheadFactor(hp.hostKey)
		}
		if hp.fecProbeBaseWire > 0 && estWireCap > hp.fecProbeBaseWire*0.85 {
			estWireCap = hp.fecProbeBaseWire * 0.85
		}
		minWireCap := floorBps * rollbackFecFac
		if estWireCap < minWireCap {
			estWireCap = minWireCap
		}
		hp.knownWireCapBps = estWireCap
		hp.bwFilter.Reset(now, estWireCap)
		hp.peakDelivWireBps = estWireCap
		hp.peakDelivAt = now
		hp.probeCruiseDelivEWMA = estWireCap

		oldMbps := hp.effectiveTargetBps * 8.0 / 1_000_000.0
		newTarget := estWireCap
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

const (
	extTargetFECConfidence         = 0.95
	streamFECCleanXORGuardPct      = 4
	extCleanBaseZeroPkts    uint64 = 600
)

func (p *PacedPacketConn) extEffectiveBlockKLocked(hp *hostPacer) int {
	k := 40
	if hp.streamFEC.Load() {
		switch kcp.DetectStreamFECProfile() {
		case kcp.StreamFECProfileScalar:
			k = 24
		case kcp.StreamFECProfileLowCPU:
			k = 36
		default:
			k = 44
		}
	}
	switch {
	case hp.peerBurstLevel == 1:
		k = (k * 3) / 4
		if k < 16 {
			k = 16
		}
	case hp.peerBurstLevel >= 2:
		k = (k * 2) / 3
		if k < 14 {
			k = 14
		}
	}
	return k
}

func (p *PacedPacketConn) extDesiredFECPctLocked(hp *hostPacer, pPhys, sampleLoss float64, maxPct int) int {
	if pPhys < 0.005 || maxPct <= 0 {
		return 0
	}
	kEff := p.extEffectiveBlockKLocked(hp)
	maxP := (kEff*maxPct + 99) / 100
	if maxP > kEff {
		maxP = kEff
	}
	if maxP < 1 {
		maxP = 1
	}
	nP := kcp.MinFECParityForConfidence(kEff, pPhys, extTargetFECConfidence, maxP)
	wantPct := (nP*100 + kEff - 1) / kEff
	if wantPct < 5 && pPhys >= 0.005 {
		wantPct = 5
	}
	if !hp.streamFEC.Load() && sampleLoss >= 0.08 && hp.lossEWMA >= 0.08 {
		wantPct += 5
	}
	if !hp.peerSteadyHasSample && wantPct > 60 {
		wantPct = 60
	}
	if wantPct > maxPct {
		wantPct = maxPct
	}
	return wantPct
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
	if hp.fecProbeActive {
		hp.cleanBulkStreak = 0
		return chg
	}
	// Extended residual-loss FEC path when peer negotiated capExtFEC/capStreamFEC and sends fresh OOB raw loss.
	// Allow upward escalation even on low-rate / interactive (!isBulkWindow) web-browsing flows when
	// the peer reports fresh OOB physical loss (winNew >= 4), while gating scale-down strictly on
	// isBulkWindow so idle/interactive pauses never falsely drop FEC.
	extInteractiveUp := !isBulkWindow && hp.winNew >= 4 && !srttInflated && !hp.congested
	if hp.extFEC.Load() && hp.peerRawLossValid && !hp.peerRawLastAt.IsZero() && now.Sub(hp.peerRawLastAt) <= 5*time.Second &&
		!hp.policerCapActive && !hp.fecProbeActive && ((isBulkWindow && hp.winNew >= 16) || extInteractiveUp) {
		allowExtDown := allowScaleDown && isBulkWindow
		pPhys := hp.peerRawLoss
		if hp.peerSteadyHasSample {
			pPhys = hp.peerSteadyLoss
		}
		if hp.fate.HasDown(now) && hp.randomLossProven && pPhys > hp.randomLossEst+0.12 {
			pPhys = hp.randomLossEst
		}
		congestedGate := srttInflated || hp.congested
		allowUrgentUp := pPhys >= 0.12 && hp.bbrState != bbrDrain && !hp.probingUp
		if congestedGate && !allowUrgentUp {
			hp.fecExtUpStreak = 0
			hp.fecExtDownStreak = 0
			return chg
		}
		if cur == 0 && pPhys < 0.015 && sampleLoss < 0.01 {
			if hp.fecCleanZeroSince.IsZero() {
				hp.fecCleanZeroSince = now
			} else if hp.fecCleanBackoff > 0 && now.Sub(hp.fecCleanZeroSince) >= 120*time.Second {
				hp.fecCleanBackoff = 0
			}
			if (hp.fecExtDownBackoff > 0 || !hp.fecLastExtDownAt.IsZero()) && now.Sub(hp.fecCleanZeroSince) >= 30*time.Second {
				hp.fecExtDownBackoff = 0
				hp.fecLastExtDownAt = time.Time{}
			}
			hp.fecExtUpStreak = 0
			hp.fecExtDownStreak = 0
			return chg
		}
		if !congestedGate && pPhys < 0.008 && sampleLoss < 0.008 && hp.lossEWMA < 0.008 {
			hp.fecExtUpStreak = 0
			hp.fecCleanPkts += uint64(hp.winNew)
			if hp.fecCleanBackoff > 0 && hp.fecCleanPkts >= 12000 && (hp.fecExtUpAt.IsZero() || now.Sub(hp.fecExtUpAt) >= 120*time.Second) {
				hp.fecCleanBackoff--
				hp.fecCleanPkts = 0
			}
			if !allowExtDown || cur <= 0 {
				hp.fecExtDownStreak = 0
				return chg
			}
			backoff := hp.fecCleanBackoff
			if backoff > 4 {
				backoff = 4
			}
			upCooldown := (4 * time.Second) << backoff
			upCooled := hp.fecExtUpAt.IsZero() || now.Sub(hp.fecExtUpAt) >= upCooldown
			stepShift := backoff
			if stepShift > 2 {
				stepShift = 2
			}
			stepSpacing := (1500 * time.Millisecond) << stepShift
			if hp.fecExtUpAt.IsZero() && backoff == 0 {
				stepSpacing = 1000 * time.Millisecond
			}
			stepCooled := hp.fecDownSince.IsZero() || now.Sub(hp.fecDownSince) >= stepSpacing
			if !upCooled || !stepCooled {
				hp.fecExtDownStreak = 0
				return chg
			}
			hp.fecExtDownStreak++
			if hp.fecExtDownStreak < 2 {
				return chg
			}
			step := 10
			if cur > 40 || (hp.fecExtUpAt.IsZero() && backoff == 0) {
				step = 15
			}
			next := cur - step
			if next < 0 {
				next = 0
			}
			zeroPktsNeeded := extCleanBaseZeroPkts << backoff
			guardPct := 5
			if hp.streamFEC.Load() {
				guardPct = streamFECCleanXORGuardPct
			}
			trueZeroLoss := pPhys < 0.002 && sampleLoss < 0.002 && hp.lossEWMA < 0.002
			if cur > guardPct && next < guardPct {
				next = guardPct
			} else if cur <= guardPct {
				holdZero := !trueZeroLoss || hp.fecCleanPkts < zeroPktsNeeded
				if !holdZero && backoff > 0 && !hp.fecExtUpAt.IsZero() {
					zShift := backoff - 1
					if zShift > 2 {
						zShift = 2
					}
					if now.Sub(hp.fecExtUpAt) < (12*time.Second)<<zShift {
						holdZero = true
					}
				}
				if holdZero {
					hp.fecExtDownStreak = 0
					return chg
				}
				next = 0
			}
			p.setActiveFECLocked(hp, next)
			hp.fecExtDownStreak = 0
			hp.fecDownSince = now
			hp.lastFECDownAt = now
			hp.fecExtDownBackoff = 0
			hp.fecLastExtDownAt = time.Time{}
			hp.fecWarmupDone = true
			if next <= guardPct {
				hp.fecLastCleanDropAt = now
			}
			if next == 0 {
				hp.fecColdFastConverge = false
				hp.fecCleanZeroSince = now
			}
			return fecChange{oldPct: cur, newPct: next, reason: "ext-clean", loss: pPhys}
		}
		wantPct := p.extDesiredFECPctLocked(hp, pPhys, sampleLoss, maxPct)
		if wantPct > cur {
			hp.fecExtDownStreak = 0
			if wantPct < cur+5 && cur >= 10 {
				hp.fecExtUpStreak = 0
				return chg
			}
			hp.fecExtUpStreak++
			if (wantPct >= cur+15 && (hp.randomLossProven || !isBulkWindow || (cur > 0 && hp.bbrState == bbrStartup && hp.peerSteadyHasSample))) || hp.fecExtUpStreak >= 2 {
				p.setActiveFECLocked(hp, wantPct)
				hp.fecExtUpStreak = 0
				hp.fecExtUpAt = now
				hp.fecCleanPkts = 0
				hp.fecCleanZeroSince = time.Time{}
				if !hp.fecLastCleanDropAt.IsZero() && now.Sub(hp.fecLastCleanDropAt) <= 45*time.Second {
					if hp.fecCleanBackoff < 4 {
						hp.fecCleanBackoff++
					}
					hp.fecLastCleanDropAt = time.Time{}
				}
				if !hp.fecLastExtDownAt.IsZero() && now.Sub(hp.fecLastExtDownAt) <= 15*time.Second {
					if hp.fecExtDownBackoff < 3 {
						hp.fecExtDownBackoff++
					}
					hp.fecLastExtDownAt = time.Time{}
				}
				hp.fecColdFastConverge = false
				hp.fecDownSince = time.Time{}
				hp.fecWarmupDone = false
				return fecChange{oldPct: cur, newPct: wantPct, reason: "ext-loss", loss: pPhys}
			}
			return chg
		}
		hp.fecExtUpStreak = 0
		downBackoff := hp.fecExtDownBackoff
		if downBackoff > 3 {
			downBackoff = 3
		}
		upCooldown := (4 * time.Second) << downBackoff
		downShift := downBackoff
		if downShift > 2 {
			downShift = 2
		}
		downCooldown := (2500 * time.Millisecond) << downShift
		needDownStreak := 3 + int(downBackoff)*2
		extUpCooled := hp.fecExtUpAt.IsZero() || now.Sub(hp.fecExtUpAt) >= upCooldown
		extDownCooled := hp.fecDownSince.IsZero() || now.Sub(hp.fecDownSince) >= downCooldown
		if !congestedGate && wantPct <= cur-10 && allowExtDown && extUpCooled && extDownCooled {
			hp.fecExtDownStreak++
			if hp.fecExtDownStreak >= needDownStreak {
				// Step down smoothly (10% when <=40% or backed off, 15% when >40%) to
				// avoid ext-down <-> ext-loss sawtooth oscillation under bursty loss.
				maxStep := 15
				if cur <= 40 || downBackoff > 0 {
					maxStep = 10
				}
				nextPct := wantPct
				if cur-nextPct > maxStep {
					nextPct = cur - maxStep
				}
				p.setActiveFECLocked(hp, nextPct)
				hp.fecExtDownStreak = 0
				hp.fecDownSince = now
				hp.lastFECDownAt = now
				hp.fecLastExtDownAt = now
				hp.fecWarmupDone = true
				if hp.fecExtDownBackoff > 0 && !hp.fecExtUpAt.IsZero() && now.Sub(hp.fecExtUpAt) >= 45*time.Second {
					hp.fecExtDownBackoff--
				}
				return fecChange{oldPct: cur, newPct: nextPct, reason: "ext-down", loss: pPhys}
			}
			return chg
		}
		hp.fecExtDownStreak = 0
		return chg
	}
	// Never escalate into high-redundancy dynamic tiers (>base 30%) unless:
	//  - we are in a real sustained bulk transfer (isBulkWindow && winNew >= 32, NOT an EOF tail-drain
	//    or connection-reset window where winNew == 0 yields artificial 99%-100% retrans ratios), AND
	//  - queueing delay / policer overload is absent (congested ports need rate backoff, not 60% parity),
	//    unless random physical loss >= 12% is proven by pacePhaseStats.
	provenLossy := hp.randomLossProven && hp.randomLossEst >= 0.12 && hp.bbrState != bbrDrain && !hp.probingUp && !hp.policerCapActive && !hp.fecProbeActive
	if maxPct > p.maxFECPct && (((srttInflated || hp.overloadStreak > 0 || hp.kneeStreak > 0) && !provenLossy) || !isBulkWindow || hp.winNew < 32) {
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
		if ((srttInflated || hp.congested) && !provenLossy) || hp.fecProbeActive {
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
		// On unconstrained high-BDP links (no learned wire cap), >=11% residual KCP loss
		// while already at 30% (10/3) FEC indicates ~20% physical loss; stepping to 40% (20/8)
		// cuts RS block decode failures ~3x and eliminates StripedConn HoL stalls.
		if cur == p.maxFECPct && maxPct >= 40 && hp.knownWireCapBps == 0 && hp.lossEWMA >= 0.095 && wantUp < 40 {
			wantUp = 40
		}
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
			hp.fecCleanPkts = 0
			hp.fecCleanZeroSince = time.Time{}
			if !hp.fecLastCleanDropAt.IsZero() && now.Sub(hp.fecLastCleanDropAt) <= 45*time.Second {
				if hp.fecCleanBackoff < 4 {
					hp.fecCleanBackoff++
				}
				hp.fecLastCleanDropAt = time.Time{}
			}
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

	// Guard legacy clean-fast / stable fall-through against dropping parity solely
	// from low post-FEC residual loss when recent OOB physical loss is still high.
	peerPhysHigh := false
	if hp.peerRawLossValid && !hp.peerRawLastAt.IsZero() && now.Sub(hp.peerRawLastAt) <= 15*time.Second {
		pObs := hp.peerRawLoss
		if hp.peerSteadyHasSample {
			pObs = hp.peerSteadyLoss
		}
		if pObs >= 0.008 {
			peerPhysHigh = true
		}
	}

	// 1b. High-rate lossless optimized route fast scale-down:
	//     after >=500ms (2x >=128 PUSH pkt windows) of <0.3% loss and stable RTT,
	//     step down 10% per 250ms window (30% -> 20% -> 10% -> 0% in ~1.25s),
	//     respecting fecFloorPct if real burst loss recently forced a snap-back.
	//     For StreamFEC sessions, pause at the 4% pure-XOR guard so ext-clean gates 4% -> 0%.
	effFloor := fastFloor
	if hp.streamFEC.Load() && effFloor < streamFECCleanXORGuardPct {
		effFloor = streamFECCleanXORGuardPct
	}
	if p.autoTune && p.fecDownWarmup == defaultFECDownWarmup && p.fecDownStep == defaultFECDownStep &&
		allowScaleDown && !peerPhysHigh && hp.winNew >= 128 && sampleLoss < 0.003 && hp.lossEWMA < 0.003 && !srttInflated && cur > effFloor {
		hp.fecUpStreak = 0
		hp.cleanBulkStreak++
		if hp.cleanBulkStreak >= 2 {
			next := cur - 10
			if next < effFloor {
				next = effFloor
			}
			p.setActiveFECLocked(hp, next)
			hp.fecDownSince = now
			hp.lastFECDownAt = now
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
	if allowScaleDown && !peerPhysHigh && sampleLoss < 0.01 && hp.lossEWMA < 0.01 && cur > 0 {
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
			if reason == "cold-converge" && hp.streamFEC.Load() && cur <= streamFECCleanXORGuardPct {
				hp.fecColdFastConverge = false
				return chg
			}
			var stableTrueZero bool
			if reason == "stable" && hp.streamFEC.Load() {
				pPhysStable := sampleLoss
				if hp.peerRawLossValid && !hp.peerRawLastAt.IsZero() && now.Sub(hp.peerRawLastAt) <= 5*time.Second {
					pObs := hp.peerRawLoss
					if hp.peerSteadyHasSample {
						pObs = hp.peerSteadyLoss
					}
					if pObs > pPhysStable {
						pPhysStable = pObs
					}
				}
				stableTrueZero = pPhysStable < 0.002 && sampleLoss < 0.002 && hp.lossEWMA < 0.002
				if cur <= streamFECCleanXORGuardPct && !stableTrueZero {
					return chg
				}
			}
			next := cur - stepDelta
			if next < 0 {
				next = 0
			}
			if reason == "cold-converge" && hp.streamFEC.Load() && next < streamFECCleanXORGuardPct {
				next = streamFECCleanXORGuardPct
				hp.fecColdFastConverge = false
			} else if reason == "stable" && hp.streamFEC.Load() && cur > streamFECCleanXORGuardPct && next < streamFECCleanXORGuardPct {
				next = streamFECCleanXORGuardPct
			}
			p.setActiveFECLocked(hp, next)
			hp.fecDownSince = now
			hp.lastFECDownAt = now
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

// applySessionFECLocked applies active FEC parameters clamped strictly to sess's
// own negotiated capabilities so mixed-version clients sharing a NAT IP never receive
// unsupported wire markers (e.g. K=40 tiers or 0xf4 tail parity).
func (p *PacedPacketConn) applySessionFECLocked(hp *hostPacer, sess *kcp.UDPSession, pct int, tailP uint32) {
	caps := hp.sessCaps[sess]
	sessMax := p.maxFECPctForCaps(caps)
	sessPct := pct
	if sessPct < 0 {
		sessPct = 0
	}
	if sessPct > sessMax {
		sessPct = sessMax
	}
	hasDyn := caps&(sessCapDynamic|sessCapExt|sessCapStream) != 0
	hasTail := caps&sessCapTail != 0
	if caps&sessCapStream != 0 {
		sess.SetStreamFECEnabled(true)
		sess.SetStreamFECPct(sessPct)
		sess.SetFECBypassMarker(true)
		sess.SetFECTailFlush(hasTail)
		sess.SetFECTailLossPermille(tailP)
		if w := hp.rxReordWaitMs.Load(); w > 0 {
			sess.SetStreamFECHARQWaitMs(w)
		}
		return
	}
	tier, ds, _ := p.tierForSessionFECPct(caps, sessPct)
	sess.SetFECBypassMarker(hasDyn)
	sess.SetFECParitySkip(p.autoFEC && sessPct == 0)
	sess.SetDynamicFECTier(tier)
	sess.SetFECTailFlush(hasTail)
	sess.SetFECTailLossPermille(tailP)
	if ds > 0 && sessPct > 0 {
		sess.SetHARQSentParityHint((ds*sessPct + 99) / 100)
	} else {
		sess.SetHARQSentParityHint(0)
	}
}

func (p *PacedPacketConn) syncHostCapFlagsLocked(hp *hostPacer) {
	var union uint8
	for s := range hp.sessions {
		union |= hp.sessCaps[s]
	}
	hp.dynamicFEC.Store(union&(sessCapDynamic|sessCapExt|sessCapStream) != 0)
	hp.extFEC.Store(union&(sessCapExt|sessCapStream) != 0)
	hp.streamFEC.Store(union&sessCapStream != 0)
	hp.tailFEC.Store(union&sessCapTail != 0)
	maxPct := p.maxFECPctForHost(hp)
	curPct := int(hp.activeFECPct.Load())
	if curPct > maxPct {
		p.setActiveFECLocked(hp, maxPct)
	}
}

// setActiveFECLocked updates the host's active FEC overhead percentage and synchronizes
// zero-compute parity skipping (0%), dynamic RS tier (10/3, 20/8, 20/12, or 40/10..40/38),
// and shortened-RS tail loss estimate across all registered KCP sessions for this host.
func (p *PacedPacketConn) setActiveFECLocked(hp *hostPacer, pct int) {
	maxPct := p.maxFECPctForHost(hp)
	if pct < 0 {
		pct = 0
	}
	if pct > maxPct {
		pct = maxPct
	}
	hp.activeFECPct.Store(int32(pct))
	tailP := p.tailLossPermilleLocked(hp)
	for sess := range hp.sessions {
		p.applySessionFECLocked(hp, sess, pct, tailP)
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
	if oldPct < p.maxFECPct {
		p.setActiveFECLocked(hp, p.maxFECPct)
	}
	hp.fecUpStreak = 0
	hp.fecExtUpStreak = 0
	hp.fecExtDownStreak = 0
	hp.fecExtUpAt = time.Time{}
	hp.cleanBulkStreak = 0
	hp.cleanRetransStreak = 0
	hp.fecProbeActive = false
	hp.fecProbeWindows = 0
	hp.fecProbeBadWindows = 0
	hp.fecDownSince = time.Time{}
	hp.fecCleanPkts = 0
	hp.fecCleanBackoff = 0
	hp.fecExtDownBackoff = 0
	hp.fecLastExtDownAt = time.Time{}
	hp.fecLastCleanDropAt = time.Time{}
	hp.fecCleanZeroSince = time.Time{}
	hp.fecWarmupDone = false
	hp.peerRawLossValid = false
	hp.peerRawLastAt = time.Time{}
	hp.peerWinInit = false
	hp.peerSteadyInit = false
	hp.peerSteadyHasSample = false
	hp.peerSteadyLoss = 0
	hp.peerSteadySeen = 0
	hp.peerBurstLevel = 0
	hp.rxOWD.Reset()
	hp.peerOWDValid = false
	hp.peerFwdQueueMs = 0
	hp.peerFwdSlope = 0
	hp.peerOWDAt = time.Time{}
	hp.blackholeStreak = 0
	hp.lastFlowAt = time.Time{}
	hp.lastFlowNs.Store(0)
	hp.winNew = 0
	hp.winRetrans = 0
	hp.winStart = now
	if hp.ceilingTargetBps > 0 {
		p.updateWireBpsLocked(hp)
	}
	if oldPct < p.maxFECPct {
		return fecChange{oldPct: oldPct, newPct: p.maxFECPct, reason: "idle", loss: hp.lossEWMA}
	}
	return chg
}

func (p *PacedPacketConn) newHostPacerLocked(hk string, now time.Time) *hostPacer {
	initWire := 0.0
	var kcpBucket *ratelimit.Bucket
	var kcpBucketBps float64
	if p.targetBps > 0 {
		// p.targetBps is a true Ethernet wire-rate budget (framing + FEC + retransmits).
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
		hostKey:            hk,
		ceilingTargetBps:   p.targetBps,
		effectiveTargetBps: p.targetBps,
		probeMaxBps:        p.probeMaxBps,
		explicitMax:        p.explicitMaxMbps > 0,
		tokens:             p.burstFor(initWire),
		lastRefill:         now,
		winStart:           now,
		winStartFECPct:     p.maxFECPct,
		appliedWnd:         initAppliedWnd,
		appliedRcvWnd:      p.baseRcvWnd,
		appliedInterval:    p.baseInterval,
		appliedACKNoDelay:  !p.fixedACKNoDelay && p.autoTune,
		wireBps:            initWire,
		kcpBucket:          kcpBucket,
		kcpBucketBps:       kcpBucketBps,
		sessions:           make(map[*kcp.UDPSession]struct{}),
		sessTelemetry:      make(map[*kcp.UDPSession]kcp.SessionTelemetry),
		sessLastActive:     make(map[*kcp.UDPSession]time.Time),
		sessLastBulkAt:     make(map[*kcp.UDPSession]time.Time),
		sessPeer:           make(map[*kcp.UDPSession]*peerSession),
		sessTxBps:          make(map[*kcp.UDPSession]float64),
		sessAppliedInt:     make(map[*kcp.UDPSession]int),
		sessAppliedACK:     make(map[*kcp.UDPSession]bool),
		sessCaps:           make(map[*kcp.UDPSession]uint8),
	}
	hp.activeFECPct.Store(int32(p.maxFECPct))
	hp.bulkActiveFECPct.Store(-1)
	hp.rxObservedFECPct.Store(-1)
	hp.lastActiveNs.Store(now.UnixNano())
	return hp
}

// EnableSessionFECCaps records negotiated dynamic/extended/tail FEC capabilities
// strictly on sess (never leaking unsupported wire markers onto other sessions
// sharing the same remote IP), updates host summary flags, and configures sess.
func (p *PacedPacketConn) EnableSessionFECCaps(addr net.Addr, sess *kcp.UDPSession, dynamic, ext, tail bool) {
	if !p.fecEnabled || !p.autoFEC || addr == nil || sess == nil {
		return
	}
	var add uint8
	if dynamic {
		add |= sessCapDynamic
	}
	if ext {
		add |= sessCapDynamic | sessCapExt
	}
	if tail {
		add |= sessCapDynamic | sessCapTail
	}
	if add == 0 {
		return
	}
	now := time.Now()
	p.peersMu.Lock()
	hp := p.getHostLocked(addr, now)
	p.peersMu.Unlock()

	var (
		apply     bool
		hasDyn    bool
		hasTail   bool
		hasStream bool
		streamPct int
		skip      bool
		tier      uint8
		tailP     uint32
	)
	hp.mu.Lock()
	if _, ok := hp.sessions[sess]; ok {
		caps := hp.sessCaps[sess] | add
		hp.sessCaps[sess] = caps
		p.syncHostCapFlagsLocked(hp)
		pct := int(hp.activeFECPct.Load())
		// If this host recently observed heavy forward OOB loss (e.g. across a slot
		// reconnect during a loss storm), immediately restore ext-FEC protection.
		if hp.extFEC.Load() && !hp.policerCapActive && !hp.congested &&
			!hp.recentPeerRawAt.IsZero() && now.Sub(hp.recentPeerRawAt) <= 5*time.Minute && hp.recentPeerRawLoss >= 0.12 {
			want := p.extDesiredFECPctLocked(hp, hp.recentPeerRawLoss, hp.lossEWMA, p.maxFECPctForHost(hp))
			if want > pct {
				p.setActiveFECLocked(hp, want)
				hp.fecExtUpAt = now
				pct = int(hp.activeFECPct.Load())
			}
		}
		sessMax := p.maxFECPctForCaps(caps)
		if pct > sessMax {
			pct = sessMax
		}
		hasDyn = caps&(sessCapDynamic|sessCapExt|sessCapStream) != 0
		hasTail = caps&sessCapTail != 0
		hasStream = caps&sessCapStream != 0
		streamPct = pct
		skip = p.autoFEC && pct == 0
		tier, _, _ = p.tierForSessionFECPct(caps, pct)
		tailP = p.tailLossPermilleLocked(hp)
		apply = true
	}
	hp.mu.Unlock()
	if apply {
		sess.SetFECBypassMarker(hasDyn)
		if hasStream {
			sess.SetStreamFECPct(streamPct)
		}
		sess.SetFECParitySkip(skip)
		sess.SetDynamicFECTier(tier)
		sess.SetFECTailFlush(hasTail)
		sess.SetFECTailLossPermille(tailP)
	}
}

// EnableSessionStreamFEC enables or disables sliding-window StreamFEC strictly on sess
// after capStreamFEC negotiation (leaving non-negotiated peers on legacy RS tiers).
func (p *PacedPacketConn) EnableSessionStreamFEC(addr net.Addr, sess *kcp.UDPSession, enable bool) {
	if !p.fecEnabled || !p.autoFEC || addr == nil || sess == nil {
		return
	}
	now := time.Now()
	p.peersMu.Lock()
	hp := p.getHostLocked(addr, now)
	p.peersMu.Unlock()

	hp.mu.Lock()
	if _, ok := hp.sessions[sess]; ok {
		if enable {
			hp.sessCaps[sess] |= sessCapStream | sessCapDynamic | sessCapExt
		} else {
			hp.sessCaps[sess] &^= sessCapStream
		}
		p.syncHostCapFlagsLocked(hp)
		pct := int(hp.activeFECPct.Load())
		tailP := p.tailLossPermilleLocked(hp)
		p.applySessionFECLocked(hp, sess, pct, tailP)
	}
	hp.mu.Unlock()
}

// SessionMaxFECPct returns the upper FEC ceiling (%) negotiated specifically for sess.
func (p *PacedPacketConn) SessionMaxFECPct(addr net.Addr, sess *kcp.UDPSession) int {
	if !p.fecEnabled {
		return 0
	}
	if addr == nil {
		return p.maxFECPct
	}
	if sess == nil {
		return p.HostMaxFECPct(addr)
	}
	p.peersMu.RLock()
	hp := p.hosts[hostKey(addr)]
	p.peersMu.RUnlock()
	if hp == nil {
		return p.maxFECPct
	}
	hp.mu.Lock()
	caps := hp.sessCaps[sess]
	hp.mu.Unlock()
	return p.maxFECPctForCaps(caps)
}

func (p *PacedPacketConn) enableHostCapBits(addr net.Addr, bits uint8) {
	if !p.fecEnabled || !p.autoFEC || addr == nil || bits == 0 {
		return
	}
	now := time.Now()
	p.peersMu.Lock()
	hp := p.getHostLocked(addr, now)
	p.peersMu.Unlock()
	var sessBuf [16]*kcp.UDPSession
	var capsBuf [16]uint8
	nSess := 0
	var pct int
	var tailP uint32
	hp.mu.Lock()
	if len(hp.sessions) == 0 {
		if bits&(sessCapDynamic|sessCapExt) != 0 {
			hp.dynamicFEC.Store(true)
		}
		if bits&sessCapExt != 0 {
			hp.extFEC.Store(true)
		}
		if bits&sessCapTail != 0 {
			hp.tailFEC.Store(true)
		}
		hp.mu.Unlock()
		return
	}
	for s := range hp.sessions {
		hp.sessCaps[s] |= bits
		if nSess < len(sessBuf) {
			sessBuf[nSess] = s
			capsBuf[nSess] = hp.sessCaps[s]
			nSess++
		}
	}
	p.syncHostCapFlagsLocked(hp)
	pct = int(hp.activeFECPct.Load())
	tailP = p.tailLossPermilleLocked(hp)
	hp.mu.Unlock()
	for i := 0; i < nSess; i++ {
		caps := capsBuf[i]
		sessMax := p.maxFECPctForCaps(caps)
		sessPct := pct
		if sessPct > sessMax {
			sessPct = sessMax
		}
		tier, _, _ := p.tierForSessionFECPct(caps, sessPct)
		sessBuf[i].SetFECBypassMarker(caps&(sessCapDynamic|sessCapExt) != 0)
		sessBuf[i].SetFECParitySkip(p.autoFEC && sessPct == 0)
		sessBuf[i].SetDynamicFECTier(tier)
		sessBuf[i].SetFECTailFlush(caps&sessCapTail != 0)
		sessBuf[i].SetFECTailLossPermille(tailP)
	}
}

// EnableHostDynamicFEC unlocks multi-tier dynamic FEC (0% [0x03f1] <-> 10/3 <-> 20/8 [40%] <-> 20/12 [60%])
// for the remote host's current sessions (or host-level state when no sessions are registered yet).
func (p *PacedPacketConn) EnableHostDynamicFEC(addr net.Addr) {
	p.enableHostCapBits(addr, sessCapDynamic)
}

// EnableHostExtFEC unlocks extended K=40 dynamic FEC tiers (40/10, 40/18, 40/28, 40/38 up to 95%)
// for the remote host's current sessions (or host-level state when no sessions are registered yet).
func (p *PacedPacketConn) EnableHostExtFEC(addr net.Addr) {
	p.enableHostCapBits(addr, sessCapDynamic|sessCapExt)
}

// EnableHostTailFEC enables 2ms silent tail-closing shortened-RS parity emission
// for the remote host's current sessions (or host-level state when no sessions are registered yet).
func (p *PacedPacketConn) EnableHostTailFEC(addr net.Addr) {
	p.enableHostCapBits(addr, sessCapDynamic|sessCapTail)
}

// AttachSessionOOB registers the receiver->sender OOB physical loss report handler on sess.
// Safe with respect to lock ordering because kcpInput invokes the callback before locking s.mutex.
func (p *PacedPacketConn) AttachSessionOOB(addr net.Addr, sess *kcp.UDPSession) {
	if !p.fecEnabled || sess == nil || addr == nil {
		return
	}
	ps := p.getPeer(addr)
	hp := ps.host
	_ = sess.SetOOBHandler(func(data []byte) {
		if peerRTT, ok := decodePathRTTOOB(data); ok {
			now := time.Now()
			hp.mu.Lock()
			hp.peerTxMinRTTMs = peerRTT
			hp.peerTxMinRTTAt = now
			hp.mu.Unlock()
			return
		}
		permille, flags, rxExp, rxLost, fwdQ, fwdSlope, hasOWD, ok := decodeLossReportOOB(data)
		if !ok {
			return
		}
		if permille > 750 {
			permille = 750
		}
		now := time.Now()
		var sessBuf [16]*kcp.UDPSession
		nSess := 0
		hp.mu.Lock()
		// Detect peer session restart (counter reset) or long silence so stale
		// peerSteadyLoss never freezes onto a previous session's loss rate.
		if hp.peerRawLossValid && (rxExp < hp.peerRawExp || (!hp.peerRawLastAt.IsZero() && now.Sub(hp.peerRawLastAt) > 10*time.Second)) {
			hp.peerWinInit = false
			hp.peerSteadyInit = false
			hp.peerSteadyHasSample = false
			hp.peerSteadyLoss = 0
			hp.peerSteadySeen = 0
			hp.peerBurstLevel = 0
			hp.peerOWDValid = false
			hp.peerFwdQueueMs = 0
			hp.peerFwdSlope = 0
			hp.peerOWDAt = time.Time{}
			hp.fecCleanPkts = 0
			hp.fecExtUpStreak = 0
			hp.fecExtDownStreak = 0
		}
		hp.peerRawLoss = float64(permille) / 1000.0
		hp.peerRawLossValid = true
		hp.peerRawExp = rxExp
		hp.peerRawLost = rxLost
		hp.peerRawLastAt = now
		// Fast-attack / slow-decay memory for interactive forward loss so a single
		// calm 100ms OOB window cannot wipe out an active 25-75% loss storm.
		if hp.recentPeerRawAt.IsZero() || now.Sub(hp.recentPeerRawAt) > 2*time.Minute || hp.peerRawLoss >= hp.recentPeerRawLoss {
			hp.recentPeerRawLoss = hp.peerRawLoss
		} else {
			hp.recentPeerRawLoss = 0.85*hp.recentPeerRawLoss + 0.15*hp.peerRawLoss
		}
		hp.recentPeerRawAt = now
		hp.peerBurstLevel = flags & lossReportFlagBurstMask
		if hasOWD {
			hp.peerOWDValid = true
			hp.peerFwdQueueMs = fwdQ
			hp.peerFwdSlope = fwdSlope
			hp.peerOWDAt = now
		}
		if !hp.peerWinInit {
			hp.peerWinInit = true
			hp.peerWinExp = rxExp
			hp.peerWinLost = rxLost
		}
		if !hp.peerSteadyInit {
			hp.peerSteadyInit = true
			hp.peerSteadyExp = rxExp
			hp.peerSteadyLost = rxLost
		}
		var oobFecChg fecChange
		var totalTxBps float64
		for s := range hp.sessions {
			if sp := hp.sessPeer[s]; sp != nil {
				totalTxBps += float64(sp.txBpsAtomic.Load())
			}
			if nSess < len(sessBuf) {
				sessBuf[nSess] = s
				nSess++
			}
		}
		// Interactive / low-rate OOB FEC boost: during sparse web browsing (<25% of wire cap),
		// paceWaitBatch's bulk window never fires; immediately lift TX FEC to match fresh OOB
		// forward loss (>=12%) so interactive TLS/HTTP bursts do not suffer repeated KCP RTOs.
		lowRateInteractive := hp.lastFlowNs.Load() == 0 || hp.wireBps <= 0 || totalTxBps < hp.wireBps*0.25
		if p.autoFEC && hp.extFEC.Load() && lowRateInteractive && !hp.policerCapActive && !hp.fecProbeActive && !hp.congested &&
			hp.peerRawLoss >= 0.12 && rxExp >= 12 {
			curPct := int(hp.activeFECPct.Load())
			maxPct := p.maxFECPctForHost(hp)
			if !hp.fecPolicerCapUntil.IsZero() && now.Before(hp.fecPolicerCapUntil) && maxPct > hp.fecPolicerCapPct {
				maxPct = hp.fecPolicerCapPct
			}
			wantPct := p.extDesiredFECPctLocked(hp, hp.peerRawLoss, hp.lossEWMA, maxPct)
			if wantPct > curPct && (wantPct >= curPct+5 || curPct < 10) {
				p.setActiveFECLocked(hp, wantPct)
				hp.fecExtUpAt = now
				hp.fecDownSince = time.Time{}
				hp.fecWarmupDone = false
				oobFecChg = fecChange{oldPct: curPct, newPct: wantPct, reason: "ext-oob", loss: hp.peerRawLoss}
			}
		}
		tailP := p.tailLossPermilleLocked(hp)
		p.updateAckDupLocked(hp)
		hk := hp.hostKey
		hp.mu.Unlock()
		if oobFecChg.oldPct != oobFecChg.newPct {
			p.logFECTransition(hk, oobFecChg.oldPct, oobFecChg.newPct, oobFecChg.reason, oobFecChg.loss)
		}
		for i := 0; i < nSess; i++ {
			sessBuf[i].SetFECTailLossPermille(tailP)
		}
	})
}

func (p *PacedPacketConn) maybeSendOOBLossReport(hp *hostPacer, nowNs int64) {
	if !p.fecEnabled || !hp.rxLossHasSample.Load() {
		return
	}
	lastSent := hp.lastOOBSentNs.Load()
	if lastSent > 0 && nowNs-lastSent < 50_000_000 {
		return
	}
	hp.mu.Lock()
	loss := hp.rxRawLossEWMA
	exp, lost := hp.rxLossTracker.Totals()
	if hp.lastOOBSentValid && int32(exp-hp.lastOOBSentExp) >= 0 && int32(lost-hp.lastOOBSentLost) < 0 {
		lost = hp.lastOOBSentLost
	} else {
		hp.lastOOBSentLost = lost
	}
	hp.lastOOBSentExp = exp
	hp.lastOOBSentValid = true
	burstFlags := hp.rxLossTracker.BurstLevel() & lossReportFlagBurstMask
	permille := int32(loss*1000.0 + 0.5)
	if permille < 0 {
		permille = 0
	} else if permille > 750 {
		permille = 750
	}
	lastP := hp.lastOOBReportedPermille.Load()
	diff := permille - lastP
	if diff < 0 {
		diff = -diff
	}
	if lastSent > 0 && nowNs-lastSent < 100_000_000 && diff < 20 {
		hp.mu.Unlock()
		return
	}
	var target *kcp.UDPSession
	for s := range hp.sessions {
		target = s
		break
	}
	if target == nil {
		hp.mu.Unlock()
		return
	}
	hasOWD := hp.rxOWD.HasSample()
	var fwdQ uint16
	var fwdSlope float64
	if hasOWD {
		q := hp.rxOWD.QueueMs()
		if q > 65000 {
			q = 65000
		}
		fwdQ = uint16(q)
		fwdSlope = hp.rxOWD.SlopeMsPerSec()
	}
	hp.lastOOBSentNs.Store(nowNs)
	hp.lastOOBReportedPermille.Store(permille)
	hp.mu.Unlock()

	pkt := encodeLossReportOOB(uint16(permille), burstFlags, exp, lost, fwdQ, fwdSlope, hasOWD)
	_ = target.SendOOB(pkt[:])
}

// SeedHostResume applies Careful Resume hints (observed downlink Mbps, min RTT ms)
// for addr during BBR Startup.
func (p *PacedPacketConn) SeedHostResume(addr net.Addr, downBWMbps, minRTTMs int) {
	if !p.autoTune || addr == nil || downBWMbps < 10 || minRTTMs <= 0 {
		return
	}
	now := time.Now()
	p.peersMu.Lock()
	hp := p.getHostLocked(addr, now)
	p.peersMu.Unlock()

	hp.mu.Lock()
	hp.resumeWireBps = float64(downBWMbps) * 1_000_000.0 / 8.0
	hp.resumeMinRTTMs = int32(minRTTMs)
	if hp.bbrStarted && hp.bbrState == bbrStartup && hp.startupBestDeliv == 0 {
		initBps := startupInitMbps * 1_000_000.0 / 8.0
		resumed := hp.resumeWireBps * 0.75
		if resumed < initBps {
			resumed = initBps
		}
		if hp.probeMaxBps > 0 && resumed > hp.probeMaxBps {
			resumed = hp.probeMaxBps
		}
		if hp.ceilingTargetBps > 0 && hp.explicitMax && resumed > hp.probeMaxBps {
			resumed = hp.probeMaxBps
		}
		hp.startupCapBps = resumed
		hp.resumeActive = resumed > initBps
		p.updateWireBpsLocked(hp)
	}
	hp.mu.Unlock()
}

// HostObservedPathResume returns the peak observed downlink wire bandwidth (Mbps)
// and minimum SRTT (ms) for persistent Careful Resume memory.
func (p *PacedPacketConn) HostObservedPathResume(addr net.Addr) (downBWMbps, minRTTMs int, ok bool) {
	if addr == nil {
		return 0, 0, false
	}
	p.peersMu.RLock()
	hp := p.hosts[hostKey(addr)]
	p.peersMu.RUnlock()
	if hp == nil {
		return 0, 0, false
	}
	hp.mu.Lock()
	now := time.Now()
	rxPeak := hp.rxBWFilter.Max(now, rxBWFilterWindow)
	if rxPeak <= 0 {
		rxPeak = hp.rxPeakBps
	}
	minRTT := hp.minSRTTMs
	if hp.peerTxMinRTTMs > 0 && !hp.peerTxMinRTTAt.IsZero() && now.Sub(hp.peerTxMinRTTAt) <= rxBWFilterWindow {
		minRTT = hp.peerTxMinRTTMs
	} else if hp.rxBulkMinSRTTMs > 0 && !hp.rxBulkMinSRTTAt.IsZero() && now.Sub(hp.rxBulkMinSRTTAt) <= rxBWFilterWindow {
		minRTT = hp.rxBulkMinSRTTMs
	}
	hp.mu.Unlock()
	if rxPeak <= 0 || minRTT <= 0 {
		return 0, 0, false
	}
	bw := int(rxPeak*8.0/1_000_000.0 + 0.5)
	if bw < 10 {
		return 0, 0, false
	}
	return bw, int(minRTT), true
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

// HostActiveFECPct returns the host's current live local->remote FEC percentage.
func (p *PacedPacketConn) HostActiveFECPct(addr net.Addr) (int, bool) {
	if !p.fecEnabled || addr == nil {
		return 0, false
	}
	p.peersMu.RLock()
	hp := p.hosts[hostKey(addr)]
	p.peersMu.RUnlock()
	if hp == nil {
		return 0, false
	}
	return int(hp.activeFECPct.Load()), true
}

// HostFECMemorySample returns the host's steady-state bulk local->remote (upPct) and
// observed bulk remote->local (downPct) FEC percentages for client-side persistent memory.
// Idle resets and non-bulk ACK-only protection tiers are excluded to avoid poisoning memory.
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
	if bulkUp := int(hp.bulkActiveFECPct.Load()); bulkUp >= 0 {
		upPct = bulkUp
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
		retransFrac := hp.retransEWMA
		if retransFrac < 0 {
			retransFrac = 0
		} else if retransFrac > 0.60 {
			retransFrac = 0.60
		}
		// Size application admission strictly inside wireBps after accounting for
		// FEC parity, L2/L3/L4/TLS framing overhead, and smoothed KCP retransmits.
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

// RegisterKCPSession attaches a KCP session to its remote IP's shared admission bucket
// so negotiated bandwidth updates and overload self-protection apply live across all pipes.
func (p *PacedPacketConn) RegisterKCPSession(addr net.Addr, sess *kcp.UDPSession) {
	if sess == nil {
		return
	}
	ps := p.getPeer(addr)
	hp := ps.host

	hp.mu.Lock()
	hp.sessions[sess] = struct{}{}
	hp.sessPeer[sess] = ps
	hp.sessTxBps[sess] = 0
	// Never inherit host-level dynamic/ext/tail FEC flags onto a new session before it negotiates ctrlOpInitV2.
	hp.sessCaps[sess] = 0
	if p.autoTune && !hp.bbrStarted {
		hp.bbrStarted = true
		hp.bbrState = bbrStartup
		hp.idleResetStartup = false
		initBps := startupInitMbps * 1_000_000.0 / 8.0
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
	b := hp.kcpBucket
	wireBps := hp.wireBps
	appliedWnd := hp.appliedWnd
	initInt := hp.appliedInterval
	initACKNoDelay := hp.appliedACKNoDelay
	if len(hp.sessions) >= 2 {
		initInt = p.baseInterval
		initACKNoDelay = !p.fixedACKNoDelay && p.autoTune
	}
	hp.sessAppliedInt[sess] = initInt
	hp.sessAppliedACK[sess] = initACKNoDelay
	sessionCount := activePipesForHostLocked(hp, len(hp.sessions))
	fecPct := int(hp.activeFECPct.Load())
	tailPermille := p.tailLossPermilleLocked(hp)
	refRate := hp.startupCapBps
	if hp.resumeWireBps > refRate {
		refRate = hp.resumeWireBps
	}
	ceilingRef := hp.ceilingTargetBps
	refRTTMs := hp.resumeMinRTTMs
	if refRTTMs <= 0 {
		refRTTMs = hp.minSRTTMs
	}
	hp.mu.Unlock()
	if b != nil {
		sess.SetBucket(b)
	}
	if wireBps > 0 {
		nPipes := sessionCount
		if nPipes < 1 {
			nPipes = 1
		}
		qcap := senderQueueCapForWire(wireBps) / nPipes
		if qcap < 4 {
			qcap = 4
		}
		sess.SetSenderQueueCap(qcap)
	}
	if p.autoFEC {
		sess.SetFECIdleReset(p.fecIdleReset)
		sess.SetFECBypassMarker(false)
		sess.SetFECParitySkip(fecPct == 0)
		sess.SetDynamicFECTier(0)
		sess.SetFECTailFlush(false)
		sess.SetFECTailLossPermille(tailPermille)
	}
	if p.autoTune {
		if appliedWnd > 0 && appliedWnd <= maxSafeKCPWindow {
			rcvWnd := appliedWnd
			if p.baseRcvWnd > rcvWnd {
				rcvWnd = p.baseRcvWnd
			}
			if rcvWnd < 8192 {
				rcvWnd = 8192
			}
			if rcvWnd > maxSafeKCPWindow {
				rcvWnd = maxSafeKCPWindow
			}
			sess.SetWindowSize(appliedWnd, rcvWnd)
		} else {
			coldSnd := 256 / sessionCount
			if refRTTMs <= 0 {
				refRTTMs = 100
			}
			wndRefRate := refRate
			if ceilingRef > 0 {
				if cap128 := 128.0 * 1_000_000.0 / 8.0; ceilingRef > cap128 {
					ceilingRef = cap128
				}
				if ceilingRef > wndRefRate {
					wndRefRate = ceilingRef
				}
			}
			if wndRefRate > 0 && p.segPayloadB > 0 {
				initBDP := int((wndRefRate * (float64(refRTTMs) / 1000.0) * 2.0) / p.segPayloadB)
				perPipe := (initBDP + sessionCount - 1) / sessionCount
				if perPipe > coldSnd {
					coldSnd = perPipe
				}
			}
			if coldSnd < 128 {
				coldSnd = 128
			}
			if coldSnd > 2048 {
				coldSnd = 2048
			}
			coldRcv := p.baseRcvWnd
			if coldRcv < 8192 {
				coldRcv = 8192
			}
			if coldRcv > maxSafeKCPWindow {
				coldRcv = maxSafeKCPWindow
			}
			sess.SetWindowSize(coldSnd, coldRcv)
		}
		if !p.fixedInterval && initInt > 0 && initInt != p.baseInterval {
			sess.SetNoDelay(1, initInt, p.baseResend, 1)
		}
		if !p.fixedACKNoDelay {
			sess.SetACKNoDelay(initACKNoDelay)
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
	if hp.explicitMax && hp.probeMaxBps > 0 && newBps > hp.probeMaxBps {
		newBps = hp.probeMaxBps
	}
	if hp.ceilingTargetBps == newBps {
		hp.mu.Unlock()
		return
	}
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
	prevMaxMbps := int(hp.probeMaxBps*8.0/1_000_000.0 + 0.5)
	wasExplicit := hp.explicitMax
	hp.probeMaxBps = newMaxBps
	hp.explicitMax = true
	reduced := false
	if hp.ceilingTargetBps > hp.probeMaxBps {
		hp.ceilingTargetBps = hp.probeMaxBps
		reduced = true
	}
	if hp.effectiveTargetBps > hp.probeMaxBps {
		hp.effectiveTargetBps = hp.probeMaxBps
		reduced = true
	}
	if hp.startupCapBps > hp.probeMaxBps {
		hp.startupCapBps = hp.probeMaxBps
		reduced = true
	}
	if hp.knownWireCapBps > hp.probeMaxBps {
		hp.knownWireCapBps = hp.probeMaxBps
		reduced = true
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
	newDownMaxBps := float64(maxMbps) * 1_000_000.0 / 8.0
	now := time.Now()
	p.peersMu.Lock()
	hp := p.getHostLocked(addr, now)
	p.peersMu.Unlock()
	hp.mu.Lock()
	hp.downMaxBps = newDownMaxBps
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

// hostBurstForLocked tightens the token-bucket burst on clean, non-congested links
// (16-24 KiB, ~0.5ms of wire rate) to mimic kernel qdisc fq pacing and avoid micro-burst
// drops on shallow-queue optimized routes, while preserving full burstFor on lossy links.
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
	cleanCap := wireBps * 0.0015 // ~1.5ms of wire rate
	if cleanCap < 24*1024 {
		cleanCap = 24 * 1024
	}
	if cleanCap > 512*1024 {
		cleanCap = 512 * 1024
	}
	if base > cleanCap {
		return cleanCap
	}
	return base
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
		if fecType == fecTypeTailParity || fecType == fecTypeHARQParity || fecType == fecTypeHARQTailParity || fecType == fecTypeStreamRepair {
			return false, false, 0, false, 0, -1, 0, 0
		}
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
		if fecType == fecTypeData || fecType == fecTypeStreamData {
			off = fecHeaderLen + 2 // kcp-go FEC data packets prefix 2-byte length before KCP payload
		}
	}
	if len(pkt) < off+kcpMinHeader {
		return len(pkt) < ackBypassMaxSz, false, 0, false, 0, -1, 0, 0
	}
	end := len(pkt)
	if off == fecHeaderLen+2 {
		if sz := int(binary.LittleEndian.Uint16(pkt[fecHeaderLen : fecHeaderLen+2])); sz >= 2 && off+sz-2 < end {
			end = off + sz - 2
		}
	}
	if sn, ok := firstKCPPushSN(pkt[off:end]); ok {
		return false, true, sn, false, 0, -1, 0, 0
	}
	// Pure ACK / WASK / WINS packet (single or coalesced): bypass pacing so ACKs stay instant.
	return true, false, 0, false, 0, -1, 0, 0
}

func policerFECCapPctLocked(hp *hostPacer) int {
	capPct := 25
	if hp.randomLossProven && hp.randomLossEst >= 0.08 && hp.randomLossEst < 0.80 {
		randFloor := int(hp.randomLossEst*100.0/(1.0-hp.randomLossEst)) + 10
		if randFloor > 60 {
			randFloor = 60
		}
		if randFloor > capPct {
			capPct = randFloor
		}
	}
	cur := int(hp.activeFECPct.Load())
	if cur < capPct {
		return cur
	}
	return capPct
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
	return p.paceWaitBatch(ps, now, pktLen, 1, pushCount, newCount, retransCount)
}

func (p *PacedPacketConn) paceWaitBatch(ps *peerSession, now time.Time, totalBytes int, pacedPkts, pushCount, newCount, retransCount int) time.Duration {
	nowNs := now.UnixNano()
	ps.lastActiveNs.Store(nowNs)
	if totalBytes > 0 {
		ps.txBytesWin.Add(uint64(totalBytes))
		prevTxNs := ps.lastTxRateNs.Load()
		if prevTxNs == 0 {
			ps.lastTxRateNs.CompareAndSwap(0, nowNs)
		} else if dtNs := nowNs - prevTxNs; dtNs >= 100_000_000 {
			if ps.lastTxRateNs.CompareAndSwap(prevTxNs, nowNs) {
				tb := ps.txBytesWin.Swap(0)
				txBps := int64(float64(tb) * 1e9 / float64(dtNs))
				ps.txBpsAtomic.Store(txBps)
				if txBps >= 256*1024 {
					ps.lastBulkTxNs.Store(nowNs)
				}
			}
		}
	}

	hp := ps.host
	hp.lastActiveNs.Store(nowNs)

	var fecChg fecChange
	var tuneChg autoTuneChange
	var sessBuf [16]*kcp.UDPSession
	var teleBuf [16]kcp.SessionTelemetry
	nSess := 0
	var winClosed bool
	var winNew, winRetrans, winWireBytes uint64
	var winStartFECPct int
	var elapsedWin time.Duration
	var curWireBps, curTxBps, curLossEWMA float64
	var curMinSRTT, avgSRTT, netSRTT, maxRTTVar, varPad int32
	var curAppliedWnd, curAppliedInt int
	var curHasWireCap, curInStartup bool
	blackholeClampMTU := 0
	var sendPathRTTMs int32
	var sendPathRTTSess *kcp.UDPSession
	isPush := pushCount > 0

	hp.mu.Lock()
	wireBytes := totalBytes + pacedPkts*wireOverheadForHost(hp.hostKey)
	var idleGap time.Duration
	if isPush {
		if !hp.lastFlowAt.IsZero() {
			idleGap = now.Sub(hp.lastFlowAt)
		}
		// If continuous traffic has been absent for >= fecIdleReset (default 12s) — including
		// periods with only smux keepalives or sparse pings — immediately restore full configured
		// FEC parity shards BEFORE classifying this burst so the first packets of a new request
		// always enjoy full Reed-Solomon protection.
		fecChg = p.resetIdleFECLocked(hp, now)
		if p.autoTune && hp.bbrStarted && hp.ceilingTargetBps > 0 &&
			(idleGap >= 30*time.Second || (!hp.lastBulkFlowAt.IsZero() && now.Sub(hp.lastBulkFlowAt) >= 30*time.Second)) {
			prevConfirmedCap := float64(0)
			if hp.capConfirmCount > 0 && hp.knownWireCapBps > 0 {
				prevConfirmedCap = hp.knownWireCapBps
			}
			hp.lastBulkFlowAt = time.Time{}
			hp.bulkResumedAt = time.Time{}
			hp.knownWireCapBps = 0
			hp.capConfirmCount = 0
			hp.prevProbeDelivBps = 0
			hp.peakDelivWireBps = 0
			hp.peakDelivAt = time.Time{}
			hp.maxDeliveredBps = 0
			hp.bwFilter.Reset(time.Time{}, 0)
			hp.rttTrend.Reset()
			hp.cruiseOverloadStreak = 0
			initFloor := startupInitMbps * 1_000_000.0 / 8.0
			if hp.ceilingTargetBps > 0 && hp.ceilingTargetBps < initFloor {
				initFloor = hp.ceilingTargetBps
			}
			resumeStart := hp.effectiveTargetBps * 0.85
			if prevConfirmedCap > 0 && resumeStart > prevConfirmedCap {
				resumeStart = prevConfirmedCap
			}
			if hp.burstLearnedBps > 0 && !hp.burstLearnedAt.IsZero() {
				if idleAge := now.Sub(hp.burstLearnedAt).Seconds(); idleAge >= 0 {
					decayed := hp.burstLearnedBps * math.Exp2(-idleAge/300.0)
					if prevConfirmedCap > 0 && decayed > prevConfirmedCap {
						decayed = prevConfirmedCap
					}
					if floorLearned := decayed * 0.85; floorLearned > resumeStart {
						resumeStart = floorLearned
					}
				}
			}
			maxResume := hp.ceilingTargetBps
			if hp.probeMaxBps > maxResume {
				maxResume = hp.probeMaxBps
			}
			if maxResume > 0 && resumeStart > maxResume {
				resumeStart = maxResume
			}
			if resumeStart < initFloor {
				resumeStart = initFloor
			}
			if hp.explicitMax && hp.probeMaxBps > 0 && resumeStart > hp.probeMaxBps {
				resumeStart = hp.probeMaxBps
			}
			hp.bbrState = bbrStartup
			hp.idleResetStartup = true
			if hp.minSRTTMs > 0 && !hp.minSRTTAt.IsZero() && now.Sub(hp.minSRTTAt) >= 30*time.Second {
				hp.minSRTTAt = now.Add(-60 * time.Second)
			}
			hp.probeSubState = probeCruise
			hp.probeGain = 1.0
			hp.startupCapBps = resumeStart
			hp.effectiveTargetBps = resumeStart
			hp.startupBestDeliv = 0
			hp.startupFullRounds = 0
			hp.startupOverrunRounds = 0
			hp.resumeActive = false
			p.updateWireBpsLocked(hp)
			p.syncKCPBucketLocked(hp, false)
		}
	}
	if newCount > 0 {
		hp.winNew += uint64(newCount)
	}
	if retransCount > 0 {
		hp.winRetrans += uint64(retransCount)
	}
	if wireBytes > 0 {
		hp.winWireBytes += uint64(wireBytes)
	}

	needSRTTSeed := isPush && !hp.srttSeeded.Load() && len(hp.sessions) > 0
	if isPush {
		total := hp.winNew + hp.winRetrans
		elapsedWin = now.Sub(hp.winStart)
		winDur := 250 * time.Millisecond
		if p.autoTune && hp.bbrStarted && hp.bbrState == bbrStartup {
			winDur = 120 * time.Millisecond
			if hp.lastSRTTMs > 0 {
				winDur = time.Duration(hp.lastSRTTMs) * time.Millisecond
				if winDur < 80*time.Millisecond {
					winDur = 80 * time.Millisecond
				} else if winDur > 180*time.Millisecond {
					winDur = 180 * time.Millisecond
				}
			}
		}
		bootstrapReady := p.autoTune && !p.fixedInterval && !hp.intBootstrapped && elapsedWin >= 120*time.Millisecond && total >= 32
		if (elapsedWin >= winDur && total >= 16) || bootstrapReady {
			winClosed = true
			if bootstrapReady {
				hp.intBootstrapped = true
			}
			winNew = hp.winNew
			winRetrans = hp.winRetrans
			winWireBytes = hp.winWireBytes
			winStartFECPct = hp.winStartFECPct
			hp.winNew = 0
			hp.winRetrans = 0
			hp.winWireBytes = 0
			hp.winStart = now
			hp.winStartFECPct = int(hp.activeFECPct.Load())
		} else if elapsedWin >= time.Second {
			// Traffic paused or sparse (<16 PUSH/s): never scale FEC down during idle;
			// reset scale-down timer and decay transient loss/overload backoff.
			hp.lossEWMA *= 0.5
			hp.retransEWMA *= 0.5
			hp.overloadStreak = 0
			hp.recoverStreak = 0
			hp.cleanLossStreak = 0
			hp.cleanBulkStreak = 0
			hp.cleanRetransStreak = 0
			hp.plateauStreak = 0
			hp.kneeStreak = 0
			hp.rttBloatStreak = 0
			hp.rttCleanStreak = 0
			hp.congested = false
			hp.drainUntil = time.Time{}
			hp.drainGain = 1.0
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
			hp.cruiseOverloadStreak = 0
			if hp.ceilingTargetBps > 0 {
				if p.autoTune && hp.bbrStarted {
					if hp.explicitMax && hp.probeMaxBps > 0 && hp.effectiveTargetBps > hp.probeMaxBps {
						hp.effectiveTargetBps = hp.probeMaxBps
						p.syncKCPBucketLocked(hp, true)
					}
					p.updateWireBpsLocked(hp)
				} else {
					if p.autoTune && hp.hasCleanBaseline && hp.maxDeliveredBps > hp.ceilingTargetBps {
						learned := hp.maxDeliveredBps * 0.94
						if len(hp.sessions) > 0 {
							learned *= p.frameOverheadFactor(hp.hostKey) * p.fecFactorForHost(hp, int(hp.activeFECPct.Load()))
						}
						if learned < hp.ceilingTargetBps {
							learned = hp.ceilingTargetBps
						}
						if hp.probeMaxBps > 0 && learned > hp.probeMaxBps {
							learned = hp.probeMaxBps
						}
						if hp.knownWireCapBps > 0 && learned > hp.knownWireCapBps {
							learned = hp.knownWireCapBps
						}
						if hp.effectiveTargetBps != learned {
							hp.effectiveTargetBps = learned
							p.syncKCPBucketLocked(hp, false)
						}
					} else if hp.effectiveTargetBps < hp.ceilingTargetBps && (hp.knownWireCapBps == 0 || hp.effectiveTargetBps < hp.knownWireCapBps) {
						nextEff := hp.ceilingTargetBps
						if hp.knownWireCapBps > 0 && nextEff > hp.knownWireCapBps {
							nextEff = hp.knownWireCapBps
						}
						if hp.explicitMax && hp.probeMaxBps > 0 && nextEff > hp.probeMaxBps {
							nextEff = hp.probeMaxBps
						}
						hp.effectiveTargetBps = nextEff
						p.syncKCPBucketLocked(hp, false)
					}
					if hp.explicitMax && hp.probeMaxBps > 0 && hp.effectiveTargetBps > hp.probeMaxBps {
						hp.effectiveTargetBps = hp.probeMaxBps
						p.syncKCPBucketLocked(hp, true)
					}
					p.updateWireBpsLocked(hp)
				}
			}
			hp.winAckedSegs.Store(0)
			hp.winNew = 0
			hp.winRetrans = 0
			hp.winWireBytes = 0
			hp.winStart = now
		}
	}

	var activeMask [16]bool
	if winClosed || needSRTTSeed {
		for s := range hp.sessions {
			sessBuf[nSess] = s
			if t := hp.sessLastActive[s]; !t.IsZero() && now.Sub(t) <= 2*time.Second {
				activeMask[nSess] = true
			}
			nSess++
			if nSess == len(sessBuf) {
				break
			}
		}
	}

	if winClosed || (needSRTTSeed && nSess > 0) {
		hp.mu.Unlock()
		// Sample KCP session telemetry without holding hp.mu (strict lock ordering).
		// Prefer active sessions so idle standby auto-stripe pipes never drag avgSRTT down.
		var sumSRTT, cntSRTT int64
		var activeSRTTs [16]int32
		var activeRTTVars [16]int32
		var cntActiveSRTT int
		var minActiveSRTT, maxActiveSRTT int32
		for i := 0; i < nSess; i++ {
			tm := sessBuf[i].GetTelemetry()
			teleBuf[i] = tm
			if tm.SRTTMs > 0 {
				sumSRTT += int64(tm.SRTTMs)
				cntSRTT++
				if tm.RTTVarMs > maxRTTVar {
					maxRTTVar = tm.RTTVarMs
				}
				if activeMask[i] && cntActiveSRTT < len(activeSRTTs) {
					activeSRTTs[cntActiveSRTT] = tm.SRTTMs
					activeRTTVars[cntActiveSRTT] = tm.RTTVarMs
					if minActiveSRTT == 0 || tm.SRTTMs < minActiveSRTT {
						minActiveSRTT = tm.SRTTMs
					}
					if tm.SRTTMs > maxActiveSRTT {
						maxActiveSRTT = tm.SRTTMs
					}
					cntActiveSRTT++
				}
			}
		}
		if cntActiveSRTT > 0 {
			// Outlier-resistant multi-session SRTT: if one degraded ECMP stripe has
			// SRTT > 1.75*min + 40ms while healthier sibling stripes exist, exclude
			// chronic slow outlier(s) so they do not trigger false queue-bloat across
			// the entire hostPacer.
			excludeOutliers := cntActiveSRTT >= 2 && minActiveSRTT > 0 && maxActiveSRTT > (minActiveSRTT*175)/100+40
			outlierCut := (minActiveSRTT*175)/100 + 40
			var sumGood, cntGood int64
			var maxGoodVar int32
			for i := 0; i < cntActiveSRTT; i++ {
				if excludeOutliers && activeSRTTs[i] > outlierCut {
					continue
				}
				sumGood += int64(activeSRTTs[i])
				cntGood++
				if activeRTTVars[i] > maxGoodVar {
					maxGoodVar = activeRTTVars[i]
				}
			}
			if cntGood > 0 {
				avgSRTT = int32(sumGood / cntGood)
				maxRTTVar = maxGoodVar
			}
		} else if cntSRTT > 0 {
			avgSRTT = int32(sumSRTT / cntSRTT)
		}
		hp.mu.Lock()

		for i := 0; i < nSess; i++ {
			s := sessBuf[i]
			if ps := hp.sessPeer[s]; ps != nil {
				cur := teleBuf[i]
				if cur.SRTTMs > 0 {
					ps.srttMsAtomic.Store(cur.SRTTMs)
				}
				ps.stalledAtomic.Store(cur.DeadLink || (cur.InFlight > 0 && cur.MaxXmit >= 5))
			}
		}

		if avgSRTT > 0 {
			hp.srttSeeded.Store(true)
			if needSRTTSeed && !winClosed && hp.minSRTTMs == 0 {
				hp.minSRTTMs = avgSRTT
				hp.minSRTTMsAtomic.Store(hp.minSRTTMs)
				hp.lastSRTTMs = avgSRTT
				hp.lastRTTVarMs = maxRTTVar
				hp.minSRTTAt = now
			}
		}
	}

	if winClosed {
		total := winNew + winRetrans
		elapsedSec := elapsedWin.Seconds()
		if elapsedSec > 0 {
			curTxBps = float64(total) * p.segPayloadB / elapsedSec
			prevEWMA := hp.txRateEWMAAtomic.Load()
			if prevEWMA <= 0 {
				hp.txRateEWMAAtomic.Store(int64(curTxBps))
			} else {
				hp.txRateEWMAAtomic.Store(int64(0.6*float64(prevEWMA) + 0.4*curTxBps))
			}
		}
		hasSessTelemetry := nSess > 0
		healthySessCount := 0
		for i := 0; i < nSess; i++ {
			s := sessBuf[i]
			if _, still := hp.sessions[s]; !still {
				continue
			}
			cur := teleBuf[i]
			if !cur.DeadLink && !(cur.InFlight > 0 && cur.MaxXmit >= 8) {
				healthySessCount++
			}
		}
		var deltaAckedBytes, deltaAckedSegs, deltaLost, deltaFast, deltaEarly, totalSenderQ uint64
		var maxQueueWaitMs int32
		for i := 0; i < nSess; i++ {
			s := sessBuf[i]
			if _, still := hp.sessions[s]; !still {
				continue
			}
			cur := teleBuf[i]
			deadOrStalled := cur.DeadLink || (cur.InFlight > 0 && cur.MaxXmit >= 8)
			if cur.SenderQueueLen > 0 {
				totalSenderQ += uint64(cur.SenderQueueLen)
			}
			if cur.QueueWaitMs > maxQueueWaitMs {
				maxQueueWaitMs = cur.QueueWaitMs
			}
			var dBytes, dSegs, dSessLost, dSessFast uint64
			if prev, ok := hp.sessTelemetry[s]; ok {
				if cur.AckedBytes >= prev.AckedBytes {
					dBytes = cur.AckedBytes - prev.AckedBytes
					deltaAckedBytes += dBytes
				}
				if cur.AckedSegs >= prev.AckedSegs {
					dSegs = cur.AckedSegs - prev.AckedSegs
					deltaAckedSegs += dSegs
				}
				if cur.LostSegs >= prev.LostSegs {
					dSessLost = cur.LostSegs - prev.LostSegs
					if !(nSess > 1 && healthySessCount > 0 && deadOrStalled && dSegs == 0 && dBytes == 0) {
						deltaLost += dSessLost
					}
				}
				if cur.FastRetransSegs >= prev.FastRetransSegs {
					dSessFast = cur.FastRetransSegs - prev.FastRetransSegs
					deltaFast += dSessFast
				}
				if cur.EarlyRetransSegs >= prev.EarlyRetransSegs {
					deltaEarly += cur.EarlyRetransSegs - prev.EarlyRetransSegs
				}
			} else {
				dBytes = cur.AckedBytes
				dSegs = cur.AckedSegs
				dSessLost = cur.LostSegs
				dSessFast = cur.FastRetransSegs
				deltaAckedBytes += dBytes
				deltaAckedSegs += dSegs
				if !(nSess > 1 && healthySessCount > 0 && deadOrStalled && dSegs == 0 && dBytes == 0) {
					deltaLost += dSessLost
				}
				deltaFast += dSessFast
				deltaEarly += cur.EarlyRetransSegs
			}
			if elapsedSec > 0 {
				sessBps := float64(dBytes) / elapsedSec
				prevBps := hp.sessTxBps[s]
				if sessBps > prevBps {
					hp.sessTxBps[s] = sessBps
				} else {
					hp.sessTxBps[s] = 0.70*prevBps + 0.30*sessBps
				}
			}
			if ps := hp.sessPeer[s]; ps != nil {
				if cur.SRTTMs > 0 {
					ps.srttMsAtomic.Store(cur.SRTTMs)
				}
				ps.delivBpsAtomic.Store(int64(hp.sessTxBps[s]))
				ps.stalledAtomic.Store(cur.DeadLink || (cur.InFlight > 0 && cur.MaxXmit >= 5))
				if tot := dSegs + dSessLost + dSessFast; tot >= 20 {
					sampleMilli := int32(((dSessLost + dSessFast) * 1000) / tot)
					if sampleMilli > 1000 {
						sampleMilli = 1000
					}
					prevMilli := ps.lossMilliAtomic.Load()
					if prevMilli == 0 {
						ps.lossMilliAtomic.Store(sampleMilli)
					} else {
						ps.lossMilliAtomic.Store((prevMilli*7 + sampleMilli*3) / 10)
					}
				}
			}
			if dBytes > 0 || dSegs > 0 || cur.SenderQueueLen > 0 {
				hp.sessLastActive[s] = now
			}
			if dBytes >= 8192 || dSegs >= 8 || cur.SenderQueueLen > 0 {
				hp.sessLastBulkAt[s] = now
			}
			hp.sessTelemetry[s] = cur
		}
		activeSess := 0
		activeHeavy := 0
		for s := range hp.sessions {
			if t := hp.sessLastActive[s]; !t.IsZero() && now.Sub(t) <= 2*time.Second {
				activeSess++
			}
			if t := hp.sessLastBulkAt[s]; !t.IsZero() && now.Sub(t) <= 2*time.Second {
				activeHeavy++
			}
		}
		if activeHeavy > 0 {
			hp.activeSessCount = activeHeavy
		} else if activeSess > 0 {
			hp.activeSessCount = activeSess
		} else if hp.activeSessCount > len(hp.sessions) {
			hp.activeSessCount = len(hp.sessions)
		}

		var localQueueMs int32
		rateRef := hp.wireBps
		if totalSenderQ > 0 && rateRef > 0 {
			pktWireB := p.segPayloadB + float64(kcpMinHeader) + float64(wireOverheadForHost(hp.hostKey))
			if p.fecEnabled {
				pktWireB += 8
			}
			pktWireB *= p.fecFactorForHost(hp, int(hp.activeFECPct.Load()))
			localQueueMs = int32((float64(totalSenderQ) * pktWireB / rateRef) * 1000.0)
		}
		if maxQueueWaitMs > localQueueMs {
			localQueueMs = maxQueueWaitMs
		}
		netSRTT = avgSRTT - localQueueMs
		if avgSRTT > 0 {
			floorSRTT := hp.minSRTTMs
			if floorSRTT > 0 && avgSRTT < floorSRTT {
				floorSRTT = avgSRTT
			}
			if floorSRTT > 0 && netSRTT < floorSRTT {
				netSRTT = floorSRTT
			} else if netSRTT < 1 {
				netSRTT = 1
			}
		}

		prevMinSRTT := hp.minSRTTMs
		smallPktWin := (total > 0 && winWireBytes < total*700) || elapsedWin > time.Second
		sizeSplitActive := hp.sizeSplitFloorMs > 0 && !hp.sizeSplitFloorAt.IsZero() && now.Sub(hp.sizeSplitFloorAt) < 10*time.Minute
		smallPktDipBlocked := sizeSplitActive && smallPktWin && avgSRTT > 0 && avgSRTT < (hp.sizeSplitFloorMs*80)/100
		srttInflated := false
		srttSevere := false
		var rttSlope float64
		var hasTrend bool
		if avgSRTT > 0 {
			if prevMinSRTT > 0 && avgSRTT < prevMinSRTT && !smallPktDipBlocked {
				prevMinSRTT = avgSRTT
			}
			if prevMinSRTT > 0 && netSRTT < prevMinSRTT && !smallPktDipBlocked {
				netSRTT = prevMinSRTT
			}
			if netSRTT > 0 {
				hp.rttTrend.Observe(now, netSRTT)
			}
			rttSlope, hasTrend = hp.rttTrend.SlopeMsPerSec(now)
			varPad = 0
			if maxRTTVar > 0 {
				if hp.lossEWMA >= 0.15 || (hp.peerRawLossValid && hp.peerRawLoss >= 0.10) {
					varPad = maxRTTVar
					maxPad := int32(45)
					if prevMinSRTT > 135 {
						maxPad = prevMinSRTT / 3
						if maxPad > 85 {
							maxPad = 85
						}
					}
					if varPad > maxPad {
						varPad = maxPad
					}
				} else if maxRTTVar > 20 {
					// Real WAN routing jitter on low-loss links can spike rttvar > 20ms
					// without actual queue buildup (steady netem links stay < 5ms).
					varPad = maxRTTVar / 3
					maxPad := int32(30)
					if prevMinSRTT > 150 {
						maxPad = prevMinSRTT / 5
						if maxPad > 50 {
							maxPad = 50
						}
					}
					if varPad > maxPad {
						varPad = maxPad
					}
				}
			}
			srttInflated = prevMinSRTT > 0 && netSRTT > (prevMinSRTT*125)/100+15+varPad
			srttSevere = prevMinSRTT > 0 && netSRTT > (prevMinSRTT*150)/100+35+varPad
			// Detect sustained unloaded base-RTT route shift (e.g. 95ms -> 140ms) and rebase
			// instead of staying deadlocked as srttInflated for 180s.
			if srttInflated && hp.bbrState != bbrDrain {
				if hp.srttElevatedSince.IsZero() {
					hp.srttElevatedSince = now
					hp.srttElevatedMinMs = netSRTT
				} else if netSRTT < hp.srttElevatedMinMs {
					hp.srttElevatedMinMs = netSRTT
				}
				if now.Sub(hp.srttElevatedSince) >= 12*time.Second &&
					hp.srttElevatedMinMs > hp.minSRTTMs &&
					(!hasTrend || rttSlope < 4.0) &&
					(hp.wireBps <= hp.effectiveTargetBps*1.05 || maxRTTVar < 25) {
					hp.minSRTTMs = hp.srttElevatedMinMs
					hp.minSRTTMsAtomic.Store(hp.minSRTTMs)
					hp.minSRTTAt = now
					hp.srttElevatedSince = time.Time{}
					hp.srttElevatedMinMs = 0
					srttInflated = false
					srttSevere = false
				}
			} else {
				hp.srttElevatedSince = time.Time{}
				hp.srttElevatedMinMs = 0
			}
			hp.lastSRTTMs = netSRTT
			hp.lastRTTVarMs = maxRTTVar
			if hp.minSRTTMs > 0 && netSRTT > 0 {
				slack := hp.minSRTTMs / 16
				if slack < 3 {
					slack = 3
				} else if slack > 8 {
					slack = 8
				}
				if netSRTT <= hp.minSRTTMs+slack {
					hp.lastNearMinRTTAt = now
					hp.minSRTTAt = now
				}
			}
			if hp.minSRTTMs == 0 || (avgSRTT < hp.minSRTTMs && !smallPktDipBlocked) ||
				(!srttInflated && !smallPktDipBlocked && now.Sub(hp.minSRTTAt) >= 60*time.Second) ||
				now.Sub(hp.minSRTTAt) >= 180*time.Second {
				if (avgSRTT < hp.minSRTTMs && !smallPktDipBlocked) || hp.minSRTTMs == 0 {
					hp.minSRTTMs = avgSRTT
				} else if !smallPktDipBlocked {
					hp.minSRTTMs = netSRTT
				}
				if sizeSplitActive && !smallPktWin && avgSRTT > 0 && avgSRTT < hp.sizeSplitFloorMs {
					// Large bulk packets genuinely moved to a lower-RTT path: update the floor downward.
					hp.sizeSplitFloorMs = avgSRTT
					hp.sizeSplitFloorAt = now
				}
				hp.minSRTTMsAtomic.Store(hp.minSRTTMs)
				hp.minSRTTAt = now
				hp.lastNearMinRTTAt = now
			}
		}

		wasInDrain := hp.bbrState == bbrDrain
		inDrain := !hp.drainUntil.IsZero() && now.Before(hp.drainUntil)
		drainElapsed := now.Sub(hp.drainStartAt)
		if !hp.drainUntil.IsZero() {
			earlyClean := drainElapsed >= 150*time.Millisecond && hp.minSRTTMs > 0 && netSRTT > 0 && netSRTT <= (hp.minSRTTMs*112)/100+8 && (avgSRTT <= 0 || avgSRTT <= (hp.minSRTTMs*115)/100+10)
			timedOut := !inDrain && (!wasInDrain || !srttInflated || drainElapsed >= 3*time.Second)
			if earlyClean || timedOut {
				hp.drainUntil = time.Time{}
				hp.drainGain = 1.0
				hp.congested = false
				inDrain = false
				p.updateWireBpsLocked(hp)
			}
		}

		retransLoss := float64(winRetrans) / float64(total)
		hp.retransEWMA = 0.7*hp.retransEWMA + 0.3*retransLoss
		overloadSampleLoss := retransLoss

		var deliveredBps float64
		ackedSegs := hp.winAckedSegs.Swap(0)
		if hasSessTelemetry && deltaAckedBytes > 0 && elapsedSec > 0 {
			deliveredBps = float64(deltaAckedBytes) / elapsedSec
			if deltaAckedSegs > ackedSegs {
				ackedSegs = deltaAckedSegs
			}
		} else if ackedSegs > 0 && elapsedSec > 0 {
			deliveredBps = float64(ackedSegs) * p.segPayloadB / elapsedSec
		}
		if deliveredBps > 0 {
			if hp.deliveryEWMA == 0 {
				hp.deliveryEWMA = deliveredBps
			} else {
				hp.deliveryEWMA = 0.65*hp.deliveryEWMA + 0.35*deliveredBps
			}
			// Delivery-backed sanity check for overload self-protection:
			// If ACKed forward progress is healthy despite KCP duplicate retransmits,
			// prevent false overload backoff while keeping full Brutal loss compensation.
			if ackedSegs >= winNew/2 && total > 0 {
				delivRatio := float64(ackedSegs) / float64(total)
				if delivRatio > 1.0 {
					delivRatio = 1.0
				}
				if delivLoss := 1.0 - delivRatio; delivLoss < overloadSampleLoss {
					overloadSampleLoss = 0.6*delivLoss + 0.4*retransLoss
				}
			}
		}

		frameFac := p.frameOverheadFactor(hp.hostKey)
		fecFac := p.fecFactorForHost(hp, int(hp.activeFECPct.Load()))
		winFECFac := fecFac
		if hp.bbrStarted && winStartFECPct >= 0 {
			if wf := p.fecFactorForHost(hp, winStartFECPct); wf < winFECFac {
				// Blend start/end FEC factors when parity steps up mid-window.
				winFECFac = 0.5 * (wf + winFECFac)
			}
		}
		var curSentWireBps, ewmaDelivWireBps, estBottleWireBps float64
		if elapsedSec > 0 {
			curSentWireBps = float64(winWireBytes) / elapsedSec
		}
		if hasSessTelemetry {
			ewmaDelivWireBps = hp.deliveryEWMA * frameFac * winFECFac
			if hp.bbrStarted {
				nonRTOLoss := 0.0
				if !srttInflated && total > 0 {
					nonRTOLoss = float64(deltaFast+deltaEarly) / float64(total)
					if nonRTOLoss > 0.15 {
						nonRTOLoss = 0.15
					}
				}
				estBottleWireBps = deliveredBps * frameFac * winFECFac / (1.0 - nonRTOLoss)
			} else {
				nonRTOLoss := 0.0
				if total > 0 {
					nonRTOLoss = float64(deltaFast+deltaEarly) / float64(total)
					if nonRTOLoss > 0.35 {
						nonRTOLoss = 0.35
					}
				}
				estBottleWireBps = deliveredBps * frameFac * fecFac / (1.0 - nonRTOLoss)
			}
			if curSentWireBps > 0 && estBottleWireBps > curSentWireBps*1.10 {
				estBottleWireBps = curSentWireBps * 1.10
			}
			kcpRetransTotal := deltaLost + deltaFast + deltaEarly
			rtoDominatedPre := hasSessTelemetry && kcpRetransTotal >= 8 && float64(deltaLost)/float64(kcpRetransTotal) >= 0.70
			peerLossFreshPre := hp.peerRawLossValid && !hp.peerRawLastAt.IsZero() && now.Sub(hp.peerRawLastAt) <= 5*time.Second
			rawLosslessPre := retransLoss < 0.01 && hp.lossEWMA < 0.015 && !rtoDominatedPre && (!peerLossFreshPre || hp.peerRawLoss < 0.02)
			fecCoveredPre := hp.extFEC.Load() && int(hp.activeFECPct.Load()) >= 30 && !srttSevere && (!peerLossFreshPre || hp.peerRawLoss < 0.45)
			losslessRatePre := rawLosslessPre || (retransLoss < 0.03 && !rtoDominatedPre && ((!peerLossFreshPre || hp.peerRawLoss < 0.15) || fecCoveredPre))
			if !losslessRatePre && hp.prevNetSRTTMs > 0 && netSRTT > hp.prevNetSRTTMs+5 && elapsedSec > 0 && curSentWireBps > 0 {
				qCap := curSentWireBps * elapsedSec / (elapsedSec + float64(netSRTT-hp.prevNetSRTTMs)/1000.0)
				if qCap > 0 && estBottleWireBps > qCap {
					estBottleWireBps = qCap
				}
			}
		} else {
			ewmaDelivWireBps = hp.deliveryEWMA
			estBottleWireBps = deliveredBps
		}
		if !hp.mtuBlackholeClamped && p.cfgMTU > 1200 {
			if winRetrans >= 12 && total > 0 && winWireBytes >= total*1000 && deltaAckedSegs == 0 && curTxBps > 0 && !hp.lastRxAt.IsZero() && now.Sub(hp.lastRxAt) <= 500*time.Millisecond {
				hp.blackholeStreak++
				if hp.blackholeStreak >= 6 {
					hp.mtuBlackholeClamped = true
					hp.blackholeStreak = 0
					blackholeClampMTU = 1200
				}
			} else if deltaAckedSegs > 0 || winRetrans < 12 || hp.lastRxAt.IsZero() || now.Sub(hp.lastRxAt) > 500*time.Millisecond {
				hp.blackholeStreak = 0
			}
		}
		kcpRetransTotal := deltaLost + deltaFast + deltaEarly
		rtoDominated := hasSessTelemetry && kcpRetransTotal >= 8 && float64(deltaLost)/float64(kcpRetransTotal) >= 0.70
		peerLossFresh := hp.peerRawLossValid && !hp.peerRawLastAt.IsZero() && now.Sub(hp.peerRawLastAt) <= 5*time.Second
		rawLossless := retransLoss < 0.01 && hp.lossEWMA < 0.015 && !rtoDominated && (!peerLossFresh || hp.peerRawLoss < 0.02)
		reverseOnlyRTT := srttInflated && (hp.bbrState != bbrStartup || (hp.idleResetStartup && !srttSevere && hp.minSRTTMs >= 120)) &&
			hp.peerOWDValid && !hp.peerOWDAt.IsZero() && now.Sub(hp.peerOWDAt) <= 5*time.Second &&
			hp.peerFwdQueueMs >= 0 && hp.peerFwdQueueMs < 12 && hp.peerFwdSlope <= 3.0
		isQueueCongested := (srttInflated && !reverseOnlyRTT) || (rtoDominated && hp.deliveryEWMA > 0 && curSentWireBps > ewmaDelivWireBps*1.25)

		sampleLoss := retransLoss
		if hasSessTelemetry && isQueueCongested {
			sampleLoss = float64(deltaFast+deltaEarly) / float64(total)
		}
		if retransLoss < 0.01 && sampleLoss < 0.01 && !rtoDominated {
			if hp.cleanRetransStreak < 16 {
				hp.cleanRetransStreak++
			}
		} else {
			hp.cleanRetransStreak = 0
		}
		losslessRTT := rawLossless && sampleLoss < 0.01
		fecCovered := hp.extFEC.Load() && int(hp.activeFECPct.Load()) >= 30 && !srttSevere && (!peerLossFresh || hp.peerRawLoss < 0.45)
		losslessRate := losslessRTT || (retransLoss < 0.03 && sampleLoss < 0.03 && !rtoDominated && ((!peerLossFresh || hp.peerRawLoss < 0.15) || fecCovered))

		if isQueueCongested {
			hp.rttBloatStreak++
			hp.rttCleanStreak = 0
			if !p.autoTune && !losslessRate {
				hp.congested = true
			}
		} else if !srttInflated && !inDrain && (hp.minSRTTMs == 0 || hp.lastSRTTMs <= (hp.minSRTTMs*115)/100+10) {
			hp.rttBloatStreak = 0
			hp.rttCleanStreak++
			if hp.rttCleanStreak >= 2 {
				hp.congested = false
			}
		} else {
			hp.rttBloatStreak = 0
		}

		admitRef := hp.kcpBucketBps
		if admitRef <= 0 {
			admitRef = hp.effectiveTargetBps
		}
		expectedWinSegs := 0.0
		if admitRef > 0 && p.segPayloadB > 0 {
			expectedWinSegs = (admitRef * elapsedSec) / p.segPayloadB
		}
		// Ignore pure post-EOF tail-drain windows (winNew == 0) on clean high-rate flows, and
		// classify bulk vs app-limited drain windows so partial EOF bursts never trigger
		// false 30% FEC snap-backs or policer-knee rate drops.
		isPureEOFDrain := p.autoTune && hp.hasCleanBaseline && expectedWinSegs >= 128 && winNew == 0
		isBulkWindow := expectedWinSegs < 128 || float64(winNew) >= expectedWinSegs*0.25
		isAppLimited := !isBulkWindow || (hp.wireBps > 0 && curSentWireBps < hp.wireBps*0.75)
		// Origin-limited (upstream-limited): sender is feeding well below wireBps with an empty
		// KCP send queue (totalSenderQ==0) and no RTO collapse, so transient ISP cross-traffic
		// RTT jitter must not slash target or pin knownWireCapBps to a slow upstream's rate.
		originLimited := hasSessTelemetry && isAppLimited && totalSenderQ == 0 && !rtoDominated &&
			hp.wireBps > 0 && curSentWireBps < hp.wireBps*0.55
		if estBottleWireBps > 0 {
			if ackedSegs >= 24 && retransLoss < 0.02 && !srttInflated {
				initBps := startupInitMbps * 1_000_000.0 / 8.0
				stepCap := hp.burstLearnedBps * 2.5
				if minStep := initBps * 2.5; minStep > stepCap {
					stepCap = minStep
				}
				cand := estBottleWireBps
				if cand > stepCap {
					cand = stepCap
				}
				if hp.probeMaxBps > 0 && cand > hp.probeMaxBps {
					cand = hp.probeMaxBps
				}
				if cand > hp.burstLearnedBps || (!hp.burstLearnedAt.IsZero() && now.Sub(hp.burstLearnedAt) > 5*time.Minute) {
					hp.burstLearnedBps = cand
				}
				hp.burstLearnedAt = now
			}
			if !hp.bwFilter.HasSample(now, txBWFilterWindow) && hp.peakDelivWireBps > 0 && (hp.peakDelivAt.IsZero() || now.Sub(hp.peakDelivAt) <= txBWFilterWindow) {
				seedAt := hp.peakDelivAt
				if seedAt.IsZero() {
					seedAt = now
				}
				hp.bwFilter.Reset(seedAt, hp.peakDelivWireBps)
			}
			if !isAppLimited || estBottleWireBps >= hp.bwFilter.Max(now, txBWFilterWindow) {
				hp.bwFilter.Update(now, estBottleWireBps, txBWFilterWindow)
			}
			if m := hp.bwFilter.Max(now, txBWFilterWindow); m > 0 {
				hp.peakDelivWireBps = m
				if estBottleWireBps >= m {
					hp.peakDelivAt = now
				}
			}
		} else if hp.bwFilter.HasSample(now, txBWFilterWindow) {
			hp.peakDelivWireBps = hp.bwFilter.Max(now, txBWFilterWindow)
		}
		if !isPureEOFDrain {
			if (!p.autoTune || !hp.hasCleanBaseline || isBulkWindow || sampleLoss < 0.01) &&
				(!isQueueCongested || sampleLoss > hp.lossEWMA) {
				hp.lossEWMA = 0.7*hp.lossEWMA + 0.3*sampleLoss
			}

			floorBps := overloadFloorMbps * 1_000_000.0 / 8.0
			if hp.ceilingTargetBps > 0 && hp.ceilingTargetBps < floorBps {
				floorBps = hp.ceilingTargetBps
			}

			// Adaptive FEC parity pruning: ONLY allow scaling down when traffic is continuous
			// (window completed within <= 1s, i.e. >=16 PUSH pkt/s) and queue is uncongested.
			continuousFlow := elapsedWin <= time.Second
			allowScaleDown := continuousFlow && (!srttInflated || losslessRTT || reverseOnlyRTT) && !hp.congested && (!isQueueCongested || losslessRTT) && !inDrain
			if continuousFlow {
				hp.lastFlowAt = now
				if isBulkWindow && (curSentWireBps >= floorBps || estBottleWireBps >= floorBps) {
					if !hp.lastBulkFlowAt.IsZero() && now.Sub(hp.lastBulkFlowAt) >= 5*time.Second {
						hp.bulkResumedAt = now
					}
					hp.lastBulkFlowAt = now
				}
				hp.lastFlowNs.Store(nowNs)
			}

			if p.autoTune && deliveredBps > 0 {
				sampleDeliv := deliveredBps
				maxAllowedDeliv := hp.wireBps * 1.05
				if hasSessTelemetry && frameFac*fecFac > 0 {
					maxAllowedDeliv = (hp.wireBps * 1.05) / (frameFac * fecFac)
				}
				if hp.wireBps > 0 && sampleDeliv > maxAllowedDeliv {
					sampleDeliv = maxAllowedDeliv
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

			if hp.peerRawLossValid && hp.peerSteadyInit {
				dExp := hp.peerRawExp - hp.peerSteadyExp
				dLost := hp.peerRawLost - hp.peerSteadyLost
				if dExp >= 1_000_000 {
					// Unsigned wrap indicates peer counter reset; rebase cleanly.
					hp.peerSteadyExp = hp.peerRawExp
					hp.peerSteadyLost = hp.peerRawLost
					hp.peerSteadyHasSample = false
					hp.peerSteadyLoss = 0
					hp.peerSteadySeen = 0
				} else if dExp >= 64 {
					if int32(dLost) < 0 {
						dLost = 0
					} else if dLost > dExp {
						dLost = dExp
					}
					winObsLoss := float64(dLost) / float64(dExp)
					stepChanged := !hp.peerSteadyHasSample
					if !stepChanged {
						pVar := hp.peerSteadyLoss
						if pVar < 0.015 {
							pVar = 0.015
						}
						sigma := math.Sqrt(pVar * (1.0 - pVar) / float64(dExp))
						stepChanged = math.Abs(winObsLoss-hp.peerSteadyLoss) > 3.0*sigma
					}
					if stepChanged {
						hp.peerSteadyLoss = winObsLoss
						hp.peerSteadyHasSample = true
						if dExp >= 512 {
							hp.peerSteadySeen = 512
						} else {
							hp.peerSteadySeen = int(dExp)
						}
					} else {
						hp.peerSteadyLoss = 0.75*hp.peerSteadyLoss + 0.25*winObsLoss
						if uint64(hp.peerSteadySeen)+uint64(dExp) >= 512 {
							hp.peerSteadySeen = 512
						} else {
							hp.peerSteadySeen += int(dExp)
						}
					}
					hp.peerSteadyExp = hp.peerRawExp
					hp.peerSteadyLost = hp.peerRawLost
				}
			}

			policerRolledBack := false
			savedWinNew := hp.winNew
			hp.winNew = winNew
			if rbFEC, rbTune := p.verifyFECProbeLocked(hp, now, sampleLoss, deliveredBps, curTxBps, isBulkWindow, floorBps, hasSessTelemetry); rbFEC.oldPct != rbFEC.newPct || rbTune.reason != "" {
				policerRolledBack = true
				if rbFEC.oldPct != rbFEC.newPct {
					fecChg = rbFEC
				}
				if rbTune.reason != "" {
					tuneChg = rbTune
				}
			} else {
				preWireBps := hp.wireBps
				if chg := p.updateAutoFECLocked(hp, now, sampleLoss, allowScaleDown, srttInflated && !losslessRTT && !reverseOnlyRTT, isBulkWindow); chg.oldPct != chg.newPct {
					fecChg = chg
					if chg.newPct > chg.oldPct && (chg.reason == "loss" || chg.reason == "ext-loss") {
						p.armFECProbeLocked(hp, now, chg.oldPct, preWireBps, sampleLoss, deliveredBps)
					}
				}
			}
			hp.winNew = savedWinNew
			if isBulkWindow && winNew >= 16 && !hp.fecProbeActive {
				hp.bulkActiveFECPct.Store(hp.activeFECPct.Load())
			}

			// Hybrid BBR/Brutal auto-tuning & overload self-protection:
			if hp.ceilingTargetBps > 0 && !policerRolledBack {
				probeMax := hp.probeMaxBps
				if probeMax <= 0 {
					probeMax = hp.ceilingTargetBps
				}
				maxDeliveredWireBps := hp.maxDeliveredBps
				if hasSessTelemetry {
					maxDeliveredWireBps = hp.maxDeliveredBps * frameFac * fecFac
				}
				queueBackedOff := false
				cleanCond := !inDrain && continuousFlow && deliveredBps > 0 && sampleLoss < 0.005 && hp.lossEWMA < 0.006 && (!srttInflated || losslessRate)

				if p.autoTune && hasSessTelemetry && hp.bbrStarted {
					// Record physical loss sample into pacing-gain phase bucket (pacePhaseStats).
					var obsSamples, obsLost uint64
					if hp.peerRawLossValid && hp.peerWinInit {
						dExp := hp.peerRawExp - hp.peerWinExp
						dLost := hp.peerRawLost - hp.peerWinLost
						if dExp >= 16 && dExp < 1_000_000 {
							if int32(dLost) < 0 {
								dLost = 0
							} else if dLost > dExp {
								dLost = dExp
							}
							obsSamples = uint64(dExp)
							obsLost = uint64(dLost)
							hp.peerWinExp = hp.peerRawExp
							hp.peerWinLost = hp.peerRawLost
						}
					}
					if obsSamples == 0 && !hp.peerRawLossValid && !isQueueCongested {
						obsSamples = total
						obsLost = winRetrans
					}
					var curPhase pacePhase = phaseCruise
					switch {
					case wasInDrain || inDrain || hp.probeSubState == probeDown:
						curPhase = phaseDown
					case hp.bbrState == bbrStartup || hp.probeSubState == probeUp || hp.probingUp:
						curPhase = phaseUp
					}
					if obsSamples > 0 {
						hp.fate.Record(curPhase, obsSamples, obsLost, now)
					}
					hp.randomLossEst, hp.randomLossProven = hp.fate.RandomLoss(now)
					if !hp.randomLossProven && hp.bbrState == bbrStartup && hp.peerRawLossValid && !srttInflated && !hp.congested {
						hp.randomLossEst = hp.peerRawLoss
					}
					estBottleSendBps := estBottleWireBps
					if curSentWireBps > 0 && estBottleSendBps > curSentWireBps*1.05 {
						estBottleSendBps = curSentWireBps * 1.05
					}

					warmDur := 1200 * time.Millisecond
					if hp.minSRTTMs > 0 {
						if d := time.Duration(hp.minSRTTMs) * 8 * time.Millisecond; d > warmDur {
							warmDur = d
						}
					}
					if warmDur > 2500*time.Millisecond {
						warmDur = 2500 * time.Millisecond
					}
					coldBulkResume := !hp.bulkResumedAt.IsZero() && now.Sub(hp.bulkResumedAt) < warmDur

					enterDrain := func(reason string, bottle float64, allowPeakFallback bool) {
						queueBackedOff = true
						fromStartup := hp.bbrState == bbrStartup
						wasIdleResetStartup := hp.idleResetStartup
						wasColdBulkResume := !fromStartup && coldBulkResume && reason == "queue-bloat" &&
							!srttSevere && !rtoDominated && hp.effectiveTargetBps > floorBps &&
							hp.peakDelivWireBps < hp.effectiveTargetBps*0.45
						hp.idleResetStartup = false
						hp.drainFromStartup = fromStartup && (reason == "queue-bloat" || reason == "rtt-bloat")
						if hp.drainFromStartup {
							preCap := hp.startupCapBps
							if hp.effectiveTargetBps > preCap {
								preCap = hp.effectiveTargetBps
							}
							hp.drainPreStartupCapBps = preCap
						} else {
							hp.drainPreStartupCapBps = 0
						}
						hp.bbrState = bbrDrain
						hp.probeSubState = probeCruise
						hp.probeAcceptStreak = 0
						hp.startupCapBps = 0
						hp.startupFullRounds = 0
						hp.startupOverrunRounds = 0
						validBottle := bottle >= floorBps
						if !validBottle {
							if allowPeakFallback && hp.peakDelivWireBps >= floorBps {
								bottle = hp.peakDelivWireBps
								validBottle = true
							} else if allowPeakFallback && hp.startupBestDeliv >= floorBps {
								bottle = hp.startupBestDeliv
								validBottle = true
							} else {
								// No delivery sample >= floorBps yet (e.g. idle/handshake jitter spike):
								// never collapse a high-capacity host down to floorBps or pin knownWireCapBps.
								bottle = hp.effectiveTargetBps * 0.85
							}
						}
						if validBottle && (reason == "loss-overload" || reason == "policer-down" || reason == "policer-overrun") {
							hp.bwFilter.Reset(now, bottle)
							hp.peakDelivWireBps = bottle
							hp.peakDelivAt = now
						}
						if validBottle && hp.peakDelivWireBps >= floorBps && bottle < hp.peakDelivWireBps*0.70 {
							bottle = hp.peakDelivWireBps * 0.90
						}
						// During cold startup, never let a single low early delivery sample
						// (loss < 5%) collapse a high-capacity host 20x down to ~10-35 Mbps in one step.
						if fromStartup && hp.effectiveTargetBps > floorBps {
							if sampleLoss < 0.05 {
								startFloorFrac := 0.25
								if sampleLoss < 0.01 && !srttSevere && !rtoDominated && hp.minSRTTMs >= 120 && hp.startupBestDeliv < hp.effectiveTargetBps*0.35 {
									startFloorFrac = 0.50
								}
								if startFloor := hp.effectiveTargetBps * startFloorFrac; bottle < startFloor {
									bottle = startFloor
								}
							}
							if wasIdleResetStartup && !srttSevere && !rtoDominated && hp.startupBestDeliv < hp.effectiveTargetBps*0.35 {
								if startFloor := hp.effectiveTargetBps * 0.45; bottle < startFloor {
									bottle = startFloor
								}
							}
						} else if wasColdBulkResume {
							// Cold bulk resumption after a >=5s bulk-idle gap (where txBWFilterWindow may
							// have expired while staying in bbrProbeBW): guard against a half-ramped first-RTT
							// delivery sample collapsing target and pinning knownWireCapBps for 16s.
							if startFloor := hp.effectiveTargetBps * 0.45; bottle < startFloor {
								bottle = startFloor
							}
						}
						originLimitedBloat := !fromStartup && originLimited && (reason == "queue-bloat" || reason == "rtt-bloat")
						if originLimitedBloat && hp.effectiveTargetBps > floorBps {
							if startFloor := hp.effectiveTargetBps * 0.85; bottle < startFloor {
								bottle = startFloor
							}
						}
						pinCap := validBottle && !wasColdBulkResume && !originLimitedBloat && (reason == "policer-overrun" || !(fromStartup && hp.ceilingTargetBps > 0 && bottle < hp.ceilingTargetBps*0.25))
						if pinCap {
							if hp.knownWireCapBps > 0 && bottle >= hp.knownWireCapBps*0.85 && bottle <= hp.knownWireCapBps*1.15 {
								if hp.capConfirmCount < 4 {
									hp.capConfirmCount++
								}
							} else if hp.capConfirmCount == 0 {
								hp.capConfirmCount = 1
							}
						} else if (fromStartup || wasColdBulkResume) && validBottle {
							hp.capConfirmCount = 0
						}
						newTarget := bottle * 0.98
						if newTarget < floorBps {
							newTarget = floorBps
						}
						if newTarget > probeMax {
							newTarget = probeMax
						}
						oldMbps := hp.effectiveTargetBps * 8.0 / 1_000_000.0
						newMbps := newTarget * 8.0 / 1_000_000.0
						hp.effectiveTargetBps = newTarget
						if pinCap {
							capBase := bottle
							if capBase < floorBps {
								capBase = floorBps
							}
							if capBase > probeMax {
								capBase = probeMax
							}
							hp.knownWireCapBps = capBase
						} else if fromStartup && validBottle {
							hp.knownWireCapBps = 0
						}
						excessMs := netSRTT - hp.minSRTTMs
						if excessMs < 30 {
							excessMs = 30
						}
						var drainDur time.Duration
						gentlePolicerDrain := !srttInflated && (reason == "loss-overload" || reason == "policer-down")
						switch {
						case gentlePolicerDrain:
							hp.drainGain = 0.85
							drainDur = 300 * time.Millisecond
							if hp.minSRTTMs > 0 {
								drainDur = time.Duration(hp.minSRTTMs) * 2 * time.Millisecond
							}
							if drainDur < 250*time.Millisecond {
								drainDur = 250 * time.Millisecond
							}
							if drainDur > 450*time.Millisecond {
								drainDur = 450 * time.Millisecond
							}
						case hp.minSRTTMs > 0 && netSRTT > hp.minSRTTMs*3:
							hp.drainGain = 0.25
							drainDur = time.Duration(excessMs)*2*time.Millisecond + 300*time.Millisecond
							if drainDur < 500*time.Millisecond {
								drainDur = 500 * time.Millisecond
							}
							if drainDur > 2500*time.Millisecond {
								drainDur = 2500 * time.Millisecond
							}
						case hp.minSRTTMs > 0 && netSRTT > hp.minSRTTMs*2:
							hp.drainGain = 0.50
							drainDur = time.Duration(excessMs)*2*time.Millisecond + 200*time.Millisecond
							if drainDur < 400*time.Millisecond {
								drainDur = 400 * time.Millisecond
							}
							if drainDur > 2000*time.Millisecond {
								drainDur = 2000 * time.Millisecond
							}
						default:
							hp.drainGain = 0.75
							drainDur = time.Duration(excessMs)*2*time.Millisecond + 150*time.Millisecond
							if drainDur < 300*time.Millisecond {
								drainDur = 300 * time.Millisecond
							}
							if drainDur > 1500*time.Millisecond {
								drainDur = 1500 * time.Millisecond
							}
						}
						if !gentlePolicerDrain {
							if hp.minSRTTMs > 0 {
								if minDrain := time.Duration(hp.minSRTTMs) * 3 * time.Millisecond; drainDur < minDrain {
									drainDur = minDrain
								}
							}
							if drainDur < 350*time.Millisecond {
								drainDur = 350 * time.Millisecond
							}
							if drainDur > 2500*time.Millisecond {
								drainDur = 2500 * time.Millisecond
							}
						}
						hp.drainStartAt = now
						hp.drainMinSRTTMs = netSRTT
						hp.drainLateMinSRTTMs = 0
						hp.drainStartSRTTMs = netSRTT
						hp.drainUntil = now.Add(drainDur)
						hp.congested = true
						hp.probingUp = false
						hp.plateauStreak = 0
						hp.kneeStreak = 0
						hp.rttBloatStreak = 0
						hp.fecProbeActive = false
						hp.fecProbeWindows = 0
						hp.fecProbeBadWindows = 0
						hp.backoffUntil = hp.drainUntil
						hp.backoffSRTTMs = netSRTT
						cruiseDur := drainDur + time.Duration(hp.capConfirmCount)*4*time.Second
						if fromStartup || wasColdBulkResume {
							cruiseDur = drainDur + 2500*time.Millisecond
							if cruiseDur < 3*time.Second {
								cruiseDur = 3 * time.Second
							}
							if cruiseDur > 5*time.Second {
								cruiseDur = 5 * time.Second
							}
						} else {
							if cruiseDur < 5*time.Second {
								cruiseDur = 5 * time.Second
							}
							if cruiseDur > 16*time.Second {
								cruiseDur = 16 * time.Second
							}
						}
						hp.cruiseUntil = now.Add(cruiseDur)
						hp.nextDownCheckAt = now.Add(10 * time.Second)
						fecHoldDur := drainDur + time.Second
						if fecHoldDur < 2*time.Second {
							fecHoldDur = 2 * time.Second
						}
						hp.fecHoldUntil = now.Add(fecHoldDur)
						if hp.tokens > 0 {
							hp.tokens = 0
						}
						p.updateWireBpsLocked(hp)
						p.syncKCPBucketLocked(hp, true)
						hp.lastLoggedTargetMbps = newMbps
						if reason != "queue-bloat" || newMbps < oldMbps-0.5 {
							tuneChg = autoTuneChange{
								oldMbps: oldMbps, newMbps: newMbps, reason: reason,
								srttMs: hp.lastSRTTMs, delivMbps: deliveredBps * 8.0 / 1_000_000.0, loss: sampleLoss,
							}
						}
					}

					switch hp.bbrState {
					case bbrStartup:
						if hp.resumeActive && hp.resumeMinRTTMs > 0 && netSRTT > 0 {
							// On size-split routes (small-pkt CN2 35ms / large-pkt NTT 184ms),
							// initial small handshake/header packets return much faster than the
							// remembered bulk RTT (e.g. 36ms < 158ms/2). Only treat a halved RTT
							// as a route change once large bulk packets are actually being delivered.
							rttMuchHigher := netSRTT > (hp.resumeMinRTTMs*135)/100+20
							rttMuchLowerBulk := netSRTT < hp.resumeMinRTTMs/2 && !smallPktWin && deliveredBps >= floorBps
							if rttMuchHigher || rttMuchLowerBulk {
								oldMbps := hp.startupCapBps * 8.0 / 1_000_000.0
								hp.resumeActive = false
								hp.resumeWireBps = 0
								hp.resumeMinRTTMs = 0
								retreatCap := startupInitMbps * 2.0 * 1_000_000.0 / 8.0
								if dCap := estBottleWireBps * 1.25; dCap > retreatCap {
									retreatCap = dCap
								}
								if retreatCap > hp.startupCapBps {
									retreatCap = hp.startupCapBps
								}
								if retreatCap > probeMax {
									retreatCap = probeMax
								}
								if retreatCap < floorBps {
									retreatCap = floorBps
								}
								hp.startupCapBps = retreatCap
								hp.effectiveTargetBps = retreatCap
								hp.rttBloatStreak = 0
								hp.minSRTTMs = netSRTT
								hp.minSRTTMsAtomic.Store(hp.minSRTTMs)
								hp.minSRTTAt = now
								hp.srttElevatedSince = time.Time{}
								hp.srttElevatedMinMs = 0
								hp.rttTrend.Reset()
								settleDur := time.Duration(netSRTT) * 5 * time.Millisecond
								if settleDur < 1000*time.Millisecond {
									settleDur = 1000 * time.Millisecond
								} else if settleDur > 2000*time.Millisecond {
									settleDur = 2000 * time.Millisecond
								}
								hp.resumeRetreatSettleUntil = now.Add(settleDur)
								newMbps := retreatCap * 8.0 / 1_000_000.0
								hp.lastLoggedTargetMbps = newMbps
								tuneChg = autoTuneChange{
									oldMbps: oldMbps, newMbps: newMbps, reason: "resume-retreat",
									srttMs: hp.lastSRTTMs, delivMbps: deliveredBps * 8.0 / 1_000_000.0, loss: sampleLoss,
								}
								p.updateWireBpsLocked(hp)
								p.syncKCPBucketLocked(hp, true)
								break
							} else if hp.startupBestDeliv >= floorBps {
								hp.resumeActive = false
							}
						}
						inResumeSettle := !hp.resumeRetreatSettleUntil.IsZero() && now.Before(hp.resumeRetreatSettleUntil)
						if inResumeSettle && !rtoDominated && sampleLoss < 0.05 && netSRTT > hp.minSRTTMs {
							// After resume-retreat on a size-split route (e.g. small-pkt CN2 35ms ->
							// large-pkt NTT 184ms), let SRTT finish converging cleanly instead of
							// mistaking the second half of EWMA convergence for queue-bloat.
							hp.minSRTTMs = netSRTT
							hp.minSRTTMsAtomic.Store(hp.minSRTTMs)
							hp.minSRTTAt = now
							hp.srttElevatedSince = time.Time{}
							hp.srttElevatedMinMs = 0
							hp.rttBloatStreak = 0
							hp.rttTrend.Reset()
							if netSRTT >= 100 {
								hp.sizeSplitFloorMs = netSRTT
								hp.sizeSplitFloorAt = now
							}
							srttInflated = false
							srttSevere = false
						}
						if cleanCond {
							hp.hasCleanBaseline = true
							hp.cleanLossStreak = 0
						}
						resumeBloat := hp.resumeActive && hp.resumeMinRTTMs > 0 &&
							hp.startupCapBps > startupInitMbps*2.0*1_000_000.0/8.0 &&
							netSRTT > (hp.resumeMinRTTMs*125)/100+15
						if hp.idleResetStartup && hp.startupBestDeliv >= hp.effectiveTargetBps*0.35 {
							hp.idleResetStartup = false
						}
						lossyStartup := (hp.peerRawLossValid && hp.peerRawLoss >= 0.10) ||
							(hp.randomLossProven && hp.randomLossEst >= 0.08)
						srttTrigger := netSRTT > (hp.minSRTTMs*112)/100+8+varPad && (estBottleWireBps == 0 || curSentWireBps > estBottleSendBps*1.10)
						if (lossyStartup || hp.idleResetStartup) && hp.rttBloatStreak < 2 {
							srttTrigger = false
						}
						hasDelivForExit := estBottleWireBps >= floorBps || hp.startupBestDeliv >= floorBps || hp.peakDelivWireBps >= floorBps || (curSentWireBps >= hp.wireBps*0.25 && hp.rttBloatStreak >= 2)
						startupSaturated := curSentWireBps >= hp.wireBps*0.45 && (estBottleWireBps >= floorBps || hp.startupBestDeliv >= floorBps)
						bufferedStartupExit := srttSevere && hp.minSRTTMs > 0 &&
							estBottleWireBps >= floorBps && curSentWireBps > estBottleSendBps*1.20
						hystartExit := !inResumeSettle &&
							(!losslessRate || bufferedStartupExit || (srttSevere && estBottleWireBps < floorBps && hp.peakDelivWireBps >= floorBps)) &&
							hasDelivForExit && hp.minSRTTMs > 0 && isBulkWindow && continuousFlow &&
							((startupSaturated && (srttSevere || resumeBloat || srttTrigger)) ||
								(hp.rttBloatStreak >= 2 && (srttSevere || resumeBloat || srttTrigger)))
						fecSettleDur := 400 * time.Millisecond
						if hp.lastSRTTMs > 0 {
							if d := time.Duration(hp.lastSRTTMs)*3*time.Millisecond + 80*time.Millisecond; d > fecSettleDur {
								fecSettleDur = d
							}
							if fecSettleDur > 900*time.Millisecond {
								fecSettleDur = 900 * time.Millisecond
							}
						}
						fecStartupSettling := hp.extFEC.Load() && (hp.fecExtUpStreak > 0 ||
							(!hp.fecExtUpAt.IsZero() && now.Sub(hp.fecExtUpAt) <= fecSettleDur) ||
							(!hp.peerRawLossValid && !hp.hasCleanBaseline && !srttInflated && int(hp.activeFECPct.Load()) < p.maxFECPctForHost(hp)))
						var obsLossFrac float64
						if obsSamples > 0 {
							obsLossFrac = float64(obsLost) / float64(obsSamples)
						}
						overrunThresh := 0.25
						if hp.randomLossProven && hp.randomLossEst+0.15 > overrunThresh {
							overrunThresh = hp.randomLossEst + 0.15
						}
						kcpOverrun := isBulkWindow && (rtoDominated || (sampleLoss >= 0.18 && deltaLost >= 8)) &&
							hp.startupBestDeliv > 0 && (estBottleWireBps <= hp.startupBestDeliv*1.10 || hp.startupCapBps > hp.startupBestDeliv*1.8)
						rawOverrun := isBulkWindow && obsSamples >= 16 && obsLossFrac > overrunThresh &&
							(sampleLoss >= 0.05 || rtoDominated) &&
							hp.startupBestDeliv > 0 && estBottleWireBps <= hp.startupBestDeliv*1.10
						severeStartupOverdrive := !hp.randomLossProven && hp.startupBestDeliv >= floorBps &&
							hp.startupCapBps > hp.startupBestDeliv*2.5 &&
							estBottleWireBps >= floorBps && estBottleWireBps <= hp.startupBestDeliv*1.10 &&
							curSentWireBps > estBottleWireBps*2.2
						if fecStartupSettling && !severeStartupOverdrive {
							hp.startupOverrunRounds = 0
						} else if rawOverrun || kcpOverrun {
							hp.startupOverrunRounds++
						} else {
							hp.startupOverrunRounds = 0
						}
						overrunExit := hp.startupOverrunRounds >= 2
						if fecStartupSettling {
							if estBottleWireBps > hp.startupBestDeliv {
								hp.startupBestDeliv = estBottleWireBps
							}
							hp.startupFullRounds = 0
						} else if estBottleWireBps > hp.startupBestDeliv*1.25 {
							hp.startupBestDeliv = estBottleWireBps
							hp.startupFullRounds = 0
						} else if estBottleWireBps > hp.startupBestDeliv {
							hp.startupBestDeliv = estBottleWireBps
							if isBulkWindow && curSentWireBps >= hp.wireBps*0.72 {
								hp.startupFullRounds++
							}
						} else if isBulkWindow && curSentWireBps >= hp.wireBps*0.72 && hp.startupBestDeliv > 0 {
							hp.startupFullRounds++
						}
						plateauExit := hp.startupFullRounds >= 3

						if plateauExit && !hystartExit && !overrunExit && !srttInflated && sampleLoss < 0.03 && !rtoDominated {
							hp.bbrState = bbrProbeBW
							hp.idleResetStartup = false
							hp.probeSubState = probeCruise
							hp.startupCapBps = 0
							hp.startupFullRounds = 0
							hp.startupOverrunRounds = 0
							hp.probeGain = 1.0
							p.updateWireBpsLocked(hp)
						} else if hystartExit || overrunExit || plateauExit {
							reason := "startup-exit"
							if hystartExit {
								reason = "queue-bloat"
							} else if overrunExit {
								reason = "policer-overrun"
							}
							bottle := estBottleWireBps
							// On policer-overrun with a valid current delivery sample, never inflate
							// bottle back up to a stale 1-RTT ONT burst peak (peakDelivWireBps) just
							// because a hard policer drops packets without bloating RTT.
							if (reason != "policer-overrun" || bottle < floorBps) && (!srttInflated || bottle < floorBps) && hp.peakDelivWireBps > bottle {
								bottle = hp.peakDelivWireBps
							}
							severePolicerOverdrive := overrunExit && !hp.randomLossProven && bottle >= floorBps && curSentWireBps > bottle*2.0
							if overrunExit {
								if severePolicerOverdrive || !(hp.peerRawLossValid && !hp.peerRawLastAt.IsZero() && now.Sub(hp.peerRawLastAt) <= 5*time.Second && hp.peerRawLoss >= 0.20) {
									hp.policerCapActive = true
									hp.fecPolicerCapUntil = now.Add(15 * time.Second)
									capPct := policerFECCapPctLocked(hp)
									hp.fecPolicerCapPct = capPct
									if curPct := int(hp.activeFECPct.Load()); curPct > capPct {
										p.setActiveFECLocked(hp, capPct)
										fecChg = fecChange{oldPct: curPct, newPct: capPct, reason: "policer-cap", loss: sampleLoss}
									}
								}
							}
							transientLossStorm := !severePolicerOverdrive && hp.extFEC.Load() && peerLossFresh && hp.peerRawLoss >= 0.35 && hp.burstLearnedBps > bottle*1.35 && !hp.burstLearnedAt.IsZero() && now.Sub(hp.burstLearnedAt) <= 5*time.Minute
							enterDrain(reason, bottle, reason != "policer-overrun")
							if reason == "policer-overrun" && transientLossStorm {
								hp.knownWireCapBps = 0
								hp.capConfirmCount = 0
							}
						} else if isBulkWindow && hp.startupOverrunRounds == 0 && sampleLoss < 0.12 && !rtoDominated && (curSentWireBps >= hp.wireBps*0.60 || deliveredBps > 0) {
							oldMbps := hp.startupCapBps * 8.0 / 1_000_000.0
							growMult := 2.0
							if sampleLoss >= 0.04 && !hp.randomLossProven {
								// Already seeing >=4% loss during unverified startup: step up gently
								// instead of doubling deep into an asymmetric ISP uplink policer.
								growMult = 1.25
							}
							nextCap := hp.startupCapBps * growMult
							if hp.startupFullRounds > 0 && estBottleWireBps > 0 && hp.startupCapBps > estBottleWireBps*1.5 && curSentWireBps > estBottleSendBps*1.15 {
								// Delivery stopped doubling (lag-free plateau): stop multiplying past bottleneck.
								nextCap = hp.startupCapBps
							} else if growMult >= 2.0 {
								if dCap := estBottleWireBps * 2.0; dCap > nextCap {
									nextCap = dCap
								}
							}
							// Anchor Startup growth to <= 2.6x observed peak wire delivery (with 32 Mbps floor
							// and never shrinking below current startupCapBps) so shaped 20M-100M links never
							// overshoot to 250-512 Mbps while 1G links still double every RTT.
							delivRef := hp.startupBestDeliv
							if estBottleWireBps > delivRef {
								delivRef = estBottleWireBps
							}
							if delivRef > 0 {
								if !losslessRate && hp.minSRTTMs > 0 && netSRTT > hp.minSRTTMs+10 && hp.startupCapBps > delivRef*1.6 {
									// Queue is already forming and pacing is >= 1.6x delivery: hold flat instead of multiplying further.
									nextCap = hp.startupCapBps
								} else {
									mult := 2.2
									if !losslessRate && hp.minSRTTMs > 0 && netSRTT > hp.minSRTTMs+8 {
										mult = 1.75
									}
									capByDeliv := delivRef * mult
									if minFloor := 32.0 * 1_000_000.0 / 8.0; capByDeliv < minFloor {
										capByDeliv = minFloor
									}
									if capByDeliv < hp.startupCapBps {
										capByDeliv = hp.startupCapBps
									}
									if nextCap > capByDeliv {
										nextCap = capByDeliv
									}
								}
							}
							if nextCap > probeMax {
								nextCap = probeMax
							}
							if nextCap < floorBps {
								nextCap = floorBps
							}
							hp.startupCapBps = nextCap
							if nextCap > hp.effectiveTargetBps {
								hp.effectiveTargetBps = nextCap
							}
							newMbps := nextCap * 8.0 / 1_000_000.0
							if newMbps-oldMbps >= 50.0 || (nextCap >= probeMax*0.999 && oldMbps < newMbps-1.0) {
								hp.lastLoggedTargetMbps = newMbps
								tuneChg = autoTuneChange{
									oldMbps: oldMbps, newMbps: newMbps, reason: "startup",
									srttMs: hp.lastSRTTMs, delivMbps: deliveredBps * 8.0 / 1_000_000.0, loss: sampleLoss,
								}
							}
						}

					case bbrDrain:
						drainElapsed := now.Sub(hp.drainStartAt)
						if netSRTT > 0 {
							if hp.drainMinSRTTMs == 0 || netSRTT < hp.drainMinSRTTMs {
								hp.drainMinSRTTMs = netSRTT
							}
							if drainElapsed >= 300*time.Millisecond && (hp.drainLateMinSRTTMs == 0 || netSRTT < hp.drainLateMinSRTTMs) {
								hp.drainLateMinSRTTMs = netSRTT
							}
						}
						rebaseMs := hp.drainLateMinSRTTMs
						if rebaseMs == 0 {
							rebaseMs = hp.drainMinSRTTMs
						}
						rebaseWait := time.Duration(rebaseMs) * 4 * time.Millisecond
						if rebaseWait < 800*time.Millisecond {
							rebaseWait = 800 * time.Millisecond
						} else if rebaseWait > 1500*time.Millisecond {
							rebaseWait = 1500 * time.Millisecond
						}
						// If RTT remains completely flat after >=4 RTTs of heavy draining (0.25x-0.75x)
						// with low loss, this is a base-RTT / packet-size-split route shift (e.g.
						// small-pkt CN2 30ms -> large-pkt NTT 184ms), NOT a congestion queue.
						flatUnloadedShift := srttInflated &&
							rebaseMs > 0 && hp.minSRTTMs > 0 &&
							rebaseMs > (hp.minSRTTMs*125)/100+25 &&
							!rtoDominated && sampleLoss < 0.08 &&
							(!hasTrend || (rttSlope > -6.0 && rttSlope < 15.0)) &&
							(hp.drainStartSRTTMs == 0 || rebaseMs >= (hp.drainStartSRTTMs*85)/100)
						fastDrainRebase := flatUnloadedShift && drainElapsed >= rebaseWait
						if srttInflated && drainElapsed < 3*time.Second && !fastDrainRebase {
							queueBackedOff = true
							switch {
							case hp.minSRTTMs > 0 && netSRTT > (hp.minSRTTMs*5)/2:
								hp.drainGain = 0.25
							case srttSevere || (hp.backoffSRTTMs > 0 && netSRTT > hp.backoffSRTTMs+30):
								hp.drainGain = 0.50
							default:
								hp.drainGain = 0.75
							}
							hp.drainUntil = now.Add(400 * time.Millisecond)
							hp.backoffUntil = hp.drainUntil
							if netSRTT > hp.backoffSRTTMs {
								hp.backoffSRTTMs = netSRTT
							}
							hp.rttBloatStreak = 0
							if hp.tokens > 0 {
								hp.tokens = 0
							}
							p.updateWireBpsLocked(hp)
							p.syncKCPBucketLocked(hp, true)
						} else if (!inDrain || fastDrainRebase) && (!srttInflated || drainElapsed >= 3*time.Second || fastDrainRebase) {
							rebased := false
							if srttInflated && (drainElapsed >= 3*time.Second || fastDrainRebase) &&
								rebaseMs > 0 && hp.minSRTTMs > 0 &&
								rebaseMs > (hp.minSRTTMs*125)/100+25 {
								rebased = true
								oldMbps := hp.effectiveTargetBps * 8.0 / 1_000_000.0
								hp.minSRTTMs = rebaseMs
								hp.minSRTTMsAtomic.Store(hp.minSRTTMs)
								hp.minSRTTAt = now
								hp.sizeSplitFloorMs = rebaseMs
								hp.sizeSplitFloorAt = now
								hp.srttElevatedSince = time.Time{}
								hp.srttElevatedMinMs = 0
								hp.knownWireCapBps = 0
								hp.capConfirmCount = 0
								hp.rttTrend.Reset()
								hp.rttBloatStreak = 0
								newMbps := oldMbps
								if hp.drainFromStartup {
									// False queue-bloat aborted cold Startup on a size-split route:
									// restore Startup ramp instead of trapping the flow in ProbeBW.
									nextCap := hp.effectiveTargetBps * 2.0
									if preHalf := hp.drainPreStartupCapBps * 0.50; preHalf > nextCap {
										nextCap = preHalf
									}
									if hp.drainPreStartupCapBps > 0 && nextCap > hp.drainPreStartupCapBps {
										nextCap = hp.drainPreStartupCapBps
									}
									if nextCap > probeMax {
										nextCap = probeMax
									}
									if nextCap < floorBps {
										nextCap = floorBps
									}
									hp.bbrState = bbrStartup
									hp.startupCapBps = nextCap
									hp.effectiveTargetBps = nextCap
									hp.startupFullRounds = 0
									hp.startupOverrunRounds = 0
									newMbps = nextCap * 8.0 / 1_000_000.0
								} else {
									hp.cruiseUntil = now.Add(500 * time.Millisecond)
								}
								hp.lastLoggedTargetMbps = newMbps
								tuneChg = autoTuneChange{
									oldMbps: oldMbps, newMbps: newMbps, reason: "drain-rtt-rebase",
									srttMs: hp.lastSRTTMs, delivMbps: deliveredBps * 8.0 / 1_000_000.0, loss: sampleLoss,
								}
							}
							hp.drainMinSRTTMs = 0
							hp.drainLateMinSRTTMs = 0
							hp.drainStartSRTTMs = 0
							wasFromStartup := hp.drainFromStartup
							hp.drainFromStartup = false
							hp.drainPreStartupCapBps = 0
							if !(rebased && wasFromStartup) {
								hp.bbrState = bbrProbeBW
							}
							hp.idleResetStartup = false
							hp.probeSubState = probeCruise
							hp.drainUntil = time.Time{}
							hp.drainGain = 1.0
							hp.congested = false
							p.updateWireBpsLocked(hp)
						}

					case bbrProbeBW:
						if cleanCond {
							hp.hasCleanBaseline = true
							hp.cleanLossStreak = 0
						}
						srttFalling := hp.prevNetSRTTMs > 0 && netSRTT > 0 && netSRTT < hp.prevNetSRTTMs-10
						alreadyBelowBottle := curSentWireBps > 0 && estBottleWireBps > 0 && curSentWireBps <= estBottleWireBps*0.95
						canBackoff := !srttFalling && !alreadyBelowBottle
						hasLoadForBackoff := continuousFlow && (estBottleWireBps > 0 || curSentWireBps >= floorBps)
						coldNoAckBurst := (estBottleWireBps < floorBps || (curSentWireBps > 0 && estBottleWireBps < curSentWireBps*0.15)) && sampleLoss < 0.05 && !rtoDominated
						lossyExtLink := hp.extFEC.Load() && peerLossFresh && hp.peerRawLoss >= 0.15
						mildBloatTrigger := hp.rttBloatStreak >= 2 && (estBottleWireBps == 0 || curSentWireBps > estBottleSendBps*1.04)
						if lossyExtLink || coldBulkResume {
							mildBloatTrigger = hp.rttBloatStreak >= 4 && (estBottleWireBps == 0 || curSentWireBps > estBottleSendBps*1.25 || (hasTrend && rttSlope > 8.0))
						}
						if !losslessRate && !originLimited && hp.probeSubState != probeRTT && hp.probeSubState != probeDown &&
							isBulkWindow && hasLoadForBackoff && canBackoff &&
							(!coldNoAckBurst || hp.rttBloatStreak >= 3) &&
							((srttSevere && (estBottleWireBps == 0 || curSentWireBps > estBottleSendBps*1.12)) ||
								mildBloatTrigger) {
							if coldNoAckBurst && estBottleWireBps < floorBps {
								enterDrain("queue-bloat", 0, false)
							} else {
								bottle := estBottleWireBps
								if (!srttInflated || bottle < floorBps) && hp.peakDelivWireBps > bottle {
									bottle = hp.peakDelivWireBps
								}
								enterDrain("queue-bloat", bottle, true)
							}
							break
						}

						switch hp.probeSubState {
						case probeCruise:
							if estBottleWireBps > 0 && isBulkWindow {
								if hp.probeCruiseDelivEWMA == 0 {
									hp.probeCruiseDelivEWMA = estBottleWireBps
								} else {
									hp.probeCruiseDelivEWMA = 0.70*hp.probeCruiseDelivEWMA + 0.30*estBottleWireBps
								}
							}
							// A. probeRTT triggers: fast 1-RTT route-shift rebase (600-1200ms elevated, flat slope)
							//    and micro-queue-gated periodic BBRv3 minRTT refresh (skip when near-minRTT samples arrived).
							fastWait := 4 * time.Duration(hp.minSRTTMs) * time.Millisecond
							if fastWait < 600*time.Millisecond {
								fastWait = 600 * time.Millisecond
							} else if fastWait > 1200*time.Millisecond {
								fastWait = 1200 * time.Millisecond
							}
							if losslessRate {
								fastWait = 4 * time.Second
							}
							flatSevereShift := srttSevere && !rtoDominated && sampleLoss < 0.05 && (!hasTrend || math.Abs(rttSlope) < 4.0)
							fastRTTCheck := isBulkWindow && continuousFlow && !reverseOnlyRTT &&
								srttInflated && (!srttSevere || losslessRate || flatSevereShift) && !hp.srttElevatedSince.IsZero() &&
								now.Sub(hp.srttElevatedSince) >= fastWait &&
								(!hasTrend || math.Abs(rttSlope) < 4.0) &&
								(hp.lastProbeRTTAt.IsZero() || now.Sub(hp.lastProbeRTTAt) >= 12*time.Second)
							periodicRTTCheck := !srttInflated && continuousFlow && hp.minSRTTMs > 0 &&
								(hp.lastNearMinRTTAt.IsZero() || now.Sub(hp.lastNearMinRTTAt) >= 30*time.Second) &&
								!hp.minSRTTAt.IsZero() && now.Sub(hp.minSRTTAt) >= 30*time.Second &&
								(hp.lastProbeRTTAt.IsZero() || now.Sub(hp.lastProbeRTTAt) >= 30*time.Second) &&
								hp.effectiveTargetBps > floorBps*2
							if fastRTTCheck || periodicRTTCheck {
								hp.probeSubState = probeRTT
								hp.probingUp = false
								if fastRTTCheck {
									hp.probeGain = 0.70
									hp.probeRTTReason = 1
								} else {
									hp.probeGain = 0.50
									hp.probeRTTReason = 0
								}
								hp.probeStartAt = now
								hp.probeRTTMinMs = netSRTT
								hp.lastProbeRTTAt = now
								hp.rttBloatStreak = 0
								hp.cruiseOverloadStreak = 0
								break
							}
							// B. Loss-aware Cruise Overload & Delivery-Anchored probeDown (catches flat-RTT
							//    bufferless evening policers even when effectiveTargetBps == probeMax).
							//    Always verify via probeDown; require fresh loss, cooldown, and >16 Mbps floor.
							peerFresh := hp.peerRawLossValid && !hp.peerRawLastAt.IsZero() && now.Sub(hp.peerRawLastAt) <= 3*time.Second
							obsLoss := sampleLoss
							if peerFresh {
								if hp.peerSteadyHasSample {
									obsLoss = hp.peerSteadyLoss
								} else {
									obsLoss = hp.peerRawLoss
								}
							}
							liveLossHigh := obsLoss >= 0.15 && (sampleLoss >= 0.08 || hp.lossEWMA >= 0.08 || (peerFresh && hp.peerRawLoss >= 0.15))
							pushed := hp.wireBps > 0 && curSentWireBps >= hp.wireBps*0.65
							delivGap := estBottleWireBps > 0 && curSentWireBps > estBottleWireBps*1.45
							severeCruiseOverdrive := !hp.randomLossProven && delivGap && curSentWireBps > estBottleWireBps*2.2 &&
								obsLoss >= 0.25 && sampleLoss >= 0.15 && (hp.drainUntil.IsZero() || now.After(hp.drainUntil))
							cruiseReady := now.After(hp.cruiseUntil) || severeCruiseOverdrive
							if cruiseReady && hp.effectiveTargetBps > 16.0*1_000_000.0/8.0 &&
								isBulkWindow && continuousFlow && pushed && delivGap && liveLossHigh && (!srttInflated || severeCruiseOverdrive) && !hp.fecProbeActive {
								hp.cruiseOverloadStreak++
								if hp.cruiseOverloadStreak >= 2 {
									hp.cruiseOverloadStreak = 0
									targetDown := estBottleWireBps * 0.90
									gain := 0.80
									if hp.effectiveTargetBps > 0 {
										gain = targetDown / hp.effectiveTargetBps
									}
									minGain := 0.35
									if severeCruiseOverdrive {
										minGain = 0.20
									}
									if gain < minGain {
										gain = minGain
									}
									if gain > 0.80 {
										gain = 0.80
									}
									hp.probeSubState = probeDown
									hp.probingUp = false
									hp.probeDownGain = gain
									hp.probeGain = gain
									hp.probeDownUrgent = true
									hp.probeDownBaseLoss = obsLoss
									hp.probeDownBaseDeliv = estBottleWireBps
									hp.probeDownDelivSum = 0
									hp.probeDownDelivCnt = 0
									hp.probeStartAt = now
									hp.fate.ResetDown()
									break
								}
							} else {
								hp.cruiseOverloadStreak = 0
							}
							// C. Periodic probeDown / probeUp entry.
							if now.After(hp.cruiseUntil) && isBulkWindow && (!srttInflated || losslessRate) {
								if (hp.randomLossEst >= 0.02 || (peerFresh && hp.peerRawLoss >= 0.02)) && now.After(hp.nextDownCheckAt) {
									hp.probeSubState = probeDown
									hp.probeDownGain = 0.85
									hp.probeGain = 0.85
									hp.probeDownUrgent = false
									hp.probeDownBaseLoss = obsLoss
									hp.probeDownBaseDeliv = estBottleWireBps
									hp.probeDownDelivSum = 0
									hp.probeDownDelivCnt = 0
									hp.probeStartAt = now
								} else if now.After(hp.stripeProbeHoldUntil) && hp.effectiveTargetBps < probeMax && (!hp.explicitMax || hp.effectiveTargetBps < probeMax*0.97) {
									hp.probeSubState = probeUp
									hp.probingUp = true
									hp.probeGain = 1.20
									if hp.knownWireCapBps > 0 {
										if hp.ceilingTargetBps > 0 && hp.effectiveTargetBps < hp.ceilingTargetBps*0.25 {
											hp.probeGain = 1.25
										} else {
											hp.probeGain = 1.12
										}
									}
									if hp.explicitMax && hp.probeMaxBps > 0 && hp.effectiveTargetBps > 0 {
										if maxGain := hp.probeMaxBps / hp.effectiveTargetBps; hp.probeGain > maxGain {
											hp.probeGain = maxGain
										}
									}
									hp.probeStartAt = now
									hp.probeUpDelivSum = 0
									hp.probeUpDelivCnt = 0
									hp.probeUpMaxSentBps = 0
									hp.fate.ResetProbe()
								}
							}

						case probeDown:
							skipDur := 60 * time.Millisecond
							if hp.lastSRTTMs > 0 {
								if srttDur := time.Duration(hp.lastSRTTMs) * time.Millisecond; srttDur > skipDur {
									skipDur = srttDur
								}
							}
							if skipDur > 200*time.Millisecond {
								skipDur = 200 * time.Millisecond
							}
							if estBottleWireBps > 0 && isBulkWindow && now.Sub(hp.probeStartAt) >= skipDur {
								hp.probeDownDelivSum += estBottleWireBps
								hp.probeDownDelivCnt++
							}
							downDur := 250 * time.Millisecond
							if hp.probeDownUrgent {
								downDur = 350 * time.Millisecond
								if hp.lastSRTTMs > 0 {
									if srttDur := time.Duration(hp.lastSRTTMs) * 3 * time.Millisecond; srttDur > downDur {
										downDur = srttDur
									}
								}
								if downDur > 600*time.Millisecond {
									downDur = 600 * time.Millisecond
								}
							} else {
								if hp.lastSRTTMs > 0 {
									if srttDur := time.Duration(hp.lastSRTTMs) * 2 * time.Millisecond; srttDur > downDur {
										downDur = srttDur
									}
								}
								if downDur > 400*time.Millisecond {
									downDur = 400 * time.Millisecond
								}
							}
							if now.Sub(hp.probeStartAt) >= downDur {
								downDeliv := estBottleWireBps
								if hp.probeDownDelivCnt > 0 {
									downDeliv = hp.probeDownDelivSum / float64(hp.probeDownDelivCnt)
								}
								downGain := hp.probeDownGain
								if downGain <= 0 {
									downGain = 0.85
								}
								pDown := 1.0
								hasDownRate := hp.fate.down.samples >= 16 && !hp.fate.down.lastAt.IsZero() && now.Sub(hp.fate.down.lastAt) <= phaseFreshWindow
								if hasDownRate {
									pDown = hp.fate.down.rate()
								}
								policerConfirmed, randomConfirmed := hp.fate.JudgeDown(downGain, downDeliv, hp.probeDownBaseDeliv, hp.probeDownBaseLoss, now)
								urgent := hp.probeDownUrgent
								baseDeliv := hp.probeDownBaseDeliv
								hp.probeSubState = probeCruise
								hp.probeGain = 1.0
								hp.probeDownGain = 0.85
								hp.probeDownUrgent = false
								hp.nextDownCheckAt = now.Add(12 * time.Second)
								if randomConfirmed && !policerConfirmed && hp.knownWireCapBps > 0 && hp.effectiveTargetBps < probeMax*0.85 {
									// ProbeDown proved loss is rate-independent random loss (cutting rate
									// reduced delivery proportionally without reducing loss): clear any
									// false cold-start policer cap so ProbeUp can recover full capacity.
									hp.knownWireCapBps = 0
									hp.policerCapActive = false
									hp.capConfirmCount = 0
									hp.cruiseUntil = now.Add(500 * time.Millisecond)
								}
								if urgent && policerConfirmed {
									bottle := downDeliv
									if baseDeliv > bottle {
										bottle = baseDeliv
									}
									if capCeil := hp.effectiveTargetBps * 0.85; bottle > capCeil {
										bottle = capCeil
									}
									if bottle < floorBps {
										bottle = floorBps
									}
									if !hasDownRate || pDown < 0.12 || (!hp.randomLossProven && hp.effectiveTargetBps > bottle*2.0) {
										hp.policerCapActive = true
										hp.fecPolicerCapUntil = now.Add(15 * time.Second)
										capPct := policerFECCapPctLocked(hp)
										hp.fecPolicerCapPct = capPct
										if curPct := int(hp.activeFECPct.Load()); curPct > capPct {
											p.setActiveFECLocked(hp, capPct)
											fecChg = fecChange{oldPct: curPct, newPct: capPct, reason: "policer-cap", loss: sampleLoss}
										}
									}
									enterDrain("policer-down", bottle, true)
									if minCruise := now.Add(8 * time.Second); hp.cruiseUntil.Before(minCruise) {
										hp.cruiseUntil = minCruise
									}
								} else if urgent {
									hp.cruiseUntil = now.Add(6 * time.Second)
									hp.nextDownCheckAt = now.Add(15 * time.Second)
								}
							}

						case probeRTT:
							if netSRTT > 0 && (hp.probeRTTMinMs == 0 || netSRTT < hp.probeRTTMinMs) {
								hp.probeRTTMinMs = netSRTT
							}
							rttDur := 200 * time.Millisecond
							if hp.probeRTTReason == 1 {
								refMs := netSRTT
								if refMs <= 0 {
									refMs = hp.minSRTTMs
								}
								rttDur = time.Duration(refMs*12/10) * time.Millisecond
								if rttDur < 160*time.Millisecond {
									rttDur = 160 * time.Millisecond
								} else if rttDur > 360*time.Millisecond {
									rttDur = 360 * time.Millisecond
								}
							} else {
								if hp.minSRTTMs > 0 {
									if srttDur := time.Duration(hp.minSRTTMs) * 2 * time.Millisecond; srttDur > rttDur {
										rttDur = srttDur
									}
								}
								if rttDur > 500*time.Millisecond {
									rttDur = 500 * time.Millisecond
								}
							}
							if now.Sub(hp.probeStartAt) >= rttDur {
								hp.probeSubState = probeCruise
								hp.probeGain = 1.0
								hp.rttBloatStreak = 0
								if hp.probeRTTMinMs > 0 && (hp.minSRTTMs == 0 || hp.probeRTTMinMs <= hp.minSRTTMs) {
									hp.minSRTTMs = hp.probeRTTMinMs
									hp.minSRTTMsAtomic.Store(hp.minSRTTMs)
									hp.minSRTTAt = now
									hp.srttElevatedSince = time.Time{}
									hp.srttElevatedMinMs = 0
								} else if hp.probeRTTMinMs > 0 && hp.probeRTTReason == 1 {
									if hp.probeRTTMinMs > (hp.minSRTTMs*112)/100+10 {
										curMbps := hp.effectiveTargetBps * 8.0 / 1_000_000.0
										hp.minSRTTMs = hp.probeRTTMinMs
										hp.minSRTTMsAtomic.Store(hp.minSRTTMs)
										hp.minSRTTAt = now
										hp.sizeSplitFloorMs = hp.probeRTTMinMs
										hp.sizeSplitFloorAt = now
										hp.srttElevatedSince = time.Time{}
										hp.srttElevatedMinMs = 0
										hp.knownWireCapBps = 0
										hp.capConfirmCount = 0
										hp.cruiseUntil = now.Add(500 * time.Millisecond)
										hp.rttTrend.Reset()
										tuneChg = autoTuneChange{
											oldMbps: curMbps, newMbps: curMbps, reason: "route-rtt-rebase",
											srttMs: hp.lastSRTTMs, delivMbps: deliveredBps * 8.0 / 1_000_000.0, loss: sampleLoss,
										}
									} else if losslessRate {
										hp.minSRTTAt = now
										hp.srttElevatedSince = time.Time{}
										hp.srttElevatedMinMs = 0
									} else {
										oldMbps := hp.effectiveTargetBps * 8.0 / 1_000_000.0
										newEff := hp.effectiveTargetBps * 0.94
										if newEff < floorBps {
											newEff = floorBps
										}
										hp.minSRTTAt = now
										hp.srttElevatedSince = time.Time{}
										hp.srttElevatedMinMs = 0
										hp.effectiveTargetBps = newEff
										hp.cruiseUntil = now.Add(4 * time.Second)
										newMbps := newEff * 8.0 / 1_000_000.0
										hp.lastLoggedTargetMbps = newMbps
										tuneChg = autoTuneChange{
											oldMbps: oldMbps, newMbps: newMbps, reason: "standing-queue",
											srttMs: hp.lastSRTTMs, delivMbps: deliveredBps * 8.0 / 1_000_000.0, loss: sampleLoss,
										}
									}
								} else if hp.probeRTTMinMs > 0 {
									hp.minSRTTAt = now
									if hp.probeRTTMinMs > (hp.minSRTTMs*120)/100+15 {
										hp.minSRTTMs = hp.probeRTTMinMs
										hp.minSRTTMsAtomic.Store(hp.minSRTTMs)
										hp.srttElevatedSince = time.Time{}
										hp.srttElevatedMinMs = 0
									}
								}
							}

						case probeUp:
							if curSentWireBps > hp.probeUpMaxSentBps {
								hp.probeUpMaxSentBps = curSentWireBps
							}
							skipDur := 60 * time.Millisecond
							if hp.lastSRTTMs > 0 {
								if srttDur := time.Duration(hp.lastSRTTMs) * time.Millisecond; srttDur > skipDur {
									skipDur = srttDur
								}
							}
							if skipDur > 200*time.Millisecond {
								skipDur = 200 * time.Millisecond
							}
							if estBottleWireBps > 0 && isBulkWindow && now.Sub(hp.probeStartAt) >= skipDur {
								hp.probeUpDelivSum += estBottleWireBps
								hp.probeUpDelivCnt++
							}
							upDur := 350 * time.Millisecond
							if hp.lastSRTTMs > 0 {
								if srttDur := time.Duration(hp.lastSRTTMs) * 3 * time.Millisecond; srttDur > upDur {
									upDur = srttDur
								}
							}
							if upDur > 1000*time.Millisecond {
								upDur = 1000 * time.Millisecond
							}
							rttCongested := srttInflated && !losslessRate && !reverseOnlyRTT
							if rttCongested || now.Sub(hp.probeStartAt) >= upDur {
								avgUp := estBottleWireBps
								if hp.probeUpDelivCnt > 0 {
									avgUp = hp.probeUpDelivSum / float64(hp.probeUpDelivCnt)
								}
								accepted, isPolicer := hp.fate.JudgeProbe(hp.probeGain, avgUp, hp.probeCruiseDelivEWMA, rttCongested, now)
								pushedTarget := hp.probeUpMaxSentBps > 0 && hp.probeUpMaxSentBps >= hp.effectiveTargetBps*0.85
								highPhysLoss := hp.peerRawLossValid && !hp.peerRawLastAt.IsZero() && now.Sub(hp.peerRawLastAt) <= 5*time.Second && hp.peerRawLoss >= 0.15
								// On extreme rate-independent random-loss links (>=30% physical loss) where
								// StreamFEC is already at its 95% parity ceiling (~48.7% recovery limit),
								// residual KCP loss naturally sits at 12-40% even when ProbeUp scales delivery
								// cleanly without increasing physical loss. Do not veto an accepted probe for
								// FEC-ceiling residual loss when JudgeProbe confirmed no policer step.
								fecSaturatedRandom := hp.extFEC.Load() && hp.randomLossProven && hp.randomLossEst >= 0.30 &&
									int(hp.activeFECPct.Load()) >= p.maxFECPctForHost(hp)-5 &&
									!rtoDominated && (!highPhysLoss || hp.peerRawLoss < hp.randomLossEst+0.12)
								sampleLossBad := sampleLoss >= 0.12
								if fecSaturatedRandom {
									sampleLossBad = sampleLoss >= 0.45
								}
								probeLossBad := rtoDominated || sampleLossBad ||
									(!fecSaturatedRandom && retransLoss >= 0.15 && (!hp.randomLossProven || retransLoss > hp.randomLossEst+0.08))
								recentFECDown := hp.extFEC.Load() && !hp.lastFECDownAt.IsZero() && now.Sub(hp.lastFECDownAt) <= 5*time.Second
								if accepted && probeLossBad {
									accepted = false
									if !rttCongested && pushedTarget && !highPhysLoss && !recentFECDown && (rtoDominated || sampleLoss >= 0.20 || retransLoss >= 0.15) {
										isPolicer = true
									}
								}
								appLimitedUp := hp.probeUpMaxSentBps > 0 && hp.probeUpMaxSentBps < hp.effectiveTargetBps*0.85
								noisyHighLossUp := hp.extFEC.Load() && hp.randomLossProven && hp.randomLossEst >= 0.12 && highPhysLoss && hp.peerRawLoss < hp.randomLossEst+0.15
								if isPolicer && (appLimitedUp || recentFECDown || noisyHighLossUp) {
									isPolicer = false
								}
								hp.probingUp = false
								hp.probeSubState = probeCruise
								hp.probeGain = 1.0
								if accepted {
									oldEff := hp.effectiveTargetBps
									oldMbps := oldEff * 8.0 / 1_000_000.0
									if hp.knownWireCapBps > 0 && avgUp > hp.knownWireCapBps*1.04 {
										hp.knownWireCapBps = 0
									}
									nextEff := oldEff
									cruiseGap := 1500 * time.Millisecond
									if avgUp > 0 && oldEff > avgUp*1.4 {
										// Delivery lags far behind offered rate (e.g. app/window-limited or
										// shallow-queue route): stop multiplying target upward.
										hp.probeAcceptStreak = 0
										cruiseGap = 2500 * time.Millisecond
									} else {
										hp.probeAcceptStreak++
										grow := 1.12
										if hp.knownWireCapBps == 0 {
											if hp.probeAcceptStreak >= 3 {
												grow = 1.60
												cruiseGap = 750 * time.Millisecond
											} else if hp.probeAcceptStreak >= 2 {
												grow = 1.35
												cruiseGap = 750 * time.Millisecond
											}
										}
										nextEff = oldEff * grow
										if avgUp > nextEff {
											nextEff = avgUp
										}
										if avgUp > 0 {
											if capByDeliv := avgUp * 1.5; nextEff > capByDeliv {
												nextEff = capByDeliv
											}
										}
										if nextEff < oldEff {
											nextEff = oldEff
										}
										if nextEff > probeMax {
											nextEff = probeMax
										}
									}
									hp.effectiveTargetBps = nextEff
									hp.capConfirmCount = 0
									hp.policerCapActive = false
									hp.cruiseUntil = now.Add(cruiseGap)
									newMbps := nextEff * 8.0 / 1_000_000.0
									if nextEff > oldEff && (newMbps-oldMbps >= 20.0 || nextEff >= probeMax*0.999) {
										hp.lastLoggedTargetMbps = newMbps
										tuneChg = autoTuneChange{
											oldMbps: oldMbps, newMbps: newMbps, reason: "probe-accept",
											srttMs: hp.lastSRTTMs, delivMbps: deliveredBps * 8.0 / 1_000_000.0, loss: sampleLoss,
										}
									}
								} else {
									hp.probeAcceptStreak = 0
									appLimitedProbe := !rttCongested && !isPolicer && hp.probeUpMaxSentBps > 0 && hp.probeUpMaxSentBps < hp.effectiveTargetBps*0.85
									if appLimitedProbe {
										hp.cruiseUntil = now.Add(4 * time.Second)
									} else {
										if hp.capConfirmCount < 4 {
											hp.capConfirmCount++
										}
										holdSecs := 4 * (1 << uint(hp.capConfirmCount-1))
										if hp.ceilingTargetBps > 0 && hp.effectiveTargetBps < hp.ceilingTargetBps*0.25 {
											if holdSecs > 8 {
												holdSecs = 8
											}
										} else if holdSecs > 28 {
											holdSecs = 28
										}
										holdCruise := !rttCongested && !isPolicer && ((sampleLoss < 0.02 && (hp.lossEWMA < 0.02 || (fecCovered && !rtoDominated))) || highPhysLoss || recentFECDown)
										if holdCruise {
											// Non-congested, non-policer probe rejection (clean plateau, high physical random loss,
											// or post-FEC-down transient): hold cruising target without ratcheting down or pinning cap.
											hp.cruiseUntil = now.Add(time.Duration(holdSecs) * time.Second)
										} else {
											capBase := hp.probeCruiseDelivEWMA
											if hp.peakDelivWireBps > capBase {
												capBase = hp.peakDelivWireBps
											}
											if capBase <= 0 {
												capBase = avgUp
											}
											if capBase < floorBps {
												capBase = floorBps
											}
											if capBase > probeMax {
												capBase = probeMax
											}
											if hp.effectiveTargetBps > 0 && capBase > hp.effectiveTargetBps {
												capBase = hp.effectiveTargetBps
											}
											oldMbps := hp.effectiveTargetBps * 8.0 / 1_000_000.0
											hp.knownWireCapBps = capBase
											hp.effectiveTargetBps = capBase * 0.98
											if hp.effectiveTargetBps < floorBps {
												hp.effectiveTargetBps = floorBps
											}
											hp.cruiseUntil = now.Add(time.Duration(holdSecs) * time.Second)
											if isPolicer {
												hp.policerCapActive = true
												hp.fecPolicerCapUntil = now.Add(15 * time.Second)
												hp.fecPolicerCapPct = policerFECCapPctLocked(hp)
											}
											if rttCongested {
												enterDrain("rtt-bloat", capBase, true)
											} else {
												newMbps := hp.effectiveTargetBps * 8.0 / 1_000_000.0
												reason := "plateau"
												if isPolicer {
													reason = "policer-knee"
												}
												hp.lastLoggedTargetMbps = newMbps
												tuneChg = autoTuneChange{
													oldMbps: oldMbps, newMbps: newMbps, reason: reason,
													srttMs: hp.lastSRTTMs, delivMbps: deliveredBps * 8.0 / 1_000_000.0, loss: sampleLoss,
												}
											}
										}
									}
								}
							}
						}
					}

					// Suppress legacy overload loop while BBR state machine owns this host.
					if !queueBackedOff {
						p.updateWireBpsLocked(hp)
					}
					queueBackedOff = true
				} else if p.autoTune {
					settleDur := 350 * time.Millisecond
					if hp.lastSRTTMs > 0 {
						if srttDur := time.Duration(hp.lastSRTTMs) * 2 * time.Millisecond; srttDur > settleDur {
							settleDur = srttDur
						}
					}
					if settleDur > 750*time.Millisecond {
						settleDur = 750 * time.Millisecond
					}

					srttFalling := hp.prevNetSRTTMs > 0 && netSRTT > 0 && netSRTT < hp.prevNetSRTTMs-10
					alreadyBelowBottle := curSentWireBps > 0 && estBottleWireBps > 0 && curSentWireBps <= estBottleWireBps*0.95
					canBackoff := (!inDrain || (hp.backoffSRTTMs > 0 && netSRTT > hp.backoffSRTTMs+50)) && !srttFalling && !alreadyBelowBottle
					overConfiguredCold := hasSessTelemetry && hp.appliedWnd >= 512 && hp.lossEWMA < 0.15 && estBottleWireBps > 0 && curSentWireBps > estBottleWireBps*1.55 && hp.minSRTTMs > 0 && netSRTT > hp.minSRTTMs+60+varPad

					// BBR-style queue-bloat backoff: lock knownWireCapBps near peakDelivWireBps
					// and apply severity-scaled temporary Drain pacing gain without re-slashing during active Drain.
					if !losslessRate && isBulkWindow && canBackoff &&
						((srttSevere && (estBottleWireBps == 0 || curSentWireBps > estBottleWireBps*1.12)) ||
							overConfiguredCold ||
							(hp.rttBloatStreak >= 2 && (estBottleWireBps == 0 || curSentWireBps > estBottleWireBps*1.02))) {
						queueBackedOff = true
						if inDrain && hp.backoffSRTTMs > 0 && netSRTT > hp.backoffSRTTMs+50 {
							hp.drainGain = 0.25
							hp.drainUntil = now.Add(1500 * time.Millisecond)
							hp.backoffUntil = hp.drainUntil
							hp.backoffSRTTMs = netSRTT
							hp.rttBloatStreak = 0
							if hp.tokens > 0 {
								hp.tokens = 0
							}
							p.updateWireBpsLocked(hp)
							p.syncKCPBucketLocked(hp, true)
						} else if srttSevere && !hp.backoffUntil.IsZero() && now.Sub(hp.backoffUntil) < 1500*time.Millisecond {
							if hp.minSRTTMs > 0 && netSRTT > hp.minSRTTMs*3 {
								hp.drainGain = 0.25
							} else {
								hp.drainGain = 0.50
							}
							hp.drainUntil = now.Add(800 * time.Millisecond)
							hp.backoffUntil = hp.drainUntil
							hp.backoffSRTTMs = netSRTT
							hp.rttBloatStreak = 0
							if hp.tokens > 0 {
								hp.tokens = 0
							}
							p.updateWireBpsLocked(hp)
							p.syncKCPBucketLocked(hp, true)
						} else {
							refWire := hp.peakDelivWireBps
							if estBottleWireBps > refWire {
								refWire = estBottleWireBps
							}
							if refWire <= 0 {
								refWire = hp.effectiveTargetBps * 0.85
							}
							if hp.knownWireCapBps > 0 && refWire >= hp.knownWireCapBps*0.85 && refWire <= hp.knownWireCapBps*1.15 {
								if hp.capConfirmCount < 3 {
									hp.capConfirmCount++
								}
							} else {
								hp.capConfirmCount = 1
							}
							newTarget := refWire * 0.98
							if newTarget >= hp.effectiveTargetBps*0.98 {
								newTarget = hp.effectiveTargetBps * 0.96
							}
							if newTarget < floorBps {
								newTarget = floorBps
							}
							oldMbps := hp.effectiveTargetBps * 8.0 / 1_000_000.0
							newMbps := newTarget * 8.0 / 1_000_000.0
							hp.effectiveTargetBps = newTarget
							capBase := refWire * 1.00
							if capBase < floorBps {
								capBase = floorBps
							}
							hp.knownWireCapBps = capBase
							excessMs := netSRTT - hp.minSRTTMs
							if excessMs < 30 {
								excessMs = 30
							}
							var drainDur time.Duration
							switch {
							case hp.minSRTTMs > 0 && netSRTT > hp.minSRTTMs*3:
								hp.drainGain = 0.25
								drainDur = time.Duration(excessMs)*2*time.Millisecond + 300*time.Millisecond
								if drainDur < 500*time.Millisecond {
									drainDur = 500 * time.Millisecond
								}
								if drainDur > 2500*time.Millisecond {
									drainDur = 2500 * time.Millisecond
								}
							case hp.minSRTTMs > 0 && netSRTT > hp.minSRTTMs*2:
								hp.drainGain = 0.50
								drainDur = time.Duration(excessMs)*2*time.Millisecond + 200*time.Millisecond
								if drainDur < 400*time.Millisecond {
									drainDur = 400 * time.Millisecond
								}
								if drainDur > 2000*time.Millisecond {
									drainDur = 2000 * time.Millisecond
								}
							default:
								hp.drainGain = 0.75
								drainDur = time.Duration(excessMs)*2*time.Millisecond + 150*time.Millisecond
								if drainDur < 300*time.Millisecond {
									drainDur = 300 * time.Millisecond
								}
								if drainDur > 1500*time.Millisecond {
									drainDur = 1500 * time.Millisecond
								}
							}
							hp.drainUntil = now.Add(drainDur)
							hp.congested = true
							hp.probingUp = false
							hp.plateauStreak = 0
							hp.kneeStreak = 0
							hp.rttBloatStreak = 0
							hp.fecProbeActive = false
							hp.fecProbeWindows = 0
							hp.fecProbeBadWindows = 0
							hp.backoffUntil = hp.drainUntil
							hp.backoffSRTTMs = netSRTT
							cruiseDur := drainDur + time.Duration(hp.capConfirmCount)*6*time.Second
							if cruiseDur < 6*time.Second {
								cruiseDur = 6 * time.Second
							}
							if cruiseDur > 14*time.Second {
								cruiseDur = 14 * time.Second
							}
							hp.cruiseUntil = now.Add(cruiseDur)
							fecHoldDur := drainDur + time.Second
							if fecHoldDur < 2*time.Second {
								fecHoldDur = 2 * time.Second
							}
							hp.fecHoldUntil = now.Add(fecHoldDur)
							if hp.tokens > 0 {
								hp.tokens = 0
							}
							p.updateWireBpsLocked(hp)
							p.syncKCPBucketLocked(hp, true)
							hp.lastLoggedTargetMbps = newMbps
							if newMbps < oldMbps-0.5 {
								tuneChg = autoTuneChange{
									oldMbps: oldMbps, newMbps: newMbps, reason: "queue-bloat",
									srttMs: hp.lastSRTTMs, delivMbps: deliveredBps * 8.0 / 1_000_000.0, loss: sampleLoss,
								}
							}
						}
					}

					lossyProbeCond := !inDrain && hasSessTelemetry && hp.minSRTTMs > 0 && (!srttInflated || losslessRate) && !hp.congested && !hp.policerCapActive &&
						sampleLoss < 0.25 && hp.lossEWMA < 0.25 && continuousFlow && deliveredBps > 0 && now.After(hp.cruiseUntil)

					if !queueBackedOff && (cleanCond || lossyProbeCond) {
						// Case 1: Clean optimized route (or uncongested lossy route) — probe upward or lock onto plateau.
						if cleanCond {
							hp.hasCleanBaseline = true
							hp.cleanLossStreak = 0
						}
						hp.kneeStreak = 0
						if now.After(hp.cruiseUntil) {
							effDeliv := deliveredBps
							if hp.deliveryEWMA > effDeliv {
								effDeliv = hp.deliveryEWMA
							}
							capSettled := false
							if hp.knownWireCapBps > 0 && hp.probingUp && !hp.lastProbeAt.IsZero() && now.Sub(hp.lastProbeAt) >= settleDur {
								if estBottleWireBps > hp.knownWireCapBps*1.03 && (hp.minSRTTMs == 0 || netSRTT <= (hp.minSRTTMs*112)/100+10) {
									hp.knownWireCapBps = 0
									hp.capConfirmCount = 0
								} else if (hp.effectiveTargetBps > hp.knownWireCapBps*1.02 && hp.minSRTTMs > 0 && netSRTT > (hp.minSRTTMs*112)/100+12) ||
									(hp.effectiveTargetBps > hp.knownWireCapBps*1.15 && estBottleWireBps > 0 && estBottleWireBps <= hp.knownWireCapBps*1.03) {
									snapped := hp.knownWireCapBps * 0.96
									if snapped < floorBps {
										snapped = floorBps
									}
									hp.effectiveTargetBps = snapped
									hp.probingUp = false
									if hp.capConfirmCount < 3 {
										hp.capConfirmCount++
									}
									hp.cruiseUntil = now.Add(10 * time.Second)
									p.updateWireBpsLocked(hp)
									capSettled = true
								}
							} else if hp.knownWireCapBps == 0 && hp.probingUp && !hp.lastProbeAt.IsZero() && now.Sub(hp.lastProbeAt) >= settleDur {
								if hp.minSRTTMs > 0 && netSRTT > (hp.minSRTTMs*112)/100+12 && (hp.prevProbeDelivBps <= 0 || effDeliv <= hp.prevProbeDelivBps*1.04) {
									snapped := hp.prevSafeTargetBps
									if estBottleWireBps > 0 {
										if botCap := estBottleWireBps * 0.96; snapped <= 0 || botCap < snapped {
											snapped = botCap
										}
									}
									if snapped < floorBps {
										snapped = floorBps
									}
									hp.effectiveTargetBps = snapped
									capBase := hp.effectiveTargetBps
									if estBottleWireBps > capBase {
										capBase = estBottleWireBps
									}
									hp.knownWireCapBps = capBase * 1.02
									hp.capConfirmCount = 1
									hp.probingUp = false
									hp.cruiseUntil = now.Add(8 * time.Second)
									p.updateWireBpsLocked(hp)
									capSettled = true
								}
							}
							probeSpacing := settleDur / 2
							if hp.knownWireCapBps > 0 {
								if s2 := settleDur * 2; s2 > probeSpacing {
									probeSpacing = s2
								}
								if probeSpacing < time.Second {
									probeSpacing = time.Second
								}
							} else if hp.probingUp && hp.prevProbeDelivBps > 0 && (effDeliv <= hp.prevProbeDelivBps*1.04 || (hp.minSRTTMs > 0 && netSRTT > (hp.minSRTTMs*108)/100+8)) {
								probeSpacing = settleDur
							}
							if !capSettled && cleanCond && isBulkWindow && hp.probingUp && !hp.lastProbeAt.IsZero() && now.Sub(hp.lastProbeAt) >= settleDur &&
								maxDeliveredWireBps > 0 && hp.effectiveTargetBps > maxDeliveredWireBps*1.20 {
								hp.plateauStreak++
								if hp.plateauStreak >= 3 {
									locked := maxDeliveredWireBps * 1.05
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
									hp.knownWireCapBps = maxDeliveredWireBps * 1.02
									hp.lastLoggedTargetMbps = newMbps
									tuneChg = autoTuneChange{
										oldMbps: oldMbps, newMbps: newMbps, reason: "plateau",
										srttMs: hp.lastSRTTMs, delivMbps: deliveredBps * 8.0 / 1_000_000.0, loss: sampleLoss,
									}
								}
							} else if !capSettled && effDeliv >= admitRef*0.78 && hp.effectiveTargetBps < probeMax &&
								(hp.lastProbeAt.IsZero() || now.Sub(hp.lastProbeAt) >= probeSpacing) {
								hp.plateauStreak = 0
								hp.prevSafeTargetBps = hp.effectiveTargetBps
								gain := 1.08
								if hp.knownWireCapBps > 0 {
									gain = 1.08
								} else if !cleanCond {
									gain = 1.15
								} else if maxDeliveredWireBps == 0 || hp.effectiveTargetBps <= maxDeliveredWireBps*1.12 {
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
									hp.prevProbeDelivBps = effDeliv
									if hp.knownWireCapBps > 0 && estBottleWireBps > hp.knownWireCapBps*1.04 {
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
					} else if !queueBackedOff && !inDrain && now.After(hp.cruiseUntil) && isBulkWindow && hp.hasCleanBaseline && (hp.probingUp || (hp.effectiveTargetBps > hp.ceilingTargetBps && (hp.lastCleanLossAt.IsZero() || now.Sub(hp.lastCleanLossAt) >= max(settleDur*2, 1200*time.Millisecond)))) && (sampleLoss >= 0.02 || (srttInflated && !losslessRate)) {
						// Case 2: Policer or bottleneck knee detected across 2 consecutive bulk windows — back off monotonically.
						hp.kneeStreak++
						if hp.kneeStreak >= 2 {
							hp.kneeStreak = 0
							isRTTOnly := srttInflated && sampleLoss < 0.02
							kneeBps := hp.effectiveTargetBps * 0.90
							if !isRTTOnly {
								kneeBps = hp.effectiveTargetBps * 0.88
								if maxDeliveredWireBps > 0 {
									if delivCap := maxDeliveredWireBps * 0.92; delivCap < kneeBps {
										kneeBps = delivCap
									}
								} else if hp.prevSafeTargetBps > 0 {
									if safeCap := hp.prevSafeTargetBps * 0.92; safeCap < kneeBps {
										kneeBps = safeCap
									}
								}
							}
							if stepFloor := hp.effectiveTargetBps * 0.78; kneeBps < stepFloor {
								kneeBps = stepFloor
							}
							if hp.peakDelivWireBps > 0 {
								if peakFloor := hp.peakDelivWireBps * 0.88; peakFloor < hp.effectiveTargetBps && kneeBps < peakFloor {
									kneeBps = peakFloor
								}
							}
							kneeFloor := floorBps
							if !srttInflated && !(deliveredBps > 0 && deliveredBps < hp.ceilingTargetBps*0.85) &&
								hp.effectiveTargetBps >= hp.ceilingTargetBps && hp.ceilingTargetBps > kneeFloor {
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
							if maxDeliveredWireBps > hp.effectiveTargetBps {
								if hasSessTelemetry && frameFac*fecFac > 0 {
									hp.maxDeliveredBps = hp.effectiveTargetBps / (frameFac * fecFac)
								} else {
									hp.maxDeliveredBps = hp.effectiveTargetBps
								}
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
								if hp.capConfirmCount < 3 {
									hp.capConfirmCount++
								}
								cruiseDur := time.Duration(hp.capConfirmCount) * 4 * time.Second
								if cruiseDur > 12*time.Second {
									cruiseDur = 12 * time.Second
								}
								hp.cruiseUntil = now.Add(cruiseDur)
								hp.fecHoldUntil = now.Add(1500 * time.Millisecond)
								capBase := kneeBps
								if maxDeliveredWireBps > capBase {
									capBase = maxDeliveredWireBps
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
					} else if !queueBackedOff && hp.hasCleanBaseline && isBulkWindow && !hp.probingUp && sampleLoss >= 0.05 {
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
								if !hp.policerCapActive && hp.capConfirmCount == 0 {
									hp.knownWireCapBps = 0
								}
							}
						}
					} else if !queueBackedOff && hp.hasCleanBaseline && isBulkWindow && !hp.probingUp && sampleLoss >= 0.02 {
						hp.kneeStreak = 0
						if (hp.fecHoldUntil.IsZero() || !now.Before(hp.fecHoldUntil)) &&
							(hp.lastCleanLossAt.IsZero() || now.Sub(hp.lastCleanLossAt) >= 250*time.Millisecond) {
							hp.lastCleanLossAt = now
							hp.cleanLossStreak++
							if hp.cleanLossStreak >= 3 {
								hp.hasCleanBaseline = false
								if !hp.policerCapActive && hp.capConfirmCount == 0 {
									hp.knownWireCapBps = 0
								}
							}
						}
					} else {
						hp.kneeStreak = 0
					}
				}

				if !queueBackedOff && (!p.autoTune || !hp.hasCleanBaseline) && !hp.fecProbeActive {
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
							if nextEff := nextCap; nextEff < hp.effectiveTargetBps {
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
					if overloadSampleLoss > overloadLoss && hp.deliveryEWMA > 0 && hp.wireBps > ewmaDelivWireBps*1.40 {
						hp.overloadStreak++
						hp.recoverStreak = 0
						if hp.overloadStreak >= 3 {
							oldMbps := hp.effectiveTargetBps * 8.0 / 1_000_000.0
							newEff := hp.effectiveTargetBps * 0.85
							adjFloor := floorBps
							if delivFloor := ewmaDelivWireBps * 0.85; delivFloor > adjFloor {
								adjFloor = delivFloor
							}
							if newEff < adjFloor {
								newEff = adjFloor
							}
							if newEff < hp.effectiveTargetBps {
								hp.effectiveTargetBps = newEff
							}
							// If sustained >55% loss persists even as target nears delivered rate,
							// shed excess FEC and cap wireBps below inferred port capacity.
							if hp.effectiveTargetBps <= ewmaDelivWireBps*1.25 {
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
								if hasSessTelemetry {
									estCap *= frameFac
								}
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
								if targetCap := estCap; targetCap < hp.effectiveTargetBps {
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
					} else if !hp.policerCapActive && hp.knownWireCapBps == 0 && !inDrain && now.After(hp.cruiseUntil) && sampleLoss < 0.32 && hp.effectiveTargetBps < hp.ceilingTargetBps {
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

		if netSRTT > 0 {
			hp.prevNetSRTTMs = netSRTT
		}
		if p.autoTune {
			curWireBps = hp.wireBps
			curLossEWMA = hp.lossEWMA
			curMinSRTT = hp.minSRTTMs
			curAppliedWnd = hp.appliedWnd
			curAppliedInt = hp.appliedInterval
			curInStartup = hp.bbrStarted && hp.bbrState == bbrStartup
			curHasWireCap = !curInStartup && (hp.knownWireCapBps > 0 || hp.congested)
			if curInStartup && hp.startupCapBps > curWireBps {
				curWireBps = hp.startupCapBps
			}
			if curHasWireCap {
				capRef := hp.knownWireCapBps
				if hp.effectiveTargetBps > capRef {
					capRef = hp.effectiveTargetBps
				}
				if capRef > 0 {
					curWireBps = capRef
				}
			}
			// Periodically advertise our observed large-packet bulk minSRTT to the receiver
			// via a 6-byte OOB frame so size-split routes (small-pkt CN2 / large-pkt NTT)
			// persist the true downlink bulk RTT in fec-memory.json instead of client small-pkt RTT.
			if p.fecEnabled && nSess > 0 && !smallPktWin && isBulkWindow && hp.minSRTTMs > 0 &&
				(tuneChg.reason == "drain-rtt-rebase" || tuneChg.reason == "route-rtt-rebase" ||
					hp.lastPathRTTOOBAt.IsZero() || now.Sub(hp.lastPathRTTOOBAt) >= 2*time.Second) {
				hp.lastPathRTTOOBAt = now
				sendPathRTTMs = hp.minSRTTMs
				sendPathRTTSess = sessBuf[0]
			}
		}
	}

	// 3. Shared per-host token-bucket pacing calculation with adaptive micro-batch quantum.
	if hp.wireBps <= 0 {
		hk := hp.hostKey
		hp.mu.Unlock()
		p.logFECTransition(hk, fecChg.oldPct, fecChg.newPct, fecChg.reason, fecChg.loss)
		p.logAutoTune(hk, tuneChg)
		if winClosed && p.autoTune && nSess > 0 && avgSRTT > 0 {
			tuneSRTT := netSRTT
			if tuneSRTT <= 0 {
				tuneSRTT = avgSRTT
			}
			p.applyKCPWindowAndInterval(hp, sessBuf[:nSess], tuneSRTT, maxRTTVar, curWireBps, curTxBps, curLossEWMA, curMinSRTT, curAppliedWnd, curAppliedInt, curHasWireCap, curInStartup)
		}
		return 0
	}
	dt := now.Sub(hp.lastRefill).Seconds()
	maxBurst := p.hostBurstForLocked(hp, hp.wireBps)
	if dt > 0 {
		hp.tokens += dt * hp.wireBps
		if hp.tokens > maxBurst {
			hp.tokens = maxBurst
		}
		hp.lastRefill = now
	}

	need := float64(wireBytes)
	hp.tokens -= need
	var waitDur time.Duration
	if hp.tokens < 0 {
		// Adaptive micro-batch quantum: ~1.5ms of wire rate (min 8 segments, capped at
		// min(maxBurst/2, qCap)) so high-rate uncongested links amortize SYS_SENDMMSG
		// syscalls up to 96 KiB (~64 frames) without adding jitter when congested.
		quantum := hp.wireBps * 0.0015
		if minQ := p.segPayloadB * 8; quantum < minQ {
			quantum = minQ
		}
		qCap := 24.0 * 1024.0
		if !hp.congested {
			qCap = 96.0 * 1024.0
		}
		if quantum > qCap {
			quantum = qCap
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
	hp.congestedAtomic.Store(hp.congested)
	hk := hp.hostKey
	hp.mu.Unlock()
	p.logFECTransition(hk, fecChg.oldPct, fecChg.newPct, fecChg.reason, fecChg.loss)
	p.logAutoTune(hk, tuneChg)
	if blackholeClampMTU > 0 && nSess > 0 {
		for i := 0; i < nSess; i++ {
			sessBuf[i].SetMtu(blackholeClampMTU)
		}
		if fnPtr := p.logf.Load(); fnPtr != nil && *fnPtr != nil {
			(*fnPtr)("[mtu-blackhole] host=%s clamped KCP MTU to %d", hk, blackholeClampMTU)
		}
	}
	if sendPathRTTMs > 0 && sendPathRTTMs <= 10000 && sendPathRTTSess != nil {
		pkt := encodePathRTTOOB(uint16(sendPathRTTMs))
		_ = sendPathRTTSess.SendOOB(pkt[:])
	}
	if winClosed && p.autoTune && nSess > 0 && avgSRTT > 0 {
		tuneSRTT := netSRTT
		if tuneSRTT <= 0 {
			tuneSRTT = avgSRTT
		}
		p.applyKCPWindowAndInterval(hp, sessBuf[:nSess], tuneSRTT, maxRTTVar, curWireBps, curTxBps, curLossEWMA, curMinSRTT, curAppliedWnd, curAppliedInt, curHasWireCap, curInStartup)
	}
	return waitDur
}

func (p *PacedPacketConn) applyKCPWindowAndInterval(hp *hostPacer, sessions []*kcp.UDPSession, avgSRTT, maxRTTVar int32, curWireBps, txBps, curLossEWMA float64, curMinSRTT int32, curAppliedWnd, curAppliedInt int, hasWireCap bool, inStartup bool) {
	refSRTT := avgSRTT
	if curLossEWMA >= 0.04 {
		if curMinSRTT > 0 && refSRTT > curMinSRTT*2 {
			refSRTT = curMinSRTT * 2
		}
	} else {
		maxLosslessRef := int32(500)
		if curMinSRTT > 0 && curMinSRTT*2 > maxLosslessRef {
			maxLosslessRef = curMinSRTT * 2
		}
		if refSRTT > maxLosslessRef {
			refSRTT = maxLosslessRef
		}
	}
	refMs := refSRTT
	if refMs < 30 {
		refMs = 30
	}
	bdpMult := 2.4
	if inStartup {
		bdpMult = 2.2
	}
	bdpSegs := 0
	if curWireBps > 0 && p.segPayloadB > 0 {
		bdpSegs = int((curWireBps * (float64(refMs) / 1000.0) * bdpMult) / p.segPayloadB)
	}
	hp.mu.Lock()
	nPipes := activePipesForHostLocked(hp, len(sessions))
	hp.mu.Unlock()
	perPipeBDP := (bdpSegs + nPipes - 1) / nPipes
	var wantSnd int
	if inStartup {
		floor := 128 / nPipes
		if floor < 64 {
			floor = 64
		}
		wantSnd = perPipeBDP
		if wantSnd < floor {
			wantSnd = floor
		}
	} else if hasWireCap {
		floor := 192 / nPipes
		if floor < 64 {
			floor = 64
		}
		wantSnd = perPipeBDP
		if wantSnd < floor {
			wantSnd = floor
		}
	} else {
		floor := 1024 / nPipes
		if floor < 512 {
			floor = 512
		}
		wantSnd = p.baseSndWnd
		if perPipeBDP > wantSnd {
			wantSnd = perPipeBDP
		}
		if wantSnd < floor {
			wantSnd = floor
		}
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
	if wantRcv < 8192 {
		wantRcv = 8192
	}
	if wantRcv > maxSafeKCPWindow {
		wantRcv = maxSafeKCPWindow
	}

	bulkInt := int(avgSRTT) / 6
	if bulkInt < 15 {
		bulkInt = 15
	}
	if bulkInt > 25 {
		bulkInt = 25
	}
	enterBulk := txBps >= 4*1024*1024 && avgSRTT >= 50 && curLossEWMA < 0.035
	stayBulkCond := avgSRTT >= 40 && curLossEWMA < 0.05

	diffWnd := wantSnd - curAppliedWnd
	if diffWnd < 0 {
		diffWnd = -diffWnd
	}
	wndThresh := curAppliedWnd / 4
	minThresh := 128
	if inStartup {
		minThresh = 64
	}
	if wndThresh < minThresh {
		wndThresh = minThresh
	}
	if wndThresh > 1024 {
		wndThresh = 1024
	}
	needWnd := curAppliedWnd == 0 || diffWnd >= wndThresh

	now := time.Now()
	hp.mu.Lock()
	hp.lastTxBps = txBps
	hp.lastTxAt = now
	if txBps >= 256*1024 {
		if hp.bulkRateStreak < 4 {
			hp.bulkRateStreak++
		}
	} else {
		hp.bulkRateStreak = 0
	}
	curAppliedInt = hp.appliedInterval
	stayBulk := curAppliedInt > 10 && stayBulkCond
	wantInt := curAppliedInt
	if !p.fixedInterval {
		switch {
		case enterBulk:
			hp.lowTxStreak = 0
			wantInt = bulkInt
		case stayBulk:
			if txBps < 256*1024 {
				hp.lowTxStreak = 2
			} else if txBps < 1024*1024 {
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
	if needWnd {
		hp.appliedWnd = wantSnd
		hp.appliedRcvWnd = wantRcv
	}
	if needInt {
		hp.appliedInterval = wantInt
	}
	needACK := false
	wantACKNoDelay := hp.appliedACKNoDelay
	if !p.fixedACKNoDelay && p.autoTune {
		recentRxBps := 0.0
		if !hp.lastRxAt.IsZero() && now.Sub(hp.lastRxAt) <= 1500*time.Millisecond {
			recentRxBps = hp.lastRxBps
		}
		if wantInt > 10 || txBps >= 512*1024 || recentRxBps >= 512*1024 {
			hp.lowACKStreak = 0
			wantACKNoDelay = false
		} else if txBps < 128*1024 && recentRxBps < 128*1024 {
			if txBps < 32*1024 {
				hp.lowACKStreak = 2
			} else {
				hp.lowACKStreak++
			}
			if hp.lowACKStreak >= 2 {
				wantACKNoDelay = true
				hp.lowACKStreak = 0
			}
		} else {
			hp.lowACKStreak = 0
		}
		if wantACKNoDelay != hp.appliedACKNoDelay {
			hp.appliedACKNoDelay = wantACKNoDelay
			needACK = true
		}
	}
	var intUpdates [16]int
	var ackUpdates [16]bool
	var needIntSess [16]bool
	var needACKSess [16]bool
	anySessUpdate := needWnd
	nowNs := now.UnixNano()
	if len(sessions) == 1 {
		s := sessions[0]
		if needInt {
			hp.sessAppliedInt[s] = wantInt
			intUpdates[0] = wantInt
			needIntSess[0] = true
			anySessUpdate = true
		}
		if needACK {
			hp.sessAppliedACK[s] = wantACKNoDelay
			ackUpdates[0] = wantACKNoDelay
			needACKSess[0] = true
			anySessUpdate = true
		}
	} else {
		nLim := len(sessions)
		if nLim > len(intUpdates) {
			nLim = len(intUpdates)
		}
		for i := 0; i < nLim; i++ {
			s := sessions[i]
			peerRx := peerRxBpsFromPS(hp.sessPeer[s], nowNs)
			sBulk := hp.sessTxBps[s] >= 512*1024 || peerRx >= 512*1024
			if !p.fixedInterval {
				sInt := p.baseInterval
				if sBulk {
					sInt = wantInt
				}
				if sInt > 0 {
					prevInt, ok := hp.sessAppliedInt[s]
					if !ok || prevInt != sInt {
						hp.sessAppliedInt[s] = sInt
						intUpdates[i] = sInt
						needIntSess[i] = true
						anySessUpdate = true
					}
				}
			}
			if !p.fixedACKNoDelay && p.autoTune {
				sACK := true
				if sBulk {
					sACK = wantACKNoDelay
				}
				prevACK, ok := hp.sessAppliedACK[s]
				if !ok || prevACK != sACK {
					hp.sessAppliedACK[s] = sACK
					ackUpdates[i] = sACK
					needACKSess[i] = true
					anySessUpdate = true
				}
			}
		}
	}
	hp.mu.Unlock()

	if !anySessUpdate {
		return
	}
	for i, s := range sessions {
		if needWnd {
			s.SetWindowSize(wantSnd, wantRcv)
		}
		if i < len(needIntSess) && needIntSess[i] {
			s.SetNoDelay(1, intUpdates[i], p.baseResend, 1)
		}
		if i < len(needACKSess) && needACKSess[i] {
			s.SetACKNoDelay(ackUpdates[i])
		}
	}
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
	p.applyKCPWindowAndInterval(hp, sessions, avgSRTT, maxRTTVar, curWireBps, txBps, curLossEWMA, curMinSRTT, curAppliedWnd, curAppliedInt, false, false)
}

func (p *PacedPacketConn) maybeExpandRxWindow(hp *hostPacer, rxBps float64) {
	var sessBuf [16]*kcp.UDPSession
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
	curAppliedRcv := hp.appliedRcvWnd
	if curAppliedRcv <= 0 {
		curAppliedRcv = p.baseRcvWnd
	}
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
		if avgSRTT > 0 {
			nowRx := time.Now()
			isBulkRx := rxBps >= 2_000_000
			hp.mu.Lock()
			hp.lastSRTTMs = avgSRTT
			if isBulkRx {
				if hp.rxBulkMinSRTTMs == 0 || avgSRTT < hp.rxBulkMinSRTTMs || nowRx.Sub(hp.rxBulkMinSRTTAt) >= 60*time.Second {
					hp.rxBulkMinSRTTMs = avgSRTT
					hp.rxBulkMinSRTTAt = nowRx
				}
			}
			rxSplitBlocked := !isBulkRx && hp.sizeSplitFloorMs > 0 && !hp.sizeSplitFloorAt.IsZero() &&
				nowRx.Sub(hp.sizeSplitFloorAt) < 10*time.Minute && avgSRTT < (hp.sizeSplitFloorMs*80)/100
			if hp.minSRTTMs == 0 || (avgSRTT < hp.minSRTTMs && !rxSplitBlocked) {
				hp.minSRTTMs = avgSRTT
				hp.minSRTTMsAtomic.Store(hp.minSRTTMs)
				hp.minSRTTAt = nowRx
			}
			hp.mu.Unlock()
		}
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
	bdpSegs := int((refBps * (float64(avgSRTT) / 1000.0) * 3.0) / p.segPayloadB)
	curSnd := curAppliedWnd
	if curSnd <= 0 {
		curSnd = 1024
	}
	wantRcv := p.baseRcvWnd
	if bdpSegs > wantRcv {
		wantRcv = bdpSegs
	}
	if wantRcv < curSnd {
		wantRcv = curSnd
	}
	if wantRcv > maxSafeKCPWindow {
		wantRcv = maxSafeKCPWindow
	}
	if wantRcv <= curAppliedRcv+256 {
		return
	}

	hp.mu.Lock()
	if wantRcv > hp.appliedRcvWnd {
		hp.appliedRcvWnd = wantRcv
	}
	hp.mu.Unlock()
	for _, s := range sessBuf[:nSess] {
		s.SetWindowSize(curSnd, wantRcv)
	}
}

func (p *PacedPacketConn) prepareOutgoingPacket(b []byte, addr net.Addr) (bool, bool, time.Duration) {
	if p.closed.Load() {
		return true, false, 0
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
			return false, false, 0
		}
		p.pacedPkts.Add(1)
		return true, false, p.paceWait(ps, len(b), false, 0)
	}
	if isACK {
		p.bypassedACKs.Add(1)
		return true, true, 0
	}
	p.pacedPkts.Add(1)
	return true, false, p.paceWait(p.getPeer(addr), len(b), isPush, sn)
}

func (p *PacedPacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	send, isACK, waitDur := p.prepareOutgoingPacket(b, addr)
	if !send {
		return len(b), nil
	}
	if waitDur > 0 {
		waitPacingTimer(waitDur, p.doneCh)
	}
	n, err := p.PacketConn.WriteTo(b, addr)
	if err == nil && isACK && !p.closed.Load() {
		dup := int(p.getPeer(addr).host.ackDupCount.Load())
		for c := 0; c < dup; c++ {
			_, _ = p.PacketConn.WriteTo(b, addr)
		}
	}
	return n, err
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

func maxRunBytesFor(hp *hostPacer) int {
	const base = 24 * 1024
	if hp == nil || hp.congestedAtomic.Load() {
		return base
	}
	wb := hp.wireBpsAtomic.Load()
	if wb <= 0 {
		return base
	}
	scaled := int(float64(wb) * 0.00075)
	if scaled < base {
		return base
	}
	if scaled > 96*1024 {
		return 96 * 1024
	}
	return scaled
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
			waitDur = p.paceWaitBatch(cachedPS, now, runBytes, runPkts, pushN, newCount, retransCount)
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
			if cachedPS == nil || addr != cachedAddr {
				cachedPS = p.getPeer(addr)
				cachedAddr = addr
			}
			bypassedN++
			copies := 1 + int(cachedPS.host.ackDupCount.Load())
			for c := 0; c < copies; c++ {
				st.outBuf[outN] = ms[i]
				outN++
				if outN == len(st.outBuf) {
					if err := flushRun(); err != nil {
						return i, err
					}
				}
			}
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

		runCap := 24 * 1024
		if cachedPS != nil {
			runCap = maxRunBytesFor(cachedPS.host)
		}
		if outN == len(st.outBuf) || runBytes >= runCap {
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
			una, hasUNA, isFECData, isFECParity, isBypass, isPush, pushSN, pushTS := p.inspectIncomingWithTS(ms[i].Buffers[0][:n])
			if !hasUNA && !p.autoTune && !isFECData && !isFECParity && !isBypass && !isPush {
				continue
			}
			if addr != cachedAddr {
				cachedPS = p.getPeerReadOnly(addr)
				cachedAddr = addr
			}
			if cachedPS != nil {
				p.recordIncomingPacketWithTSForPeer(cachedPS, una, n, hasUNA, isFECData, isFECParity, isBypass, isPush, pushSN, pushTS)
			}
		}
	}
	return count, err
}

func (p *PacedPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, addr, err := p.PacketConn.ReadFrom(b)
	if err == nil && n > 0 && addr != nil {
		una, hasUNA, isFECData, isFECParity, isBypass, isPush, pushSN, pushTS := p.inspectIncomingWithTS(b[:n])
		if hasUNA || p.autoTune || isFECData || isFECParity || isBypass || isPush {
			p.recordIncomingPacketWithTS(addr, una, n, hasUNA, isFECData, isFECParity, isBypass, isPush, pushSN, pushTS)
		}
	}
	return n, addr, err
}

func (p *PacedPacketConn) inspectIncoming(pkt []byte) (una uint32, hasUNA bool, isFECData bool, isFECParity bool, isBypass bool, isPush bool, pushSN uint32) {
	una, hasUNA, isFECData, isFECParity, isBypass, isPush, pushSN, _ = p.inspectIncomingWithTS(pkt)
	return
}

func (p *PacedPacketConn) inspectIncomingWithTS(pkt []byte) (una uint32, hasUNA bool, isFECData bool, isFECParity bool, isBypass bool, isPush bool, pushSN uint32, pushTS uint32) {
	off := 0
	if p.fecEnabled {
		if len(pkt) < fecHeaderLen {
			return 0, false, false, false, false, false, 0, 0
		}
		fecRaw := binary.LittleEndian.Uint16(pkt[4:6])
		if fecRaw == fecTypeBypass {
			isBypass = true
			off = fecHeaderLen + 2
		} else {
			if fecRaw == fecTypeStreamHARQ {
				return 0, false, false, false, false, false, 0, 0
			}
			if fecRaw == fecTypeStreamRepair {
				return 0, false, false, true, false, false, 0, 0
			}
			fecType := fecRaw & 0x00ff
			if fecType == fecTypeParity {
				return 0, false, false, true, false, false, 0, 0
			}
			if fecType == fecTypeTailParity || fecType == fecTypeHARQParity || fecType == fecTypeHARQTailParity {
				return 0, false, false, false, false, false, 0, 0
			}
			if fecType == fecTypeData || fecType == fecTypeStreamData {
				isFECData = true
				off = fecHeaderLen + 2
			}
		}
	}
	if len(pkt) < off+kcpMinHeader {
		return 0, false, isFECData, false, isBypass, false, 0, 0
	}
	end := len(pkt)
	if off == fecHeaderLen+2 {
		if sz := int(binary.LittleEndian.Uint16(pkt[fecHeaderLen : fecHeaderLen+2])); sz >= 2 && off+sz-2 < end {
			end = off + sz - 2
		}
	}
	una = binary.LittleEndian.Uint32(pkt[off+16 : off+20])
	if sn, ts, ok := firstKCPPushSNAndTS(pkt[off:end]); ok {
		return una, true, isFECData, false, isBypass, true, sn, ts
	}
	return una, true, isFECData, false, isBypass, false, 0, 0
}

// firstKCPPushSN returns the sequence number of the first KCP PUSH segment in kcpBuf.
// It checks the leading segment directly and only walks subsequent framed segments when
// non-PUSH control segments (ACK/WASK/WINS) are coalesced ahead of a PUSH segment.
func firstKCPPushSN(kcpBuf []byte) (uint32, bool) {
	sn, _, ok := firstKCPPushSNAndTS(kcpBuf)
	return sn, ok
}

func firstKCPPushSNAndTS(kcpBuf []byte) (uint32, uint32, bool) {
	if len(kcpBuf) < kcpMinHeader {
		return 0, 0, false
	}
	if kcpBuf[4] == kcpCmdPush {
		return binary.LittleEndian.Uint32(kcpBuf[12:16]), binary.LittleEndian.Uint32(kcpBuf[8:12]), true
	}
	pos := 0
	for pos+kcpMinHeader <= len(kcpBuf) {
		cmd := kcpBuf[pos+4]
		segLen := binary.LittleEndian.Uint32(kcpBuf[pos+20 : pos+24])
		next := uint64(pos) + uint64(kcpMinHeader) + uint64(segLen)
		if next > uint64(len(kcpBuf)) {
			return 0, 0, false
		}
		if cmd == kcpCmdPush {
			return binary.LittleEndian.Uint32(kcpBuf[pos+12 : pos+16]), binary.LittleEndian.Uint32(kcpBuf[pos+8 : pos+12]), true
		}
		if cmd != kcpCmdAck && cmd != kcpCmdWask && cmd != kcpCmdWins {
			return 0, 0, false
		}
		pos = int(next)
	}
	return 0, 0, false
}

func (p *PacedPacketConn) getPeerReadOnly(addr net.Addr) *peerSession {
	p.peersMu.RLock()
	ps := p.peers[addr.String()]
	p.peersMu.RUnlock()
	return ps
}

func (p *PacedPacketConn) recordIncomingPacket(addr net.Addr, una uint32, pktBytes int, hasUNA, isFECData, isFECParity, isBypass, isPush bool, pushSN uint32) {
	p.recordIncomingPacketWithTS(addr, una, pktBytes, hasUNA, isFECData, isFECParity, isBypass, isPush, pushSN, 0)
}

func (p *PacedPacketConn) recordIncomingPacketWithTS(addr net.Addr, una uint32, pktBytes int, hasUNA, isFECData, isFECParity, isBypass, isPush bool, pushSN, pushTS uint32) {
	ps := p.getPeerReadOnly(addr)
	if ps == nil {
		return
	}
	p.recordIncomingPacketWithTSForPeer(ps, una, pktBytes, hasUNA, isFECData, isFECParity, isBypass, isPush, pushSN, pushTS)
}

func (p *PacedPacketConn) recordIncomingPacketForPeer(ps *peerSession, una uint32, pktBytes int, hasUNA, isFECData, isFECParity, isBypass, isPush bool, pushSN uint32) {
	p.recordIncomingPacketWithTSForPeer(ps, una, pktBytes, hasUNA, isFECData, isFECParity, isBypass, isPush, pushSN, 0)
}

func rxMaxReorderAgeNs(hp *hostPacer) int64 {
	minRTT := hp.minSRTTMsAtomic.Load()
	if minRTT <= 0 {
		return 25_000_000
	}
	maxMs := (minRTT * 3) / 4
	if maxMs < 15 {
		maxMs = 15
	} else if maxMs > 80 {
		maxMs = 80
	}
	return int64(maxMs) * 1_000_000
}

func rxGapAgeNsLocked(ps *peerSession, gapSN uint32, nowNs int64) int64 {
	t := ps.rxEpochNs[((gapSN+1)>>3)&31]
	if t == 0 {
		t = ps.rxMaxSNTimeNs
	}
	if t == 0 || nowNs <= t {
		return 0
	}
	return nowNs - t
}

func (p *PacedPacketConn) recordIncomingPacketWithTSForPeer(ps *peerSession, una uint32, pktBytes int, hasUNA, isFECData, isFECParity, isBypass, isPush bool, pushSN, pushTS uint32) {
	if isBypass && isPush {
		ps.host.rxObservedFECPct.Store(0)
	} else if isFECParity {
		ps.host.rxFECParity.Add(1)
	} else if isFECData {
		if isPush && pktBytes >= 512 {
			ps.host.rxFECBulkData.Add(1)
		}
		dTotal := ps.host.rxFECData.Add(1)
		if dTotal&255 == 0 {
			nowFECNs := time.Now().UnixNano()
			prevNs := ps.host.rxLastFECSampleNs.Swap(nowFECNs)
			prevD := ps.host.rxLastFECData.Swap(dTotal)
			bTotal := ps.host.rxFECBulkData.Load()
			prevB := ps.host.rxLastFECBulkData.Swap(bTotal)
			pTotal := ps.host.rxFECParity.Load()
			prevP := ps.host.rxLastFECParity.Swap(pTotal)
			// Only record steady-state downlink FEC% during sustained bulk bursts (>=256 data pkts
			// within 600ms, i.e. ~340 KiB at >=4.5 Mbps, with >=75% substantial payload frames) so
			// idle keepalives and short 64 KiB web responses (which trigger StreamFEC flushTail
			// bursts across striped pipes) never poison fec-memory.json.
			if dd := dTotal - prevD; dd >= 128 && prevNs > 0 && nowFECNs > prevNs &&
				(nowFECNs-prevNs) <= int64(600*time.Millisecond) &&
				(bTotal-prevB)*4 >= dd*3 {
				dp := pTotal - prevP
				pct := int((dp*100 + dd/2) / dd)
				if pct > extMaxFECPct {
					pct = extMaxFECPct
				}
				ps.host.rxObservedFECPct.Store(int32(pct))
			}
		}
	}
	var nowNs int64
	if isPush {
		ps.rxSNMu.Lock()
		var expect, missing, reordered uint64
		sawReorder := false
		maxAgeNs := rxMaxReorderAgeNs(ps.host)
		if !ps.rxHasMaxSN {
			ps.rxHasMaxSN = true
			ps.rxMaxSN = pushSN
			ps.rxSettledSN = pushSN
			ps.rxMaxSNTimeNs = 0
			ps.rxSeen.Reset()
			ps.rxEpochNs = [32]int64{}
			if pushTS != 0 {
				ps.rxHasPendingOWD = true
				ps.rxPendingOWDRxMs = owdNowMs()
				ps.rxPendingOWDPktTS = pushTS
			}
			expect = 1
		} else {
			diff := int32(pushSN - ps.rxMaxSN)
			if diff > 0 {
				if int(diff) <= rxMaxReorderDist {
					if pushTS != 0 {
						ps.rxHasPendingOWD = true
						ps.rxPendingOWDRxMs = owdNowMs()
						ps.rxPendingOWDPktTS = pushTS
					}
					if diff > 1 || (pushSN&7) == 0 {
						if nowNs == 0 {
							nowNs = time.Now().UnixNano()
						}
						if diff > 1 {
							firstB := (ps.rxMaxSN + 1) >> 3
							lastB := pushSN >> 3
							for b := firstB; int32(lastB-b) >= 0; b++ {
								ps.rxEpochNs[b&31] = nowNs
							}
						} else {
							ps.rxEpochNs[(pushSN>>3)&31] = nowNs
						}
					}
					ps.rxSeen.Shift(int(diff))
					ps.rxMaxSN = pushSN
				} else {
					ps.rxMaxSN = pushSN
					ps.rxSettledSN = pushSN
					ps.rxSeen.Reset()
					ps.rxEpochNs = [32]int64{}
					ps.rxReordWndPkts = 0
					ps.rxReordWndMs = 0
					ps.rxCleanReordFlushes = 0
				}
			} else if diff < 0 && int(-diff) <= rxMaxReorderDist {
				d := int(-diff)
				if !ps.rxSeen.Has(d) {
					if nowNs == 0 {
						nowNs = time.Now().UnixNano()
					}
					ageNs := rxGapAgeNsLocked(ps, pushSN, nowNs)
					if ageNs <= maxAgeNs {
						ps.rxSeen.Set(d)
						sawReorder = true
						if int32(pushSN-ps.rxSettledSN) <= 0 {
							reordered = 1
						}
						wantPkts := d + d/4
						if wantPkts < d+2 {
							wantPkts = d + 2
						}
						if wantPkts > 192 {
							wantPkts = 192
						}
						if wantPkts > ps.rxReordWndPkts {
							ps.rxReordWndPkts = wantPkts
						}
						obsMs := int32(ageNs / 1_000_000)
						if obsMs < 4 {
							obsMs = 4
						}
						wantMs := (obsMs*3)/2 + 4
						capMs := int32(maxAgeNs / 1_000_000)
						if wantMs > capMs {
							wantMs = capMs
						}
						if wantMs > ps.rxReordWndMs {
							ps.rxReordWndMs = wantMs
						}
						ps.rxCleanReordFlushes = 0
					}
				}
			}
			// Eager-contiguous / adaptive gap-holdback settlement (RACK-TLP).
			reoTimeNs := int64(ps.rxReordWndMs) * 1_000_000
			if reoTimeNs > maxAgeNs {
				reoTimeNs = maxAgeNs
			}
			for int32(ps.rxMaxSN-ps.rxSettledSN) > 0 {
				nextSN := ps.rxSettledSN + 1
				d := int(ps.rxMaxSN - nextSN)
				if d >= rxSeenWindowBits {
					ps.rxSettledSN = nextSN
					expect++
					missing++
					continue
				}
				if ps.rxSeen.Has(d) {
					ps.rxSettledSN = nextSN
					expect++
					continue
				}
				if d < ps.rxReordWndPkts {
					if reoTimeNs > 0 {
						if nowNs == 0 {
							nowNs = time.Now().UnixNano()
						}
						if rxGapAgeNsLocked(ps, nextSN, nowNs) <= reoTimeNs {
							break
						}
					} else {
						break
					}
				}
				ps.rxSettledSN = nextSN
				expect++
				missing++
			}
		}
		ps.rxPendingExp += expect
		ps.rxPendingMiss += missing
		ps.rxPendingReord += reordered
		var fExp, fMiss, fReord uint64
		var reordWaitMs uint32
		var hasOWDSample bool
		var owdRxMs, owdPktTS uint32
		flush := (ps.rxTotalFlushed < 64 && ps.rxPendingExp >= 8) || ps.rxPendingExp >= 32
		if flush {
			fExp = ps.rxPendingExp
			fMiss = ps.rxPendingMiss
			fReord = ps.rxPendingReord
			ps.rxPendingExp = 0
			ps.rxPendingMiss = 0
			ps.rxPendingReord = 0
			if ps.rxHasPendingOWD {
				hasOWDSample = true
				owdRxMs = ps.rxPendingOWDRxMs
				owdPktTS = ps.rxPendingOWDPktTS
				ps.rxHasPendingOWD = false
			}
			ps.rxTotalFlushed += fExp
			if nowNs == 0 {
				nowNs = time.Now().UnixNano()
			}
			ps.rxMaxSNTimeNs = nowNs
			if fReord == 0 && !sawReorder {
				ps.rxCleanReordFlushes++
				if ps.rxCleanReordFlushes >= 32 {
					ps.rxCleanReordFlushes = 0
					ps.rxReordWndPkts /= 2
					if ps.rxReordWndPkts < 2 {
						ps.rxReordWndPkts = 0
					}
					ps.rxReordWndMs /= 2
					if ps.rxReordWndMs < 4 {
						ps.rxReordWndMs = 0
					}
				}
			}
			rw := uint32(ps.rxReordWndMs)
			if rw < 12 {
				rw = 12
			} else if rw > 80 {
				rw = 80
			}
			reordWaitMs = rw
		}
		ps.rxSNMu.Unlock()
		if flush {
			ps.host.rxReordWaitMs.Store(reordWaitMs)
			var sessBuf [16]*kcp.UDPSession
			nSess := 0
			var tailP uint32
			shouldNotifyStripe := false
			ps.host.mu.Lock()
			if hasOWDSample {
				tsNow := time.Unix(0, nowNs)
				ps.host.rxOWD.Observe(tsNow, owdRxMs, owdPktTS)
				ps.pipeOWD.Observe(tsNow, owdRxMs, owdPktTS)
				if ps.pipeOWD.HasSample() {
					epoch := nowNs / 250_000_000
					slot := epoch & 15
					ps.qBins[slot] = float32(ps.pipeOWD.QueueMs())
					ps.qBinEpoch[slot] = epoch
				}
			}
			if fMiss > 0 && fReord > 0 {
				cancel := fMiss
				if fReord < cancel {
					cancel = fReord
				}
				fMiss -= cancel
				fReord -= cancel
			}
			if fReord > 0 {
				ps.host.rxLossTracker.SubtractReorder(fReord)
			}
			if fExp > 0 {
				deliv := uint64(0)
				if fExp > fMiss {
					deliv = fExp - fMiss
				}
				ps.host.rxLossTracker.Observe(deliv, fMiss)
				// Track per-pipe RX raw loss so ECF/BLEST scheduling and outlier slot
				// rotation also detect downlink-only ECMP packet loss asymmetry.
				ps.rxLossAccExp += fExp
				ps.rxLossAccMiss += fMiss
				if ps.rxLossAccExp >= 16 {
					sampleMilli := int32((ps.rxLossAccMiss * 1000) / ps.rxLossAccExp)
					if sampleMilli > 1000 {
						sampleMilli = 1000
					}
					prevMilli := ps.rxLossMilliAtomic.Load()
					if prevMilli == 0 {
						ps.rxLossMilliAtomic.Store(sampleMilli)
					} else {
						ps.rxLossMilliAtomic.Store((prevMilli*7 + sampleMilli*3) / 10)
					}
					ps.rxLossAccExp = 0
					ps.rxLossAccMiss = 0
				}
			}
			if ps.host.rxLossTracker.HasSample() {
				ps.host.rxRawLossEWMA = ps.host.rxLossTracker.Loss()
				ps.host.rxLossSeeded = false
				ps.host.rxLossHasSample.Store(true)
				if !ps.host.stripeHintSent || (ps.host.rxRawLossEWMA >= 0.045 && ps.host.rxRawLossEWMA >= ps.host.stripeHintNotifiedLoss+0.025) {
					ps.host.stripeHintSent = true
					ps.host.stripeHintNotifiedLoss = ps.host.rxRawLossEWMA
					shouldNotifyStripe = true
				}
				p.updateAckDupLocked(ps.host)
				tailP = p.tailLossPermilleLocked(ps.host)
				if p.autoFEC && (ps.host.dynamicFEC.Load() || ps.host.extFEC.Load()) && ps.host.lastFlowNs.Load() == 0 {
					nowRx := time.Unix(0, nowNs)
					hasRecentPeerOOB := !ps.host.recentPeerRawAt.IsZero() && nowRx.Sub(ps.host.recentPeerRawAt) <= 5*time.Minute && ps.host.recentPeerRawLoss > 0
					maxAckPct := p.maxFECPctForHost(ps.host)
					// Keep the 60% cap only when estimating purely from reverse-direction RX loss
					// without fresh forward OOB feedback; when peer OOB reports extreme forward loss
					// (e.g. 25-75% evening-peak), allow full extFEC ceiling (up to 95%) so ReadFrom
					// never chops down an active ext-oob escalation on the very next RX packet.
					if !(ps.host.extFEC.Load() && hasRecentPeerOOB) && maxAckPct > fecMemMaxInitPct {
						maxAckPct = fecMemMaxInitPct
					}
					effLoss := ps.host.rxRawLossEWMA
					// Never let lower reverse-direction RX loss (e.g. clean uplink) drag down
					// forward TX FEC when recent peer OOB feedback reported heavy forward loss.
					if hasRecentPeerOOB && ps.host.recentPeerRawLoss > effLoss {
						effLoss = ps.host.recentPeerRawLoss
					}
					var wantAckFEC int
					if ps.host.extFEC.Load() {
						kEff := p.extEffectiveBlockKLocked(ps.host)
						nP := kcp.MinFECParityForConfidence(kEff, effLoss, extTargetFECConfidence, kEff)
						wantAckFEC = (nP*100 + kEff - 1) / kEff
						if wantAckFEC > maxAckPct {
							wantAckFEC = maxAckPct
						}
					} else {
						wantAckFEC = p.desiredFECPctForMax(effLoss, maxAckPct)
					}
					curAckFEC := int(ps.host.activeFECPct.Load())
					if wantAckFEC > curAckFEC {
						p.setActiveFECLocked(ps.host, wantAckFEC)
					} else if curAckFEC > p.maxFECPct {
						// Never silently slam interactive ext-FEC back down to 30% on brief RX/OOB dips:
						// hold for 45s after any ext-oob/ext-loss boost, then step down gently (-10% / 10s).
						holdUp := !ps.host.fecExtUpAt.IsZero() && nowRx.Sub(ps.host.fecExtUpAt) < 45*time.Second
						stepCooled := ps.host.lastFECDownAt.IsZero() || nowRx.Sub(ps.host.lastFECDownAt) >= 10*time.Second
						if !holdUp && stepCooled && wantAckFEC <= curAckFEC-10 {
							targetAckFEC := curAckFEC - 10
							if targetAckFEC < wantAckFEC {
								targetAckFEC = wantAckFEC
							}
							if targetAckFEC < p.maxFECPct {
								targetAckFEC = p.maxFECPct
							}
							if targetAckFEC < curAckFEC {
								p.setActiveFECLocked(ps.host, targetAckFEC)
								ps.host.lastFECDownAt = nowRx
							}
						}
					}
				}
				for s := range ps.host.sessions {
					sessBuf[nSess] = s
					nSess++
					if nSess == len(sessBuf) {
						break
					}
				}
			}
			ps.host.mu.Unlock()
			if shouldNotifyStripe && p.sharedHosts != nil {
				p.sharedHosts.notifyStripeHint()
			}
			for i := 0; i < nSess; i++ {
				sessBuf[i].SetFECTailLossPermille(tailP)
				sessBuf[i].SetStreamFECHARQWaitMs(reordWaitMs)
			}
			p.maybeSendOOBLossReport(ps.host, nowNs)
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
	if pktBytes > 0 {
		ps.rxBytesWin.Add(uint64(pktBytes))
		if ps.rxRatePkts.Add(1)&7 == 0 {
			if nowNs == 0 {
				nowNs = time.Now().UnixNano()
			}
			prevRateNs := ps.lastRxRateNs.Load()
			if prevRateNs == 0 {
				ps.lastRxRateNs.CompareAndSwap(0, nowNs)
			} else if nowNs-prevRateNs >= 80_000_000 && ps.lastRxRateNs.CompareAndSwap(prevRateNs, nowNs) {
				rxB := ps.rxBytesWin.Swap(0)
				dtSec := float64(nowNs-prevRateNs) / 1e9
				if dtSec > 0 {
					rxBps := float64(rxB) / dtSec
					ps.rxBpsAtomic.Store(int64(rxBps))
					if rxBps >= 256*1024 || (rxBps >= 128*1024 && ps.host != nil && ps.host.rxRateEWMAAtomic.Load() >= 2*1024*1024) {
						ps.lastBulkRxNs.Store(nowNs)
					}
				}
			}
		}
	}
	if p.autoTune && pktBytes > 0 {
		ps.host.rxBytesWin.Add(uint64(pktBytes))
		if ps.host.rxPktsWin.Add(1)&15 == 0 {
			if nowNs == 0 {
				nowNs = time.Now().UnixNano()
			}
			prevNs := ps.host.lastRxTuneNs.Load()
			if prevNs == 0 {
				ps.host.lastRxTuneNs.CompareAndSwap(0, nowNs)
				return
			}
			if nowNs-prevNs >= 80_000_000 && ps.host.lastRxTuneNs.CompareAndSwap(prevNs, nowNs) {
				rxB := ps.host.rxBytesWin.Swap(0)
				rxBps := float64(rxB) / (float64(nowNs-prevNs) / 1e9)
				ps.host.mu.Lock()
				rxNow := time.Now()
				if rxBps >= 256*1024 || !ps.host.rxBWFilter.HasSample(rxNow, rxBWFilterWindow) {
					ps.host.rxPeakBps = ps.host.rxBWFilter.Update(rxNow, rxBps, rxBWFilterWindow)
				} else {
					ps.host.rxPeakBps = ps.host.rxBWFilter.Max(rxNow, rxBWFilterWindow)
				}
				if ps.host.rxRateEWMA == 0 || ps.host.lastRxAt.IsZero() || rxNow.Sub(ps.host.lastRxAt) > 2*time.Second {
					ps.host.rxRateEWMA = rxBps
				} else {
					ps.host.rxRateEWMA = 0.70*ps.host.rxRateEWMA + 0.30*rxBps
				}
				ps.host.rxRateEWMAAtomic.Store(int64(ps.host.rxRateEWMA))
				ps.host.lastRxBps = rxBps
				ps.host.lastRxAt = rxNow
				if rxBps >= 100*1_000_000.0/8.0 {
					if ps.host.lastHighRxAt.IsZero() || rxNow.Sub(ps.host.lastHighRxAt) > 120*time.Second || rxBps > ps.host.lastHighRxBps {
						ps.host.lastHighRxBps = rxBps
					}
					if ps.host.rxPeakBps > ps.host.lastHighRxBps {
						ps.host.lastHighRxBps = ps.host.rxPeakBps
					}
					ps.host.lastHighRxAt = rxNow
				}
				if rxBps >= 256*1024 {
					if ps.host.bulkRateStreak < 4 {
						ps.host.bulkRateStreak++
					}
				} else {
					ps.host.bulkRateStreak = 0
				}
				needRxACK := false
				wantRxACK := ps.host.appliedACKNoDelay
				var rxSessBuf [16]*kcp.UDPSession
				var rxACKVals [16]bool
				rxNSess := 0
				if !p.fixedACKNoDelay && p.autoTune {
					recentTxBps := 0.0
					if !ps.host.lastTxAt.IsZero() && rxNow.Sub(ps.host.lastTxAt) <= 1500*time.Millisecond {
						recentTxBps = ps.host.lastTxBps
					}
					if rxBps >= 256*1024 || ps.host.appliedInterval > 10 {
						ps.host.lowACKStreak = 0
						wantRxACK = false
					} else if rxBps < 128*1024 && recentTxBps < 128*1024 {
						ps.host.lowACKStreak++
						if ps.host.lowACKStreak >= 4 {
							wantRxACK = true
							ps.host.lowACKStreak = 0
						}
					} else {
						ps.host.lowACKStreak = 0
					}
					if wantRxACK != ps.host.appliedACKNoDelay {
						ps.host.appliedACKNoDelay = wantRxACK
					}
					rxNowNs := rxNow.UnixNano()
					if len(ps.host.sessions) <= 1 {
						for s := range ps.host.sessions {
							prevACK, ok := ps.host.sessAppliedACK[s]
							if !ok || prevACK != wantRxACK {
								ps.host.sessAppliedACK[s] = wantRxACK
								rxSessBuf[rxNSess] = s
								rxACKVals[rxNSess] = wantRxACK
								rxNSess++
								needRxACK = true
								if rxNSess == len(rxSessBuf) {
									break
								}
							}
						}
					} else {
						for s := range ps.host.sessions {
							peerRx := peerRxBpsFromPS(ps.host.sessPeer[s], rxNowNs)
							sBulk := peerRx >= 256*1024 || ps.host.sessTxBps[s] >= 256*1024 || (rxBps >= 2*1024*1024 && peerRx >= 64*1024)
							sACK := true
							if sBulk {
								sACK = wantRxACK
							}
							prevACK, ok := ps.host.sessAppliedACK[s]
							if !ok || prevACK != sACK {
								ps.host.sessAppliedACK[s] = sACK
								rxSessBuf[rxNSess] = s
								rxACKVals[rxNSess] = sACK
								rxNSess++
								needRxACK = true
								if rxNSess == len(rxSessBuf) {
									break
								}
							}
						}
					}
				}
				ps.host.mu.Unlock()
				if needRxACK {
					for i := 0; i < rxNSess; i++ {
						rxSessBuf[i].SetACKNoDelay(rxACKVals[i])
					}
				}
				p.maybeExpandRxWindow(ps.host, rxBps)
			}
		}
	}
}

func peerRxBpsFromPS(ps *peerSession, nowNs int64) float64 {
	if ps == nil {
		return 0
	}
	lastNs := ps.lastRxRateNs.Load()
	if lastNs == 0 || nowNs-lastNs > 2_000_000_000 {
		return 0
	}
	bps := ps.rxBpsAtomic.Load()
	if bps <= 0 {
		return 0
	}
	return float64(bps)
}

// PeerRxBps returns the recent per-peer receive throughput (bytes/sec) or 0 if stale (>2s).
func (p *PacedPacketConn) PeerRxBps(addr string) float64 {
	p.peersMu.RLock()
	ps := p.peers[addr]
	p.peersMu.RUnlock()
	return peerRxBpsFromPS(ps, time.Now().UnixNano())
}

func peerTxBpsFromPS(ps *peerSession, nowNs int64) float64 {
	if ps == nil {
		return 0
	}
	lastNs := ps.lastTxRateNs.Load()
	if lastNs == 0 || nowNs-lastNs > 2_000_000_000 {
		return 0
	}
	bps := ps.txBpsAtomic.Load()
	if bps <= 0 {
		return 0
	}
	return float64(bps)
}

// PeerTxBps returns the recent per-peer transmit throughput (bytes/sec) or 0 if stale (>2s).
func (p *PacedPacketConn) PeerTxBps(addr string) float64 {
	p.peersMu.RLock()
	ps := p.peers[addr]
	p.peersMu.RUnlock()
	return peerTxBpsFromPS(ps, time.Now().UnixNano())
}

// PeerPipeMetrics returns lock-free per-pipe path telemetry (in-flight count,
// SRTT, recent delivered rate, loss ratio, stall state) for ECF/BLEST multipath
// chunk scheduling in StripedConn and outlier slot detection in ClientPool.
func (p *PacedPacketConn) PeerPipeMetrics(addr string) PipeMetrics {
	p.peersMu.RLock()
	ps := p.peers[addr]
	p.peersMu.RUnlock()
	if ps == nil {
		return PipeMetrics{}
	}
	inFlight := 0
	if ps.hasRxUNA.Load() {
		if diff := int32(ps.txMaxSN.Load() - ps.rxUNA.Load()); diff > 0 {
			inFlight = int(diff)
		}
	}
	lossMilli := ps.lossMilliAtomic.Load()
	if rxLoss := ps.rxLossMilliAtomic.Load(); rxLoss > lossMilli {
		lossMilli = rxLoss
	}
	return PipeMetrics{
		InFlight: inFlight,
		SRTTMs:   ps.srttMsAtomic.Load(),
		DelivBps: float64(ps.delivBpsAtomic.Load()),
		LossRate: float64(lossMilli) / 1000.0,
		Stalled:  ps.stalledAtomic.Load(),
	}
}

// PeerBusyScore returns a bidirectional pipe load score combining TX in-flight segments,
// recent TX throughput, and recent RX throughput so StripedConn avoids both TX-stalled
// and RX-saturated pipes.
func (p *PacedPacketConn) PeerBusyScore(addr string) int {
	return p.InFlight(addr) + int(p.PeerRxBps(addr)/16384.0) + int(p.PeerTxBps(addr)/16384.0)
}

// IsPeerBulk reports whether peer addr is currently carrying sustained bulk traffic
// (>=128 TX segments in flight, >=1 MiB/s TX, or >=2 MiB/s RX).
func (p *PacedPacketConn) IsPeerBulk(addr string) bool {
	return p.InFlight(addr) >= 128 || p.PeerRxBps(addr) >= 2*1024*1024 || p.PeerTxBps(addr) >= 1*1024*1024
}

// IsPeerStripeBulk detects both direct per-pipe bulk load and split/pulsed bulk load
// (e.g. a 4-6 MiB/s download or 3-6 MiB/s upload spread across 4-8 striped pipes).
func (p *PacedPacketConn) IsPeerStripeBulk(addr string, hasActiveStreams bool) bool {
	if p.IsPeerBulk(addr) {
		return true
	}
	p.peersMu.RLock()
	ps := p.peers[addr]
	p.peersMu.RUnlock()
	if ps == nil {
		return false
	}
	nowNs := time.Now().UnixNano()
	if peerRx := peerRxBpsFromPS(ps, nowNs); peerRx >= 256*1024 && ps.host != nil && ps.host.rxRateEWMAAtomic.Load() >= 2*1024*1024 {
		return true
	}
	if peerTx := peerTxBpsFromPS(ps, nowNs); peerTx >= 192*1024 && (p.InFlight(addr) >= 16 || (ps.host != nil && ps.host.txRateEWMAAtomic.Load() >= 1*1024*1024)) {
		return true
	}
	if hasActiveStreams && ps.lastRxRateNs.Load() > 0 {
		if lastBulk := ps.lastBulkRxNs.Load(); lastBulk > 0 && nowNs-lastBulk <= int64(4*time.Second) {
			return true
		}
	}
	if hasActiveStreams && ps.lastTxRateNs.Load() > 0 {
		if lastBulkTx := ps.lastBulkTxNs.Load(); lastBulkTx > 0 && nowNs-lastBulkTx <= int64(2*time.Second) {
			return true
		}
	}
	return false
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

// HostAutoStripeMetrics summarizes live physical loss, wire capacity, utilization, and
// congestion state for a remote server IP so ClientPool can automatically select stripe_conns.
type HostAutoStripeMetrics struct {
	HasSample    bool
	RawLoss      float64
	TxLoss       float64
	WireCapMbps  float64
	MaxCapMbps   float64
	LiveRateMbps float64
	ExplicitMax  bool
	SRTTMs           int32
	Congested        bool
	Interactive      bool
	SharedBottleneck bool
}

// sharedBottleneckLocked implements RFC 8382-style OWD queue-covariance shared
// bottleneck detection across active sibling peerSessions sharing this hostPacer.
// Returns true when >= 6 paired 250ms epochs (with >= 8ms queue buildup on at least
// one pipe) show Pearson correlation r >= 0.65.
func (hp *hostPacer) sharedBottleneckLocked(nowNs int64) bool {
	if len(hp.sessPeer) < 2 {
		return false
	}
	curEpoch := nowNs / 250_000_000
	var peers [16]*peerSession
	nPeers := 0
	for _, ps := range hp.sessPeer {
		if ps == nil {
			continue
		}
		if nowNs-ps.lastActiveNs.Load() > 4_000_000_000 {
			continue
		}
		dup := false
		for i := 0; i < nPeers; i++ {
			if peers[i] == ps {
				dup = true
				break
			}
		}
		if !dup {
			peers[nPeers] = ps
			nPeers++
			if nPeers == len(peers) {
				break
			}
		}
	}
	if nPeers < 2 {
		return false
	}
	for i := 0; i < nPeers; i++ {
		for j := i + 1; j < nPeers; j++ {
			a, b := peers[i], peers[j]
			var cnt int
			var sumX, sumY, sumXX, sumYY, sumXY float64
			for e := curEpoch - 15; e <= curEpoch; e++ {
				slot := e & 15
				if a.qBinEpoch[slot] != e || b.qBinEpoch[slot] != e {
					continue
				}
				x := float64(a.qBins[slot])
				y := float64(b.qBins[slot])
				if x < 8.0 && y < 8.0 {
					continue
				}
				cnt++
				sumX += x
				sumY += y
				sumXX += x * x
				sumYY += y * y
				sumXY += x * y
			}
			if cnt < 6 {
				continue
			}
			fn := float64(cnt)
			cov := fn*sumXY - sumX*sumY
			varX := fn*sumXX - sumX*sumX
			varY := fn*sumYY - sumY*sumY
			if varX > 1e-6 && varY > 1e-6 {
				r := cov / math.Sqrt(varX*varY)
				if r >= 0.65 {
					return true
				}
			}
		}
	}
	return false
}

// NoteStripeProbe suppresses BBR probeUp for ~2*SRTT (clamped [150ms, 500ms])
// so newly added auto-stripe pipes split existing host bandwidth at constant rate.
func (t *HostPacerTable) NoteStripeProbe(serverAddr string) {
	if t == nil || serverAddr == "" {
		return
	}
	hk := serverAddr
	if h, _, err := net.SplitHostPort(serverAddr); err == nil && h != "" {
		hk = h
	}
	t.mu.RLock()
	hp := t.hosts[hk]
	t.mu.RUnlock()
	if hp == nil {
		return
	}
	hp.mu.Lock()
	srtt := hp.lastSRTTMs
	if srtt <= 0 {
		srtt = hp.minSRTTMs
	}
	hold := time.Duration(srtt) * 2 * time.Millisecond
	if hold < 150*time.Millisecond {
		hold = 150 * time.Millisecond
	} else if hold > 500*time.Millisecond {
		hold = 500 * time.Millisecond
	}
	hp.stripeProbeHoldUntil = time.Now().Add(hold)
	hp.mu.Unlock()
}

// AutoStripeMetrics returns the live auto-stripe metrics for serverAddr.
func (t *HostPacerTable) AutoStripeMetrics(serverAddr string) HostAutoStripeMetrics {
	if t == nil || serverAddr == "" {
		return HostAutoStripeMetrics{}
	}
	hk := serverAddr
	if h, _, err := net.SplitHostPort(serverAddr); err == nil && h != "" {
		hk = h
	}
	t.mu.RLock()
	hp := t.hosts[hk]
	t.mu.RUnlock()
	if hp == nil {
		return HostAutoStripeMetrics{}
	}
	hp.mu.Lock()
	defer hp.mu.Unlock()
	now := time.Now()
	everSampled := !hp.lastTxAt.IsZero() || !hp.lastRxAt.IsZero()
	hasRate := false
	txActive := 0.0
	rxActive := 0.0
	maxRate := 0.0
	if !hp.lastTxAt.IsZero() && now.Sub(hp.lastTxAt) <= 3*time.Second {
		hasRate = true
		txActive = hp.lastTxBps
		if txActive > maxRate {
			maxRate = txActive
		}
	}
	if !hp.lastRxAt.IsZero() && now.Sub(hp.lastRxAt) <= 3*time.Second {
		hasRate = true
		rxRef := hp.rxRateEWMA
		if rxRef <= 0 {
			rxRef = hp.lastRxBps
		}
		rxActive = rxRef
		if rxActive > maxRate {
			maxRate = rxActive
		}
	}
	rxDominant := rxActive >= 256*1024 && rxActive >= txActive*2
	rxCap := hp.rxPeakBps
	if hp.rxBWFilter.HasSample(now, rxBWFilterWindow) {
		rxCap = hp.rxBWFilter.Max(now, rxBWFilterWindow)
	}
	if rxActive > rxCap {
		rxCap = rxActive
	}
	capBps := hp.knownWireCapBps
	if capBps <= 0 && hp.bbrStarted && hp.bbrState == bbrStartup {
		capBps = hp.ceilingTargetBps
		if hp.rxPeakBps > capBps {
			capBps = hp.rxPeakBps
		}
	}
	if capBps <= 0 && hp.effectiveTargetBps > 0 {
		capBps = hp.effectiveTargetBps
	}
	if rxDominant {
		if hp.ceilingTargetBps > capBps {
			capBps = hp.ceilingTargetBps
		}
		if rxCap > capBps {
			capBps = rxCap
		}
	} else if rxActive > 0 && rxActive >= txActive && rxActive > capBps {
		capBps = rxActive
	}
	maxBps := hp.ceilingTargetBps
	if hp.explicitMax && hp.probeMaxBps > 0 {
		maxBps = hp.probeMaxBps
	}
	if !rxDominant && hp.knownWireCapBps > 0 && (maxBps <= 0 || hp.knownWireCapBps < maxBps) {
		maxBps = hp.knownWireCapBps
	}
	if rxDominant {
		if rxCap > maxBps {
			maxBps = rxCap
		}
	} else if rxActive > 0 && rxActive >= txActive && rxActive > maxBps {
		maxBps = rxActive
	}
	recentRxCap := hp.rxBWFilter.Max(now, 60*time.Second)
	if !hp.lastHighRxAt.IsZero() && now.Sub(hp.lastHighRxAt) <= 120*time.Second && hp.lastHighRxBps > recentRxCap {
		recentRxCap = hp.lastHighRxBps
	}
	recentHighRx := recentRxCap >= 100*1_000_000.0/8.0
	if recentHighRx {
		if recentRxCap > capBps {
			capBps = recentRxCap
		}
		if recentRxCap > maxBps {
			maxBps = recentRxCap
		}
	}
	if hp.downMaxBps > 0 && (rxDominant || recentHighRx) {
		if hp.downMaxBps > capBps {
			capBps = hp.downMaxBps
		}
		if rxDominant {
			maxBps = hp.downMaxBps
		} else if hp.downMaxBps > maxBps {
			maxBps = hp.downMaxBps
		}
	}
	srttMs := hp.lastSRTTMs
	if srttMs == 0 {
		srttMs = hp.minSRTTMs
	}
	// Treat cold-start seeded loss (no live rate sample yet), recent low-rate traffic,
	// idle gaps after prior traffic, and single-window 2..8 Mbps bursts as interactive
	// so auto-stripe never flaps 1<->N during probes or web browsing.
	interactive := (hp.rxLossSeeded && !everSampled) ||
		(everSampled && (!hasRate || maxRate < 256*1024)) ||
		(hasRate && maxRate >= 256*1024 && maxRate < 1024*1024 && hp.bulkRateStreak < 2)
	liveRateMbps := 0.0
	if hasRate {
		liveRateMbps = maxRate * 8.0 / 1_000_000.0
	}
	stripeCongested := hp.congested
	if rxDominant {
		stripeCongested = false
	}
	return HostAutoStripeMetrics{
		HasSample:        hp.rxLossHasSample.Load(),
		RawLoss:          hp.rxRawLossEWMA,
		TxLoss:           hp.lossEWMA,
		WireCapMbps:      capBps * 8.0 / 1_000_000.0,
		MaxCapMbps:       maxBps * 8.0 / 1_000_000.0,
		LiveRateMbps:     liveRateMbps,
		ExplicitMax:      hp.explicitMax,
		SRTTMs:           srttMs,
		Congested:        stripeCongested,
		Interactive:      interactive,
		SharedBottleneck: hp.sharedBottleneckLocked(now.UnixNano()),
	}
}

// ReinjectPolicy returns whether opportunistic head-of-line reinjection should run
// for peer addr and the RTT-scaled minimum stall age.
func (p *PacedPacketConn) ReinjectPolicy(addr net.Addr) (allow bool, minStallAge time.Duration) {
	if addr == nil {
		return false, stripeReinjectStallAge
	}
	p.peersMu.RLock()
	hp := p.hosts[hostKey(addr)]
	p.peersMu.RUnlock()
	if hp == nil {
		return false, stripeReinjectStallAge
	}
	hp.mu.Lock()
	loss := hp.lossEWMA
	if hp.rxLossHasSample.Load() && hp.rxRawLossEWMA > loss {
		loss = hp.rxRawLossEWMA
	}
	if hp.peerRawLossValid && !hp.peerRawLastAt.IsZero() && time.Since(hp.peerRawLastAt) <= 15*time.Second && hp.peerRawLoss > loss {
		loss = hp.peerRawLoss
	} else if !hp.recentPeerRawAt.IsZero() && time.Since(hp.recentPeerRawAt) <= 2*time.Minute && hp.recentPeerRawLoss > loss {
		loss = hp.recentPeerRawLoss
	}
	congested := hp.congested
	capBps := hp.knownWireCapBps
	if capBps <= 0 {
		capBps = hp.effectiveTargetBps
	}
	srttMs := hp.lastSRTTMs
	if srttMs <= 0 {
		srttMs = hp.minSRTTMs
	}
	hp.mu.Unlock()
	if congested || loss < 0.02 || (capBps > 0 && capBps < 150.0*1_000_000.0/8.0) {
		return false, stripeReinjectStallAge
	}
	minAge := stripeReinjectStallAge
	if srttMs > 0 {
		if rttAge := time.Duration(srttMs)*2*time.Millisecond + 60*time.Millisecond; rttAge > minAge {
			minAge = rttAge
		}
	}
	return true, minAge
}

// InteractiveDupPolicy returns whether tiny initial handshake/request chunks (seq <= 2,
// <= stripeDupFirstMaxSize) should be cross-stripe duplicated on lossy links. Unlike
// bulk stall reinjection, this consumes negligible bandwidth (<4 KiB per new stream) and
// therefore stays enabled on narrow/asymmetric uplinks (e.g. 50-60 Mbps home broadband).
func (p *PacedPacketConn) InteractiveDupPolicy(addr net.Addr) bool {
	if addr == nil {
		return false
	}
	p.peersMu.RLock()
	hp := p.hosts[hostKey(addr)]
	p.peersMu.RUnlock()
	if hp == nil {
		return false
	}
	hp.mu.Lock()
	loss := hp.lossEWMA
	if hp.rxLossHasSample.Load() && hp.rxRawLossEWMA > loss {
		loss = hp.rxRawLossEWMA
	}
	if hp.peerRawLossValid && !hp.peerRawLastAt.IsZero() && time.Since(hp.peerRawLastAt) <= 15*time.Second && hp.peerRawLoss > loss {
		loss = hp.peerRawLoss
	} else if !hp.recentPeerRawAt.IsZero() && time.Since(hp.recentPeerRawAt) <= 5*time.Minute && hp.recentPeerRawLoss > loss {
		loss = hp.recentPeerRawLoss
	}
	congested := hp.congested
	hp.mu.Unlock()
	return !congested && loss >= 0.02
}

// SeedHostRXLoss initializes rxRawLossEWMA from recent persistent node memory
// when no live RX sample has been gathered yet.
func (p *PacedPacketConn) SeedHostRXLoss(addr net.Addr, lossRatio float64) {
	if addr == nil {
		return
	}
	if lossRatio < 0 {
		lossRatio = 0
	}
	if lossRatio > 0.80 {
		lossRatio = 0.80
	}
	now := time.Now()
	p.peersMu.Lock()
	hp := p.getHostLocked(addr, now)
	p.peersMu.Unlock()
	hp.mu.Lock()
	if !hp.rxLossHasSample.Load() {
		hp.rxRawLossEWMA = lossRatio
		hp.rxLossSeeded = true
		hp.rxLossHasSample.Store(true)
	}
	hp.mu.Unlock()
	if lossRatio >= 0.045 && p.sharedHosts != nil {
		p.sharedHosts.notifyStripeHint()
	}
}

// HostObservedLossPct returns the rounded pre-FEC downlink loss percentage (0..100)
// observed for addr, if enough packets have been sampled.
func (p *PacedPacketConn) HostObservedLossPct(addr net.Addr) (int, bool) {
	if addr == nil {
		return 0, false
	}
	p.peersMu.RLock()
	hp := p.hosts[hostKey(addr)]
	p.peersMu.RUnlock()
	if hp == nil || !hp.rxLossHasSample.Load() {
		return 0, false
	}
	hp.mu.Lock()
	loss := hp.rxRawLossEWMA
	hp.mu.Unlock()
	pct := int(loss*100 + 0.5)
	if pct < 0 {
		pct = 0
	}
	if pct > 100 {
		pct = 100
	}
	return pct, true
}
