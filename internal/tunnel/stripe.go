package tunnel

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// StripeMagic is the leading byte on a smux stream identifying a striped pipe.
	// Standard un-striped streams begin with socks5.ProtoVer (0x01), preserving full backwards compatibility.
	StripeMagic byte = 0x02

	stripeHeaderLen    = 11 // 1B magic + 8B flowID + 1B count + 1B pipeIdx
	stripeChunkHdrLen  = 8  // 4B seq + 4B payload len (0 = FIN, 0xFFFFFFFF = RST)
	stripeChunkRST     = uint32(0xFFFFFFFF)
	stripeChunkSize    = 64 * 1024 // 1:1 aligned with socks5/vless 64 KiB relay buffer
	stripeFrameBufSize = stripeChunkHdrLen + stripeChunkSize
	stripeMaxChunkSize = 256 * 1024
	stripePipeQueueLen = 16               // 16 * 64 KiB = 1 MiB queued per pipe
	stripeMaxReorderB  = 32 * 1024 * 1024 // 32 MiB out-of-order reassembly cap
	stripeMinReorderB  = 1 * 1024 * 1024  // 1 MiB contracted cap when reader stalls / memory pressure
	stripeInitReorderB = 8 * 1024 * 1024  // 8 MiB default starting cap
	stripeLASInfancyB      = 64 * 1024 // <64 KiB RTT-decayed attained bytes -> interactive LAS chunking
	stripeLASChunkSize     = 16 * 1024
	stripeDupFirstMaxSize  = 4 * 1024 // <=4 KiB initial request/ClientHello/DNS dual-pipe dup on lossy links
	stripeMaxPipes     = 8

	stripeReinjectMinInFlight = 256
	stripeReinjectStallAge    = 120 * time.Millisecond
)

var (
	stripeOrphanTTL          = 5 * time.Second
	errStripeClosed          = errors.New("striped connection closed")
	errStripeProto           = errors.New("invalid striped chunk header")
	ErrStreamReset           = errors.New("stream reset by peer")
	globalStripeReorderBytes atomic.Int64
)

func globalStripeBudgetBytes() int64 {
	lim := debug.SetMemoryLimit(-1)
	if lim <= 0 || lim >= 1<<50 {
		return 128 << 20
	}
	b := lim / 3
	if b < 64<<20 {
		return 64 << 20
	}
	if b > 256<<20 {
		return 256 << 20
	}
	return b
}

type stripeChunk struct {
	frame      []byte // [4B seq][4B len][payload...]; len==0 means FIN
	fin        bool
	reinjected bool
	ref        *stripeFrameRef
}

type stripeFrameRef struct {
	frame      []byte
	sentAtNs   int64
	reinjected atomic.Bool
	refs       atomic.Int32
}

func newStripeFrameRef(frame []byte) *stripeFrameRef {
	r := &stripeFrameRef{frame: frame}
	r.refs.Store(1)
	return r
}

func (r *stripeFrameRef) retain() {
	r.refs.Add(1)
}

func (r *stripeFrameRef) release() {
	if r != nil && r.refs.Add(-1) == 0 {
		putStripeFrame(r.frame)
	}
}

var stripeFramePool = sync.Pool{
	New: func() any {
		b := make([]byte, stripeFrameBufSize)
		return &b
	},
}

var stripeRxPool = sync.Pool{
	New: func() any {
		b := make([]byte, stripeChunkSize)
		return &b
	},
}

func getStripeFrame(payloadLen int) []byte {
	total := stripeChunkHdrLen + payloadLen
	if total <= stripeFrameBufSize {
		bp := stripeFramePool.Get().(*[]byte)
		return (*bp)[:total]
	}
	return make([]byte, total)
}

func putStripeFrame(b []byte) {
	if cap(b) == stripeFrameBufSize {
		full := b[:stripeFrameBufSize]
		stripeFramePool.Put(&full)
	}
}

func getStripeRxBuf(n int) []byte {
	if n <= stripeChunkSize {
		bp := stripeRxPool.Get().(*[]byte)
		return (*bp)[:n]
	}
	return make([]byte, n)
}

func putStripeRxBuf(b []byte) {
	if cap(b) == stripeChunkSize {
		full := b[:stripeChunkSize]
		stripeRxPool.Put(&full)
	}
}

func writeStripePipeHeader(w io.Writer, flowID uint64, count, idx uint8) error {
	var hdr [stripeHeaderLen]byte
	hdr[0] = StripeMagic
	binary.BigEndian.PutUint64(hdr[1:9], flowID)
	hdr[9] = count
	hdr[10] = idx
	_, err := w.Write(hdr[:])
	return err
}

func readStripePipeHeaderRest(r io.Reader) (flowID uint64, count, idx uint8, err error) {
	var rest [stripeHeaderLen - 1]byte
	if _, err = io.ReadFull(r, rest[:]); err != nil {
		return 0, 0, 0, err
	}
	flowID = binary.BigEndian.Uint64(rest[0:8])
	count = rest[8]
	idx = rest[9]
	if count < 2 || count > stripeMaxPipes || idx >= count {
		return 0, 0, 0, fmt.Errorf("invalid stripe header count=%d idx=%d", count, idx)
	}
	return flowID, count, idx, nil
}

func randomFlowID() uint64 {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return binary.BigEndian.Uint64(b[:])
}

// PipeMetrics captures lock-free per-pipe path telemetry used by StripedConn's
// ECF (Earliest Completion First) / BLEST-style multipath scheduler.
type PipeMetrics struct {
	InFlight int     // unacked KCP segments currently in flight on this pipe
	SRTTMs   int32   // smoothed RTT of this pipe's KCP session in milliseconds (0 if unknown)
	DelivBps float64 // recent ACKed/delivered throughput on this pipe in bytes/s (0 if unknown)
	LossRate float64 // recent loss/retransmit ratio on this pipe in [0, 1]
	Stalled  bool    // true if pipe is DeadLink or experiencing severe retransmission stall
}

// StripedConn bonds N independent net.Conn pipes (typically N smux streams on N
// separate FakeTCP+KCP sessions) into a single ordered, reliable net.Conn.
// This multiplies single-thread TCP throughput on high-loss links by eliminating
// single-KCP-session Head-of-Line stalls.
type StripedConn struct {
	pipes          []net.Conn
	loadFns        []func() int
	metricFns      []func() PipeMetrics
	txChs          []chan stripeChunk
	txReady        chan struct{}
	reinject       atomic.Bool
	reinjectPolicy atomic.Pointer[func() (bool, time.Duration)]
	dupPolicy      atomic.Pointer[func() bool]

	headMu     sync.Mutex
	pipeHeads  []*stripeFrameRef // latest non-FIN chunk dispatched on each pipe (for MPTCP-style stall reinject)
	lastChkNs  atomic.Int64
	reinjCount atomic.Uint64

	writeMu       sync.Mutex
	txSeq         uint32
	txClosed      bool
	rrCursor      int
	attainedBytes atomic.Uint64
	lastWriteNs   atomic.Int64

	txFlushMu   sync.Mutex
	txFlushCond *sync.Cond
	txPending   int
	txAborted   bool

	rxMu           sync.Mutex
	rxCond         *sync.Cond
	rxMap          map[uint32][]byte
	rxBuffered     int
	rxNext         uint32
	rxCur          []byte
	rxCurPool      []byte
	rxHasEOF       bool
	rxEOFSeq       uint32
	rxHasRST       bool
	rxRSTSeq       uint32
	rxReadWinBytes uint64
	rxReadWinNs    int64
	rxReadRateBps  float64
	lastReadNs     int64
	rxErr          error
	rxClosed       bool
	activeReaders  int

	closeMu sync.Mutex
	closed  bool
	doneCh  chan struct{}
}

func NewStripedConn(pipes []net.Conn) *StripedConn {
	return NewStripedConnWithLoad(pipes, nil)
}

func NewStripedConnWithLoad(pipes []net.Conn, loadFns []func() int) *StripedConn {
	return NewStripedConnWithMetrics(pipes, loadFns, nil)
}

func NewStripedConnWithMetrics(pipes []net.Conn, loadFns []func() int, metricFns []func() PipeMetrics) *StripedConn {
	n := len(pipes)
	sc := &StripedConn{
		pipes:         pipes,
		loadFns:       loadFns,
		metricFns:     metricFns,
		txChs:         make([]chan stripeChunk, n),
		txReady:       make(chan struct{}, n),
		pipeHeads:     make([]*stripeFrameRef, n),
		rxMap:         make(map[uint32][]byte, 64),
		activeReaders: n,
		doneCh:        make(chan struct{}),
	}
	sc.rxCond = sync.NewCond(&sc.rxMu)
	sc.txFlushCond = sync.NewCond(&sc.txFlushMu)

	for i := 0; i < n; i++ {
		sc.txChs[i] = make(chan stripeChunk, stripePipeQueueLen)
		go sc.writePipeLoop(i, pipes[i], sc.txChs[i])
		go sc.readPipeLoop(pipes[i])
	}
	return sc
}

// SetReinject enables or disables MPTCP-style opportunistic head-of-line chunk
// reinjection across healthy sibling pipes when one pipe stalls under burst loss.
// Only enable when the remote peer supports stale-duplicate seq discard.
func (sc *StripedConn) SetReinject(enable bool) {
	sc.reinject.Store(enable)
}

// SetReinjectPolicy attaches an optional dynamic gate returning whether
// opportunistic reinjection is allowed right now and the RTT-scaled minimum stall age.
func (sc *StripedConn) SetReinjectPolicy(fn func() (allow bool, minStallAge time.Duration)) {
	if fn == nil {
		sc.reinjectPolicy.Store(nil)
		return
	}
	sc.reinjectPolicy.Store(&fn)
}

// SetInteractiveDupPolicy attaches an optional dynamic gate for duplicating tiny
// initial handshake/request chunks (seq <= 2, <= stripeDupFirstMaxSize) across a
// sibling stripe on lossy links without requiring high bulk uplink capacity.
func (sc *StripedConn) SetInteractiveDupPolicy(fn func() bool) {
	if fn == nil {
		sc.dupPolicy.Store(nil)
		return
	}
	sc.dupPolicy.Store(&fn)
}

// ReinjectCount returns how many stalled chunks were opportunistically reinjected.
func (sc *StripedConn) ReinjectCount() uint64 {
	return sc.reinjCount.Load()
}

func (sc *StripedConn) decTxPending() {
	sc.txFlushMu.Lock()
	sc.txPending--
	if sc.txPending <= 0 {
		sc.txFlushCond.Broadcast()
	}
	sc.txFlushMu.Unlock()
}

func (sc *StripedConn) writePipeLoop(pipeIdx int, pipe net.Conn, ch chan stripeChunk) {
	for {
		select {
		case <-sc.doneCh:
			return
		case chunk, ok := <-ch:
			if !ok {
				return
			}
			// Notify writers a queue slot opened up.
			select {
			case sc.txReady <- struct{}{}:
			default:
			}
			// Track latest non-FIN chunk on this pipe for zero-copy stall reinjection.
			if !chunk.fin && !chunk.reinjected && chunk.ref != nil && sc.reinject.Load() {
				chunk.ref.sentAtNs = time.Now().UnixNano()
				chunk.ref.retain()
				sc.headMu.Lock()
				old := sc.pipeHeads[pipeIdx]
				sc.pipeHeads[pipeIdx] = chunk.ref
				sc.headMu.Unlock()
				old.release()
			}
			_, err := pipe.Write(chunk.frame)
			if chunk.ref != nil {
				chunk.ref.release()
			} else {
				putStripeFrame(chunk.frame)
			}
			sc.decTxPending()
			if err != nil {
				sc.fail(err)
				return
			}
		}
	}
}

func (sc *StripedConn) addRxBufferedLocked(delta int) {
	if delta == 0 {
		return
	}
	sc.rxBuffered += delta
	globalStripeReorderBytes.Add(int64(delta))
}

func (sc *StripedConn) maxReorderBytesLocked(nowNs int64) int {
	if globalStripeReorderBytes.Load() > (globalStripeBudgetBytes()*3)/4 {
		return stripeMinReorderB
	}
	if sc.lastReadNs > 0 && nowNs-sc.lastReadNs > int64(1500*time.Millisecond) {
		return stripeMinReorderB
	}
	capB := stripeInitReorderB
	if sc.rxReadRateBps > 0 {
		if paced := int(sc.rxReadRateBps); paced > capB {
			capB = paced
		}
	}
	if capB > stripeMaxReorderB {
		capB = stripeMaxReorderB
	}
	return capB
}

func (sc *StripedConn) decayedAttainedLocked(nowNs int64) uint64 {
	cur := sc.attainedBytes.Load()
	prev := sc.lastWriteNs.Load()
	if cur > 0 && prev > 0 && nowNs > prev {
		shifts := uint((nowNs - prev) / 100_000_000)
		if shifts >= 16 {
			cur = 0
		} else {
			cur >>= shifts
		}
	}
	return cur
}

func (sc *StripedConn) readPipeLoop(pipe net.Conn) {
	var hdr [stripeChunkHdrLen]byte
	for {
		if _, err := io.ReadFull(pipe, hdr[:]); err != nil {
			sc.onPipeReadExit(err)
			return
		}
		seq := binary.BigEndian.Uint32(hdr[0:4])
		plen := binary.BigEndian.Uint32(hdr[4:8])
		if plen == stripeChunkRST {
			sc.rxMu.Lock()
			if !sc.rxHasRST || int32(seq-sc.rxRSTSeq) < 0 {
				sc.rxHasRST = true
				sc.rxRSTSeq = seq
			}
			sc.rxCond.Broadcast()
			sc.rxMu.Unlock()
			continue
		}
		if plen > stripeMaxChunkSize {
			sc.onPipeReadExit(errStripeProto)
			return
		}
		if plen == 0 {
			sc.rxMu.Lock()
			if !sc.rxHasEOF || int32(seq-sc.rxEOFSeq) < 0 {
				sc.rxHasEOF = true
				sc.rxEOFSeq = seq
			}
			sc.rxCond.Broadcast()
			sc.rxMu.Unlock()
			continue
		}

		buf := getStripeRxBuf(int(plen))
		if _, err := io.ReadFull(pipe, buf); err != nil {
			putStripeRxBuf(buf)
			sc.onPipeReadExit(err)
			return
		}

		sc.rxMu.Lock()
		// Backpressure out-of-order future chunks while NEVER blocking rxNext (deadlock-free).
		for sc.rxBuffered >= sc.maxReorderBytesLocked(time.Now().UnixNano()) && seq != sc.rxNext && !sc.rxClosed && sc.rxErr == nil {
			sc.rxCond.Wait()
		}
		if sc.rxClosed || sc.rxErr != nil {
			sc.rxMu.Unlock()
			putStripeRxBuf(buf)
			return
		}
		if int32(seq-sc.rxNext) < 0 {
			// Stale duplicate already delivered via a faster sibling pipe (opportunistic reinject).
			putStripeRxBuf(buf)
		} else if _, dup := sc.rxMap[seq]; !dup {
			sc.rxMap[seq] = buf
			sc.addRxBufferedLocked(len(buf))
		} else {
			putStripeRxBuf(buf)
		}
		sc.rxCond.Broadcast()
		sc.rxMu.Unlock()
	}
}

func (sc *StripedConn) maybeReinjectStalledPipe(bestIdx int, bestInFlight int) {
	if !sc.reinject.Load() || sc.loadFns == nil || len(sc.pipes) < 2 {
		return
	}
	stallAge := stripeReinjectStallAge
	if fnPtr := sc.reinjectPolicy.Load(); fnPtr != nil && *fnPtr != nil {
		allow, minAge := (*fnPtr)()
		if !allow {
			return
		}
		if minAge > stallAge {
			stallAge = minAge
		}
	}
	nowNs := time.Now().UnixNano()
	if sc.decayedAttainedLocked(nowNs) < stripeLASInfancyB {
		stallAge = (stallAge * 7) / 10
	}
	if len(sc.txChs[bestIdx]) >= stripePipeQueueLen/2 {
		return
	}
	prevChk := sc.lastChkNs.Load()
	if nowNs-prevChk < int64(40*time.Millisecond) {
		return
	}
	if !sc.lastChkNs.CompareAndSwap(prevChk, nowNs) {
		return
	}

	// Find any sibling pipe whose KCP in-flight backlog has spiked sharply above the
	// healthiest pipe while its head chunk has remained un-advanced for >= stallAge.
	// Also rescue interactive (<256 KiB) or explicitly stalled pipes whose small
	// webpage/API chunks never reach the bulk 256-segment threshold.
	interactiveFlow := sc.decayedAttainedLocked(nowNs) < 256*1024
	for i := range sc.pipes {
		if i == bestIdx || i >= len(sc.loadFns) || sc.loadFns[i] == nil {
			continue
		}
		inFlight := sc.loadFns[i]()
		bulkStalled := inFlight >= stripeReinjectMinInFlight && inFlight >= bestInFlight*3+128
		pipeStalled := false
		if sc.metricFns != nil && i < len(sc.metricFns) && sc.metricFns[i] != nil {
			pipeStalled = sc.metricFns[i]().Stalled
		}
		interactiveStalled := inFlight >= 4 && bestInFlight <= 32 && (pipeStalled || (interactiveFlow && inFlight >= bestInFlight*2+8))
		if !bulkStalled && !interactiveStalled {
			continue
		}
		sc.headMu.Lock()
		ref := sc.pipeHeads[i]
		if ref != nil && !ref.reinjected.Load() && (nowNs-ref.sentAtNs) >= int64(stallAge) {
			if ref.reinjected.CompareAndSwap(false, true) {
				// Transfer pipeHeads[i]'s ownership reference directly to txChs[bestIdx].
				sc.pipeHeads[i] = nil
				sc.headMu.Unlock()
				// Hand off a duplicate onto the healthiest sibling pipe (non-blocking).
				sc.txFlushMu.Lock()
				if sc.txAborted {
					sc.txFlushMu.Unlock()
					ref.release()
					return
				}
				sc.txPending++
				sc.txFlushMu.Unlock()
				select {
				case sc.txChs[bestIdx] <- stripeChunk{frame: ref.frame, reinjected: true, ref: ref}:
					sc.reinjCount.Add(1)
				default:
					ref.release()
					sc.decTxPending()
				}
				return
			}
		}
		sc.headMu.Unlock()
	}
}

func (sc *StripedConn) pickLeastLoadedPipe() int {
	return sc.pickPipeForChunk(stripeChunkSize, false)
}

// pickPipeForChunk selects the optimal pipe for a chunk of chunkBytes using
// Earliest Completion First (ECF) + BLEST-style Head-of-Line avoidance when
// per-pipe path telemetry (SRTT, delivery rate, loss) is available, falling back
// to in-flight + queue-depth balancing when metrics are absent or unseeded.
func (sc *StripedConn) pickPipeForChunk(chunkBytes int, interactive bool) int {
	n := len(sc.txChs)
	if chunkBytes <= 0 {
		chunkBytes = stripeChunkSize
	}

	if sc.metricFns != nil && n >= 2 {
		var mets [stripeMaxPipes]PipeMetrics
		var qLens [stripeMaxPipes]int
		hasRTT := false
		minSRTT := int32(0)
		maxDeliv := 0.0
		for i := 0; i < n && i < stripeMaxPipes; i++ {
			qLens[i] = len(sc.txChs[i])
			if i < len(sc.metricFns) && sc.metricFns[i] != nil {
				m := sc.metricFns[i]()
				mets[i] = m
				if m.SRTTMs > 0 {
					hasRTT = true
					if !m.Stalled && (minSRTT == 0 || m.SRTTMs < minSRTT) {
						minSRTT = m.SRTTMs
					}
				}
				if !m.Stalled && m.DelivBps > maxDeliv {
					maxDeliv = m.DelivBps
				}
			}
		}
		if hasRTT {
			if minSRTT <= 0 {
				for i := 0; i < n && i < stripeMaxPipes; i++ {
					if mets[i].SRTTMs > 0 && (minSRTT == 0 || mets[i].SRTTMs < minSRTT) {
						minSRTT = mets[i].SRTTMs
					}
				}
			}
			minLoss := 1.0
			for i := 0; i < n && i < stripeMaxPipes; i++ {
				if !mets[i].Stalled && mets[i].LossRate < minLoss {
					minLoss = mets[i].LossRate
				}
			}
			if minLoss > 0.50 {
				minLoss = 0.0
			}
			const minEstRateBps = 2.0 * 1024.0 * 1024.0
			refRate := maxDeliv
			if refRate < minEstRateBps {
				refRate = minEstRateBps
			}
			bestAvailIdx := -1
			bestAvailEst := 1e18
			bestAvailInFlight := 0
			bestAllIdx := -1
			bestAllEst := 1e18

			for step := 0; step < n; step++ {
				i := (sc.rrCursor + step) % n
				m := mets[i]
				srtt := float64(m.SRTTMs)
				if srtt <= 0 {
					srtt = float64(minSRTT)
					if srtt <= 0 {
						srtt = 50.0
					}
				}
				loss := m.LossRate
				if loss < 0 {
					loss = 0
				} else if loss > 0.50 {
					loss = 0.50
				}
				lossMult := 1.0 + 3.0*loss

				var estMs float64
				if interactive {
					// MinRTT preference for latency-sensitive interactive infancy (<64 KiB).
					estMs = srtt*lossMult + float64(m.InFlight)*0.5 + float64(qLens[i])*10.0
				} else {
					// Avoid ECF self-starvation: an unloaded sibling pipe (InFlight < 16 && qLen == 0)
					// has decayed DelivBps only because it was idle, NOT because it is slow.
					// Likewise, comparable-RTT/loss healthy siblings share refRate so all healthy
					// stripes receive balanced parallel load; individual DelivBps is only used to
					// penalize an actively loaded pipe whose RTT or loss is genuinely degraded.
					comparable := !m.Stalled &&
						(minSRTT <= 0 || m.SRTTMs <= (minSRTT*135)/100+25) &&
						loss <= minLoss+0.05
					unloaded := m.InFlight < 16 && qLens[i] == 0
					var rate float64
					if comparable {
						rate = refRate
					} else if unloaded {
						scaled := refRate
						if srtt > 0 && minSRTT > 0 {
							scaled = refRate * (float64(minSRTT) / srtt)
						}
						if m.DelivBps > scaled {
							scaled = m.DelivBps
						}
						if scaled < 256.0*1024.0 {
							scaled = 256.0 * 1024.0
						}
						rate = scaled
					} else {
						rate = m.DelivBps
						if rate < 256.0*1024.0 {
							if srtt > 0 && minSRTT > 0 {
								rate = refRate * (float64(minSRTT) / srtt)
							}
							if rate < 256.0*1024.0 {
								rate = 256.0 * 1024.0
							}
						}
					}
					queueBytes := float64(m.InFlight)*1350.0 + float64(qLens[i])*float64(stripeChunkSize) + float64(chunkBytes)
					estMs = srtt + (queueBytes/rate)*1000.0*lossMult
				}
				if m.Stalled {
					estMs += 2000.0
				}
				if estMs < bestAllEst {
					bestAllEst = estMs
					bestAllIdx = i
				}
				if qLens[i] < stripePipeQueueLen && estMs < bestAvailEst {
					bestAvailEst = estMs
					bestAvailIdx = i
					bestAvailInFlight = m.InFlight
				}
			}

			// BLEST-style HoL avoidance: if the overall fastest pipe is temporarily full
			// and the best available alternative is dramatically slower in both RTT and
			// projected completion time, wait briefly for the fast pipe instead of
			// inducing a receiver-side Head-of-Line stall.
			if bestAvailIdx >= 0 && bestAllIdx >= 0 && bestAvailIdx != bestAllIdx && qLens[bestAllIdx] >= stripePipeQueueLen && !mets[bestAllIdx].Stalled {
				fastRTT := mets[bestAllIdx].SRTTMs
				slowRTT := mets[bestAvailIdx].SRTTMs
				if fastRTT > 0 && slowRTT > (fastRTT*180)/100+60 && bestAvailEst > bestAllEst+80.0 {
					return -1
				}
			}

			if bestAvailIdx >= 0 {
				sc.rrCursor = (bestAvailIdx + 1) % n
				sc.maybeReinjectStalledPipe(bestAvailIdx, bestAvailInFlight)
			}
			return bestAvailIdx
		}
	}

	bestIdx := -1
	bestScore := int(^uint(0) >> 1)
	bestInFlight := 0
	for step := 0; step < n; step++ {
		i := (sc.rrCursor + step) % n
		l := len(sc.txChs[i])
		if l >= stripePipeQueueLen {
			continue
		}
		// Weight each queued 64 KiB chunk as ~48 KCP segments plus real-time KCP in-flight packets.
		inFlight := 0
		if sc.loadFns != nil && i < len(sc.loadFns) && sc.loadFns[i] != nil {
			inFlight = sc.loadFns[i]()
		}
		score := l*48 + inFlight
		if score < bestScore {
			bestScore = score
			bestIdx = i
			bestInFlight = inFlight
			if score == 0 {
				break
			}
		}
	}
	if bestIdx >= 0 {
		sc.rrCursor = (bestIdx + 1) % n
		sc.maybeReinjectStalledPipe(bestIdx, bestInFlight)
	}
	return bestIdx
}

func (sc *StripedConn) releaseChunk(chunk stripeChunk) {
	if chunk.ref != nil {
		chunk.ref.release()
	} else {
		putStripeFrame(chunk.frame)
	}
}

func (sc *StripedConn) pickAltIdlePipe(exclude int) int {
	bestIdx := -1
	bestScore := int(^uint(0) >> 1)
	for i := range sc.txChs {
		l := len(sc.txChs[i])
		if i == exclude || l >= stripePipeQueueLen {
			continue
		}
		score := l * 48
		if sc.loadFns != nil && i < len(sc.loadFns) && sc.loadFns[i] != nil {
			score += sc.loadFns[i]()
		}
		if score < bestScore {
			bestScore = score
			bestIdx = i
		}
	}
	return bestIdx
}

func (sc *StripedConn) enqueueChunk(chunk stripeChunk, dupIfLossy bool, interactive bool) error {
	sc.txFlushMu.Lock()
	if sc.txAborted {
		sc.txFlushMu.Unlock()
		sc.releaseChunk(chunk)
		return errStripeClosed
	}
	sc.txPending++
	sc.txFlushMu.Unlock()

	chunkPayloadLen := len(chunk.frame) - stripeChunkHdrLen
	for {
		select {
		case <-sc.doneCh:
			sc.releaseChunk(chunk)
			sc.decTxPending()
			return errStripeClosed
		default:
		}
		idx := sc.pickPipeForChunk(chunkPayloadLen, interactive)
		if idx >= 0 {
			if dupIfLossy && chunk.ref != nil && len(sc.pipes) >= 2 && sc.reinject.Load() {
				allow := true
				if dpPtr := sc.dupPolicy.Load(); dpPtr != nil && *dpPtr != nil {
					allow = (*dpPtr)()
				} else if fnPtr := sc.reinjectPolicy.Load(); fnPtr != nil && *fnPtr != nil {
					allow, _ = (*fnPtr)()
				}
				if allow {
					if altIdx := sc.pickAltIdlePipe(idx); altIdx >= 0 {
						chunk.ref.retain()
						sc.txFlushMu.Lock()
						canDup := !sc.txAborted
						if canDup {
							sc.txPending++
						}
						sc.txFlushMu.Unlock()
						if canDup {
							select {
							case sc.txChs[altIdx] <- stripeChunk{frame: chunk.ref.frame, reinjected: true, ref: chunk.ref}:
								sc.reinjCount.Add(1)
							default:
								chunk.ref.release()
								sc.decTxPending()
							}
						} else {
							chunk.ref.release()
						}
					}
				}
			}
			select {
			case sc.txChs[idx] <- chunk:
				return nil
			case <-sc.doneCh:
				sc.releaseChunk(chunk)
				sc.decTxPending()
				return errStripeClosed
			default:
			}
		}
		select {
		case <-sc.txReady:
		case <-sc.doneCh:
			sc.releaseChunk(chunk)
			sc.decTxPending()
			return errStripeClosed
		}
	}
}

func (sc *StripedConn) Write(p []byte) (int, error) {
	sc.writeMu.Lock()
	defer sc.writeMu.Unlock()
	if sc.txClosed {
		return 0, errStripeClosed
	}
	nowNs := time.Now().UnixNano()
	attained := sc.decayedAttainedLocked(nowNs)
	sc.lastWriteNs.Store(nowNs)
	written := 0
	for len(p) > 0 {
		maxChunk := stripeChunkSize
		if attained < stripeLASInfancyB {
			maxChunk = stripeLASChunkSize
		}
		n := len(p)
		if n > maxChunk {
			n = maxChunk
		}
		frame := getStripeFrame(n)
		seq := sc.txSeq
		sc.txSeq++
		binary.BigEndian.PutUint32(frame[0:4], seq)
		binary.BigEndian.PutUint32(frame[4:8], uint32(n))
		copy(frame[stripeChunkHdrLen:], p[:n])
		var ref *stripeFrameRef
		// Duplicate the first 3 tiny chunks (seq 0..2: stream header + TLS ClientHello /
		// DNS query / HTTP GET on client, or TLS ServerHello / cert flight on server) across
		// a sibling stripe on lossy links to eliminate multi-second handshake/TTFB RTO stalls.
		dupFirst := seq <= 2 && n <= stripeDupFirstMaxSize && len(sc.pipes) >= 2 && sc.reinject.Load()
		if (sc.reinject.Load() && sc.loadFns != nil && len(sc.pipes) >= 2) || dupFirst {
			ref = newStripeFrameRef(frame)
		}
		interactive := attained < stripeLASInfancyB
		if err := sc.enqueueChunk(stripeChunk{frame: frame, ref: ref}, dupFirst, interactive); err != nil {
			return written, err
		}
		attained += uint64(n)
		sc.attainedBytes.Store(attained)
		written += n
		p = p[n:]
	}
	return written, nil
}

// CloseWrite sends an ordered EOF marker and waits for all queued chunks and
// the FIN frame to be handed to the underlying pipes, without closing reads.
func (sc *StripedConn) CloseWrite() error {
	sc.writeMu.Lock()
	defer sc.writeMu.Unlock()
	if sc.txClosed {
		return nil
	}
	sc.txClosed = true
	seq := sc.txSeq
	sc.txSeq++
	frame := getStripeFrame(0)
	binary.BigEndian.PutUint32(frame[0:4], seq)
	binary.BigEndian.PutUint32(frame[4:8], 0)
	if err := sc.enqueueChunk(stripeChunk{frame: frame, fin: true}, false, false); err != nil {
		return err
	}
	// Wait until all queued chunks + FIN are flushed to the underlying pipes (or Close() aborts).
	sc.txFlushMu.Lock()
	for sc.txPending > 0 && !sc.txAborted {
		sc.txFlushCond.Wait()
	}
	sc.txFlushMu.Unlock()
	return nil
}

// CloseWithReset emits an ordered RST marker (0xFFFFFFFF) after previously queued
// chunks (so buffered upstream error bodies remain readable before ErrStreamReset),
// waits briefly (<=50ms) for flush, and closes the striped connection.
func (sc *StripedConn) CloseWithReset() error {
	sc.writeMu.Lock()
	if !sc.txClosed {
		sc.txClosed = true
		seq := sc.txSeq
		sc.txSeq++
		frame := getStripeFrame(0)
		binary.BigEndian.PutUint32(frame[0:4], seq)
		binary.BigEndian.PutUint32(frame[4:8], stripeChunkRST)
		if sc.enqueueChunk(stripeChunk{frame: frame, fin: true}, false, false) == nil {
			timer := time.AfterFunc(50*time.Millisecond, func() {
				sc.txFlushMu.Lock()
				sc.txAborted = true
				sc.txFlushCond.Broadcast()
				sc.txFlushMu.Unlock()
			})
			sc.txFlushMu.Lock()
			for sc.txPending > 0 && !sc.txAborted {
				sc.txFlushCond.Wait()
			}
			sc.txFlushMu.Unlock()
			timer.Stop()
		}
	}
	sc.writeMu.Unlock()
	return sc.Close()
}

func (sc *StripedConn) recordReadLocked(n int) {
	nowNs := time.Now().UnixNano()
	sc.lastReadNs = nowNs
	if sc.rxReadWinNs == 0 {
		sc.rxReadWinNs = nowNs
	}
	sc.rxReadWinBytes += uint64(n)
	if dt := nowNs - sc.rxReadWinNs; dt >= 250_000_000 {
		rate := float64(sc.rxReadWinBytes) / (float64(dt) / 1e9)
		if sc.rxReadRateBps == 0 {
			sc.rxReadRateBps = rate
		} else {
			sc.rxReadRateBps = 0.70*sc.rxReadRateBps + 0.30*rate
		}
		sc.rxReadWinBytes = 0
		sc.rxReadWinNs = nowNs
	}
}

func (sc *StripedConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	sc.rxMu.Lock()
	defer sc.rxMu.Unlock()

	for {
		if len(sc.rxCur) > 0 {
			n := copy(p, sc.rxCur)
			sc.rxCur = sc.rxCur[n:]
			if len(sc.rxCur) == 0 && sc.rxCurPool != nil {
				putStripeRxBuf(sc.rxCurPool)
				sc.rxCurPool = nil
			}
			sc.recordReadLocked(n)
			return n, nil
		}
		if chunk, ok := sc.rxMap[sc.rxNext]; ok {
			delete(sc.rxMap, sc.rxNext)
			sc.addRxBufferedLocked(-len(chunk))
			sc.rxNext++
			sc.rxCond.Broadcast()
			n := copy(p, chunk)
			if n < len(chunk) {
				sc.rxCur = chunk[n:]
				sc.rxCurPool = chunk
			} else {
				putStripeRxBuf(chunk)
			}
			sc.recordReadLocked(n)
			return n, nil
		}
		if sc.rxHasRST && sc.rxNext == sc.rxRSTSeq {
			return 0, ErrStreamReset
		}
		if sc.rxHasEOF && sc.rxNext == sc.rxEOFSeq {
			return 0, io.EOF
		}
		if sc.rxErr != nil {
			return 0, sc.rxErr
		}
		if sc.rxClosed {
			return 0, io.EOF
		}
		sc.rxCond.Wait()
	}
}

func (sc *StripedConn) onPipeReadExit(err error) {
	abruptAbort := false
	sc.rxMu.Lock()
	sc.activeReaders--
	if sc.rxErr == nil {
		if errors.Is(err, io.EOF) {
			// A single pipe hitting EOF must NOT abort chunks still in flight on sibling pipes.
			// When every pipe has exited without an explicit FIN or RST:
			// - If future chunks remain buffered, signal ErrUnexpectedEOF.
			// - If no ordered FIN was ever sent, the remote peer closed abruptly (e.g. client
			//   cancelled an HTTP download) rather than half-closing via CloseWrite(); signal
			//   ErrStreamReset and abort local TX immediately so upstream origin writes stop
			//   pumping zombie bytes across the WAN.
			if sc.activeReaders <= 0 {
				if sc.rxHasRST {
					if _, hasNext := sc.rxMap[sc.rxNext]; !hasNext {
						sc.rxErr = ErrStreamReset
					}
					abruptAbort = true
				} else if !sc.rxHasEOF {
					if len(sc.rxMap) > 0 {
						sc.rxErr = io.ErrUnexpectedEOF
					} else {
						sc.rxErr = ErrStreamReset
					}
					abruptAbort = true
				}
			}
		} else if !sc.rxClosed {
			sc.rxErr = err
			abruptAbort = true
		}
	}
	sc.rxCond.Broadcast()
	sc.rxMu.Unlock()
	if abruptAbort {
		sc.abortTx()
	}
}

// abortTx immediately cancels outbound writes on an abruptly reset striped stream
// without erasing already-buffered readable rxMap chunks.
func (sc *StripedConn) abortTx() {
	sc.closeMu.Lock()
	first := !sc.closed
	sc.closed = true
	if first {
		close(sc.doneCh)
	}
	sc.closeMu.Unlock()

	if first {
		sc.txFlushMu.Lock()
		sc.txAborted = true
		sc.txFlushCond.Broadcast()
		sc.txFlushMu.Unlock()

		for _, p := range sc.pipes {
			_ = p.Close()
		}
		sc.headMu.Lock()
		for i, ref := range sc.pipeHeads {
			if ref != nil {
				ref.release()
				sc.pipeHeads[i] = nil
			}
		}
		sc.headMu.Unlock()
	}
}

func (sc *StripedConn) failRead(err error) {
	sc.rxMu.Lock()
	if sc.rxErr == nil && !sc.rxClosed {
		sc.rxErr = err
	}
	sc.rxCond.Broadcast()
	sc.rxMu.Unlock()
}

func (sc *StripedConn) fail(err error) {
	sc.failRead(err)
	_ = sc.Close()
}

func (sc *StripedConn) Close() error {
	sc.abortTx()

	sc.rxMu.Lock()
	if !sc.rxClosed {
		sc.rxClosed = true
		for k, b := range sc.rxMap {
			putStripeRxBuf(b)
			delete(sc.rxMap, k)
		}
		if sc.rxBuffered != 0 {
			sc.addRxBufferedLocked(-sc.rxBuffered)
		}
		if sc.rxCurPool != nil {
			putStripeRxBuf(sc.rxCurPool)
			sc.rxCurPool = nil
			sc.rxCur = nil
		}
		sc.rxCond.Broadcast()
	}
	sc.rxMu.Unlock()
	return nil
}

func (sc *StripedConn) LocalAddr() net.Addr  { return sc.pipes[0].LocalAddr() }
func (sc *StripedConn) RemoteAddr() net.Addr { return sc.pipes[0].RemoteAddr() }
func (sc *StripedConn) SetDeadline(t time.Time) error {
	for _, p := range sc.pipes {
		_ = p.SetDeadline(t)
	}
	return nil
}
func (sc *StripedConn) SetReadDeadline(t time.Time) error {
	for _, p := range sc.pipes {
		_ = p.SetReadDeadline(t)
	}
	return nil
}
func (sc *StripedConn) SetWriteDeadline(t time.Time) error {
	for _, p := range sc.pipes {
		_ = p.SetWriteDeadline(t)
	}
	return nil
}

// --- Server-side pipe rendezvous hub ---

type pendingStripe struct {
	pipes     []net.Conn
	loadFns   []func() int
	metricFns []func() PipeMetrics
	received  int
	createdAt time.Time
}

type stripeHub struct {
	mu      sync.Mutex
	pending map[uint64]*pendingStripe
	doneCh  chan struct{}
}

func newStripeHub() *stripeHub {
	h := &stripeHub{
		pending: make(map[uint64]*pendingStripe),
		doneCh:  make(chan struct{}),
	}
	go h.gcLoop()
	return h
}

func (h *stripeHub) gcLoop() {
	t := time.NewTicker(3 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-h.doneCh:
			return
		case now := <-t.C:
			h.mu.Lock()
			for id, ps := range h.pending {
				if now.Sub(ps.createdAt) >= stripeOrphanTTL {
					var rstHdr [stripeChunkHdrLen]byte
					binary.BigEndian.PutUint32(rstHdr[4:8], stripeChunkRST)
					for _, p := range ps.pipes {
						if p != nil {
							_ = p.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
							_, _ = p.Write(rstHdr[:])
							_ = p.Close()
						}
					}
					delete(h.pending, id)
				}
			}
			h.mu.Unlock()
		}
	}
}

func (h *stripeHub) close() {
	close(h.doneCh)
	h.mu.Lock()
	for id, ps := range h.pending {
		for _, p := range ps.pipes {
			if p != nil {
				_ = p.Close()
			}
		}
		delete(h.pending, id)
	}
	h.mu.Unlock()
}

// addPipe registers an incoming striped pipe and returns a ready *StripedConn once all N pipes arrive.
func (h *stripeHub) addPipe(flowID uint64, count, idx uint8, pipe net.Conn, loadFn func() int, metricFn ...func() PipeMetrics) *StripedConn {
	h.mu.Lock()
	defer h.mu.Unlock()

	ps, ok := h.pending[flowID]
	if !ok {
		ps = &pendingStripe{
			pipes:     make([]net.Conn, count),
			loadFns:   make([]func() int, count),
			metricFns: make([]func() PipeMetrics, count),
			createdAt: time.Now(),
		}
		h.pending[flowID] = ps
	}
	if len(ps.pipes) != int(count) || ps.pipes[idx] != nil {
		_ = pipe.Close()
		return nil
	}
	ps.pipes[idx] = pipe
	ps.loadFns[idx] = loadFn
	if len(metricFn) > 0 {
		ps.metricFns[idx] = metricFn[0]
	}
	ps.received++
	if ps.received == int(count) {
		delete(h.pending, flowID)
		hasMetrics := false
		for _, mf := range ps.metricFns {
			if mf != nil {
				hasMetrics = true
				break
			}
		}
		if hasMetrics {
			return NewStripedConnWithMetrics(ps.pipes, ps.loadFns, ps.metricFns)
		}
		return NewStripedConnWithLoad(ps.pipes, ps.loadFns)
	}
	return nil
}

// prefixConn replays a single peeked byte before delegating reads to the underlying net.Conn.
type prefixConn struct {
	net.Conn
	first byte
	used  bool
}

func (c *prefixConn) Read(p []byte) (int, error) {
	if !c.used && len(p) > 0 {
		p[0] = c.first
		c.used = true
		return 1, nil
	}
	return c.Conn.Read(p)
}

func (c *prefixConn) WriteTo(w io.Writer) (int64, error) {
	var written int64
	if !c.used {
		c.used = true
		var b [1]byte
		b[0] = c.first
		nw, err := w.Write(b[:])
		written += int64(nw)
		if err != nil {
			return written, err
		}
		if nw != 1 {
			return written, io.ErrShortWrite
		}
	}
	n, err := io.Copy(w, c.Conn)
	return written + n, err
}

func (c *prefixConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return c.Conn.Close()
}
