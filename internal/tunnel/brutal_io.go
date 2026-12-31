package tunnel

import (
	"encoding/binary"
	"net"
	"sync"
	"time"

	kcp "github.com/xtaci/kcp-go/v5"
	"golang.org/x/net/ipv4"
)

// inspectOutgoing classifies an outgoing KCP/FEC packet into ACK-only, KCP PUSH, or FEC parity.
func (p *PacedPacketConn) inspectOutgoing(pkt []byte) (isACKOnly, isPush bool, sn uint32, isParity bool, groupIdx uint32, parityIdx, ds, ps int) {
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
			off = fecHeaderLen + 2
		}
	}
	if len(pkt) < off+kcpMinHeader {
		return len(pkt) < ackBypassMaxSz, false, 0, false, 0, -1, 0, 0
	}
	end := trimFECPayloadEnd(pkt, off)
	if sn, ok := firstKCPPushSN(pkt[off:end]); ok {
		return false, true, sn, false, 0, -1, 0, 0
	}
	return true, false, 0, false, 0, -1, 0, 0
}

func trimFECPayloadEnd(pkt []byte, off int) int {
	end := len(pkt)
	if off == fecHeaderLen+2 {
		if sz := int(binary.LittleEndian.Uint16(pkt[fecHeaderLen : fecHeaderLen+2])); sz >= 2 && off+sz-2 < end {
			end = off + sz - 2
		}
	}
	return end
}

func (p *PacedPacketConn) maybeResetIdleFECOnParity(hp *hostPacer, now time.Time, nowNs int64) {
	lastFlow := hp.lastFlowNs.Load()
	if lastFlow <= 0 || p.fecIdleReset <= 0 || (nowNs-lastFlow) < p.fecIdleReset.Nanoseconds() {
		return
	}
	hp.mu.Lock()
	chg := p.resetIdleFECLocked(hp, now)
	hk := hp.hostKey
	hp.mu.Unlock()
	p.logFECTransition(hk, chg.oldPct, chg.newPct, chg.reason, chg.loss)
}

func (p *PacedPacketConn) prepareOutgoingPacket(b []byte, addr net.Addr) (send, isACK bool, waitDur time.Duration) {
	if p.closed.Load() {
		return true, false, 0
	}
	isACK, isPush, sn, isParity, groupIdx, parityIdx, ds, pr := p.inspectOutgoing(b)
	if isParity && p.autoFEC && parityIdx >= 0 {
		ps := p.getPeer(addr)
		now := time.Now()
		p.maybeResetIdleFECOnParity(ps.host, now, now.UnixNano())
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

// WriteTo paces and optionally prunes FEC parity before writing b to addr.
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

func flattenMsgBuffers(buffers [][]byte, scratch []byte) []byte {
	if len(buffers) == 1 {
		return buffers[0]
	}
	if len(buffers) == 0 {
		return nil
	}
	off := 0
	for _, buf := range buffers {
		off += copy(scratch[off:], buf)
	}
	return scratch[:off]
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
		payload := flattenMsgBuffers(msgs[i].Buffers, scratch[:])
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
	return clampInt(int(float64(wb)*0.00075), base, 96*1024)
}

type pacedBatchRunner struct {
	conn       *PacedPacketConn
	st         *pacedBatchState
	now        time.Time
	nowNs      int64
	cachedAddr net.Addr
	cachedPS   *peerSession
	outN       int
	maxOut     int
	runBytes   int
	runPkts    int
	pushN      int
	prunedN    int
	bypassedN  int
}

func (r *pacedBatchRunner) ensurePeer(addr net.Addr) {
	if r.cachedPS == nil || addr != r.cachedAddr {
		r.cachedPS = r.conn.getPeer(addr)
		r.cachedAddr = addr
	}
}

func (r *pacedBatchRunner) classifyPushBatch() (newCount, retransCount int) {
	ps := r.cachedPS
	ps.snMu.Lock()
	defer ps.snMu.Unlock()
	for j := 0; j < r.pushN; j++ {
		sn := r.st.snBuf[j]
		if !ps.hasMaxSN || int32(sn-ps.maxSN) > 0 {
			ps.hasMaxSN = true
			ps.maxSN = sn
			newCount++
		} else {
			retransCount++
		}
	}
	if ps.hasMaxSN {
		ps.txMaxSN.Store(ps.maxSN)
	}
	return newCount, retransCount
}

func (r *pacedBatchRunner) flushRun() error {
	if r.prunedN > 0 {
		r.conn.prunedFECPkts.Add(uint64(r.prunedN))
		r.prunedN = 0
	}
	if r.bypassedN > 0 {
		r.conn.bypassedACKs.Add(uint64(r.bypassedN))
		r.bypassedN = 0
	}
	if r.outN == 0 {
		return nil
	}
	if r.outN > r.maxOut {
		r.maxOut = r.outN
	}

	var waitDur time.Duration
	if r.runPkts > 0 && r.cachedPS != nil {
		r.conn.pacedPkts.Add(uint64(r.runPkts))
		var newCount, retransCount int
		if r.pushN > 0 {
			newCount, retransCount = r.classifyPushBatch()
		}
		waitDur = r.conn.paceWaitBatch(r.cachedPS, r.now, r.runBytes, r.runPkts, r.pushN, newCount, retransCount)
	}

	err := r.conn.flushWriteBatch(r.st.outBuf[:r.outN])
	r.outN = 0
	r.runBytes = 0
	r.runPkts = 0
	r.pushN = 0
	if err != nil {
		return err
	}
	if waitDur > 0 {
		waitPacingTimer(waitDur, r.conn.doneCh)
		r.now = time.Now()
		r.nowNs = r.now.UnixNano()
	}
	return nil
}

// WriteBatch paces and optionally prunes FEC parity across a batch of outgoing packets.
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
	now := time.Now()
	r := pacedBatchRunner{
		conn:  p,
		st:    st,
		now:   now,
		nowNs: now.UnixNano(),
	}
	defer func() {
		for i := 0; i < r.maxOut; i++ {
			st.outBuf[i] = ipv4.Message{}
		}
		pacedBatchPool.Put(st)
	}()

	for i := range ms {
		payload := flattenMsgBuffers(ms[i].Buffers, st.scratch[:])
		addr := ms[i].Addr
		if r.cachedPS != nil && addr != r.cachedAddr && r.outN > 0 {
			if err := r.flushRun(); err != nil {
				return i, err
			}
		}

		isACK, isPush, sn, isParity, groupIdx, parityIdx, ds, pr := p.inspectOutgoing(payload)
		r.ensurePeer(addr)
		switch {
		case isParity && p.autoFEC && parityIdx >= 0:
			p.maybeResetIdleFECOnParity(r.cachedPS.host, r.now, r.nowNs)
			fecPct := int(r.cachedPS.host.activeFECPct.Load())
			if !p.shouldEmitParityShards(groupIdx, parityIdx, fecPct, ds, pr) {
				r.prunedN++
				continue
			}
			st.outBuf[r.outN] = ms[i]
			r.outN++
			r.runPkts++
			r.runBytes += len(payload)

		case isACK:
			r.bypassedN++
			copies := 1 + int(r.cachedPS.host.ackDupCount.Load())
			for c := 0; c < copies; c++ {
				st.outBuf[r.outN] = ms[i]
				r.outN++
				if r.outN == len(st.outBuf) {
					if err := r.flushRun(); err != nil {
						return i, err
					}
				}
			}

		default:
			st.outBuf[r.outN] = ms[i]
			r.outN++
			r.runPkts++
			r.runBytes += len(payload)
			if isPush {
				st.snBuf[r.pushN] = sn
				r.pushN++
			}
		}

		if r.outN == len(st.outBuf) || r.runBytes >= maxRunBytesFor(r.cachedPS.host) {
			if err := r.flushRun(); err != nil {
				return i, err
			}
		}
	}

	if err := r.flushRun(); err != nil {
		return len(ms) - r.outN, err
	}
	return len(ms), nil
}

// ReadBatch reads a batch of packets and records RX loss, OWD, and ACK progress telemetry.
func (p *PacedPacketConn) ReadBatch(ms []ipv4.Message, flags int) (int, error) {
	if len(ms) == 0 {
		return 0, nil
	}
	var count int
	var err error
	if p.batchConn != nil {
		count, err = p.batchConn.ReadBatch(ms, flags)
	} else {
		n, addr, rerr := p.PacketConn.ReadFrom(ms[0].Buffers[0])
		err = rerr
		if err == nil {
			ms[0].N = n
			ms[0].Addr = addr
			count = 1
		}
	}
	if count <= 0 {
		return count, err
	}
	var cachedAddr net.Addr
	var cachedPS *peerSession
	var pushBuf [maxCoalescedPushSNs]uint32
	for i := 0; i < count; i++ {
		n := ms[i].N
		addr := ms[i].Addr
		if n <= 0 || addr == nil || len(ms[i].Buffers) == 0 {
			continue
		}
		una, hasUNA, isFECData, isFECParity, isBypass, pushCnt, pushTS := p.inspectIncomingMultiWithTS(ms[i].Buffers[0][:n], &pushBuf)
		if !hasUNA && !p.autoTune && !isFECData && !isFECParity && !isBypass && pushCnt == 0 {
			continue
		}
		if addr != cachedAddr {
			cachedPS = p.getPeerReadOnly(addr)
			cachedAddr = addr
		}
		if cachedPS != nil {
			p.recordIncomingPacketWithSNsForPeer(cachedPS, una, n, hasUNA, isFECData, isFECParity, isBypass, pushBuf[:pushCnt], pushTS)
		}
	}
	return count, err
}

// ReadFrom reads a single packet and records RX loss, OWD, and ACK progress telemetry.
func (p *PacedPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, addr, err := p.PacketConn.ReadFrom(b)
	if err == nil && n > 0 && addr != nil {
		var pushBuf [maxCoalescedPushSNs]uint32
		una, hasUNA, isFECData, isFECParity, isBypass, pushCnt, pushTS := p.inspectIncomingMultiWithTS(b[:n], &pushBuf)
		if hasUNA || p.autoTune || isFECData || isFECParity || isBypass || pushCnt > 0 {
			if ps := p.getPeerReadOnly(addr); ps != nil {
				p.recordIncomingPacketWithSNsForPeer(ps, una, n, hasUNA, isFECData, isFECParity, isBypass, pushBuf[:pushCnt], pushTS)
			}
		}
	}
	return n, addr, err
}

const maxCoalescedPushSNs = 64

func (p *PacedPacketConn) inspectIncoming(pkt []byte) (una uint32, hasUNA, isFECData, isFECParity, isBypass, isPush bool, pushSN uint32) {
	una, hasUNA, isFECData, isFECParity, isBypass, isPush, pushSN, _ = p.inspectIncomingWithTS(pkt)
	return
}

func (p *PacedPacketConn) inspectIncomingWithTS(pkt []byte) (una uint32, hasUNA, isFECData, isFECParity, isBypass, isPush bool, pushSN, pushTS uint32) {
	var pushBuf [maxCoalescedPushSNs]uint32
	var pushCnt int
	una, hasUNA, isFECData, isFECParity, isBypass, pushCnt, pushTS = p.inspectIncomingMultiWithTS(pkt, &pushBuf)
	if pushCnt > 0 {
		return una, hasUNA, isFECData, isFECParity, isBypass, true, pushBuf[0], pushTS
	}
	return una, hasUNA, isFECData, isFECParity, isBypass, false, 0, 0
}

func (p *PacedPacketConn) inspectIncomingMultiWithTS(pkt []byte, outSNs *[maxCoalescedPushSNs]uint32) (una uint32, hasUNA, isFECData, isFECParity, isBypass bool, pushCnt int, pushTS uint32) {
	off := 0
	if p.fecEnabled {
		if len(pkt) < fecHeaderLen {
			return 0, false, false, false, false, 0, 0
		}
		fecRaw := binary.LittleEndian.Uint16(pkt[4:6])
		switch {
		case fecRaw == fecTypeBypass:
			isBypass = true
			off = fecHeaderLen + 2
		case fecRaw == fecTypeStreamHARQ:
			return 0, false, false, false, false, 0, 0
		case fecRaw == fecTypeStreamRepair:
			return 0, false, false, true, false, 0, 0
		default:
			switch fecRaw & 0x00ff {
			case fecTypeParity:
				return 0, false, false, true, false, 0, 0
			case fecTypeTailParity, fecTypeHARQParity, fecTypeHARQTailParity:
				return 0, false, false, false, false, 0, 0
			case fecTypeData, fecTypeStreamData:
				isFECData = true
				off = fecHeaderLen + 2
			}
		}
	}
	if len(pkt) < off+kcpMinHeader {
		return 0, false, isFECData, false, isBypass, 0, 0
	}
	end := trimFECPayloadEnd(pkt, off)
	una = binary.LittleEndian.Uint32(pkt[off+16 : off+20])
	pushCnt, pushTS = scanKCPPushSNs(pkt[off:end], outSNs)
	return una, true, isFECData, false, isBypass, pushCnt, pushTS
}

func firstKCPPushSN(kcpBuf []byte) (uint32, bool) {
	sn, _, ok := firstKCPPushSNAndTS(kcpBuf)
	return sn, ok
}

func firstKCPPushSNAndTS(kcpBuf []byte) (uint32, uint32, bool) {
	var sns [maxCoalescedPushSNs]uint32
	n, ts := scanKCPPushSNs(kcpBuf, &sns)
	if n == 0 {
		return 0, 0, false
	}
	return sns[0], ts, true
}

// scanKCPPushSNs extracts all IKCP_CMD_PUSH sequence numbers packed inside a
// single KCP datagram (kcp.flush may coalesce multiple small PUSH segments or
// retransmits + new segments into one MTU-sized packet). Scanning every PUSH
// prevents subsequent coalesced SNs from being miscounted as lost wire packets.
func scanKCPPushSNs(kcpBuf []byte, outSNs *[maxCoalescedPushSNs]uint32) (n int, firstTS uint32) {
	if len(kcpBuf) < kcpMinHeader {
		return 0, 0
	}
	pos := 0
	for pos+kcpMinHeader <= len(kcpBuf) {
		cmd := kcpBuf[pos+4]
		segLen := binary.LittleEndian.Uint32(kcpBuf[pos+20 : pos+24])
		next := uint64(pos) + uint64(kcpMinHeader) + uint64(segLen)
		if next > uint64(len(kcpBuf)) {
			break
		}
		if cmd == kcpCmdPush {
			if n == 0 {
				firstTS = binary.LittleEndian.Uint32(kcpBuf[pos+8 : pos+12])
			}
			if n < len(outSNs) {
				outSNs[n] = binary.LittleEndian.Uint32(kcpBuf[pos+12 : pos+16])
				n++
			}
		} else if cmd != kcpCmdAck && cmd != kcpCmdWask && cmd != kcpCmdWins {
			break
		}
		pos = int(next)
	}
	return n, firstTS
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
	return int64(clampInt32((minRTT*3)/4, 15, 80)) * 1_000_000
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

func observeIncomingFEC(hp *hostPacer, pktBytes int, isFECData, isFECParity, isBypass, isPush bool) {
	if isBypass && isPush {
		hp.rxObservedFECPct.Store(0)
		return
	}
	if isFECParity {
		hp.rxFECParity.Add(1)
		return
	}
	if !isFECData {
		return
	}
	if isPush && pktBytes >= 512 {
		hp.rxFECBulkData.Add(1)
	}
	dTotal := hp.rxFECData.Add(1)
	if dTotal&255 != 0 {
		return
	}
	nowFECNs := time.Now().UnixNano()
	prevNs := hp.rxLastFECSampleNs.Swap(nowFECNs)
	prevD := hp.rxLastFECData.Swap(dTotal)
	bTotal := hp.rxFECBulkData.Load()
	prevB := hp.rxLastFECBulkData.Swap(bTotal)
	pTotal := hp.rxFECParity.Load()
	prevP := hp.rxLastFECParity.Swap(pTotal)
	if dd := dTotal - prevD; dd >= 128 && prevNs > 0 && nowFECNs > prevNs &&
		(nowFECNs-prevNs) <= int64(600*time.Millisecond) &&
		(bTotal-prevB)*4 >= dd*3 {
		dp := pTotal - prevP
		pct := min(int((dp*100+dd/2)/dd), extMaxFECPct)
		hp.rxObservedFECPct.Store(int32(pct))
	}
}

type rxLossFlush struct {
	exp          uint64
	miss         uint64
	reord        uint64
	reordWaitMs  uint32
	hasOWDSample bool
	owdRxMs      uint32
	owdPktTS     uint32
}

func advanceRxPushWindowLocked(ps *peerSession, pushSN, pushTS uint32, maxAgeNs int64, nowNs *int64) (reordered uint64, sawReorder bool) {
	diff := int32(pushSN - ps.rxMaxSN)
	if diff > 0 {
		if int(diff) <= rxMaxReorderDist {
			if pushTS != 0 {
				ps.rxHasPendingOWD = true
				ps.rxPendingOWDRxMs = owdNowMs()
				ps.rxPendingOWDPktTS = pushTS
			}
			if diff > 1 || (pushSN&7) == 0 {
				if *nowNs == 0 {
					*nowNs = time.Now().UnixNano()
				}
				if diff > 1 {
					firstB := (ps.rxMaxSN + 1) >> 3
					lastB := pushSN >> 3
					for b := firstB; int32(lastB-b) >= 0; b++ {
						ps.rxEpochNs[b&31] = *nowNs
					}
				} else {
					ps.rxEpochNs[(pushSN>>3)&31] = *nowNs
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
		return 0, false
	}
	if diff < 0 && int(-diff) <= rxMaxReorderDist {
		d := int(-diff)
		if !ps.rxSeen.Has(d) {
			if *nowNs == 0 {
				*nowNs = time.Now().UnixNano()
			}
			ageNs := rxGapAgeNsLocked(ps, pushSN, *nowNs)
			if ageNs <= maxAgeNs {
				ps.rxSeen.Set(d)
				sawReorder = true
				if int32(pushSN-ps.rxSettledSN) <= 0 {
					reordered = 1
				}
				wantPkts := clampInt(max(d+d/4, d+2), 0, 192)
				if wantPkts > ps.rxReordWndPkts {
					ps.rxReordWndPkts = wantPkts
				}
				obsMs := max(int32(ageNs/1_000_000), 4)
				wantMs := min((obsMs*3)/2+4, int32(maxAgeNs/1_000_000))
				if wantMs > ps.rxReordWndMs {
					ps.rxReordWndMs = wantMs
				}
				ps.rxCleanReordFlushes = 0
			}
		}
	}
	return reordered, sawReorder
}

func settleRxReorderWindowLocked(ps *peerSession, maxAgeNs int64, nowNs *int64) (expect, missing uint64) {
	reoTimeNs := min(int64(ps.rxReordWndMs)*1_000_000, maxAgeNs)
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
			if reoTimeNs <= 0 {
				break
			}
			if *nowNs == 0 {
				*nowNs = time.Now().UnixNano()
			}
			if rxGapAgeNsLocked(ps, nextSN, *nowNs) <= reoTimeNs {
				break
			}
		}
		ps.rxSettledSN = nextSN
		expect++
		missing++
	}
	return expect, missing
}

func trackIncomingPushSN(ps *peerSession, pushSN, pushTS uint32, nowNs *int64) (rxLossFlush, bool) {
	sns := [1]uint32{pushSN}
	return trackIncomingPushSNs(ps, sns[:], pushTS, nowNs)
}

func trackIncomingPushSNs(ps *peerSession, pushSNs []uint32, pushTS uint32, nowNs *int64) (rxLossFlush, bool) {
	if len(pushSNs) == 0 {
		return rxLossFlush{}, false
	}
	ps.rxSNMu.Lock()
	defer ps.rxSNMu.Unlock()

	var expect, missing, reordered uint64
	var sawReorder bool
	maxAgeNs := rxMaxReorderAgeNs(ps.host)

	for i, pushSN := range pushSNs {
		ts := uint32(0)
		if i == 0 {
			ts = pushTS
		}
		if !ps.rxHasMaxSN {
			ps.rxHasMaxSN = true
			ps.rxMaxSN = pushSN
			ps.rxSettledSN = pushSN
			ps.rxMaxSNTimeNs = 0
			ps.rxSeen.Reset()
			ps.rxEpochNs = [32]int64{}
			if ts != 0 {
				ps.rxHasPendingOWD = true
				ps.rxPendingOWDRxMs = owdNowMs()
				ps.rxPendingOWDPktTS = ts
			}
			expect++
		} else {
			r, saw := advanceRxPushWindowLocked(ps, pushSN, ts, maxAgeNs, nowNs)
			reordered += r
			if saw {
				sawReorder = true
			}
		}
	}
	if ps.rxHasMaxSN {
		e, m := settleRxReorderWindowLocked(ps, maxAgeNs, nowNs)
		expect += e
		missing += m
	}

	ps.rxPendingExp += expect
	ps.rxPendingMiss += missing
	ps.rxPendingReord += reordered
	flush := (ps.rxTotalFlushed < 64 && ps.rxPendingExp >= 8) || ps.rxPendingExp >= 32
	if !flush {
		return rxLossFlush{}, false
	}

	res := rxLossFlush{
		exp:   ps.rxPendingExp,
		miss:  ps.rxPendingMiss,
		reord: ps.rxPendingReord,
	}
	ps.rxPendingExp = 0
	ps.rxPendingMiss = 0
	ps.rxPendingReord = 0
	if ps.rxHasPendingOWD {
		res.hasOWDSample = true
		res.owdRxMs = ps.rxPendingOWDRxMs
		res.owdPktTS = ps.rxPendingOWDPktTS
		ps.rxHasPendingOWD = false
	}
	ps.rxTotalFlushed += res.exp
	if *nowNs == 0 {
		*nowNs = time.Now().UnixNano()
	}
	ps.rxMaxSNTimeNs = *nowNs
	if res.reord == 0 && !sawReorder {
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
	res.reordWaitMs = uint32(clampInt32(ps.rxReordWndMs, 12, 80))
	return res, true
}

func (p *PacedPacketConn) adjustIdleAckFECLocked(hp *hostPacer, nowNs int64) {
	if !p.autoFEC || (!hp.dynamicFEC.Load() && !hp.extFEC.Load()) || hp.lastFlowNs.Load() != 0 {
		return
	}
	nowRx := time.Unix(0, nowNs)
	hasRecentPeerOOB := !hp.recentPeerRawAt.IsZero() && nowRx.Sub(hp.recentPeerRawAt) <= 5*time.Minute && hp.recentPeerRawLoss > 0
	maxAckPct := p.maxFECPctForHost(hp)
	if !(hp.extFEC.Load() && hasRecentPeerOOB) && maxAckPct > fecMemMaxInitPct {
		maxAckPct = fecMemMaxInitPct
	}
	effLoss := hp.rxRawLossEWMA
	if hasRecentPeerOOB && hp.recentPeerRawLoss > effLoss {
		effLoss = hp.recentPeerRawLoss
	}
	var wantAckFEC int
	if hp.extFEC.Load() {
		kEff := p.extEffectiveBlockKLocked(hp)
		nP := kcp.MinFECParityForConfidence(kEff, effLoss, extTargetFECConfidence, kEff)
		wantAckFEC = min((nP*100+kEff-1)/kEff, maxAckPct)
	} else {
		wantAckFEC = p.desiredFECPctForMax(effLoss, maxAckPct)
	}
	curAckFEC := int(hp.activeFECPct.Load())
	if wantAckFEC > curAckFEC {
		p.setActiveFECLocked(hp, wantAckFEC)
		return
	}
	if curAckFEC > p.maxFECPct {
		holdUp := !hp.fecExtUpAt.IsZero() && nowRx.Sub(hp.fecExtUpAt) < 45*time.Second
		stepCooled := hp.lastFECDownAt.IsZero() || nowRx.Sub(hp.lastFECDownAt) >= 10*time.Second
		if !holdUp && stepCooled && wantAckFEC <= curAckFEC-10 {
			targetAckFEC := max(max(curAckFEC-10, wantAckFEC), p.maxFECPct)
			if targetAckFEC < curAckFEC {
				p.setActiveFECLocked(hp, targetAckFEC)
				hp.lastFECDownAt = nowRx
			}
		}
	}
}

func (p *PacedPacketConn) applyFlushedRxLoss(ps *peerSession, fl rxLossFlush, nowNs int64) {
	hp := ps.host
	hp.rxReordWaitMs.Store(fl.reordWaitMs)
	var sessBuf [16]*kcp.UDPSession
	nSess := 0
	var tailP uint32
	shouldNotifyStripe := false

	hp.mu.Lock()
	if fl.hasOWDSample {
		tsNow := time.Unix(0, nowNs)
		hp.rxOWD.Observe(tsNow, fl.owdRxMs, fl.owdPktTS)
		ps.pipeOWD.Observe(tsNow, fl.owdRxMs, fl.owdPktTS)
		if ps.pipeOWD.HasSample() {
			epoch := nowNs / 250_000_000
			slot := epoch & 15
			ps.qBins[slot] = float32(ps.pipeOWD.QueueMs())
			ps.qBinEpoch[slot] = epoch
		}
	}
	fMiss, fReord := fl.miss, fl.reord
	if fMiss > 0 && fReord > 0 {
		cancel := min(fMiss, fReord)
		fMiss -= cancel
		fReord -= cancel
	}
	if fReord > 0 {
		hp.rxLossTracker.SubtractReorder(fReord)
	}
	if fl.exp > 0 {
		deliv := uint64(0)
		if fl.exp > fMiss {
			deliv = fl.exp - fMiss
		}
		hp.rxLossTracker.Observe(deliv, fMiss)
		ps.rxLossAccExp += fl.exp
		ps.rxLossAccMiss += fMiss
		lastRxAt := ps.rxLossSampleAtNs.Load()
		if ps.rxLossAccExp >= 16 || (ps.rxLossAccExp >= 4 && nowNs-lastRxAt >= int64(2*time.Second)) {
			sampleMilli := clampInt32(int32((ps.rxLossAccMiss*1000)/ps.rxLossAccExp), 0, 1000)
			if prevMilli := ps.rxLossMilliAtomic.Load(); prevMilli == 0 {
				ps.rxLossMilliAtomic.Store(sampleMilli)
			} else {
				ps.rxLossMilliAtomic.Store((prevMilli*7 + sampleMilli*3) / 10)
			}
			ps.rxLossSampleAtNs.Store(nowNs)
			ps.rxLossAccExp = 0
			ps.rxLossAccMiss = 0
		}
	}
	if hp.rxLossTracker.HasSample() {
		hp.rxRawLossEWMA = hp.rxLossTracker.Loss()
		hp.rxLossSeeded = false
		hp.rxLossHasSample.Store(true)
		if !hp.stripeHintSent || (hp.rxRawLossEWMA >= 0.045 && hp.rxRawLossEWMA >= hp.stripeHintNotifiedLoss+0.025) {
			hp.stripeHintSent = true
			hp.stripeHintNotifiedLoss = hp.rxRawLossEWMA
			shouldNotifyStripe = true
		}
		p.updateAckDupLocked(hp)
		tailP = p.tailLossPermilleLocked(hp)
		p.adjustIdleAckFECLocked(hp, nowNs)
		for s := range hp.sessions {
			sessBuf[nSess] = s
			nSess++
			if nSess == len(sessBuf) {
				break
			}
		}
	}
	hp.mu.Unlock()

	if shouldNotifyStripe && p.sharedHosts != nil {
		p.sharedHosts.notifyStripeHint()
	}
	for i := 0; i < nSess; i++ {
		sessBuf[i].SetFECTailLossPermille(tailP)
		sessBuf[i].SetStreamFECHARQWaitMs(fl.reordWaitMs)
	}
	p.maybeSendOOBLossReport(hp, nowNs)
}

func advancePeerRxUNA(ps *peerSession, una uint32) {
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

func recordPeerRxBytes(ps *peerSession, pktBytes int, nowNs *int64) {
	ps.rxBytesWin.Add(uint64(pktBytes))
	if ps.rxRatePkts.Add(1)&7 != 0 {
		return
	}
	if *nowNs == 0 {
		*nowNs = time.Now().UnixNano()
	}
	prevRateNs := ps.lastRxRateNs.Load()
	if prevRateNs == 0 {
		ps.lastRxRateNs.CompareAndSwap(0, *nowNs)
		return
	}
	if *nowNs-prevRateNs >= 80_000_000 && ps.lastRxRateNs.CompareAndSwap(prevRateNs, *nowNs) {
		rxB := ps.rxBytesWin.Swap(0)
		if dtSec := float64(*nowNs-prevRateNs) / 1e9; dtSec > 0 {
			rxBps := float64(rxB) / dtSec
			ps.rxBpsAtomic.Store(int64(rxBps))
			if rxBps >= 256*1024 || (rxBps >= 128*1024 && ps.host != nil && ps.host.rxRateEWMAAtomic.Load() >= 2*1024*1024) {
				ps.lastBulkRxNs.Store(*nowNs)
			}
		}
	}
}

func (p *PacedPacketConn) collectHostRxACKUpdatesLocked(hp *hostPacer, rxNow time.Time, rxBps float64, rxSessBuf *[16]*kcp.UDPSession, rxACKVals *[16]bool) int {
	if p.fixedACKNoDelay || !p.autoTune {
		return 0
	}
	recentTxBps := 0.0
	if !hp.lastTxAt.IsZero() && rxNow.Sub(hp.lastTxAt) <= 1500*time.Millisecond {
		recentTxBps = hp.lastTxBps
	}
	wantRxACK := hp.appliedACKNoDelay
	if rxBps >= 256*1024 || hp.appliedInterval > 10 {
		hp.lowACKStreak = 0
		wantRxACK = false
	} else if rxBps < 128*1024 && recentTxBps < 128*1024 {
		hp.lowACKStreak++
		if hp.lowACKStreak >= 4 {
			wantRxACK = true
			hp.lowACKStreak = 0
		}
	} else {
		hp.lowACKStreak = 0
	}
	if wantRxACK != hp.appliedACKNoDelay {
		hp.appliedACKNoDelay = wantRxACK
	}

	rxNSess := 0
	rxNowNs := rxNow.UnixNano()
	multi := len(hp.sessions) > 1
	for s := range hp.sessions {
		sACK := wantRxACK
		if multi {
			peerRx := peerRxBpsFromPS(hp.sessPeer[s], rxNowNs)
			sBulk := peerRx >= 256*1024 || hp.sessTxBps[s] >= 256*1024 || (rxBps >= 2*1024*1024 && peerRx >= 64*1024)
			sACK = true
			if sBulk {
				sACK = wantRxACK
			}
		}
		if prevACK, ok := hp.sessAppliedACK[s]; !ok || prevACK != sACK {
			hp.sessAppliedACK[s] = sACK
			rxSessBuf[rxNSess] = s
			rxACKVals[rxNSess] = sACK
			rxNSess++
			if rxNSess == len(rxSessBuf) {
				break
			}
		}
	}
	return rxNSess
}

func (p *PacedPacketConn) recordHostRxAutoTune(hp *hostPacer, pktBytes int, nowNs *int64) {
	hp.rxBytesWin.Add(uint64(pktBytes))
	if hp.rxPktsWin.Add(1)&15 != 0 {
		return
	}
	if *nowNs == 0 {
		*nowNs = time.Now().UnixNano()
	}
	prevNs := hp.lastRxTuneNs.Load()
	if prevNs == 0 {
		hp.lastRxTuneNs.CompareAndSwap(0, *nowNs)
		return
	}
	if *nowNs-prevNs < 80_000_000 || !hp.lastRxTuneNs.CompareAndSwap(prevNs, *nowNs) {
		return
	}
	rxB := hp.rxBytesWin.Swap(0)
	rxBps := float64(rxB) / (float64(*nowNs-prevNs) / 1e9)

	var rxSessBuf [16]*kcp.UDPSession
	var rxACKVals [16]bool
	hp.mu.Lock()
	rxNow := time.Now()
	if rxBps >= 256*1024 || !hp.rxBWFilter.HasSample(rxNow, rxBWFilterWindow) {
		hp.rxPeakBps = hp.rxBWFilter.Update(rxNow, rxBps, rxBWFilterWindow)
	} else {
		hp.rxPeakBps = hp.rxBWFilter.Max(rxNow, rxBWFilterWindow)
	}
	if hp.rxRateEWMA == 0 || hp.lastRxAt.IsZero() || rxNow.Sub(hp.lastRxAt) > 2*time.Second {
		hp.rxRateEWMA = rxBps
	} else {
		hp.rxRateEWMA = 0.70*hp.rxRateEWMA + 0.30*rxBps
	}
	hp.rxRateEWMAAtomic.Store(int64(hp.rxRateEWMA))
	hp.lastRxBps = rxBps
	hp.lastRxAt = rxNow
	if rxBps >= mbpsToBps(100.0) {
		if hp.lastHighRxAt.IsZero() || rxNow.Sub(hp.lastHighRxAt) > 120*time.Second || rxBps > hp.lastHighRxBps {
			hp.lastHighRxBps = rxBps
		}
		if hp.rxPeakBps > hp.lastHighRxBps {
			hp.lastHighRxBps = hp.rxPeakBps
		}
		hp.lastHighRxAt = rxNow
	}
	if rxBps >= 256*1024 {
		if hp.bulkRateStreak < 4 {
			hp.bulkRateStreak++
		}
	} else {
		hp.bulkRateStreak = 0
	}
	rxNSess := p.collectHostRxACKUpdatesLocked(hp, rxNow, rxBps, &rxSessBuf, &rxACKVals)
	hp.mu.Unlock()

	for i := 0; i < rxNSess; i++ {
		rxSessBuf[i].SetACKNoDelay(rxACKVals[i])
	}
	p.maybeExpandRxWindow(hp, rxBps)
}

func (p *PacedPacketConn) recordIncomingPacketWithTSForPeer(ps *peerSession, una uint32, pktBytes int, hasUNA, isFECData, isFECParity, isBypass, isPush bool, pushSN, pushTS uint32) {
	var sns []uint32
	var one [1]uint32
	if isPush {
		one[0] = pushSN
		sns = one[:]
	}
	p.recordIncomingPacketWithSNsForPeer(ps, una, pktBytes, hasUNA, isFECData, isFECParity, isBypass, sns, pushTS)
}

func (p *PacedPacketConn) recordIncomingPacketWithSNsForPeer(ps *peerSession, una uint32, pktBytes int, hasUNA, isFECData, isFECParity, isBypass bool, pushSNs []uint32, pushTS uint32) {
	isPush := len(pushSNs) > 0
	observeIncomingFEC(ps.host, pktBytes, isFECData, isFECParity, isBypass, isPush)
	var nowNs int64
	if isPush {
		if fl, ok := trackIncomingPushSNs(ps, pushSNs, pushTS, &nowNs); ok {
			p.applyFlushedRxLoss(ps, fl, nowNs)
		}
	}
	if hasUNA {
		advancePeerRxUNA(ps, una)
	}
	if pktBytes > 0 {
		recordPeerRxBytes(ps, pktBytes, &nowNs)
		if p.autoTune {
			p.recordHostRxAutoTune(ps.host, pktBytes, &nowNs)
		}
	}
}
