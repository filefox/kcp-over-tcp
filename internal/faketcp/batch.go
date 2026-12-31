package faketcp

import (
	"bytes"
	"encoding/binary"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/ipv4"

	"kot/internal/crypto"
	"kot/internal/packet"
	"kot/internal/rawlink"
)

const (
	maxFakeTCPBatch         = 64
	gsoMinSegLen            = 1000
	gsoMaxSegsPerItem       = 8
	gsoMaxSuperBytes        = 12000
	smallCoalesceMaxSeg     = 512
	smallCoalesceCap        = 1200
	smallCoalesceMaxRecords = 12
)

func isStandaloneTLSAppData(b []byte) bool {
	if len(b) < 29 || b[0] != crypto.TLSRecordAppData || b[1] != 0x03 || b[2] != 0x03 {
		return false
	}
	return 5+int(binary.BigEndian.Uint16(b[3:5])) == len(b)
}

// isFECRepairPlain reports whether a raw KCP/FEC plaintext carries an FEC parity
// or repair frame (low type byte 0xf2/0xf4/0xf5/0xf6/0xf8). Non-FEC KCP frames
// carry cmd 0x51..0x54 at byte 4, so non-FEC traffic is unaffected.
func isFECRepairPlain(p []byte) bool {
	if len(p) < 6 {
		return false
	}
	switch p[4] {
	case 0xf2, 0xf4, 0xf5, 0xf6, 0xf8:
		return true
	default:
		return false
	}
}

// coalesceSmallTLSBatch packs adjacent non-duplicate standalone small TLS records
// in st.frames[start:end] into single TCP segments (<= capBytes), reducing syscall
// overhead and eliminating back-to-back tiny [PSH,ACK] bursts while preserving
// ackDupCount and FEC repair independence by never coalescing identical consecutive
// plaintexts or FEC repair frames into the same TCP segment.
func coalesceSmallTLSBatch(st *fakeTCPBatchState, pool *packet.FramePool, hdrLen, start, end, capBytes int) int {
	if end-start < 2 {
		return end
	}
	if capBytes > smallCoalesceCap {
		capBytes = smallCoalesceCap
	}
	w := start
	for r := start; r < end; {
		sl := st.sealedLens[r]
		frame := st.frames[r]
		if sl <= smallCoalesceMaxSeg && !isFECRepairPlain(st.plainSlice[r]) && isStandaloneTLSAppData(frame[hdrLen:hdrLen+sl]) {
			mergedLen := sl
			lastPlain := st.plainSlice[r]
			j := r + 1
			for j < end && j-r < smallCoalesceMaxRecords {
				nsl := st.sealedLens[j]
				if nsl > smallCoalesceMaxSeg || mergedLen+nsl > capBytes {
					break
				}
				curPlain := st.plainSlice[j]
				if isFECRepairPlain(curPlain) {
					break
				}
				nframe := st.frames[j]
				if !isStandaloneTLSAppData(nframe[hdrLen : hdrLen+nsl]) {
					break
				}
				// Never coalesce duplicate copies (e.g. ackDupCount loss-redundancy ACKs)
				// into the same TCP segment so they remain independent on the wire.
				if len(curPlain) == len(lastPlain) && bytes.Equal(curPlain, lastPlain) {
					break
				}
				copy(frame[hdrLen+mergedLen:hdrLen+mergedLen+nsl], nframe[hdrLen:hdrLen+nsl])
				mergedLen += nsl
				lastPlain = curPlain
				pool.Put(nframe)
				st.frames[j] = nil
				j++
			}
			st.frames[w] = frame
			st.sealedLens[w] = mergedLen
			st.plainSlice[w] = st.plainSlice[r]
			w++
			r = j
			continue
		}
		st.frames[w] = frame
		st.sealedLens[w] = sl
		st.plainSlice[w] = st.plainSlice[r]
		w++
		r++
	}
	for i := w; i < end; i++ {
		st.frames[i] = nil
		st.sealedLens[i] = 0
		st.plainSlice[i] = nil
	}
	return w
}

// realisticDataFlags chooses TCP PSH|ACK vs ACK to mirror real Linux/Windows TCP:
// virtual multi-segment TLS records assert PSH ONLY on their final segment (never
// on the header or interior continuations, preserving full receiver NIC GRO), while
// small packets (<1200B) and periodic/idle-start standalone large segments assert PSH.
func realisticDataFlags(st *fakeTCPBatchState, startIdx, idx, endIdx, hdrLen, sl int, nowNs, prevTx int64, pshCounter *atomic.Uint32) uint8 {
	if sl < 1200 {
		return packet.FlagPSH | packet.FlagACK
	}
	b := st.frames[idx][hdrLen : hdrLen+sl]
	hasHdr := len(b) >= 5 && b[0] == crypto.TLSRecordAppData && b[1] == 0x03 && b[2] == 0x03
	if !hasHdr {
		// Continuation segment of a virtual multi-segment TLS record:
		// set PSH only on the final segment of this virtual record.
		if idx+1 >= endIdx {
			return packet.FlagPSH | packet.FlagACK
		}
		nb := st.frames[idx+1][hdrLen : hdrLen+st.sealedLens[idx+1]]
		if len(nb) >= 5 && nb[0] == crypto.TLSRecordAppData && nb[1] == 0x03 && nb[2] == 0x03 {
			return packet.FlagPSH | packet.FlagACK
		}
		return packet.FlagACK
	}
	// First segment of a virtual multi-segment record (declaredLen > sl-5): never PSH.
	recLen := int(binary.BigEndian.Uint16(b[3:5]))
	if recLen > sl-5 {
		return packet.FlagACK
	}
	// Standalone large segment: PSH only on idle-gap first segment or periodically (~1 in 5).
	if (idx == startIdx && nowNs-prevTx > int64(5*time.Millisecond)) || (pshCounter != nil && pshCounter.Add(1)%5 == 0) {
		return packet.FlagPSH | packet.FlagACK
	}
	return packet.FlagACK
}

type fakeTCPBatchState struct {
	frames     [maxFakeTCPBatch]*[packet.MaxFrameSize]byte
	dstSlices  [maxFakeTCPBatch][]byte
	plainSlice [maxFakeTCPBatch][]byte
	sealedLens [maxFakeTCPBatch]int
	wireSlices [maxFakeTCPBatch][]byte
	scratch    [maxFakeTCPBatch][packet.MaxTCPPayload]byte

	// Zero-copy scatter-gather GSO batch buffers (pooled, 0 allocs/batch).
	gsoItems [maxFakeTCPBatch]rawlink.GSOBatchItem
	gsoHdrs  [maxFakeTCPBatch][packet.FixedHeaderLenV6 + 12]byte
	gsoSegs  [maxFakeTCPBatch][]byte
	gsoSpan  [maxFakeTCPBatch][2]int
	gsoSeq   [maxFakeTCPBatch]uint32
	gsoFlags [maxFakeTCPBatch]uint8
	gsoWin   [maxFakeTCPBatch]uint16
	fbSlices [maxFakeTCPBatch][]byte
}

var batchStatePool = sync.Pool{
	New: func() any { return new(fakeTCPBatchState) },
}

func getBatchState() *fakeTCPBatchState {
	return batchStatePool.Get().(*fakeTCPBatchState)
}

func putBatchState(st *fakeTCPBatchState, clearFrames int) {
	for i := 0; i < clearFrames; i++ {
		st.frames[i] = nil
		st.dstSlices[i] = nil
		st.plainSlice[i] = nil
		st.wireSlices[i] = nil
		st.gsoSegs[i] = nil
		st.gsoItems[i].Hdr = nil
		st.gsoItems[i].Segs = nil
		st.fbSlices[i] = nil
	}
	batchStatePool.Put(st)
}

func (st *fakeTCPBatchState) releaseFrames(pool *packet.FramePool, start, end int) {
	for i := start; i < end; i++ {
		if st.frames[i] != nil {
			pool.Put(st.frames[i])
			st.frames[i] = nil
		}
	}
}

type flushRunParams struct {
	sess     *tcpSession
	sink     packetSink
	hdrLen   int
	runStart int
	runEnd   int
	baseSeq  uint32
	ack      uint32
	baseIPID uint32
	tsOn     bool
	tsVal    uint32
	tsEcr    uint32
	nowNs    int64
	prevTx   int64
	rxLen    int
	rxCap    int
}

// flushRun transmits sealed segments in st.frames[p.runStart:p.runEnd], attempting
// zero-copy Linux PACKET_VNET_HDR TCP GSO when eligible and transparently falling
// back to WritePacketBatch / WritePacketData with zero dropped or duplicated frames.
func flushRun(st *fakeTCPBatchState, p *flushRunParams) error {
	sess := p.sess
	tpl := &sess.tpl
	outLen := p.runEnd - p.runStart
	if p.sink.gso != nil && p.sink.gso.GSOEnabled() && !p.sess.gsoBlocked.Load() && outLen >= 2 {
		return flushRunGSO(st, p)
	}

	seq := p.baseSeq
	for i := p.runStart; i < p.runEnd; i++ {
		sl := st.sealedLens[i]
		flags := realisticDataFlags(st, p.runStart, i, p.runEnd, p.hdrLen, sl, p.nowNs, p.prevTx, &sess.pshCounter)
		win := sess.winTrack.advertise(p.rxLen, p.rxCap, seq)
		ipID := uint16(0)
		if !sess.zeroIPID {
			ipID = uint16(p.baseIPID + uint32(i-p.runStart))
		}
		var (
			frameLen int
			err      error
		)
		if p.tsOn {
			frameLen, err = tpl.BuildDataFrameWithTS(st.frames[i][:], sl, seq, p.ack, flags, win, p.tsVal, p.tsEcr, ipID)
		} else {
			frameLen, err = tpl.BuildDataFrameWithOpts(st.frames[i][:], sl, seq, p.ack, flags, win, ipID)
		}
		if err != nil {
			return err
		}
		st.wireSlices[i] = st.frames[i][:frameLen]
		seq += uint32(sl)
	}
	return p.sink.writeBatch(st.wireSlices[p.runStart:p.runEnd])
}

func flushUnsentGSOFallback(st *fakeTCPBatchState, p *flushRunParams, sentItems, nItems int) error {
	sess := p.sess
	tpl := &sess.tpl
	fbN := 0
	for u := sentItems; u < nItems; u++ {
		sp := st.gsoSpan[u]
		if !st.gsoItems[u].IsGSO {
			st.fbSlices[fbN] = st.wireSlices[sp[0]]
			fbN++
			continue
		}
		uSeq := st.gsoSeq[u]
		uWin := st.gsoWin[u]
		for j := sp[0]; j < sp[1]; j++ {
			sl := st.sealedLens[j]
			uFlags := packet.FlagACK
			if j == sp[1]-1 {
				uFlags = st.gsoFlags[u]
			}
			fbIPID := uint16(0)
			if !sess.zeroIPID {
				fbIPID = uint16(p.baseIPID + uint32(j-p.runStart))
			}
			var (
				fLen int
				ferr error
			)
			if p.tsOn {
				fLen, ferr = tpl.BuildDataFrameWithTS(st.frames[j][:], sl, uSeq, p.ack, uFlags, uWin, p.tsVal, p.tsEcr, fbIPID)
			} else {
				fLen, ferr = tpl.BuildDataFrameWithOpts(st.frames[j][:], sl, uSeq, p.ack, uFlags, uWin, fbIPID)
			}
			if ferr != nil {
				return ferr
			}
			st.fbSlices[fbN] = st.frames[j][:fLen]
			fbN++
			uSeq += uint32(sl)
		}
	}
	if fbN == 0 {
		return nil
	}
	return p.sink.writeBatch(st.fbSlices[:fbN])
}

func flushRunGSO(st *fakeTCPBatchState, p *flushRunParams) error {
	sess := p.sess
	tpl := &sess.tpl
	maxTCPPay := tpl.MaxTCPPayload()
	if p.tsOn && maxTCPPay > 12 {
		maxTCPPay -= 12
	}
	nItems := 0
	segCursor := 0
	seq := p.baseSeq
	ipIdx := uint32(0)

	for gStart := p.runStart; gStart < p.runEnd; {
		sl := st.sealedLens[gStart]
		gEnd := gStart + 1
		if sl >= gsoMinSegLen && sl <= maxTCPPay {
			for gEnd < p.runEnd &&
				st.sealedLens[gEnd] == sl &&
				(gEnd-gStart) < gsoMaxSegsPerItem &&
				(gEnd-gStart+1)*sl <= gsoMaxSuperBytes {
				gEnd++
			}
		}
		runN := gEnd - gStart
		flags := realisticDataFlags(st, p.runStart, gEnd-1, p.runEnd, p.hdrLen, sl, p.nowNs, p.prevTx, &sess.pshCounter)
		win := sess.winTrack.advertise(p.rxLen, p.rxCap, seq)
		st.gsoSpan[nItems] = [2]int{gStart, gEnd}
		st.gsoSeq[nItems] = seq
		st.gsoFlags[nItems] = flags
		st.gsoWin[nItems] = win
		ipID := uint16(0)
		if !sess.zeroIPID {
			ipID = uint16(p.baseIPID + ipIdx)
		}
		if runN >= 2 {
			totalPay := runN * sl
			it := &st.gsoItems[nItems]
			var (
				hLen int
				err  error
			)
			if p.tsOn {
				hLen, err = tpl.BuildGSOSuperHeaderWithTS(
					st.gsoHdrs[nItems][:], &it.VNetHdr, sl, totalPay,
					seq, p.ack, flags, win, p.tsVal, p.tsEcr, ipID,
				)
			} else {
				hLen, err = tpl.BuildGSOSuperHeader(
					st.gsoHdrs[nItems][:], &it.VNetHdr, sl, totalPay,
					seq, p.ack, flags, win, ipID,
				)
			}
			if err == nil {
				it.IsGSO = true
				it.Hdr = st.gsoHdrs[nItems][:hLen]
				for j := 0; j < runN; j++ {
					st.gsoSegs[segCursor+j] = st.frames[gStart+j][p.hdrLen : p.hdrLen+sl]
				}
				it.Segs = st.gsoSegs[segCursor : segCursor+runN]
				segCursor += runN
				seq += uint32(totalPay)
				ipIdx += uint32(runN)
				nItems++
				gStart = gEnd
				continue
			}
		}
		var (
			frameLen int
			err      error
		)
		if p.tsOn {
			frameLen, err = tpl.BuildDataFrameWithTS(st.frames[gStart][:], sl, seq, p.ack, flags, win, p.tsVal, p.tsEcr, ipID)
		} else {
			frameLen, err = tpl.BuildDataFrameWithOpts(st.frames[gStart][:], sl, seq, p.ack, flags, win, ipID)
		}
		if err != nil {
			return err
		}
		st.wireSlices[gStart] = st.frames[gStart][:frameLen]
		st.gsoItems[nItems] = rawlink.GSOBatchItem{
			IsGSO: false,
			Hdr:   st.wireSlices[gStart],
		}
		seq += uint32(sl)
		ipIdx++
		nItems++
		gStart++
	}

	sentItems, err := p.sink.gso.WriteGSOBatch(st.gsoItems[:nItems])
	if err == nil {
		return nil
	}
	if !errors.Is(err, rawlink.ErrGSOUnsupported) {
		return err
	}
	return flushUnsentGSOFallback(st, p, sentItems, nItems)
}

func flattenMsgPayload(msg *ipv4.Message, scratch *[packet.MaxTCPPayload]byte, maxPlain int) ([]byte, error) {
	if len(msg.Buffers) == 0 {
		return nil, nil
	}
	if len(msg.Buffers) == 1 {
		p := msg.Buffers[0]
		if len(p) > maxPlain {
			return nil, packet.ErrPayloadTooLarge
		}
		return p, nil
	}
	total := 0
	for _, b := range msg.Buffers {
		if total+len(b) > maxPlain {
			return nil, packet.ErrPayloadTooLarge
		}
		copy(scratch[total:], b)
		total += len(b)
	}
	return scratch[:total], nil
}

// sealAndFlushBatchRun seals chunk[runStart:runEnd] under cipher, optionally
// coalesces adjacent small TLS records, reserves TCP sequence numbers & IP IDs,
// flushes over sink (GSO / sendmmsg / single), and releases all pooled frames.
func sealAndFlushBatchRun(
	st *fakeTCPBatchState,
	pool *packet.FramePool,
	sess *tcpSession,
	cipher *crypto.SessionCipher,
	sink packetSink,
	chunk []ipv4.Message,
	runStart, runEnd int,
	rxLen, rxCap int,
	nowNs int64,
	onCounterExhausted func(error),
) (plainBytes int, err error) {
	maxPlain := sess.maxPlaintext(cipher)
	tsOn := sess.tsEnabled.Load()
	hdrLen := sess.tpl.HeaderLen()
	runLen := runEnd - runStart

	for i := runStart; i < runEnd; i++ {
		p, ferr := flattenMsgPayload(&chunk[i], &st.scratch[i], maxPlain)
		if ferr != nil {
			st.releaseFrames(pool, runStart, i)
			return 0, ferr
		}
		frame := pool.Get()
		st.frames[i] = frame
		st.dstSlices[i] = frame[hdrLen:]
		st.plainSlice[i] = p
		plainBytes += len(p)
	}

	// RFC 3449 ACK prioritization + unbroken TCP GSO super-frames:
	// when a batch mixes tiny control/ACK frames (<=128B, non-FEC) with larger
	// data segments, stably partition tiny frames to the front of the run before
	// sealing so KCP ACKs cut ahead of bulk queues AND data segments remain
	// contiguous for maximum GSO coalescing.
	if runLen >= 3 {
		hasCtrl, hasData := false, false
		for i := runStart; i < runEnd; i++ {
			pl := st.plainSlice[i]
			if len(pl) <= 128 && !isFECRepairPlain(pl) {
				hasCtrl = true
			} else {
				hasData = true
			}
			if hasCtrl && hasData {
				break
			}
		}
		if hasCtrl && hasData {
			var ctrlPlains [maxFakeTCPBatch][]byte
			var dataPlains [maxFakeTCPBatch][]byte
			nc, nd := 0, 0
			for i := runStart; i < runEnd; i++ {
				pl := st.plainSlice[i]
				if len(pl) <= 128 && !isFECRepairPlain(pl) {
					ctrlPlains[nc] = pl
					nc++
				} else {
					dataPlains[nd] = pl
					nd++
				}
			}
			copy(st.plainSlice[runStart:runStart+nc], ctrlPlains[:nc])
			copy(st.plainSlice[runStart+nc:runEnd], dataPlains[:nd])
		}
	}

	if _, serr := cipher.SealBatchInto(
		st.dstSlices[runStart:runEnd],
		st.plainSlice[runStart:runEnd],
		st.sealedLens[runStart:runEnd],
	); serr != nil {
		st.releaseFrames(pool, runStart, runEnd)
		if errors.Is(serr, crypto.ErrCounterExhausted) && onCounterExhausted != nil {
			onCounterExhausted(serr)
		}
		return 0, serr
	}

	outEnd := runEnd
	if cipher.IsTLSMode() && runLen >= 2 {
		capBytes := sess.tpl.MaxTCPPayload()
		if tsOn && capBytes > 12 {
			capBytes -= 12
		}
		if wCap := int(sess.wirePayloadCap.Load()); wCap > 0 {
			l34 := sess.tpl.HeaderLen() - packet.EthHeaderLen
			if tsOn {
				l34 += 12
			}
			if avail := wCap - l34; avail < capBytes {
				capBytes = max(avail, 0)
			}
		}
		if capBytes > 0 {
			outEnd = coalesceSmallTLSBatch(st, pool, hdrLen, runStart, runEnd, capBytes)
		}
	}
	outLen := outEnd - runStart

	var sumSealed uint32
	for i := runStart; i < outEnd; i++ {
		sumSealed += uint32(st.sealedLens[i])
	}
	sess.txInFlight.Add(1)
	baseSeq := sess.reserveSeq(sumSealed)
	ack := sess.rcvNxtAtomic.Load()
	prevTx := sess.lastTxNano.Load()
	baseIPID := sess.reserveIPIDs(outLen)
	var tsVal, tsEcr uint32
	if tsOn {
		tsVal = tcpTimestampMs(sess.tsOffset)
		tsEcr = sess.peerTSVal.Load()
	}

	params := flushRunParams{
		sess:     sess,
		sink:     sink,
		hdrLen:   hdrLen,
		runStart: runStart,
		runEnd:   outEnd,
		baseSeq:  baseSeq,
		ack:      ack,
		baseIPID: baseIPID,
		tsOn:     tsOn,
		tsVal:    tsVal,
		tsEcr:    tsEcr,
		nowNs:    nowNs,
		prevTx:   prevTx,
		rxLen:    rxLen,
		rxCap:    rxCap,
	}
	writeErr := flushRun(st, &params)
	sess.txInFlight.Add(-1)
	st.releaseFrames(pool, runStart, runEnd)
	if writeErr != nil {
		return 0, writeErr
	}
	sess.lastTxNano.Store(nowNs)
	sess.rxUnackedPkts.Store(0)
	return plainBytes, nil
}

func (c *ClientConn) ReadBatch(ms []ipv4.Message, _ int) (int, error) {
	return readBatchFromCh(c.rxCh, c.pool, c.readDL, c.doneCh, c.getClosedErr, ms)
}

func (c *ClientConn) WriteBatch(ms []ipv4.Message, _ int) (int, error) {
	if len(ms) == 0 {
		return 0, nil
	}
	select {
	case <-c.doneCh:
		return 0, c.getClosedErr()
	default:
	}

	cipher := c.cipherAtomic.Load()
	if cipher == nil {
		return 0, ErrConnClosed
	}

	st := getBatchState()
	maxUsed := 0
	defer func() { putBatchState(st, maxUsed) }()

	sink := packetSink{gso: c.gsoWriter, batch: c.batchWriter, write: c.writer}
	sentTotal := 0
	for off := 0; off < len(ms); {
		end := off + maxFakeTCPBatch
		if end > len(ms) {
			end = len(ms)
		}
		chunk := ms[off:end]
		k := len(chunk)
		if k > maxUsed {
			maxUsed = k
		}

		totalPlain, err := sealAndFlushBatchRun(
			st, c.pool, &c.tcpSession, cipher, sink,
			chunk, 0, k, len(c.rxCh), cap(c.rxCh), time.Now().UnixNano(), c.fail,
		)
		if err != nil {
			return sentTotal, err
		}
		if c.cfg.Hooks.OnTx != nil && totalPlain > 0 {
			c.cfg.Hooks.OnTx(totalPlain)
		}
		sentTotal += k
		off = end
	}
	return sentTotal, nil
}

func (s *ServerConn) ReadBatch(ms []ipv4.Message, _ int) (int, error) {
	return readBatchFromCh(s.rxCh, s.pool, s.readDL, s.doneCh, func() error { return ErrConnClosed }, ms)
}

func (s *ServerConn) WriteBatch(ms []ipv4.Message, _ int) (int, error) {
	if len(ms) == 0 {
		return 0, nil
	}
	select {
	case <-s.doneCh:
		return 0, ErrConnClosed
	default:
	}

	st := getBatchState()
	maxUsed := 0
	defer func() { putBatchState(st, maxUsed) }()

	lb := s.currentLink()
	if lb == nil || lb.link == nil {
		return 0, ErrConnClosed
	}
	snap := s.activeSnap.Load()
	sink := packetSink{gso: lb.gso, batch: lb.batch, write: lb.link.WritePacketData}
	sentTotal := 0
	for off := 0; off < len(ms); {
		end := off + maxFakeTCPBatch
		if end > len(ms) {
			end = len(ms)
		}
		chunk := ms[off:end]
		k := len(chunk)
		if k > maxUsed {
			maxUsed = k
		}

		nowNs := time.Now().UnixNano()
		rxLen, rxCap := len(s.rxCh), cap(s.rxCh)
		totalPlain := 0

		// Process contiguous runs belonging to the same peer so we acquire cipher.txMu,
		// seqMu, and ipID atomic once per run (typically 1 run = entire batch).
		for runStart := 0; runStart < k; {
			pa, ok := chunk[runStart].Addr.(*PeerAddr)
			if !ok {
				return sentTotal, ErrUnknownPeer
			}
			key := pa.Key()
			peer := (*snap)[key]
			if peer == nil {
				return sentTotal, ErrUnknownPeer
			}
			runEnd := runStart + 1
			for runEnd < k {
				if npa, ok := chunk[runEnd].Addr.(*PeerAddr); ok && npa.Key() == key {
					runEnd++
				} else {
					break
				}
			}

			runPlain, err := sealAndFlushBatchRun(
				st, s.pool, &peer.tcpSession, peer.cipher, sink,
				chunk, runStart, runEnd, rxLen, rxCap, nowNs,
				func(error) {
					s.mu.Lock()
					delete(s.active, key)
					s.publishActiveLocked()
					s.mu.Unlock()
				},
			)
			if err != nil {
				return sentTotal, err
			}
			totalPlain += runPlain
			runStart = runEnd
		}
		if s.cfg.Hooks.OnTx != nil && totalPlain > 0 {
			s.cfg.Hooks.OnTx(totalPlain)
		}
		sentTotal += k
		off = end
	}
	return sentTotal, nil
}
