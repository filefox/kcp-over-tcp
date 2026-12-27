package faketcp

import (
	"bytes"
	"encoding/binary"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/ipv4"

	"kcp-over-tcp/internal/crypto"
	"kcp-over-tcp/internal/packet"
	"kcp-over-tcp/internal/rawlink"
)

const (
	maxFakeTCPBatch     = 64
	gsoMinSegLen        = 1000
	gsoMaxSegsPerItem   = 8
	gsoMaxSuperBytes    = 12000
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

// coalesceSmallTLSBatch packs adjacent non-duplicate standalone small TLS records
// in st.frames[start:end] into single TCP segments (<= capBytes), reducing syscall
// overhead and eliminating back-to-back tiny [PSH,ACK] bursts while preserving
// ackDupCount redundancy by never coalescing identical consecutive plaintexts.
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
		if sl <= smallCoalesceMaxSeg && isStandaloneTLSAppData(frame[hdrLen:hdrLen+sl]) {
			mergedLen := sl
			lastPlain := st.plainSlice[r]
			j := r + 1
			for j < end && j-r < smallCoalesceMaxRecords {
				nsl := st.sealedLens[j]
				if nsl > smallCoalesceMaxSeg || mergedLen+nsl > capBytes {
					break
				}
				nframe := st.frames[j]
				if !isStandaloneTLSAppData(nframe[hdrLen : hdrLen+nsl]) {
					break
				}
				// Never coalesce duplicate copies (e.g. ackDupCount loss-redundancy ACKs)
				// into the same TCP segment so they remain independent on the wire.
				curPlain := st.plainSlice[j]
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
	gsoItems   [maxFakeTCPBatch]rawlink.GSOBatchItem
	gsoHdrs    [maxFakeTCPBatch][packet.FixedHeaderLenV6]byte
	gsoSegs    [maxFakeTCPBatch][]byte
	gsoSpan    [maxFakeTCPBatch][2]int
	gsoSeq     [maxFakeTCPBatch]uint32
	gsoFlags   [maxFakeTCPBatch]uint8
	gsoWin     [maxFakeTCPBatch]uint16
	fbSlices   [maxFakeTCPBatch][]byte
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

// flushRunWithGSO attempts zero-copy Linux PACKET_VNET_HDR TCP GSO transmission
// for contiguous equal-sized segments in [0:k], seamlessly falling back to
// WritePacketBatch on ErrGSOUnsupported with zero dropped or duplicated packets.
func flushRunWithGSO(
	st *fakeTCPBatchState,
	tpl *packet.HeaderTemplate,
	gso rawlink.GSOBatchWriter,
	batchWriter func([][]byte) (int, error),
	singleWriter func([]byte) error,
	hdrLen, k int,
	baseSeq, ack uint32,
	baseIPID uint32,
	zeroIPID bool,
	tsOn bool,
	tsVal, tsEcr uint32,
	nowNs, prevTx int64,
	rxLen, rxCap int,
	winTrack *tcpWindowTracker,
	pshCounter *atomic.Uint32,
) error {
	maxTCPPay := tpl.MaxTCPPayload()
	useGSO := !tsOn && gso != nil && gso.GSOEnabled() && k >= 2
	if useGSO {
		nItems := 0
		segCursor := 0
		seq := baseSeq
		ipIdx := uint32(0)
		for gStart := 0; gStart < k; {
			sl := st.sealedLens[gStart]
			gEnd := gStart + 1
			if sl >= gsoMinSegLen && sl <= maxTCPPay {
				for gEnd < k &&
					st.sealedLens[gEnd] == sl &&
					(gEnd-gStart) < gsoMaxSegsPerItem &&
					(gEnd-gStart+1)*sl <= gsoMaxSuperBytes {
					gEnd++
				}
			}
			runN := gEnd - gStart
			flags := realisticDataFlags(st, 0, gEnd-1, k, hdrLen, sl, nowNs, prevTx, pshCounter)
			win := winTrack.advertise(rxLen, rxCap, seq)
			st.gsoSpan[nItems] = [2]int{gStart, gEnd}
			st.gsoSeq[nItems] = seq
			st.gsoFlags[nItems] = flags
			st.gsoWin[nItems] = win
			ipID := uint16(0)
			if !zeroIPID {
				ipID = uint16(baseIPID + ipIdx)
			}
			if runN >= 2 {
				totalPay := runN * sl
				it := &st.gsoItems[nItems]
				if hLen, err := tpl.BuildGSOSuperHeader(
					st.gsoHdrs[nItems][:], &it.VNetHdr, sl, totalPay,
					seq, ack, flags, win, ipID,
				); err == nil {
					it.IsGSO = true
					it.Hdr = st.gsoHdrs[nItems][:hLen]
					for j := 0; j < runN; j++ {
						st.gsoSegs[segCursor+j] = st.frames[gStart+j][hdrLen : hdrLen+sl]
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
			// Singleton segment: build complete standard frame inline to preserve wire ordering.
			frameLen, err := tpl.BuildDataFrameWithOpts(st.frames[gStart][:], sl, seq, ack, flags, win, ipID)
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

		sentItems, err := gso.WriteGSOBatch(st.gsoItems[:nItems])
		if err == nil {
			return nil
		}
		if !errors.Is(err, rawlink.ErrGSOUnsupported) {
			return err
		}
		// Build standard frames only for unsent items [sentItems:nItems].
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
				if !zeroIPID {
					fbIPID = uint16(baseIPID + uint32(j))
				}
				fLen, ferr := tpl.BuildDataFrameWithOpts(st.frames[j][:], sl, uSeq, ack, uFlags, uWin, fbIPID)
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
		if batchWriter != nil {
			_, err = batchWriter(st.fbSlices[:fbN])
			return err
		}
		for i := 0; i < fbN; i++ {
			if err = singleWriter(st.fbSlices[i]); err != nil {
				return err
			}
		}
		return nil
	}

	seq := baseSeq
	for i := 0; i < k; i++ {
		sl := st.sealedLens[i]
		flags := realisticDataFlags(st, 0, i, k, hdrLen, sl, nowNs, prevTx, pshCounter)
		win := winTrack.advertise(rxLen, rxCap, seq)
		ipID := uint16(0)
		if !zeroIPID {
			ipID = uint16(baseIPID + uint32(i))
		}
		var frameLen int
		var err error
		if tsOn {
			frameLen, err = tpl.BuildDataFrameWithTS(st.frames[i][:], sl, seq, ack, flags, win, tsVal, tsEcr, ipID)
		} else {
			frameLen, err = tpl.BuildDataFrameWithOpts(st.frames[i][:], sl, seq, ack, flags, win, ipID)
		}
		if err != nil {
			return err
		}
		st.wireSlices[i] = st.frames[i][:frameLen]
		seq += uint32(sl)
	}
	if batchWriter != nil {
		_, err := batchWriter(st.wireSlices[:k])
		return err
	}
	for i := 0; i < k; i++ {
		if err := singleWriter(st.wireSlices[i]); err != nil {
			return err
		}
	}
	return nil
}

func readBatchFromCh(
	rxCh <-chan rxItem,
	pool *packet.FramePool,
	readDL *deadlineSignal,
	doneCh <-chan struct{},
	closedErr func() error,
	ms []ipv4.Message,
) (int, error) {
	if len(ms) == 0 {
		return 0, nil
	}
	if readDL.IsExpired() {
		return 0, ErrDeadlineExceed
	}

	var first rxItem
	select {
	case first = <-rxCh:
	default:
		select {
		case first = <-rxCh:
		case <-readDL.Chan():
			return 0, ErrDeadlineExceed
		case <-doneCh:
			return 0, closedErr()
		}
	}

	copyMsg := func(dst *ipv4.Message, item rxItem) {
		n := 0
		if len(dst.Buffers) > 0 {
			n = copy(dst.Buffers[0], item.buf[item.off:item.off+item.n])
		}
		pool.Put(item.buf)
		dst.N = n
		dst.Addr = item.addr
	}

	copyMsg(&ms[0], first)
	count := 1
	limit := len(ms)
	if limit > maxFakeTCPBatch {
		limit = maxFakeTCPBatch
	}
	for count < limit {
		select {
		case item := <-rxCh:
			copyMsg(&ms[count], item)
			count++
		default:
			return count, nil
		}
	}
	return count, nil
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

func (c *ClientConn) ReadBatch(ms []ipv4.Message, _ int) (int, error) {
	return readBatchFromCh(c.rxCh, c.pool, c.readDL, c.doneCh, c.getClosedErr, ms)
}

func (c *ClientConn) getClosedErr() error {
	c.closeMu.Lock()
	err := c.closeErr
	c.closeMu.Unlock()
	if err == nil {
		return ErrConnClosed
	}
	return err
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

	maxPlain := maxPlaintextForTemplate(&c.tpl, cipher)
	tsOn := c.tsEnabled.Load()
	if tsOn && maxPlain > 12 {
		maxPlain -= 12
	}
	hdrLen := c.tpl.HeaderLen()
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

		releaseFrames := func(n int) {
			for i := 0; i < n; i++ {
				if st.frames[i] != nil {
					c.pool.Put(st.frames[i])
					st.frames[i] = nil
				}
			}
		}

		totalPlain := 0
		for i := 0; i < k; i++ {
			p, err := flattenMsgPayload(&chunk[i], &st.scratch[i], maxPlain)
			if err != nil {
				releaseFrames(i)
				return sentTotal, err
			}
			frame := c.pool.Get()
			st.frames[i] = frame
			st.dstSlices[i] = frame[hdrLen:]
			st.plainSlice[i] = p
			totalPlain += len(p)
		}

		if _, err := cipher.SealBatchInto(st.dstSlices[:k], st.plainSlice[:k], st.sealedLens[:k]); err != nil {
			releaseFrames(k)
			if errors.Is(err, crypto.ErrCounterExhausted) {
				c.fail(err)
			}
			return sentTotal, err
		}

		outK := k
		if cipher.IsTLSMode() && k >= 2 {
			capBytes := c.tpl.MaxTCPPayload()
			if tsOn && capBytes > 12 {
				capBytes -= 12
			}
			outK = coalesceSmallTLSBatch(st, c.pool, hdrLen, 0, k, capBytes)
		}

		var sumSealed uint32
		for i := 0; i < outK; i++ {
			sumSealed += uint32(st.sealedLens[i])
		}
		c.txInFlight.Add(1)
		c.stateMu.Lock()
		baseSeq := c.sndNxt
		c.sndNxt += sumSealed
		c.stateMu.Unlock()
		ack := c.rcvNxtAtomic.Load()

		nowNs := time.Now().UnixNano()
		prevTx := c.lastTxNano.Load()
		rxLen, rxCap := len(c.rxCh), cap(c.rxCh)
		var baseIPID uint32
		if !c.stackProfile.zeroIPID {
			baseIPID = c.ipID.Add(uint32(outK)) - uint32(outK) + 1
		}
		var tsVal, tsEcr uint32
		if tsOn {
			tsVal = tcpTimestampMs(c.tsOffset)
			tsEcr = c.peerTSVal.Load()
		}
		writeErr := flushRunWithGSO(
			st, &c.tpl, c.gsoWriter, c.batchWriter, c.writer,
			hdrLen, outK, baseSeq, ack, baseIPID, c.stackProfile.zeroIPID,
			tsOn, tsVal, tsEcr, nowNs, prevTx, rxLen, rxCap, &c.winTrack, &c.pshCounter,
		)
		c.txInFlight.Add(-1)
		releaseFrames(k)
		if writeErr != nil {
			return sentTotal, writeErr
		}
		c.lastTxNano.Store(nowNs)
		c.rxUnackedPkts.Store(0)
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

	snap := s.activeSnap.Load()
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

		releaseFrames := func(n int) {
			for i := 0; i < n; i++ {
				if st.frames[i] != nil {
					s.pool.Put(st.frames[i])
					st.frames[i] = nil
				}
			}
		}

		nowNs := time.Now().UnixNano()
		rxLen, rxCap := len(s.rxCh), cap(s.rxCh)
		totalPlain := 0

		// Process contiguous runs belonging to the same peer so we acquire cipher.txMu,
		// peer.mu, and ipID atomic once per run (typically 1 run = entire batch).
		for runStart := 0; runStart < k; {
			pa, ok := chunk[runStart].Addr.(*PeerAddr)
			if !ok {
				releaseFrames(runStart)
				return sentTotal, ErrUnknownPeer
			}
			key := pa.Key()
			peer := (*snap)[key]
			if peer == nil {
				releaseFrames(runStart)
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
			runLen := runEnd - runStart
			maxPlain := maxPlaintextForTemplate(&peer.tpl, peer.cipher)
			if peer.tsOn && maxPlain > 12 {
				maxPlain -= 12
			}
			hdrLen := peer.tpl.HeaderLen()

			for i := runStart; i < runEnd; i++ {
				p, err := flattenMsgPayload(&chunk[i], &st.scratch[i], maxPlain)
				if err != nil {
					releaseFrames(i)
					return sentTotal, err
				}
				frame := s.pool.Get()
				st.frames[i] = frame
				st.dstSlices[i] = frame[hdrLen:]
				st.plainSlice[i] = p
				totalPlain += len(p)
			}

			if _, err := peer.cipher.SealBatchInto(
				st.dstSlices[runStart:runEnd],
				st.plainSlice[runStart:runEnd],
				st.sealedLens[runStart:runEnd],
			); err != nil {
				releaseFrames(runEnd)
				if errors.Is(err, crypto.ErrCounterExhausted) {
					s.mu.Lock()
					delete(s.active, key)
					s.publishActiveLocked()
					s.mu.Unlock()
				}
				return sentTotal, err
			}

			outEnd := runEnd
			if peer.cipher.IsTLSMode() && runLen >= 2 {
				capBytes := peer.tpl.MaxTCPPayload()
				if peer.tsOn && capBytes > 12 {
					capBytes -= 12
				}
				outEnd = coalesceSmallTLSBatch(st, s.pool, hdrLen, runStart, runEnd, capBytes)
			}
			outLen := outEnd - runStart

			var sumSealed uint32
			for i := runStart; i < outEnd; i++ {
				sumSealed += uint32(st.sealedLens[i])
			}
			peer.txInFlight.Add(1)
			peer.mu.Lock()
			seq := peer.sndNxt
			peer.sndNxt += sumSealed
			peer.mu.Unlock()
			ack := peer.rcvNxtAtomic.Load()
			prevTx := peer.lastTxNano.Load()
			baseIPID := peer.ipID.Add(uint32(outLen)) - uint32(outLen) + 1

			var writeErr error
			if !peer.tsOn && s.linkGSO != nil && s.linkGSO.GSOEnabled() && outLen >= 2 {
				writeErr = flushServerRunWithGSO(
					st, &peer.tpl, s.linkGSO, s.linkBatch, s.link.WritePacketData,
					hdrLen, runStart, outEnd, seq, ack, baseIPID, nowNs, prevTx, rxLen, rxCap, &peer.winTrack, &peer.pshCounter,
				)
			} else {
				var tsVal, tsEcr uint32
				if peer.tsOn {
					tsVal = tcpTimestampMs(peer.tsOffset)
					tsEcr = peer.peerTSVal.Load()
				}
				curSeq := seq
				for i := runStart; i < outEnd; i++ {
					sl := st.sealedLens[i]
					flags := realisticDataFlags(st, runStart, i, outEnd, hdrLen, sl, nowNs, prevTx, &peer.pshCounter)
					win := peer.winTrack.advertise(rxLen, rxCap, curSeq)
					var frameLen int
					var err error
					if peer.tsOn {
						frameLen, err = peer.tpl.BuildDataFrameWithTS(
							st.frames[i][:], sl, curSeq, ack, flags, win, tsVal, tsEcr, uint16(baseIPID+uint32(i-runStart)),
						)
					} else {
						frameLen, err = peer.tpl.BuildDataFrameWithOpts(
							st.frames[i][:], sl, curSeq, ack, flags, win, uint16(baseIPID+uint32(i-runStart)),
						)
					}
					if err != nil {
						peer.txInFlight.Add(-1)
						releaseFrames(runEnd)
						return sentTotal, err
					}
					st.wireSlices[i] = st.frames[i][:frameLen]
					curSeq += uint32(sl)
				}
				if s.linkBatch != nil {
					_, writeErr = s.linkBatch.WritePacketBatch(st.wireSlices[runStart:outEnd])
				} else {
					for i := runStart; i < outEnd; i++ {
						if writeErr = s.link.WritePacketData(st.wireSlices[i]); writeErr != nil {
							break
						}
					}
				}
			}
			peer.txInFlight.Add(-1)
			peer.lastTxNano.Store(nowNs)
			peer.rxUnackedPkts.Store(0)
			if writeErr != nil {
				releaseFrames(runEnd)
				return sentTotal, writeErr
			}
			runStart = runEnd
		}
		releaseFrames(k)
		if s.cfg.Hooks.OnTx != nil && totalPlain > 0 {
			s.cfg.Hooks.OnTx(totalPlain)
		}
		sentTotal += k
		off = end
	}
	return sentTotal, nil
}

func flushServerRunWithGSO(
	st *fakeTCPBatchState,
	tpl *packet.HeaderTemplate,
	gso rawlink.GSOBatchWriter,
	batchWriter rawlink.BatchWriter,
	singleWriter func([]byte) error,
	hdrLen, runStart, runEnd int,
	baseSeq, ack uint32,
	baseIPID uint32,
	nowNs, prevTx int64,
	rxLen, rxCap int,
	winTrack *tcpWindowTracker,
	pshCounter *atomic.Uint32,
) error {
	maxTCPPay := tpl.MaxTCPPayload()
	nItems := 0
	segCursor := 0
	seq := baseSeq
	ipIdx := uint32(0)
	for gStart := runStart; gStart < runEnd; {
		sl := st.sealedLens[gStart]
		gEnd := gStart + 1
		if sl >= gsoMinSegLen && sl <= maxTCPPay {
			for gEnd < runEnd &&
				st.sealedLens[gEnd] == sl &&
				(gEnd-gStart) < gsoMaxSegsPerItem &&
				(gEnd-gStart+1)*sl <= gsoMaxSuperBytes {
				gEnd++
			}
		}
		runN := gEnd - gStart
		flags := realisticDataFlags(st, runStart, gEnd-1, runEnd, hdrLen, sl, nowNs, prevTx, pshCounter)
		win := winTrack.advertise(rxLen, rxCap, seq)
		st.gsoSpan[nItems] = [2]int{gStart, gEnd}
		st.gsoSeq[nItems] = seq
		st.gsoFlags[nItems] = flags
		st.gsoWin[nItems] = win
		if runN >= 2 {
			totalPay := runN * sl
			it := &st.gsoItems[nItems]
			if hLen, err := tpl.BuildGSOSuperHeader(
				st.gsoHdrs[nItems][:], &it.VNetHdr, sl, totalPay,
				seq, ack, flags, win, uint16(baseIPID+ipIdx),
			); err == nil {
				it.IsGSO = true
				it.Hdr = st.gsoHdrs[nItems][:hLen]
				for j := 0; j < runN; j++ {
					st.gsoSegs[segCursor+j] = st.frames[gStart+j][hdrLen : hdrLen+sl]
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
		frameLen, err := tpl.BuildDataFrameWithOpts(st.frames[gStart][:], sl, seq, ack, flags, win, uint16(baseIPID+ipIdx))
		if err != nil {
			return err
		}
		st.wireSlices[gStart] = st.frames[gStart][:frameLen]
		st.gsoItems[nItems] = rawlink.GSOBatchItem{IsGSO: false, Hdr: st.wireSlices[gStart]}
		seq += uint32(sl)
		ipIdx++
		nItems++
		gStart++
	}
	sentItems, err := gso.WriteGSOBatch(st.gsoItems[:nItems])
	if err == nil {
		return nil
	}
	if !errors.Is(err, rawlink.ErrGSOUnsupported) {
		return err
	}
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
			fLen, ferr := tpl.BuildDataFrameWithOpts(st.frames[j][:], sl, uSeq, ack, uFlags, uWin, uint16(baseIPID+uint32(j-runStart)))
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
	if batchWriter != nil {
		_, err = batchWriter.WritePacketBatch(st.fbSlices[:fbN])
		return err
	}
	for i := 0; i < fbN; i++ {
		if err = singleWriter(st.fbSlices[i]); err != nil {
			return err
		}
	}
	return nil
}
