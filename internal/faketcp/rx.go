package faketcp

import (
	"errors"
	"net"
	"runtime"
	"sync/atomic"

	"golang.org/x/net/ipv4"

	"kot/internal/crypto"
	"kot/internal/packet"
	"kot/internal/rawlink"
)

// readPacketLoop consumes frames from link until an error/EOF occurs, preferring
// ZeroCopyPacketReader when supported to avoid per-packet mmap ring copies.
func readPacketLoop(link rawlink.RawLink, onFrame func(raw []byte)) {
	_ = readPacketLoopErr(link, onFrame)
}

// readPacketLoopErr is like readPacketLoop but returns the terminating link error.
func readPacketLoopErr(link rawlink.RawLink, onFrame func(raw []byte)) error {
	if zcr, ok := link.(rawlink.ZeroCopyPacketReader); ok {
		for {
			if err := zcr.ReadPacketZeroCopy(onFrame); err != nil {
				return err
			}
		}
	}
	for {
		raw, err := link.ZeroCopyReadPacketData()
		if err != nil {
			return err
		}
		onFrame(raw)
	}
}

// dispatchRXPayload routes a data payload through NIC-GRO de-coalescing and
// either the <=256B empty-shard inline fast path or a sharded worker queue.
func dispatchRXPayload(
	payload []byte,
	seq uint32,
	isIPv6 bool,
	nWorkers int,
	shard int,
	shardInFlight func(int) int32,
	cipherHint func() (tlsMode bool, hintSegLen int),
	onUnsplit func() bool,
	onAuthDrop func(),
	runInline func(subSeq uint32, sub []byte),
	enqueue func(shard int, subSeq uint32, sub []byte),
) {
	maxSeg := packet.MaxTCPPayload
	if isIPv6 {
		maxSeg = packet.MaxTCPPayloadV6
	}
	if len(payload) > maxSeg {
		tlsMode, hintSeg := false, 0
		if cipherHint != nil {
			tlsMode, hintSeg = cipherHint()
		}
		if hintSeg < 0 {
			runInline(seq, payload)
			return
		}
		var subBuf [64][]byte
		subs, ok := crypto.SplitCoalescedFrames(payload, tlsMode, hintSeg, subBuf[:])
		if !ok {
			if onUnsplit != nil && onUnsplit() {
				return
			}
			if onAuthDrop != nil {
				onAuthDrop()
			}
			return
		}
		subSeq := seq
		for _, sub := range subs {
			if len(sub) > packet.MaxFrameSize {
				break
			}
			if nWorkers > 0 {
				enqueue(shard, subSeq, sub)
			} else {
				runInline(subSeq, sub)
			}
			subSeq += uint32(len(sub))
		}
		return
	}

	if nWorkers > 0 && len(payload) <= packet.MaxFrameSize {
		if len(payload) <= rxInlineFastPathMaxBytes && shardInFlight(shard) == 0 {
			runInline(seq, payload)
			return
		}
		enqueue(shard, seq, payload)
		return
	}
	runInline(seq, payload)
}

func defaultRXWorkerCount() int {
	n := runtime.NumCPU()
	if n < 2 {
		return 0
	}
	if n > 4 {
		return 4
	}
	return n
}

func updatePeerTS(dst *atomic.Uint32, opts []byte) {
	if len(opts) >= 10 {
		if opt := packet.ParseTCPOptions(opts); opt.TS {
			dst.Store(opt.TSVal)
		}
	}
}

func readFromCh(
	rxCh <-chan rxItem,
	pool *packet.FramePool,
	readDL *deadlineSignal,
	doneCh <-chan struct{},
	closedErr func() error,
	p []byte,
) (int, net.Addr, error) {
	if readDL.IsExpired() {
		return 0, nil, ErrDeadlineExceed
	}
	select {
	case item := <-rxCh:
		n := copy(p, item.buf[item.off:item.off+item.n])
		pool.Put(item.buf)
		return n, item.addr, nil
	default:
	}
	select {
	case item := <-rxCh:
		n := copy(p, item.buf[item.off:item.off+item.n])
		pool.Put(item.buf)
		return n, item.addr, nil
	case <-readDL.Chan():
		return 0, nil, ErrDeadlineExceed
	case <-doneCh:
		return 0, nil, closedErr()
	}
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

// decryptCoalescedFrames splits a NIC-GRO or small-batch-coalesced payload into
// individual frames and decrypts each one using cipher.OpenTypedInto.
// Returns (splitOK, deliveredAny).
func decryptCoalescedFrames(
	pool *packet.FramePool,
	cipher *crypto.SessionCipher,
	payload []byte,
	seq uint32,
	tlsMode bool,
	onPlain func(endSeq uint32, buf *[packet.MaxFrameSize]byte, n int, frameKind byte),
	onKeepalive func(isPing bool),
) (splitOK, delivered bool) {
	var subBuf [64][]byte
	subs, ok := crypto.SplitCoalescedFrames(payload, tlsMode, cipher.LastRxContLen(), subBuf[:])
	if !ok {
		return false, false
	}
	subSeq := seq
	for _, sub := range subs {
		if len(sub) > packet.MaxFrameSize {
			break
		}
		sb := pool.Get()
		pl, kind, serr := cipher.OpenTypedInto(sb[:], sub)
		if serr != nil {
			pool.Put(sb)
			if errors.Is(serr, crypto.ErrV2KeepalivePing) || errors.Is(serr, crypto.ErrV2KeepalivePong) {
				delivered = true
				onKeepalive(errors.Is(serr, crypto.ErrV2KeepalivePing))
				subSeq += uint32(len(sub))
				continue
			}
			break
		}
		delivered = true
		subSeq += uint32(len(sub))
		onPlain(subSeq, sb, len(pl), kind)
	}
	return true, delivered
}
