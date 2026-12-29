package faketcp

import (
	"encoding/binary"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"kcp-over-tcp/internal/packet"
)

var tsEpoch = time.Now()

// tcpTimestampMs returns a monotonic 1ms-granularity RFC 7323 TSval shifted by
// a per-connection random offset so host uptime is never exposed.
func tcpTimestampMs(offset uint32) uint32 {
	return offset + uint32(time.Since(tsEpoch).Milliseconds())
}

// tcpStackProfile captures OS-realistic L3/L4 TCP stack parameters used during
// the Fake-TCP handshake and data transfer (TTL, Window Scale, SYN window,
// receive-buffer auto-tuning bounds, and SYN option ordering).
type tcpStackProfile struct {
	ttl       uint8
	wscale    uint8
	zeroIPID  bool
	useTS     bool
	synWinV4  uint16
	synWinV6  uint16
	initWinV4 uint32
	initWinV6 uint32
	maxWin    uint32
}

var (
	// Windows desktop profile matching Chrome/Firefox desktop TLS ClientHello fingerprints.
	// Windows 10/11 disables TCP Timestamps by default, preserving full 1460B/1440B MSS.
	clientProfileWindows = tcpStackProfile{
		ttl:       128,
		wscale:    8,
		useTS:     false,
		synWinV4:  packet.LinuxSYNWindowV4, // 64240
		synWinV6:  packet.LinuxSYNWindowV6, // 64800
		initWinV4: 256 << 10,               // 256 KiB (scaled 1024)
		initWinV6: 256 << 10,               // 256 KiB (scaled 1024)
		maxWin:    65535 << 8,              // ~16 MiB
	}
	// macOS desktop profile matching Safari TLS ClientHello fingerprints (includes RFC 7323 TS).
	clientProfileDarwin = tcpStackProfile{
		ttl:       64,
		wscale:    6,
		zeroIPID:  true,
		useTS:     true,
		synWinV4:  65535,
		synWinV6:  65535,
		initWinV4: 128 << 10,  // 128 KiB (scaled 2048)
		initWinV6: 128 << 10,  // 128 KiB (scaled 2048)
		maxWin:    65535 << 6, // ~4 MiB
	}
	// Linux server profile (WScale=7, SYN-ACK IP ID=0, 128 KiB -> 8 MiB auto-tuning).
	serverProfileLinux = tcpStackProfile{
		ttl:       64,
		wscale:    7,
		synWinV4:  packet.LinuxSYNWindowV4, // 64240
		synWinV6:  packet.LinuxSYNWindowV6, // 64800
		initWinV4: 128 << 10,               // 128 KiB (scaled 1024)
		initWinV6: 128 << 10,               // 128 KiB (scaled 1024)
		maxWin:    65535 << 7,              // ~8 MiB
	}
)

func clientStackProfile(fingerprint string) tcpStackProfile {
	if strings.EqualFold(strings.TrimSpace(fingerprint), "safari") {
		return clientProfileDarwin
	}
	return clientProfileWindows
}

func (p tcpStackProfile) synWindow(isV6 bool) uint16 {
	if isV6 {
		return p.synWinV6
	}
	return p.synWinV4
}

func (p tcpStackProfile) initWindow(isV6 bool) uint32 {
	if isV6 {
		return p.initWinV6
	}
	return p.initWinV4
}

func mssForFamily(isV6 bool) uint16 {
	if isV6 {
		return packet.MaxTCPPayloadV6 // 1440
	}
	return packet.MaxTCPPayload // 1460
}

// buildClientSYNOptions writes OS-realistic 4-byte-aligned TCP SYN options into dst:
//   - Windows (12B): MSS, NOP, WScale(8), NOP, NOP, SACKPerm
//   - macOS   (24B): MSS, NOP, WScale(6), NOP, NOP, TS(tsVal, 0), SACKPerm, EOL, EOL
func buildClientSYNOptions(dst []byte, p tcpStackProfile, isV6 bool, tsVal uint32) []byte {
	mss := mssForFamily(isV6)
	out := dst[:0]
	out = append(out,
		0x02, 0x04, byte(mss>>8), byte(mss), // MSS
		0x01,                 // NOP
		0x03, 0x03, p.wscale, // Window Scale
		0x01, 0x01, // NOP, NOP
	)
	if p.useTS {
		var ts [10]byte
		ts[0] = 0x08
		ts[1] = 0x0A
		binary.BigEndian.PutUint32(ts[2:6], tsVal)
		// TSecr = 0 on SYN
		out = append(out, ts[:]...)
		out = append(out, 0x04, 0x02, 0x00, 0x00) // SACKPerm + EOL padding -> 24B
		return out
	}
	out = append(out, 0x04, 0x02) // SACK Permitted -> 12B
	return out
}

// buildServerSYNACKOptions writes Linux-ordered TCP SYN-ACK options into dst,
// echoing only the options offered by the client's SYN (RFC 7323 / RFC 2018):
//   - With TS (20B):    MSS -> [SACKPerm | NOP,NOP] -> TS(tsVal, peer.TSVal) -> [NOP, WScale(7)]
//   - Without TS (<=12B): MSS -> [NOP, NOP, SACKPerm] -> [NOP, WScale(7)]
//
// Always returns a 4-byte-aligned slice of dst (length 4..20).
func buildServerSYNACKOptions(dst []byte, peer packet.TCPOptions, isV6 bool, tsVal uint32) []byte {
	mss := mssForFamily(isV6)
	out := dst[:0]
	out = append(out, 0x02, 0x04, byte(mss>>8), byte(mss))
	if peer.TS {
		if peer.SACK {
			out = append(out, 0x04, 0x02) // SACKPerm (2B) + TS (10B) = 12B aligned
		} else {
			out = append(out, 0x01, 0x01) // NOP, NOP (2B) + TS (10B) = 12B aligned
		}
		var ts [10]byte
		ts[0] = 0x08
		ts[1] = 0x0A
		binary.BigEndian.PutUint32(ts[2:6], tsVal)
		binary.BigEndian.PutUint32(ts[6:10], peer.TSVal)
		out = append(out, ts[:]...)
		if peer.Scale >= 0 {
			out = append(out, 0x01, 0x03, 0x03, serverProfileLinux.wscale)
		}
		return out
	}
	if peer.SACK {
		out = append(out, 0x01, 0x01, 0x04, 0x02)
	}
	if peer.Scale >= 0 {
		out = append(out, 0x01, 0x03, 0x03, serverProfileLinux.wscale)
	}
	return out
}

// tcpWindowTracker models an OS TCP receive buffer with lock-free auto-tuning
// (doubling up to maxWin as data arrives and shifting by the RFC 7323 negotiated
// Window Scale). All hot-path operations are lock-free and zero-allocation.
type tcpWindowTracker struct {
	scale  atomic.Uint32 // negotiated shift [0..14]
	win    atomic.Uint32 // current unscaled receive buffer size in bytes
	maxWin atomic.Uint32 // maximum auto-tuned receive buffer size in bytes
	tuned  atomic.Uint32 // bytes received since last auto-tune step
}

func (w *tcpWindowTracker) init(initWin, maxWin uint32, scale uint8) {
	if scale == 0 {
		if initWin > 0xFFFF {
			initWin = 0xFFFF
		}
		if maxWin > 0xFFFF {
			maxWin = 0xFFFF
		}
	}
	w.scale.Store(uint32(scale))
	w.win.Store(initWin)
	w.maxWin.Store(maxWin)
	w.tuned.Store(0)
}

// setNegotiatedScale finalizes the effective Window Scale after seeing the peer's SYN/SYN-ACK.
// Per RFC 7323, if the peer did not offer Window Scale (peerScale < 0), scaling is disabled.
func (w *tcpWindowTracker) setNegotiatedScale(localScale uint8, peerScale int8) {
	eff := localScale
	if peerScale < 0 {
		eff = 0
	}
	w.scale.Store(uint32(eff))
	if eff == 0 {
		if cur := w.win.Load(); cur > 0xFFFF {
			w.win.Store(0xFFFF)
		}
		if cur := w.maxWin.Load(); cur > 0xFFFF {
			w.maxWin.Store(0xFFFF)
		}
	}
}

// onRecv records n received payload bytes and grows the receive buffer smoothly
// up to maxWin as data arrives (ramping quickly past small initial OS windows so
// high-BDP transfers never stall behind stateful firewalls).
func (w *tcpWindowTracker) onRecv(n uint32) {
	if n == 0 {
		return
	}
	curWin := w.win.Load()
	maxWin := w.maxWin.Load()
	if curWin == 0 || curWin >= maxWin {
		return
	}
	threshold := curWin / 2
	if curWin < (1 << 20) {
		threshold = curWin / 4
	}
	if threshold == 0 {
		threshold = 1
	}
	if w.tuned.Add(n) >= threshold {
		next := curWin * 2
		if curWin < (1 << 20) {
			next = curWin * 4
		}
		if next > maxWin || next < curWin {
			next = maxWin
		}
		if w.win.CompareAndSwap(curWin, next) {
			w.tuned.Store(0)
		}
	}
}

// windowBytes returns the current unscaled receive window in bytes.
func (w *tcpWindowTracker) windowBytes() uint32 {
	if cur := w.win.Load(); cur > 0 {
		return cur
	}
	return packet.DefaultWindowSize
}

// advertise returns the 16-bit scaled TCP window header value for the next outgoing segment.
func (w *tcpWindowTracker) advertise(rxLen, rxCap int, seq uint32) uint16 {
	curWin := w.win.Load()
	if curWin == 0 {
		return dynamicTCPWindow(rxLen, rxCap, seq)
	}
	free := curWin
	// Reflect genuine rxCh queue backpressure gently (up to 1/4 of free space)
	// without per-packet sawtooth oscillation.
	if rxCap > 0 && rxLen > 0 {
		qDrop := (uint64(free) * uint64(rxLen)) / uint64(rxCap*4)
		if uint32(qDrop) < free/2 {
			free -= uint32(qDrop)
		}
	}
	scale := uint8(w.scale.Load())
	var scaled uint32
	if scale > 0 {
		scaled = free >> scale
	} else {
		scaled = free
	}
	if scaled > 0xFFFF {
		scaled = 0xFFFF
	}
	if scaled == 0 {
		scaled = 1
	}
	return uint16(scaled)
}

const (
	rxSeqMaxOOO       = 16
	rxSeqGapHoldMaxNs = int64(250 * time.Millisecond)
)

type rxSeqSpan struct {
	start uint32
	end   uint32
}

// tcpRxSeqTracker maintains RFC 793 contiguous received sequence space (RCV.NXT)
// plus a fixed-size, zero-allocation out-of-order interval table so normal
// network reordering does not emit premature "ghost ACKs" across gaps.
// SACK blocks follow RFC 2018 Section 4 (most-recently-received block first)
// and deduplicate identical consecutive SACK advertisements.
type tcpRxSeqTracker struct {
	mu          sync.Mutex
	contig      atomic.Uint32
	ooo         [rxSeqMaxOOO]rxSeqSpan
	oooLen      int
	lastSpan    rxSeqSpan
	hasLastSpan bool
	gapSinceNs  int64
	highSeq     uint32
	sentAck     uint32
	sentS1L     uint32
	sentS1R     uint32
	sentValid   bool
}

func (t *tcpRxSeqTracker) init(nextSeq uint32) {
	t.mu.Lock()
	t.contig.Store(nextSeq)
	t.highSeq = nextSeq
	t.oooLen = 0
	t.hasLastSpan = false
	t.gapSinceNs = 0
	t.sentValid = false
	t.mu.Unlock()
}

func (t *tcpRxSeqTracker) load() uint32 {
	return t.contig.Load()
}

// advanceDirect unconditionally advances contiguous RCV.NXT (used during
// handshake reassembly, CCS, close_notify, and FIN processing).
func (t *tcpRxSeqTracker) advanceDirect(endSeq uint32) {
	t.mu.Lock()
	cur := t.contig.Load()
	if SeqAfter(endSeq, cur) {
		cur = endSeq
		if SeqAfter(cur, t.highSeq) {
			t.highSeq = cur
		}
		t.drainOOOLocked(&cur)
		t.contig.Store(cur)
	}
	t.mu.Unlock()
}

func (t *tcpRxSeqTracker) drainOOOLocked(cur *uint32) {
	w := 0
	for i := 0; i < t.oooLen; i++ {
		sp := t.ooo[i]
		if !SeqAfter(sp.end, *cur) {
			continue
		}
		if !SeqAfter(sp.start, *cur) {
			*cur = sp.end
			continue
		}
		t.ooo[w] = sp
		w++
	}
	t.oooLen = w
	if t.oooLen == 0 {
		t.gapSinceNs = 0
		t.hasLastSpan = false
	} else if t.hasLastSpan && !SeqAfter(t.lastSpan.end, *cur) {
		t.lastSpan = t.ooo[t.oooLen-1]
	}
}

func dynamicTCPWindow(rxLen, rxCap int, seq uint32) uint16 {
	// Vary window naturally like a real OS socket receive buffer (never frozen at 65535).
	base := uint32(packet.DefaultWindow)
	if rxCap > 0 && rxLen > 0 {
		used := (uint32(rxLen) * 16384) / uint32(rxCap)
		if used < base-8192 {
			base -= used
		}
	}
	// Add gentle low-order jitter (~0..2048) tied to sequence progression.
	jitter := ((seq >> 4) ^ (seq >> 12)) & 0x07FF
	if base > 4096+jitter {
		base -= jitter
	}
	return uint16(base)
}

func (t *tcpRxSeqTracker) mergeForwardLocked(idx int) {
	j := idx + 1
	for j < t.oooLen && !SeqAfter(t.ooo[j].start, t.ooo[idx].end) {
		if SeqAfter(t.ooo[j].end, t.ooo[idx].end) {
			t.ooo[idx].end = t.ooo[j].end
		}
		j++
	}
	if j > idx+1 {
		copy(t.ooo[idx+1:], t.ooo[j:t.oooLen])
		t.oooLen -= (j - (idx + 1))
	}
}

func (t *tcpRxSeqTracker) insertOOOLocked(start, end uint32) rxSeqSpan {
	// Insert [start, end) into sorted, merged t.ooo[:t.oooLen] and return the merged span.
	pos := 0
	for pos < t.oooLen && SeqAfter(start, t.ooo[pos].start) {
		pos++
	}
	// Try merging with predecessor.
	if pos > 0 && !SeqAfter(start, t.ooo[pos-1].end) {
		if SeqAfter(end, t.ooo[pos-1].end) {
			t.ooo[pos-1].end = end
		}
		t.mergeForwardLocked(pos - 1)
		return t.ooo[pos-1]
	}
	// Try merging with successor.
	if pos < t.oooLen && !SeqAfter(t.ooo[pos].start, end) {
		t.ooo[pos].start = start
		if SeqAfter(end, t.ooo[pos].end) {
			t.ooo[pos].end = end
		}
		t.mergeForwardLocked(pos)
		return t.ooo[pos]
	}
	if t.oooLen < rxSeqMaxOOO {
		copy(t.ooo[pos+1:t.oooLen+1], t.ooo[pos:t.oooLen])
		t.ooo[pos] = rxSeqSpan{start: start, end: end}
		t.oooLen++
		return t.ooo[pos]
	}
	if pos == rxSeqMaxOOO {
		t.ooo[rxSeqMaxOOO-1].end = end
		return t.ooo[rxSeqMaxOOO-1]
	}
	t.ooo[rxSeqMaxOOO-1] = rxSeqSpan{start: start, end: end}
	return t.ooo[rxSeqMaxOOO-1]
}

func (t *tcpRxSeqTracker) currentSACKLocked() (count int, s1L, s1R, s2L, s2R uint32) {
	if t.oooLen == 0 {
		return 0, 0, 0, 0, 0
	}
	primary := t.ooo[t.oooLen-1]
	if t.hasLastSpan {
		primary = t.lastSpan
	}
	s1L, s1R = primary.start, primary.end
	count = 1
	// Include oldest block as 2nd SACK block if distinct from primary (RFC 2018).
	if t.oooLen >= 2 && t.ooo[0] != primary {
		s2L, s2R = t.ooo[0].start, t.ooo[0].end
		count = 2
	}
	return count, s1L, s1R, s2L, s2R
}

// markSACKSent records the most recently emitted SACK pure ACK to suppress
// identical consecutive SACK advertisements.
func (t *tcpRxSeqTracker) markSACKSent(ack, s1L, s1R uint32) {
	t.mu.Lock()
	t.sentAck = ack
	t.sentS1L = s1L
	t.sentS1R = s1R
	t.sentValid = true
	t.mu.Unlock()
}

func (t *tcpRxSeqTracker) sackResultLocked(ackNum uint32) (uint32, int, uint32, uint32, uint32, uint32, bool) {
	sackCount, s1L, s1R, s2L, s2R := t.currentSACKLocked()
	sackChanged := sackCount > 0 && (!t.sentValid || t.sentAck != ackNum || t.sentS1L != s1L || t.sentS1R != s1R)
	return ackNum, sackCount, s1L, s1R, s2L, s2R, sackChanged
}

// onData records a received TCP payload segment [seq, seq+length) and returns
// the current contiguous ACK number, up to 2 RFC 2018 SACK blocks (newest block
// first), and whether the SACK/ACK state changed since the last SACK pure ACK.
func (t *tcpRxSeqTracker) onData(seq, length uint32, nowNs int64, winBytes uint32) (ackNum uint32, sackCount int, s1L, s1R, s2L, s2R uint32, sackChanged bool) {
	if length == 0 {
		t.mu.Lock()
		defer t.mu.Unlock()
		return t.sackResultLocked(t.contig.Load())
	}
	end := seq + length
	t.mu.Lock()
	defer t.mu.Unlock()
	cur := t.contig.Load()
	if !SeqAfter(end, cur) {
		return t.sackResultLocked(cur)
	}
	if SeqAfter(end, t.highSeq) {
		t.highSeq = end
	}
	if !SeqAfter(seq, cur) {
		// In-order or overlapping front edge: advance contiguous RCV.NXT.
		cur = end
		if t.oooLen > 0 {
			t.drainOOOLocked(&cur)
		}
		t.sentValid = false
	} else {
		// Out-of-order segment creating or extending a gap [cur, seq).
		if t.gapSinceNs == 0 {
			t.gapSinceNs = nowNs
		}
		t.lastSpan = t.insertOOOLocked(seq, end)
		t.hasLastSpan = true
		maxSpan := winBytes / 2
		if maxSpan < 256*1024 {
			maxSpan = 256 * 1024
		}
		for t.oooLen > 0 && (t.oooLen >= rxSeqMaxOOO || uint32(t.highSeq-cur) > maxSpan || (t.gapSinceNs != 0 && nowNs-t.gapSinceNs >= rxSeqGapHoldMaxNs)) {
			// Skip oldest unrecovered wire gap so RCV.NXT stays safely inside middlebox window.
			cur = t.ooo[0].end
			copy(t.ooo[0:], t.ooo[1:t.oooLen])
			t.oooLen--
			t.drainOOOLocked(&cur)
			if t.oooLen > 0 {
				t.gapSinceNs = nowNs
			}
			t.sentValid = false
		}
	}
	t.contig.Store(cur)
	return t.sackResultLocked(cur)
}
