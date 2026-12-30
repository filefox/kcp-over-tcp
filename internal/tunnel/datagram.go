package tunnel

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net/netip"
	"sync"
	"time"

	"kot/internal/tunnelproto"
)

const (
	// Datagram wire header carried inside FrameKindDatagram:
	// [2B SessionID BE][2B DatagramID BE][1B FragIndex|FlagClose][1B FragCount][FragPayload]
	dgramHdrLen        = 6
	dgramFlagClose     = byte(0x80)
	dgramFragIdxMask   = byte(0x3F)
	dgramMaxFrags      = 64
	dgramReasmSlots    = 256
	dgramReasmTTL      = 2 * time.Second
	dgramControlSessID = uint16(0)

	// Datagram FEC wire header carried inside FrameKindDatagramFEC:
	// [2B SessionID BE][2B BaseSeq BE][1B WindowLen (1..8)][1B ParityFlags][2B MaxOrigLen BE][XOR payload]
	dgramFECHdrLen     = 8
	dgramFECMaxWindow  = 8
	dgramFECRingSize   = 32
	dgramFECPendingCap = 4
	dgramFECMicroWin   = 8 * time.Millisecond
	dgramFECTailFlush  = 4 * time.Millisecond

	defaultDgramFragMax = 1180 // fits comfortably inside IPv4/IPv6 TLS v2 & UDPMasq MTU
)

var (
	errDgramBadFrame = errors.New("malformed native datagram frame")
	errDgramTooLarge = errors.New("datagram exceeds maximum fragment capacity")
)

type dgramFrame struct {
	sessionID  uint16
	datagramID uint16
	fragIdx    uint8
	fragCount  uint8
	isClose    bool
	payload    []byte
}

func encodeDatagramFrame(dst []byte, sessionID, datagramID uint16, fragIdx, fragCount uint8, isClose bool, payload []byte) []byte {
	need := dgramHdrLen + len(payload)
	if cap(dst) < need {
		dst = make([]byte, need)
	} else {
		dst = dst[:need]
	}
	binary.BigEndian.PutUint16(dst[0:2], sessionID)
	binary.BigEndian.PutUint16(dst[2:4], datagramID)
	b4 := fragIdx & dgramFragIdxMask
	if isClose {
		b4 |= dgramFlagClose
	}
	dst[4] = b4
	dst[5] = fragCount
	copy(dst[dgramHdrLen:], payload)
	return dst
}

func decodeDatagramFrame(raw []byte) (dgramFrame, error) {
	if len(raw) < dgramHdrLen {
		return dgramFrame{}, errDgramBadFrame
	}
	b4 := raw[4]
	fc := raw[5]
	isClose := (b4 & dgramFlagClose) != 0
	fi := b4 & dgramFragIdxMask
	if !isClose && (fc == 0 || fc > dgramMaxFrags || fi >= fc) {
		return dgramFrame{}, errDgramBadFrame
	}
	return dgramFrame{
		sessionID:  binary.BigEndian.Uint16(raw[0:2]),
		datagramID: binary.BigEndian.Uint16(raw[2:4]),
		fragIdx:    fi,
		fragCount:  fc,
		isClose:    isClose,
		payload:    raw[dgramHdrLen:],
	}, nil
}

// encodeDatagramBody encodes [ATYP][ADDR][2B PORT][UDPPayload].
func encodeDatagramBody(dst []byte, ap netip.AddrPort, domain string, udpPayload []byte) ([]byte, error) {
	if len(udpPayload) > tunnelproto.MaxUDPPayload {
		return nil, tunnelproto.ErrUDPPayloadTooLarge
	}
	dst = dst[:0]
	if ap.IsValid() {
		dst = tunnelproto.EncodeAddrPort(dst, ap)
	} else {
		var err error
		dst, err = tunnelproto.EncodeAddress(dst, domain)
		if err != nil {
			return nil, err
		}
	}
	dst = append(dst, udpPayload...)
	return dst, nil
}

func decodeDatagramBody(body []byte) (ap netip.AddrPort, domain string, payload []byte, err error) {
	r := bytes.NewReader(body)
	ap, domain, err = tunnelproto.ReadAddrPort(r)
	if err != nil {
		return netip.AddrPort{}, "", nil, err
	}
	rem := len(body) - (len(body) - r.Len())
	return ap, domain, body[len(body)-rem:], nil
}

// splitDatagramFragments splits an encoded datagram body into <=maxFrag chunks.
func splitDatagramFragments(sessionID, datagramID uint16, body []byte, maxFrag int, emit func(frame []byte)) error {
	if maxFrag < 64 {
		maxFrag = defaultDgramFragMax
	}
	if len(body) == 0 {
		var sbuf [dgramHdrLen]byte
		emit(encodeDatagramFrame(sbuf[:], sessionID, datagramID, 0, 1, false, nil))
		return nil
	}
	count := (len(body) + maxFrag - 1) / maxFrag
	if count > dgramMaxFrags {
		return errDgramTooLarge
	}
	var stackBuf [dgramHdrLen + defaultDgramFragMax]byte
	for i := 0; i < count; i++ {
		lo := i * maxFrag
		hi := min(lo+maxFrag, len(body))
		var dst []byte
		if dgramHdrLen+(hi-lo) <= len(stackBuf) {
			dst = stackBuf[:0]
		}
		emit(encodeDatagramFrame(dst, sessionID, datagramID, uint8(i), uint8(count), false, body[lo:hi]))
	}
	return nil
}

type dgramReasmKey struct {
	owner      string
	sessionID  uint16
	datagramID uint16
}

type dgramReasmSlot struct {
	inUse      bool
	key        dgramReasmKey
	fragCount  uint8
	gotCount   uint8
	gotMask    uint64
	frags      [dgramMaxFrags][]byte
	totalBytes int
	createdAt  time.Time
}

func (s *dgramReasmSlot) reset() {
	for i := 0; i < int(s.fragCount); i++ {
		s.frags[i] = nil
	}
	s.inUse = false
	s.key = dgramReasmKey{}
	s.fragCount = 0
	s.gotCount = 0
	s.gotMask = 0
	s.totalBytes = 0
	s.createdAt = time.Time{}
}

// datagramReassembler is a bounded 256-slot TTL reassembly table that keeps
// memory strictly capped and never holds single-fragment datagrams.
type datagramReassembler struct {
	mu    sync.Mutex
	slots [dgramReasmSlots]dgramReasmSlot
	next  int
}

// push ingests a decoded dgramFrame and returns the assembled body once complete.
func (r *datagramReassembler) push(owner string, df dgramFrame, now time.Time) (body []byte, complete bool) {
	if df.fragCount <= 1 {
		out := make([]byte, len(df.payload))
		copy(out, df.payload)
		return out, true
	}
	key := dgramReasmKey{owner: owner, sessionID: df.sessionID, datagramID: df.datagramID}

	r.mu.Lock()
	defer r.mu.Unlock()

	slotIdx := -1
	freeIdx := -1
	oldestIdx := 0
	var oldestAt time.Time
	for i := range r.slots {
		sl := &r.slots[i]
		if sl.inUse && now.Sub(sl.createdAt) >= dgramReasmTTL {
			sl.reset()
		}
		if sl.inUse {
			if sl.key == key {
				slotIdx = i
				break
			}
			if oldestAt.IsZero() || sl.createdAt.Before(oldestAt) {
				oldestAt = sl.createdAt
				oldestIdx = i
			}
		} else if freeIdx == -1 {
			freeIdx = i
		}
	}

	if slotIdx == -1 {
		if freeIdx != -1 {
			slotIdx = freeIdx
		} else {
			slotIdx = oldestIdx
		}
		sl := &r.slots[slotIdx]
		sl.reset()
		sl.inUse = true
		sl.key = key
		sl.fragCount = df.fragCount
		sl.createdAt = now
	}

	sl := &r.slots[slotIdx]
	if sl.fragCount != df.fragCount || df.fragIdx >= sl.fragCount {
		sl.reset()
		return nil, false
	}
	bit := uint64(1) << uint(df.fragIdx)
	if (sl.gotMask & bit) == 0 {
		cp := make([]byte, len(df.payload))
		copy(cp, df.payload)
		sl.frags[df.fragIdx] = cp
		sl.gotMask |= bit
		sl.gotCount++
		sl.totalBytes += len(cp)
	}
	if sl.gotCount < sl.fragCount {
		return nil, false
	}
	out := make([]byte, 0, sl.totalBytes)
	for i := 0; i < int(sl.fragCount); i++ {
		out = append(out, sl.frags[i]...)
	}
	sl.reset()
	return out, true
}

// datagramFECEncoder accumulates recent outgoing FrameKindDatagram payloads per
// session and emits lightweight rolling-window XOR repair frames (FrameKindDatagramFEC).
// It is never allowed to block or delay the primary datagram transmission.
type datagramFECEncoder struct {
	mu       sync.Mutex
	mode     string // "auto", "on", "off"
	sessID   uint16
	baseSeq  uint16
	winLen   int
	maxOrig  int
	xorBuf   []byte
	lastAt   time.Time
	timer    *time.Timer
	emitFn   func(fecFrame []byte)
	lossFn   func() float64
	stopDone bool
}

func newDatagramFECEncoder(sessID uint16, mode string, lossFn func() float64, emitFn func([]byte)) *datagramFECEncoder {
	if mode == "" {
		mode = "auto"
	}
	return &datagramFECEncoder{
		mode:   mode,
		sessID: sessID,
		lossFn: lossFn,
		emitFn: emitFn,
	}
}

func (e *datagramFECEncoder) desiredStrideLocked() int {
	switch e.mode {
	case "off":
		return 0
	case "on":
		if e.lossFn != nil && e.lossFn() > 0.10 {
			return 2
		}
		return 4
	default: // "auto"
		if e.lossFn == nil {
			return 0
		}
		loss := e.lossFn()
		switch {
		case loss > 0.08:
			return 2
		case loss >= 0.005:
			return 4
		default:
			return 0
		}
	}
}

// Observe folds a just-sent FrameKindDatagram wire frame (starting with the 6B header)
// into the current XOR group and immediately returns a repair frame when the group closes.
func (e *datagramFECEncoder) Observe(seq uint16, dgramWire []byte) (parity []byte, ok bool) {
	if e == nil || len(dgramWire) == 0 || len(dgramWire) > defaultDgramFragMax+dgramHdrLen+64 {
		return nil, false
	}
	e.mu.Lock()
	if e.stopDone {
		e.mu.Unlock()
		return nil, false
	}
	stride := e.desiredStrideLocked()
	if stride <= 0 {
		e.resetGroupLocked()
		e.mu.Unlock()
		return nil, false
	}
	// Reset group if sequence is non-contiguous (e.g. multi-fragment jump or wrap).
	if e.winLen > 0 && uint16(e.baseSeq+uint16(e.winLen)) != seq {
		e.resetGroupLocked()
	}
	if e.winLen == 0 {
		e.baseSeq = seq
	}
	needLen := 2 + len(dgramWire)
	if len(e.xorBuf) < needLen {
		grown := make([]byte, needLen)
		copy(grown, e.xorBuf)
		e.xorBuf = grown
	}
	// Fold 2-byte big-endian origLen followed by origWire bytes.
	e.xorBuf[0] ^= byte(len(dgramWire) >> 8)
	e.xorBuf[1] ^= byte(len(dgramWire))
	for i := range dgramWire {
		e.xorBuf[2+i] ^= dgramWire[i]
	}
	if len(dgramWire) > e.maxOrig {
		e.maxOrig = len(dgramWire)
	}
	e.winLen++
	e.lastAt = time.Now()

	if e.winLen >= stride {
		pkt := e.buildParityLocked()
		e.resetGroupLocked()
		e.mu.Unlock()
		return pkt, true
	}
	e.armTailTimerLocked()
	e.mu.Unlock()
	return nil, false
}

func (e *datagramFECEncoder) buildParityLocked() []byte {
	xorLen := 2 + e.maxOrig
	out := make([]byte, dgramFECHdrLen+xorLen)
	binary.BigEndian.PutUint16(out[0:2], e.sessID)
	binary.BigEndian.PutUint16(out[2:4], e.baseSeq)
	out[4] = uint8(e.winLen)
	out[5] = 0 // ParityFlags reserved
	binary.BigEndian.PutUint16(out[6:8], uint16(e.maxOrig))
	copy(out[dgramFECHdrLen:], e.xorBuf[:xorLen])
	return out
}

func (e *datagramFECEncoder) resetGroupLocked() {
	if e.timer != nil {
		e.timer.Stop()
		e.timer = nil
	}
	e.winLen = 0
	e.maxOrig = 0
	clear(e.xorBuf)
}

func (e *datagramFECEncoder) armTailTimerLocked() {
	if e.timer != nil || e.emitFn == nil {
		return
	}
	e.timer = time.AfterFunc(dgramFECTailFlush, func() {
		e.mu.Lock()
		if e.stopDone || e.winLen == 0 {
			e.timer = nil
			e.mu.Unlock()
			return
		}
		pkt := e.buildParityLocked()
		e.resetGroupLocked()
		emit := e.emitFn
		e.mu.Unlock()
		if emit != nil {
			emit(pkt)
		}
	})
}

func (e *datagramFECEncoder) Close() {
	if e == nil {
		return
	}
	e.mu.Lock()
	e.stopDone = true
	e.resetGroupLocked()
	e.mu.Unlock()
}

type dgramFECSlot struct {
	valid bool
	seq   uint16
	wire  []byte
}

type dgramPendingParity struct {
	valid     bool
	baseSeq   uint16
	winLen    uint8
	maxOrig   uint16
	xorBuf    []byte
	expiresAt time.Time
}

type dgramFECSessionState struct {
	ring    [dgramFECRingSize]dgramFECSlot
	pending [dgramFECPendingCap]dgramPendingParity
	lastAt  time.Time
}

func (st *dgramFECSessionState) record(seq uint16, wire []byte, now time.Time) {
	idx := seq % dgramFECRingSize
	cp := make([]byte, len(wire))
	copy(cp, wire)
	st.ring[idx] = dgramFECSlot{valid: true, seq: seq, wire: cp}
	st.lastAt = now
}

func (st *dgramFECSessionState) lookup(seq uint16) ([]byte, bool) {
	sl := st.ring[seq%dgramFECRingSize]
	if sl.valid && sl.seq == seq {
		return sl.wire, true
	}
	return nil, false
}

func (st *dgramFECSessionState) tryRecover(baseSeq uint16, winLen uint8, maxOrig uint16, xorBuf []byte) (missingSeq uint16, recovered []byte, resolved, needWait bool) {
	if winLen == 0 || winLen > dgramFECMaxWindow || len(xorBuf) < 2+int(maxOrig) {
		return 0, nil, true, false
	}
	missingCnt := 0
	var missSeq uint16
	for i := uint8(0); i < winLen; i++ {
		s := baseSeq + uint16(i)
		if _, ok := st.lookup(s); !ok {
			missingCnt++
			missSeq = s
		}
	}
	if missingCnt == 0 {
		return 0, nil, true, false
	}
	if missingCnt > 1 {
		return 0, nil, false, true
	}
	acc := make([]byte, 2+int(maxOrig))
	copy(acc, xorBuf[:2+int(maxOrig)])
	for i := uint8(0); i < winLen; i++ {
		s := baseSeq + uint16(i)
		if s == missSeq {
			continue
		}
		w, _ := st.lookup(s)
		acc[0] ^= byte(len(w) >> 8)
		acc[1] ^= byte(len(w))
		for j := range w {
			if 2+j < len(acc) {
				acc[2+j] ^= w[j]
			}
		}
	}
	origLen := int(binary.BigEndian.Uint16(acc[0:2]))
	if origLen < dgramHdrLen || 2+origLen > len(acc) {
		return 0, nil, true, false
	}
	out := make([]byte, origLen)
	copy(out, acc[2:2+origLen])
	return missSeq, out, true, false
}

type dgramFECKey struct {
	owner     string
	sessionID uint16
}

// datagramFECDecoder stores arrived datagram frames in a tiny ring and attempts
// immediate or <=8ms micro-window XOR recovery. It NEVER holds back arriving frames.
type datagramFECDecoder struct {
	mu       sync.Mutex
	sessions map[dgramFECKey]*dgramFECSessionState
}

func newDatagramFECDecoder() *datagramFECDecoder {
	return &datagramFECDecoder{sessions: make(map[dgramFECKey]*dgramFECSessionState)}
}

func (d *datagramFECDecoder) getSessionLocked(owner string, sessionID uint16, now time.Time) *dgramFECSessionState {
	key := dgramFECKey{owner: owner, sessionID: sessionID}
	st := d.sessions[key]
	if st == nil {
		if len(d.sessions) > 512 {
			for k, v := range d.sessions {
				if now.Sub(v.lastAt) > 2*time.Minute {
					delete(d.sessions, k)
				}
			}
		}
		st = &dgramFECSessionState{}
		d.sessions[key] = st
	}
	return st
}

// RecordData records an arriving FrameKindDatagram wire frame and retries any
// pending parity packets within their 8ms micro-window.
func (d *datagramFECDecoder) RecordData(owner string, sessionID, seq uint16, wire []byte, now time.Time) (recovered [][]byte) {
	d.mu.Lock()
	defer d.mu.Unlock()
	st := d.getSessionLocked(owner, sessionID, now)
	st.record(seq, wire, now)
	for i := range st.pending {
		p := &st.pending[i]
		if !p.valid {
			continue
		}
		if now.After(p.expiresAt) {
			p.valid = false
			p.xorBuf = nil
			continue
		}
		missSeq, rec, resolved, _ := st.tryRecover(p.baseSeq, p.winLen, p.maxOrig, p.xorBuf)
		if resolved {
			p.valid = false
			p.xorBuf = nil
			if len(rec) > 0 {
				st.record(missSeq, rec, now)
				recovered = append(recovered, rec)
			}
		}
	}
	return recovered
}

// IngestParity decodes a FrameKindDatagramFEC frame and either immediately
// recovers a single missing packet or buffers it for up to 8ms.
func (d *datagramFECDecoder) IngestParity(owner string, raw []byte, now time.Time) (recovered []byte, ok bool) {
	if len(raw) < dgramFECHdrLen+2 {
		return nil, false
	}
	sessID := binary.BigEndian.Uint16(raw[0:2])
	baseSeq := binary.BigEndian.Uint16(raw[2:4])
	winLen := raw[4]
	maxOrig := binary.BigEndian.Uint16(raw[6:8])
	xorBuf := raw[dgramFECHdrLen:]
	if winLen == 0 || winLen > dgramFECMaxWindow || len(xorBuf) < 2+int(maxOrig) {
		return nil, false
	}

	d.mu.Lock()
	defer d.mu.Unlock()
	st := d.getSessionLocked(owner, sessID, now)
	st.lastAt = now
	missSeq, rec, resolved, needWait := st.tryRecover(baseSeq, winLen, maxOrig, xorBuf)
	if resolved {
		if len(rec) > 0 {
			st.record(missSeq, rec, now)
			return rec, true
		}
		return nil, false
	}
	if !needWait {
		return nil, false
	}
	slot := 0
	for i := range st.pending {
		if !st.pending[i].valid || now.After(st.pending[i].expiresAt) {
			slot = i
			break
		}
		if st.pending[i].expiresAt.Before(st.pending[slot].expiresAt) {
			slot = i
		}
	}
	cp := make([]byte, 2+int(maxOrig))
	copy(cp, xorBuf[:2+int(maxOrig)])
	st.pending[slot] = dgramPendingParity{
		valid:     true,
		baseSeq:   baseSeq,
		winLen:    winLen,
		maxOrig:   maxOrig,
		xorBuf:    cp,
		expiresAt: now.Add(dgramFECMicroWin),
	}
	return nil, false
}

// DeleteSession releases FEC state when a UDP session closes.
func (d *datagramFECDecoder) DeleteSession(owner string, sessionID uint16) {
	d.mu.Lock()
	delete(d.sessions, dgramFECKey{owner: owner, sessionID: sessionID})
	d.mu.Unlock()
}
