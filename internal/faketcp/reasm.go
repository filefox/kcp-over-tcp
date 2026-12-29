package faketcp

import (
	"encoding/binary"

	"kcp-over-tcp/internal/crypto"
)

// tlsRecordReassembler performs sequence-anchored, bounded out-of-order
// reassembly for multi-segment TLS handshake records (ClientHello on the server,
// ServerHello on the client) while keeping single-segment records zero-alloc.
type tlsRecordReassembler struct {
	started     bool
	expectedLen int
	rcvNxt      uint32
	buf         []byte
	ooo         map[uint32][]byte
}

func (r *tlsRecordReassembler) reset() {
	r.started = false
	r.expectedLen = 0
	r.rcvNxt = 0
	r.buf = nil
	r.ooo = nil
}

func (r *tlsRecordReassembler) hasOOO() bool {
	return len(r.ooo) > 0
}

func (r *tlsRecordReassembler) bufferOOO(isnStart, seq uint32, payload []byte, maxLen, maxOOO int) bool {
	rel := uint32(seq - isnStart)
	if int(rel)+len(payload) > maxLen || len(r.ooo) >= maxOOO {
		return false
	}
	if r.ooo == nil {
		r.ooo = make(map[uint32][]byte, 2)
	}
	if prev, exists := r.ooo[seq]; !exists || len(payload) > len(prev) {
		r.ooo[seq] = append([]byte(nil), payload...)
	}
	return true
}

func (r *tlsRecordReassembler) appendInOrder(seq uint32, data []byte) bool {
	endSeq := seq + uint32(len(data))
	if SeqAfter(seq, r.rcvNxt) || !SeqAfter(endSeq, r.rcvNxt) {
		return false
	}
	skip := int(r.rcvNxt - seq)
	need := r.expectedLen - len(r.buf)
	chunk := data[skip:]
	if len(chunk) > need {
		chunk = chunk[:need]
	}
	r.buf = append(r.buf, chunk...)
	r.rcvNxt += uint32(len(chunk))
	return true
}

func (r *tlsRecordReassembler) drainOOO() {
	for len(r.ooo) > 0 && len(r.buf) < r.expectedLen {
		progressed := false
		for oSeq, oData := range r.ooo {
			if SeqAfter(oSeq, r.rcvNxt) {
				continue
			}
			delete(r.ooo, oSeq)
			r.appendInOrder(oSeq, oData)
			progressed = true
			break
		}
		if !progressed {
			break
		}
	}
}

func isTLSClientHelloStart(payload []byte) (int, bool) {
	if len(payload) < 5 || payload[0] != crypto.TLSRecordHandshake {
		return 0, false
	}
	ver := binary.BigEndian.Uint16(payload[1:3])
	if ver != crypto.TLSVersion10 && ver != crypto.TLSVersion12 {
		return 0, false
	}
	recLen := int(binary.BigEndian.Uint16(payload[3:5]))
	total := 5 + recLen
	if recLen < 4 || total > maxPendingTLSClientHello {
		return 0, false
	}
	return total, true
}

// ingestServerHello reassembles single-segment, split, overlapping, and OOO
// TLS ServerHello records anchored at isnStart.
func (r *tlsRecordReassembler) ingestServerHello(isnStart, seq uint32, payload []byte) (fullSH []byte, endSeq uint32, needACK bool, ackNum uint32) {
	endSeq = seq + uint32(len(payload))
	if len(r.buf) == 0 {
		if seq == isnStart && len(payload) > 5 && payload[0] == crypto.TLSRecordHandshake {
			recLen := int(binary.BigEndian.Uint16(payload[3:5]))
			total := 5 + recLen
			if total <= len(payload) || total > maxClientSHReasm {
				r.ooo = nil
				return payload, endSeq, false, 0
			}
			r.started = true
			r.buf = append(r.buf[:0], payload...)
			r.expectedLen = total
			r.rcvNxt = endSeq
		} else if len(payload) > 0 && SeqAfter(seq, isnStart) {
			if r.bufferOOO(isnStart, seq, payload, maxClientSHReasm, maxClientSHOOO) {
				return nil, 0, true, isnStart
			}
			return nil, 0, false, 0
		} else if len(payload) > 5 && payload[0] == crypto.TLSRecordHandshake {
			return payload, endSeq, false, 0
		} else {
			return nil, 0, false, 0
		}
	} else if len(payload) > 0 {
		if !SeqAfter(seq, r.rcvNxt) {
			r.appendInOrder(seq, payload)
		} else {
			r.bufferOOO(isnStart, seq, payload, maxClientSHReasm, maxClientSHOOO)
		}
	}

	r.drainOOO()

	if len(r.buf) >= r.expectedLen {
		fullSH = append([]byte(nil), r.buf[:r.expectedLen]...)
		endSeq = r.rcvNxt
		r.ooo = nil
		return fullSH, endSeq, false, 0
	}
	return nil, 0, true, r.rcvNxt
}

// ingestClientHello reassembles multi-segment and OOO TLS ClientHello records
// anchored at isnStart while keeping single-segment handshakes zero-alloc.
func (r *tlsRecordReassembler) ingestClientHello(isnStart, seq uint32, payload []byte) (out []byte, startSeq uint32, needMore bool, ackNum uint32, extraOOO map[uint32][]byte) {
	if !r.started {
		if seq == isnStart {
			total, ok := isTLSClientHelloStart(payload)
			if !ok {
				extra := r.ooo
				r.ooo = nil
				return payload, seq, false, 0, extra
			}
			if len(payload) >= total {
				return payload, seq, false, 0, nil
			}
			r.started = true
			r.expectedLen = total
			r.rcvNxt = isnStart
			r.buf = make([]byte, 0, total)
		} else if len(payload) > 0 && SeqAfter(seq, isnStart) {
			if r.bufferOOO(isnStart, seq, payload, maxPendingTLSClientHello, maxPendingTLSOOO) {
				return nil, isnStart, true, isnStart, nil
			}
			return payload, seq, false, 0, nil
		} else {
			return payload, seq, false, 0, nil
		}
	}

	if len(payload) > 0 {
		if !SeqAfter(seq, r.rcvNxt) {
			r.appendInOrder(seq, payload)
		} else {
			r.bufferOOO(isnStart, seq, payload, maxPendingTLSClientHello, maxPendingTLSOOO)
		}
	}

	r.drainOOO()

	if len(r.buf) >= r.expectedLen {
		full := r.buf[:r.expectedLen]
		r.buf = nil
		r.ooo = nil
		r.started = false
		return full, isnStart, false, 0, nil
	}
	return nil, isnStart, true, r.rcvNxt, nil
}
