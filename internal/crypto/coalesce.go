package crypto

import (
	"encoding/binary"

	"kot/internal/packet"
)

func isValidTLSAppDataAt(b []byte) (int, bool) {
	if len(b) < 29 || b[0] != TLSRecordAppData || b[1] != 0x03 || b[2] != 0x03 {
		return 0, false
	}
	recLen := int(binary.BigEndian.Uint16(b[3:5]))
	if recLen < 24 || recLen > 16384 {
		return 0, false
	}
	return recLen, true
}

// IsMultiTLSAppData reports in O(1) whether payload begins with a complete
// standalone TLS 1.3 Application Data record immediately followed by another
// valid TLS 1.3 Application Data record (from NIC GRO or small-batch coalescing).
func IsMultiTLSAppData(payload []byte) bool {
	recLen, ok := isValidTLSAppDataAt(payload)
	if !ok {
		return false
	}
	full := 5 + recLen
	if full+29 > len(payload) {
		return false
	}
	_, ok2 := isValidTLSAppDataAt(payload[full:])
	return ok2
}

func tlsTailValid(rem []byte, seg int) bool {
	if len(rem) == 0 {
		return true
	}
	if _, ok := isValidTLSAppDataAt(rem); ok {
		return true
	}
	if len(rem) >= 24 && len(rem)%seg == 0 {
		return true
	}
	// Check if a sequence of seg-sized continuation chunks ends at EOF or a TLS record header.
	for pos := seg; pos <= len(rem); pos += seg {
		if pos == len(rem) {
			return true
		}
		if _, ok := isValidTLSAppDataAt(rem[pos:]); ok {
			return true
		}
	}
	return false
}

// SplitCoalescedFrames splits a NIC-GRO-coalesced Fake-TCP payload into individual
// wire sub-frames (each <= maxSeg) using framing headers, record lengths, or
// hintSegLen (last authenticated continuation/native frame length).
func SplitCoalescedFrames(payload []byte, tlsMode bool, hintSegLen int, dst [][]byte) ([][]byte, bool) {
	if len(payload) < 48 {
		return nil, false
	}
	if !tlsMode {
		return splitCoalescedNativeFrames(payload, hintSegLen, dst)
	}
	return splitCoalescedTLSFrames(payload, hintSegLen, dst)
}

func isNativeWireFrameByte(b byte) bool {
	return b == FrameData || b == FrameDatagram || b == FrameDatagramFEC
}

func splitCoalescedNativeFrames(payload []byte, hintSegLen int, dst [][]byte) ([][]byte, bool) {
	const maxSeg = packet.MaxTCPPayload
	out := dst[:0]
	n := len(payload)
	pos := 0
	for pos < n {
		if !isNativeWireFrameByte(payload[pos]) || n-pos < 25 {
			return nil, false
		}
		curCtr := binary.BigEndian.Uint64(payload[pos+1 : pos+9])
		if pos+maxSeg >= n && n-pos <= maxSeg {
			out = append(out, payload[pos:n])
			return out, len(out) >= 2
		}
		if hintSegLen >= 25 && hintSegLen <= maxSeg && pos+hintSegLen < n && isNativeWireFrameByte(payload[pos+hintSegLen]) {
			if n-pos-hintSegLen >= 25 {
				nc := binary.BigEndian.Uint64(payload[pos+hintSegLen+1 : pos+hintSegLen+9])
				if nc != curCtr && ((nc > curCtr && nc-curCtr <= 64) || (curCtr > nc && curCtr-nc <= 64)) {
					out = append(out, payload[pos:pos+hintSegLen])
					pos += hintSegLen
					continue
				}
			}
		}
		limit := maxSeg
		if n-pos-25 < limit {
			limit = n - pos - 25
		}
		matched := 0
		for pass := 0; pass < 2 && matched == 0; pass++ {
			for seg := 25; seg <= limit; seg++ {
				if !isNativeWireFrameByte(payload[pos+seg]) {
					continue
				}
				nc := binary.BigEndian.Uint64(payload[pos+seg+1 : pos+seg+9])
				if pass == 0 {
					if nc == curCtr+1 {
						matched = seg
						break
					}
				} else if nc != curCtr && ((nc > curCtr && nc-curCtr <= 64) || (curCtr > nc && curCtr-nc <= 64)) {
					matched = seg
					break
				}
			}
		}
		if matched == 0 {
			return nil, false
		}
		out = append(out, payload[pos:pos+matched])
		pos += matched
	}
	return out, len(out) >= 2
}

// splitCoalescedTLSFrames splits standalone records, virtual multi-segment records
// (17 03 03 <K*segLen>), and pure continuation bursts.
func splitCoalescedTLSFrames(payload []byte, hintSegLen int, dst [][]byte) ([][]byte, bool) {
	const maxSeg = packet.MaxTCPPayload
	out := dst[:0]
	n := len(payload)
	segHint := hintSegLen
	pos := 0
	for pos < n {
		rem := n - pos
		if recLen, ok := isValidTLSAppDataAt(payload[pos:]); ok {
			full := 5 + recLen
			if full <= maxSeg && full <= rem && (full == rem || func() bool { _, ok := isValidTLSAppDataAt(payload[pos+full:]); return ok }()) {
				out = append(out, payload[pos:pos+full])
				pos += full
				continue
			}
			if segHint >= 24 && segHint <= maxSeg-5 && recLen > segHint && pos+5+segHint <= n && recLen%segHint == 0 {
				if tlsTailValid(payload[pos+5+segHint:], segHint) {
					out = append(out, payload[pos:pos+5+segHint])
					pos += 5 + segHint
					continue
				}
			}
			matchedSeg := 0
			for pass := 0; pass < 2 && matchedSeg == 0; pass++ {
				for k := 2; k <= 12; k++ {
					if recLen%k != 0 {
						continue
					}
					seg := recLen / k
					if (pass == 0 && seg >= 1000 && seg <= maxSeg-5) || (pass == 1 && seg >= 24 && seg < 1000) {
						if pos+5+seg > n {
							continue
						}
						if tlsTailValid(payload[pos+5+seg:], seg) {
							matchedSeg = seg
							break
						}
					}
				}
			}
			if matchedSeg > 0 {
				segHint = matchedSeg
				out = append(out, payload[pos:pos+5+matchedSeg])
				pos += 5 + matchedSeg
				continue
			}
			if rem <= maxSeg {
				out = append(out, payload[pos:n])
				return out, len(out) >= 2
			}
			return nil, false
		}

		// Continuation segment without 5B TLS record header.
		if rem <= maxSeg && pos > 0 {
			out = append(out, payload[pos:n])
			return out, len(out) >= 2
		}
		if segHint >= 24 && segHint <= maxSeg-5 && pos+segHint <= n && tlsTailValid(payload[pos+segHint:], segHint) {
			out = append(out, payload[pos:pos+segHint])
			pos += segHint
			continue
		}
		if pos == 0 {
			found := false
			for pass := 0; pass < 2 && !found; pass++ {
				for m := 2; m <= 48; m++ {
					if n%m != 0 {
						continue
					}
					seg := n / m
					if (pass == 0 && seg >= 1000 && seg <= maxSeg-5) || (pass == 1 && seg >= 24 && seg < 1000) {
						for i := 0; i < m; i++ {
							out = append(out, payload[i*seg:(i+1)*seg])
						}
						found = true
						break
					}
				}
			}
			if found {
				return out, len(out) >= 2
			}
		}
		return nil, false
	}
	return out, len(out) >= 2
}
