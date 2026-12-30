package rawlink

import "encoding/binary"

// bpfInsn is a classic BPF instruction with the canonical in-kernel layout
// (struct sock_filter on Linux, struct bpf_insn on BSD/macOS).
type bpfInsn struct {
	Code uint16
	Jt   uint8
	Jf   uint8
	K    uint32
}

// Classic BPF opcodes (identical numeric values on Linux and BSD/macOS).
const (
	bpfLD   = 0x00
	bpfLDX  = 0x01
	bpfALU  = 0x04
	bpfJMP  = 0x05
	bpfRET  = 0x06
	bpfW    = 0x00
	bpfH    = 0x08
	bpfB    = 0x10
	bpfABS  = 0x20
	bpfIND  = 0x40
	bpfMSH  = 0xa0
	bpfJEQ  = 0x10
	bpfJGT  = 0x20
	bpfJGE  = 0x30
	bpfJSET = 0x40
	bpfAND  = 0x50
	bpfK    = 0x00

	bpfSnapLen = 65535
)

// appendPortRangesMatch appends O(1)-per-range classic BPF instructions testing
// whether the accumulator A lies within any interval in ranges.
// Single ports compile to 1 JEQ instruction; ranges [lo, hi] compile to 2 (JGE + JGT).
func appendPortRangesMatch(f []bpfInsn, ranges []PortRange, jmpMatch, jmpFail uint8) []bpfInsn {
	for idx, r := range ranges {
		isLast := idx == len(ranges)-1
		if r.Start == r.End {
			jf := uint8(0)
			if isLast {
				jf = jmpFail
			}
			f = append(f, bpfInsn{Code: bpfJMP | bpfJEQ | bpfK, Jt: jmpMatch, Jf: jf, K: uint32(r.Start)})
			continue
		}
		if isLast && jmpFail != 0 {
			f = append(f,
				bpfInsn{Code: bpfJMP | bpfJGE | bpfK, Jt: 0, Jf: jmpFail, K: uint32(r.Start)},
				bpfInsn{Code: bpfJMP | bpfJGT | bpfK, Jt: jmpFail, Jf: jmpMatch, K: uint32(r.End)},
			)
		} else {
			f = append(f,
				bpfInsn{Code: bpfJMP | bpfJGE | bpfK, Jt: 0, Jf: 1, K: uint32(r.Start)},
				bpfInsn{Code: bpfJMP | bpfJGT | bpfK, Jt: 0, Jf: jmpMatch, K: uint32(r.End)},
			)
		}
	}
	return f
}

// buildFlowBPF compiles a minimal cBPF program (operating on full Ethernet
// frames, DLT_EN10MB) that accepts only the Fake-TCP flow described by spec:
// IPv4, IPv6, or dual-stack IPv4+IPv6 + TCP, non-fragmented, matching IPs and the server port(s)/range(s).
func buildFlowBPF(spec FilterSpec) []bpfInsn {
	ranges := spec.serverPortRanges()
	if spec.IsServer && spec.SharePort {
		return buildFlowBPFShareServer(ranges)
	}
	if spec.IsServer && spec.DualStack {
		return buildFlowBPFDualStackServer(ranges)
	}
	if spec.IsIPv6() {
		return buildFlowBPFV6(spec)
	}
	return buildFlowBPFV4(spec)
}

// buildFlowBPFL3 compiles an L3-offset (IP packet starting at byte 0, no 14B Ethernet header)
// classic BPF program for Linux AF_INET/AF_INET6 IPPROTO_TCP raw sockets (ppp0/tun0/wg0).
func buildFlowBPFL3(spec FilterSpec) []bpfInsn {
	const (
		jmpDrop   = 0xFE
		jmpAccept = 0xFF
	)
	var f []bpfInsn
	if spec.IsIPv6() {
		if spec.IsServer {
			if spec.LocalIP.IsValid() && !spec.LocalIP.IsUnspecified() {
				ip16 := spec.LocalIP.Unmap().As16()
				for w := 0; w < 4; w++ {
					val := binary.BigEndian.Uint32(ip16[w*4 : w*4+4])
					f = append(f,
						bpfInsn{Code: bpfLD | bpfW | bpfABS, K: uint32(24 + w*4)},
						bpfInsn{Code: bpfJMP | bpfJEQ | bpfK, Jt: 0, Jf: jmpDrop, K: val},
					)
				}
			}
			f = append(f, bpfInsn{Code: bpfLD | bpfH | bpfABS, K: 42}) // IPv6(40)+dstPort(2)
			f = appendPortRangesMatch(f, spec.serverPortRanges(), jmpAccept, jmpDrop)
			return finalizeFlowBPF(f, jmpAccept, jmpDrop)
		}
		if spec.LocalIP.IsValid() && !spec.LocalIP.IsUnspecified() {
			ip16 := spec.LocalIP.Unmap().As16()
			for w := 0; w < 4; w++ {
				val := binary.BigEndian.Uint32(ip16[w*4 : w*4+4])
				f = append(f,
					bpfInsn{Code: bpfLD | bpfW | bpfABS, K: uint32(24 + w*4)},
					bpfInsn{Code: bpfJMP | bpfJEQ | bpfK, Jt: 0, Jf: jmpDrop, K: val},
				)
			}
		}
		peers := spec.clientPeers()
		if len(peers) == 0 || len(peers) > 18 {
			return finalizeFlowBPF(append(f, bpfInsn{Code: bpfRET | bpfK, K: bpfSnapLen}), jmpAccept, jmpDrop)
		}
		for idx, p := range peers {
			isLast := idx == len(peers)-1
			pr := p.portRange()
			skip := uint8(1)
			if pr.Start < pr.End {
				skip = 2
			}
			jfWords := [4]uint8{7 + skip, 5 + skip, 3 + skip, 1 + skip}
			if isLast {
				jfWords = [4]uint8{jmpDrop, jmpDrop, jmpDrop, jmpDrop}
			}
			ip16 := p.RemoteIP.Unmap().As16()
			for w := 0; w < 4; w++ {
				val := binary.BigEndian.Uint32(ip16[w*4 : w*4+4])
				f = append(f,
					bpfInsn{Code: bpfLD | bpfW | bpfABS, K: uint32(8 + w*4)},
					bpfInsn{Code: bpfJMP | bpfJEQ | bpfK, Jt: 0, Jf: jfWords[w], K: val},
				)
			}
			f = append(f, bpfInsn{Code: bpfLD | bpfH | bpfABS, K: 40}) // IPv6(40)+srcPort(0)
			if isLast {
				f = appendPortRangesMatch(f, []PortRange{pr}, jmpAccept, jmpDrop)
			} else {
				f = appendPortRangesMatch(f, []PortRange{pr}, jmpAccept, 0)
			}
		}
		return finalizeFlowBPF(f, jmpAccept, jmpDrop)
	}

	// IPv4 L3 offset: IP header starts at byte 0.
	f = append(f,
		bpfInsn{Code: bpfLD | bpfB | bpfABS, K: 9},
		bpfInsn{Code: bpfJMP | bpfJEQ | bpfK, Jt: 0, Jf: jmpDrop, K: 6},
		bpfInsn{Code: bpfLD | bpfH | bpfABS, K: 6},
		bpfInsn{Code: bpfJMP | bpfJSET | bpfK, Jt: jmpDrop, Jf: 0, K: 0x1fff},
	)
	if spec.LocalIP.IsValid() && !spec.LocalIP.IsUnspecified() {
		ip4 := spec.LocalIP.Unmap().As4()
		f = append(f,
			bpfInsn{Code: bpfLD | bpfW | bpfABS, K: 16},
			bpfInsn{Code: bpfJMP | bpfJEQ | bpfK, Jt: 0, Jf: jmpDrop, K: binary.BigEndian.Uint32(ip4[:])},
		)
	}
	f = append(f, bpfInsn{Code: bpfLDX | bpfB | bpfMSH, K: 0})
	if spec.IsServer {
		f = append(f, bpfInsn{Code: bpfLD | bpfH | bpfIND, K: 2})
		f = appendPortRangesMatch(f, spec.serverPortRanges(), jmpAccept, jmpDrop)
		return finalizeFlowBPF(f, jmpAccept, jmpDrop)
	}
	peers := spec.clientPeers()
	if len(peers) == 0 || len(peers) > 40 {
		return finalizeFlowBPF(append(f, bpfInsn{Code: bpfRET | bpfK, K: bpfSnapLen}), jmpAccept, jmpDrop)
	}
	for idx, p := range peers {
		r4 := p.RemoteIP.Unmap().As4()
		pr := p.portRange()
		isLast := idx == len(peers)-1
		jfSrc := uint8(2)
		if pr.Start < pr.End {
			jfSrc = 3
		}
		if isLast {
			jfSrc = jmpDrop
		}
		f = append(f,
			bpfInsn{Code: bpfLD | bpfW | bpfABS, K: 12},
			bpfInsn{Code: bpfJMP | bpfJEQ | bpfK, Jt: 0, Jf: jfSrc, K: binary.BigEndian.Uint32(r4[:])},
			bpfInsn{Code: bpfLD | bpfH | bpfIND, K: 0},
		)
		if isLast {
			f = appendPortRangesMatch(f, []PortRange{pr}, jmpAccept, jmpDrop)
		} else {
			f = appendPortRangesMatch(f, []PortRange{pr}, jmpAccept, 0)
		}
	}
	return finalizeFlowBPF(f, jmpAccept, jmpDrop)
}

func resolveJumpPlaceholder(f []bpfInsn, start, end int, placeholder uint8, targetIdx int) {
	for i := start; i < end; i++ {
		if f[i].Jt == placeholder {
			f[i].Jt = uint8(targetIdx - (i + 1))
		}
		if f[i].Jf == placeholder {
			f[i].Jf = uint8(targetIdx - (i + 1))
		}
	}
}

// buildFlowBPFShareServer captures incoming TCP packets to any listed port (IPv4 and IPv6)
// AND outgoing kernel SYN-ACKs from any listed port (flags & 0x12 == 0x12) so ServerConn learns
// the kernel-generated isnS without capturing bulk outgoing proxy frames.
func buildFlowBPFShareServer(ranges []PortRange) []bpfInsn {
	if len(ranges) == 1 && ranges[0].Start == ranges[0].End {
		p := uint32(ranges[0].Start)
		return []bpfInsn{
			{Code: bpfLD | bpfH | bpfABS, K: 12},                      // (0) EtherType
			{Code: bpfJMP | bpfJEQ | bpfK, Jt: 0, Jf: 12, K: 0x0800},  // (1) IPv4? else -> (14)
			{Code: bpfLD | bpfB | bpfABS, K: 23},                      // (2) IPv4 proto
			{Code: bpfJMP | bpfJEQ | bpfK, Jt: 0, Jf: 21, K: 6},       // (3) TCP? else -> drop (25)
			{Code: bpfLD | bpfH | bpfABS, K: 20},                      // (4) IPv4 frag flags/offset
			{Code: bpfJMP | bpfJSET | bpfK, Jt: 19, Jf: 0, K: 0x1fff}, // (5) fragmented? -> drop (25)
			{Code: bpfLDX | bpfB | bpfMSH, K: 14},                     // (6) X = IPv4 IHL
			{Code: bpfLD | bpfH | bpfIND, K: 16},                      // (7) TCP dst port
			{Code: bpfJMP | bpfJEQ | bpfK, Jt: 15, Jf: 0, K: p},       // (8) == port -> accept (24)
			{Code: bpfLD | bpfH | bpfIND, K: 14},                      // (9) TCP src port
			{Code: bpfJMP | bpfJEQ | bpfK, Jt: 0, Jf: 14, K: p},       // (10) == port? else -> drop (25)
			{Code: bpfLD | bpfB | bpfIND, K: 27},                      // (11) TCP flags (14+13)
			{Code: bpfALU | bpfAND | bpfK, K: 0x12},                   // (12) flags & (SYN|ACK)
			{Code: bpfJMP | bpfJEQ | bpfK, Jt: 10, Jf: 11, K: 0x12},   // (13) == SYN|ACK -> accept (24) else drop (25)
			{Code: bpfJMP | bpfJEQ | bpfK, Jt: 0, Jf: 10, K: 0x86DD},  // (14) IPv6? else -> drop (25)
			{Code: bpfLD | bpfB | bpfABS, K: 20},                      // (15) IPv6 next header
			{Code: bpfJMP | bpfJEQ | bpfK, Jt: 0, Jf: 8, K: 6},        // (16) TCP? else -> drop (25)
			{Code: bpfLD | bpfH | bpfABS, K: 56},                      // (17) IPv6 TCP dst port
			{Code: bpfJMP | bpfJEQ | bpfK, Jt: 5, Jf: 0, K: p},        // (18) == port -> accept (24)
			{Code: bpfLD | bpfH | bpfABS, K: 54},                      // (19) IPv6 TCP src port
			{Code: bpfJMP | bpfJEQ | bpfK, Jt: 0, Jf: 4, K: p},        // (20) == port? else -> drop (25)
			{Code: bpfLD | bpfB | bpfABS, K: 67},                      // (21) IPv6 TCP flags (14+40+13)
			{Code: bpfALU | bpfAND | bpfK, K: 0x12},                   // (22) flags & (SYN|ACK)
			{Code: bpfJMP | bpfJEQ | bpfK, Jt: 0, Jf: 1, K: 0x12},     // (23) == SYN|ACK -> accept (24) else drop (25)
			{Code: bpfRET | bpfK, K: bpfSnapLen},                      // (24) accept
			{Code: bpfRET | bpfK, K: 0},                               // (25) drop
		}
	}

	const (
		jmpV6     = 0xFC
		jmpSynAck = 0xFD
		jmpDrop   = 0xFE
		jmpAccept = 0xFF
	)
	var f []bpfInsn
	// IPv4 branch
	f = append(f,
		bpfInsn{Code: bpfLD | bpfH | bpfABS, K: 12},
		bpfInsn{Code: bpfJMP | bpfJEQ | bpfK, Jt: 0, Jf: jmpV6, K: 0x0800},
		bpfInsn{Code: bpfLD | bpfB | bpfABS, K: 23},
		bpfInsn{Code: bpfJMP | bpfJEQ | bpfK, Jt: 0, Jf: jmpDrop, K: 6},
		bpfInsn{Code: bpfLD | bpfH | bpfABS, K: 20},
		bpfInsn{Code: bpfJMP | bpfJSET | bpfK, Jt: jmpDrop, Jf: 0, K: 0x1fff},
		bpfInsn{Code: bpfLDX | bpfB | bpfMSH, K: 14},
		bpfInsn{Code: bpfLD | bpfH | bpfIND, K: 16},
	)
	f = appendPortRangesMatch(f, ranges, jmpAccept, 0)
	f = append(f, bpfInsn{Code: bpfLD | bpfH | bpfIND, K: 14})
	v4SrcStart := len(f)
	f = appendPortRangesMatch(f, ranges, jmpSynAck, jmpDrop)
	v4SynAckIdx := len(f)
	resolveJumpPlaceholder(f, v4SrcStart, v4SynAckIdx, jmpSynAck, v4SynAckIdx)
	f = append(f,
		bpfInsn{Code: bpfLD | bpfB | bpfIND, K: 27},
		bpfInsn{Code: bpfALU | bpfAND | bpfK, K: 0x12},
		bpfInsn{Code: bpfJMP | bpfJEQ | bpfK, Jt: jmpAccept, Jf: jmpDrop, K: 0x12},
	)

	// IPv6 branch
	v6Idx := len(f)
	resolveJumpPlaceholder(f, 0, v6Idx, jmpV6, v6Idx)
	f = append(f,
		bpfInsn{Code: bpfJMP | bpfJEQ | bpfK, Jt: 0, Jf: jmpDrop, K: 0x86DD},
		bpfInsn{Code: bpfLD | bpfB | bpfABS, K: 20},
		bpfInsn{Code: bpfJMP | bpfJEQ | bpfK, Jt: 0, Jf: jmpDrop, K: 6},
		bpfInsn{Code: bpfLD | bpfH | bpfABS, K: 56},
	)
	f = appendPortRangesMatch(f, ranges, jmpAccept, 0)
	f = append(f, bpfInsn{Code: bpfLD | bpfH | bpfABS, K: 54})
	v6SrcStart := len(f)
	f = appendPortRangesMatch(f, ranges, jmpSynAck, jmpDrop)
	v6SynAckIdx := len(f)
	resolveJumpPlaceholder(f, v6SrcStart, v6SynAckIdx, jmpSynAck, v6SynAckIdx)
	f = append(f,
		bpfInsn{Code: bpfLD | bpfB | bpfABS, K: 67},
		bpfInsn{Code: bpfALU | bpfAND | bpfK, K: 0x12},
		bpfInsn{Code: bpfJMP | bpfJEQ | bpfK, Jt: jmpAccept, Jf: jmpDrop, K: 0x12},
	)
	return finalizeFlowBPF(f, jmpAccept, jmpDrop)
}

func buildFlowBPFDualStackServer(ranges []PortRange) []bpfInsn {
	if len(ranges) == 1 && ranges[0].Start == ranges[0].End {
		p := uint32(ranges[0].Start)
		return []bpfInsn{
			{Code: bpfLD | bpfH | bpfABS, K: 12},                     // (0) EtherType
			{Code: bpfJMP | bpfJEQ | bpfK, Jt: 0, Jf: 7, K: 0x0800},  // (1) IPv4? else -> (9)
			{Code: bpfLD | bpfB | bpfABS, K: 23},                     // (2) IPv4 proto
			{Code: bpfJMP | bpfJEQ | bpfK, Jt: 0, Jf: 11, K: 6},      // (3) TCP? else -> drop (15)
			{Code: bpfLD | bpfH | bpfABS, K: 20},                     // (4) IPv4 frag flags/offset
			{Code: bpfJMP | bpfJSET | bpfK, Jt: 9, Jf: 0, K: 0x1fff}, // (5) fragmented? -> drop (15)
			{Code: bpfLDX | bpfB | bpfMSH, K: 14},                    // (6) X = IPv4 IHL
			{Code: bpfLD | bpfH | bpfIND, K: 16},                     // (7) TCP dst port
			{Code: bpfJMP | bpfJEQ | bpfK, Jt: 5, Jf: 6, K: p},       // (8) == port -> accept (14) else drop (15)
			{Code: bpfJMP | bpfJEQ | bpfK, Jt: 0, Jf: 5, K: 0x86DD},  // (9) IPv6? else -> drop (15)
			{Code: bpfLD | bpfB | bpfABS, K: 20},                     // (10) IPv6 next header
			{Code: bpfJMP | bpfJEQ | bpfK, Jt: 0, Jf: 3, K: 6},       // (11) TCP? else -> drop (15)
			{Code: bpfLD | bpfH | bpfABS, K: 56},                     // (12) IPv6 TCP dst port
			{Code: bpfJMP | bpfJEQ | bpfK, Jt: 0, Jf: 1, K: p},       // (13) == port -> accept (14) else drop (15)
			{Code: bpfRET | bpfK, K: bpfSnapLen},                     // (14) accept
			{Code: bpfRET | bpfK, K: 0},                              // (15) drop
		}
	}

	const (
		jmpV6     = 0xFD
		jmpDrop   = 0xFE
		jmpAccept = 0xFF
	)
	var f []bpfInsn
	f = append(f,
		bpfInsn{Code: bpfLD | bpfH | bpfABS, K: 12},
		bpfInsn{Code: bpfJMP | bpfJEQ | bpfK, Jt: 0, Jf: jmpV6, K: 0x0800},
		bpfInsn{Code: bpfLD | bpfB | bpfABS, K: 23},
		bpfInsn{Code: bpfJMP | bpfJEQ | bpfK, Jt: 0, Jf: jmpDrop, K: 6},
		bpfInsn{Code: bpfLD | bpfH | bpfABS, K: 20},
		bpfInsn{Code: bpfJMP | bpfJSET | bpfK, Jt: jmpDrop, Jf: 0, K: 0x1fff},
		bpfInsn{Code: bpfLDX | bpfB | bpfMSH, K: 14},
		bpfInsn{Code: bpfLD | bpfH | bpfIND, K: 16},
	)
	f = appendPortRangesMatch(f, ranges, jmpAccept, jmpDrop)
	v6Idx := len(f)
	resolveJumpPlaceholder(f, 0, v6Idx, jmpV6, v6Idx)
	f = append(f,
		bpfInsn{Code: bpfJMP | bpfJEQ | bpfK, Jt: 0, Jf: jmpDrop, K: 0x86DD},
		bpfInsn{Code: bpfLD | bpfB | bpfABS, K: 20},
		bpfInsn{Code: bpfJMP | bpfJEQ | bpfK, Jt: 0, Jf: jmpDrop, K: 6},
		bpfInsn{Code: bpfLD | bpfH | bpfABS, K: 56},
	)
	f = appendPortRangesMatch(f, ranges, jmpAccept, jmpDrop)
	return finalizeFlowBPF(f, jmpAccept, jmpDrop)
}

func buildFlowBPFV4(spec FilterSpec) []bpfInsn {
	var f []bpfInsn
	const (
		jmpDrop   = 0xFE
		jmpAccept = 0xFF
	)

	// EtherType == 0x0800 (IPv4)
	f = append(f,
		bpfInsn{Code: bpfLD | bpfH | bpfABS, K: 12},
		bpfInsn{Code: bpfJMP | bpfJEQ | bpfK, Jt: 0, Jf: jmpDrop, K: 0x0800},
	)
	// IPv4 Protocol == 6 (TCP) at offset 14+9=23
	f = append(f,
		bpfInsn{Code: bpfLD | bpfB | bpfABS, K: 23},
		bpfInsn{Code: bpfJMP | bpfJEQ | bpfK, Jt: 0, Jf: jmpDrop, K: 6},
	)

	if spec.IsServer {
		if spec.LocalIP.IsValid() && !spec.LocalIP.IsUnspecified() {
			ip4 := spec.LocalIP.Unmap().As4()
			dstIP := binary.BigEndian.Uint32(ip4[:])
			f = append(f,
				bpfInsn{Code: bpfLD | bpfW | bpfABS, K: 30},
				bpfInsn{Code: bpfJMP | bpfJEQ | bpfK, Jt: 0, Jf: jmpDrop, K: dstIP},
			)
		}
		// Non-fragmented IPv4 check (Flags/FragOffset at 14+6=20, mask 0x1fff == 0)
		f = append(f,
			bpfInsn{Code: bpfLD | bpfH | bpfABS, K: 20},
			bpfInsn{Code: bpfJMP | bpfJSET | bpfK, Jt: jmpDrop, Jf: 0, K: 0x1fff},
		)
		// X = 4 * (byte[14] & 0x0f) = IPv4 header length
		f = append(f, bpfInsn{Code: bpfLDX | bpfB | bpfMSH, K: 14})
		// TCP dst port [X+16]
		f = append(f, bpfInsn{Code: bpfLD | bpfH | bpfIND, K: 16})
		f = appendPortRangesMatch(f, spec.serverPortRanges(), jmpAccept, jmpDrop)
	} else {
		ip4 := spec.LocalIP.Unmap().As4()
		dstIP := binary.BigEndian.Uint32(ip4[:])
		f = append(f,
			bpfInsn{Code: bpfLD | bpfW | bpfABS, K: 30},
			bpfInsn{Code: bpfJMP | bpfJEQ | bpfK, Jt: 0, Jf: jmpDrop, K: dstIP},
			// Non-fragmented IPv4 check (Flags/FragOffset at 14+6=20, mask 0x1fff == 0)
			bpfInsn{Code: bpfLD | bpfH | bpfABS, K: 20},
			bpfInsn{Code: bpfJMP | bpfJSET | bpfK, Jt: jmpDrop, Jf: 0, K: 0x1fff},
			// X = 4 * (byte[14] & 0x0f) = IPv4 header length
			bpfInsn{Code: bpfLDX | bpfB | bpfMSH, K: 14},
		)

		peers := spec.clientPeers()
		// Keep cBPF jump offsets strictly within uint8 bounds (<254 insns); >50 peers fall back to localIP+TCP match.
		if len(peers) == 0 || len(peers) > 50 {
			f[len(f)-1] = bpfInsn{Code: bpfRET | bpfK, K: bpfSnapLen}
			dropIdx := len(f)
			f = append(f, bpfInsn{Code: bpfRET | bpfK, K: 0})
			for i := 0; i < dropIdx-1; i++ {
				if f[i].Jt == jmpDrop {
					f[i].Jt = uint8(dropIdx - (i + 1))
				}
				if f[i].Jf == jmpDrop {
					f[i].Jf = uint8(dropIdx - (i + 1))
				}
			}
			return f
		}

		for idx, p := range peers {
			r4 := p.RemoteIP.Unmap().As4()
			srcIP := binary.BigEndian.Uint32(r4[:])
			pr := p.portRange()
			isLast := idx == len(peers)-1
			jfSrc := uint8(2)
			if pr.Start < pr.End {
				jfSrc = 3
			}
			if isLast {
				jfSrc = jmpDrop
			}
			f = append(f,
				bpfInsn{Code: bpfLD | bpfW | bpfABS, K: 26},
				bpfInsn{Code: bpfJMP | bpfJEQ | bpfK, Jt: 0, Jf: jfSrc, K: srcIP},
				bpfInsn{Code: bpfLD | bpfH | bpfIND, K: 14},
			)
			if isLast {
				f = appendPortRangesMatch(f, []PortRange{pr}, jmpAccept, jmpDrop)
			} else {
				f = appendPortRangesMatch(f, []PortRange{pr}, jmpAccept, 0)
			}
		}
	}

	return finalizeFlowBPF(f, jmpAccept, jmpDrop)
}

func buildFlowBPFV6(spec FilterSpec) []bpfInsn {
	var f []bpfInsn
	const (
		jmpDrop   = 0xFE
		jmpAccept = 0xFF
	)

	// EtherType == 0x86DD (IPv6)
	f = append(f,
		bpfInsn{Code: bpfLD | bpfH | bpfABS, K: 12},
		bpfInsn{Code: bpfJMP | bpfJEQ | bpfK, Jt: 0, Jf: jmpDrop, K: 0x86DD},
	)
	// IPv6 Next Header == 6 (TCP) at offset 14+6=20
	f = append(f,
		bpfInsn{Code: bpfLD | bpfB | bpfABS, K: 20},
		bpfInsn{Code: bpfJMP | bpfJEQ | bpfK, Jt: 0, Jf: jmpDrop, K: 6},
	)

	appendIPv6Match := func(baseOff uint32, ip16 [16]byte, jfWord [4]uint8) {
		for w := 0; w < 4; w++ {
			val := binary.BigEndian.Uint32(ip16[w*4 : w*4+4])
			f = append(f,
				bpfInsn{Code: bpfLD | bpfW | bpfABS, K: baseOff + uint32(w*4)},
				bpfInsn{Code: bpfJMP | bpfJEQ | bpfK, Jt: 0, Jf: jfWord[w], K: val},
			)
		}
	}

	if spec.IsServer {
		if spec.LocalIP.IsValid() && !spec.LocalIP.IsUnspecified() {
			// IPv6 DstAddr at offset 14+24=38
			appendIPv6Match(38, spec.LocalIP.Unmap().As16(), [4]uint8{jmpDrop, jmpDrop, jmpDrop, jmpDrop})
		}
		// TCP DstPort at offset 14+40+2=56
		f = append(f, bpfInsn{Code: bpfLD | bpfH | bpfABS, K: 56})
		f = appendPortRangesMatch(f, spec.serverPortRanges(), jmpAccept, jmpDrop)
		return finalizeFlowBPF(f, jmpAccept, jmpDrop)
	}

	// Client mode: match IPv6 DstAddr == LocalIP at offset 38
	if spec.LocalIP.IsValid() && !spec.LocalIP.IsUnspecified() {
		appendIPv6Match(38, spec.LocalIP.Unmap().As16(), [4]uint8{jmpDrop, jmpDrop, jmpDrop, jmpDrop})
	}

	peers := spec.clientPeers()
	// Each IPv6 peer check emits 10 instructions (8 for SrcAddr + 2 for SrcPort);
	// keep total program < 254 insns so uint8 cBPF jump offsets never overflow.
	if len(peers) == 0 || len(peers) > 20 {
		return finalizeFlowBPF(f, jmpAccept, jmpDrop)
	}

	for idx, p := range peers {
		isLast := idx == len(peers)-1
		pr := p.portRange()
		skip := uint8(1)
		if pr.Start < pr.End {
			skip = 2
		}
		jfWords := [4]uint8{7 + skip, 5 + skip, 3 + skip, 1 + skip}
		if isLast {
			jfWords = [4]uint8{jmpDrop, jmpDrop, jmpDrop, jmpDrop}
		}
		// IPv6 SrcAddr at offset 14+8=22
		appendIPv6Match(22, p.RemoteIP.Unmap().As16(), jfWords)
		// TCP SrcPort at offset 14+40+0=54
		f = append(f, bpfInsn{Code: bpfLD | bpfH | bpfABS, K: 54})
		if isLast {
			f = appendPortRangesMatch(f, []PortRange{pr}, jmpAccept, jmpDrop)
		} else {
			f = appendPortRangesMatch(f, []PortRange{pr}, jmpAccept, 0)
		}
	}

	return finalizeFlowBPF(f, jmpAccept, jmpDrop)
}

func finalizeFlowBPF(f []bpfInsn, jmpAccept, jmpDrop uint8) []bpfInsn {
	acceptIdx := len(f)
	dropIdx := acceptIdx + 1
	f = append(f,
		bpfInsn{Code: bpfRET | bpfK, K: bpfSnapLen},
		bpfInsn{Code: bpfRET | bpfK, K: 0},
	)

	// Resolve placeholder jump offsets relative to next instruction (i+1).
	for i := 0; i < acceptIdx; i++ {
		switch f[i].Jt {
		case jmpAccept:
			f[i].Jt = uint8(acceptIdx - (i + 1))
		case jmpDrop:
			f[i].Jt = uint8(dropIdx - (i + 1))
		}
		switch f[i].Jf {
		case jmpAccept:
			f[i].Jf = uint8(acceptIdx - (i + 1))
		case jmpDrop:
			f[i].Jf = uint8(dropIdx - (i + 1))
		}
	}
	return f
}

// BSD/macOS bpf(4) read buffer layout. On macOS userland, struct bpf_hdr is
// { struct timeval32 bh_tstamp (8B); u32 bh_caplen; u32 bh_datalen; u16 bh_hdrlen; }
// and records are padded to BPF_WORDALIGN (sizeof(int32) = 4).
const (
	darwinBPFCaplenOff = 8
	darwinBPFHdrlenOff = 16
	darwinBPFHdrMin    = 18
	darwinBPFAlign     = 4
)

func bpfWordAlign(x, align int) int {
	return (x + align - 1) &^ (align - 1)
}

// nextDarwinBPFRecord extracts the next captured frame from a bpf(4) read buffer
// buf[off:end]. It returns the frame payload slice (aliasing buf), the offset of
// the following record, and ok=false when no further valid record exists.
func nextDarwinBPFRecord(buf []byte, off, end int) (frame []byte, next int, ok bool) {
	if end > len(buf) {
		end = len(buf)
	}
	if off < 0 || end-off < darwinBPFHdrMin {
		return nil, end, false
	}
	hdr := buf[off:end]
	caplen := int(binary.NativeEndian.Uint32(hdr[darwinBPFCaplenOff : darwinBPFCaplenOff+4]))
	hdrlen := int(binary.NativeEndian.Uint16(hdr[darwinBPFHdrlenOff : darwinBPFHdrlenOff+2]))
	if hdrlen < darwinBPFHdrMin || caplen < 0 {
		return nil, end, false
	}
	start := off + hdrlen
	stop := start + caplen
	if stop > end || start > stop {
		return nil, end, false
	}
	next = off + bpfWordAlign(hdrlen+caplen, darwinBPFAlign)
	if next > end {
		next = end
	}
	return buf[start:stop], next, true
}
