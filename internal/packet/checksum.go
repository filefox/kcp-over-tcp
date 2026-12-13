package packet

import "encoding/binary"

// sumBytes accumulates 16-bit big-endian words into a 32-bit sum.
func sumBytes(b []byte) uint32 {
	var sum uint32
	n := len(b)
	i := 0
	for ; i+1 < n; i += 2 {
		sum += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if i < n {
		sum += uint32(b[i]) << 8
	}
	return sum
}

func foldChecksum(sum uint32) uint16 {
	for (sum >> 16) != 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return ^uint16(sum)
}

// IPv4Checksum computes the RFC 1071 header checksum for an IPv4 header.
// Callers must zero bytes [10:12] before computing for TX, or expect 0 for valid RX.
func IPv4Checksum(hdr []byte) uint16 {
	return foldChecksum(sumBytes(hdr))
}

// PseudoHeaderSum precomputes the constant portion of the IPv4 TCP pseudo-header sum
// (srcIP + dstIP + protocol), excluding the variable TCP segment length.
func PseudoHeaderSum(srcIP, dstIP [4]byte, proto uint8) uint32 {
	var sum uint32
	sum += uint32(binary.BigEndian.Uint16(srcIP[0:2]))
	sum += uint32(binary.BigEndian.Uint16(srcIP[2:4]))
	sum += uint32(binary.BigEndian.Uint16(dstIP[0:2]))
	sum += uint32(binary.BigEndian.Uint16(dstIP[2:4]))
	sum += uint32(proto)
	return sum
}

// TCPChecksum computes the TCP checksum using a precomputed pseudo-header sum and the TCP segment.
// For TX, bytes [16:18] of tcpSegment must be zeroed prior to calling.
// For RX verification, TCPChecksum returns 0 when the checksum is valid.
func TCPChecksum(pseudoSum uint32, tcpSegment []byte) uint16 {
	sum := pseudoSum + uint32(len(tcpSegment)) + sumBytes(tcpSegment)
	return foldChecksum(sum)
}
