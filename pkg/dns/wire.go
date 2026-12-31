// Package dns implements a lightweight pure-Go RFC 1035 split DNS resolver
// with dual-stack FakeIP mapping, DoH/TCP/UDP upstream forwarding, and TTL caching.
package dns

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"strings"
)

const (
	TypeA     uint16 = 1
	TypeCNAME uint16 = 5
	TypeAAAA  uint16 = 28
	TypeOPT   uint16 = 41

	ClassIN uint16 = 1

	RCodeNoError  uint16 = 0
	RCodeFormErr  uint16 = 1
	RCodeServFail uint16 = 2
	RCodeNXDomain uint16 = 3
)

var (
	ErrShortMessage = errors.New("dns: message too short")
	ErrBadName      = errors.New("dns: invalid domain name encoding")
)

type Question struct {
	Name  string
	QType uint16
	Class uint16
}

type Message struct {
	ID       uint16
	Flags    uint16
	Question Question
	RawQEnd  int // byte offset right after the first question
}

// ParseQuery decodes the DNS header and first question from a raw RFC 1035 message.
func ParseQuery(msg []byte) (Message, error) {
	var out Message
	if len(msg) < 12 {
		return out, ErrShortMessage
	}
	out.ID = binary.BigEndian.Uint16(msg[0:2])
	out.Flags = binary.BigEndian.Uint16(msg[2:4])
	qdCount := binary.BigEndian.Uint16(msg[4:6])
	if qdCount == 0 {
		return out, ErrShortMessage
	}
	name, off, err := decodeName(msg, 12)
	if err != nil {
		return out, err
	}
	if off+4 > len(msg) {
		return out, ErrShortMessage
	}
	out.Question = Question{
		Name:  strings.ToLower(strings.TrimSuffix(name, ".")),
		QType: binary.BigEndian.Uint16(msg[off : off+2]),
		Class: binary.BigEndian.Uint16(msg[off+2 : off+4]),
	}
	out.RawQEnd = off + 4
	return out, nil
}

func decodeName(msg []byte, start int) (string, int, error) {
	var sb strings.Builder
	off := start
	nextOff := -1
	jumps := 0
	for {
		if off >= len(msg) {
			return "", 0, ErrBadName
		}
		l := int(msg[off])
		if l == 0 {
			off++
			if nextOff == -1 {
				nextOff = off
			}
			break
		}
		if (l & 0xC0) == 0xC0 {
			if off+1 >= len(msg) {
				return "", 0, ErrBadName
			}
			ptr := int(binary.BigEndian.Uint16(msg[off:off+2]) & 0x3FFF)
			if ptr >= len(msg) || jumps >= 16 {
				return "", 0, ErrBadName
			}
			if nextOff == -1 {
				nextOff = off + 2
			}
			off = ptr
			jumps++
			continue
		}
		if (l & 0xC0) != 0 {
			return "", 0, ErrBadName
		}
		off++
		if off+l > len(msg) {
			return "", 0, ErrBadName
		}
		if sb.Len() > 0 {
			sb.WriteByte('.')
		}
		sb.Write(msg[off : off+l])
		off += l
		if sb.Len() > 253 {
			return "", 0, ErrBadName
		}
	}
	return sb.String(), nextOff, nil
}

func appendName(dst []byte, name string) []byte {
	name = strings.TrimSuffix(strings.TrimSpace(name), ".")
	if name == "" {
		return append(dst, 0)
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 {
			continue
		}
		if len(label) > 63 {
			label = label[:63]
		}
		dst = append(dst, byte(len(label)))
		dst = append(dst, label...)
	}
	return append(dst, 0)
}

// BuildQuery constructs a minimal recursive standard DNS query message.
func BuildQuery(id uint16, name string, qtype uint16) []byte {
	out := make([]byte, 0, 12+len(name)+8)
	out = binary.BigEndian.AppendUint16(out, id)
	out = binary.BigEndian.AppendUint16(out, 0x0100) // RD=1
	out = binary.BigEndian.AppendUint16(out, 1)      // QDCOUNT=1
	out = binary.BigEndian.AppendUint16(out, 0)      // ANCOUNT
	out = binary.BigEndian.AppendUint16(out, 0)      // NSCOUNT
	out = binary.BigEndian.AppendUint16(out, 0)      // ARCOUNT
	out = appendName(out, name)
	out = binary.BigEndian.AppendUint16(out, qtype)
	out = binary.BigEndian.AppendUint16(out, ClassIN)
	return out
}

// BuildAddrResponse synthesizes an A or AAAA response answering req.
func BuildAddrResponse(req []byte, msg Message, ip netip.Addr, ttl uint32) []byte {
	ip = ip.Unmap()
	var rdata []byte
	var rtype uint16
	if ip.Is4() {
		b := ip.As4()
		rdata = b[:]
		rtype = TypeA
	} else {
		b := ip.As16()
		rdata = b[:]
		rtype = TypeAAAA
	}
	qSection := req[12:msg.RawQEnd]
	out := make([]byte, 0, 12+len(qSection)+12+len(rdata))
	out = binary.BigEndian.AppendUint16(out, msg.ID)
	flags := uint16(0x8180) | (msg.Flags & 0x0100) // QR=1, RA=1, NOERROR
	out = binary.BigEndian.AppendUint16(out, flags)
	out = binary.BigEndian.AppendUint16(out, 1) // QDCOUNT
	out = binary.BigEndian.AppendUint16(out, 1) // ANCOUNT
	out = binary.BigEndian.AppendUint16(out, 0)
	out = binary.BigEndian.AppendUint16(out, 0)
	out = append(out, qSection...)
	out = append(out, 0xC0, 0x0C) // pointer to question name
	out = binary.BigEndian.AppendUint16(out, rtype)
	out = binary.BigEndian.AppendUint16(out, ClassIN)
	out = binary.BigEndian.AppendUint32(out, ttl)
	out = binary.BigEndian.AppendUint16(out, uint16(len(rdata)))
	out = append(out, rdata...)
	return out
}

// BuildEmptyResponse synthesizes a response with the specified RCODE and zero answers.
func BuildEmptyResponse(req []byte, msg Message, rcode uint16) []byte {
	qSection := []byte(nil)
	if msg.RawQEnd >= 12 && msg.RawQEnd <= len(req) {
		qSection = req[12:msg.RawQEnd]
	}
	out := make([]byte, 0, 12+len(qSection))
	out = binary.BigEndian.AppendUint16(out, msg.ID)
	flags := uint16(0x8180) | (msg.Flags & 0x0100) | (rcode & 0x000F)
	out = binary.BigEndian.AppendUint16(out, flags)
	qd := uint16(0)
	if len(qSection) > 0 {
		qd = 1
	}
	out = binary.BigEndian.AppendUint16(out, qd)
	out = binary.BigEndian.AppendUint16(out, 0)
	out = binary.BigEndian.AppendUint16(out, 0)
	out = binary.BigEndian.AppendUint16(out, 0)
	out = append(out, qSection...)
	return out
}

// ExtractAnswerIPsAndMinTTL parses A/AAAA answers and returns the IP list and minimum TTL.
func ExtractAnswerIPsAndMinTTL(resp []byte) ([]netip.Addr, uint32) {
	if len(resp) < 12 {
		return nil, 0
	}
	qd := int(binary.BigEndian.Uint16(resp[4:6]))
	an := int(binary.BigEndian.Uint16(resp[6:8]))
	off := 12
	for i := 0; i < qd; i++ {
		_, next, err := decodeName(resp, off)
		if err != nil || next+4 > len(resp) {
			return nil, 0
		}
		off = next + 4
	}
	var ips []netip.Addr
	var minTTL uint32
	for i := 0; i < an; i++ {
		_, next, err := decodeName(resp, off)
		if err != nil || next+10 > len(resp) {
			break
		}
		rtype := binary.BigEndian.Uint16(resp[next : next+2])
		ttl := binary.BigEndian.Uint32(resp[next+4 : next+8])
		rdlen := int(binary.BigEndian.Uint16(resp[next+8 : next+10]))
		off = next + 10
		if off+rdlen > len(resp) {
			break
		}
		rdata := resp[off : off+rdlen]
		off += rdlen
		if rtype == TypeA && rdlen == 4 {
			ips = append(ips, netip.AddrFrom4([4]byte(rdata)))
			if minTTL == 0 || ttl < minTTL {
				minTTL = ttl
			}
		} else if rtype == TypeAAAA && rdlen == 16 {
			ips = append(ips, netip.AddrFrom16([16]byte(rdata)))
			if minTTL == 0 || ttl < minTTL {
				minTTL = ttl
			}
		}
	}
	return ips, minTTL
}

// RewriteID copies wire with its 16-bit transaction ID replaced.
func RewriteID(wire []byte, id uint16) []byte {
	if len(wire) < 2 {
		return wire
	}
	out := make([]byte, len(wire))
	copy(out, wire)
	binary.BigEndian.PutUint16(out[0:2], id)
	return out
}
