package socks5

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"

	"kcp-over-tcp/internal/proxyutil"
	"kcp-over-tcp/internal/tunnelproto"
)

const (
	ProtoVer = tunnelproto.ProtoVer
	CmdTCP   = tunnelproto.CmdTCP
	CmdUDP   = tunnelproto.CmdUDP

	AddrIPv4   = tunnelproto.AddrIPv4
	AddrDomain = tunnelproto.AddrDomain
	AddrIPv6   = tunnelproto.AddrIPv6

	MaxUDPPayload = tunnelproto.MaxUDPPayload
)

var (
	ErrUnsupportedVersion = tunnelproto.ErrUnsupportedVersion
	ErrUnsupportedCommand = tunnelproto.ErrUnsupportedCommand
	ErrUnsupportedAddr    = tunnelproto.ErrUnsupportedAddr
	ErrInvalidDomain      = tunnelproto.ErrInvalidDomain
	ErrUDPPayloadTooLarge = tunnelproto.ErrUDPPayloadTooLarge
	ErrBufferTooSmall     = tunnelproto.ErrBufferTooSmall
	ErrUDPFragmented      = errors.New("fragmented socks5 udp datagrams are not supported")
)

func isValidDomainBytes(dom []byte) bool {
	return proxyutil.IsValidDomainBytes(dom)
}

func encodeAddress(dst []byte, addr string) ([]byte, error) {
	return tunnelproto.EncodeAddress(dst, addr)
}

func readAddress(r io.Reader) (string, error) {
	return tunnelproto.ReadAddress(r)
}

// WriteStreamHeader writes [1B Ver=0x01][1B Cmd][1B AddrType][Addr][2B Port].
func WriteStreamHeader(w io.Writer, cmd byte, addr string) error {
	return tunnelproto.WriteStreamHeader(w, cmd, addr)
}

// ReadStreamHeader reads [1B Ver][1B Cmd][1B AddrType][Addr][2B Port].
func ReadStreamHeader(r io.Reader) (byte, string, error) {
	return tunnelproto.ReadStreamHeader(r)
}

// WriteUDPFrame writes [2B PayloadLen][AddrType][Addr][2B Port][Payload].
func WriteUDPFrame(w io.Writer, addr string, payload []byte) error {
	return tunnelproto.WriteUDPFrame(w, addr, payload)
}

// ReadUDPFrame reads a length-prefixed UDP frame into buf and returns (addr, payloadSlice, err).
func ReadUDPFrame(r io.Reader, buf []byte) (string, []byte, error) {
	return tunnelproto.ReadUDPFrame(r, buf)
}

// ParseSOCKS5UDPDatagramAddrPort parses an RFC 1928 UDP datagram with zero allocations
// for IPv4/IPv6 targets.
func ParseSOCKS5UDPDatagramAddrPort(pkt []byte) (ap netip.AddrPort, dom string, payload []byte, err error) {
	if len(pkt) < 10 {
		return netip.AddrPort{}, "", nil, io.ErrUnexpectedEOF
	}
	if pkt[2] != 0x00 {
		return netip.AddrPort{}, "", nil, ErrUDPFragmented
	}
	off := 3
	atyp := pkt[off]
	off++
	switch atyp {
	case AddrIPv4:
		if len(pkt) < off+4+2 {
			return netip.AddrPort{}, "", nil, io.ErrUnexpectedEOF
		}
		var ip4 [4]byte
		copy(ip4[:], pkt[off:off+4])
		off += 4
		port := binary.BigEndian.Uint16(pkt[off : off+2])
		off += 2
		return netip.AddrPortFrom(netip.AddrFrom4(ip4), port), "", pkt[off:], nil
	case AddrIPv6:
		if len(pkt) < off+16+2 {
			return netip.AddrPort{}, "", nil, io.ErrUnexpectedEOF
		}
		var ip16 [16]byte
		copy(ip16[:], pkt[off:off+16])
		off += 16
		port := binary.BigEndian.Uint16(pkt[off : off+2])
		off += 2
		return netip.AddrPortFrom(netip.AddrFrom16(ip16).Unmap(), port), "", pkt[off:], nil
	case AddrDomain:
		if len(pkt) < off+1 {
			return netip.AddrPort{}, "", nil, io.ErrUnexpectedEOF
		}
		dlen := int(pkt[off])
		off++
		if len(pkt) < off+dlen+2 {
			return netip.AddrPort{}, "", nil, io.ErrUnexpectedEOF
		}
		if !isValidDomainBytes(pkt[off : off+dlen]) {
			return netip.AddrPort{}, "", nil, ErrInvalidDomain
		}
		host := string(pkt[off : off+dlen])
		off += dlen
		port := binary.BigEndian.Uint16(pkt[off : off+2])
		off += 2
		return netip.AddrPort{}, net.JoinHostPort(host, strconv.Itoa(int(port))), pkt[off:], nil
	default:
		return netip.AddrPort{}, "", nil, fmt.Errorf("%w: 0x%02x", ErrUnsupportedAddr, atyp)
	}
}

// ParseSOCKS5UDPDatagram parses an RFC 1928 UDP request/reply datagram.
func ParseSOCKS5UDPDatagram(pkt []byte) (string, []byte, error) {
	ap, dom, payload, err := ParseSOCKS5UDPDatagramAddrPort(pkt)
	if err != nil {
		return "", nil, err
	}
	if ap.IsValid() {
		return ap.String(), payload, nil
	}
	return dom, payload, nil
}

// BuildSOCKS5UDPDatagramAddrPort constructs an RFC 1928 UDP datagram for a numeric AddrPort.
func BuildSOCKS5UDPDatagramAddrPort(dst []byte, ap netip.AddrPort, payload []byte) ([]byte, error) {
	if len(payload) > MaxUDPPayload {
		return nil, fmt.Errorf("%w: %d", ErrUDPPayloadTooLarge, len(payload))
	}
	dst = append(dst[:0], 0x00, 0x00, 0x00)
	dst = tunnelproto.EncodeAddrPort(dst, ap)
	dst = append(dst, payload...)
	return dst, nil
}

// BuildSOCKS5UDPDatagram constructs an RFC 1928 UDP datagram into dst[:0].
func BuildSOCKS5UDPDatagram(dst []byte, target string, payload []byte) ([]byte, error) {
	if len(payload) > MaxUDPPayload {
		return nil, fmt.Errorf("%w: %d", ErrUDPPayloadTooLarge, len(payload))
	}
	dst = append(dst[:0], 0x00, 0x00, 0x00) // RSV(2B) + FRAG(0)
	var err error
	dst, err = encodeAddress(dst, target)
	if err != nil {
		return nil, err
	}
	dst = append(dst, payload...)
	return dst, nil
}
