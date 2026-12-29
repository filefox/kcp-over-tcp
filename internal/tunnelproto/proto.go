package tunnelproto

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"

	"kcp-over-tcp/internal/proxyutil"
)

const (
	ProtoVer byte = 0x01
	CmdTCP   byte = 0x01
	CmdUDP   byte = 0x02

	AddrIPv4   byte = 0x01
	AddrDomain byte = 0x03
	AddrIPv6   byte = 0x04

	MaxUDPPayload = 65507
	maxFrameSize  = 2 + 1 + 255 + 2 + MaxUDPPayload
)

var (
	ErrUnsupportedVersion = errors.New("unsupported subprotocol version")
	ErrUnsupportedCommand = errors.New("unsupported subprotocol command")
	ErrUnsupportedAddr    = errors.New("unsupported address type")
	ErrInvalidDomain      = errors.New("invalid domain name")
	ErrUDPPayloadTooLarge = errors.New("udp payload exceeds max size")
	ErrBufferTooSmall     = errors.New("udp read buffer too small")
)

var udpFrameBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, maxFrameSize)
		return &b
	},
}

// EncodeAddress appends [ATYP][ADDR][2B PORT] for addr into dst.
func EncodeAddress(dst []byte, addr string) ([]byte, error) {
	if addr == "" {
		return append(dst, AddrIPv4, 0, 0, 0, 0, 0, 0), nil
	}
	if ap, err := netip.ParseAddrPort(addr); err == nil {
		return EncodeAddrPort(dst, ap), nil
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("split host:port %q: %w", addr, err)
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum < 0 || portNum > 65535 {
		return nil, fmt.Errorf("invalid port %q", portStr)
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return EncodeAddrPort(dst, netip.AddrPortFrom(ip.Unmap(), uint16(portNum))), nil
	}
	if !proxyutil.IsValidDomainBytes([]byte(host)) {
		return nil, fmt.Errorf("%w: %q", ErrInvalidDomain, host)
	}
	dst = append(dst, AddrDomain, byte(len(host)))
	dst = append(dst, host...)
	var p [2]byte
	binary.BigEndian.PutUint16(p[:], uint16(portNum))
	return append(dst, p[:]...), nil
}

// EncodeAddrPort appends [ATYP][IP][2B PORT] for a numeric netip.AddrPort without allocating.
func EncodeAddrPort(dst []byte, ap netip.AddrPort) []byte {
	addr := ap.Addr().Unmap()
	if addr.Is4() {
		ip4 := addr.As4()
		dst = append(dst, AddrIPv4, ip4[0], ip4[1], ip4[2], ip4[3])
	} else if addr.Is6() {
		ip16 := addr.As16()
		dst = append(dst, AddrIPv6)
		dst = append(dst, ip16[:]...)
	} else {
		dst = append(dst, AddrIPv4, 0, 0, 0, 0)
	}
	var p [2]byte
	binary.BigEndian.PutUint16(p[:], ap.Port())
	return append(dst, p[:]...)
}

// ReadAddrPort reads [ATYP][ADDR][2B PORT] from r. For IPv4/IPv6 it returns a valid
// netip.AddrPort with zero string allocations; for domain names it returns domainHostPort.
func ReadAddrPort(r io.Reader) (ap netip.AddrPort, domainHostPort string, err error) {
	var hdr [19]byte // max fixed bytes: 1B atyp + 16B IPv6 + 2B port
	if _, err = io.ReadFull(r, hdr[:1]); err != nil {
		return netip.AddrPort{}, "", err
	}
	switch hdr[0] {
	case AddrIPv4:
		if _, err = io.ReadFull(r, hdr[1:7]); err != nil {
			return netip.AddrPort{}, "", err
		}
		var ip4 [4]byte
		copy(ip4[:], hdr[1:5])
		port := binary.BigEndian.Uint16(hdr[5:7])
		return netip.AddrPortFrom(netip.AddrFrom4(ip4), port), "", nil
	case AddrIPv6:
		if _, err = io.ReadFull(r, hdr[1:19]); err != nil {
			return netip.AddrPort{}, "", err
		}
		var ip16 [16]byte
		copy(ip16[:], hdr[1:17])
		port := binary.BigEndian.Uint16(hdr[17:19])
		return netip.AddrPortFrom(netip.AddrFrom16(ip16).Unmap(), port), "", nil
	case AddrDomain:
		if _, err = io.ReadFull(r, hdr[1:2]); err != nil {
			return netip.AddrPort{}, "", err
		}
		dlen := int(hdr[1])
		var domBuf [257]byte
		if _, err = io.ReadFull(r, domBuf[:dlen+2]); err != nil {
			return netip.AddrPort{}, "", err
		}
		dom := domBuf[:dlen]
		if !proxyutil.IsValidDomainBytes(dom) {
			return netip.AddrPort{}, "", ErrInvalidDomain
		}
		port := binary.BigEndian.Uint16(domBuf[dlen : dlen+2])
		return netip.AddrPort{}, net.JoinHostPort(string(dom), strconv.Itoa(int(port))), nil
	default:
		return netip.AddrPort{}, "", fmt.Errorf("%w: 0x%02x", ErrUnsupportedAddr, hdr[0])
	}
}

// ReadAddress reads [ATYP][ADDR][2B PORT] and returns its host:port string.
func ReadAddress(r io.Reader) (string, error) {
	ap, dom, err := ReadAddrPort(r)
	if err != nil {
		return "", err
	}
	if ap.IsValid() {
		return ap.String(), nil
	}
	return dom, nil
}

// EncodeStreamHeader appends [1B Ver=0x01][1B Cmd][ATYP][ADDR][2B Port] into dst.
func EncodeStreamHeader(dst []byte, cmd byte, addr string) ([]byte, error) {
	if cmd != CmdTCP && cmd != CmdUDP {
		return nil, fmt.Errorf("%w: 0x%02x", ErrUnsupportedCommand, cmd)
	}
	dst = append(dst, ProtoVer, cmd)
	return EncodeAddress(dst, addr)
}

// WriteStreamHeader writes [1B Ver=0x01][1B Cmd][ATYP][ADDR][2B Port] without heap allocation.
func WriteStreamHeader(w io.Writer, cmd byte, addr string) error {
	var stackBuf [2 + 260]byte
	buf, err := EncodeStreamHeader(stackBuf[:0], cmd, addr)
	if err != nil {
		return err
	}
	_, err = w.Write(buf)
	return err
}

// ReadStreamHeader reads [1B Ver][1B Cmd][ATYP][ADDR][2B Port].
func ReadStreamHeader(r io.Reader) (byte, string, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, "", err
	}
	if hdr[0] != ProtoVer {
		return 0, "", fmt.Errorf("%w: 0x%02x", ErrUnsupportedVersion, hdr[0])
	}
	if hdr[1] != CmdTCP && hdr[1] != CmdUDP {
		return 0, "", fmt.Errorf("%w: 0x%02x", ErrUnsupportedCommand, hdr[1])
	}
	addr, err := ReadAddress(r)
	if err != nil {
		return 0, "", err
	}
	return hdr[1], addr, nil
}

// WriteUDPFrame writes [2B PayloadLen][ATYP][ADDR][2B Port][Payload] using a pooled buffer.
func WriteUDPFrame(w io.Writer, addr string, payload []byte) error {
	if len(payload) > MaxUDPPayload {
		return fmt.Errorf("%w: %d > %d", ErrUDPPayloadTooLarge, len(payload), MaxUDPPayload)
	}
	bp := udpFrameBufPool.Get().(*[]byte)
	buf := (*bp)[:2]
	binary.BigEndian.PutUint16(buf[0:2], uint16(len(payload)))
	var err error
	buf, err = EncodeAddress(buf, addr)
	if err != nil {
		udpFrameBufPool.Put(bp)
		return err
	}
	buf = append(buf, payload...)
	_, err = w.Write(buf)
	udpFrameBufPool.Put(bp)
	return err
}

// WriteUDPFrameAddrPort writes a UDP frame for a numeric netip.AddrPort with zero allocations.
func WriteUDPFrameAddrPort(w io.Writer, ap netip.AddrPort, payload []byte) error {
	if len(payload) > MaxUDPPayload {
		return fmt.Errorf("%w: %d > %d", ErrUDPPayloadTooLarge, len(payload), MaxUDPPayload)
	}
	bp := udpFrameBufPool.Get().(*[]byte)
	buf := (*bp)[:2]
	binary.BigEndian.PutUint16(buf[0:2], uint16(len(payload)))
	buf = EncodeAddrPort(buf, ap)
	buf = append(buf, payload...)
	_, err := w.Write(buf)
	udpFrameBufPool.Put(bp)
	return err
}

// ReadUDPFrameAddrPort reads a length-prefixed UDP frame into buf.
// For IPv4/IPv6 targets, ap is valid and no string allocation occurs.
func ReadUDPFrameAddrPort(r io.Reader, buf []byte) (ap netip.AddrPort, domainHostPort string, payload []byte, err error) {
	var lenBuf [2]byte
	if _, err = io.ReadFull(r, lenBuf[:]); err != nil {
		return netip.AddrPort{}, "", nil, err
	}
	payloadLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if payloadLen > MaxUDPPayload {
		return netip.AddrPort{}, "", nil, fmt.Errorf("%w: %d", ErrUDPPayloadTooLarge, payloadLen)
	}
	if payloadLen > len(buf) {
		return netip.AddrPort{}, "", nil, fmt.Errorf("%w: need %d, have %d", ErrBufferTooSmall, payloadLen, len(buf))
	}
	ap, domainHostPort, err = ReadAddrPort(r)
	if err != nil {
		return netip.AddrPort{}, "", nil, err
	}
	if _, err = io.ReadFull(r, buf[:payloadLen]); err != nil {
		return netip.AddrPort{}, "", nil, err
	}
	return ap, domainHostPort, buf[:payloadLen], nil
}

// ReadUDPFrame reads a length-prefixed UDP frame into buf and returns (addr, payloadSlice, err).
func ReadUDPFrame(r io.Reader, buf []byte) (string, []byte, error) {
	ap, dom, payload, err := ReadUDPFrameAddrPort(r, buf)
	if err != nil {
		return "", nil, err
	}
	if ap.IsValid() {
		return ap.String(), payload, nil
	}
	return dom, payload, nil
}
