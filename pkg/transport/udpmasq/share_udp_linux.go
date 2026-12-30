//go:build linux

package udpmasq

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync"

	"golang.org/x/sys/unix"
)

var errSharedSenderUnavailable = errors.New("udpmasq: shared raw UDP responder unavailable")

type rawUDPResponder struct {
	mu   sync.Mutex
	fd4  int
	fd6  int
	mark uint32
}

func newRawUDPResponder(passMark uint32) (*rawUDPResponder, error) {
	fd4, err := unix.Socket(unix.AF_INET, unix.SOCK_RAW, unix.IPPROTO_UDP)
	if err != nil {
		return nil, err
	}
	if passMark != 0 {
		_ = unix.SetsockoptInt(fd4, unix.SOL_SOCKET, unix.SO_MARK, int(passMark))
	}
	fd6, err6 := unix.Socket(unix.AF_INET6, unix.SOCK_RAW, unix.IPPROTO_UDP)
	if err6 == nil {
		if passMark != 0 {
			_ = unix.SetsockoptInt(fd6, unix.SOL_SOCKET, unix.SO_MARK, int(passMark))
		}
		// Kernel populates the mandatory IPv6 UDP checksum at byte offset 6.
		_ = unix.SetsockoptInt(fd6, unix.IPPROTO_IPV6, unix.IPV6_CHECKSUM, 6)
	} else {
		fd6 = -1
	}
	return &rawUDPResponder{fd4: fd4, fd6: fd6, mark: passMark}, nil
}

func (r *rawUDPResponder) sendFromPort(_ netip.Addr, srcPort uint16, dst *net.UDPAddr, payload []byte) error {
	if dst == nil || srcPort == 0 {
		return errSharedSenderUnavailable
	}
	totalLen := 8 + len(payload)
	if totalLen > 65535 {
		return errors.New("udpmasq: shared UDP reply exceeds 65535 bytes")
	}
	pkt := make([]byte, totalLen)
	binary.BigEndian.PutUint16(pkt[0:2], srcPort)
	binary.BigEndian.PutUint16(pkt[2:4], uint16(dst.Port))
	binary.BigEndian.PutUint16(pkt[4:6], uint16(totalLen))
	// Bytes 6:8 left 0: valid per RFC 768 on IPv4; kernel fills checksum on IPv6.
	copy(pkt[8:], payload)

	ip4 := dst.IP.To4()
	if ip4 != nil {
		var sa unix.SockaddrInet4
		copy(sa.Addr[:], ip4)
		sa.Port = 0 // raw IPPROTO_UDP requires sin_port = 0 on Linux
		r.mu.Lock()
		fd := r.fd4
		r.mu.Unlock()
		if fd < 0 {
			return errSharedSenderUnavailable
		}
		return unix.Sendto(fd, pkt, 0, &sa)
	}
	ip16 := dst.IP.To16()
	if ip16 == nil {
		return errors.New("udpmasq: invalid destination IP")
	}
	var sa6 unix.SockaddrInet6
	copy(sa6.Addr[:], ip16)
	sa6.Port = 0 // raw IPPROTO_UDP requires sin6_port = 0 on Linux
	r.mu.Lock()
	fd := r.fd6
	r.mu.Unlock()
	if fd < 0 {
		return errSharedSenderUnavailable
	}
	return unix.Sendto(fd, pkt, 0, &sa6)
}

func (r *rawUDPResponder) close() error {
	r.mu.Lock()
	fd4, fd6 := r.fd4, r.fd6
	r.fd4, r.fd6 = -1, -1
	r.mu.Unlock()
	var err error
	if fd4 >= 0 {
		err = unix.Close(fd4)
	}
	if fd6 >= 0 {
		if e := unix.Close(fd6); err == nil {
			err = e
		}
	}
	return err
}
