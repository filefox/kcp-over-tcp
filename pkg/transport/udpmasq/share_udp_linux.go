//go:build linux

package udpmasq

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

var errSharedSenderUnavailable = errors.New("udpmasq: shared raw UDP responder unavailable")

type rawUDPResponder struct {
	mu   sync.RWMutex
	fd4  int
	fd6  int
	mark uint32
}

type rawMmsgHdr struct {
	hdr unix.Msghdr
	len uint32
}

type rawSendBatch struct {
	bufs   [udpStdBatchSize][2048]byte
	iovs   [udpStdBatchSize]unix.Iovec
	msgs   [udpStdBatchSize]rawMmsgHdr
	sa4    unix.RawSockaddrInet4
	sa6    unix.RawSockaddrInet6
}

var rawSendBatchPool = sync.Pool{
	New: func() any { return new(rawSendBatch) },
}

func newRawUDPResponder(passMark uint32) (*rawUDPResponder, error) {
	fd4, err := unix.Socket(unix.AF_INET, unix.SOCK_RAW, unix.IPPROTO_UDP)
	if err != nil {
		return nil, err
	}
	_ = unix.SetsockoptInt(fd4, unix.SOL_SOCKET, unix.SO_SNDBUF, udpSockBufBytes)
	if passMark != 0 {
		_ = unix.SetsockoptInt(fd4, unix.SOL_SOCKET, unix.SO_MARK, int(passMark))
	}
	fd6, err6 := unix.Socket(unix.AF_INET6, unix.SOCK_RAW, unix.IPPROTO_UDP)
	if err6 == nil {
		_ = unix.SetsockoptInt(fd6, unix.SOL_SOCKET, unix.SO_SNDBUF, udpSockBufBytes)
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

func encodeRawUDPFrame(dst []byte, srcPort, dstPort uint16, payload []byte) []byte {
	totalLen := 8 + len(payload)
	if cap(dst) < totalLen {
		dst = make([]byte, totalLen)
	} else {
		dst = dst[:totalLen]
	}
	binary.BigEndian.PutUint16(dst[0:2], srcPort)
	binary.BigEndian.PutUint16(dst[2:4], dstPort)
	binary.BigEndian.PutUint16(dst[4:6], uint16(totalLen))
	// Bytes 6:8 left 0: valid per RFC 768 on IPv4; kernel fills checksum on IPv6.
	dst[6] = 0
	dst[7] = 0
	copy(dst[8:], payload)
	return dst
}

func (r *rawUDPResponder) sendFromPort(_ netip.Addr, srcPort uint16, dst *net.UDPAddr, payload []byte) error {
	if dst == nil || srcPort == 0 {
		return errSharedSenderUnavailable
	}
	totalLen := 8 + len(payload)
	if totalLen > 65535 {
		return errors.New("udpmasq: shared UDP reply exceeds 65535 bytes")
	}
	var pooled *[2048]byte
	var pkt []byte
	if totalLen <= 2048 {
		pooled = getUDPFrame()
		defer putUDPFrame(pooled)
		pkt = encodeRawUDPFrame(pooled[:0], srcPort, uint16(dst.Port), payload)
	} else {
		pkt = encodeRawUDPFrame(nil, srcPort, uint16(dst.Port), payload)
	}

	if ip4 := dst.IP.To4(); ip4 != nil {
		var sa unix.SockaddrInet4
		copy(sa.Addr[:], ip4)
		sa.Port = 0 // raw IPPROTO_UDP requires sin_port = 0 on Linux
		r.mu.RLock()
		fd := r.fd4
		var err error
		if fd < 0 {
			err = errSharedSenderUnavailable
		} else {
			err = unix.Sendto(fd, pkt, 0, &sa)
		}
		r.mu.RUnlock()
		return err
	}
	ip16 := dst.IP.To16()
	if ip16 == nil {
		return errors.New("udpmasq: invalid destination IP")
	}
	var sa6 unix.SockaddrInet6
	copy(sa6.Addr[:], ip16)
	sa6.Port = 0 // raw IPPROTO_UDP requires sin6_port = 0 on Linux
	r.mu.RLock()
	fd := r.fd6
	var err error
	if fd < 0 {
		err = errSharedSenderUnavailable
	} else {
		err = unix.Sendto(fd, pkt, 0, &sa6)
	}
	r.mu.RUnlock()
	return err
}

func (r *rawUDPResponder) sendBatchFromPort(localIP netip.Addr, srcPort uint16, dst *net.UDPAddr, pkts [][]byte) (int, error) {
	if len(pkts) == 0 {
		return 0, nil
	}
	if len(pkts) == 1 {
		if err := r.sendFromPort(localIP, srcPort, dst, pkts[0]); err != nil {
			return 0, err
		}
		return 1, nil
	}
	if dst == nil || srcPort == 0 {
		return 0, errSharedSenderUnavailable
	}
	ip4 := dst.IP.To4()
	isV4 := ip4 != nil
	var ip16 net.IP
	if !isV4 {
		ip16 = dst.IP.To16()
		if ip16 == nil {
			return 0, errors.New("udpmasq: invalid destination IP")
		}
	}

	b := rawSendBatchPool.Get().(*rawSendBatch)
	defer rawSendBatchPool.Put(b)

	var namePtr *byte
	var nameLen uint32
	if isV4 {
		b.sa4 = unix.RawSockaddrInet4{Family: unix.AF_INET}
		copy(b.sa4.Addr[:], ip4)
		namePtr = (*byte)(unsafe.Pointer(&b.sa4))
		nameLen = uint32(unsafe.Sizeof(b.sa4))
	} else {
		b.sa6 = unix.RawSockaddrInet6{Family: unix.AF_INET6}
		copy(b.sa6.Addr[:], ip16)
		namePtr = (*byte)(unsafe.Pointer(&b.sa6))
		nameLen = uint32(unsafe.Sizeof(b.sa6))
	}

	sent := 0
	for len(pkts) > 0 {
		// Fall back to single send for any oversized datagram > 2040B payload.
		if 8+len(pkts[0]) > 2048 {
			if err := r.sendFromPort(localIP, srcPort, dst, pkts[0]); err != nil {
				return sent, err
			}
			sent++
			pkts = pkts[1:]
			continue
		}
		chunk := 0
		for chunk < len(pkts) && chunk < udpStdBatchSize {
			if 8+len(pkts[chunk]) > 2048 {
				break
			}
			frame := encodeRawUDPFrame(b.bufs[chunk][:0], srcPort, uint16(dst.Port), pkts[chunk])
			b.iovs[chunk] = unix.Iovec{
				Base: &frame[0],
			}
			b.iovs[chunk].SetLen(len(frame))
			b.msgs[chunk] = rawMmsgHdr{
				hdr: unix.Msghdr{
					Name:    namePtr,
					Namelen: nameLen,
					Iov:     &b.iovs[chunk],
					Iovlen:  1,
				},
			}
			chunk++
		}
		off := 0
		for off < chunk {
			r.mu.RLock()
			fd := r.fd6
			if isV4 {
				fd = r.fd4
			}
			var n uintptr
			var errno syscall.Errno
			if fd < 0 {
				r.mu.RUnlock()
				return sent, errSharedSenderUnavailable
			}
			n, _, errno = unix.Syscall6(
				unix.SYS_SENDMMSG,
				uintptr(fd),
				uintptr(unsafe.Pointer(&b.msgs[off])),
				uintptr(chunk-off),
				0, 0, 0,
			)
			r.mu.RUnlock()
			if errno != 0 {
				return sent, errno
			}
			if n == 0 {
				break
			}
			sent += int(n)
			off += int(n)
		}
		pkts = pkts[chunk:]
	}
	return sent, nil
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
