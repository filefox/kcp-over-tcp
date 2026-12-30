//go:build linux

package rawlink

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// isLayer3Interface reports whether iface lacks a 6-byte Ethernet MAC or is a
// point-to-point L3 tunnel (e.g. ppp0, tun0, wg0, cellular rmnet).
func isLayer3Interface(iface *net.Interface) bool {
	if iface == nil || (iface.Flags&net.FlagLoopback) != 0 {
		return false
	}
	return len(iface.HardwareAddr) != 6 || (iface.Flags&net.FlagPointToPoint) != 0
}

type rawIPLink struct {
	fd      int
	isV6    bool
	rxBuf   [65536]byte
	readMu  sync.Mutex
	writeMu sync.Mutex
	closeMu sync.Mutex
	closed  atomic.Bool
}

// openRawIPLink opens a Linux L3 raw TCP socket (AF_INET IP_HDRINCL or AF_INET6
// IPPROTO_TCP) bound to ifaceName with an L3-offset cBPF filter. On RX it prepends
// a 14-byte synthetic Ethernet header so faketcp frame parsing works verbatim; on
// TX it strips those 14 bytes and transmits via sendto so the kernel routes over
// PPPoE/tun/wg without requiring L2 MAC resolution.
func openRawIPLink(ifaceName string, spec FilterSpec) (RawLink, error) {
	isV6 := spec.IsIPv6()
	domain := unix.AF_INET
	if isV6 {
		domain = unix.AF_INET6
	}
	fd, err := unix.Socket(domain, unix.SOCK_RAW, unix.IPPROTO_TCP)
	if err != nil {
		return nil, fmt.Errorf("L3 raw TCP socket(%s): %w", ifaceName, err)
	}
	ok := false
	defer func() {
		if !ok {
			_ = unix.Close(fd)
		}
	}()

	if !isV6 {
		if err := unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_HDRINCL, 1); err != nil {
			return nil, fmt.Errorf("IP_HDRINCL: %w", err)
		}
	} else {
		// IPv6 raw socket with full header injection when supported.
		if err := unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_HDRINCL, 1); err != nil {
			return nil, fmt.Errorf("IPV6_HDRINCL: %w", err)
		}
	}

	if ifaceName != "" {
		if err := unix.BindToDevice(fd, ifaceName); err != nil {
			return nil, fmt.Errorf("SO_BINDTODEVICE(%q): %w", ifaceName, err)
		}
	}

	prog := buildFlowBPFL3(spec)
	if len(prog) > 0 {
		sf := make([]unix.SockFilter, len(prog))
		for i, in := range prog {
			sf[i] = unix.SockFilter{Code: in.Code, Jt: in.Jt, Jf: in.Jf, K: in.K}
		}
		fprog := unix.SockFprog{Len: uint16(len(sf)), Filter: &sf[0]}
		if err := unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &fprog); err != nil {
			return nil, fmt.Errorf("L3 SO_ATTACH_FILTER: %w", err)
		}
	}

	for _, sz := range []int{8 * 1024 * 1024, 4 * 1024 * 1024} {
		_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, sz)
		_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_SNDBUF, sz)
	}
	tv := unix.Timeval{Sec: 0, Usec: 100_000}
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
		return nil, fmt.Errorf("L3 SO_RCVTIMEO: %w", err)
	}

	ok = true
	return &rawIPLink{fd: fd, isV6: isV6}, nil
}

func (r *rawIPLink) ZeroCopyReadPacketData() ([]byte, error) {
	r.readMu.Lock()
	defer r.readMu.Unlock()
	for {
		if r.closed.Load() {
			return nil, io.EOF
		}
		// Reserve 14 bytes for the synthetic Ethernet header.
		n, _, err := unix.Recvfrom(r.fd, r.rxBuf[14:], 0)
		if err != nil {
			if errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EINTR) {
				continue
			}
			if errors.Is(err, syscall.ENOBUFS) {
				runtime.Gosched()
				continue
			}
			if r.closed.Load() {
				return nil, io.EOF
			}
			return nil, err
		}
		if n < 20 {
			continue
		}
		clear(r.rxBuf[0:12])
		ver := r.rxBuf[14] >> 4
		switch ver {
		case 4:
			binary.BigEndian.PutUint16(r.rxBuf[12:14], 0x0800)
		case 6:
			binary.BigEndian.PutUint16(r.rxBuf[12:14], 0x86DD)
		default:
			continue
		}
		return r.rxBuf[:14+n], nil
	}
}

func (r *rawIPLink) WritePacketData(data []byte) error {
	return r.writePacketData(data, false)
}

func (r *rawIPLink) WritePacketDataStrict(data []byte) error {
	return r.writePacketData(data, true)
}

func (r *rawIPLink) writePacketData(data []byte, strict bool) error {
	if r.closed.Load() {
		return io.EOF
	}
	if len(data) < 14+20 {
		return errors.New("rawip: frame too short")
	}
	ipPkt := data[14:]
	ver := ipPkt[0] >> 4
	var sa unix.Sockaddr
	switch ver {
	case 4:
		if len(ipPkt) < 20 {
			return errors.New("rawip: truncated IPv4 header")
		}
		var dst unix.SockaddrInet4
		copy(dst.Addr[:], ipPkt[16:20])
		sa = &dst
	case 6:
		if len(ipPkt) < 40 {
			return errors.New("rawip: truncated IPv6 header")
		}
		var dst unix.SockaddrInet6
		copy(dst.Addr[:], ipPkt[24:40])
		sa = &dst
	default:
		return fmt.Errorf("rawip: unsupported IP version %d", ver)
	}
	r.writeMu.Lock()
	if r.closed.Load() {
		r.writeMu.Unlock()
		return io.EOF
	}
	err := unix.Sendto(r.fd, ipPkt, unix.MSG_DONTWAIT, sa)
	r.writeMu.Unlock()
	if err != nil {
		if errors.Is(err, syscall.ENOBUFS) || errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EWOULDBLOCK) {
			if strict {
				return fmt.Errorf("%w: %w", ErrTXCongested, err)
			}
			time.Sleep(100 * time.Microsecond)
			return nil
		}
		return err
	}
	return nil
}

func (r *rawIPLink) Close() error {
	r.closeMu.Lock()
	defer r.closeMu.Unlock()
	if r.closed.Swap(true) {
		return nil
	}
	r.readMu.Lock()
	r.writeMu.Lock()
	err := unix.Close(r.fd)
	r.writeMu.Unlock()
	r.readMu.Unlock()
	return err
}
