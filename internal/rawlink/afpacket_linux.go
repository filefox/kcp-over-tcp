//go:build linux

package rawlink

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// buildAFPacketBPF converts the shared Fake-TCP flow cBPF program into the
// Linux struct sock_filter representation for SO_ATTACH_FILTER.
func buildAFPacketBPF(spec FilterSpec) []unix.SockFilter {
	prog := buildFlowBPF(spec)
	f := make([]unix.SockFilter, len(prog))
	for i, in := range prog {
		f[i] = unix.SockFilter{Code: in.Code, Jt: in.Jt, Jf: in.Jf, K: in.K}
	}
	return f
}

const (
	tpacketBlockSize       = 262144 // 256 KiB per TPACKET_V3 block (holds up to 3x 64 KiB GRO frames)
	tpacketBlockNr         = 64     // 64 * 256 KiB = 16 MiB zero-copy mmap RX ring
	tpacketFallbackBlockNr = 16     // 4 MiB fallback for constrained-memory hosts
	tpacketFrameSize       = 65536  // full 64 KiB GRO snaplen (no >8 KiB truncation)
	tpacketRetireMs        = 1      // 1ms retire timeout: crisp ACK latency + high-PPS batching
)

type afPacketLink struct {
	fd      int
	ifindex int
	rxBuf   [65664]byte // full 64 KiB L2+L3+L4 GRO frame
	gso     atomic.Pointer[linuxGSOTX]

	// Optional TPACKET_V3 zero-copy mmap RX ring (nil if kernel fell back to recvfrom).
	ring          []byte
	blockNr       int
	curBlock      int
	blockActive   bool
	curPktIdx     uint32
	curPktCount   uint32
	curPktOff     uint32
	pollErrStreak atomic.Int32

	fdMu    sync.RWMutex
	readMu  sync.Mutex
	closeMu sync.Mutex
	closed  atomic.Bool
}

// CaptureBackend reports the active raw packet capture/injection backend name.
func CaptureBackend() string {
	return "af_packet-tpacket_v3"
}

// OpenLive opens a pure-Go zero-CGO Linux AF_PACKET raw Ethernet socket with a
// kernel-attached cBPF filter, TPACKET_V3 zero-copy mmap RX ring (with automatic
// fallback to recvfrom), and 8MB socket buffers.
func OpenLive(ifaceName string, spec FilterSpec) (RawLink, error) {
	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return nil, fmt.Errorf("interface %q: %w", ifaceName, err)
	}
	if isLayer3Interface(iface) {
		return openRawIPLink(ifaceName, spec)
	}

	proto := htons(unix.ETH_P_ALL)
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, int(proto))
	if err != nil {
		return nil, fmt.Errorf("AF_PACKET socket: %w", err)
	}
	ok := false
	var ring []byte
	defer func() {
		if !ok {
			if ring != nil {
				_ = unix.Munmap(ring)
			}
			_ = unix.Close(fd)
		}
	}()

	// Attach kernel cBPF filter BEFORE binding so unrelated traffic never enters the ring.
	prog := buildAFPacketBPF(spec)
	fprog := unix.SockFprog{
		Len:    uint16(len(prog)),
		Filter: &prog[0],
	}
	if err := unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &fprog); err != nil {
		return nil, fmt.Errorf("SO_ATTACH_FILTER: %w", err)
	}

	// Best-effort TPACKET_V3 zero-copy mmap RX ring (16 MiB primary, 4 MiB fallback).
	var ringBlockNr int
	if err := unix.SetsockoptInt(fd, unix.SOL_PACKET, unix.PACKET_VERSION, unix.TPACKET_V3); err == nil {
		for _, nr := range []int{tpacketBlockNr, tpacketFallbackBlockNr} {
			req := unix.TpacketReq3{
				Block_size:     tpacketBlockSize,
				Block_nr:       uint32(nr),
				Frame_size:     tpacketFrameSize,
				Frame_nr:       uint32(nr * (tpacketBlockSize / tpacketFrameSize)),
				Retire_blk_tov: tpacketRetireMs,
			}
			if err := unix.SetsockoptTpacketReq3(fd, unix.SOL_PACKET, unix.PACKET_RX_RING, &req); err == nil {
				if mapped, err := unix.Mmap(fd, 0, tpacketBlockSize*nr, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED); err == nil {
					ring = mapped
					ringBlockNr = nr
					break
				}
			}
		}
	}

	configurePacketTXSocket(fd)
	if ring == nil {
		for _, sz := range []int{8 * 1024 * 1024, 16 * 1024 * 1024} {
			_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, sz)
			_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, sz)
		}
		// Bounded recv timeout so Close() promptly unblocks fallback ZeroCopyReadPacketData.
		tv := unix.Timeval{Sec: 0, Usec: 100_000}
		if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
			return nil, fmt.Errorf("SO_RCVTIMEO: %w", err)
		}
	}

	sll := unix.SockaddrLinklayer{
		Protocol: proto,
		Ifindex:  iface.Index,
	}
	if err := unix.Bind(fd, &sll); err != nil {
		return nil, fmt.Errorf("AF_PACKET bind(%q): %w", ifaceName, err)
	}

	ok = true
	al := &afPacketLink{
		fd:      fd,
		ifindex: iface.Index,
		ring:    ring,
		blockNr: ringBlockNr,
	}
	al.gso.Store(openLinuxGSOTX(iface.Index))
	return al, nil
}

func (a *afPacketLink) checkPollError(revents int16) error {
	if (revents & (unix.POLLERR | unix.POLLHUP | unix.POLLNVAL)) == 0 {
		a.pollErrStreak.Store(0)
		return nil
	}
	if a.closed.Load() {
		return io.EOF
	}
	soErr, err := unix.GetsockoptInt(a.fd, unix.SOL_SOCKET, unix.SO_ERROR)
	if err == nil && soErr != 0 {
		errno := unix.Errno(soErr)
		if errno == unix.ENOBUFS {
			a.pollErrStreak.Store(0)
			return nil
		}
		return errno
	}
	if (revents & unix.POLLNVAL) != 0 {
		return unix.EBADF
	}
	if (revents & unix.POLLHUP) != 0 {
		return io.EOF
	}
	// Guard against 100% CPU busy-spin if POLLERR persists with SO_ERROR==0.
	if a.pollErrStreak.Add(1) >= 8 {
		return unix.EIO
	}
	time.Sleep(2 * time.Millisecond)
	return nil
}

func (a *afPacketLink) pollReadable(pollFds []unix.PollFd) error {
	pollFds[0].Revents = 0
	n, err := unix.Poll(pollFds, 100)
	if err != nil {
		if err == unix.EINTR {
			return nil
		}
		if a.closed.Load() {
			return io.EOF
		}
		return err
	}
	if n > 0 {
		return a.checkPollError(pollFds[0].Revents)
	}
	a.pollErrStreak.Store(0)
	return nil
}

func (a *afPacketLink) readTpacketV3() ([]byte, error) {
	pollFds := [1]unix.PollFd{{Fd: int32(a.fd), Events: unix.POLLIN}}
	for {
		if a.closed.Load() {
			return nil, io.EOF
		}

		a.readMu.Lock()
		if a.closed.Load() || a.ring == nil {
			a.readMu.Unlock()
			return nil, io.EOF
		}

		// If the previous block's last packet was already consumed by caller, return it to kernel.
		if a.blockActive && a.curPktIdx >= a.curPktCount {
			blkOff := a.curBlock * tpacketBlockSize
			statusPtr := (*uint32)(unsafe.Pointer(&a.ring[blkOff+8]))
			atomic.StoreUint32(statusPtr, unix.TP_STATUS_KERNEL)
			a.curBlock = (a.curBlock + 1) % a.blockNr
			a.blockActive = false
		}

		if !a.blockActive {
			blkOff := a.curBlock * tpacketBlockSize
			statusPtr := (*uint32)(unsafe.Pointer(&a.ring[blkOff+8]))
			status := atomic.LoadUint32(statusPtr)
			if (status & unix.TP_STATUS_USER) == 0 {
				a.readMu.Unlock()
				if err := a.pollReadable(pollFds[:]); err != nil {
					return nil, err
				}
				continue
			}
			numPkts := binary.LittleEndian.Uint32(a.ring[blkOff+12 : blkOff+16])
			firstOff := binary.LittleEndian.Uint32(a.ring[blkOff+16 : blkOff+20])
			if numPkts == 0 || firstOff >= tpacketBlockSize {
				atomic.StoreUint32(statusPtr, unix.TP_STATUS_KERNEL)
				a.curBlock = (a.curBlock + 1) % a.blockNr
				a.readMu.Unlock()
				continue
			}
			a.blockActive = true
			a.curPktIdx = 0
			a.curPktCount = numPkts
			a.curPktOff = firstOff
		}

		blkOff := a.curBlock * tpacketBlockSize
		pktBase := blkOff + int(a.curPktOff)
		if pktBase+int(unsafe.Sizeof(unix.Tpacket3Hdr{})) > blkOff+tpacketBlockSize {
			// Malformed block offset: retire block safely.
			a.curPktIdx = a.curPktCount
			a.readMu.Unlock()
			continue
		}
		hdr := (*unix.Tpacket3Hdr)(unsafe.Pointer(&a.ring[pktBase]))
		snapLen := int(hdr.Snaplen)
		macOff := int(hdr.Mac)
		nextOff := hdr.Next_offset

		a.curPktIdx++
		if nextOff == 0 {
			a.curPktIdx = a.curPktCount
		} else {
			a.curPktOff += nextOff
		}

		dataStart := pktBase + macOff
		dataEnd := dataStart + snapLen
		if dataStart < pktBase || dataEnd > blkOff+tpacketBlockSize || snapLen <= 0 {
			a.readMu.Unlock()
			continue
		}
		// Copy into reusable rxBuf only if Close() could unmap? No: readMu guards Munmap and
		// copying <=1514B into rxBuf guarantees 100% memory safety even if caller holds slice
		// across concurrent Close() while still avoiding all per-packet syscalls!
		if snapLen > len(a.rxBuf) {
			snapLen = len(a.rxBuf)
			dataEnd = dataStart + snapLen
		}
		copy(a.rxBuf[:snapLen], a.ring[dataStart:dataEnd])
		a.readMu.Unlock()
		return a.rxBuf[:snapLen], nil
	}
}

func (a *afPacketLink) ReadPacketZeroCopy(fn func(raw []byte)) error {
	if a.ring == nil {
		raw, err := a.ZeroCopyReadPacketData()
		if err != nil {
			return err
		}
		fn(raw)
		return nil
	}
	pollFds := [1]unix.PollFd{{Fd: int32(a.fd), Events: unix.POLLIN}}
	for {
		if a.closed.Load() {
			return io.EOF
		}

		a.readMu.Lock()
		if a.closed.Load() || a.ring == nil {
			a.readMu.Unlock()
			return io.EOF
		}

		if a.blockActive && a.curPktIdx >= a.curPktCount {
			blkOff := a.curBlock * tpacketBlockSize
			statusPtr := (*uint32)(unsafe.Pointer(&a.ring[blkOff+8]))
			atomic.StoreUint32(statusPtr, unix.TP_STATUS_KERNEL)
			a.curBlock = (a.curBlock + 1) % a.blockNr
			a.blockActive = false
		}

		if !a.blockActive {
			blkOff := a.curBlock * tpacketBlockSize
			statusPtr := (*uint32)(unsafe.Pointer(&a.ring[blkOff+8]))
			status := atomic.LoadUint32(statusPtr)
			if (status & unix.TP_STATUS_USER) == 0 {
				a.readMu.Unlock()
				if err := a.pollReadable(pollFds[:]); err != nil {
					return err
				}
				continue
			}
			numPkts := binary.LittleEndian.Uint32(a.ring[blkOff+12 : blkOff+16])
			firstOff := binary.LittleEndian.Uint32(a.ring[blkOff+16 : blkOff+20])
			if numPkts == 0 || firstOff >= tpacketBlockSize {
				atomic.StoreUint32(statusPtr, unix.TP_STATUS_KERNEL)
				a.curBlock = (a.curBlock + 1) % a.blockNr
				a.readMu.Unlock()
				continue
			}
			a.blockActive = true
			a.curPktIdx = 0
			a.curPktCount = numPkts
			a.curPktOff = firstOff
		}

		// Drain ready packets directly from the mmap ring under readMu (guarding Munmap)
		// without copying into rxBuf. Check closed between packets for prompt shutdown.
		blkOff := a.curBlock * tpacketBlockSize
		delivered := false
		for a.curPktIdx < a.curPktCount {
			if a.closed.Load() {
				a.readMu.Unlock()
				return io.EOF
			}
			pktBase := blkOff + int(a.curPktOff)
			if pktBase+int(unsafe.Sizeof(unix.Tpacket3Hdr{})) > blkOff+tpacketBlockSize {
				a.curPktIdx = a.curPktCount
				break
			}
			hdr := (*unix.Tpacket3Hdr)(unsafe.Pointer(&a.ring[pktBase]))
			snapLen := int(hdr.Snaplen)
			macOff := int(hdr.Mac)
			nextOff := hdr.Next_offset

			a.curPktIdx++
			if nextOff == 0 {
				a.curPktIdx = a.curPktCount
			} else {
				a.curPktOff += nextOff
			}

			dataStart := pktBase + macOff
			dataEnd := dataStart + snapLen
			if dataStart < pktBase || dataEnd > blkOff+tpacketBlockSize || snapLen <= 0 {
				continue
			}
			fn(a.ring[dataStart:dataEnd])
			delivered = true
		}
		if a.curPktIdx >= a.curPktCount {
			statusPtr := (*uint32)(unsafe.Pointer(&a.ring[blkOff+8]))
			atomic.StoreUint32(statusPtr, unix.TP_STATUS_KERNEL)
			a.curBlock = (a.curBlock + 1) % a.blockNr
			a.blockActive = false
		}
		a.readMu.Unlock()
		if delivered {
			return nil
		}
	}
}

func (a *afPacketLink) ZeroCopyReadPacketData() ([]byte, error) {
	if a.ring != nil {
		return a.readTpacketV3()
	}
	bufPtr := uintptr(unsafe.Pointer(&a.rxBuf[0]))
	bufLen := uintptr(len(a.rxBuf))
	for {
		a.fdMu.RLock()
		if a.closed.Load() {
			a.fdMu.RUnlock()
			return nil, io.EOF
		}
		n, _, errno := syscall.Syscall6(unix.SYS_RECVFROM, uintptr(a.fd), bufPtr, bufLen, 0, 0, 0)
		a.fdMu.RUnlock()
		if errno == 0 {
			return a.rxBuf[:n], nil
		}
		if errno == syscall.EAGAIN || errno == syscall.EWOULDBLOCK || errno == syscall.EINTR {
			continue
		}
		if errno == syscall.ENOBUFS {
			// Transient RX overrun on recvfrom fallback during burst loss; keep reading.
			runtime.Gosched()
			continue
		}
		if a.closed.Load() {
			return nil, io.EOF
		}
		return nil, errno
	}
}

func (a *afPacketLink) WritePacketData(data []byte) error {
	return a.writePacketData(data, false)
}

func (a *afPacketLink) WritePacketDataStrict(data []byte) error {
	return a.writePacketData(data, true)
}

func (a *afPacketLink) writePacketData(data []byte, strict bool) error {
	a.fdMu.RLock()
	defer a.fdMu.RUnlock()
	if a.closed.Load() {
		return ErrLinkClosed
	}
	// AF_PACKET sendto is thread-safe in the kernel, so RLock prevents fd reuse
	// during Close without serializing concurrent writers.
	var rsa unix.RawSockaddrLinklayer
	rsa.Family = unix.AF_PACKET
	rsa.Ifindex = int32(a.ifindex)
	rsaPtr := uintptr(unsafe.Pointer(&rsa))
	rsaLen := uintptr(unsafe.Sizeof(rsa))

	var dataPtr uintptr
	if len(data) > 0 {
		dataPtr = uintptr(unsafe.Pointer(&data[0]))
	}

	var lastErr syscall.Errno
	for attempt := 0; attempt < 4; attempt++ {
		_, _, errno := syscall.Syscall6(
			unix.SYS_SENDTO,
			uintptr(a.fd),
			dataPtr,
			uintptr(len(data)),
			uintptr(unix.MSG_DONTWAIT),
			rsaPtr,
			rsaLen,
		)
		if errno == 0 {
			return nil
		}
		if errno == syscall.EAGAIN || errno == syscall.EWOULDBLOCK || errno == syscall.ENOBUFS {
			lastErr = errno
			if attempt == 0 {
				runtime.Gosched()
			} else {
				time.Sleep(time.Duration(attempt) * 200 * time.Microsecond)
			}
			continue
		}
		if errno == syscall.EINTR {
			continue
		}
		if a.closed.Load() {
			return ErrLinkClosed
		}
		return errno
	}
	if strict && lastErr != 0 {
		return fmt.Errorf("%w: %w", ErrTXCongested, lastErr)
	}
	// Best-effort L2 tail drop under extreme TX saturation; KCP ARQ recovers cleanly.
	return nil
}

func (a *afPacketLink) WritePacketBatch(frames [][]byte) (int, error) {
	a.fdMu.RLock()
	defer a.fdMu.RUnlock()
	if a.closed.Load() {
		return 0, ErrLinkClosed
	}
	rsa := unix.RawSockaddrLinklayer{
		Family:  unix.AF_PACKET,
		Ifindex: int32(a.ifindex),
	}
	return sendPacketBatch(uintptr(a.fd), &rsa, frames, a.closed.Load)
}

func (a *afPacketLink) GSOEnabled() bool {
	if a.closed.Load() {
		return false
	}
	return a.gso.Load().GSOEnabled()
}

func (a *afPacketLink) WriteGSOBatch(items []GSOBatchItem) (int, error) {
	if a.closed.Load() {
		return 0, ErrLinkClosed
	}
	g := a.gso.Load()
	if g == nil {
		return 0, ErrGSOUnsupported
	}
	return g.WriteGSOBatch(items)
}

func (a *afPacketLink) Close() error {
	a.closeMu.Lock()
	defer a.closeMu.Unlock()
	if a.closed.Swap(true) {
		return nil
	}
	if g := a.gso.Swap(nil); g != nil {
		_ = g.Close()
	}
	a.readMu.Lock()
	if a.ring != nil {
		_ = unix.Munmap(a.ring)
		a.ring = nil
	}
	a.readMu.Unlock()
	a.fdMu.Lock()
	err := unix.Close(a.fd)
	a.fdMu.Unlock()
	return err
}
