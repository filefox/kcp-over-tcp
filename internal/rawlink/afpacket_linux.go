//go:build linux && !pcap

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

func htons(v uint16) uint16 {
	return (v << 8) | (v >> 8)
}

// buildAFPacketBPF compiles a minimal kernel cBPF program filtering only the
// target Fake-TCP IPv4/TCP flow (with dynamic IPv4 IHL handling).
func buildAFPacketBPF(spec FilterSpec) []unix.SockFilter {
	var f []unix.SockFilter
	// Helper to append jump placeholders resolved at the end to accept/drop.
	const (
		jmpDrop   = 0xFE
		jmpAccept = 0xFF
	)

	// [0] EtherType == 0x0800 (IPv4)
	f = append(f,
		unix.SockFilter{Code: unix.BPF_LD | unix.BPF_H | unix.BPF_ABS, K: 12},
		unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 0, Jf: jmpDrop, K: 0x0800},
	)
	// IPv4 Protocol == 6 (TCP) at offset 14+9=23
	f = append(f,
		unix.SockFilter{Code: unix.BPF_LD | unix.BPF_B | unix.BPF_ABS, K: 23},
		unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 0, Jf: jmpDrop, K: 6},
	)

	if spec.IsServer {
		if spec.LocalIP != ([4]byte{}) {
			dstIP := binary.BigEndian.Uint32(spec.LocalIP[:])
			f = append(f,
				unix.SockFilter{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 30},
				unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 0, Jf: jmpDrop, K: dstIP},
			)
		}
	} else {
		srcIP := binary.BigEndian.Uint32(spec.RemoteIP[:])
		dstIP := binary.BigEndian.Uint32(spec.LocalIP[:])
		f = append(f,
			unix.SockFilter{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 26},
			unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 0, Jf: jmpDrop, K: srcIP},
			unix.SockFilter{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 30},
			unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 0, Jf: jmpDrop, K: dstIP},
		)
	}

	// Non-fragmented IPv4 check (Flags/FragOffset at 14+6=20, mask 0x1fff == 0)
	f = append(f,
		unix.SockFilter{Code: unix.BPF_LD | unix.BPF_H | unix.BPF_ABS, K: 20},
		unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JSET | unix.BPF_K, Jt: jmpDrop, Jf: 0, K: 0x1fff},
	)

	// X = 4 * (byte[14] & 0x0f) = IPv4 header length
	f = append(f,
		unix.SockFilter{Code: unix.BPF_LDX | unix.BPF_B | unix.BPF_MSH, K: 14},
	)

	// TCP port match: server checks dst port [X+16], client checks src port [X+14]
	portOff := uint32(14)
	if spec.IsServer {
		portOff = 16
	}
	f = append(f,
		unix.SockFilter{Code: unix.BPF_LD | unix.BPF_H | unix.BPF_IND, K: portOff},
		unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: jmpAccept, Jf: jmpDrop, K: uint32(spec.Port)},
	)

	acceptIdx := len(f)
	dropIdx := acceptIdx + 1
	f = append(f,
		unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: 8192},
		unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: 0},
	)

	// Resolve placeholder jump offsets relative to next instruction (i+1).
	for i := 0; i < acceptIdx; i++ {
		if f[i].Jt == jmpAccept {
			f[i].Jt = uint8(acceptIdx - (i + 1))
		} else if f[i].Jt == jmpDrop {
			f[i].Jt = uint8(dropIdx - (i + 1))
		}
		if f[i].Jf == jmpAccept {
			f[i].Jf = uint8(acceptIdx - (i + 1))
		} else if f[i].Jf == jmpDrop {
			f[i].Jf = uint8(dropIdx - (i + 1))
		}
	}
	return f
}

const (
	tpacketBlockSize = 65536 // 64 KiB per TPACKET_V3 block
	tpacketBlockNr   = 64    // 64 * 64 KiB = 4 MiB zero-copy mmap RX ring
	tpacketFrameSize = 8192  // matches 8192B GRO snaplen
	tpacketRetireMs  = 1     // 1ms retire timeout: crisp ACK latency + high-PPS batching
)

type afPacketLink struct {
	fd      int
	ifindex int
	rxBuf   [8192]byte

	// Optional TPACKET_V3 zero-copy mmap RX ring (nil if kernel fell back to recvfrom).
	ring        []byte
	curBlock    int
	blockActive bool
	curPktIdx   uint32
	curPktCount uint32
	curPktOff   uint32

	readMu  sync.Mutex
	closeMu sync.Mutex
	closed  atomic.Bool
}

// OpenLive opens a pure-Go zero-CGO Linux AF_PACKET raw Ethernet socket with a
// kernel-attached cBPF filter, TPACKET_V3 zero-copy mmap RX ring (with automatic
// fallback to recvfrom), and 8MB socket buffers.
func OpenLive(ifaceName string, spec FilterSpec) (RawLink, error) {
	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return nil, fmt.Errorf("interface %q: %w", ifaceName, err)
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

	// Best-effort TPACKET_V3 zero-copy mmap RX ring (50x fewer RX syscalls under high PPS).
	if err := unix.SetsockoptInt(fd, unix.SOL_PACKET, unix.PACKET_VERSION, unix.TPACKET_V3); err == nil {
		req := unix.TpacketReq3{
			Block_size:     tpacketBlockSize,
			Block_nr:       tpacketBlockNr,
			Frame_size:     tpacketFrameSize,
			Frame_nr:       tpacketBlockNr * (tpacketBlockSize / tpacketFrameSize),
			Retire_blk_tov: tpacketRetireMs,
		}
		if err := unix.SetsockoptTpacketReq3(fd, unix.SOL_PACKET, unix.PACKET_RX_RING, &req); err == nil {
			if mapped, err := unix.Mmap(fd, 0, tpacketBlockSize*tpacketBlockNr, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED); err == nil {
				ring = mapped
			}
		}
	}

	// Best-effort large kernel TX/RX buffers to sustain high PPS bursts without drops.
	_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_SNDBUFFORCE, 8*1024*1024)
	_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_SNDBUF, 8*1024*1024)
	if ring == nil {
		_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, 8*1024*1024)
		_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, 8*1024*1024)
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
	return &afPacketLink{
		fd:      fd,
		ifindex: iface.Index,
		ring:    ring,
	}, nil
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
			a.curBlock = (a.curBlock + 1) % tpacketBlockNr
			a.blockActive = false
		}

		if !a.blockActive {
			blkOff := a.curBlock * tpacketBlockSize
			statusPtr := (*uint32)(unsafe.Pointer(&a.ring[blkOff+8]))
			status := atomic.LoadUint32(statusPtr)
			if (status & unix.TP_STATUS_USER) == 0 {
				a.readMu.Unlock()
				_, err := unix.Poll(pollFds[:], 100)
				if err != nil && err != unix.EINTR {
					if a.closed.Load() {
						return nil, io.EOF
					}
					return nil, err
				}
				continue
			}
			numPkts := binary.LittleEndian.Uint32(a.ring[blkOff+12 : blkOff+16])
			firstOff := binary.LittleEndian.Uint32(a.ring[blkOff+16 : blkOff+20])
			if numPkts == 0 || firstOff >= tpacketBlockSize {
				atomic.StoreUint32(statusPtr, unix.TP_STATUS_KERNEL)
				a.curBlock = (a.curBlock + 1) % tpacketBlockNr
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

func (a *afPacketLink) ZeroCopyReadPacketData() ([]byte, error) {
	if a.ring != nil {
		return a.readTpacketV3()
	}
	bufPtr := uintptr(unsafe.Pointer(&a.rxBuf[0]))
	bufLen := uintptr(len(a.rxBuf))
	for {
		if a.closed.Load() {
			return nil, io.EOF
		}
		n, _, errno := syscall.Syscall6(unix.SYS_RECVFROM, uintptr(a.fd), bufPtr, bufLen, 0, 0, 0)
		if errno == 0 {
			return a.rxBuf[:n], nil
		}
		if errno == syscall.EAGAIN || errno == syscall.EWOULDBLOCK || errno == syscall.EINTR {
			continue
		}
		if a.closed.Load() {
			return nil, io.EOF
		}
		return nil, errno
	}
}

func (a *afPacketLink) WritePacketData(data []byte) error {
	if a.closed.Load() {
		return ErrLinkClosed
	}
	// AF_PACKET sendto is thread-safe in the kernel, but keep writeMu minimal or
	// directly use raw syscall without allocating a Sockaddr interface!
	var rsa unix.RawSockaddrLinklayer
	rsa.Family = unix.AF_PACKET
	rsa.Ifindex = int32(a.ifindex)
	rsaPtr := uintptr(unsafe.Pointer(&rsa))
	rsaLen := uintptr(unsafe.Sizeof(rsa))

	var dataPtr uintptr
	if len(data) > 0 {
		dataPtr = uintptr(unsafe.Pointer(&data[0]))
	}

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
	// Best-effort L2 tail drop under extreme TX saturation; KCP ARQ recovers cleanly.
	return nil
}

func (a *afPacketLink) Close() error {
	a.closeMu.Lock()
	defer a.closeMu.Unlock()
	if a.closed.Swap(true) {
		return nil
	}
	a.readMu.Lock()
	if a.ring != nil {
		_ = unix.Munmap(a.ring)
		a.ring = nil
	}
	a.readMu.Unlock()
	return unix.Close(a.fd)
}
