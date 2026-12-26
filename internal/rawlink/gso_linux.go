//go:build linux

package rawlink

import (
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	packetVNetHdrOpt = 15 // PACKET_VNET_HDR from <linux/if_packet.h>
	maxGSOSegsPerMsg = 45 // 2 + 45 = 47 iovecs << UIO_MAXIOV (1024); 45*1420B <= 64000B
	maxGSOVecPerMsg  = 2 + maxGSOSegsPerMsg
)

var zeroVNetHdr [10]byte

type gsoBatchPoolState struct {
	iovs [maxSendmmsgBatch][maxGSOVecPerMsg]unix.Iovec
	rsas [maxSendmmsgBatch]unix.RawSockaddrLinklayer
	msgs [maxSendmmsgBatch]linuxMMsgHdr
}

var gsoBatchPool = sync.Pool{
	New: func() any { return new(gsoBatchPoolState) },
}

// linuxGSOTX maintains a dedicated TX-only AF_PACKET SOCK_RAW socket configured
// with PACKET_VNET_HDR so equal-sized Fake-TCP segments can be submitted via
// scatter-gather SYS_SENDMMSG for kernel/NIC TSO segmentation with zero memcpy.
type linuxGSOTX struct {
	fd       int
	ifindex  int
	ready    atomic.Bool
	disabled atomic.Bool
	closeMu  sync.RWMutex
	closed   atomic.Bool
}

func openLinuxGSOTX(ifindex int) *linuxGSOTX {
	if os.Getenv("KCP_ENABLE_GSO") != "1" || ifindex <= 0 {
		return nil
	}
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, 0)
	if err != nil {
		return nil
	}
	// Attach a 1-instruction drop-all cBPF BEFORE bind so this TX-only socket
	// never captures RX packets or consumes RX socket memory.
	dropProg := [1]unix.SockFilter{{Code: 0x06, K: 0}} // BPF_RET | BPF_K, 0
	fprog := unix.SockFprog{Len: 1, Filter: &dropProg[0]}
	if err := unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &fprog); err != nil {
		_ = unix.Close(fd)
		return nil
	}
	if err := unix.SetsockoptInt(fd, unix.SOL_PACKET, packetVNetHdrOpt, 1); err != nil {
		_ = unix.Close(fd)
		return nil
	}
	configurePacketTXSocket(fd)
	sll := unix.SockaddrLinklayer{
		Protocol: 0,
		Ifindex:  ifindex,
	}
	if err := unix.Bind(fd, &sll); err != nil {
		_ = unix.Close(fd)
		return nil
	}
	g := &linuxGSOTX{
		fd:      fd,
		ifindex: ifindex,
	}
	g.ready.Store(true)
	return g
}

func (g *linuxGSOTX) GSOEnabled() bool {
	return g != nil && g.ready.Load() && !g.disabled.Load() && !g.closed.Load()
}

func (g *linuxGSOTX) WriteGSOBatch(items []GSOBatchItem) (int, error) {
	if !g.GSOEnabled() {
		return 0, ErrGSOUnsupported
	}
	if len(items) == 0 {
		return 0, nil
	}
	g.closeMu.RLock()
	if g.closed.Load() {
		g.closeMu.RUnlock()
		return 0, ErrLinkClosed
	}

	st := gsoBatchPool.Get().(*gsoBatchPoolState)
	defer gsoBatchPool.Put(st)

	rsaLen := uint32(unsafe.Sizeof(unix.RawSockaddrLinklayer{}))
	fillRSA := func(idx int, hdr []byte) {
		var proto uint16
		if len(hdr) >= 14 {
			proto = *(*uint16)(unsafe.Pointer(&hdr[12]))
		}
		st.rsas[idx] = unix.RawSockaddrLinklayer{
			Family:   unix.AF_PACKET,
			Protocol: proto,
			Ifindex:  int32(g.ifindex),
			Halen:    6,
		}
		if len(hdr) >= 6 {
			copy(st.rsas[idx].Addr[:6], hdr[0:6])
		}
	}

	totalSent := 0
	for offset := 0; offset < len(items); {
		if g.closed.Load() {
			g.closeMu.RUnlock()
			return totalSent, ErrLinkClosed
		}
		batchEnd := offset + maxSendmmsgBatch
		if batchEnd > len(items) {
			batchEnd = len(items)
		}

		n := 0
		for i := offset; i < batchEnd; i++ {
			it := &items[i]
			if it.IsGSO {
				if len(it.Hdr) == 0 || len(it.Segs) == 0 || len(it.Segs) > maxGSOSegsPerMsg {
					continue
				}
				fillRSA(n, it.Hdr)
				st.iovs[n][0].Base = &it.VNetHdr[0]
				st.iovs[n][0].SetLen(len(it.VNetHdr))
				st.iovs[n][1].Base = &it.Hdr[0]
				st.iovs[n][1].SetLen(len(it.Hdr))
				vi := 2
				for _, seg := range it.Segs {
					if len(seg) == 0 {
						continue
					}
					st.iovs[n][vi].Base = &seg[0]
					st.iovs[n][vi].SetLen(len(seg))
					vi++
				}
				st.msgs[n] = linuxMMsgHdr{
					Hdr: unix.Msghdr{
						Name:    (*byte)(unsafe.Pointer(&st.rsas[n])),
						Namelen: rsaLen,
						Iov:     &st.iovs[n][0],
					},
				}
				st.msgs[n].Hdr.SetIovlen(vi)
				n++
			} else {
				if len(it.Hdr) == 0 {
					continue
				}
				fillRSA(n, it.Hdr)
				st.iovs[n][0].Base = &zeroVNetHdr[0]
				st.iovs[n][0].SetLen(len(zeroVNetHdr))
				st.iovs[n][1].Base = &it.Hdr[0]
				st.iovs[n][1].SetLen(len(it.Hdr))
				st.msgs[n] = linuxMMsgHdr{
					Hdr: unix.Msghdr{
						Name:    (*byte)(unsafe.Pointer(&st.rsas[n])),
						Namelen: rsaLen,
						Iov:     &st.iovs[n][0],
					},
				}
				st.msgs[n].Hdr.SetIovlen(2)
				n++
			}
		}
		if n == 0 {
			totalSent += batchEnd - offset
			offset = batchEnd
			continue
		}

		sentInChunk := 0
		for attempt := 0; attempt < 4 && sentInChunk < n; {
			r1, _, errno := syscall.Syscall6(
				unix.SYS_SENDMMSG,
				uintptr(g.fd),
				uintptr(unsafe.Pointer(&st.msgs[sentInChunk])),
				uintptr(n-sentInChunk),
				uintptr(unix.MSG_DONTWAIT),
				0,
				0,
			)
			runtime.KeepAlive(items)
			runtime.KeepAlive(st)
			if errno == 0 {
				sentInChunk += int(r1)
				if sentInChunk < n {
					runtime.Gosched()
					attempt++
				}
				continue
			}
			if errno == syscall.EINTR {
				continue
			}
			if errno == syscall.EAGAIN || errno == syscall.EWOULDBLOCK || errno == syscall.ENOBUFS {
				if attempt == 0 {
					runtime.Gosched()
				} else {
					time.Sleep(time.Duration(attempt) * 200 * time.Microsecond)
				}
				attempt++
				continue
			}
			if errno == syscall.EINVAL || errno == syscall.EMSGSIZE || errno == syscall.EIO || errno == syscall.ENOTSUP || errno == syscall.EOPNOTSUPP {
				g.disabled.Store(true)
				g.closeMu.RUnlock()
				return totalSent + sentInChunk, ErrGSOUnsupported
			}
			g.closeMu.RUnlock()
			if g.closed.Load() {
				return totalSent + sentInChunk, ErrLinkClosed
			}
			return totalSent + sentInChunk, errno
		}
		totalSent += batchEnd - offset
		offset = batchEnd
	}
	g.closeMu.RUnlock()
	return totalSent, nil
}

func (g *linuxGSOTX) Close() error {
	if g == nil {
		return nil
	}
	g.closeMu.Lock()
	defer g.closeMu.Unlock()
	if g.closed.Swap(true) {
		return nil
	}
	g.ready.Store(false)
	return unix.Close(g.fd)
}
