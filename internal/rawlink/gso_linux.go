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
	fd              int
	ifindex         int
	ready           atomic.Bool
	disabled        atomic.Bool
	disabledUntilNs atomic.Int64
	closeMu         sync.RWMutex
	closed          atomic.Bool
}

func openLinuxGSOTX(ifindex int) *linuxGSOTX {
	mode := os.Getenv("KCP_ENABLE_GSO")
	if (mode != "1" && mode != "auto") || ifindex <= 0 {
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
	if g == nil || !g.ready.Load() || g.disabled.Load() || g.closed.Load() {
		return false
	}
	if until := g.disabledUntilNs.Load(); until > 0 {
		if time.Now().UnixNano() < until {
			return false
		}
		g.disabledUntilNs.CompareAndSwap(until, 0)
	}
	return true
}

func (g *linuxGSOTX) prepareGSOBatchChunk(st *gsoBatchPoolState, items []GSOBatchItem) int {
	rsaLen := uint32(unsafe.Sizeof(unix.RawSockaddrLinklayer{}))
	n := 0
	for i := range items {
		it := &items[i]
		if len(it.Hdr) == 0 {
			continue
		}
		if it.IsGSO && (len(it.Segs) == 0 || len(it.Segs) > maxGSOSegsPerMsg) {
			continue
		}
		var proto uint16
		if len(it.Hdr) >= 14 {
			proto = *(*uint16)(unsafe.Pointer(&it.Hdr[12]))
		}
		st.rsas[n] = unix.RawSockaddrLinklayer{
			Family:   unix.AF_PACKET,
			Protocol: proto,
			Ifindex:  int32(g.ifindex),
			Halen:    6,
		}
		if len(it.Hdr) >= 6 {
			copy(st.rsas[n].Addr[:6], it.Hdr[0:6])
		}

		vi := 2
		if it.IsGSO {
			st.iovs[n][0].Base = &it.VNetHdr[0]
			st.iovs[n][0].SetLen(len(it.VNetHdr))
			st.iovs[n][1].Base = &it.Hdr[0]
			st.iovs[n][1].SetLen(len(it.Hdr))
			for _, seg := range it.Segs {
				if len(seg) == 0 {
					continue
				}
				st.iovs[n][vi].Base = &seg[0]
				st.iovs[n][vi].SetLen(len(seg))
				vi++
			}
		} else {
			st.iovs[n][0].Base = &zeroVNetHdr[0]
			st.iovs[n][0].SetLen(len(zeroVNetHdr))
			st.iovs[n][1].Base = &it.Hdr[0]
			st.iovs[n][1].SetLen(len(it.Hdr))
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
	}
	return n
}

func (g *linuxGSOTX) sendGSOBatchChunk(st *gsoBatchPoolState, items []GSOBatchItem, n int) (int, error) {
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
		if errno == syscall.EINVAL || errno == syscall.ENOTSUP || errno == syscall.EOPNOTSUPP {
			g.disabled.Store(true)
			return sentInChunk, ErrGSOUnsupported
		}
		if errno == syscall.EMSGSIZE || errno == syscall.EIO {
			// Transient NIC/driver reset or MTU dip: cool down 60s instead of disabling forever.
			g.disabledUntilNs.Store(time.Now().Add(60 * time.Second).UnixNano())
			return sentInChunk, ErrGSOUnsupported
		}
		if g.closed.Load() {
			return sentInChunk, ErrLinkClosed
		}
		return sentInChunk, errno
	}
	return sentInChunk, nil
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

	totalSent := 0
	for offset := 0; offset < len(items); {
		if g.closed.Load() {
			g.closeMu.RUnlock()
			return totalSent, ErrLinkClosed
		}
		batchEnd := min(offset+maxSendmmsgBatch, len(items))
		n := g.prepareGSOBatchChunk(st, items[offset:batchEnd])
		if n > 0 {
			sentInChunk, err := g.sendGSOBatchChunk(st, items[offset:batchEnd], n)
			if err != nil {
				g.closeMu.RUnlock()
				return totalSent + sentInChunk, err
			}
			totalSent += sentInChunk
		}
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
