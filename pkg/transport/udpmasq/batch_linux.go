//go:build linux

package udpmasq

import (
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"
)

const (
	udpGROBatchSize       = 8
	udpClientGROBatchSize = 4
	udpStdBatchSize       = 64
	udpGROBufSize         = 65536
	udpStdBufSize         = 2048
	udpGSOMaxPkts         = 44
	udpGSOMaxBytes        = 60000
	udpGROOOBBufSize      = 64
	udpSockBufBytes       = 8 * 1024 * 1024
	udpClientSockBufBytes = 2 * 1024 * 1024
)

type udpBatchSlices struct {
	pkts   [][]byte
	pooled []*[2048]byte
}

var udpBatchSlicePool = sync.Pool{
	New: func() any {
		return &udpBatchSlices{
			pkts:   make([][]byte, 0, udpStdBatchSize),
			pooled: make([]*[2048]byte, 0, udpStdBatchSize*2),
		}
	},
}

func getUDPBatchSlices() *udpBatchSlices {
	s := udpBatchSlicePool.Get().(*udpBatchSlices)
	s.pkts = s.pkts[:0]
	s.pooled = s.pooled[:0]
	return s
}

func putUDPBatchSlices(s *udpBatchSlices) {
	for i, b := range s.pooled {
		putUDPFrame(b)
		s.pooled[i] = nil
	}
	clear(s.pkts)
	s.pkts = s.pkts[:0]
	s.pooled = s.pooled[:0]
	udpBatchSlicePool.Put(s)
}

type batchPacketConn interface {
	ReadBatch(ms []ipv4.Message, flags int) (int, error)
	WriteBatch(ms []ipv4.Message, flags int) (int, error)
}

type udpBatchSocket struct {
	conn        *net.UDPConn
	pc          batchPacketConn
	groEnabled  bool
	gsoDisabled atomic.Bool

	rxMsgs []ipv4.Message
	rxBufs [][]byte
	rxOOBs [][]byte

	writeMu      sync.Mutex
	txMsgs       []ipv4.Message
	ctrlPkts     [][]byte
	dataPkts     [][]byte
	gsoBuf       [udpGSOMaxBytes]byte
	gsoOOB       [32]byte
}

func newUDPBatchSocket(conn *net.UDPConn, isIPv4Only bool) *udpBatchSocket {
	return newUDPBatchSocketSized(conn, isIPv4Only, udpGROBatchSize)
}

func newUDPBatchSocketSized(conn *net.UDPConn, isIPv4Only bool, groBatch int) *udpBatchSocket {
	b := &udpBatchSocket{conn: conn}
	if isIPv4Only {
		b.pc = ipv4.NewPacketConn(conn)
	} else {
		b.pc = ipv6.NewPacketConn(conn)
	}
	// Best-effort enable UDP_GRO on the socket for coalesced Linux RX.
	if raw, err := conn.SyscallConn(); err == nil {
		var groErr error
		if ctrlErr := raw.Control(func(fd uintptr) {
			groErr = unix.SetsockoptInt(int(fd), unix.SOL_UDP, unix.UDP_GRO, 1)
		}); ctrlErr == nil && groErr == nil {
			b.groEnabled = true
		}
	}
	n := udpStdBatchSize
	bufSz := udpStdBufSize
	if b.groEnabled {
		if groBatch <= 0 {
			groBatch = udpGROBatchSize
		}
		n = groBatch
		bufSz = udpGROBufSize
	}
	b.rxMsgs = make([]ipv4.Message, n)
	b.rxBufs = make([][]byte, n)
	if b.groEnabled {
		b.rxOOBs = make([][]byte, n)
	}
	for i := 0; i < n; i++ {
		b.rxBufs[i] = make([]byte, bufSz)
		b.rxMsgs[i].Buffers = [][]byte{b.rxBufs[i]}
		if b.groEnabled {
			b.rxOOBs[i] = make([]byte, udpGROOOBBufSize)
			b.rxMsgs[i].OOB = b.rxOOBs[i]
		}
	}
	b.txMsgs = make([]ipv4.Message, 0, udpStdBatchSize)
	return b
}

func (b *udpBatchSocket) groActive() bool { return b.groEnabled }

// releaseRxBuffers drops references to per-socket GRO/batch receive buffers
// after the reader goroutine has exited so GC can immediately reclaim them.
func (b *udpBatchSocket) releaseRxBuffers() {
	b.rxMsgs = nil
	b.rxBufs = nil
	b.rxOOBs = nil
}

func parseUDPGROSegmentSize(oob []byte) int {
	hdrSize := unix.CmsgLen(0)
	if hdrSize <= 0 || len(oob) < hdrSize+2 {
		return 0
	}
	for off := 0; off+hdrSize <= len(oob); {
		hdr := (*unix.Cmsghdr)(unsafe.Pointer(&oob[off]))
		cmsgLen := int(hdr.Len)
		if cmsgLen < hdrSize || off+cmsgLen > len(oob) {
			break
		}
		if hdr.Level == unix.SOL_UDP && hdr.Type == unix.UDP_GRO && cmsgLen >= hdrSize+2 {
			return int(binary.NativeEndian.Uint16(oob[off+hdrSize : off+hdrSize+2]))
		}
		step := unix.CmsgSpace(cmsgLen - hdrSize)
		if step <= 0 {
			break
		}
		off += step
	}
	return 0
}

func (b *udpBatchSocket) readBatch(onPacket func(src *net.UDPAddr, pkt []byte)) error {
	for i := range b.rxMsgs {
		b.rxMsgs[i].N = 0
		b.rxMsgs[i].NN = 0
		b.rxMsgs[i].Addr = nil
	}
	n, err := b.pc.ReadBatch(b.rxMsgs, 0)
	for i := 0; i < n; i++ {
		m := &b.rxMsgs[i]
		if m.N <= 0 {
			continue
		}
		src, ok := m.Addr.(*net.UDPAddr)
		if !ok || src == nil {
			continue
		}
		buf := b.rxBufs[i][:m.N]
		if b.groEnabled && m.NN > 0 {
			if segSz := parseUDPGROSegmentSize(b.rxOOBs[i][:m.NN]); segSz > 0 && segSz < len(buf) {
				for off := 0; off < len(buf); off += segSz {
					end := off + segSz
					if end > len(buf) {
						end = len(buf)
					}
					onPacket(src, buf[off:end])
				}
				continue
			}
		}
		onPacket(src, buf)
	}
	return err
}

func (b *udpBatchSocket) writeSingle(addr *net.UDPAddr, pkt []byte) error {
	_, err := b.conn.WriteToUDP(pkt, addr)
	return err
}

func isGSOUnsupportedErr(err error) bool {
	return errors.Is(err, syscall.ENOPROTOOPT) ||
		errors.Is(err, syscall.EINVAL) ||
		errors.Is(err, syscall.EIO) ||
		errors.Is(err, syscall.EOPNOTSUPP) ||
		errors.Is(err, syscall.EMSGSIZE)
}

func (b *udpBatchSocket) encodeUDPSegmentOOB(segLen uint16) []byte {
	hdrLen := unix.CmsgLen(0)
	space := unix.CmsgSpace(2)
	oob := b.gsoOOB[:space]
	clear(oob)
	hdr := (*unix.Cmsghdr)(unsafe.Pointer(&oob[0]))
	hdr.Level = unix.SOL_UDP
	hdr.Type = unix.UDP_SEGMENT
	hdr.SetLen(unix.CmsgLen(2))
	binary.NativeEndian.PutUint16(oob[hdrLen:hdrLen+2], segLen)
	return oob
}

func (b *udpBatchSocket) writeSendmmsgLocked(addr *net.UDPAddr, pkts [][]byte) (int, error) {
	sent := 0
	for len(pkts) > 0 {
		chunk := len(pkts)
		if chunk > udpStdBatchSize {
			chunk = udpStdBatchSize
		}
		b.txMsgs = b.txMsgs[:chunk]
		for i := 0; i < chunk; i++ {
			b.txMsgs[i] = ipv4.Message{
				Buffers: [][]byte{pkts[i]},
				Addr:    addr,
			}
		}
		off := 0
		for off < chunk {
			n, err := b.pc.WriteBatch(b.txMsgs[off:], 0)
			if n > 0 {
				sent += n
				off += n
			}
			if err != nil {
				return sent, err
			}
			if n <= 0 {
				break
			}
		}
		pkts = pkts[chunk:]
	}
	return sent, nil
}

func (b *udpBatchSocket) writeBatchTo(addr *net.UDPAddr, pkts [][]byte) (int, error) {
	if len(pkts) == 0 {
		return 0, nil
	}
	if len(pkts) == 1 {
		if err := b.writeSingle(addr, pkts[0]); err != nil {
			return 0, err
		}
		return 1, nil
	}

	b.writeMu.Lock()
	defer b.writeMu.Unlock()

	// RFC 3449 ACK prioritization + unbroken UDP_SEGMENT GSO trains:
	// when a batch mixes tiny control/ACK frames (<=128B) with larger data
	// segments, emit tiny frames first in one sendmmsg call so KCP ACKs skip
	// behind-data queueing AND do not fragment contiguous GSO trains.
	sent := 0
	if len(pkts) >= 3 {
		hasCtrl, hasData := false, false
		for _, p := range pkts {
			if len(p) <= 128 {
				hasCtrl = true
			} else {
				hasData = true
			}
			if hasCtrl && hasData {
				break
			}
		}
		if hasCtrl && hasData {
			b.ctrlPkts = b.ctrlPkts[:0]
			b.dataPkts = b.dataPkts[:0]
			for _, p := range pkts {
				if len(p) <= 128 {
					b.ctrlPkts = append(b.ctrlPkts, p)
				} else {
					b.dataPkts = append(b.dataPkts, p)
				}
			}
			cn, cerr := b.writeSendmmsgLocked(addr, b.ctrlPkts)
			sent += cn
			if cerr != nil {
				return sent, cerr
			}
			pkts = b.dataPkts
		}
	}

	if b.gsoDisabled.Load() {
		n, err := b.writeSendmmsgLocked(addr, pkts)
		return sent + n, err
	}

	i := 0
	for i < len(pkts) {
		segLen := len(pkts[i])
		// Gather consecutive packets of identical length (last packet may be shorter)
		// to emit as a single UDP_SEGMENT GSO datagram.
		if segLen >= 64 && segLen <= 1472 && i+1 < len(pkts) && len(pkts[i+1]) <= segLen {
			runEnd := i + 1
			total := segLen
			for runEnd < len(pkts) && runEnd-i < udpGSOMaxPkts {
				l := len(pkts[runEnd])
				if l == 0 || l > segLen || total+l > udpGSOMaxBytes {
					break
				}
				total += l
				runEnd++
				if l < segLen {
					break // shorter packet must terminate the GSO train
				}
			}
			if runEnd-i >= 2 {
				off := 0
				for j := i; j < runEnd; j++ {
					off += copy(b.gsoBuf[off:], pkts[j])
				}
				oob := b.encodeUDPSegmentOOB(uint16(segLen))
				_, _, err := b.conn.WriteMsgUDP(b.gsoBuf[:off], oob, addr)
				if err == nil {
					sent += runEnd - i
					i = runEnd
					continue
				}
				if isGSOUnsupportedErr(err) {
					b.gsoDisabled.Store(true)
					n, ferr := b.writeSendmmsgLocked(addr, pkts[i:])
					return sent + n, ferr
				}
				return sent, err
			}
		}
		// Flush contiguous non-GSO run via sendmmsg.
		runEnd := i + 1
		for runEnd < len(pkts) {
			if runEnd+1 < len(pkts) && len(pkts[runEnd]) >= 64 && len(pkts[runEnd]) <= 1472 && len(pkts[runEnd+1]) <= len(pkts[runEnd]) {
				break
			}
			runEnd++
		}
		n, err := b.writeSendmmsgLocked(addr, pkts[i:runEnd])
		sent += n
		if err != nil {
			return sent, err
		}
		i = runEnd
	}
	return sent, nil
}
