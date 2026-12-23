//go:build linux

package nfqueue

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"

	"golang.org/x/sys/unix"
)

const (
	NFDrop   uint32 = 0
	NFAccept uint32 = 1
	NFRepeat uint32 = 4

	netlinkNetfilter = 12
	nfnlSubsysQueue  = 3
	nfnetlinkV0      = 0

	nfqnlMsgPacket  = 0
	nfqnlMsgVerdict = 1
	nfqnlMsgConfig  = 2

	nfqaPacketHdr  = 1
	nfqaVerdictHdr = 2
	nfqaMark       = 3
	nfqaPayload    = 10

	nfqaCfgCmd         = 1
	nfqaCfgParams      = 2
	nfqaCfgQueueMaxLen = 3
	nfqaCfgMask        = 4
	nfqaCfgFlags       = 5

	nfqnlCfgCmdBind     = 1
	nfqnlCfgCmdUnbind   = 2
	nfqnlCfgCmdPfBind   = 3
	nfqnlCfgCmdPfUnbind = 4

	nfqnlCopyPacket = 2

	nfqaCfgFFailOpen = 1 << 0
	nfqaCfgFGSO      = 1 << 2

	nlmsgHdrLen = 16
	nfgenmsgLen = 4
	nlaHdrLen   = 4

	defaultCopyRange   = 8192
	defaultQueueMaxLen = 1024
)

// Packet represents a single IP packet received from a Linux NFQUEUE socket.
type Packet struct {
	ID      uint32
	HWProto uint16
	Hook    uint8
	Mark    uint32
	Payload []byte // zero-copy subslice of caller's receive buffer until next Read
}

// Queue is a zero-CGO pure-Go Linux NFNETLINK_QUEUE handle.
type Queue struct {
	fd       int
	queueNum uint16
	seq      atomic.Uint32
	writeMu  sync.Mutex
	closed   atomic.Bool
}

func nlaAlign(n int) int {
	return (n + 3) &^ 3
}

func appendNLA(dst []byte, attrType uint16, val []byte) []byte {
	total := nlaHdrLen + len(val)
	padded := nlaAlign(total)
	off := len(dst)
	dst = append(dst, make([]byte, padded)...)
	binary.NativeEndian.PutUint16(dst[off:off+2], uint16(total))
	binary.NativeEndian.PutUint16(dst[off+2:off+4], attrType)
	copy(dst[off+nlaHdrLen:], val)
	return dst
}

func buildNFMsg(msgType uint8, flags uint16, seq uint32, family uint8, queueNum uint16, attrs []byte) []byte {
	total := nlmsgHdrLen + nfgenmsgLen + len(attrs)
	buf := make([]byte, total)
	binary.NativeEndian.PutUint32(buf[0:4], uint32(total))
	binary.NativeEndian.PutUint16(buf[4:6], uint16(nfnlSubsysQueue)<<8|uint16(msgType))
	binary.NativeEndian.PutUint16(buf[6:8], flags)
	binary.NativeEndian.PutUint32(buf[8:12], seq)
	// nfgenmsg: family(1B), version(1B), res_id(2B BE)
	buf[nlmsgHdrLen] = family
	buf[nlmsgHdrLen+1] = nfnetlinkV0
	binary.BigEndian.PutUint16(buf[nlmsgHdrLen+2:nlmsgHdrLen+4], queueNum)
	copy(buf[nlmsgHdrLen+nfgenmsgLen:], attrs)
	return buf
}

// encodeVerdict builds a complete Netlink NFQNL_MSG_VERDICT message.
func encodeVerdict(seq uint32, queueNum uint16, packetID uint32, verdict uint32, mark uint32) []byte {
	var vh [8]byte
	binary.BigEndian.PutUint32(vh[0:4], verdict)
	binary.BigEndian.PutUint32(vh[4:8], packetID)
	attrs := make([]byte, 0, 24)
	attrs = appendNLA(attrs, nfqaVerdictHdr, vh[:])
	if mark != 0 {
		var mb [4]byte
		binary.BigEndian.PutUint32(mb[:], mark)
		attrs = appendNLA(attrs, nfqaMark, mb[:])
	}
	return buildNFMsg(nfqnlMsgVerdict, unix.NLM_F_REQUEST, seq, unix.AF_UNSPEC, queueNum, attrs)
}

// parsePacketMessage parses a single Netlink NFQNL_MSG_PACKET frame from raw.
func parsePacketMessage(raw []byte) (Packet, bool) {
	if len(raw) < nlmsgHdrLen+nfgenmsgLen {
		return Packet{}, false
	}
	msgLen := int(binary.NativeEndian.Uint32(raw[0:4]))
	msgType := binary.NativeEndian.Uint16(raw[4:6])
	if msgLen < nlmsgHdrLen+nfgenmsgLen || msgLen > len(raw) {
		return Packet{}, false
	}
	if msgType != (uint16(nfnlSubsysQueue)<<8 | nfqnlMsgPacket) {
		return Packet{}, false
	}
	var pkt Packet
	hasHdr := false
	pos := nlmsgHdrLen + nfgenmsgLen
	for pos+nlaHdrLen <= msgLen {
		aLen := int(binary.NativeEndian.Uint16(raw[pos : pos+2]))
		aType := binary.NativeEndian.Uint16(raw[pos+2:pos+4]) & 0x3FFF
		if aLen < nlaHdrLen || pos+aLen > msgLen {
			break
		}
		val := raw[pos+nlaHdrLen : pos+aLen]
		switch aType {
		case nfqaPacketHdr:
			if len(val) >= 7 {
				pkt.ID = binary.BigEndian.Uint32(val[0:4])
				pkt.HWProto = binary.BigEndian.Uint16(val[4:6])
				pkt.Hook = val[6]
				hasHdr = true
			}
		case nfqaMark:
			if len(val) >= 4 {
				pkt.Mark = binary.BigEndian.Uint32(val[0:4])
			}
		case nfqaPayload:
			pkt.Payload = val
		}
		step := nlaAlign(aLen)
		if step <= 0 {
			break
		}
		pos += step
	}
	if !hasHdr {
		return Packet{}, false
	}
	return pkt, true
}

func (q *Queue) sendRaw(msg []byte) error {
	sa := &unix.SockaddrNetlink{Family: unix.AF_NETLINK}
	q.writeMu.Lock()
	defer q.writeMu.Unlock()
	if q.closed.Load() {
		return io.EOF
	}
	return unix.Sendto(q.fd, msg, 0, sa)
}

func (q *Queue) sendCfgCmd(cmd uint8, pf uint16, queueNum uint16) error {
	var body [4]byte
	body[0] = cmd
	binary.BigEndian.PutUint16(body[2:4], pf)
	attrs := appendNLA(nil, nfqaCfgCmd, body[:])
	msg := buildNFMsg(nfqnlMsgConfig, unix.NLM_F_REQUEST, q.seq.Add(1), unix.AF_UNSPEC, queueNum, attrs)
	return q.sendRaw(msg)
}

// Open opens and binds a Linux NFQUEUE socket on queueNum in fail-open packet-copy mode.
func Open(queueNum uint16) (*Queue, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW, netlinkNetfilter)
	if err != nil {
		return nil, fmt.Errorf("nfqueue socket: %w", err)
	}
	sa := &unix.SockaddrNetlink{Family: unix.AF_NETLINK}
	if err := unix.Bind(fd, sa); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("nfqueue bind: %w", err)
	}
	for _, sz := range []int{4 * 1024 * 1024, 1 * 1024 * 1024} {
		if unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, sz) == nil {
			break
		}
	}
	_ = unix.SetsockoptInt(fd, unix.SOL_NETLINK, unix.NETLINK_NO_ENOBUFS, 1)
	tv := unix.Timeval{Sec: 0, Usec: 200_000}
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)

	q := &Queue{fd: fd, queueNum: queueNum}
	// Best-effort PF_UNBIND/PF_BIND for older kernels (no-op on Linux >= 3.8).
	_ = q.sendCfgCmd(nfqnlCfgCmdPfUnbind, unix.AF_INET, 0)
	_ = q.sendCfgCmd(nfqnlCfgCmdPfUnbind, unix.AF_INET6, 0)
	_ = q.sendCfgCmd(nfqnlCfgCmdPfBind, unix.AF_INET, 0)
	_ = q.sendCfgCmd(nfqnlCfgCmdPfBind, unix.AF_INET6, 0)

	if err := q.sendCfgCmd(nfqnlCfgCmdBind, 0, queueNum); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("nfqueue bind queue %d: %w", queueNum, err)
	}

	var params [5]byte
	binary.BigEndian.PutUint32(params[0:4], defaultCopyRange)
	params[4] = nfqnlCopyPacket
	var qlen [4]byte
	binary.BigEndian.PutUint32(qlen[:], defaultQueueMaxLen)
	var mask [4]byte
	var flags [4]byte
	// Fail open if the queue ever overflows so shared services (e.g. Caddy) never stall.
	fVal := uint32(nfqaCfgFFailOpen | nfqaCfgFGSO)
	binary.BigEndian.PutUint32(mask[:], fVal)
	binary.BigEndian.PutUint32(flags[:], fVal)

	attrs := make([]byte, 0, 48)
	attrs = appendNLA(attrs, nfqaCfgParams, params[:])
	attrs = appendNLA(attrs, nfqaCfgQueueMaxLen, qlen[:])
	attrs = appendNLA(attrs, nfqaCfgMask, mask[:])
	attrs = appendNLA(attrs, nfqaCfgFlags, flags[:])
	cfgMsg := buildNFMsg(nfqnlMsgConfig, unix.NLM_F_REQUEST, q.seq.Add(1), unix.AF_UNSPEC, queueNum, attrs)
	if err := q.sendRaw(cfgMsg); err != nil {
		// Older kernels may reject NFQA_CFG_F_GSO; retry with FAIL_OPEN only.
		fVal = uint32(nfqaCfgFFailOpen)
		binary.BigEndian.PutUint32(mask[:], fVal)
		binary.BigEndian.PutUint32(flags[:], fVal)
		attrs = attrs[:0]
		attrs = appendNLA(attrs, nfqaCfgParams, params[:])
		attrs = appendNLA(attrs, nfqaCfgQueueMaxLen, qlen[:])
		attrs = appendNLA(attrs, nfqaCfgMask, mask[:])
		attrs = appendNLA(attrs, nfqaCfgFlags, flags[:])
		cfgMsg = buildNFMsg(nfqnlMsgConfig, unix.NLM_F_REQUEST, q.seq.Add(1), unix.AF_UNSPEC, queueNum, attrs)
		if err2 := q.sendRaw(cfgMsg); err2 != nil {
			_ = unix.Close(fd)
			return nil, fmt.Errorf("nfqueue config queue %d: %w", queueNum, err)
		}
	}
	return q, nil
}

// ReadPacket reads the next queued packet into buf and returns its parsed view.
// On timeout (EAGAIN/EWOULDBLOCK) it returns Packet{}, false, nil so callers can loop cleanly.
func (q *Queue) ReadPacket(buf []byte) (Packet, bool, error) {
	for {
		if q.closed.Load() {
			return Packet{}, false, io.EOF
		}
		n, _, err := unix.Recvfrom(q.fd, buf, 0)
		if err != nil {
			if q.closed.Load() {
				return Packet{}, false, io.EOF
			}
			if errors.Is(err, unix.EINTR) {
				continue
			}
			if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EWOULDBLOCK) {
				return Packet{}, false, nil
			}
			if errors.Is(err, unix.ENOBUFS) {
				continue
			}
			return Packet{}, false, err
		}
		pkt, ok := parsePacketMessage(buf[:n])
		if !ok {
			continue
		}
		return pkt, true, nil
	}
}

// Verdict issues a netfilter verdict (NFDrop/NFAccept/NFRepeat) and optional skb mark.
func (q *Queue) Verdict(packetID uint32, verdict uint32, mark uint32) error {
	msg := encodeVerdict(q.seq.Add(1), q.queueNum, packetID, verdict, mark)
	return q.sendRaw(msg)
}

// Close unbinds the queue and closes the netlink socket.
func (q *Queue) Close() error {
	if q.closed.Swap(true) {
		return nil
	}
	q.writeMu.Lock()
	var body [4]byte
	body[0] = nfqnlCfgCmdUnbind
	attrs := appendNLA(nil, nfqaCfgCmd, body[:])
	msg := buildNFMsg(nfqnlMsgConfig, unix.NLM_F_REQUEST, q.seq.Add(1), unix.AF_UNSPEC, q.queueNum, attrs)
	_ = unix.Sendto(q.fd, msg, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK})
	err := unix.Close(q.fd)
	q.writeMu.Unlock()
	return err
}
