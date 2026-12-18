package faketcp

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"kcp-over-tcp/internal/packet"
)

var (
	ErrPeerReset      = errors.New("faketcp peer reset")
	ErrConnClosed     = errors.New("faketcp connection closed")
	ErrHandshakeFail  = errors.New("faketcp handshake failed")
	ErrUnknownPeer    = errors.New("faketcp unknown peer")
	ErrDeadlineExceed = &timeoutError{}
)

type timeoutError struct{}

func (e *timeoutError) Error() string   { return "i/o timeout" }
func (e *timeoutError) Timeout() bool   { return true }
func (e *timeoutError) Temporary() bool { return true }

// Hooks provides optional lock-free metric callbacks for TX, RX, and auth/replay drops.
type Hooks struct {
	OnTx       func(bytes int)
	OnRx       func(bytes int)
	OnAuthDrop func()
	OnClose    func(err error)
}

type PeerKey struct {
	IP   [4]byte
	Port uint16
}

// PeerAddr implements net.Addr for Fake-TCP peers.
type PeerAddr struct {
	IP   [4]byte
	Port uint16
	str  string
}

func NewPeerAddr(ip [4]byte, port uint16) *PeerAddr {
	return &PeerAddr{
		IP:   ip,
		Port: port,
		str:  fmt.Sprintf("%d.%d.%d.%d:%d", ip[0], ip[1], ip[2], ip[3], port),
	}
}

func (a *PeerAddr) Network() string { return "faketcp" }
func (a *PeerAddr) String() string {
	if a.str != "" {
		return a.str
	}
	return fmt.Sprintf("%d.%d.%d.%d:%d", a.IP[0], a.IP[1], a.IP[2], a.IP[3], a.Port)
}

func (a *PeerAddr) Key() PeerKey {
	return PeerKey{IP: a.IP, Port: a.Port}
}

// SeqAfter reports whether sequence number a is strictly after b in RFC 1982 32-bit serial arithmetic.
func SeqAfter(a, b uint32) bool {
	return int32(a-b) > 0
}

// SeqInWindow reports whether seq lies in [rcvNxt, rcvNxt + win] modulo 2^32.
func SeqInWindow(seq, rcvNxt, win uint32) bool {
	return uint32(seq-rcvNxt) <= win
}

func cryptoRandUint32() uint32 {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return binary.BigEndian.Uint32(b[:])
}

func randomEphemeralPort() uint16 {
	// Ephemeral range [32768, 60999]
	const minPort = 32768
	const span = 60999 - minPort + 1
	return uint16(minPort + int(cryptoRandUint32()%span))
}

type rxItem struct {
	buf  *[packet.MaxFrameSize]byte
	off  int
	n    int
	addr net.Addr
}

func advanceSeqAtomic(dst *atomic.Uint32, endSeq uint32) {
	for {
		cur := dst.Load()
		if !SeqAfter(endSeq, cur) {
			return
		}
		if dst.CompareAndSwap(cur, endSeq) {
			return
		}
	}
}

type deadlineSignal struct {
	mu      sync.Mutex
	dl      time.Time
	timer   *time.Timer
	expired chan struct{}
}

func newDeadlineSignal() *deadlineSignal {
	return &deadlineSignal{
		expired: make(chan struct{}),
	}
}

func (d *deadlineSignal) Set(t time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.timer != nil {
		d.timer.Stop()
		d.timer = nil
	}
	d.dl = t
	select {
	case <-d.expired:
		d.expired = make(chan struct{})
	default:
	}
	if t.IsZero() {
		return
	}
	dur := time.Until(t)
	if dur <= 0 {
		close(d.expired)
		return
	}
	ch := d.expired
	d.timer = time.AfterFunc(dur, func() {
		d.mu.Lock()
		defer d.mu.Unlock()
		if d.expired == ch {
			select {
			case <-ch:
			default:
				close(ch)
			}
		}
	})
}

func (d *deadlineSignal) Chan() <-chan struct{} {
	d.mu.Lock()
	ch := d.expired
	d.mu.Unlock()
	return ch
}

func (d *deadlineSignal) IsExpired() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return !d.dl.IsZero() && !time.Now().Before(d.dl)
}
