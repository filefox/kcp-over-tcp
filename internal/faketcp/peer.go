package faketcp

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"kcp-over-tcp/internal/crypto"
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

// closeNoticePayload is an 8-byte AEAD-authenticated graceful-close sentinel sent
// inside the encrypted data stream before TCP FIN|ACK. Because it is shorter than
// KCP's 24-byte header (IKCP_OVERHEAD), older servers silently ignore it while
// updated servers immediately tear down the session instead of waiting for SessionTimeout.
var closeNoticePayload = []byte{0x00, 0x00, 0x00, 0x00, 'K', 'F', 'I', 'N'}

// Hooks provides optional lock-free metric callbacks for TX, RX, and auth/replay drops.
type Hooks struct {
	OnTx        func(bytes int)
	OnRx        func(bytes int)
	OnAuthDrop  func()
	OnClose     func(err error)
	OnPeerClose func(addr net.Addr)
	OnCipher    func(local, negotiated string)
}

type PeerKey struct {
	IP        netip.Addr
	Port      uint16
	LocalPort uint16
}

// PeerAddr implements net.Addr for Fake-TCP peers (IPv4 or IPv6).
type PeerAddr struct {
	IP        netip.Addr
	Port      uint16
	LocalPort uint16
	str       string
}

func NewPeerAddr(ip netip.Addr, port uint16) *PeerAddr {
	if ip.IsValid() {
		ip = ip.Unmap()
	} else {
		ip = netip.IPv4Unspecified()
	}
	return &PeerAddr{
		IP:   ip,
		Port: port,
		str:  netip.AddrPortFrom(ip, port).String(),
	}
}

// NewPeerAddrWithLocal creates a PeerAddr scoped to a specific server local port
// (used in multi-port server mode so identical client IP:port pairs targeting
// different server ports stay isolated in kcp-go and ServerConn maps).
func NewPeerAddrWithLocal(ip netip.Addr, port, localPort uint16) *PeerAddr {
	if localPort == 0 {
		return NewPeerAddr(ip, port)
	}
	if ip.IsValid() {
		ip = ip.Unmap()
	} else {
		ip = netip.IPv4Unspecified()
	}
	return &PeerAddr{
		IP:        ip,
		Port:      port,
		LocalPort: localPort,
		str:       netip.AddrPortFrom(ip, port).String() + "@" + strconv.Itoa(int(localPort)),
	}
}

func (a *PeerAddr) Network() string { return "faketcp" }
func (a *PeerAddr) String() string {
	if a.str != "" {
		return a.str
	}
	ip := a.IP
	if !ip.IsValid() {
		ip = netip.IPv4Unspecified()
	}
	base := netip.AddrPortFrom(ip.Unmap(), a.Port).String()
	if a.LocalPort != 0 {
		return base + "@" + strconv.Itoa(int(a.LocalPort))
	}
	return base
}

func (a *PeerAddr) Key() PeerKey {
	return PeerKey{IP: a.IP, Port: a.Port, LocalPort: a.LocalPort}
}

func maxPlaintextForTemplate(tpl *packet.HeaderTemplate, cipher *crypto.SessionCipher) int {
	if tpl != nil && tpl.IsIPv6() {
		if cipher.IsTLSMode() {
			if cipher.ProtocolVersion() >= 2 {
				return packet.MaxTLSPlaintextV6 - 1
			}
			return packet.MaxTLSPlaintextV6
		}
		return packet.MaxPlaintextLenV6
	}
	return cipher.MaxPlaintextLen()
}

func peerKeyShard(key PeerKey, nWorkers int) int {
	var ipMix uint32
	if key.IP.Is6() {
		b := key.IP.As16()
		ipMix = uint32(b[15]) ^ uint32(b[14])
	} else if key.IP.Is4() {
		b := key.IP.As4()
		ipMix = uint32(b[3])
	}
	return int((uint32(key.Port) ^ uint32(key.LocalPort) ^ ipMix) % uint32(nWorkers))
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

func detectLocalInterfaceMTU(ifaceName string) int {
	if ifaceName == "" {
		return 0
	}
	ifi, err := net.InterfaceByName(ifaceName)
	if err != nil || ifi.MTU < 576 || ifi.MTU > 65535 {
		return 0
	}
	return ifi.MTU
}

func localMTUtoMSS(mtu int, isV6 bool) uint16 {
	if mtu <= 0 {
		return 0
	}
	hdr := 40
	capMSS := packet.MaxTCPPayload
	if isV6 {
		hdr = 60
		capMSS = packet.MaxTCPPayloadV6
	}
	mss := mtu - hdr
	if mss < 536 {
		mss = 536
	}
	if mss > capMSS {
		mss = capMSS
	}
	return uint16(mss)
}

func effectiveSegMSSWithLocal(tpl *packet.HeaderTemplate, peerMSS, localMSS uint16) int {
	maxSeg := tpl.MaxTCPPayload()
	if peerMSS >= 536 && int(peerMSS) < maxSeg {
		maxSeg = int(peerMSS)
	}
	if localMSS >= 536 && int(localMSS) < maxSeg {
		maxSeg = int(localMSS)
	}
	return maxSeg
}

func effectiveSegMSS(tpl *packet.HeaderTemplate, peerMSS uint16) int {
	return effectiveSegMSSWithLocal(tpl, peerMSS, 0)
}

func randomEphemeralPort() uint16 {
	// IANA / Windows / macOS ephemeral range [49152, 65535]
	const minPort = 49152
	const span = 65535 - minPort + 1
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
