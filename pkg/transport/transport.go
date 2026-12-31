// Package transport defines the unified multi-transport abstractions shared
// across Fake-TCP (L2/L3/WinDivert), zero-privilege UDP/HTTP3-Masquerade, and
// TCP/XHTTP split-stream fallback backends.
package transport

import (
	"context"
	"errors"
	"net"
	"strings"
)

// Canonical frame kinds carried inside authenticated transport records.
const (
	FrameKindStream      byte = 0x01
	FrameKindKeepalive   byte = 0x02
	FrameKindCloseNotify byte = 0x03
	FrameKindDatagram    byte = 0x04
	FrameKindDatagramFEC byte = 0x05
)

var (
	// ErrUnsupported indicates an optional transport capability is unavailable on this backend.
	ErrUnsupported = errors.New("transport capability unsupported")
	// ErrPrivilegeUnavailable indicates the current process lacks raw socket or driver privileges.
	ErrPrivilegeUnavailable = errors.New("transport privilege unavailable")
)

// Capabilities describes the operational properties of a concrete transport backend
// so upper tunnel layers can enable or bypass KCP, FEC, datagrams, and port hopping.
type Capabilities struct {
	Name              string
	Reliable          bool
	SupportsPortHop   bool
	SupportsDatagram  bool
	RequiresPrivilege bool
	MaxPayloadMTU     int
}

// DatagramHandler receives decrypted FrameKindDatagram and FrameKindDatagramFEC
// payloads directly on the RX path, completely bypassing KCP ARQ and smux ordering.
// Implementations must copy payload if retaining it beyond the callback return.
type DatagramHandler func(addr net.Addr, frameKind byte, payload []byte)

// PacketSession represents an authenticated client-side datagram-oriented transport
// session suitable for driving kcp-go, StreamFEC, Brutal/BBR pacing, and native datagrams.
type PacketSession interface {
	net.PacketConn
	RemoteAddr() net.Addr
	Capabilities() Capabilities
	PeerKey() string
	Done() <-chan struct{}
	IsTLSMode() bool
	UsedPQ() bool
	NegotiatedCipher() string
	SafePayloadMTU(fecEnabled bool) int
	LastAuthRxUnixNano() int64
	ProbeKeepalive()
	WriteDatagram(frameKind byte, payload []byte) (int, error)
	SetDatagramHandler(fn DatagramHandler)
	SetWirePayloadCap(maxWire int)
	HopPort(ctx context.Context, nextPort uint16) error
}

// ServerPacketConn represents a multi-peer server-side datagram transport listener.
type ServerPacketConn interface {
	net.PacketConn
	Capabilities() Capabilities
	PeerIsTLSMode(addr net.Addr) bool
	PeerLastAuthRxNano(addr net.Addr) int64
	SafeKCPMTU(addr net.Addr, fecEnabled bool) int
	SetPeerCloseHandler(fn func(addr net.Addr))
	ClosePeer(addr net.Addr)
	WriteDatagram(addr net.Addr, frameKind byte, payload []byte) (int, error)
	SetDatagramHandler(fn DatagramHandler)
	SetPeerWirePayloadCap(addr net.Addr, maxWire int)
}

// StreamSession represents an authenticated reliable ordered byte stream transport
// (such as Tier-3 XHTTP). When Reliable is true, the tunnel layer runs smux directly
// without stacking KCP or FEC overhead.
type StreamSession interface {
	net.Conn
	Capabilities() Capabilities
	PeerKey() string
	Done() <-chan struct{}
	UsedPQ() bool
	NegotiatedCipher() string
	LastAuthRxUnixNano() int64
}

// GSOController is optionally implemented by packet transports that support
// toggling loss-aware super-frame GSO coalescing per peer (such as Fake-TCP,
// where a dropped super-frame affects loss isolation). UDP transports keep
// independent per-datagram wire semantics under UDP_SEGMENT and intentionally
// omit this interface.
type GSOController interface {
	SetPeerGSOAllowed(addr net.Addr, allowed bool)
}

// DialResult holds the winning session returned by a transport Dialer or Happy Eyeballs race.
// Exactly one of Packet or Stream is non-nil on success.
type DialResult struct {
	Packet PacketSession
	Stream StreamSession
	Caps   Capabilities
	Port   uint16
}

// Close closes whichever session is populated in r.
func (r *DialResult) Close() error {
	if r == nil {
		return nil
	}
	if r.Packet != nil {
		return r.Packet.Close()
	}
	if r.Stream != nil {
		return r.Stream.Close()
	}
	return nil
}

// TierForName returns the canonical 3-tier transport rank for name:
// 1 = Fake-TCP (L2/L3/WinDivert), 2 = UDP/H3-Masquerade, 3 = XHTTP, 0 = unknown.
func TierForName(name string) int {
	switch {
	case strings.HasPrefix(name, "faketcp"):
		return 1
	case strings.HasPrefix(name, "udp"):
		return 2
	case name == "xhttp":
		return 3
	default:
		return 0
	}
}

// Dialer abstracts a client-side transport capable of preflight checks and dialing
// either packet or reliable stream sessions.
type Dialer interface {
	Name() string
	Preflight() error
	Dial(ctx context.Context, port uint16) (*DialResult, error)
}

// MultiPortDialer is optionally implemented by multi-tier dialers (such as
// HappyEyeballsDialer) so higher tiers (e.g. Tier-1 Fake-TCP) exhaust all
// candidate ports before falling back to lower tiers (Tier-2 UDP -> Tier-3 XHTTP).
type MultiPortDialer interface {
	DialPorts(ctx context.Context, ports []uint16, onPortFail func(port uint16)) (*DialResult, error)
}

// TierDialer is optionally implemented by multi-tier dialers to dial a specific
// target port restricted to transports with tier <= maxTier without falling back
// to worse tiers or mutating sticky transport state (used by proactive port hopping).
type TierDialer interface {
	DialTier(ctx context.Context, port uint16, maxTier int) (*DialResult, error)
}
