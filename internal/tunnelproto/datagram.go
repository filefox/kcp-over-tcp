package tunnelproto

import (
	"errors"
	"net/netip"
)

// ErrDatagramUnsupported indicates the active transport or remote server does not
// support native zero-HoL datagram frames; callers fall back to CmdUDP streams.
var ErrDatagramUnsupported = errors.New("native datagram channel unsupported")

// DatagramSession represents a zero-head-of-line-blocking UDP association carried
// over FrameKindDatagram (with optional micro-window forward XOR FEC).
type DatagramSession interface {
	Send(ap netip.AddrPort, domain string, payload []byte) error
	Receive(buf []byte) (ap netip.AddrPort, domain string, payload []byte, err error)
	Close() error
}
