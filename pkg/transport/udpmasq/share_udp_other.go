//go:build !linux

package udpmasq

import (
	"errors"
	"net"
	"net/netip"
)

var errSharedSenderUnavailable = errors.New("udpmasq: shared raw UDP responder requires Linux")

type rawUDPResponder struct{}

func newRawUDPResponder(_ uint32) (*rawUDPResponder, error) {
	return nil, errSharedSenderUnavailable
}

func (r *rawUDPResponder) sendFromPort(_ netip.Addr, _ uint16, _ *net.UDPAddr, _ []byte) error {
	return errSharedSenderUnavailable
}

func (r *rawUDPResponder) sendBatchFromPort(_ netip.Addr, _ uint16, _ *net.UDPAddr, _ [][]byte) (int, error) {
	return 0, errSharedSenderUnavailable
}

func (r *rawUDPResponder) close() error { return nil }
