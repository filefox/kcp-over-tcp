//go:build !linux

package nfqueue

import (
	"errors"
	"io"
)

const (
	NFDrop   uint32 = 0
	NFAccept uint32 = 1
	NFRepeat uint32 = 4
)

var ErrUnsupported = errors.New("nfqueue is only supported on Linux")

type Packet struct {
	ID      uint32
	HWProto uint16
	Hook    uint8
	Mark    uint32
	Payload []byte
}

type Queue struct{}

func Open(_ uint16) (*Queue, error) {
	return nil, ErrUnsupported
}

func (q *Queue) ReadPacket(_ []byte) (Packet, bool, error) {
	return Packet{}, false, io.EOF
}

func (q *Queue) Verdict(_, _, _ uint32) error {
	return ErrUnsupported
}

func (q *Queue) Close() error {
	return nil
}
