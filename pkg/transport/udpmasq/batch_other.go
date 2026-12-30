//go:build !linux

package udpmasq

import (
	"net"
	"sync"
)

const (
	udpGROBatchSize       = 8
	udpClientGROBatchSize = 4
	udpStdBatchSize       = 64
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

type udpBatchSocket struct {
	conn *net.UDPConn
}

func newUDPBatchSocket(conn *net.UDPConn, _ bool) *udpBatchSocket {
	return &udpBatchSocket{conn: conn}
}

func newUDPBatchSocketSized(conn *net.UDPConn, _ bool, _ int) *udpBatchSocket {
	return &udpBatchSocket{conn: conn}
}

func (b *udpBatchSocket) groActive() bool { return false }

func (b *udpBatchSocket) releaseRxBuffers() {}

func (b *udpBatchSocket) readBatch(onPacket func(src *net.UDPAddr, pkt []byte)) error {
	var buf [2048]byte
	n, src, err := b.conn.ReadFromUDP(buf[:])
	if err != nil {
		return err
	}
	if n > 0 {
		onPacket(src, buf[:n])
	}
	return nil
}

func (b *udpBatchSocket) writeBatchTo(addr *net.UDPAddr, pkts [][]byte) (int, error) {
	for i, pkt := range pkts {
		if _, err := b.conn.WriteToUDP(pkt, addr); err != nil {
			return i, err
		}
	}
	return len(pkts), nil
}

func (b *udpBatchSocket) writeSingle(addr *net.UDPAddr, pkt []byte) error {
	_, err := b.conn.WriteToUDP(pkt, addr)
	return err
}
