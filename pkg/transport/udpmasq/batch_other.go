//go:build !linux

package udpmasq

import "net"

type udpBatchSocket struct {
	conn *net.UDPConn
}

func newUDPBatchSocket(conn *net.UDPConn, _ bool) *udpBatchSocket {
	return &udpBatchSocket{conn: conn}
}

func (b *udpBatchSocket) groActive() bool { return false }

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
