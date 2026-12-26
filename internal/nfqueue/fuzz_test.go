//go:build linux

package nfqueue

import (
	"encoding/binary"
	"testing"

	"golang.org/x/sys/unix"
)

func FuzzParseNFQueuePacketMessage(f *testing.F) {
	var ph [7]byte
	binary.BigEndian.PutUint32(ph[0:4], 42)
	binary.BigEndian.PutUint16(ph[4:6], 0x0800)
	ph[6] = 1
	var mk [4]byte
	binary.BigEndian.PutUint32(mk[:], 0x4430)
	var attrs []byte
	attrs = appendNLA(attrs, nfqaPacketHdr, ph[:])
	attrs = appendNLA(attrs, nfqaMark, mk[:])
	attrs = appendNLA(attrs, nfqaPayload, []byte("ip-packet-bytes"))
	f.Add(buildNFMsg(nfqnlMsgPacket, 0, 1, unix.AF_INET, 4430, attrs))

	// Malformed attribute lengths (0, 2, oversized)
	bad := append([]byte(nil), buildNFMsg(nfqnlMsgPacket, 0, 1, unix.AF_INET, 4430, attrs)...)
	if len(bad) > nlmsgHdrLen+nfgenmsgLen+2 {
		bad[nlmsgHdrLen+nfgenmsgLen] = 0
		bad[nlmsgHdrLen+nfgenmsgLen+1] = 0
	}
	f.Add(bad)
	f.Add([]byte{})
	f.Add(make([]byte, nlmsgHdrLen+nfgenmsgLen))

	f.Fuzz(func(t *testing.T, raw []byte) {
		pkt, ok := parsePacketMessage(raw)
		if !ok {
			return
		}
		if len(pkt.Payload) > len(raw) {
			t.Fatalf("payload len %d > raw len %d", len(pkt.Payload), len(raw))
		}
	})
}
