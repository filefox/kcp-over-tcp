//go:build linux

package nfqueue

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestEncodeVerdictAndParsePacket(t *testing.T) {
	v := encodeVerdict(7, 4430, 12345, NFRepeat, 0x4b430200)
	if len(v) < nlmsgHdrLen+nfgenmsgLen+12+8 {
		t.Fatalf("verdict too short: %d", len(v))
	}
	if got := binary.NativeEndian.Uint16(v[4:6]); got != (uint16(nfnlSubsysQueue)<<8 | nfqnlMsgVerdict) {
		t.Fatalf("unexpected msgType: 0x%x", got)
	}
	if got := binary.BigEndian.Uint16(v[nlmsgHdrLen+2 : nlmsgHdrLen+4]); got != 4430 {
		t.Fatalf("queueNum = %d, want 4430", got)
	}
	pos := nlmsgHdrLen + nfgenmsgLen
	// NFQA_VERDICT_HDR
	if got := binary.NativeEndian.Uint16(v[pos+2 : pos+4]); got != nfqaVerdictHdr {
		t.Fatalf("first attr = %d, want %d", got, nfqaVerdictHdr)
	}
	if got := binary.BigEndian.Uint32(v[pos+4 : pos+8]); got != NFRepeat {
		t.Fatalf("verdict = %d, want %d", got, NFRepeat)
	}
	if got := binary.BigEndian.Uint32(v[pos+8 : pos+12]); got != 12345 {
		t.Fatalf("packetID = %d, want 12345", got)
	}
	pos += nlaAlign(int(binary.NativeEndian.Uint16(v[pos : pos+2])))
	// NFQA_MARK
	if got := binary.NativeEndian.Uint16(v[pos+2 : pos+4]); got != nfqaMark {
		t.Fatalf("second attr = %d, want %d", got, nfqaMark)
	}
	if got := binary.BigEndian.Uint32(v[pos+4 : pos+8]); got != 0x4b430200 {
		t.Fatalf("mark = 0x%x, want 0x4b430200", got)
	}

	// Build a synthetic NFQNL_MSG_PACKET and parse it back.
	var ph [7]byte
	binary.BigEndian.PutUint32(ph[0:4], 99)
	binary.BigEndian.PutUint16(ph[4:6], 0x0800)
	ph[6] = 1
	var mb [4]byte
	binary.BigEndian.PutUint32(mb[:], 0x1234)
	payload := []byte{0x45, 0x00, 0x00, 0x28}
	attrs := appendNLA(nil, nfqaPacketHdr, ph[:])
	attrs = appendNLA(attrs, nfqaMark, mb[:])
	attrs = appendNLA(attrs, nfqaPayload, payload)
	msg := buildNFMsg(nfqnlMsgPacket, 0, 1, 2, 4430, attrs)

	pkt, ok := parsePacketMessage(msg)
	if !ok {
		t.Fatal("parsePacketMessage failed")
	}
	if pkt.ID != 99 || pkt.HWProto != 0x0800 || pkt.Hook != 1 || pkt.Mark != 0x1234 {
		t.Fatalf("unexpected header: %+v", pkt)
	}
	if !bytes.Equal(pkt.Payload, payload) {
		t.Fatalf("payload mismatch: got %x want %x", pkt.Payload, payload)
	}
}
