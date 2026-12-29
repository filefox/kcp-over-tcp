package faketcp

import (
	"encoding/binary"
	"testing"

	"kcp-over-tcp/internal/crypto"
	"kcp-over-tcp/internal/packet"
)

func makeFakeSmallTLSFrame(pool *packet.FramePool, hdrLen int, payLen int) (*[packet.MaxFrameSize]byte, int) {
	f := pool.Get()
	// TLS 1.3 AppData header: 0x17 0x03 0x03 <len:2B BE>
	f[hdrLen] = crypto.TLSRecordAppData
	f[hdrLen+1] = 0x03
	f[hdrLen+2] = 0x03
	binary.BigEndian.PutUint16(f[hdrLen+3:hdrLen+5], uint16(payLen))
	return f, 5 + payLen
}

func TestCoalesceSmallTLSBatchNeverMergesFECRepairs(t *testing.T) {
	pool := packet.NewFramePool()
	st := getBatchState()
	defer putBatchState(st, 6)

	const hdrLen = 54
	// 0,1: two distinct normal small KCP ACK packets (byte 4 = 0x52) -> SHOULD coalesce into 1 TCP segment.
	// 2,3,4: three distinct small StreamFEC tail repair packets (byte 4 = 0xf8) -> MUST NOT coalesce!
	plains := [][]byte{
		{0, 0, 0, 1, 0x52, 0, 1, 2, 3, 4},
		{0, 0, 0, 2, 0x52, 0, 5, 6, 7, 8},
		{0, 0, 0, 1, 0xf8, 0, 1, 1, 10, 0},
		{0, 0, 0, 1, 0xf8, 0, 1, 2, 10, 0},
		{0, 0, 0, 1, 0xf8, 0, 1, 3, 10, 0},
	}
	for i, p := range plains {
		f, sl := makeFakeSmallTLSFrame(pool, hdrLen, 80)
		st.frames[i] = f
		st.sealedLens[i] = sl
		st.plainSlice[i] = p
	}

	outEnd := coalesceSmallTLSBatch(st, pool, hdrLen, 0, len(plains), smallCoalesceCap)
	st.releaseFrames(pool, 0, outEnd)
	// Expected: [merged(0+1), repair(2), repair(3), repair(4)] => 4 segments total.
	if outEnd != 4 {
		t.Fatalf("coalesceSmallTLSBatch returned %d segments, want 4 (2 ACKs merged + 3 independent FEC repairs)", outEnd)
	}
}
