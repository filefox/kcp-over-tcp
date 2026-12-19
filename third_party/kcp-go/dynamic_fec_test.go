package kcp

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestDynamicFECTierSwitchingAndBurstRecovery(t *testing.T) {
	enc := newFECEncoder(10, 3, 0)
	dec0 := newFECDecoder(10, 3)
	dec1 := newFECDecoderFixed(20, 8)
	dec2 := newFECDecoderFixed(20, 12)

	makeDataPkt := func(id int) []byte {
		b := make([]byte, fecPacketHeaderSize+64)
		binary.LittleEndian.PutUint32(b[fecPacketHeaderSize:], uint32(id))
		copy(b[fecPacketHeaderSize+4:], bytes.Repeat([]byte{byte(id)}, 60))
		return b
	}

	encodeGroup := func(tier uint8, count int, baseID int) (dataPkts, parityPkts [][]byte) {
		enc.SetTier(tier)
		for i := 0; i < count; i++ {
			p := makeDataPkt(baseID + i)
			ps := enc.encode(p, 10000)
			dataPkts = append(dataPkts, append([]byte(nil), p...))
			for _, parity := range ps {
				parityPkts = append(parityPkts, append([]byte(nil), parity...))
			}
		}
		return dataPkts, parityPkts
	}

	// 1. Tier 0 (10/3): wire markers must stay exact legacy 0x00f1 / 0x00f2.
	d0, p0 := encodeGroup(0, 10, 100)
	if len(p0) != 3 {
		t.Fatalf("tier 0 parity count = %d, want 3", len(p0))
	}
	if got := binary.LittleEndian.Uint16(d0[0][4:]); got != typeData {
		t.Fatalf("tier 0 data flag = 0x%04x, want 0x%04x", got, typeData)
	}
	if got := binary.LittleEndian.Uint16(p0[0][4:]); got != typeParity {
		t.Fatalf("tier 0 parity flag = 0x%04x, want 0x%04x", got, typeParity)
	}

	// 2. Switch up to Tier 1 (20/8 = 40%): drop a contiguous burst of 8 data packets!
	d1, p1 := encodeGroup(1, 20, 200)
	if len(p1) != 8 {
		t.Fatalf("tier 1 parity count = %d, want 8", len(p1))
	}
	if got := binary.LittleEndian.Uint16(d1[0][4:]); got != (1<<8|typeData) {
		t.Fatalf("tier 1 data flag = 0x%04x, want 0x%04x", got, uint16(1<<8|typeData))
	}

	// 3. Switch up to Tier 2 (20/12 = 60%): drop a contiguous burst of 12 data packets (60% burst loss)!
	d2, p2 := encodeGroup(2, 20, 300)
	if len(p2) != 12 {
		t.Fatalf("tier 2 parity count = %d, want 12", len(p2))
	}
	if got := binary.LittleEndian.Uint16(p2[0][4:]); got != (2<<8|typeParity) {
		t.Fatalf("tier 2 parity flag = 0x%04x, want 0x%04x", got, uint16(2<<8|typeParity))
	}

	// 4. Switch back down to Tier 0 (10/3) and verify clean group size & legacy markers!
	d0b, p0b := encodeGroup(0, 10, 400)
	if len(p0b) != 3 {
		t.Fatalf("tier 0 return parity count = %d, want 3", len(p0b))
	}
	if got := binary.LittleEndian.Uint16(d0b[0][4:]); got != typeData {
		t.Fatalf("tier 0 return data flag = 0x%04x, want 0x%04x", got, typeData)
	}

	// 5. Decode out-of-order across all 3 tiers simultaneously!
	// Drop 3 packets from d0, 8 contiguous packets from d1, 12 contiguous packets from d2, 2 from d0b.
	var rec0, rec1, rec2, rec0b int
	feed := func(dec *fecDecoder, pkts [][]byte, dropCount int) int {
		got := 0
		for i := dropCount; i < len(pkts); i++ {
			r := dec.decode(fecPacket(pkts[i]))
			got += len(r)
			defaultBufferPool.Puts(r)
		}
		return got
	}
	// Interleave Tier 2, Tier 1, Tier 0 to prove cross-tier reordering has zero interference.
	rec2 += feed(dec2, d2, 12)
	rec1 += feed(dec1, d1, 8)
	rec0 += feed(dec0, d0, 3)
	rec2 += feed(dec2, p2, 0)
	rec1 += feed(dec1, p1, 0)
	rec0 += feed(dec0, p0, 0)
	rec0b += feed(dec0, d0b, 2)
	rec0b += feed(dec0, p0b, 0)

	if rec0 != 3 || rec1 != 8 || rec2 != 12 || rec0b != 2 {
		t.Fatalf("recovered counts = (t0=%d, t1=%d, t2=%d, t0b=%d), want (3, 8, 12, 2)", rec0, rec1, rec2, rec0b)
	}
}

func TestDynamicFECBypassMarker0x03F1(t *testing.T) {
	enc := newFECEncoder(10, 3, 0)
	makeData := func(id int) []byte {
		b := make([]byte, fecPacketHeaderSize+32)
		binary.LittleEndian.PutUint32(b[fecPacketHeaderSize:], uint32(id))
		return b
	}

	// 1. Legacy mode (bypassMarker=false) at 0% (paritySkip=true): emits 0x00f1.
	enc.SetParitySkip(true)
	enc.SetBypassMarker(false)
	pLegacy := makeData(1)
	if ps := enc.encode(pLegacy, 10000); ps != nil {
		t.Fatalf("expected nil parity when paritySkip=true, got %d", len(ps))
	}
	if got := binary.LittleEndian.Uint16(pLegacy[4:]); got != typeData {
		t.Fatalf("legacy 0%% flag = 0x%04x, want 0x%04x", got, typeData)
	}
	// Finish legacy group so shardCount returns to 0.
	for i := 0; i < 9; i++ {
		_ = enc.encode(makeData(2+i), 10000)
	}

	// 2. Dynamic-FEC mode (bypassMarker=true) at 0%: emits 0x03f1 and keeps shardCount=0.
	enc.SetBypassMarker(true)
	pBypass := makeData(20)
	if ps := enc.encode(pBypass, 10000); ps != nil {
		t.Fatalf("expected nil parity in bypass mode, got %d", len(ps))
	}
	wantBypass := uint16(fecTierBypass)<<8 | typeData
	if got := binary.LittleEndian.Uint16(pBypass[4:]); got != wantBypass {
		t.Fatalf("bypass 0%% flag = 0x%04x, want 0x%04x", got, wantBypass)
	}
	base, tier, ok := parseFECFlag(wantBypass)
	if !ok || base != typeData || tier != fecTierBypass {
		t.Fatalf("parseFECFlag(0x%04x) = (0x%x, %d, %v), want (0xf1, 3, true)", wantBypass, base, tier, ok)
	}

	// 3. Re-enabling FEC takes effect IMMEDIATELY on the very next packet (10/3 -> 0x00f1).
	enc.SetParitySkip(false)
	pBack := makeData(30)
	_ = enc.encode(pBack, 10000)
	if got := binary.LittleEndian.Uint16(pBack[4:]); got != typeData {
		t.Fatalf("re-enabled 10/3 flag = 0x%04x, want 0x%04x", got, typeData)
	}
}
