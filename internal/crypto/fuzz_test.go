package crypto

import (
	"bytes"
	"encoding/binary"
	"math"
	"testing"

	"kcp-over-tcp/internal/packet"
)

func FuzzTLSHandshakeParsers(f *testing.F) {
	psk := []byte("fuzz-secret-psk")
	opts := TLSOptions{
		Enabled:     true,
		SNI:         "www.microsoft.com",
		ServerNames: []string{"www.microsoft.com"},
		Fingerprint: "chrome",
	}
	store := NewTLSFlightStore()
	store.Set([]TLSFlightProfile{
		{
			CipherSuite:    tlsCipherAES128GCM,
			HasCCS:         true,
			KeyShareGroup:  tlsGroupX25519MLKEM768,
			RecordSizes:    []int{27, 2500, 310},
			RawRecordSizes: []int{27, 2500, 310},
		},
		{
			CipherSuite:    tlsCipherAES256GCM,
			HasCCS:         true,
			KeyShareGroup:  tlsGroupX25519,
			RecordSizes:    []int{27, 1400},
			RawRecordSizes: []int{27, 1400},
		},
	})
	optsWithFlights := opts
	optsWithFlights.Flights = store

	var baseCLI *TLSClientHandshake
	for _, fp := range []string{"chrome", "firefox", "safari"} {
		fpOpts := opts
		fpOpts.Fingerprint = fp
		if ch, chBytes, err := NewTLSClientHandshake(psk, 1000, 2000, fpOpts); err == nil {
			if baseCLI == nil {
				baseCLI = ch
			}
			f.Add(chBytes)
			if sh, _, err := ServerHandleTLSClientHello(psk, 1000, 2000, chBytes, CipherAuto, optsWithFlights); err == nil {
				f.Add(sh)
				if len(sh) > 5 {
					recLen := int(binary.BigEndian.Uint16(sh[3:5]))
					if 5+recLen <= len(sh) {
						f.Add(sh[5 : 5+recLen]) // raw ServerHello handshake body
					}
				}
			}
			if shClassic, _, err := ServerHandleTLSClientHello(psk, 1000, 2000, chBytes, CipherAES128GCM, opts); err == nil {
				f.Add(shClassic)
			}
		}
	}
	if _, ca, err := NewClientHandshake(psk, 1000, 2000); err == nil {
		f.Add(ca)
	}
	f.Add([]byte{})
	f.Add([]byte{0x16, 0x03, 0x01, 0x00, 0x05, 0x01, 0x00, 0x00, 0x01, 0x00})
	f.Add([]byte{0x16, 0x03, 0x03, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00})
	f.Add(helloRetryRequestRandom[:])

	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = parseClientHelloRecord(data)
		_, _ = parseServerHelloFlight(data)
		_, _, _, _ = parseRealServerHelloInfo(data)
		_, _, _ = ServerHandleTLSClientHello(psk, 1000, 2000, data, CipherAuto, opts)
		_, _, _ = ServerHandleTLSClientHello(psk, 1000, 2000, data, CipherAuto, optsWithFlights)
		_, _, _ = ServerHandleClientAuth(psk, 1000, 2000, data, CipherAES128GCM)
		if baseCLI != nil {
			chCopy := *baseCLI
			_, _ = chCopy.Complete(data, CipherAuto)
		}
	})
}

func FuzzSessionCipherOpen(f *testing.F) {
	psk := []byte("fuzz-cipher-psk")
	opts := TLSOptions{Enabled: true, SNI: "www.microsoft.com", Fingerprint: "chrome"}

	cliTLS, ch, err := NewTLSClientHandshake(psk, 1, 2, opts)
	if err != nil {
		f.Fatal(err)
	}
	sh, srvV2Cipher, err := ServerHandleTLSClientHello(psk, 1, 2, ch, CipherAES128GCM, opts)
	if err != nil {
		f.Fatal(err)
	}
	cliV2Cipher, err := cliTLS.Complete(sh, CipherAES128GCM)
	if err != nil {
		f.Fatal(err)
	}

	var seedBuf [2048]byte
	if n, err := cliV2Cipher.SealInto(seedBuf[:], []byte("hello-v2-small")); err == nil {
		f.Add(append([]byte(nil), seedBuf[:n]...), uint32(100))
	}
	if n, err := cliV2Cipher.SealInto(seedBuf[:], bytes.Repeat([]byte("L"), 1300)); err == nil {
		f.Add(append([]byte(nil), seedBuf[:n]...), uint32(101))
	}
	if n, err := cliV2Cipher.SealV2KeepaliveInto(seedBuf[:], false); err == nil {
		f.Add(append([]byte(nil), seedBuf[:n]...), uint32(102))
	}
	if n, err := cliV2Cipher.SealV2KeepaliveInto(seedBuf[:], true); err == nil {
		f.Add(append([]byte(nil), seedBuf[:n]...), uint32(103))
	}
	if n := cliV2Cipher.BuildV2CloseNotify(seedBuf[:], 0x12345678); n > 0 {
		f.Add(append([]byte(nil), seedBuf[:n]...), uint32(0x12345678))
	}

	var k, hp [32]byte
	var iv [12]byte
	for i := range k {
		k[i] = byte(i + 5)
		hp[i] = byte(250 - i)
	}
	for i := range iv {
		iv[i] = byte(i + 19)
	}
	cliV1Cipher, err := NewTLSSessionCipher(CipherAES128GCM, k, iv, hp, k, iv, hp)
	if err != nil {
		f.Fatal(err)
	}
	srvV1Cipher, err := NewTLSSessionCipher(CipherAES128GCM, k, iv, hp, k, iv, hp)
	if err != nil {
		f.Fatal(err)
	}
	if n, err := cliV1Cipher.SealInto(seedBuf[:], []byte("hello-v1-tls")); err == nil {
		f.Add(append([]byte(nil), seedBuf[:n]...), uint32(1))
	}
	srvV2CC, err := NewTLSSessionCipherV2(CipherChaCha20Poly1305, k, iv, hp, k, iv, hp)
	if err != nil {
		f.Fatal(err)
	}
	cliV2CC, err := NewTLSSessionCipherV2(CipherChaCha20Poly1305, k, iv, hp, k, iv, hp)
	if err != nil {
		f.Fatal(err)
	}
	if n, err := cliV2CC.SealInto(seedBuf[:], []byte("hello-v2-cc")); err == nil {
		f.Add(append([]byte(nil), seedBuf[:n]...), uint32(2))
	}

	cliRaw, ca, err := NewClientHandshake(psk, 3, 4)
	if err != nil {
		f.Fatal(err)
	}
	sa, srvRawCipher, err := ServerHandleClientAuth(psk, 3, 4, ca, CipherAES256GCM)
	if err != nil {
		f.Fatal(err)
	}
	cliRawCipher, err := cliRaw.Complete(sa, CipherAES256GCM)
	if err != nil {
		f.Fatal(err)
	}
	if n, err := cliRawCipher.SealInto(seedBuf[:], []byte("hello-raw-fuzz")); err == nil {
		f.Add(append([]byte(nil), seedBuf[:n]...), uint32(3))
	}

	f.Add([]byte{}, uint32(0))
	f.Add([]byte{0x17, 0x03, 0x03, 0x00, 0x20}, uint32(4))
	f.Add([]byte{0x17, 0x03, 0x03, 0x00, 0x13, 1, 2, 3}, uint32(5))
	f.Add([]byte{FrameData, 0, 0, 0, 0, 0, 0, 0, 1}, uint32(6))

	var dst [2048]byte
	f.Fuzz(func(t *testing.T, pkt []byte, seq uint32) {
		if len(pkt) > 1600 {
			pkt = pkt[:1600]
		}
		_, _ = srvV2Cipher.OpenInto(dst[:], pkt)
		_, _ = srvV2CC.OpenInto(dst[:], pkt)
		_, _ = srvV1Cipher.OpenInto(dst[:], pkt)
		_, _ = srvRawCipher.OpenInto(dst[:], pkt)
		_ = srvV2Cipher.VerifyV2CloseNotify(pkt, seq)
		_ = srvV2CC.VerifyV2CloseNotify(pkt, seq)

		cp1 := append([]byte(nil), pkt...)
		_, _, _ = srvV2Cipher.OpenInPlace(cp1)
		cp2 := append([]byte(nil), pkt...)
		_, _, _ = srvV2CC.OpenInPlace(cp2)
		cp3 := append([]byte(nil), pkt...)
		_, _, _ = srvV1Cipher.OpenInPlace(cp3)
		cp4 := append([]byte(nil), pkt...)
		_, _, _ = srvRawCipher.OpenInPlace(cp4)
	})
}

func FuzzSessionCipherV2RoundTrip(f *testing.F) {
	f.Add(uint8(0), []byte("small"), uint8(1))
	f.Add(uint8(1), bytes.Repeat([]byte("A"), 255), uint8(4))
	f.Add(uint8(2), bytes.Repeat([]byte("B"), 256), uint8(5))
	f.Add(uint8(0), bytes.Repeat([]byte("C"), 1350), uint8(6))
	f.Add(uint8(1), []byte{}, uint8(0))

	ciphers := []string{CipherAES128GCM, CipherAES256GCM, CipherChaCha20Poly1305}
	var k, hp [32]byte
	var iv [12]byte
	for i := range k {
		k[i] = byte(i + 11)
		hp[i] = byte(211 - i)
	}
	for i := range iv {
		iv[i] = byte(i + 3)
	}

	f.Fuzz(func(t *testing.T, cipherIdx uint8, pt []byte, batchN uint8) {
		cname := ciphers[int(cipherIdx)%len(ciphers)]
		tx, err := NewTLSSessionCipherV2(cname, k, iv, hp, k, iv, hp)
		if err != nil {
			t.Fatal(err)
		}
		rx1, err := NewTLSSessionCipherV2(cname, k, iv, hp, k, iv, hp)
		if err != nil {
			t.Fatal(err)
		}
		rx2, err := NewTLSSessionCipherV2(cname, k, iv, hp, k, iv, hp)
		if err != nil {
			t.Fatal(err)
		}
		if maxPT := tx.MaxPlaintextLen(); len(pt) > maxPT {
			pt = pt[:maxPT]
		}

		var wire [2048]byte
		var plain [2048]byte
		n, err := tx.SealInto(wire[:], pt)
		if err != nil {
			t.Fatalf("SealInto(len=%d): %v", len(pt), err)
		}
		got, err := rx1.OpenInto(plain[:], wire[:n])
		if err != nil || !bytes.Equal(got, pt) {
			t.Fatalf("OpenInto mismatch: err=%v gotLen=%d wantLen=%d", err, len(got), len(pt))
		}
		cp := append([]byte(nil), wire[:n]...)
		off, pl, err := rx2.OpenInPlace(cp)
		if err != nil || off < 0 || pl < 0 || off+pl > len(cp) || !bytes.Equal(cp[off:off+pl], pt) {
			t.Fatalf("OpenInPlace mismatch: err=%v off=%d pl=%d wantLen=%d", err, off, pl, len(pt))
		}

		// Verify SealBatchInto keeps strict RFC 8446 record stream sync and decrypts cleanly.
		bN := int(batchN%8) + 1
		pts := make([][]byte, bN)
		dsts := make([][]byte, bN)
		lens := make([]int, bN)
		for i := range pts {
			pts[i] = pt
			dsts[i] = make([]byte, 2048)
		}
		if _, err := tx.SealBatchInto(dsts, pts, lens); err != nil {
			t.Fatalf("SealBatchInto(bN=%d, len=%d): %v", bN, len(pt), err)
		}
		var stream []byte
		for i := 0; i < bN; i++ {
			stream = append(stream, dsts[i][:lens[i]]...)
		}
		pos := 0
		for pos < len(stream) {
			if pos+5 > len(stream) || stream[pos] != TLSRecordAppData {
				t.Fatalf("TLS batch record desync at %d/%d", pos, len(stream))
			}
			rl := int(binary.BigEndian.Uint16(stream[pos+3 : pos+5]))
			if rl <= 0 || pos+5+rl > len(stream) {
				t.Fatalf("invalid TLS batch record len=%d at %d/%d", rl, pos, len(stream))
			}
			pos += 5 + rl
		}
		for i := bN - 1; i >= 0; i-- {
			g, err := rx1.OpenInto(plain[:], dsts[i][:lens[i]])
			if err != nil || !bytes.Equal(g, pts[i]) {
				t.Fatalf("batch OpenInto[%d] failed: err=%v", i, err)
			}
		}
	})
}

func FuzzSplitCoalescedFrames(f *testing.F) {
	var k, hp [32]byte
	var iv [12]byte
	for i := range k {
		k[i] = byte(i + 1)
		hp[i] = byte(255 - i)
	}
	v2, err := NewTLSSessionCipherV2(CipherAES128GCM, k, iv, hp, k, iv, hp)
	if err == nil {
		pts := make([][]byte, 5)
		dsts := make([][]byte, 5)
		lens := make([]int, 5)
		for i := range pts {
			pts[i] = bytes.Repeat([]byte{byte(i + 1)}, 1300)
			dsts[i] = make([]byte, 1600)
		}
		if _, err := v2.SealBatchInto(dsts, pts, lens); err == nil {
			var coal []byte
			for i := range pts {
				coal = append(coal, dsts[i][:lens[i]]...)
			}
			f.Add(coal, true, 0)
			f.Add(coal, true, lens[1])
		}
		var b1, b2 [256]byte
		n1, _ := v2.SealInto(b1[:], []byte("pkt1"))
		n2, _ := v2.SealInto(b2[:], []byte("pkt2"))
		f.Add(append(append([]byte(nil), b1[:n1]...), b2[:n2]...), true, 0)
	}
	if raw, err := NewSessionCipher(CipherAES128GCM, k, iv, k, iv); err == nil {
		var b1, b2 [256]byte
		n1, _ := raw.SealInto(b1[:], bytes.Repeat([]byte("r"), 60))
		n2, _ := raw.SealInto(b2[:], bytes.Repeat([]byte("s"), 60))
		f.Add(append(append([]byte(nil), b1[:n1]...), b2[:n2]...), false, 0)
	}
	f.Add([]byte{}, true, 0)
	f.Add([]byte{0x17, 0x03, 0x03, 0x00, 0x20}, true, 32)

	f.Fuzz(func(t *testing.T, payload []byte, tlsMode bool, hintSegLen int) {
		if len(payload) > 32768 {
			payload = payload[:32768]
		}
		var subBuf [64][]byte
		chunks, ok := SplitCoalescedFrames(payload, tlsMode, hintSegLen, subBuf[:])
		if !ok {
			return
		}
		if len(chunks) < 2 {
			t.Fatalf("expected >= 2 chunks when ok=true, got %d", len(chunks))
		}
		for i, c := range chunks {
			if len(c) == 0 || len(c) > packet.MaxTCPPayload {
				t.Fatalf("chunk[%d] len=%d out of [1, %d]", i, len(c), packet.MaxTCPPayload)
			}
		}
		if !bytes.Equal(bytes.Join(chunks, nil), payload) {
			t.Fatalf("SplitCoalescedFrames did not preserve exact input bytes")
		}
	})
}

func FuzzReplayWindow(f *testing.F) {
	f.Add([]byte{0, 1, 1, 1, 0, 2, 1, 2, 0, 3, 1, 3})
	f.Add([]byte{1, 1, 1, 250, 0, 1, 1, 255})
	f.Add([]byte{0, 0, 1, 0, 1, 254, 0, 254})

	edgeCounters := []uint64{
		0,
		1,
		2,
		63,
		64,
		65,
		ReplayWindowSize - 1,
		ReplayWindowSize,
		ReplayWindowSize + 1,
		100000,
		math.MaxUint64 - 1,
		math.MaxUint64,
	}

	f.Fuzz(func(t *testing.T, ops []byte) {
		var w ReplayWindow
		seen := make(map[uint64]bool)
		var maxSeq uint64

		refCheck := func(c uint64) bool {
			if c == 0 {
				return false
			}
			if maxSeq == 0 || c > maxSeq {
				return true
			}
			if maxSeq-c >= ReplayWindowSize {
				return false
			}
			return !seen[c]
		}
		refAccept := func(c uint64) {
			if c == 0 {
				return
			}
			if maxSeq == 0 {
				maxSeq = c
				seen[c] = true
				return
			}
			if c > maxSeq {
				maxSeq = c
				seen[c] = true
				return
			}
			if maxSeq-c >= ReplayWindowSize {
				return
			}
			seen[c] = true
		}

		for i := 0; i+1 < len(ops); i += 2 {
			accept := (ops[i] & 1) != 0
			sel := ops[i+1]
			var ctr uint64
			switch {
			case sel < uint8(len(edgeCounters)):
				ctr = edgeCounters[sel]
			case sel < 128 && maxSeq > 0:
				back := uint64(sel-uint8(len(edgeCounters))) * 128
				if back <= maxSeq {
					ctr = maxSeq - back
				} else {
					ctr = 1
				}
			default:
				ctr = maxSeq + uint64(sel&0x3F) + 1
				if ctr < maxSeq {
					ctr = math.MaxUint64
				}
			}

			gotCheck := w.Check(ctr)
			wantCheck := refCheck(ctr)
			if gotCheck != wantCheck {
				t.Fatalf("Check(%d) = %v, want %v (maxSeq=%d)", ctr, gotCheck, wantCheck, maxSeq)
			}
			if accept {
				w.Accept(ctr)
				refAccept(ctr)
			} else if w.Check(ctr) != gotCheck {
				t.Fatalf("Check(%d) mutated window state", ctr)
			}
		}
	})
}

func FuzzFlightProfileAndRecordSplit(f *testing.F) {
	f.Add(uint16(tlsCipherAES128GCM), true, uint16(tlsGroupX25519MLKEM768), []byte{27, 250, 100}, []byte{0x16, 0x03, 0x03, 0x00, 0x02, 0xAA, 0xBB}, uint16(1360))
	f.Add(uint16(tlsCipherAES256GCM), false, uint16(tlsGroupX25519), []byte{10, 20, 255}, []byte{0x17, 0x03, 0x03, 0x00, 0x05, 1, 2, 3, 4, 5}, uint16(5))
	f.Add(uint16(0x002f), true, uint16(0), []byte{}, []byte{}, uint16(0))

	f.Fuzz(func(t *testing.T, suite uint16, hasCCS bool, group uint16, rawLens []byte, flight []byte, maxSeg uint16) {
		var sizes []int
		for i := 0; i < len(rawLens) && i < 20; i++ {
			sizes = append(sizes, int(rawLens[i])*16)
		}
		if norm, ok := normalizeFlightProfile(TLSFlightProfile{
			CipherSuite:   suite,
			HasCCS:        hasCCS,
			KeyShareGroup: group,
			RecordSizes:   sizes,
		}); ok {
			if len(norm.RecordSizes) == 0 || len(norm.RecordSizes) > maxSampledAppRecords {
				t.Fatalf("invalid RecordSizes count: %d", len(norm.RecordSizes))
			}
			if norm.RecordSizes[0] < AuthTagLen {
				t.Fatalf("RecordSizes[0]=%d < AuthTagLen=%d", norm.RecordSizes[0], AuthTagLen)
			}
			sum := 0
			for _, sz := range norm.RecordSizes {
				sum += sz
			}
			if sum > maxSampledTotalAppBytes {
				t.Fatalf("RecordSizes sum=%d > %d", sum, maxSampledTotalAppBytes)
			}
			if len(norm.RawRecordSizes) > maxRawSampledAppRecords {
				t.Fatalf("RawRecordSizes count=%d > %d", len(norm.RawRecordSizes), maxRawSampledAppRecords)
			}
			rawSum := 0
			for _, sz := range norm.RawRecordSizes {
				rawSum += sz
			}
			if rawSum > maxRawSampledTotalAppBytes {
				t.Fatalf("RawRecordSizes sum=%d > %d", rawSum, maxRawSampledTotalAppBytes)
			}
			if norm.KeyShareGroup != tlsGroupX25519MLKEM768 && norm.KeyShareGroup != tlsGroupX25519 {
				t.Fatalf("unexpected KeyShareGroup: 0x%04x", norm.KeyShareGroup)
			}
			renorm, ok2 := normalizeFlightProfile(norm)
			if !ok2 || len(renorm.RawRecordSizes) != len(norm.RawRecordSizes) {
				t.Fatalf("re-normalize failed: ok=%v", ok2)
			}
			for i := range norm.RawRecordSizes {
				if renorm.RawRecordSizes[i] != norm.RawRecordSizes[i] {
					t.Fatalf("RawRecordSizes drifted on re-normalize at %d: %d vs %d", i, renorm.RawRecordSizes[i], norm.RawRecordSizes[i])
				}
			}
		}

		if len(flight) > 0 && len(flight) <= 8192 && maxSeg > 0 {
			segs := SplitTLSRecordsForTCP(flight, int(maxSeg))
			if !bytes.Equal(bytes.Join(segs, nil), flight) {
				t.Fatalf("SplitTLSRecordsForTCP(maxSeg=%d) did not preserve exact bytes", maxSeg)
			}
		}
	})
}
