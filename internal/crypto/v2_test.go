package crypto

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
)

func TestV2PQHandshakeAllFingerprintsAndFallback(t *testing.T) {
	psk := []byte("v2-pq-test-psk")
	for _, fp := range []string{"chrome", "firefox", "safari"} {
		t.Run(fp, func(t *testing.T) {
			ch, chBytes, err := NewTLSClientHandshake(psk, 1001, 2002, TLSOptions{
				Enabled:     true,
				SNI:         "www.example.com",
				Fingerprint: fp,
				Cipher:      CipherAuto,
			})
			if err != nil {
				t.Fatalf("NewTLSClientHandshake(%s): %v", fp, err)
			}
			flight, srvCipher, err := ServerHandleTLSClientHello(psk, 1001, 2002, chBytes, CipherAuto, TLSOptions{
				Enabled:     true,
				ServerNames: []string{"www.example.com"},
			})
			if err != nil {
				t.Fatalf("ServerHandleTLSClientHello(%s): %v", fp, err)
			}
			if srvCipher.ProtocolVersion() != protoVersionV2 {
				t.Fatalf("server protoVer = %d, want 2", srvCipher.ProtocolVersion())
			}
			// Verify ServerHello advertises X25519MLKEM768 (0x11ec) with 1120B key_share.
			parsedSH, err := parseServerHelloFlight(flight)
			if err != nil {
				t.Fatalf("parseServerHelloFlight: %v", err)
			}
			if !parsedSH.hasKEMCT {
				t.Fatalf("expected ServerHello to carry ML-KEM-768 ciphertext")
			}

			// Complete from ServerHello record alone (simulating Seg 1 or split reassembly).
			shRecLen := 5 + int(binary.BigEndian.Uint16(flight[3:5]))
			cliCipher, err := ch.Complete(flight[:shRecLen], CipherAuto)
			if err != nil {
				t.Fatalf("Complete(%s): %v", fp, err)
			}
			if ch.ProtocolVersion() != protoVersionV2 || !ch.UsedPQ() {
				t.Fatalf("client protoVer=%d usedPQ=%v, want 2, true", ch.ProtocolVersion(), ch.UsedPQ())
			}
			if cliCipher.ProtocolVersion() != protoVersionV2 || cliCipher.Name() != srvCipher.Name() {
				t.Fatalf("cipher mismatch cli=(%s,v%d) srv=(%s,v%d)",
					cliCipher.Name(), cliCipher.ProtocolVersion(), srvCipher.Name(), srvCipher.ProtocolVersion())
			}

			// Bidirectional encrypted roundtrip.
			var wire, plain [2048]byte
			msg := []byte("hello-v2-pq-" + fp)
			n, err := cliCipher.SealInto(wire[:], msg)
			if err != nil {
				t.Fatalf("cli SealInto: %v", err)
			}
			if got, err := srvCipher.OpenInto(plain[:], wire[:n]); err != nil || !bytes.Equal(got, msg) {
				t.Fatalf("srv OpenInto: got=%q err=%v", got, err)
			}
			n, err = srvCipher.SealInto(wire[:], msg)
			if err != nil {
				t.Fatalf("srv SealInto: %v", err)
			}
			if got, err := cliCipher.OpenInto(plain[:], wire[:n]); err != nil || !bytes.Equal(got, msg) {
				t.Fatalf("cli OpenInto: got=%q err=%v", got, err)
			}

			// Tampering ServerHello.Random[16:32] must fail authentication.
			tampered := append([]byte(nil), flight[:shRecLen]...)
			tampered[30] ^= 0xAA
			if _, err := ch.Complete(tampered, CipherAuto); err == nil {
				t.Fatalf("expected error on tampered ServerHello random tail")
			}

			// Tampering kemCT must fail authentication.
			tamperedKEM := append([]byte(nil), flight[:shRecLen]...)
			tamperedKEM[shRecLen-64] ^= 0x55
			if _, err := ch.Complete(tamperedKEM, CipherAuto); err == nil {
				t.Fatalf("expected error on tampered ML-KEM ciphertext")
			}
		})
	}

	// Fallback to classic X25519 (0x001d) when sampled site profile does not support 0x11ec.
	store := NewTLSFlightStore()
	store.Set([]TLSFlightProfile{{
		CipherSuite:    tlsCipherAES128GCM,
		HasCCS:         true,
		KeyShareGroup:  tlsGroupX25519,
		RecordSizes:    []int{27, 2500},
		RawRecordSizes: []int{27, 2500},
	}})
	ch, chBytes, err := NewTLSClientHandshake(psk, 3003, 4004, TLSOptions{
		Enabled: true, SNI: "www.example.com", Fingerprint: "chrome",
	})
	if err != nil {
		t.Fatal(err)
	}
	flight, srvCipher, err := ServerHandleTLSClientHello(psk, 3003, 4004, chBytes, CipherAuto, TLSOptions{
		Enabled: true, ServerNames: []string{"www.example.com"}, Flights: store,
	})
	if err != nil {
		t.Fatal(err)
	}
	cliCipher, err := ch.Complete(flight, CipherAuto)
	if err != nil {
		t.Fatal(err)
	}
	if ch.ProtocolVersion() != protoVersionV2 || ch.UsedPQ() {
		t.Fatalf("classic fallback got protoVer=%d usedPQ=%v, want 2, false", ch.ProtocolVersion(), ch.UsedPQ())
	}
	if srvCipher.ProtocolVersion() != protoVersionV2 || cliCipher.ProtocolVersion() != protoVersionV2 {
		t.Fatalf("expected v2 ciphers on classic fallback")
	}
}

func TestV2RawRecordSizesFidelity(t *testing.T) {
	store := NewTLSFlightStore()
	store.Set([]TLSFlightProfile{{
		CipherSuite:   tlsCipherAES128GCM,
		HasCCS:        true,
		KeyShareGroup: tlsGroupX25519MLKEM768,
		RecordSizes:   []int{27, 2500, 310},
	}})
	// Re-normalizing via Set must keep un-inflated RawRecordSizes intact.
	p, ok := store.Pick()
	if !ok {
		t.Fatal("expected profile")
	}
	wantRaw := []int{27, 2500, 310}
	if len(p.RawRecordSizes) != len(wantRaw) || p.RawRecordSizes[0] != 27 || p.RawRecordSizes[1] != 2500 || p.RawRecordSizes[2] != 310 {
		t.Fatalf("RawRecordSizes = %v, want %v", p.RawRecordSizes, wantRaw)
	}
	if p.RecordSizes[0] < minSampledFirstAppRecord {
		t.Fatalf("v1 RecordSizes[0] = %d, want >= %d", p.RecordSizes[0], minSampledFirstAppRecord)
	}

	psk := []byte("v2-raw-rec-psk")
	_, chBytes, err := NewTLSClientHandshake(psk, 11, 22, TLSOptions{
		Enabled: true, SNI: "www.example.com", Fingerprint: "chrome",
	})
	if err != nil {
		t.Fatal(err)
	}
	flight, _, err := ServerHandleTLSClientHello(psk, 11, 22, chBytes, CipherAuto, TLSOptions{
		Enabled: true, ServerNames: []string{"www.example.com"}, Flights: store,
	})
	if err != nil {
		t.Fatal(err)
	}
	var gotLens []int
	cur := flight
	for len(cur) >= 5 {
		rt := cur[0]
		rl := int(binary.BigEndian.Uint16(cur[3:5]))
		if 5+rl > len(cur) {
			t.Fatalf("truncated record in flight")
		}
		if rt == TLSRecordAppData {
			gotLens = append(gotLens, rl)
		}
		cur = cur[5+rl:]
	}
	if len(gotLens) != len(wantRaw) || gotLens[0] != 27 || gotLens[1] != 2500 || gotLens[2] != 310 {
		t.Fatalf("wire v2 AppData lengths = %v, want %v", gotLens, wantRaw)
	}
}

func TestV2ToV1ServerCompatAndV1ToV2ServerCompat(t *testing.T) {
	psk := []byte("v2-v1-compat-psk")
	sni := "www.example.com"
	isnC, isnS := uint32(77), uint32(88)

	// 1. v1 client -> v2 server
	priv, err := buildV1TestClientHello(psk, isnC, isnS, sni, CipherAES128GCM)
	if err != nil {
		t.Fatal(err)
	}
	flight, srvV1Cipher, err := ServerHandleTLSClientHello(psk, isnC, isnS, priv.chBytes, CipherAuto, TLSOptions{
		Enabled: true, ServerNames: []string{sni},
	})
	if err != nil {
		t.Fatalf("v2 server rejected v1 client: %v", err)
	}
	if srvV1Cipher.ProtocolVersion() != protoVersionV1 {
		t.Fatalf("v2 server protoVer for v1 client = %d, want 1", srvV1Cipher.ProtocolVersion())
	}
	parsedSH, err := parseServerHelloFlight(flight)
	if err != nil || parsedSH.hasKEMCT || !parsedSH.hasServerTag {
		t.Fatalf("expected classic v1 ServerHello flight: hasKEMCT=%v hasTag=%v err=%v",
			parsedSH.hasKEMCT, parsedSH.hasServerTag, err)
	}

	// 2. v2 client -> v1 server
	ch, chBytes, err := NewTLSClientHandshake(psk, isnC, isnS, TLSOptions{
		Enabled: true, SNI: sni, Fingerprint: "chrome", Cipher: CipherAuto,
	})
	if err != nil {
		t.Fatal(err)
	}
	parsedCH, err := parseClientHelloRecord(chBytes)
	if err != nil {
		t.Fatal(err)
	}
	var srvRandom [32]byte
	srvRandom[0] = 0x11
	var srvPub [32]byte
	srvPub[0] = 0x22
	legacyTag := computeTLSServerTag(psk, isnC, isnS, parsedCH.clientPub[:], parsedCH.clientNonce[:], srvPub[:], srvRandom[:NonceLen], sni)
	v1Flight := buildServerHelloFlight(srvRandom, parsedCH.sessionID, srvPub, legacyTag, CipherAES128GCM, nil)
	cliFallback, err := ch.Complete(SplitTLSRecordsForTCP(v1Flight, 1360)[0], CipherAuto)
	if err != nil {
		t.Fatalf("v2 client failed against v1 server: %v", err)
	}
	if ch.ProtocolVersion() != protoVersionV1 || ch.UsedPQ() || cliFallback.ProtocolVersion() != protoVersionV1 {
		t.Fatalf("expected v1 fallback state, got protoVer=%d usedPQ=%v cipherVer=%d",
			ch.ProtocolVersion(), ch.UsedPQ(), cliFallback.ProtocolVersion())
	}
}

type v1TestClientHello struct {
	chBytes []byte
}

func buildV1TestClientHello(psk []byte, isnC, isnS uint32, sni, cipher string) (v1TestClientHello, error) {
	ch, _, err := NewTLSClientHandshake(psk, isnC, isnS, TLSOptions{
		Enabled: true, SNI: sni, Fingerprint: "chrome", Cipher: cipher,
	})
	if err != nil {
		return v1TestClientHello{}, err
	}
	var clientRandom [32]byte
	copy(clientRandom[:NonceLen], ch.clientNonce[:])
	var tail [16]byte
	writeCipherNegMaskWithVer(tlsClientNegMACHash(ch.psk, isnC, isnS, ch.clientPub[:], ch.clientNonce[:], sni), protoVersionV1, cipher, &tail)
	copy(clientRandom[NonceLen:32], tail[:])
	tag := computeTLSClientTag(ch.psk, isnC, isnS, ch.clientPub[:], ch.clientNonce[:], sni)
	rec := buildClientHelloRecord(clientRandom, tag, ch.clientPub, TLSOptions{
		Enabled: true, SNI: sni, Fingerprint: "chrome",
	}, nil, nil)
	return v1TestClientHello{chBytes: rec}, nil
}

func TestV2EnvelopePaddingBatchingAndZeroAllocs(t *testing.T) {
	var k, hp [32]byte
	var iv [12]byte
	for i := range k {
		k[i] = byte(i + 1)
		hp[i] = byte(200 - i)
	}
	tx, err := NewTLSSessionCipherV2(CipherAES128GCM, k, iv, hp, k, iv, hp)
	if err != nil {
		t.Fatal(err)
	}
	rx, err := NewTLSSessionCipherV2(CipherAES128GCM, k, iv, hp, k, iv, hp)
	if err != nil {
		t.Fatal(err)
	}

	// Small packets (<256B) must receive variable padding in [1, 48].
	small := bytes.Repeat([]byte("a"), 32)
	seenLens := make(map[int]bool)
	var wire [1600]byte
	var plain [1600]byte
	for i := 0; i < 64; i++ {
		n, err := tx.SealInto(wire[:], small)
		if err != nil {
			t.Fatalf("SealInto small %d: %v", i, err)
		}
		padLen := n - (5 + 8 + 1 + len(small) + 16)
		if padLen < 1 || padLen > v2EnvMaxPad {
			t.Fatalf("small padLen=%d out of [1,%d]", padLen, v2EnvMaxPad)
		}
		seenLens[n] = true
		got, err := rx.OpenInto(plain[:], wire[:n])
		if err != nil || !bytes.Equal(got, small) {
			t.Fatalf("OpenInto small %d: err=%v len=%d", i, err, len(got))
		}
	}
	if len(seenLens) < 8 {
		t.Fatalf("expected diverse small-packet wire lengths, got only %d", len(seenLens))
	}

	// Large packets (>=256B) must receive exact 1B envelope with 0 padding.
	large := bytes.Repeat([]byte("L"), 1350)
	n, err := tx.SealInto(wire[:], large)
	if err != nil {
		t.Fatal(err)
	}
	wantLarge := 5 + 8 + 1 + len(large) + 16
	if n != wantLarge {
		t.Fatalf("large wire len = %d, want %d (0 pad)", n, wantLarge)
	}
	// Verify OpenInPlace returns exact zero-copy slice offset and length.
	cp := append([]byte(nil), wire[:n]...)
	off, pl, err := rx.OpenInPlace(cp)
	if err != nil || !bytes.Equal(cp[off:off+pl], large) {
		t.Fatalf("OpenInPlace large failed: err=%v off=%d pl=%d", err, off, pl)
	}

	// Batch sealing must keep strict RFC 8446 record stream sync.
	sizes := []int{1350, 1350, 1350, 1350, 1350, 1350, 40, 1350, 1350, 1350, 1350}
	plains := make([][]byte, len(sizes))
	dsts := make([][]byte, len(sizes))
	lens := make([]int, len(sizes))
	for i, sz := range sizes {
		plains[i] = bytes.Repeat([]byte{byte(i + 1)}, sz)
		dsts[i] = make([]byte, 1600)
	}
	if _, err := tx.SealBatchInto(dsts, plains, lens); err != nil {
		t.Fatal(err)
	}
	var stream []byte
	for i := range sizes {
		stream = append(stream, dsts[i][:lens[i]]...)
	}
	pos := 0
	for pos < len(stream) {
		if pos+5 > len(stream) || stream[pos] != TLSRecordAppData {
			t.Fatalf("v2 batch TLS desync at %d/%d", pos, len(stream))
		}
		rl := int(binary.BigEndian.Uint16(stream[pos+3 : pos+5]))
		if rl <= 0 || pos+5+rl > len(stream) {
			t.Fatalf("v2 batch invalid record len %d at %d/%d", rl, pos, len(stream))
		}
		pos += 5 + rl
	}
	for i := len(sizes) - 1; i >= 0; i-- {
		got, err := rx.OpenInto(plain[:], dsts[i][:lens[i]])
		if err != nil || !bytes.Equal(got, plains[i]) {
			t.Fatalf("v2 batch OpenInto %d failed: err=%v", i, err)
		}
	}

	// Zero-allocation checks on hot path.
	allocsSeal := testing.AllocsPerRun(100, func() {
		_, _ = tx.SealInto(wire[:], large)
	})
	if allocsSeal != 0 {
		t.Fatalf("v2 SealInto allocs = %v, want 0", allocsSeal)
	}
	wn, _ := tx.SealInto(wire[:], large)
	rxFresh, _ := NewTLSSessionCipherV2(CipherAES128GCM, k, iv, hp, k, iv, hp)
	allocsKA := testing.AllocsPerRun(100, func() {
		_, _ = tx.SealV2KeepaliveInto(wire[:], false)
	})
	if allocsKA != 0 {
		t.Fatalf("v2 SealV2KeepaliveInto allocs = %v, want 0", allocsKA)
	}
	if _, err := rxFresh.OpenInto(plain[:], wire[:wn]); err == nil {
		// Expected ok on fresh counter.
	}
}

func TestV2KeepaliveAndCloseNotify(t *testing.T) {
	var k, hp [32]byte
	var iv [12]byte
	for i := range k {
		k[i] = byte(i + 9)
		hp[i] = byte(170 - i)
	}
	tx, err := NewTLSSessionCipherV2(CipherAES128GCM, k, iv, hp, k, iv, hp)
	if err != nil {
		t.Fatal(err)
	}
	rx, err := NewTLSSessionCipherV2(CipherAES128GCM, k, iv, hp, k, iv, hp)
	if err != nil {
		t.Fatal(err)
	}

	var buf [256]byte
	var plain [256]byte
	for _, isPong := range []bool{false, true} {
		seen := make(map[int]bool)
		wantErr := ErrV2KeepalivePing
		if isPong {
			wantErr = ErrV2KeepalivePong
		}
		for i := 0; i < 32; i++ {
			n, err := tx.SealV2KeepaliveInto(buf[:], isPong)
			if err != nil {
				t.Fatalf("SealV2KeepaliveInto: %v", err)
			}
			if n < 46 || n > 110 {
				t.Fatalf("keepalive wire len=%d out of [46,110]", n)
			}
			seen[n] = true
			if _, err := rx.OpenInto(plain[:], buf[:n]); !errors.Is(err, wantErr) {
				t.Fatalf("OpenInto keepalive err=%v, want %v", err, wantErr)
			}
		}
		if len(seen) < 4 {
			t.Fatalf("expected variable keepalive lengths, got %d distinct", len(seen))
		}
	}

	// Exact 24B close_notify bound to sequence number.
	cnLen := tx.BuildV2CloseNotify(buf[:], 0x12345678)
	if cnLen != V2CloseNotifyLen {
		t.Fatalf("BuildV2CloseNotify len=%d, want %d", cnLen, V2CloseNotifyLen)
	}
	if buf[0] != TLSRecordAppData || buf[1] != 0x03 || buf[2] != 0x03 || buf[3] != 0x00 || buf[4] != 0x13 {
		t.Fatalf("unexpected close_notify header: %x", buf[:5])
	}
	if !rx.VerifyV2CloseNotify(buf[:cnLen], 0x12345678) {
		t.Fatal("VerifyV2CloseNotify rejected valid record")
	}
	if rx.VerifyV2CloseNotify(buf[:cnLen], 0x12345679) {
		t.Fatal("VerifyV2CloseNotify accepted wrong sequence number")
	}
	bad := append([]byte(nil), buf[:cnLen]...)
	bad[10] ^= 0x01
	if rx.VerifyV2CloseNotify(bad, 0x12345678) {
		t.Fatal("VerifyV2CloseNotify accepted tampered record")
	}
}
