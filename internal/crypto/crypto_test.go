package crypto

import (
	"bytes"
	"math"
	"testing"
)

func TestHandshakeAndBidirectionalCipher(t *testing.T) {
	psk := []byte("super-secret-psk")
	for _, cipherName := range []string{"aes-128-gcm", "aes-256-gcm", "chacha20-poly1305"} {
		t.Run(cipherName, func(t *testing.T) {
			isnC, isnS := uint32(0x11223344), uint32(0xAABBCCDD)
			ch, clientAuth, err := NewClientHandshake(psk, isnC, isnS)
			if err != nil {
				t.Fatalf("NewClientHandshake: %v", err)
			}
			if len(clientAuth) != AuthFrameLen {
				t.Fatalf("clientAuth len = %d, want %d", len(clientAuth), AuthFrameLen)
			}

			// Wrong PSK rejected
			if _, _, err := ServerHandleClientAuth([]byte("wrong"), isnC, isnS, clientAuth, cipherName); err == nil {
				t.Fatalf("expected error for wrong PSK")
			}

			serverAuth, srvCipher, err := ServerHandleClientAuth(psk, isnC, isnS, clientAuth, cipherName)
			if err != nil {
				t.Fatalf("ServerHandleClientAuth: %v", err)
			}

			// Tampered ServerAuth rejected
			badServerAuth := append([]byte(nil), serverAuth...)
			badServerAuth[len(badServerAuth)-1] ^= 0x01
			if _, err := ch.Complete(badServerAuth, cipherName); err == nil {
				t.Fatalf("expected error for tampered ServerAuth")
			}

			cliCipher, err := ch.Complete(serverAuth, cipherName)
			if err != nil {
				t.Fatalf("ClientHandshake.Complete: %v", err)
			}

			// C -> S
			var wire [1600]byte
			var plain [1600]byte
			msgC2S := []byte("client to server kcp packet")
			n, err := cliCipher.SealInto(wire[:], msgC2S)
			if err != nil {
				t.Fatalf("cli SealInto: %v", err)
			}
			out, err := srvCipher.OpenInto(plain[:], wire[:n])
			if err != nil {
				t.Fatalf("srv OpenInto: %v", err)
			}
			if !bytes.Equal(out, msgC2S) {
				t.Errorf("C->S mismatch: got %q, want %q", out, msgC2S)
			}

			// Reflection attack (C->S frame fed back into cliCipher.OpenInto) must fail
			if _, err := cliCipher.OpenInto(plain[:], wire[:n]); err == nil {
				t.Errorf("expected reflection attack to fail")
			}

			// S -> C
			msgS2C := []byte("server to client kcp packet")
			n, err = srvCipher.SealInto(wire[:], msgS2C)
			if err != nil {
				t.Fatalf("srv SealInto: %v", err)
			}
			out, err = cliCipher.OpenInto(plain[:], wire[:n])
			if err != nil {
				t.Fatalf("cli OpenInto: %v", err)
			}
			if !bytes.Equal(out, msgS2C) {
				t.Errorf("S->C mismatch: got %q, want %q", out, msgS2C)
			}
		})
	}
}

func TestHandshakeReplayAndCounterWindow(t *testing.T) {
	psk := []byte("psk-replay-test")
	ch, clientAuth, err := NewClientHandshake(psk, 100, 200)
	if err != nil {
		t.Fatalf("NewClientHandshake: %v", err)
	}

	// 1. Replaying ClientAuth with a different isnS fails
	if _, _, err := ServerHandleClientAuth(psk, 100, 201, clientAuth, "aes-256-gcm"); err == nil {
		t.Fatalf("expected replayed ClientAuth with different isnS to fail")
	}

	serverAuth, srvCipher, err := ServerHandleClientAuth(psk, 100, 200, clientAuth, "aes-256-gcm")
	if err != nil {
		t.Fatalf("ServerHandleClientAuth: %v", err)
	}
	cliCipher, err := ch.Complete(serverAuth, "aes-256-gcm")
	if err != nil {
		t.Fatalf("Complete: %v", err)
	}

	// Prepare 5 encrypted packets (counters 1..5)
	pkts := make([][]byte, 6)
	for i := 1; i <= 5; i++ {
		buf := make([]byte, 64)
		n, err := cliCipher.SealInto(buf, []byte{byte(i)})
		if err != nil {
			t.Fatalf("SealInto %d: %v", i, err)
		}
		pkts[i] = buf[:n]
	}

	var plain [64]byte
	// 2. Out-of-order delivery: 1, 5, 3, 2, 4 all succeed
	for _, idx := range []int{1, 5, 3, 2, 4} {
		out, err := srvCipher.OpenInto(plain[:], pkts[idx])
		if err != nil {
			t.Fatalf("OpenInto out-of-order %d failed: %v", idx, err)
		}
		if len(out) != 1 || out[0] != byte(idx) {
			t.Errorf("OpenInto %d got %v", idx, out)
		}
	}

	// 3. Replaying counter 3 fails
	if _, err := srvCipher.OpenInto(plain[:], pkts[3]); err == nil {
		t.Errorf("expected replay of counter 3 to fail")
	}

	// 4. Advance counter to 9000: verify 5000 (within 8128 window) succeeds,
	//    replaying 5000 fails, and 50 (>8128 behind 9000) fails.
	cliCipher.txCounter = 49
	buf50 := make([]byte, 64)
	n50, _ := cliCipher.SealInto(buf50, []byte{50})

	cliCipher.txCounter = 4999
	buf5000 := make([]byte, 64)
	n5000, _ := cliCipher.SealInto(buf5000, []byte{42})

	cliCipher.txCounter = 8999
	buf9000 := make([]byte, 64)
	n9000, _ := cliCipher.SealInto(buf9000, []byte{99})

	if _, err := srvCipher.OpenInto(plain[:], buf9000[:n9000]); err != nil {
		t.Fatalf("OpenInto 9000 failed: %v", err)
	}
	if out, err := srvCipher.OpenInto(plain[:], buf5000[:n5000]); err != nil || len(out) != 1 || out[0] != 42 {
		t.Fatalf("expected out-of-order counter 5000 (within %d window) to succeed: out=%v err=%v", ReplayWindowSize, out, err)
	}
	if _, err := srvCipher.OpenInto(plain[:], buf5000[:n5000]); err == nil {
		t.Errorf("expected replay of counter 5000 to fail")
	}
	if _, err := srvCipher.OpenInto(plain[:], buf50[:n50]); err == nil {
		t.Errorf("expected stale counter 50 (>%d behind 9000) to fail", ReplayWindowSize)
	}

	// 5. Tampered ciphertext with valid counter 9001 fails AND does not mark 9001 seen
	buf9001 := make([]byte, 64)
	n9001, _ := cliCipher.SealInto(buf9001, []byte{100})
	tampered := append([]byte(nil), buf9001[:n9001]...)
	tampered[len(tampered)-1] ^= 0x80
	if _, err := srvCipher.OpenInto(plain[:], tampered); err == nil {
		t.Fatalf("expected tampered packet 9001 to fail")
	}
	if _, err := srvCipher.OpenInto(plain[:], buf9001[:n9001]); err != nil {
		t.Fatalf("valid packet 9001 should still succeed after tampered attempt: %v", err)
	}
}

func TestSessionCipherCounterExhaustion(t *testing.T) {
	var k [32]byte
	var iv [12]byte
	c, err := NewSessionCipher("aes-256-gcm", k, iv, k, iv)
	if err != nil {
		t.Fatalf("NewSessionCipher: %v", err)
	}
	c.txCounter = math.MaxUint64
	var dst [64]byte
	if _, err := c.SealInto(dst[:], []byte("hi")); err != ErrCounterExhausted {
		t.Fatalf("err = %v, want ErrCounterExhausted", err)
	}
}

func TestSealOpenZeroAllocs(t *testing.T) {
	var k [32]byte
	var iv [12]byte
	tx, _ := NewSessionCipher("aes-256-gcm", k, iv, k, iv)
	rx, _ := NewSessionCipher("aes-256-gcm", k, iv, k, iv)

	var wire [1600]byte
	var plain [1600]byte
	input := make([]byte, 1350)

	allocs := testing.AllocsPerRun(500, func() {
		n, err := tx.SealInto(wire[:], input)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := rx.OpenInto(plain[:], wire[:n]); err != nil {
			t.Fatal(err)
		}
	})
	if allocs != 0 {
		t.Errorf("SealInto+OpenInto allocs = %v, want 0", allocs)
	}
}

func BenchmarkSealOpenAESGCM(b *testing.B) {
	var k [32]byte
	var iv [12]byte
	tx, _ := NewSessionCipher("aes-256-gcm", k, iv, k, iv)
	rx, _ := NewSessionCipher("aes-256-gcm", k, iv, k, iv)
	var wire [1600]byte
	var plain [1600]byte
	input := make([]byte, 1350)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		n, _ := tx.SealInto(wire[:], input)
		_, _ = rx.OpenInto(plain[:], wire[:n])
	}
}

func TestVAESGCMDifferentialAndZeroAlloc(t *testing.T) {
	if !vaesHasGCM {
		t.Skip("CPU lacks AVX2+VAES+VPCLMULQDQ")
	}
	for _, keyLen := range []int{16, 32} {
		key := make([]byte, keyLen)
		for i := range key {
			key[i] = byte(i*17 + 3)
		}
		vaesForceFallback.Store(true)
		refAEAD, err := newFastAESGCM(key)
		vaesForceFallback.Store(false)
		if err != nil {
			t.Fatalf("ref newFastAESGCM(%d): %v", keyLen, err)
		}
		fastAEAD, err := newFastAESGCM(key)
		if err != nil {
			t.Fatalf("fast newFastAESGCM(%d): %v", keyLen, err)
		}
		if _, ok := fastAEAD.(*vaesGCM); !ok {
			t.Fatalf("expected *vaesGCM for keyLen=%d, got %T", keyLen, fastAEAD)
		}

		var nonce [12]byte
		for i := range nonce {
			nonce[i] = byte(0xA0 + i)
		}

		// Exhaustively verify lengths covering all loop/tail boundaries (0, 1..33, 127..131, 1350, 4096).
		ptLens := []int{0, 1, 7, 8, 9, 15, 16, 17, 31, 32, 33, 47, 48, 63, 64, 127, 128, 129, 143, 144, 145, 255, 256, 272, 1000, 1350, 1431, 1435, 4096}
		aadLens := []int{0, 1, 9, 13, 16, 17, 64}
		for _, ptLen := range ptLens {
			pt := make([]byte, ptLen)
			for i := range pt {
				pt[i] = byte((i*29 + ptLen) & 0xFF)
			}
			for _, aadLen := range aadLens {
				aad := make([]byte, aadLen)
				for i := range aad {
					aad[i] = byte((i*13 + aadLen) & 0xFF)
				}
				wantCT := refAEAD.Seal(nil, nonce[:], pt, aad)
				gotCT := fastAEAD.Seal(nil, nonce[:], pt, aad)
				if !bytes.Equal(gotCT, wantCT) {
					t.Fatalf("keyLen=%d ptLen=%d aadLen=%d Seal mismatch:\n got=%x\nwant=%x", keyLen, ptLen, aadLen, gotCT, wantCT)
				}

				// In-place Seal
				inPlace := make([]byte, ptLen, ptLen+16)
				copy(inPlace, pt)
				inPlaceCT := fastAEAD.Seal(inPlace[:0], nonce[:], inPlace, aad)
				if !bytes.Equal(inPlaceCT, wantCT) {
					t.Fatalf("keyLen=%d ptLen=%d aadLen=%d in-place Seal mismatch", keyLen, ptLen, aadLen)
				}

				// Disjoint Open
				gotPT, err := fastAEAD.Open(nil, nonce[:], wantCT, aad)
				if err != nil || !bytes.Equal(gotPT, pt) {
					t.Fatalf("keyLen=%d ptLen=%d aadLen=%d Open failed: err=%v len=%d", keyLen, ptLen, aadLen, err, len(gotPT))
				}

				// In-place Open
				inPlaceOpen := append([]byte(nil), wantCT...)
				gotPT2, err := fastAEAD.Open(inPlaceOpen[:0], nonce[:], inPlaceOpen, aad)
				if err != nil || !bytes.Equal(gotPT2, pt) {
					t.Fatalf("keyLen=%d ptLen=%d aadLen=%d in-place Open failed: err=%v", keyLen, ptLen, aadLen, err)
				}

				// Tampered tag rejected and output cleared
				badCT := append([]byte(nil), wantCT...)
				badCT[len(badCT)-1] ^= 0x01
				dstBuf := make([]byte, 0, ptLen)
				if _, err := fastAEAD.Open(dstBuf, nonce[:], badCT, aad); err == nil {
					t.Fatalf("keyLen=%d ptLen=%d aadLen=%d tampered tag accepted", keyLen, ptLen, aadLen)
				}

				// Stdlib Open accepts fastAEAD's ciphertext
				refPT, err := refAEAD.Open(nil, nonce[:], gotCT, aad)
				if err != nil || !bytes.Equal(refPT, pt) {
					t.Fatalf("keyLen=%d ptLen=%d aadLen=%d stdlib rejected vaes ciphertext: %v", keyLen, ptLen, aadLen, err)
				}
			}
		}

		// Verify 0 heap allocs on Seal + Open.
		var aad [13]byte
		pt := make([]byte, 1350)
		ctBuf := make([]byte, 0, 1350+16)
		ptBuf := make([]byte, 0, 1350)
		allocs := testing.AllocsPerRun(500, func() {
			ct := fastAEAD.Seal(ctBuf[:0], nonce[:], pt, aad[:])
			if _, err := fastAEAD.Open(ptBuf[:0], nonce[:], ct, aad[:]); err != nil {
				t.Fatal(err)
			}
		})
		if allocs != 0 {
			t.Fatalf("keyLen=%d vaesGCM Seal+Open allocs=%v, want 0", keyLen, allocs)
		}
	}

	// Verify multi-block HP matches stdlib aes.Encrypt block-by-block.
	var hpKey [32]byte
	for i := range hpKey {
		hpKey[i] = byte(255 - i*3)
	}
	stdBlk, mb, err := newFastAESHP(hpKey[:])
	if err != nil || mb == nil {
		t.Fatalf("newFastAESHP: err=%v mb=%v", err, mb)
	}
	for n := 1; n <= 8; n++ {
		src := make([]byte, n*16)
		dst := make([]byte, n*16)
		for i := range src {
			src[i] = byte(i*7 + n)
		}
		mb.EncryptBlocks(dst, src, n)
		var want [16]byte
		for b := 0; b < n; b++ {
			stdBlk.Encrypt(want[:], src[b*16:b*16+16])
			if !bytes.Equal(dst[b*16:b*16+16], want[:]) {
				t.Fatalf("HP multiblock n=%d block=%d mismatch", n, b)
			}
		}
	}
}

func TestSealBatchAndOpenInPlace(t *testing.T) {
	var k [32]byte
	var iv [12]byte
	var hp [32]byte
	for i := range k {
		k[i] = byte(i + 1)
		hp[i] = byte(255 - i)
	}
	for i := range iv {
		iv[i] = byte(i + 17)
	}

	for _, cipherName := range []string{"aes-128-gcm", "aes-256-gcm", "chacha20-poly1305"} {
		for _, tlsMode := range []bool{false, true} {
			modeName := "native"
			if tlsMode {
				modeName = "tls"
			}
			t.Run(cipherName+"/"+modeName, func(t *testing.T) {
				var tx, rx *SessionCipher
				var err error
				if tlsMode {
					tx, err = NewTLSSessionCipher(cipherName, k, iv, hp, k, iv, hp)
					if err != nil {
						t.Fatalf("NewTLSSessionCipher tx: %v", err)
					}
					rx, err = NewTLSSessionCipher(cipherName, k, iv, hp, k, iv, hp)
					if err != nil {
						t.Fatalf("NewTLSSessionCipher rx: %v", err)
					}
				} else {
					tx, err = NewSessionCipher(cipherName, k, iv, k, iv)
					if err != nil {
						t.Fatalf("NewSessionCipher tx: %v", err)
					}
					rx, err = NewSessionCipher(cipherName, k, iv, k, iv)
					if err != nil {
						t.Fatalf("NewSessionCipher rx: %v", err)
					}
				}

				const batchN = 20
				dsts := make([][]byte, batchN)
				plains := make([][]byte, batchN)
				outLens := make([]int, batchN)
				for i := 0; i < batchN; i++ {
					dsts[i] = make([]byte, 1600)
					// Mix full-MTU (>=1000B, triggers multi-segment virtual TLS records) and small payloads.
					sz := 1280
					if i%4 == 0 {
						sz = 64 + i
					}
					p := make([]byte, sz)
					for j := range p {
						p[j] = byte((i*31 + j) & 0xFF)
					}
					plains[i] = p
				}

				sealed, err := tx.SealBatchInto(dsts, plains, outLens)
				if err != nil || sealed != batchN {
					t.Fatalf("SealBatchInto: sealed=%d err=%v", sealed, err)
				}

				for i := 0; i < batchN; i++ {
					wire := append([]byte(nil), dsts[i][:outLens[i]]...)
					// Verify OpenInPlace decrypts accurately and leaves exact plaintext at wire[off:off+n].
					off, n, err := rx.OpenInPlace(wire)
					if err != nil {
						t.Fatalf("pkt %d OpenInPlace failed: %v", i, err)
					}
					if !bytes.Equal(wire[off:off+n], plains[i]) {
						t.Fatalf("pkt %d plaintext mismatch (got len=%d want len=%d)", i, n, len(plains[i]))
					}
					// Replay of original ciphertext must be rejected.
					replayCopy := append([]byte(nil), dsts[i][:outLens[i]]...)
					if _, _, err := rx.OpenInPlace(replayCopy); err == nil {
						t.Fatalf("pkt %d replay unexpectedly succeeded", i)
					}
				}
			})
		}
	}
}

func BenchmarkTLSSessionAES256vsAES128(b *testing.B) {
	var k, hp [32]byte
	var iv [12]byte
	input := make([]byte, 1320)
	for _, cname := range []string{"aes-256-gcm", "aes-128-gcm"} {
		b.Run(cname, func(b *testing.B) {
			tx, _ := NewTLSSessionCipher(cname, k, iv, hp, k, iv, hp)
			rx, _ := NewTLSSessionCipher(cname, k, iv, hp, k, iv, hp)
			var wire [1600]byte
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				n, _ := tx.SealInto(wire[:], input)
				_, _, _ = rx.OpenInPlace(wire[:n])
			}
		})
	}
}
