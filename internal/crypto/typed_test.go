package crypto

import (
	"bytes"
	"crypto/rand"
	"errors"
	"testing"
)

func TestTypedFrameRoundTripTLSAndNative(t *testing.T) {
	var txKey, rxKey [32]byte
	var txIV, rxIV [12]byte
	var txHP, rxHP [32]byte
	_, _ = rand.Read(txKey[:])
	_, _ = rand.Read(txIV[:])
	_, _ = rand.Read(txHP[:])
	rxKey, rxIV, rxHP = txKey, txIV, txHP

	for _, tlsMode := range []bool{false, true} {
		name := "native"
		var sender, receiver *SessionCipher
		var err error
		if tlsMode {
			name = "tls-v2"
			sender, err = NewTLSSessionCipher(CipherAES128GCM, txKey, txIV, txHP, rxKey, rxIV, rxHP)
			if err != nil {
				t.Fatal(err)
			}
			receiver, err = NewTLSSessionCipher(CipherAES128GCM, rxKey, rxIV, rxHP, txKey, txIV, txHP)
			if err != nil {
				t.Fatal(err)
			}
		} else {
			sender, err = NewSessionCipher(CipherAES256GCM, txKey, txIV, rxKey, rxIV)
			if err != nil {
				t.Fatal(err)
			}
			receiver, err = NewSessionCipher(CipherAES256GCM, rxKey, rxIV, txKey, txIV)
			if err != nil {
				t.Fatal(err)
			}
		}

		t.Run(name, func(t *testing.T) {
			kinds := []byte{FrameKindStream, FrameKindDatagram, FrameKindDatagramFEC}
			var dst, plainOut [1600]byte
			for _, kind := range kinds {
				for _, sz := range []int{0, 12, 180, 1100} {
					pt := make([]byte, sz)
					_, _ = rand.Read(pt)
					n, err := sender.SealTypedInto(dst[:], kind, pt)
					if err != nil {
						t.Fatalf("SealTypedInto(kind=%d sz=%d): %v", kind, sz, err)
					}
					got, gotKind, err := receiver.OpenTypedInto(plainOut[:], dst[:n])
					if err != nil {
						t.Fatalf("OpenTypedInto(kind=%d sz=%d): %v", kind, sz, err)
					}
					if gotKind != kind || !bytes.Equal(got, pt) {
						t.Fatalf("mismatch kind=%d/%d len=%d/%d", gotKind, kind, len(got), len(pt))
					}
					// Replay rejected.
					if _, _, err := receiver.OpenTypedInto(plainOut[:], dst[:n]); !errors.Is(err, ErrReplay) {
						t.Fatalf("expected ErrReplay, got %v", err)
					}
				}
			}

			// In-place round-trip for datagram.
			pt := []byte("hello-datagram-inplace")
			n, err := sender.SealTypedInto(dst[:], FrameKindDatagram, pt)
			if err != nil {
				t.Fatal(err)
			}
			off, ln, gotKind, err := receiver.OpenTypedInPlace(dst[:n])
			if err != nil {
				t.Fatal(err)
			}
			if gotKind != FrameKindDatagram || !bytes.Equal(dst[off:off+ln], pt) {
				t.Fatalf("in-place mismatch kind=%d data=%q", gotKind, string(dst[off:off+ln]))
			}
		})
	}
}
