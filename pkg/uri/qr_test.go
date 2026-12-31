package uri

import (
	"strings"
	"testing"
)

func TestQRCodeDimensionsStructureAndRSSyndrome(t *testing.T) {
	// Verify generator polynomial + RS codeword syndrome == 0 at every root for all versions 1..15.
	for _, spec := range qrVersionsL {
		hdrBytes := (4 + spec.countBits() + 7) / 8
		payload := make([]byte, spec.totalDataBytes()-hdrBytes)
		for i := range payload {
			payload[i] = byte('A' + (i % 26))
		}
		// Directly test rsEncode zero syndrome on a block of group 1 and group 2.
		for _, dataLen := range []int{spec.g1Data, spec.g2Data} {
			if dataLen == 0 {
				continue
			}
			msg := make([]byte, dataLen)
			for i := range msg {
				msg[i] = byte((i*37 + spec.version) & 0xFF)
			}
			ec := rsEncode(msg, spec.ecPerBlk)
			if len(ec) != spec.ecPerBlk {
				t.Fatalf("v%d ec len=%d want %d", spec.version, len(ec), spec.ecPerBlk)
			}
			cw := append(append([]byte(nil), msg...), ec...)
			for rootIdx := 0; rootIdx < spec.ecPerBlk; rootIdx++ {
				alpha := gfExp[rootIdx]
				eval := byte(0)
				for _, coef := range cw {
					eval = gfMul(eval, alpha) ^ coef
				}
				if eval != 0 {
					t.Fatalf("v%d dataLen=%d RS syndrome nonzero at alpha^%d: 0x%02x", spec.version, dataLen, rootIdx, eval)
				}
			}
		}

		mod, err := EncodeQR(string(payload))
		if err != nil {
			t.Fatalf("v%d EncodeQR failed: %v", spec.version, err)
		}
		wantSize := spec.size()
		if len(mod) != wantSize || len(mod[0]) != wantSize {
			t.Fatalf("v%d size=%dx%d, want %dx%d", spec.version, len(mod), len(mod[0]), wantSize, wantSize)
		}
		// Check 3 finder pattern centers are dark, timing strip alternates, dark module is set.
		if !mod[3][3] || !mod[3][wantSize-4] || !mod[wantSize-4][3] {
			t.Fatalf("v%d finder center missing", spec.version)
		}
		if !mod[wantSize-8][8] {
			t.Fatalf("v%d dark module missing", spec.version)
		}
		for i := 8; i < wantSize-8; i++ {
			want := (i & 1) == 0
			if mod[6][i] != want || mod[i][6] != want {
				t.Fatalf("v%d timing strip broken at %d", spec.version, i)
			}
		}
	}

	// Verify too-large payload returns error.
	if _, err := EncodeQR(strings.Repeat("x", 521)); err == nil {
		t.Fatal("expected error for payload > 520 bytes")
	}
}

func TestQRRendersBalancedOutput(t *testing.T) {
	sample := "kot://secret@203.0.113.10:443?ports=40443-40445&sni=www.apple.com#JP-01"
	hb, err := RenderQRHalfBlock(sample)
	if err != nil {
		t.Fatalf("RenderQRHalfBlock: %v", err)
	}
	hbLines := strings.Split(strings.TrimSuffix(hb, "\n"), "\n")
	if len(hbLines) < 15 {
		t.Fatalf("unexpected half-block line count: %d", len(hbLines))
	}
	w0 := len([]rune(hbLines[0]))
	for i, line := range hbLines {
		if w := len([]rune(line)); w != w0 {
			t.Fatalf("half-block line %d width=%d, want %d", i, w, w0)
		}
	}

	ascii, err := RenderQRASCII(sample)
	if err != nil {
		t.Fatalf("RenderQRASCII: %v", err)
	}
	ascLines := strings.Split(strings.TrimSuffix(ascii, "\n"), "\n")
	aw0 := len(ascLines[0])
	for i, line := range ascLines {
		if len(line) != aw0 {
			t.Fatalf("ascii line %d width=%d, want %d", i, len(line), aw0)
		}
	}
}
