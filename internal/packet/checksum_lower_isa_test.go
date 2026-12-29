//go:build amd64 && !purego && !noasm

package packet

import (
	"math/rand"
	"testing"
)

func TestChecksumBaseEquivalenceAndCarryWrap(t *testing.T) {
	defer checksumForceBase.Store(false)

	rng := rand.New(rand.NewSource(2026))
	lengths := make([]int, 0, 180)
	for n := 0; n <= 140; n++ {
		lengths = append(lengths, n)
	}
	lengths = append(lengths, 255, 256, 511, 512, 1350, 1460, 4096, 65535, 65536, 70000)

	// 1. Random buffers at multiple alignments (0..7)
	for _, n := range lengths {
		buf := make([]byte, n+7)
		rng.Read(buf)
		for _, off := range []int{0, 1, 3, 7} {
			if off > 0 && n > 2048 {
				continue
			}
			in := buf[off : off+n]
			want := foldChecksum(sumBytesGeneric(in))

			checksumForceBase.Store(true)
			gotBase := foldChecksum(sumBytesFast(in))
			if gotBase != want {
				t.Fatalf("sumBytesBase mismatch len=%d off=%d: got 0x%04x want 0x%04x", n, off, gotBase, want)
			}

			checksumForceBase.Store(false)
			gotNative := foldChecksum(sumBytesFast(in))
			if gotNative != want {
				t.Fatalf("sumBytesFast mismatch len=%d off=%d: got 0x%04x want 0x%04x", n, off, gotNative, want)
			}
		}
	}

	// 2. Carry-wrap torture: all-0xFF, all-0x00, alternating 0xFF/0x00
	patterns := []byte{0xFF, 0x00, 0xFE, 0x80}
	for _, pat := range patterns {
		for _, n := range []int{1, 2, 3, 4, 7, 8, 9, 15, 16, 63, 64, 65, 127, 128, 129, 1460, 70000} {
			in := make([]byte, n)
			for i := range in {
				in[i] = pat
			}
			want := foldChecksum(sumBytesGeneric(in))
			checksumForceBase.Store(true)
			got := foldChecksum(sumBytesFast(in))
			if got != want {
				t.Fatalf("carry torture pat=0x%02x len=%d: got 0x%04x want 0x%04x", pat, n, got, want)
			}
		}
	}
}

func BenchmarkChecksumISA(b *testing.B) {
	buf := make([]byte, 1460)
	for i := range buf {
		buf[i] = byte(i*31 + 7)
	}
	defer checksumForceBase.Store(false)

	b.Run("AVX2_1460B", func(b *testing.B) {
		if !hasAVX2Checksum {
			b.Skip("no AVX2")
		}
		checksumForceBase.Store(false)
		b.SetBytes(int64(len(buf)))
		b.ResetTimer()
		var sink uint32
		for i := 0; i < b.N; i++ {
			sink += sumBytesFast(buf)
		}
		_ = sink
	})

	b.Run("BaseADCQ_1460B", func(b *testing.B) {
		checksumForceBase.Store(true)
		b.SetBytes(int64(len(buf)))
		b.ResetTimer()
		var sink uint32
		for i := 0; i < b.N; i++ {
			sink += sumBytesFast(buf)
		}
		_ = sink
	})

	b.Run("GenericGo_1460B", func(b *testing.B) {
		b.SetBytes(int64(len(buf)))
		b.ResetTimer()
		var sink uint32
		for i := 0; i < b.N; i++ {
			sink += sumBytesGeneric(buf)
		}
		_ = sink
	})
}
