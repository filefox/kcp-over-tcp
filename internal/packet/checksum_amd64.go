//go:build amd64 && !purego && !noasm

package packet

import (
	"sync/atomic"

	"github.com/klauspost/cpuid/v2"
)

var (
	hasAVX2Checksum   = cpuid.CPU.Has(cpuid.AVX2)
	checksumForceBase atomic.Bool
)

//go:noescape
func sumBytesAVX2(b *byte, n int) uint32

//go:noescape
func sumBytesBase(b *byte, n int) uint32

func sumBytesFast(b []byte) uint32 {
	n := len(b)
	if n == 0 {
		return 0
	}
	if hasAVX2Checksum && !checksumForceBase.Load() && n >= 64 && n <= 65536 {
		vn := n &^ 31
		sum := uint64(sumBytesAVX2(&b[0], vn))
		if vn < n {
			sum += uint64(sumBytesBase(&b[vn], n-vn))
		}
		for (sum >> 32) != 0 {
			sum = (sum & 0xFFFFFFFF) + (sum >> 32)
		}
		sum = (sum & 0xFFFF) + (sum >> 16)
		return uint32(sum)
	}
	return sumBytesBase(&b[0], n)
}
