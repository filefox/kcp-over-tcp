//go:build arm && !purego && !noasm

package packet

import "unsafe"

//go:noescape
func sumBytesARM(b *byte, n int) uint32

func sumBytesFast(b []byte) uint32 {
	if len(b) == 0 {
		return 0
	}
	// sumBytesARM handles 4-byte aligned and 2-byte aligned buffers (covering all
	// Ethernet/IPv4/IPv6/TCP packet offsets) safely without unaligned word faults.
	if uintptr(unsafe.Pointer(&b[0]))&1 != 0 {
		return sumBytesGeneric(b)
	}
	return sumBytesARM(&b[0], len(b))
}
