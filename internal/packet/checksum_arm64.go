//go:build arm64 && !purego && !noasm

package packet

//go:noescape
func sumBytesARM64(b *byte, n int) uint32

func sumBytesFast(b []byte) uint32 {
	if len(b) == 0 {
		return 0
	}
	return sumBytesARM64(&b[0], len(b))
}
