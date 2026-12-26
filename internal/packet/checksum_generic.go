//go:build !(amd64 && !purego && !noasm)

package packet

func sumBytesFast(b []byte) uint32 {
	return sumBytesGeneric(b)
}
