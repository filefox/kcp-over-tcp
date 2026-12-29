//go:build !((amd64 || arm64 || arm) && !purego && !noasm)

package packet

func sumBytesFast(b []byte) uint32 {
	return sumBytesGeneric(b)
}
