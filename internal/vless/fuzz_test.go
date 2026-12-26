package vless

import (
	"bytes"
	"net"
	"testing"
)

func FuzzVLESSReadRequest(f *testing.F) {
	var uuid [16]byte
	for i := range uuid {
		uuid[i] = byte(i + 1)
	}
	makeSeed := func(ver byte, u [16]byte, addons []byte, cmd byte, port uint16, atyp byte, addr []byte) []byte {
		var b []byte
		b = append(b, ver)
		b = append(b, u[:]...)
		b = append(b, byte(len(addons)))
		b = append(b, addons...)
		b = append(b, cmd, byte(port>>8), byte(port), atyp)
		b = append(b, addr...)
		return b
	}
	f.Add(makeSeed(Version0, uuid, nil, CmdTCP, 443, AddrIPv4, []byte{192, 0, 2, 1}))
	f.Add(makeSeed(Version0, uuid, []byte{1, 2, 3, 4, 5, 6, 7, 8}, CmdUDP, 53, AddrDomain, append([]byte{11}, "example.com"...)))
	f.Add(makeSeed(Version0, uuid, nil, CmdTCP, 8443, AddrIPv6, make([]byte, 16)))
	badUUID := uuid
	badUUID[0] ^= 0xFF
	f.Add(makeSeed(Version0, badUUID, nil, CmdTCP, 443, AddrIPv4, []byte{192, 0, 2, 1}))
	f.Add(makeSeed(0x01, uuid, nil, CmdTCP, 443, AddrIPv4, []byte{192, 0, 2, 1}))
	f.Add([]byte{})
	f.Add(makeSeed(Version0, uuid, nil, CmdTCP, 443, AddrDomain, []byte{0xFF}))

	f.Fuzz(func(t *testing.T, data []byte) {
		req, err := ReadRequest(bytes.NewReader(data), uuid)
		if err != nil {
			return
		}
		if len(data) < 22 || data[0] != Version0 {
			t.Fatalf("accepted invalid header len=%d ver=%v", len(data), data)
		}
		if !bytes.Equal(data[1:17], uuid[:]) {
			t.Fatalf("accepted mismatched UUID")
		}
		if req.Cmd != CmdTCP && req.Cmd != CmdUDP {
			t.Fatalf("accepted invalid cmd 0x%02x", req.Cmd)
		}
		if _, _, err := net.SplitHostPort(req.Target); err != nil {
			t.Fatalf("ReadRequest returned invalid Target %q: %v", req.Target, err)
		}
	})
}
