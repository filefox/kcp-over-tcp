package rawlink

import (
	"encoding/binary"
	"net/netip"
	"testing"

	"golang.org/x/net/bpf"
)

func buildTestFrame(src, dst [4]byte, sport, dport uint16, fragOff uint16, etherType uint16) []byte {
	f := make([]byte, 14+20+20+8)
	binary.BigEndian.PutUint16(f[12:14], etherType)
	ip := f[14:]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(len(f)-14))
	binary.BigEndian.PutUint16(ip[6:8], fragOff)
	ip[8] = 64
	ip[9] = 6
	copy(ip[12:16], src[:])
	copy(ip[16:20], dst[:])
	tcp := ip[20:]
	binary.BigEndian.PutUint16(tcp[0:2], sport)
	binary.BigEndian.PutUint16(tcp[2:4], dport)
	tcp[12] = 5 << 4
	return f
}

func runFilter(t *testing.T, prog []bpfInsn, frame []byte) int {
	t.Helper()
	raw := make([]bpf.Instruction, len(prog))
	for i, in := range prog {
		raw[i] = bpf.RawInstruction{Op: in.Code, Jt: in.Jt, Jf: in.Jf, K: in.K}.Disassemble()
	}
	vm, err := bpf.NewVM(raw)
	if err != nil {
		t.Fatalf("NewVM: %v", err)
	}
	n, err := vm.Run(frame)
	if err != nil {
		t.Fatalf("vm.Run: %v", err)
	}
	return n
}

func TestBuildFlowBPFClient(t *testing.T) {
	local := [4]byte{192, 168, 1, 50}
	server := [4]byte{203, 0, 113, 7}
	other := [4]byte{198, 51, 100, 9}
	prog := buildFlowBPF(FilterSpec{IsServer: false, LocalIP: netip.AddrFrom4(local), RemoteIP: netip.AddrFrom4(server), Port: 40443})

	cases := []struct {
		name  string
		frame []byte
		want  bool
	}{
		{"match", buildTestFrame(server, local, 40443, 51000, 0, 0x0800), true},
		{"DF flag ok", buildTestFrame(server, local, 40443, 51000, 0x4000, 0x0800), true},
		{"wrong src ip", buildTestFrame(other, local, 40443, 51000, 0, 0x0800), false},
		{"wrong dst ip", buildTestFrame(server, other, 40443, 51000, 0, 0x0800), false},
		{"wrong sport", buildTestFrame(server, local, 443, 51000, 0, 0x0800), false},
		{"fragment", buildTestFrame(server, local, 40443, 51000, 0x0001, 0x0800), false},
		{"not ipv4", buildTestFrame(server, local, 40443, 51000, 0, 0x86dd), false},
	}
	for _, c := range cases {
		got := runFilter(t, prog, c.frame) > 0
		if got != c.want {
			t.Errorf("%s: accept=%v want %v", c.name, got, c.want)
		}
	}
}

func TestBuildFlowBPFServer(t *testing.T) {
	listen := [4]byte{10, 0, 0, 1}
	client := [4]byte{198, 51, 100, 9}
	prog := buildFlowBPF(FilterSpec{IsServer: true, LocalIP: netip.AddrFrom4(listen), Port: 40443})
	if runFilter(t, prog, buildTestFrame(client, listen, 51000, 40443, 0, 0x0800)) == 0 {
		t.Fatal("server filter rejected matching frame")
	}
	if runFilter(t, prog, buildTestFrame(client, listen, 51000, 22, 0, 0x0800)) != 0 {
		t.Fatal("server filter accepted wrong dport")
	}
	if runFilter(t, prog, buildTestFrame(client, [4]byte{10, 0, 0, 2}, 51000, 40443, 0, 0x0800)) != 0 {
		t.Fatal("server filter accepted wrong dst ip")
	}
}

func appendDarwinBPFRecord(buf []byte, frame []byte) []byte {
	const hdrlen = 18
	start := len(buf)
	rec := make([]byte, bpfWordAlign(hdrlen+len(frame), darwinBPFAlign))
	binary.NativeEndian.PutUint32(rec[darwinBPFCaplenOff:], uint32(len(frame)))
	binary.NativeEndian.PutUint32(rec[darwinBPFCaplenOff+4:], uint32(len(frame)))
	binary.NativeEndian.PutUint16(rec[darwinBPFHdrlenOff:], hdrlen)
	copy(rec[hdrlen:], frame)
	_ = start
	return append(buf, rec...)
}

func TestNextDarwinBPFRecord(t *testing.T) {
	frames := [][]byte{
		[]byte("frame-one-61-bytes-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"),
		[]byte("f2"),
		make([]byte, 1514),
	}
	var buf []byte
	for _, f := range frames {
		buf = appendDarwinBPFRecord(buf, f)
	}
	off := 0
	for i, want := range frames {
		got, next, ok := nextDarwinBPFRecord(buf, off, len(buf))
		if !ok {
			t.Fatalf("record %d: not ok", i)
		}
		if string(got) != string(want) {
			t.Fatalf("record %d mismatch: len %d want %d", i, len(got), len(want))
		}
		off = next
	}
	if _, _, ok := nextDarwinBPFRecord(buf, off, len(buf)); ok {
		t.Fatal("expected end of buffer")
	}
	// Truncated record must be rejected rather than over-read.
	if _, _, ok := nextDarwinBPFRecord(buf[:30], 0, 30); ok {
		t.Fatal("expected truncated record rejection")
	}
}

func TestParseDarwinRouteGet(t *testing.T) {
	out := `   route to: 203.0.113.7
destination: default
       mask: default
    gateway: 192.168.1.1
  interface: en0
      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>
 recvpipe  sendpipe  ssthresh  rtt,msec    rttvar  hopcount      mtu     expire
       0         0         0         0         0         0      1500         0
`
	iface, gw, hasGW, err := parseDarwinRouteGet(out)
	if err != nil || iface != "en0" || !hasGW || gw != netip.MustParseAddr("192.168.1.1") {
		t.Fatalf("got iface=%q gw=%v hasGW=%v err=%v", iface, gw, hasGW, err)
	}
	v6Out := `   route to: 2001:db8::10
destination: default
       mask: default
    gateway: fe80::1%en0
  interface: en0
      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>
`
	iface, gw, hasGW, err = parseDarwinRouteGet(v6Out)
	if err != nil || iface != "en0" || !hasGW || gw != netip.MustParseAddr("fe80::1") {
		t.Fatalf("v6 route get: iface=%q gw=%v hasGW=%v err=%v", iface, gw, hasGW, err)
	}
	onlink := `   route to: 192.168.1.20
destination: 192.168.1.20
  interface: en1
      flags: <UP,HOST,DONE,LLINFO,WASCLONED,IFSCOPE,IFREF>
`
	iface, _, hasGW, err = parseDarwinRouteGet(onlink)
	if err != nil || iface != "en1" || hasGW {
		t.Fatalf("on-link: iface=%q hasGW=%v err=%v", iface, hasGW, err)
	}
	utun := `   route to: 203.0.113.7
destination: 0.0.0.0
       mask: 128.0.0.0
  interface: utun4
      flags: <UP,DONE,CLONING,STATIC>
`
	iface, _, hasGW, err = parseDarwinRouteGet(utun)
	if err != nil || iface != "utun4" || hasGW {
		t.Fatalf("utun: iface=%q hasGW=%v err=%v", iface, hasGW, err)
	}
	if _, _, _, err := parseDarwinRouteGet("route: writing to routing socket: not in table\n"); err == nil {
		t.Fatal("expected error for missing interface")
	}
}

func TestParseDarwinARP(t *testing.T) {
	ip := netip.MustParseAddr("192.168.1.1")
	mac, ok := parseDarwinARP("? (192.168.1.1) at 0:1c:42:a:0:18 on en0 ifscope [ethernet]\n", ip, "en0")
	if !ok || mac != [6]byte{0x00, 0x1c, 0x42, 0x0a, 0x00, 0x18} {
		t.Fatalf("short-form MAC: ok=%v mac=%x", ok, mac)
	}
	if _, ok := parseDarwinARP("? (192.168.1.1) at a4:83:e7:11:22:33 on en1 ifscope [ethernet]\n", ip, "en0"); ok {
		t.Fatal("should reject entry on other interface")
	}
	if _, ok := parseDarwinARP("? (192.168.1.1) at (incomplete) on en0 ifscope [ethernet]\n", ip, "en0"); ok {
		t.Fatal("should reject incomplete entry")
	}
	if _, ok := parseDarwinARP("192.168.1.1 (192.168.1.1) -- no entry\n", ip, ""); ok {
		t.Fatal("should reject no entry")
	}
	named, ok := parseDarwinARP("router.lan (192.168.1.1) at a4:83:e7:11:22:33 on en0 ifscope permanent [ethernet]\n", ip, "")
	if !ok || named != [6]byte{0xa4, 0x83, 0xe7, 0x11, 0x22, 0x33} {
		t.Fatalf("named entry: ok=%v mac=%x", ok, named)
	}

	ndpOut := `Neighbor                        Linklayer Address  Netif Expire    S Flags
fe80::1%en0                     0:1c:42:a:0:18     en0   23h59m50s S R
fe80::2%en1                     aa:bb:cc:dd:ee:ff  en1   23h59m50s S R
`
	mac, ok = parseDarwinNDP(ndpOut, netip.MustParseAddr("fe80::1"), "en0")
	if !ok || mac != [6]byte{0x00, 0x1c, 0x42, 0x0a, 0x00, 0x18} {
		t.Fatalf("parseDarwinNDP: ok=%v mac=%x", ok, mac)
	}
	if _, ok := parseDarwinNDP(ndpOut, netip.MustParseAddr("fe80::1"), "en1"); ok {
		t.Fatal("parseDarwinNDP should reject wrong interface")
	}
}

func TestParseDarwinNetstatDefaults(t *testing.T) {
	modern := `Routing tables

Internet:
Destination        Gateway            Flags               Netif Expire
default            link#22            UCSg                utun4
default            192.168.1.1        UGScIg                en0
127                127.0.0.1          UCS                   lo0
`
	r := parseDarwinNetstatDefaults(modern)
	if len(r) != 1 || r[0].iface != "en0" || r[0].gateway != netip.MustParseAddr("192.168.1.1") {
		t.Fatalf("modern: %+v", r)
	}
	legacy := `Internet:
Destination        Gateway            Flags        Refs      Use   Netif Expire
default            10.0.0.1           UGSc           58        0     en1
`
	r = parseDarwinNetstatDefaults(legacy)
	if len(r) != 1 || r[0].iface != "en1" || r[0].gateway != netip.MustParseAddr("10.0.0.1") {
		t.Fatalf("legacy: %+v", r)
	}
	v6 := `Internet6:
Destination                       Gateway                         Flags         Netif Expire
default                           fe80::1%en0                     UGcIg           en0
`
	r = parseDarwinNetstatDefaults(v6)
	if len(r) != 1 || r[0].iface != "en0" || r[0].gateway != netip.MustParseAddr("fe80::1") {
		t.Fatalf("v6: %+v", r)
	}
}
