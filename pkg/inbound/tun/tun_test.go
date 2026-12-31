//go:build !lite

package tun

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"

	"kot/internal/config"
	"kot/internal/tunnel"
	"kot/internal/tunnelproto"
	"kot/pkg/dns"
	"kot/pkg/routing"
)

type pipePacketDevice struct {
	name string
	mtu  int
	in   chan []byte
	out  chan []byte
	done chan struct{}
}

func newPipePacketDevice() *pipePacketDevice {
	return &pipePacketDevice{
		name: "memtun0",
		mtu:  1500,
		in:   make(chan []byte, 256),
		out:  make(chan []byte, 256),
		done: make(chan struct{}),
	}
}

func (d *pipePacketDevice) Name() string { return d.name }
func (d *pipePacketDevice) MTU() int     { return d.mtu }
func (d *pipePacketDevice) ReadPacket(buf []byte) (int, error) {
	select {
	case <-d.done:
		return 0, io.EOF
	case pkt := <-d.in:
		return copy(buf, pkt), nil
	}
}
func (d *pipePacketDevice) WritePacket(pkt []byte) error {
	cp := make([]byte, len(pkt))
	copy(cp, pkt)
	select {
	case <-d.done:
		return io.EOF
	case d.out <- cp:
		return nil
	}
}
func (d *pipePacketDevice) Close() error {
	select {
	case <-d.done:
	default:
		close(d.done)
	}
	return nil
}

func TestTUNStackTCPFakeIPAndDNSHijack(t *testing.T) {
	dnsEng, err := dns.NewEngine(dns.Config{
		FakeIP:       true,
		FakeIPRange:  "198.18.0.0/15",
		DecideDomain: func(string) dns.Action { return dns.ActionProxy },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer dnsEng.Close()

	rt, err := routing.NewRouter(config.RoutingConfig{Mode: "rule"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	bal := routing.NewBalancer("auto", []routing.EndpointHandle{{
		Name:   "mock",
		Status: func() tunnel.EndpointStatus { return tunnel.EndpointStatus{Name: "mock", HealthySlots: 1, SRTTMs: 12, EffectiveMbps: 300} },
		OpenStream: func(ctx context.Context) (net.Conn, error) {
			c1, c2 := net.Pipe()
			go func() {
				defer c2.Close()
				_, target, err := tunnelproto.ReadStreamHeader(c2)
				if err != nil {
					return
				}
				buf := make([]byte, 128)
				n, err := c2.Read(buf)
				if err != nil {
					return
				}
				_, _ = c2.Write([]byte("tun-proxy:" + target + ":" + string(buf[:n])))
			}()
			return c1, nil
		},
	}})
	disp := &routing.Dispatcher{Router: rt, Balancer: bal, DNS: dnsEng, Sniff: false}

	dev := newPipePacketDevice()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	st, err := NewStackWithDevice(ctx, dev, StackConfig{Dispatcher: disp})
	if err != nil {
		t.Fatalf("NewStackWithDevice: %v", err)
	}
	defer st.Close()

	// Build a second gVisor stack acting as the host OS network stack wired to dev.
	cliStack := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	defer cliStack.Close()
	cliEP := channel.New(256, 1500, "")
	if e := cliStack.CreateNIC(1, cliEP); e != nil {
		t.Fatalf("cli CreateNIC: %s", e)
	}
	cliAddr := tcpip.AddrFrom4([4]byte{198, 18, 0, 1})
	if e := cliStack.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: cliAddr.WithPrefix(),
	}, stack.AddressProperties{}); e != nil {
		t.Fatalf("cli AddProtocolAddress: %s", e)
	}
	cliStack.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})

	// Bridge cliEP <-> dev
	go func() {
		for {
			pkt := cliEP.ReadContext(ctx)
			if pkt == nil {
				return
			}
			v := pkt.ToView()
			cp := make([]byte, v.Size())
			copy(cp, v.AsSlice())
			v.Release()
			pkt.DecRef()
			select {
			case dev.in <- cp:
			case <-ctx.Done():
				return
			}
		}
	}()
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case pkt, ok := <-dev.out:
				if !ok {
					return
				}
				pb := stack.NewPacketBuffer(stack.PacketBufferOptions{
					Payload: buffer.MakeWithData(pkt),
				})
				cliEP.InjectInbound(ipv4.ProtocolNumber, pb)
				pb.DecRef()
			}
		}
	}()

	// 1. Send UDP DNS query to 198.18.0.2:53 through TUN -> expect FakeIP answer.
	dnsConn, err := gonet.DialUDP(cliStack, nil, &tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFrom4([4]byte{198, 18, 0, 2}),
		Port: 53,
	}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("gonet.DialUDP DNS: %v", err)
	}
	defer dnsConn.Close()
	_ = dnsConn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := dnsConn.Write(dns.BuildQuery(0x1234, "demo.example.com", dns.TypeA)); err != nil {
		t.Fatalf("DNS write: %v", err)
	}
	dnsResp := make([]byte, 512)
	dn, err := dnsConn.Read(dnsResp)
	if err != nil {
		t.Fatalf("DNS read: %v", err)
	}
	ips, _ := dns.ExtractAnswerIPsAndMinTTL(dnsResp[:dn])
	if len(ips) != 1 || !dnsEng.FakeIP().Contains(ips[0]) || binary.BigEndian.Uint16(dnsResp[:2]) != 0x1234 {
		t.Fatalf("unexpected FakeIP DNS response: %v id=0x%x", ips, binary.BigEndian.Uint16(dnsResp[:2]))
	}
	fakeIP := ips[0].As4()

	// 2. Dial TCP to the returned FakeIP:443 -> gVisor terminates locally -> Dispatcher
	//    reverse-maps FakeIP -> "demo.example.com:443" -> mock proxy stream!
	tcpConn, err := gonet.DialContextTCP(ctx, cliStack, tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFrom4(fakeIP),
		Port: 443,
	}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("gonet.DialContextTCP: %v", err)
	}
	defer tcpConn.Close()
	_ = tcpConn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := tcpConn.Write([]byte("hi-tun")); err != nil {
		t.Fatalf("TCP write: %v", err)
	}
	got, err := io.ReadAll(tcpConn)
	if err != nil && !bytes.Contains(got, []byte("tun-proxy:demo.example.com:443:hi-tun")) {
		t.Fatalf("TCP read: %q err=%v", got, err)
	}
	if string(got) != "tun-proxy:demo.example.com:443:hi-tun" {
		t.Fatalf("unexpected TUN TCP response: %q (fakeIP=%s)", got, netip.AddrFrom4(fakeIP))
	}
}

func TestWindowsTUNHelpers(t *testing.T) {
	if got := maskStringV4(30); got != "255.255.255.252" {
		t.Fatalf("maskStringV4(30) = %q", got)
	}
	if got := maskStringV4(24); got != "255.255.255.0" {
		t.Fatalf("maskStringV4(24) = %q", got)
	}
	if got := tunPeerDNSAddress(netip.MustParsePrefix("198.18.0.1/30")); got != "198.18.0.2" {
		t.Fatalf("tunPeerDNSAddress = %q", got)
	}
	if got := tunPeerDNSAddress(netip.MustParsePrefix("172.19.0.1/30")); got != "172.19.0.2" {
		t.Fatalf("tunPeerDNSAddress custom = %q", got)
	}

	bypass := collectWindowsBypassPrefixes(
		[]netip.Addr{
			netip.MustParseAddr("198.51.100.10"),
			netip.MustParseAddr("127.0.0.1"),
			netip.MustParseAddr("2001:db8::1"),
		},
		[]string{"192.168.1.5/24", "198.51.100.10/32", "0.0.0.0/0", "10.0.0.1"},
	)
	want := []string{"198.51.100.10/32", "192.168.1.0/24", "10.0.0.1/32"}
	if len(bypass) != len(want) {
		t.Fatalf("bypass mismatch: got=%v want=%v", bypass, want)
	}
	for i := range want {
		if bypass[i] != want[i] {
			t.Fatalf("bypass[%d]=%q want %q", i, bypass[i], want[i])
		}
	}

	cands := wintunSearchCandidates("/custom/wintun.dll", "/opt/kot/kot.exe", "/tmp/wd")
	if len(cands) != 4 || cands[0] != "/custom/wintun.dll" || cands[3] != "wintun.dll" {
		t.Fatalf("unexpected search candidates: %v", cands)
	}
}

func TestDarwinTUNHelpers(t *testing.T) {
	svcs := parseDarwinNetworkServices("An asterisk (*) denotes that a network service is disabled.\nWi-Fi\n*Bluetooth PAN\nUSB 10/100/1000 LAN\n")
	if len(svcs) != 2 || svcs[0] != "Wi-Fi" || svcs[1] != "USB 10/100/1000 LAN" {
		t.Fatalf("unexpected darwin services: %v", svcs)
	}
	empty := parseDarwinDNSServers("There aren't any DNS Servers set on Wi-Fi.\n")
	if len(empty) != 1 || empty[0] != "Empty" {
		t.Fatalf("expected Empty DNS slice, got %v", empty)
	}
	dnsList := parseDarwinDNSServers("192.168.1.1\n223.5.5.5\n")
	if len(dnsList) != 2 || dnsList[0] != "192.168.1.1" || dnsList[1] != "223.5.5.5" {
		t.Fatalf("unexpected darwin DNS list: %v", dnsList)
	}
}
