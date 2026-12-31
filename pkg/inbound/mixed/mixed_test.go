package mixed

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/url"
	"testing"
	"time"

	"kot/internal/config"
	"kot/internal/socks5"
	"kot/internal/tunnel"
	"kot/internal/tunnelproto"
	"kot/internal/vless"
	"kot/pkg/routing"
)

func TestMixedAllFourProtocolsSinglePort(t *testing.T) {
	// Local HTTP origin server.
	httpLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer httpLn.Close()
	httpSrv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("origin:" + r.URL.Path))
	})}
	go func() { _ = httpSrv.Serve(httpLn) }()
	defer httpSrv.Close()

	// Local UDP echo server.
	udpEcho, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udpEcho.Close()
	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, err := udpEcho.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = udpEcho.WriteTo(append([]byte("uecho:"), buf[:n]...), addr)
		}
	}()

	const testUUID = "11111111-2222-3333-4444-555555555555"
	rt, _ := NewRouterForTest()
	bal := routing.NewBalancer("auto", []routing.EndpointHandle{{
		Name:   "mock",
		Status: func() tunnel.EndpointStatus { return tunnel.EndpointStatus{Name: "mock", HealthySlots: 1, SRTTMs: 10, EffectiveMbps: 100} },
		OpenStream: func(ctx context.Context) (net.Conn, error) {
			c1, c2 := net.Pipe()
			go func() {
				defer c2.Close()
				_, target, err := tunnelproto.ReadStreamHeader(c2)
				if err != nil {
					return
				}
				_, _ = c2.Write([]byte("proxied:" + target))
			}()
			return c1, nil
		},
		OpenDatagram: func(ctx context.Context) (tunnelproto.DatagramSession, error) {
			return nil, tunnelproto.ErrDatagramUnsupported
		},
	}})
	disp := &routing.Dispatcher{Router: rt, Balancer: bal, Sniff: false}
	ms, err := NewServer(Config{ListenAddr: "127.0.0.1:0", UUID: testUUID, Dispatcher: disp})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = ms.Serve(ctx) }()
	for i := 0; i < 40 && ms.Addr() == nil; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	addr := ms.Addr().String()

	// 1. HTTP forward proxy
	pu, _ := url.Parse("http://" + addr)
	cli := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu)}, Timeout: 3 * time.Second}
	resp, err := cli.Get("http://" + httpLn.Addr().String() + "/ok-http")
	if err != nil {
		t.Fatalf("HTTP proxy failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "origin:/ok-http" {
		t.Fatalf("HTTP body = %q", body)
	}

	// 2. SOCKS5 CONNECT (direct loopback) + UDP ASSOCIATE
	c5, err := net.DialTimeout("tcp4", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c5.Close()
	_, _ = c5.Write([]byte{0x05, 0x01, 0x00})
	var s5a [2]byte
	if _, err := io.ReadFull(c5, s5a[:]); err != nil || s5a[1] != 0x00 {
		t.Fatalf("SOCKS5 auth failed: %v %x", err, s5a)
	}
	req5 := []byte{0x05, 0x01, 0x00}
	req5, _ = tunnelproto.EncodeAddress(req5, httpLn.Addr().String())
	_, _ = c5.Write(req5)
	var rep5 [10]byte
	if _, err := io.ReadFull(c5, rep5[:]); err != nil || rep5[1] != 0x00 {
		t.Fatalf("SOCKS5 CONNECT failed: %v %x", err, rep5)
	}
	_, _ = c5.Write([]byte("GET /s5 HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"))
	s5Resp, _ := io.ReadAll(c5)
	if len(s5Resp) == 0 {
		t.Fatal("empty SOCKS5 HTTP response")
	}

	// SOCKS5 UDP ASSOCIATE
	cu, err := net.DialTimeout("tcp4", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer cu.Close()
	_, _ = cu.Write([]byte{0x05, 0x01, 0x00})
	_, _ = io.ReadFull(cu, s5a[:])
	_, _ = cu.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	var repU [10]byte
	if _, err := io.ReadFull(cu, repU[:]); err != nil || repU[1] != 0x00 {
		t.Fatalf("SOCKS5 UDP ASSOCIATE failed: %v %x", err, repU)
	}
	bndPort := binary.BigEndian.Uint16(repU[8:10])
	uc, _ := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(bndPort)})
	defer uc.Close()
	dg, _ := socks5.BuildSOCKS5UDPDatagram(nil, udpEcho.LocalAddr().String(), []byte("ping-u"))
	_, _ = uc.Write(dg)
	_ = uc.SetReadDeadline(time.Now().Add(2 * time.Second))
	ub := make([]byte, 1500)
	un, err := uc.Read(ub)
	if err != nil {
		t.Fatalf("SOCKS5 UDP echo failed: %v", err)
	}
	_, upay, err := socks5.ParseSOCKS5UDPDatagram(ub[:un])
	if err != nil || string(upay) != "uecho:ping-u" {
		t.Fatalf("SOCKS5 UDP payload = %q err=%v", upay, err)
	}

	// 3. SOCKS4a CONNECT
	c4, err := net.DialTimeout("tcp4", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c4.Close()
	p4 := make([]byte, 0, 32)
	p4 = append(p4, 0x04, 0x01, 0x01, 0xBB, 0, 0, 0, 1, 0) // 443, 0.0.0.1, empty userid
	p4 = append(p4, "socks4.example"...)
	p4 = append(p4, 0)
	_, _ = c4.Write(p4)
	var rep4 [8]byte
	if _, err := io.ReadFull(c4, rep4[:]); err != nil || rep4[1] != 0x5A {
		t.Fatalf("SOCKS4a failed: %v %x", err, rep4)
	}
	s4Data, _ := io.ReadAll(c4)
	if string(s4Data) != "proxied:socks4.example:443" {
		t.Fatalf("SOCKS4a payload = %q", s4Data)
	}

	// 4. VLESS v0 TCP
	cv, err := net.DialTimeout("tcp4", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer cv.Close()
	uBytes, _ := config.ParseUUID(testUUID)
	vreq := []byte{vless.Version0}
	vreq = append(vreq, uBytes[:]...)
	vreq = append(vreq, 0x00, vless.CmdTCP, 0x01, 0xBB, vless.AddrDomain, byte(len("vless.example")))
	vreq = append(vreq, "vless.example"...)
	_, _ = cv.Write(vreq)
	vbr := bufio.NewReader(cv)
	var vr [2]byte
	if _, err := io.ReadFull(vbr, vr[:]); err != nil || vr[0] != 0 || vr[1] != 0 {
		t.Fatalf("VLESS resp hdr failed: %v %x", err, vr)
	}
	vData, _ := io.ReadAll(vbr)
	if string(vData) != "proxied:vless.example:443" {
		t.Fatalf("VLESS payload = %q", vData)
	}
}

func NewRouterForTest() (*routing.Router, error) {
	return routing.NewRouter(config.RoutingConfig{Mode: "rule"}, nil)
}
