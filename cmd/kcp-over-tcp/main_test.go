package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"kcp-over-tcp/internal/config"
	"kcp-over-tcp/internal/crypto"
	"kcp-over-tcp/internal/faketcp"
	"kcp-over-tcp/internal/httpproxy"
	"kcp-over-tcp/internal/rawlink"
	"kcp-over-tcp/internal/socks5"
	"kcp-over-tcp/internal/stats"
	"kcp-over-tcp/internal/tunnel"
	"kcp-over-tcp/internal/vless"
)

func TestFirewallRulesSubcommand(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := runCLI([]string{
		"firewall-rules",
		"-c", "../../configs/client.example.yaml",
		"--os", "windows",
		"--backend", "netsh",
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("runCLI exit=%d stderr=%s", code, stderr.String())
	}
	out := stdout.String()
	if !strings.Contains(out, `netsh advfirewall firewall add rule name="kcp-over-tcp-in"`) ||
		!strings.Contains(out, "remoteip=203.0.113.10 remoteport=443") {
		t.Fatalf("unexpected firewall-rules output:\n%s", out)
	}

	stdout.Reset()
	stderr.Reset()
	code = runCLI([]string{
		"firewall-rules",
		"-c", "../../configs/client.macos-clash.example.yaml",
		"--os", "darwin",
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("runCLI darwin exit=%d stderr=%s", code, stderr.String())
	}
	darwinOut := stdout.String()
	if !strings.Contains(darwinOut, "pfctl -a com.apple/kcp-over-tcp -f -") ||
		!strings.Contains(darwinOut, "203.0.113.10 port 40443") ||
		!strings.Contains(darwinOut, "203.0.113.20 port 40443") {
		t.Fatalf("unexpected darwin firewall-rules output:\n%s", darwinOut)
	}
}

func TestEndToEndSOCKS5OverFakeTCPKCP(t *testing.T) {
	// 1. Start local TCP and UDP echo servers representing remote Internet targets.
	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("tcp listen: %v", err)
	}
	defer tcpLn.Close()
	go func() {
		for {
			c, err := tcpLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	udpEcho, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("udp listen: %v", err)
	}
	defer udpEcho.Close()
	go func() {
		buf := make([]byte, 65536)
		for {
			n, addr, err := udpEcho.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = udpEcho.WriteTo(buf[:n], addr)
		}
	}()

	// 2. Wire full stack over MockPair with 5% bidirectional packet loss.
	cliLink, srvLink := rawlink.NewMockPair()
	defer srvLink.Close()

	var cDrop, sDrop atomic.Uint64
	cliLink.SetDropFunc(func([]byte) bool { return (cDrop.Add(1)*5)%100 < 5 })
	srvLink.SetDropFunc(func([]byte) bool { return (sDrop.Add(1)*5)%100 < 5 })

	cliEnv := rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       netip.MustParseAddr("192.168.100.10"),
		LocalMAC:      [6]byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x55},
		GatewayMAC:    [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
	}
	srvEnv := rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       netip.MustParseAddr("203.0.113.10"),
		LocalMAC:      [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
	}

	cfg, err := config.Parse([]byte("psk: e2e-test-psk\nserver_addr: 203.0.113.10:443\nlisten_addr: 203.0.113.10:443\n"))
	if err != nil {
		t.Fatalf("config.Parse: %v", err)
	}
	cfg.KCP.Mode = "fast3"

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	counters := &stats.Counters{}

	srvConn, err := faketcp.ListenServer(srvLink, faketcp.ServerConfig{
		Env: srvEnv, ListenPort: 443, PSK: []byte(cfg.PSK), Cipher: cfg.Cipher, VerifyChecksum: true,
		Hooks: faketcp.Hooks{OnTx: counters.AddTx, OnRx: counters.AddRx, OnAuthDrop: counters.IncAuthDrop},
	})
	if err != nil {
		t.Fatalf("ListenServer: %v", err)
	}
	tunSrv, err := tunnel.NewServer(srvConn, cfg, func(stream net.Conn) {
		socks5.HandleServerStream(ctx, stream, 5*time.Second)
	})
	if err != nil {
		t.Fatalf("tunnel.NewServer: %v", err)
	}
	go func() { _ = tunSrv.Serve(ctx) }()
	defer tunSrv.Close()

	mux := faketcp.NewClientMux(cliLink, true)
	defer mux.Close()

	pool, err := tunnel.NewClientPool(func(dctx context.Context) (*faketcp.ClientConn, error) {
		return faketcp.DialClientOnMux(dctx, mux, faketcp.ClientConfig{
			Env: cliEnv, ServerIP: srvEnv.LocalIP, ServerPort: 443,
			PSK: []byte(cfg.PSK), Cipher: cfg.Cipher, VerifyChecksum: true,
		})
	}, cfg, counters.IncReconnect)
	if err != nil {
		t.Fatalf("tunnel.NewClientPool: %v", err)
	}
	defer pool.Close()

	s5 := socks5.NewClientServer("127.0.0.1:0", "", "", pool.OpenStream)
	go func() { _ = s5.Serve(ctx) }()
	defer s5.Close()

	var proxyAddr string
	for i := 0; i < 100; i++ {
		if a := s5.Addr(); a != nil {
			proxyAddr = a.String()
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if proxyAddr == "" {
		t.Fatalf("SOCKS5 proxy did not start")
	}

	// 3. Verify SOCKS5 TCP CONNECT end-to-end
	tcpConn, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial socks5 tcp: %v", err)
	}
	defer tcpConn.Close()
	_, _ = tcpConn.Write([]byte{0x05, 0x01, 0x00})
	var authRep [2]byte
	if _, err := io.ReadFull(tcpConn, authRep[:]); err != nil || authRep[1] != 0x00 {
		t.Fatalf("socks5 auth failed: %v", err)
	}
	tcpTarget := tcpLn.Addr().(*net.TCPAddr)
	req := []byte{0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, byte(tcpTarget.Port >> 8), byte(tcpTarget.Port)}
	_, _ = tcpConn.Write(req)
	var rep [10]byte
	if _, err := io.ReadFull(tcpConn, rep[:]); err != nil || rep[1] != 0x00 {
		t.Fatalf("socks5 CONNECT failed: rep=%v err=%v", rep, err)
	}

	data := make([]byte, 32*1024)
	_, _ = rand.Read(data)
	go func() { _, _ = tcpConn.Write(data) }()
	got := make([]byte, len(data))
	if _, err := io.ReadFull(tcpConn, got); err != nil {
		t.Fatalf("TCP e2e ReadFull: %v", err)
	}
	if !bytes.Equal(got, data) {
		t.Fatalf("TCP e2e data mismatch")
	}

	// 4. Verify SOCKS5 UDP ASSOCIATE end-to-end
	udpCtrl, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial socks5 udp ctrl: %v", err)
	}
	defer udpCtrl.Close()
	_, _ = udpCtrl.Write([]byte{0x05, 0x01, 0x00})
	if _, err := io.ReadFull(udpCtrl, authRep[:]); err != nil || authRep[1] != 0x00 {
		t.Fatalf("socks5 udp auth failed: %v", err)
	}
	_, _ = udpCtrl.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	if _, err := io.ReadFull(udpCtrl, rep[:]); err != nil || rep[1] != 0x00 {
		t.Fatalf("socks5 UDP ASSOCIATE failed: rep=%v err=%v", rep, err)
	}
	relayPort := int(rep[8])<<8 | int(rep[9])
	relayAddr := net.JoinHostPort(net.IP(rep[4:8]).String(), strconv.Itoa(relayPort))

	udpCli, err := net.Dial("udp", relayAddr)
	if err != nil {
		t.Fatalf("dial udp relay %s: %v", relayAddr, err)
	}
	defer udpCli.Close()

	udpMsg := []byte("e2e-udp-through-kcp-over-faketcp")
	dgram, err := socks5.BuildSOCKS5UDPDatagram(nil, udpEcho.LocalAddr().String(), udpMsg)
	if err != nil {
		t.Fatalf("BuildSOCKS5UDPDatagram: %v", err)
	}
	if _, err := udpCli.Write(dgram); err != nil {
		t.Fatalf("udp write: %v", err)
	}
	_ = udpCli.SetReadDeadline(time.Now().Add(3 * time.Second))
	respBuf := make([]byte, 2048)
	n, err := udpCli.Read(respBuf)
	if err != nil {
		t.Fatalf("udp e2e read: %v", err)
	}
	fromAddr, payload, err := socks5.ParseSOCKS5UDPDatagram(respBuf[:n])
	if err != nil {
		t.Fatalf("ParseSOCKS5UDPDatagram: %v", err)
	}
	if fromAddr != udpEcho.LocalAddr().String() || !bytes.Equal(payload, udpMsg) {
		t.Fatalf("udp e2e got (%q, %q), want (%q, %q)", fromAddr, payload, udpEcho.LocalAddr().String(), udpMsg)
	}

	if counters.TxPackets.Load() == 0 || counters.RxPackets.Load() == 0 {
		t.Errorf("expected stats counters > 0, got tx=%d rx=%d", counters.TxPackets.Load(), counters.RxPackets.Load())
	}
}

func TestClashProviderSubcommand(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := runCLI([]string{
		"clash-provider",
		"-c", "../../configs/client.clash-multi.example.yaml",
		"--host", "192.168.1.50",
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("runCLI exit=%d stderr=%s", code, stderr.String())
	}
	out := stdout.String()
	if !strings.Contains(out, "type: vless") || !strings.Contains(out, "server: 192.168.1.50") || !strings.Contains(out, "node-a-faketcp-vless") {
		t.Fatalf("unexpected clash-provider output:\n%s", out)
	}
}

func TestEndToEndVLESSOverFakeTCPKCPTLS(t *testing.T) {
	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpLn.Close()
	go func() {
		for {
			c, err := tcpLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	udpEcho, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udpEcho.Close()
	go func() {
		buf := make([]byte, 65536)
		for {
			n, addr, err := udpEcho.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = udpEcho.WriteTo(buf[:n], addr)
		}
	}()

	cliLink, srvLink := rawlink.NewMockPair()
	defer srvLink.Close()
	var cDrop, sDrop atomic.Uint64
	cliLink.SetDropFunc(func([]byte) bool { return (cDrop.Add(1)*5)%100 < 5 })
	srvLink.SetDropFunc(func([]byte) bool { return (sDrop.Add(1)*5)%100 < 5 })

	cliEnv := rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       netip.MustParseAddr("192.168.1.4"),
		LocalMAC:      [6]byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x55},
		GatewayMAC:    [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
	}
	srvEnv := rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       netip.MustParseAddr("203.0.113.10"),
		LocalMAC:      [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
	}

	cfg, _ := config.Parse([]byte("psk: vless-e2e-psk\nserver_addr: 203.0.113.10:443\nlisten_addr: 203.0.113.10:443\ntls:\n  enabled: true\n"))
	cfg.KCP.Mode = "fast3"
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	srvConn, _ := faketcp.ListenServer(srvLink, faketcp.ServerConfig{
		Env: srvEnv, ListenPort: 443, PSK: []byte(cfg.PSK), Cipher: cfg.Cipher, VerifyChecksum: true,
		TLS: crypto.TLSOptions{Enabled: true, ServerNames: []string{"www.microsoft.com"}},
	})
	tunSrv, _ := tunnel.NewServer(srvConn, cfg, func(stream net.Conn) {
		socks5.HandleServerStream(ctx, stream, 5*time.Second)
	})
	go func() { _ = tunSrv.Serve(ctx) }()
	defer tunSrv.Close()

	mux := faketcp.NewClientMux(cliLink, true)
	defer mux.Close()
	pool, _ := tunnel.NewClientPool(func(dctx context.Context) (*faketcp.ClientConn, error) {
		return faketcp.DialClientOnMux(dctx, mux, faketcp.ClientConfig{
			Env: cliEnv, ServerIP: srvEnv.LocalIP, ServerPort: 443,
			PSK: []byte(cfg.PSK), Cipher: cfg.Cipher, VerifyChecksum: true,
			TLS: crypto.TLSOptions{Enabled: true, SNI: "www.microsoft.com", Fingerprint: "chrome"},
		})
	}, cfg, nil)
	defer pool.Close()

	uuidStr := "11111111-2222-3333-4444-555555555555"
	uuidBytes, _ := config.ParseUUID(uuidStr)
	vs, err := vless.NewServer("127.0.0.1:0", uuidStr, pool.OpenStream)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = vs.Serve(ctx) }()
	defer vs.Close()
	for vs.Addr() == nil {
		time.Sleep(10 * time.Millisecond)
	}

	// 1. VLESS TCP over FakeTCP + KCP + TLS 1.3
	c, err := net.DialTimeout("tcp", vs.Addr().String(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	tcpPort := uint16(tcpLn.Addr().(*net.TCPAddr).Port)
	var hdr bytes.Buffer
	hdr.WriteByte(vless.Version0)
	hdr.Write(uuidBytes[:])
	hdr.WriteByte(0)
	hdr.WriteByte(vless.CmdTCP)
	_ = binary.Write(&hdr, binary.BigEndian, tcpPort)
	hdr.WriteByte(vless.AddrIPv4)
	hdr.Write([]byte{127, 0, 0, 1})

	data := make([]byte, 32*1024)
	_, _ = rand.Read(data)
	_, _ = c.Write(append(hdr.Bytes(), data...))

	var resp [2]byte
	if _, err := io.ReadFull(c, resp[:]); err != nil || resp != [2]byte{0, 0} {
		t.Fatalf("VLESS TCP resp: %v %v", resp, err)
	}
	got := make([]byte, len(data))
	if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, data) {
		t.Fatalf("VLESS TCP e2e mismatch: %v", err)
	}

	// 2. VLESS UDP over FakeTCP + KCP + TLS 1.3
	uc, err := net.DialTimeout("tcp", vs.Addr().String(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer uc.Close()
	udpPort := uint16(udpEcho.LocalAddr().(*net.UDPAddr).Port)
	hdr.Reset()
	hdr.WriteByte(vless.Version0)
	hdr.Write(uuidBytes[:])
	hdr.WriteByte(0)
	hdr.WriteByte(vless.CmdUDP)
	_ = binary.Write(&hdr, binary.BigEndian, udpPort)
	hdr.WriteByte(vless.AddrIPv4)
	hdr.Write([]byte{127, 0, 0, 1})

	udpMsg := []byte("vless-udp-over-faketcp-tls-e2e")
	_ = binary.Write(&hdr, binary.BigEndian, uint16(len(udpMsg)))
	hdr.Write(udpMsg)
	_, _ = uc.Write(hdr.Bytes())

	if _, err := io.ReadFull(uc, resp[:]); err != nil || resp != [2]byte{0, 0} {
		t.Fatalf("VLESS UDP resp: %v %v", resp, err)
	}
	var ulen [2]byte
	if _, err := io.ReadFull(uc, ulen[:]); err != nil {
		t.Fatal(err)
	}
	ugot := make([]byte, binary.BigEndian.Uint16(ulen[:]))
	if _, err := io.ReadFull(uc, ugot); err != nil || !bytes.Equal(ugot, udpMsg) {
		t.Fatalf("VLESS UDP e2e got (%q, %v)", ugot, err)
	}
}

func TestEndToEndMultiNodeHTTPProxyOverFakeTCPKCP(t *testing.T) {
	httpOrigin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("plain-ok:" + r.URL.Path))
	}))
	defer httpOrigin.Close()

	tlsOrigin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("tls-ok:" + r.URL.Path))
	}))
	defer tlsOrigin.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Spin up two independent FakeTCP+KCP server nodes, each exposed on its own local HTTP proxy port.
	type nodeInfo struct {
		name      string
		proxyAddr string
		streams   atomic.Int64
	}
	nodes := []*nodeInfo{
		{name: "node-a"},
		{name: "node-b"},
	}

	for idx, nd := range nodes {
		nd := nd
		cliLink, srvLink := rawlink.NewMockPair()
		defer srvLink.Close()

		srvIP := netip.AddrFrom4([4]byte{203, 0, 113, byte(10 + idx)})
		cliEnv := rawlink.NetEnv{
			InterfaceName: "eth0",
			LocalIP:       netip.AddrFrom4([4]byte{192, 168, 100, byte(10 + idx)}),
			LocalMAC:      [6]byte{0x02, 0x11, 0x22, 0x33, 0x44, byte(0x55 + idx)},
			GatewayMAC:    [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, byte(0xee + idx)},
		}
		srvEnv := rawlink.NetEnv{
			InterfaceName: "eth0",
			LocalIP:       srvIP,
			LocalMAC:      [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, byte(0xee + idx)},
		}

		cfg, err := config.Parse([]byte("psk: http-e2e-psk\nserver_addr: " + srvIP.String() + ":443\nlisten_addr: " + srvIP.String() + ":443\ntls:\n  enabled: true\n"))
		if err != nil {
			t.Fatalf("config.Parse: %v", err)
		}
		cfg.KCP.Mode = "fast3"

		srvConn, err := faketcp.ListenServer(srvLink, faketcp.ServerConfig{
			Env: srvEnv, ListenPort: 443, PSK: []byte(cfg.PSK), Cipher: cfg.Cipher, VerifyChecksum: true,
			TLS: crypto.TLSOptions{Enabled: true, ServerNames: []string{"www.microsoft.com"}},
		})
		if err != nil {
			t.Fatalf("[%s] ListenServer: %v", nd.name, err)
		}
		tunSrv, err := tunnel.NewServer(srvConn, cfg, func(stream net.Conn) {
			nd.streams.Add(1)
			socks5.HandleServerStream(ctx, stream, 5*time.Second)
		})
		if err != nil {
			t.Fatalf("[%s] tunnel.NewServer: %v", nd.name, err)
		}
		go func() { _ = tunSrv.Serve(ctx) }()
		defer tunSrv.Close()

		mux := faketcp.NewClientMux(cliLink, true)
		defer mux.Close()
		pool, err := tunnel.NewClientPool(func(dctx context.Context) (*faketcp.ClientConn, error) {
			return faketcp.DialClientOnMux(dctx, mux, faketcp.ClientConfig{
				Env: cliEnv, ServerIP: srvIP, ServerPort: 443,
				PSK: []byte(cfg.PSK), Cipher: cfg.Cipher, VerifyChecksum: true,
				TLS: crypto.TLSOptions{Enabled: true, SNI: "www.microsoft.com", Fingerprint: "chrome"},
			})
		}, cfg, nil)
		if err != nil {
			t.Fatalf("[%s] NewClientPool: %v", nd.name, err)
		}
		defer pool.Close()

		hp := httpproxy.NewServer("127.0.0.1:0", "", "", pool.OpenStream)
		go func() { _ = hp.Serve(ctx) }()
		defer hp.Close()
		for i := 0; i < 100; i++ {
			if a := hp.Addr(); a != nil {
				nd.proxyAddr = a.String()
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if nd.proxyAddr == "" {
			t.Fatalf("[%s] httpproxy did not start", nd.name)
		}
	}

	if nodes[0].proxyAddr == nodes[1].proxyAddr {
		t.Fatalf("expected distinct HTTP proxy ports per node, both got %s", nodes[0].proxyAddr)
	}

	// Verify each node's local HTTP proxy port routes plain HTTP and HTTPS CONNECT through its own tunnel.
	for _, nd := range nodes {
		pURL, err := url.Parse("http://" + nd.proxyAddr)
		if err != nil {
			t.Fatal(err)
		}
		cli := tlsOrigin.Client()
		tr := cli.Transport.(*http.Transport).Clone()
		tr.Proxy = http.ProxyURL(pURL)
		cli.Transport = tr

		resp, err := cli.Get(httpOrigin.URL + "/" + nd.name)
		if err != nil {
			t.Fatalf("[%s] plain HTTP via proxy: %v", nd.name, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || string(body) != "plain-ok:/"+nd.name {
			t.Fatalf("[%s] plain HTTP got %d %q", nd.name, resp.StatusCode, body)
		}

		resp2, err := cli.Get(tlsOrigin.URL + "/" + nd.name)
		if err != nil {
			t.Fatalf("[%s] HTTPS CONNECT via proxy: %v", nd.name, err)
		}
		body2, _ := io.ReadAll(resp2.Body)
		resp2.Body.Close()
		if resp2.StatusCode != http.StatusOK || string(body2) != "tls-ok:/"+nd.name {
			t.Fatalf("[%s] HTTPS CONNECT got %d %q", nd.name, resp2.StatusCode, body2)
		}

		if nd.streams.Load() < 2 {
			t.Fatalf("[%s] expected traffic on its own server node (>=2 streams), got %d", nd.name, nd.streams.Load())
		}
	}
}

func TestMemLimitParsers(t *testing.T) {
	if got := parseProcMemTotalBytes("MemTotal:        1048576 kB\nMemFree: 500 kB\n"); got != 1024*1024*1024 {
		t.Fatalf("parseProcMemTotalBytes = %d, want 1 GiB", got)
	}
	if got := parseCgroupLimitBytes("max\n"); got != 0 {
		t.Fatalf("parseCgroupLimitBytes(max) = %d, want 0", got)
	}
	if got := parseCgroupLimitBytes("1073741824\n"); got != 1024*1024*1024 {
		t.Fatalf("parseCgroupLimitBytes(1GiB) = %d, want 1 GiB", got)
	}
}

type sharedRouteLink struct {
	rxCh   chan []byte
	doneCh chan struct{}
	txFn   func([]byte) error
	closed atomic.Bool
}

func (l *sharedRouteLink) ZeroCopyReadPacketData() ([]byte, error) {
	if l.closed.Load() {
		return nil, io.EOF
	}
	select {
	case <-l.doneCh:
		return nil, io.EOF
	case pkt := <-l.rxCh:
		return pkt, nil
	}
}

func (l *sharedRouteLink) WritePacketData(data []byte) error {
	if l.closed.Load() {
		return rawlink.ErrLinkClosed
	}
	cp := append([]byte(nil), data...)
	return l.txFn(cp)
}

func (l *sharedRouteLink) Close() error {
	if l.closed.Swap(true) {
		return nil
	}
	close(l.doneCh)
	return nil
}

func TestSharedClientMuxMultipleServers(t *testing.T) {
	httpOrigin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("shared-mux:" + r.URL.Path))
	}))
	defer httpOrigin.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cliEnv := rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       netip.MustParseAddr("192.168.100.10"),
		LocalMAC:      [6]byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x55},
		GatewayMAC:    [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
	}

	srvIPs := [2]netip.Addr{netip.MustParseAddr("203.0.113.10"), netip.MustParseAddr("203.0.113.11")}
	srvLinks := make([]*sharedRouteLink, 2)
	var cliLink *sharedRouteLink
	cliLink = &sharedRouteLink{
		rxCh:   make(chan []byte, 4096),
		doneCh: make(chan struct{}),
		txFn: func(pkt []byte) error {
			if len(pkt) < 34 {
				return nil
			}
			var dst4 [4]byte
			copy(dst4[:], pkt[30:34])
			dst := netip.AddrFrom4(dst4)
			for i, ip := range srvIPs {
				if dst == ip && !srvLinks[i].closed.Load() {
					select {
					case srvLinks[i].rxCh <- pkt:
					default:
					}
					return nil
				}
			}
			return nil
		},
	}
	for i := range srvLinks {
		srvLinks[i] = &sharedRouteLink{
			rxCh:   make(chan []byte, 4096),
			doneCh: make(chan struct{}),
			txFn: func(pkt []byte) error {
				if cliLink.closed.Load() {
					return nil
				}
				select {
				case cliLink.rxCh <- pkt:
				default:
				}
				return nil
			},
		}
		defer srvLinks[i].Close()
	}

	mux := faketcp.NewClientMux(cliLink, true)
	defer mux.Close()

	var proxyAddrs [2]string
	var srvStreams [2]atomic.Int64
	for i := 0; i < 2; i++ {
		i := i
		srvIP := srvIPs[i]
		srvEnv := rawlink.NetEnv{
			InterfaceName: "eth0",
			LocalIP:       srvIP,
			LocalMAC:      [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, byte(0xee + i)},
		}
		cfg, err := config.Parse([]byte("psk: shared-mux-psk\nserver_addr: " + srvIP.String() + ":40443\nlisten_addr: " + srvIP.String() + ":40443\n"))
		if err != nil {
			t.Fatal(err)
		}
		cfg.KCP.Mode = "fast3"
		srvConn, err := faketcp.ListenServer(srvLinks[i], faketcp.ServerConfig{
			Env: srvEnv, ListenPort: 40443, PSK: []byte(cfg.PSK), Cipher: cfg.Cipher, VerifyChecksum: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		tunSrv, err := tunnel.NewServer(srvConn, cfg, func(stream net.Conn) {
			srvStreams[i].Add(1)
			socks5.HandleServerStream(ctx, stream, 5*time.Second)
		})
		if err != nil {
			t.Fatal(err)
		}
		go func() { _ = tunSrv.Serve(ctx) }()
		defer tunSrv.Close()

		pool, err := tunnel.NewClientPool(func(dctx context.Context) (*faketcp.ClientConn, error) {
			return faketcp.DialClientOnMux(dctx, mux, faketcp.ClientConfig{
				Env: cliEnv, ServerIP: srvIP, ServerPort: 40443,
				PSK: []byte(cfg.PSK), Cipher: cfg.Cipher, VerifyChecksum: true,
			})
		}, cfg, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer pool.Close()

		hp := httpproxy.NewServer("127.0.0.1:0", "", "", pool.OpenStream)
		go func() { _ = hp.Serve(ctx) }()
		defer hp.Close()
		for w := 0; w < 100; w++ {
			if a := hp.Addr(); a != nil {
				proxyAddrs[i] = a.String()
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
	}

	for i := 0; i < 2; i++ {
		pURL, _ := url.Parse("http://" + proxyAddrs[i])
		cli := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pURL)}}
		resp, err := cli.Get(httpOrigin.URL + "/ep" + strconv.Itoa(i))
		if err != nil {
			t.Fatalf("ep%d HTTP get: %v", i, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if string(body) != "shared-mux:/ep"+strconv.Itoa(i) {
			t.Fatalf("ep%d got %q", i, body)
		}
		if srvStreams[i].Load() < 1 {
			t.Fatalf("ep%d expected stream on server %d", i, i)
		}
	}
}

func TestEndToEndIPv6TunnelProxyAndFirewallCLI(t *testing.T) {
	// 1. Verify firewall-rules CLI outputs ip6tables rules for IPv6 server/client configs.
	dir := t.TempDir()
	srvCfgPath := filepath.Join(dir, "srv6.yaml")
	if err := os.WriteFile(srvCfgPath, []byte("mode: server\npsk: secret\nlisten_addr: \"[::]:40443\"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := runCLI([]string{"firewall-rules", "-c", srvCfgPath, "--os", "linux", "--backend", "iptables"}, &stdout, &stderr); code != 0 {
		t.Fatalf("firewall-rules v6 server (default share_port) failed (%d): %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "KCP_SHARE_IN") || !strings.Contains(stdout.String(), "ip6tables") {
		t.Fatalf("expected default share_port KCP_SHARE_IN ip6tables rule, got:\n%s", stdout.String())
	}
	stdout.Reset()
	stderr.Reset()
	if code := runCLI([]string{"firewall-rules", "-c", srvCfgPath, "--os", "linux", "--backend", "iptables", "--share-port=false"}, &stdout, &stderr); code != 0 {
		t.Fatalf("firewall-rules v6 server (--share-port=false) failed (%d): %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "ip6tables -t raw -I PREROUTING -p tcp --dport 40443") {
		t.Fatalf("expected legacy ip6tables server rule with --share-port=false, got:\n%s", stdout.String())
	}

	// 2. Full end-to-end HTTP proxy over IPv6 Fake-TCP + TLS camouflage + KCP + smux.
	httpOrigin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ipv6-tunnel-ok:" + r.URL.Path))
	}))
	defer httpOrigin.Close()

	cliLink, srvLink := rawlink.NewMockPair()
	defer srvLink.Close()

	cliEnv := rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       netip.MustParseAddr("2001:db8:1::10"),
		LocalMAC:      [6]byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x55},
		GatewayIP:     netip.MustParseAddr("fe80::1"),
		GatewayMAC:    [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
	}
	srvIP := netip.MustParseAddr("2001:db8:2::20")
	srvEnv := rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       netip.IPv6Unspecified(), // wildcard [::] server
		LocalMAC:      [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
	}

	cfg, err := config.Parse([]byte(`
psk: ipv6-e2e-psk
server_addr: "[2001:db8:2::20]:443"
listen_addr: "[::]:443"
tls:
  enabled: true
  sni: "www.microsoft.com"
  server_names: ["www.microsoft.com"]
kcp:
  mode: fast3
  mtu: 1350
`))
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.Validate("client"); err != nil {
		t.Fatalf("Validate(client v6): %v", err)
	}
	if err := cfg.Validate("server"); err != nil {
		t.Fatalf("Validate(server v6): %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	srvConn, err := faketcp.ListenServer(srvLink, faketcp.ServerConfig{
		Env:            srvEnv,
		ListenPort:     443,
		PSK:            []byte(cfg.PSK),
		Cipher:         cfg.Cipher,
		TLS:            crypto.TLSOptions{Enabled: true, ServerNames: cfg.TLS.ServerNames},
		VerifyChecksum: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	tunSrv, err := tunnel.NewServer(srvConn, cfg, func(stream net.Conn) {
		socks5.HandleServerStream(ctx, stream, 5*time.Second)
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = tunSrv.Serve(ctx) }()
	defer tunSrv.Close()

	mux := faketcp.NewClientMux(cliLink, true)
	defer mux.Close()
	pool, err := tunnel.NewClientPool(func(dctx context.Context) (*faketcp.ClientConn, error) {
		return faketcp.DialClientOnMux(dctx, mux, faketcp.ClientConfig{
			Env:            cliEnv,
			ServerIP:       srvIP,
			ServerPort:     443,
			PSK:            []byte(cfg.PSK),
			Cipher:         cfg.Cipher,
			TLS:            crypto.TLSOptions{Enabled: true, SNI: cfg.TLS.SNI, Fingerprint: cfg.TLS.Fingerprint},
			VerifyChecksum: true,
		})
	}, cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()

	hp := httpproxy.NewServer("127.0.0.1:0", "", "", pool.OpenStream)
	go func() { _ = hp.Serve(ctx) }()
	defer hp.Close()

	var proxyAddr string
	for i := 0; i < 100; i++ {
		if a := hp.Addr(); a != nil {
			proxyAddr = a.String()
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if proxyAddr == "" {
		t.Fatal("HTTP proxy did not start")
	}

	pURL, _ := url.Parse("http://" + proxyAddr)
	httpCli := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pURL)}, Timeout: 5 * time.Second}
	resp, err := httpCli.Get(httpOrigin.URL + "/hello6")
	if err != nil {
		t.Fatalf("HTTP GET over IPv6 tunnel failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "ipv6-tunnel-ok:/hello6" {
		t.Fatalf("unexpected body %q", body)
	}
}

func TestFirewallRulesCLIWithDomainAndDefaultPort(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "cli-domain.yaml")
	raw := `
psk: secret
endpoints:
  - name: local-default
    server_addr: "localhost"
    socks5: { listen: "127.0.0.1:1081" }
  - name: local-custom
    server_addr: "localhost:40443"
    socks5: { listen: "127.0.0.1:1082" }
  - name: ip-default
    server_addr: "203.0.113.10"
    socks5: { listen: "127.0.0.1:1083" }
`
	if err := os.WriteFile(cfgPath, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := runCLI([]string{"firewall-rules", "-c", cfgPath, "--mode", "client", "--os", "linux", "--backend", "iptables"}, &stdout, &stderr); code != 0 {
		t.Fatalf("firewall-rules failed (%d): %s", code, stderr.String())
	}
	out := stdout.String()
	for _, want := range []string{
		"--dport 443 --tcp-flags RST RST -j DROP",
		"--dport 40443 --tcp-flags RST RST -j DROP",
		"-d 203.0.113.10 -p tcp --dport 443 --tcp-flags RST RST -j DROP",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected %q in firewall-rules output:\n%s", want, out)
		}
	}
}

func TestFirewallRulesCLIMultiPortServer(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "srv-multi.yaml")
	raw := `
mode: server
psk: secret
listen_addr: "[::]:443"
listen_ports: [8443, "40000-40001"]
`
	if err := os.WriteFile(cfgPath, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := runCLI([]string{"firewall-rules", "-c", cfgPath, "--os", "linux", "--backend", "nftables"}, &stdout, &stderr); code != 0 {
		t.Fatalf("firewall-rules multi-port share_port failed (%d): %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "tcp dport { 443, 8443, 40000, 40001 } meta mark 0 queue num 4430 bypass") {
		t.Fatalf("unexpected nftables share_port output:\n%s", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := runCLI([]string{"firewall-rules", "-c", cfgPath, "--os", "linux", "--backend", "iptables", "--share-port=false"}, &stdout, &stderr); code != 0 {
		t.Fatalf("firewall-rules multi-port standalone failed (%d): %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "iptables -t raw -I PREROUTING -p tcp -m multiport --dports 443,8443,40000,40001") ||
		!strings.Contains(stdout.String(), "ip6tables -I INPUT -p tcp -m multiport --dports 443,8443,40000,40001") {
		t.Fatalf("unexpected iptables standalone output:\n%s", stdout.String())
	}
}
