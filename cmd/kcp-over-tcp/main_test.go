package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"kcp-over-tcp/internal/config"
	"kcp-over-tcp/internal/faketcp"
	"kcp-over-tcp/internal/rawlink"
	"kcp-over-tcp/internal/socks5"
	"kcp-over-tcp/internal/stats"
	"kcp-over-tcp/internal/tunnel"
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
		LocalIP:       [4]byte{192, 168, 100, 10},
		LocalMAC:      [6]byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x55},
		GatewayMAC:    [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
	}
	srvEnv := rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       [4]byte{203, 0, 113, 10},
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
