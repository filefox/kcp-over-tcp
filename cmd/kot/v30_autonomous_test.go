package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"kot/internal/config"
	"kot/internal/stats"
	"kot/internal/tunnel"
	"kot/internal/tunnelproto"
	"kot/pkg/dns"
	"kot/pkg/routing"
)

func startLocalTCPEcho(t *testing.T, prefix string) (addr string, closeFn func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 1024)
				n, err := conn.Read(buf)
				if err != nil || n == 0 {
					return
				}
				_, _ = conn.Write(append([]byte(prefix), buf[:n]...))
			}(c)
		}
	}()
	return ln.Addr().String(), func() {
		_ = ln.Close()
		<-done
	}
}

func startLocalDNSResponder(t *testing.T, ip netip.Addr) (addr string, closeFn func()) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 2048)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			msg, err := dns.ParseQuery(buf[:n])
			if err != nil {
				continue
			}
			resp := dns.BuildAddrResponse(buf[:n], msg, ip, 60)
			_, _ = pc.WriteTo(resp, from)
		}
	}()
	return pc.LocalAddr().String(), func() {
		_ = pc.Close()
		<-done
	}
}

func pickFreeAddr(t *testing.T, network string) string {
	t.Helper()
	if strings.HasPrefix(network, "udp") {
		pc, err := net.ListenPacket(network, "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := pc.LocalAddr().String()
		_ = pc.Close()
		return addr
	}
	ln, err := net.Listen(network, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func TestAutonomousMixedDNSRouterBalancerAndStatus(t *testing.T) {
	echoAddr, stopEcho := startLocalTCPEcho(t, "DIRECT:")
	defer stopEcho()
	_, echoPortStr, _ := net.SplitHostPort(echoAddr)
	dnsUpstream, stopDNS := startLocalDNSResponder(t, netip.MustParseAddr("127.0.0.1"))
	defer stopDNS()

	mixedAddr := pickFreeAddr(t, "tcp")
	dnsListenAddr := pickFreeAddr(t, "udp")

	var slowHits, fastHits atomic.Int32
	openProxyStream := func(tag string, counter *atomic.Int32) func(context.Context) (net.Conn, error) {
		return func(_ context.Context) (net.Conn, error) {
			counter.Add(1)
			c1, c2 := net.Pipe()
			go func() {
				defer c2.Close()
				cmd, target, err := tunnelproto.ReadStreamHeader(c2)
				if err != nil || cmd != tunnelproto.CmdTCP {
					return
				}
				buf := make([]byte, 256)
				n, err := c2.Read(buf)
				if err != nil {
					return
				}
				_, _ = c2.Write([]byte("PROXY(" + tag + "->" + target + "):" + string(buf[:n])))
			}()
			return c1, nil
		}
	}

	rawYAML := []byte(`
mode: client
psk: "0123456789abcdef0123456789abcdef"
mixed:
  listen: "` + mixedAddr + `"
dns:
  enabled: true
  listen: "` + dnsListenAddr + `"
  fake_ip: true
  fake_ip_range: "198.18.0.0/24"
  direct:
    - "` + dnsUpstream + `"
routing:
  mode: rule
  balancer: auto
  builtin_rules: false
  direct_domains:
    - "direct.local"
  block_domains:
    - "ads.local"
endpoints:
  - name: slow-ep
    server_addr: "198.51.100.10:443"
  - name: fast-ep
    server_addr: "198.51.100.20:443"
`)
	cfg, err := config.Parse(rawYAML)
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.Validate("client"); err != nil {
		t.Fatal(err)
	}

	logger := log.New(io.Discard, "", 0)
	rt := newClientRuntime(cfg, "", false, "", &stats.Counters{}, logger)
	rt.errCh = make(chan error, 8)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Seed endpoints with mock handles so balancer scoring picks fast-ep.
	rt.resolved = []*resolvedClientEndpoint{
		{ep: cfg.ResolvedEndpoints()[0], rawServerAddr: "198.51.100.10:443", serverIP: netip.MustParseAddr("198.51.100.10"), serverPort: 443},
		{ep: cfg.ResolvedEndpoints()[1], rawServerAddr: "198.51.100.20:443", serverIP: netip.MustParseAddr("198.51.100.20"), serverPort: 443},
	}
	if err := rt.startAutonomousServices(ctx); err != nil {
		t.Fatalf("startAutonomousServices: %v", err)
	}
	defer rt.closeAutonomousServices()

	rt.balancer.Update("auto", []routing.EndpointHandle{
		{
			Name:       "slow-ep",
			OpenStream: openProxyStream("slow-ep", &slowHits),
			Status: func() tunnel.EndpointStatus {
				return tunnel.EndpointStatus{Name: "slow-ep", HealthySlots: 1, SRTTMs: 180, LossPct: 8, EffectiveMbps: 50}
			},
		},
		{
			Name:       "fast-ep",
			OpenStream: openProxyStream("fast-ep", &fastHits),
			Status: func() tunnel.EndpointStatus {
				return tunnel.EndpointStatus{Name: "fast-ep", HealthySlots: 1, SRTTMs: 32, LossPct: 0, EffectiveMbps: 500}
			},
		},
	})

	// Wait briefly for Mixed & DNS listeners.
	time.Sleep(80 * time.Millisecond)

	// 1. DNS FakeIP query for proxy domain.
	dc, err := net.DialTimeout("udp", dnsListenAddr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer dc.Close()
	_ = dc.SetDeadline(time.Now().Add(2 * time.Second))
	q := dns.BuildQuery(0x1234, "proxy.example", dns.TypeA)
	if _, err := dc.Write(q); err != nil {
		t.Fatal(err)
	}
	var respBuf [512]byte
	n, err := dc.Read(respBuf[:])
	if err != nil {
		t.Fatalf("dns read: %v", err)
	}
	ips, _ := dns.ExtractAnswerIPsAndMinTTL(respBuf[:n])
	if len(ips) != 1 || !netip.MustParsePrefix("198.18.0.0/24").Contains(ips[0]) {
		t.Fatalf("expected FakeIP in 198.18.0.0/24, got %v", ips)
	}
	fakeIP := ips[0].String()

	// 2. HTTP CONNECT through Mixed inbound targeting FakeIP -> should reverse-lookup proxy.example and hit fast-ep.
	hc, err := net.DialTimeout("tcp", mixedAddr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = hc.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.WriteString(hc, "CONNECT "+fakeIP+":443 HTTP/1.1\r\nHost: "+fakeIP+":443\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(hc)
	statusLine, err := br.ReadString('\n')
	if err != nil || !strings.Contains(statusLine, "200") {
		t.Fatalf("CONNECT status=%q err=%v", statusLine, err)
	}
	_, _ = br.ReadString('\n')
	if _, err := io.WriteString(hc, "hi"); err != nil {
		t.Fatal(err)
	}
	gotProxy, err := io.ReadAll(br)
	_ = hc.Close()
	if err != nil || string(gotProxy) != "PROXY(fast-ep->proxy.example:443):hi" {
		t.Fatalf("proxy relay got %q err=%v", gotProxy, err)
	}
	if fastHits.Load() != 1 || slowHits.Load() != 0 {
		t.Fatalf("expected fast-ep selected (fast=%d slow=%d)", fastHits.Load(), slowHits.Load())
	}

	// 3. HTTP CONNECT targeting direct.local -> resolved via direct DNS (127.0.0.1) -> local TCP echo.
	hc2, err := net.DialTimeout("tcp", mixedAddr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = hc2.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.WriteString(hc2, "CONNECT direct.local:"+echoPortStr+" HTTP/1.1\r\nHost: direct.local:"+echoPortStr+"\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	br2 := bufio.NewReader(hc2)
	status2, err := br2.ReadString('\n')
	if err != nil || !strings.Contains(status2, "200") {
		t.Fatalf("direct CONNECT status=%q err=%v", status2, err)
	}
	_, _ = br2.ReadString('\n')
	if _, err := io.WriteString(hc2, "ping"); err != nil {
		t.Fatal(err)
	}
	gotDirect, err := io.ReadAll(br2)
	_ = hc2.Close()
	if err != nil || !bytes.Equal(gotDirect, []byte("DIRECT:ping")) {
		t.Fatalf("direct relay got %q err=%v", gotDirect, err)
	}

	// 4. Reload router to flip direct.local -> BLOCK and verify NXDOMAIN + status.json JSON shape.
	newCfg := *cfg
	newCfg.Routing.BlockDomains = append([]string{"direct.local"}, cfg.Routing.BlockDomains...)
	newCfg.Routing.DirectDomains = nil
	newCfg.Routing.Balancer = "fallback"
	rt.stateMu.Lock()
	rt.cfg = &newCfg
	rt.stateMu.Unlock()
	rt.updateAutonomousOnReload(&newCfg)

	qBlk := dns.BuildQuery(0x5555, "direct.local", dns.TypeA)
	blkResp, err := rt.dnsEng.Exchange(ctx, qBlk)
	if err != nil || len(blkResp) < 12 || uint16(blkResp[3]&0x0f) != dns.RCodeNXDomain {
		t.Fatalf("expected NXDOMAIN after reload, got err=%v rcode=%d", err, blkResp[3]&0x0f)
	}
	// Also exercise blocked TCP connection through Mixed so BlockCount increments.
	hc3, err := net.DialTimeout("tcp", mixedAddr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = hc3.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = io.WriteString(hc3, "CONNECT direct.local:443 HTTP/1.1\r\nHost: direct.local:443\r\n\r\n")
	_, _ = io.ReadAll(hc3)
	_ = hc3.Close()

	snap := rt.buildStatusSnapshot()
	js, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	var decoded struct {
		Routing routingStatusSnapshot `json:"routing"`
	}
	if err := json.Unmarshal(js, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Routing.Balancer != "fallback" || decoded.Routing.ProxyCount < 1 || decoded.Routing.DirectCount < 1 || decoded.Routing.BlockCount < 1 {
		t.Fatalf("unexpected /status.json routing block: %+v", decoded.Routing)
	}
}
