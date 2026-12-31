package dns

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

func TestFakeIPDualStackAndLRU(t *testing.T) {
	pool, err := NewFakeIPPool("198.18.0.0/28", "fc00::/124", 4)
	if err != nil {
		t.Fatal(err)
	}
	a1, ok := pool.Allocate("one.example", TypeA)
	if !ok || !a1.Is4() || a1.String() != "198.18.0.4" {
		t.Fatalf("unexpected a1: %v ok=%v", a1, ok)
	}
	// Idempotent lookup/allocate
	a1b, _ := pool.Allocate("ONE.EXAMPLE.", TypeA)
	if a1b != a1 {
		t.Fatalf("expected same FakeIP for same domain: %v vs %v", a1b, a1)
	}
	if dom, ok := pool.Lookup(a1); !ok || dom != "one.example" {
		t.Fatalf("lookup failed: %q %v", dom, ok)
	}
	if !pool.Contains(a1) {
		t.Fatal("expected Contains true")
	}

	// Allocate beyond maxItems (4) to trigger LRU reuse.
	for _, name := range []string{"two.example", "three.example", "four.example", "five.example"} {
		if _, ok := pool.Allocate(name, TypeA); !ok {
			t.Fatalf("allocate %s failed", name)
		}
	}
	if dom, ok := pool.Lookup(a1); !ok || dom != "five.example" {
		t.Fatalf("expected oldest entry one.example evicted and reused by five.example, got %q ok=%v", dom, ok)
	}

	v6, ok := pool.Allocate("v6.example", TypeAAAA)
	if !ok || !v6.Is6() {
		t.Fatalf("expected IPv6 FakeIP, got %v ok=%v", v6, ok)
	}
	if dom, ok := pool.Lookup(v6); !ok || dom != "v6.example" {
		t.Fatalf("v6 lookup failed: %q %v", dom, ok)
	}
}

func TestSplitDNSEngineBlockFakeIPDirectProxyAndCache(t *testing.T) {
	// Mock direct UDP DNS server.
	directUDP, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer directUDP.Close()
	var directHits atomic.Int32
	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, err := directUDP.ReadFrom(buf)
			if err != nil {
				return
			}
			msg, err := ParseQuery(buf[:n])
			if err != nil {
				continue
			}
			directHits.Add(1)
			resp := BuildAddrResponse(buf[:n], msg, netip.MustParseAddr("114.114.114.114"), 60)
			_, _ = directUDP.WriteTo(resp, addr)
		}
	}()

	// Mock proxy TCP DNS server.
	proxyTCP, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxyTCP.Close()
	var proxyHits atomic.Int32
	go func() {
		for {
			c, err := proxyTCP.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var lb [2]byte
				if _, err := io.ReadFull(conn, lb[:]); err != nil {
					return
				}
				q := make([]byte, binary.BigEndian.Uint16(lb[:]))
				if _, err := io.ReadFull(conn, q); err != nil {
					return
				}
				msg, _ := ParseQuery(q)
				proxyHits.Add(1)
				resp := BuildAddrResponse(q, msg, netip.MustParseAddr("93.184.216.34"), 120)
				binary.BigEndian.PutUint16(lb[:], uint16(len(resp)))
				_, _ = conn.Write(lb[:])
				_, _ = conn.Write(resp)
			}(c)
		}
	}()

	eng, err := NewEngine(Config{
		DirectUpstreams: []string{directUDP.LocalAddr().String()},
		ProxyUpstreams:  []string{proxyTCP.Addr().String()},
		FakeIP:          true,
		FakeIPRange:     "198.18.0.0/15",
		FakeIPRange6:    "fc00::/18",
		DecideDomain: func(dom string) Action {
			switch dom {
			case "ads.example":
				return ActionBlock
			case "cn.example":
				return ActionDirect
			default:
				return ActionProxy
			}
		},
		ProxyDialTCP: func(ctx context.Context, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp4", proxyTCP.Addr().String())
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()

	// 1. Block -> NXDOMAIN
	blockResp, err := eng.Exchange(context.Background(), BuildQuery(1, "ads.example", TypeA))
	if err != nil {
		t.Fatal(err)
	}
	if rcode := binary.BigEndian.Uint16(blockResp[2:4]) & 0x0F; rcode != RCodeNXDomain {
		t.Fatalf("expected NXDOMAIN, got rcode=%d", rcode)
	}

	// 2. Proxy -> FakeIP (zero upstream leak)
	pResp, err := eng.Exchange(context.Background(), BuildQuery(2, "global.example", TypeA))
	if err != nil {
		t.Fatal(err)
	}
	pIPs, _ := ExtractAnswerIPsAndMinTTL(pResp)
	if len(pIPs) != 1 || !eng.FakeIP().Contains(pIPs[0]) {
		t.Fatalf("expected FakeIP answer, got %v", pIPs)
	}
	if proxyHits.Load() != 0 || directHits.Load() != 0 {
		t.Fatalf("FakeIP leaked upstream query: proxy=%d direct=%d", proxyHits.Load(), directHits.Load())
	}

	// 3. Direct -> real direct upstream + TTL cache hit
	dResp1, err := eng.Exchange(context.Background(), BuildQuery(3, "cn.example", TypeA))
	if err != nil {
		t.Fatal(err)
	}
	dIPs, _ := ExtractAnswerIPsAndMinTTL(dResp1)
	if len(dIPs) != 1 || dIPs[0].String() != "114.114.114.114" {
		t.Fatalf("unexpected direct IPs: %v", dIPs)
	}
	dResp2, err := eng.Exchange(context.Background(), BuildQuery(4, "cn.example", TypeA))
	if err != nil {
		t.Fatal(err)
	}
	if binary.BigEndian.Uint16(dResp2[0:2]) != 4 || directHits.Load() != 1 {
		t.Fatalf("expected cached reply with rewritten ID=4 and 1 upstream hit, got id=%d hits=%d",
			binary.BigEndian.Uint16(dResp2[0:2]), directHits.Load())
	}

	// 4. Listen UDP & TCP server
	lnTmp, _ := net.ListenPacket("udp4", "127.0.0.1:0")
	listenAddr := lnTmp.LocalAddr().String()
	_ = lnTmp.Close()
	sctx, scancel := context.WithCancel(context.Background())
	defer scancel()
	go func() { _ = eng.Serve(sctx, listenAddr) }()
	time.Sleep(100 * time.Millisecond)

	uc, err := net.DialTimeout("udp4", listenAddr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer uc.Close()
	_ = uc.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := uc.Write(BuildQuery(7, "cn.example", TypeA)); err != nil {
		t.Fatal(err)
	}
	var rb [1024]byte
	rn, err := uc.Read(rb[:])
	if err != nil || binary.BigEndian.Uint16(rb[:rn][0:2]) != 7 {
		t.Fatalf("UDP server read failed: n=%d err=%v", rn, err)
	}

	// 5. No-FakeIP engine routes proxy query through ProxyDialTCP.
	engNoFake, err := NewEngine(Config{
		DirectUpstreams: []string{directUDP.LocalAddr().String()},
		ProxyUpstreams:  []string{proxyTCP.Addr().String()},
		FakeIP:          false,
		DecideDomain:    func(string) Action { return ActionProxy },
		ProxyDialTCP: func(ctx context.Context, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp4", proxyTCP.Addr().String())
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer engNoFake.Close()
	pr, err := engNoFake.Exchange(context.Background(), BuildQuery(9, "blocked.example", TypeA))
	if err != nil {
		t.Fatal(err)
	}
	p2, _ := ExtractAnswerIPsAndMinTTL(pr)
	if len(p2) != 1 || p2[0].String() != "93.184.216.34" || proxyHits.Load() != 1 {
		t.Fatalf("expected proxied DNS answer 93.184.216.34, got %v hits=%d", p2, proxyHits.Load())
	}
}
