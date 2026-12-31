package routing

import (
	"bytes"
	"compress/zlib"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/hkdf"

	"kot/internal/config"
	"kot/internal/tunnel"
	"kot/internal/tunnelproto"
)

func buildTestTLSClientHello(sni string, withRecordHdr bool) []byte {
	sniBody := make([]byte, 0, 5+len(sni))
	sniBody = binary.BigEndian.AppendUint16(sniBody, uint16(3+len(sni)))
	sniBody = append(sniBody, 0x00)
	sniBody = binary.BigEndian.AppendUint16(sniBody, uint16(len(sni)))
	sniBody = append(sniBody, sni...)

	ext := make([]byte, 0, 4+len(sniBody))
	ext = binary.BigEndian.AppendUint16(ext, 0x0000)
	ext = binary.BigEndian.AppendUint16(ext, uint16(len(sniBody)))
	ext = append(ext, sniBody...)

	var body []byte
	body = append(body, 0x03, 0x03)
	body = append(body, make([]byte, 32)...) // random
	body = append(body, 0x00)               // empty sid
	body = binary.BigEndian.AppendUint16(body, 2)
	body = binary.BigEndian.AppendUint16(body, 0x1301)
	body = append(body, 0x01, 0x00)
	body = binary.BigEndian.AppendUint16(body, uint16(len(ext)))
	body = append(body, ext...)

	hs := make([]byte, 0, 4+len(body))
	hs = append(hs, 0x01, byte(len(body)>>16), byte(len(body)>>8), byte(len(body)))
	hs = append(hs, body...)
	if !withRecordHdr {
		return hs
	}
	rec := make([]byte, 0, 5+len(hs))
	rec = append(rec, 0x16, 0x03, 0x01)
	rec = binary.BigEndian.AppendUint16(rec, uint16(len(hs)))
	return append(rec, hs...)
}

func buildTestQUICInitial(sni string) []byte {
	ch := buildTestTLSClientHello(sni, false)
	dcid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	initSec := hkdf.Extract(sha256.New, dcid, quicSaltV1)
	cliSec, _ := quicExpandLabel(initSec, "client in", 32)
	key, _ := quicExpandLabel(cliSec, "quic key", 16)
	iv, _ := quicExpandLabel(cliSec, "quic iv", 12)
	hpKey, _ := quicExpandLabel(cliSec, "quic hp", 16)

	var frames []byte
	frames = append(frames, 0x06, 0x00) // CRYPTO offset 0
	frames = append(frames, byte(0x40|(len(ch)>>8)), byte(len(ch)))
	frames = append(frames, ch...)
	for len(frames) < 128 {
		frames = append(frames, 0x00) // PADDING
	}

	var pkt []byte
	pkt = append(pkt, 0xC0) // Initial, 1-byte PN
	pkt = binary.BigEndian.AppendUint32(pkt, 0x00000001)
	pkt = append(pkt, byte(len(dcid)))
	pkt = append(pkt, dcid...)
	pkt = append(pkt, 0x00, 0x00) // scidLen=0, tokLen=0
	pl := 1 + len(frames) + 16
	pkt = append(pkt, byte(0x40|(pl>>8)), byte(pl))
	pnOff := len(pkt)
	pkt = append(pkt, 0x01) // PN=1
	aadLen := len(pkt)

	var nonce [12]byte
	copy(nonce[:], iv)
	nonce[11] ^= 0x01
	blk, _ := aes.NewCipher(key)
	aead, _ := cipher.NewGCM(blk)
	pkt = aead.Seal(pkt, nonce[:], frames, pkt[:aadLen])

	hpBlk, _ := aes.NewCipher(hpKey)
	var mask [16]byte
	hpBlk.Encrypt(mask[:], pkt[pnOff+4:pnOff+20])
	pkt[0] ^= mask[0] & 0x0F
	pkt[pnOff] ^= mask[1]
	return pkt
}

func TestSniffersTCPAndQUIC(t *testing.T) {
	// 1. TLS SNI sniff without losing bytes
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	chRec := buildTestTLSClientHello("api.github.com", true)
	go func() { _, _ = c1.Write(chRec) }()
	host, proto, wrapped := SniffTCP(c2, time.Second)
	if host != "api.github.com" || proto != "tls" {
		t.Fatalf("TLS sniff got host=%q proto=%q", host, proto)
	}
	got := make([]byte, len(chRec))
	if _, err := io.ReadFull(wrapped, got); err != nil || !bytes.Equal(got, chRec) {
		t.Fatalf("wrapped conn did not replay full TLS bytes: err=%v", err)
	}

	// 2. HTTP Host sniff
	h1, h2 := net.Pipe()
	defer h1.Close()
	defer h2.Close()
	httpReq := []byte("GET /hello HTTP/1.1\r\nHost: example.org:8080\r\n\r\n")
	go func() { _, _ = h1.Write(httpReq) }()
	host, proto, wrappedH := SniffTCP(h2, time.Second)
	if host != "example.org" || proto != "http" {
		t.Fatalf("HTTP sniff got host=%q proto=%q", host, proto)
	}
	gotH := make([]byte, len(httpReq))
	if _, err := io.ReadFull(wrappedH, gotH); err != nil || !bytes.Equal(gotH, httpReq) {
		t.Fatalf("wrapped HTTP conn mismatch: err=%v", err)
	}

	// 3. QUIC v1 Initial SNI sniff
	qPkt := buildTestQUICInitial("www.cloudflare.com")
	qHost, qProto := SniffUDP(qPkt)
	if qHost != "www.cloudflare.com" || qProto != "quic" {
		t.Fatalf("QUIC sniff got host=%q proto=%q", qHost, qProto)
	}
}

func TestTrieSRSAndRouterModes(t *testing.T) {
	// Build a minimal valid SRS v1 binary rule-set in memory.
	var raw bytes.Buffer
	var vb [10]byte
	writeUV := func(v uint64) {
		n := binary.PutUvarint(vb[:], v)
		raw.Write(vb[:n])
	}
	writeUV(1)    // 1 rule
	raw.WriteByte(0) // default rule
	raw.WriteByte(1) // domain_suffix
	writeUV(1)
	s := "custom-direct.example"
	writeUV(uint64(len(s)))
	raw.WriteString(s)
	raw.WriteByte(6) // ip_cidr
	writeUV(1)
	raw.WriteByte(4)
	raw.Write([]byte{203, 0, 113, 0})
	raw.WriteByte(24)
	raw.WriteByte(0xFF) // end rule

	var srs bytes.Buffer
	srs.Write([]byte{'S', 'R', 'S', 1})
	zw := zlib.NewWriter(&srs)
	_, _ = zw.Write(raw.Bytes())
	_ = zw.Close()

	srsPath := filepath.Join(t.TempDir(), "test.srs")
	if err := os.WriteFile(srsPath, srs.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := config.RoutingConfig{
		Mode: "rule",
		RuleSets: []config.RuleSetConfig{
			{Tag: "local-rs", Path: srsPath, Action: "DIRECT"},
		},
		Rules: []string{"DOMAIN,pinned.example,PROXY:jp"},
	}
	rt, err := NewRouter(cfg, []string{"198.51.100.10:443", "node.secret.example:443"})
	if err != nil {
		t.Fatal(err)
	}
	// Anti-loop always wins even in global mode.
	if dec := rt.Decide("node.secret.example", netip.Addr{}, 443); dec.Action != ActionDirect {
		t.Fatalf("expected anti-loop DIRECT for server domain, got %+v", dec)
	}
	if dec := rt.Decide("", netip.MustParseAddr("198.51.100.10"), 443); dec.Action != ActionDirect {
		t.Fatalf("expected anti-loop DIRECT for server IP, got %+v", dec)
	}
	if dec := rt.Decide("sub.custom-direct.example", netip.Addr{}, 443); dec.Action != ActionDirect {
		t.Fatalf("expected SRS suffix match DIRECT, got %+v", dec)
	}
	if dec := rt.Decide("", netip.MustParseAddr("203.0.113.42"), 443); dec.Action != ActionDirect {
		t.Fatalf("expected SRS CIDR match DIRECT, got %+v", dec)
	}
	if dec := rt.Decide("pinned.example", netip.Addr{}, 443); dec.Action != ActionProxy || dec.Endpoint != "jp" {
		t.Fatalf("expected explicit PROXY:jp, got %+v", dec)
	}
	if dec := rt.Decide("www.baidu.com", netip.Addr{}, 443); dec.Action != ActionDirect {
		t.Fatalf("expected builtin CN DIRECT, got %+v", dec)
	}
	if dec := rt.Decide("doubleclick.net", netip.Addr{}, 443); dec.Action != ActionBlock {
		t.Fatalf("expected builtin ad BLOCK, got %+v", dec)
	}
	if dec := rt.Decide("github.com", netip.Addr{}, 443); dec.Action != ActionProxy {
		t.Fatalf("expected default PROXY, got %+v", dec)
	}

	// Reload into global mode: anti-loop stays DIRECT, CN becomes PROXY.
	cfg.Mode = "global"
	if err := rt.Reload(cfg, []string{"198.51.100.10:443"}); err != nil {
		t.Fatal(err)
	}
	if dec := rt.Decide("www.baidu.com", netip.Addr{}, 443); dec.Action != ActionProxy {
		t.Fatalf("expected global mode PROXY, got %+v", dec)
	}
	if dec := rt.Decide("", netip.MustParseAddr("198.51.100.10"), 443); dec.Action != ActionDirect {
		t.Fatalf("expected anti-loop DIRECT in global mode, got %+v", dec)
	}
}

func TestBalancerScoringAndFailover(t *testing.T) {
	var failFirst atomic.Bool
	failFirst.Store(false)
	var picked string
	hFast := EndpointHandle{
		Name: "fast-jp",
		Status: func() tunnel.EndpointStatus {
			return tunnel.EndpointStatus{Name: "fast-jp", HealthySlots: 1, SRTTMs: 45, LossPct: 0.5, EffectiveMbps: 500}
		},
		OpenStream: func(ctx context.Context) (net.Conn, error) {
			if failFirst.Load() {
				return nil, errors.New("boom")
			}
			c1, _ := net.Pipe()
			picked = "fast-jp"
			return c1, nil
		},
	}
	hSlow := EndpointHandle{
		Name: "slow-us",
		Status: func() tunnel.EndpointStatus {
			return tunnel.EndpointStatus{Name: "slow-us", HealthySlots: 1, SRTTMs: 180, LossPct: 10.0, EffectiveMbps: 40}
		},
		OpenStream: func(ctx context.Context) (net.Conn, error) {
			c1, _ := net.Pipe()
			picked = "slow-us"
			return c1, nil
		},
	}
	bal := NewBalancer("auto", []EndpointHandle{hSlow, hFast})
	c, name, err := bal.OpenStream(context.Background(), "")
	if err != nil || name != "fast-jp" || picked != "fast-jp" {
		t.Fatalf("expected fast-jp selected, got %q (%q) err=%v", name, picked, err)
	}
	_ = c.Close()

	// Trigger failure on fast-jp and verify immediate failover to slow-us.
	failFirst.Store(true)
	c2, name2, err := bal.OpenStream(context.Background(), "")
	if err != nil || name2 != "slow-us" {
		t.Fatalf("expected failover to slow-us, got %q err=%v", name2, err)
	}
	_ = c2.Close()

	snap := bal.Snapshot()
	if snap.Selected != "slow-us" || len(snap.Scores) != 2 {
		t.Fatalf("unexpected balancer snapshot: %+v", snap)
	}
}

func TestDispatcherTCPAndUDP(t *testing.T) {
	// Local direct TCP echo.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	// Mock proxy stream server echoing "proxy:" + target + ":" + payload.
	bal := NewBalancer("auto", []EndpointHandle{{
		Name:   "mock",
		Status: func() tunnel.EndpointStatus { return tunnel.EndpointStatus{Name: "mock", HealthySlots: 1, SRTTMs: 20, EffectiveMbps: 200} },
		OpenStream: func(ctx context.Context) (net.Conn, error) {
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
				_, _ = c2.Write([]byte("proxy:" + target + ":" + string(buf[:n])))
			}()
			return c1, nil
		},
		OpenDatagram: func(ctx context.Context) (tunnelproto.DatagramSession, error) {
			return nil, tunnelproto.ErrDatagramUnsupported
		},
	}})

	rt, _ := NewRouter(config.RoutingConfig{
		Mode:         "rule",
		BlockDomains: []string{"blocked.test"},
	}, nil)
	disp := &Dispatcher{Router: rt, Balancer: bal, Sniff: true}

	// 1. Direct loopback TCP
	d1, d2 := net.Pipe()
	go func() {
		defer d2.Close()
		_ = disp.HandleTCP(context.Background(), d2, ln.Addr().String())
	}()
	_, _ = d1.Write([]byte("hello-direct"))
	out := make([]byte, 12)
	if _, err := io.ReadFull(d1, out); err != nil || string(out) != "hello-direct" {
		t.Fatalf("direct TCP failed: %q err=%v", out, err)
	}
	_ = d1.Close()

	// 2. Proxy domain TCP
	p1, p2 := net.Pipe()
	go func() {
		defer p2.Close()
		_ = disp.HandleTCP(context.Background(), p2, "example.com:443")
	}()
	_, _ = p1.Write([]byte("ping"))
	got, err := io.ReadAll(p1)
	if err != nil || string(got) != "proxy:example.com:443:ping" {
		t.Fatalf("proxy TCP failed: %q err=%v", got, err)
	}
	_ = p1.Close()

	// 3. Block domain closes immediately
	b1, b2 := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer b2.Close()
		_ = disp.HandleTCP(context.Background(), b2, "blocked.test:443")
	}()
	<-done
	_ = b1.Close()
	if rt.DirectCount.Load() != 1 || rt.ProxyCount.Load() != 1 || rt.BlockCount.Load() != 1 {
		t.Fatalf("unexpected router counts: d=%d p=%d b=%d", rt.DirectCount.Load(), rt.ProxyCount.Load(), rt.BlockCount.Load())
	}
}

func TestBalancerGroupAndMultiNodePolicySelection(t *testing.T) {
	mkHandle := func(name, group string, srtt int32) EndpointHandle {
		return EndpointHandle{
			Name:  name,
			Group: group,
			Status: func() tunnel.EndpointStatus {
				return tunnel.EndpointStatus{Name: name, HealthySlots: 1, SRTTMs: srtt, EffectiveMbps: 100}
			},
			OpenStream: func(context.Context) (net.Conn, error) {
				c1, c2 := net.Pipe()
				_ = c2.Close()
				return c1, nil
			},
		}
	}
	bal := NewBalancer("auto", []EndpointHandle{
		mkHandle("hk-fast", "HK", 30),
		mkHandle("us-slow", "US", 190),
		mkHandle("us-fast", "US", 140),
		mkHandle("jp-mid", "JP", 80),
	})

	// 1. Default auto selects globally fastest (hk-fast).
	c, picked, err := bal.OpenStream(context.Background(), "")
	if err != nil || picked != "hk-fast" {
		t.Fatalf("default auto picked %q err=%v, want hk-fast", picked, err)
	}
	_ = c.Close()

	// 2. Group selector @US selects fastest node inside US group (us-fast, not hk-fast or us-slow).
	c, picked, err = bal.OpenStream(context.Background(), "@US")
	if err != nil || picked != "us-fast" {
		t.Fatalf("@US picked %q err=%v, want us-fast", picked, err)
	}
	_ = c.Close()

	// 3. Explicit node selector pins jp-mid.
	c, picked, err = bal.OpenStream(context.Background(), "jp-mid")
	if err != nil || picked != "jp-mid" {
		t.Fatalf("jp-mid picked %q err=%v, want jp-mid", picked, err)
	}
	_ = c.Close()

	// 4. Pipe-separated list picks best among listed candidates.
	c, picked, err = bal.OpenStream(context.Background(), "us-slow|jp-mid")
	if err != nil || picked != "jp-mid" {
		t.Fatalf("us-slow|jp-mid picked %q err=%v, want jp-mid", picked, err)
	}
	_ = c.Close()

	// 5. Router parses PROXY:@US cleanly from rule_sets and rules.
	rt, err := NewRouter(config.RoutingConfig{
		Mode: "rule",
		Rules: []string{
			"DOMAIN-SUFFIX,openai.com,PROXY:@US",
			"DOMAIN-SUFFIX,netflix.com,PROXY:jp-mid",
		},
	}, nil)
	if err != nil {
		t.Fatalf("NewRouter: %v", err)
	}
	if dec := rt.Decide("chat.openai.com", netip.Addr{}, 443); dec.Action != ActionProxy || dec.Endpoint != "@US" {
		t.Fatalf("expected PROXY:@US for openai, got %+v", dec)
	}
	if dec := rt.Decide("www.netflix.com", netip.Addr{}, 443); dec.Action != ActionProxy || dec.Endpoint != "jp-mid" {
		t.Fatalf("expected PROXY:jp-mid for netflix, got %+v", dec)
	}
}
