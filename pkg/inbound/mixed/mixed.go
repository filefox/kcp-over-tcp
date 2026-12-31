// Package mixed implements a single-port adaptive inbound multiplexing
// SOCKS5 (TCP+UDP), SOCKS4/4a, HTTP/1.1 (+CONNECT), and optional VLESS v0
// onto a shared routing.Dispatcher.
package mixed

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"kot/internal/config"
	"kot/internal/proxyutil"
	"kot/internal/socks5"
	"kot/internal/tunnelproto"
	"kot/internal/vless"
	"kot/pkg/routing"
)

// Config configures a single-port Mixed inbound server.
type Config struct {
	ListenAddr string
	Username   string
	Password   string
	UUID       string // optional: enables VLESS v0 detection on leading byte 0x00
	Dispatcher *routing.Dispatcher
	OnError    func(dir string, err error)
}

// Server listens on a single TCP port and demultiplexes SOCKS5, SOCKS4/4a,
// HTTP/CONNECT, and optional VLESS v0 by inspecting the first byte.
type Server struct {
	cfg     Config
	hasUUID bool
	uuid    [16]byte
	tcp     proxyutil.TCPListener
	httpTr  *http.Transport
}

// NewServer constructs a Mixed Server.
func NewServer(cfg Config) (*Server, error) {
	if cfg.Dispatcher == nil {
		return nil, errors.New("mixed: dispatcher is required")
	}
	s := &Server{cfg: cfg}
	if strings.TrimSpace(cfg.UUID) != "" {
		u, err := config.ParseUUID(cfg.UUID)
		if err != nil {
			return nil, err
		}
		s.uuid = u
		s.hasUUID = true
	}
	s.httpTr = &http.Transport{
		DisableCompression: true,
		ForceAttemptHTTP2:  false,
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			c1, c2 := net.Pipe()
			go func() {
				defer c2.Close()
				_ = s.cfg.Dispatcher.HandleTCP(ctx, c2, addr)
			}()
			return c1, nil
		},
	}
	return s, nil
}

func (s *Server) Addr() net.Addr { return s.tcp.Addr() }

func (s *Server) Serve(ctx context.Context) error {
	return s.tcp.Serve(ctx, s.cfg.ListenAddr, s.handleConn)
}

func (s *Server) Close() error {
	if s.httpTr != nil {
		s.httpTr.CloseIdleConnections()
	}
	return s.tcp.Close()
}

func (s *Server) handleConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	br := bufio.NewReaderSize(conn, 4096)
	_ = conn.SetReadDeadline(time.Now().Add(15 * time.Second))
	first, err := br.Peek(1)
	if err != nil || len(first) == 0 {
		return
	}
	bc := proxyutil.NewBufferedConn(conn, br)
	switch first[0] {
	case 0x05:
		s.handleSOCKS5(ctx, bc)
	case 0x04:
		s.handleSOCKS4(ctx, bc)
	case 0x00:
		if s.hasUUID {
			s.handleVLESS(ctx, br, conn)
		}
	default:
		if isASCIIUpper(first[0]) {
			s.handleHTTP(ctx, br, conn)
		}
	}
}

func isASCIIUpper(b byte) bool { return b >= 'A' && b <= 'Z' }

func (s *Server) needAuth() bool {
	return s.cfg.Username != "" || s.cfg.Password != ""
}

func (s *Server) handleSOCKS5(ctx context.Context, conn net.Conn) {
	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil || hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(conn, methods); err != nil {
		return
	}
	want := byte(0x00)
	if s.needAuth() {
		want = 0x02
	}
	ok := false
	for _, m := range methods {
		if m == want {
			ok = true
			break
		}
	}
	if !ok {
		_, _ = conn.Write([]byte{0x05, 0xFF})
		return
	}
	if _, err := conn.Write([]byte{0x05, want}); err != nil {
		return
	}
	if want == 0x02 {
		var vl [2]byte
		if _, err := io.ReadFull(conn, vl[:]); err != nil || vl[0] != 0x01 {
			_, _ = conn.Write([]byte{0x01, 0x01})
			return
		}
		uBuf := make([]byte, vl[1])
		if _, err := io.ReadFull(conn, uBuf); err != nil {
			return
		}
		var pl [1]byte
		if _, err := io.ReadFull(conn, pl[:]); err != nil {
			return
		}
		pBuf := make([]byte, pl[0])
		if _, err := io.ReadFull(conn, pBuf); err != nil {
			return
		}
		if !proxyutil.CheckBasicCredentials(string(uBuf), string(pBuf), s.cfg.Username, s.cfg.Password) {
			_, _ = conn.Write([]byte{0x01, 0x01})
			return
		}
		if _, err := conn.Write([]byte{0x01, 0x00}); err != nil {
			return
		}
	}

	var req [3]byte
	if _, err := io.ReadFull(conn, req[:]); err != nil || req[0] != 0x05 {
		return
	}
	target, err := tunnelproto.ReadAddress(conn)
	if err != nil {
		_ = writeS5Reply(conn, 0x08, "0.0.0.0:0")
		return
	}
	_ = conn.SetReadDeadline(time.Time{})
	switch req[1] {
	case 0x01: // CONNECT
		if err := writeS5Reply(conn, 0x00, "0.0.0.0:0"); err != nil {
			return
		}
		if err := s.cfg.Dispatcher.HandleTCP(ctx, conn, target); err != nil && s.cfg.OnError != nil {
			s.cfg.OnError("socks5:"+target, err)
		}
	case 0x03: // UDP ASSOCIATE
		s.handleSOCKS5UDP(ctx, conn)
	default:
		_ = writeS5Reply(conn, 0x07, "0.0.0.0:0")
	}
}

func writeS5Reply(w io.Writer, rep byte, bindAddr string) error {
	buf := make([]byte, 0, 3+260)
	buf = append(buf, 0x05, rep, 0x00)
	var err error
	buf, err = tunnelproto.EncodeAddress(buf, bindAddr)
	if err != nil {
		return err
	}
	_, err = w.Write(buf)
	return err
}

func (s *Server) handleSOCKS5UDP(ctx context.Context, tcpConn net.Conn) {
	bindIP := net.IPv4(127, 0, 0, 1)
	if ta, ok := tcpConn.LocalAddr().(*net.TCPAddr); ok && ta.IP != nil {
		if ip4 := ta.IP.To4(); ip4 != nil {
			bindIP = ip4
		} else {
			bindIP = ta.IP
		}
	}
	uc, err := net.ListenUDP("udp", &net.UDPAddr{IP: bindIP, Port: 0})
	if err != nil {
		_ = writeS5Reply(tcpConn, 0x01, "0.0.0.0:0")
		return
	}
	defer uc.Close()
	if err := writeS5Reply(tcpConn, 0x00, uc.LocalAddr().String()); err != nil {
		return
	}
	var expectedIP netip.Addr
	if ta, ok := tcpConn.RemoteAddr().(*net.TCPAddr); ok && ta.IP != nil {
		if ip, ok := netip.AddrFromSlice(ta.IP); ok {
			expectedIP = ip.Unmap()
		}
	}
	var clientAddr atomic.Pointer[net.UDPAddr]
	var outBuf [65536]byte
	var outMu sync.Mutex
	relay := s.cfg.Dispatcher.NewUDPRelay(ctx, func(srcAddr string, payload []byte) {
		ca := clientAddr.Load()
		if ca == nil {
			return
		}
		outMu.Lock()
		dg, err := socks5.BuildSOCKS5UDPDatagram(outBuf[:0], srcAddr, payload)
		if err == nil {
			_, _ = uc.WriteToUDP(dg, ca)
		}
		outMu.Unlock()
	})
	defer relay.Close()

	// Monitor TCP control connection closure.
	done := make(chan struct{})
	go func() {
		defer close(done)
		var b [1]byte
		for {
			if _, err := tcpConn.Read(b[:]); err != nil {
				_ = uc.Close()
				return
			}
		}
	}()
	buf := make([]byte, 65536)
	for {
		n, raddr, err := uc.ReadFromUDP(buf)
		if err != nil {
			break
		}
		if expectedIP.IsValid() {
			if rip, ok := netip.AddrFromSlice(raddr.IP); ok && rip.Unmap() != expectedIP {
				continue
			}
		}
		target, payload, err := socks5.ParseSOCKS5UDPDatagram(buf[:n])
		if err != nil {
			continue
		}
		cp := *raddr
		clientAddr.Store(&cp)
		_ = relay.WriteTo(target, payload)
	}
	<-done
}

func (s *Server) handleSOCKS4(ctx context.Context, conn net.Conn) {
	var hdr [8]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil || hdr[0] != 0x04 || hdr[1] != 0x01 {
		_, _ = conn.Write([]byte{0x00, 0x5B, 0, 0, 0, 0, 0, 0})
		return
	}
	port := binary.BigEndian.Uint16(hdr[2:4])
	ip := net.IPv4(hdr[4], hdr[5], hdr[6], hdr[7]).To4()
	if _, err := readCString(conn, 256); err != nil { // USERID
		return
	}
	host := ip.String()
	// SOCKS4a: 0.0.0.x (x != 0) means domain name follows USERID.
	if ip[0] == 0 && ip[1] == 0 && ip[2] == 0 && ip[3] != 0 {
		dom, err := readCString(conn, 256)
		if err != nil || dom == "" {
			_, _ = conn.Write([]byte{0x00, 0x5B, 0, 0, 0, 0, 0, 0})
			return
		}
		host = dom
	}
	if _, err := conn.Write([]byte{0x00, 0x5A, hdr[2], hdr[3], hdr[4], hdr[5], hdr[6], hdr[7]}); err != nil {
		return
	}
	_ = conn.SetReadDeadline(time.Time{})
	target := net.JoinHostPort(host, strconv.Itoa(int(port)))
	if err := s.cfg.Dispatcher.HandleTCP(ctx, conn, target); err != nil && s.cfg.OnError != nil {
		s.cfg.OnError("socks4:"+target, err)
	}
}

func readCString(r io.Reader, maxLen int) (string, error) {
	var out []byte
	var b [1]byte
	for len(out) < maxLen {
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return "", err
		}
		if b[0] == 0 {
			return string(out), nil
		}
		out = append(out, b[0])
	}
	return "", errors.New("mixed: cstring too long")
}

func (s *Server) handleVLESS(ctx context.Context, br *bufio.Reader, conn net.Conn) {
	req, err := vless.ReadRequest(br, s.uuid)
	if err != nil {
		return
	}
	if _, err := conn.Write([]byte{vless.Version0, 0x00}); err != nil {
		return
	}
	_ = conn.SetReadDeadline(time.Time{})
	switch req.Cmd {
	case vless.CmdTCP:
		if err := s.cfg.Dispatcher.HandleTCP(ctx, proxyutil.NewBufferedConn(conn, br), req.Target); err != nil && s.cfg.OnError != nil {
			s.cfg.OnError("vless:"+req.Target, err)
		}
	case vless.CmdUDP:
		var wmu sync.Mutex
		relay := s.cfg.Dispatcher.NewUDPRelay(ctx, func(_ string, payload []byte) {
			var lenBuf [2]byte
			binary.BigEndian.PutUint16(lenBuf[:], uint16(len(payload)))
			wmu.Lock()
			_, _ = conn.Write(lenBuf[:])
			_, _ = conn.Write(payload)
			wmu.Unlock()
		})
		defer relay.Close()
		var lenBuf [2]byte
		buf := make([]byte, tunnelproto.MaxUDPPayload)
		for {
			_ = conn.SetReadDeadline(time.Now().Add(60 * time.Second))
			if _, err := io.ReadFull(br, lenBuf[:]); err != nil {
				return
			}
			n := int(binary.BigEndian.Uint16(lenBuf[:]))
			if n > tunnelproto.MaxUDPPayload {
				return
			}
			if _, err := io.ReadFull(br, buf[:n]); err != nil {
				return
			}
			_ = relay.WriteTo(req.Target, buf[:n])
		}
	}
}

func (s *Server) checkHTTPAuth(req *http.Request) bool {
	if !s.needAuth() {
		return true
	}
	auth := req.Header.Get("Proxy-Authorization")
	scheme, enc, ok := strings.Cut(auth, " ")
	if !ok || !strings.EqualFold(strings.TrimSpace(scheme), "basic") {
		return false
	}
	dec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(enc))
	if err != nil {
		return false
	}
	u, p, ok := strings.Cut(string(dec), ":")
	if !ok {
		return false
	}
	return proxyutil.CheckBasicCredentials(u, p, s.cfg.Username, s.cfg.Password)
}

func (s *Server) handleHTTP(ctx context.Context, br *bufio.Reader, conn net.Conn) {
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	_ = conn.SetReadDeadline(time.Time{})
	defer req.Body.Close()
	if !s.checkHTTPAuth(req) {
		_, _ = conn.Write([]byte("HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"kot\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
		return
	}
	if req.Method == http.MethodConnect {
		target := req.Host
		if target == "" {
			target = req.URL.Host
		}
		if _, _, err := net.SplitHostPort(target); err != nil {
			target = net.JoinHostPort(strings.Trim(target, "[]"), "443")
		}
		_, _ = conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
		if err := s.cfg.Dispatcher.HandleTCP(ctx, proxyutil.NewBufferedConn(conn, br), target); err != nil && s.cfg.OnError != nil {
			s.cfg.OnError("http-connect:"+target, err)
		}
		return
	}
	if req.URL.Scheme == "" {
		req.URL.Scheme = "http"
	}
	if req.URL.Host == "" {
		req.URL.Host = req.Host
	}
	req.RequestURI = ""
	req.Header.Del("Proxy-Authorization")
	req.Header.Del("Proxy-Connection")
	req = req.WithContext(ctx)
	resp, err := s.httpTr.RoundTrip(req)
	if err != nil {
		_, _ = conn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
		return
	}
	defer resp.Body.Close()
	_ = resp.Write(conn)
}
