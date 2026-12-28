package vless

import (
	"bufio"
	"context"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"syscall"

	"kcp-over-tcp/internal/config"
	"kcp-over-tcp/internal/socks5"
)

const (
	Version0 byte = 0x00

	CmdTCP byte = 0x01
	CmdUDP byte = 0x02

	AddrIPv4   byte = 0x01
	AddrDomain byte = 0x02
	AddrIPv6   byte = 0x03
)

var (
	ErrInvalidVersion = errors.New("unsupported VLESS version")
	ErrInvalidUUID    = errors.New("VLESS UUID mismatch")
	ErrUnsupportedCmd = errors.New("unsupported VLESS command")
	ErrInvalidAddr    = errors.New("invalid VLESS address type")
	ErrInvalidDomain  = errors.New("invalid VLESS domain name")
)

func isValidDomainBytes(dom []byte) bool {
	if len(dom) == 0 || len(dom) > 255 {
		return false
	}
	for _, b := range dom {
		if b <= 0x20 || b >= 0x7f || b == '[' || b == ']' || b == ':' || b == '/' || b == '\\' {
			return false
		}
	}
	return true
}

var copyBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 64*1024)
		return &b
	},
}

type Callbacks struct {
	OnStreamOpen  func()
	OnStreamClose func()
	OnError       func(dir string, err error)
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) {
	return b.r.Read(p)
}

func (b *bufferedConn) CloseWrite() error {
	if cw, ok := b.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return b.Conn.Close()
}

func relayConn(a, b net.Conn, onErr func(string, error)) {
	var wg sync.WaitGroup
	wg.Add(2)
	cp := func(dir string, dst, src net.Conn) {
		defer wg.Done()
		bp := copyBufPool.Get().(*[]byte)
		_, err := io.CopyBuffer(dst, src, *bp)
		copyBufPool.Put(bp)
		if err != nil && !errors.Is(err, io.EOF) && onErr != nil {
			onErr(dir, err)
		}
		if err != nil && !errors.Is(err, io.EOF) {
			if errors.Is(err, syscall.ECONNRESET) {
				if rc, ok := dst.(interface{ CloseWithReset() error }); ok {
					_ = rc.CloseWithReset()
					return
				}
			}
			_ = dst.Close()
			return
		}
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = dst.Close()
		}
	}
	go cp("vless<-tunnel", a, b)
	go cp("tunnel<-vless", b, a)
	wg.Wait()
}

type Request struct {
	Cmd    byte
	Target string
}

// ReadRequest parses a standard VLESS v0 request header from r and validates the 16-byte UUID.
func ReadRequest(r io.Reader, expectedUUID [16]byte) (*Request, error) {
	var hdr [18]byte // 1B ver + 16B uuid + 1B addonsLen
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	if hdr[0] != Version0 {
		return nil, fmt.Errorf("%w: 0x%02x", ErrInvalidVersion, hdr[0])
	}
	if subtle.ConstantTimeCompare(hdr[1:17], expectedUUID[:]) != 1 {
		return nil, ErrInvalidUUID
	}
	addonsLen := int(hdr[17])
	if addonsLen > 0 {
		if _, err := io.CopyN(io.Discard, r, int64(addonsLen)); err != nil {
			return nil, err
		}
	}

	var cmdPortAtyp [4]byte // 1B cmd + 2B port + 1B addrType
	if _, err := io.ReadFull(r, cmdPortAtyp[:]); err != nil {
		return nil, err
	}
	cmd := cmdPortAtyp[0]
	if cmd != CmdTCP && cmd != CmdUDP {
		return nil, fmt.Errorf("%w: 0x%02x", ErrUnsupportedCmd, cmd)
	}
	port := binary.BigEndian.Uint16(cmdPortAtyp[1:3])
	atyp := cmdPortAtyp[3]

	var host string
	switch atyp {
	case AddrIPv4:
		var ip [4]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return nil, err
		}
		host = net.IP(ip[:]).String()
	case AddrDomain:
		var ln [1]byte
		if _, err := io.ReadFull(r, ln[:]); err != nil {
			return nil, err
		}
		dom := make([]byte, ln[0])
		if _, err := io.ReadFull(r, dom); err != nil {
			return nil, err
		}
		if !isValidDomainBytes(dom) {
			return nil, ErrInvalidDomain
		}
		host = string(dom)
	case AddrIPv6:
		var ip [16]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return nil, err
		}
		host = net.IP(ip[:]).String()
	default:
		return nil, fmt.Errorf("%w: 0x%02x", ErrInvalidAddr, atyp)
	}

	return &Request{
		Cmd:    cmd,
		Target: net.JoinHostPort(host, strconv.Itoa(int(port))),
	}, nil
}

// Server accepts standard VLESS v0 TCP & UDP connections (compatible with OpenClash/Mihomo/Xray)
// and forwards them over the multiplexed Fake-TCP KCP tunnel.
type Server struct {
	listenAddr string
	uuid       [16]byte
	openStream func(ctx context.Context) (net.Conn, error)
	cb         Callbacks

	mu       sync.Mutex
	listener net.Listener
	closed   bool
}

func NewServer(listenAddr, uuidStr string, openStream func(ctx context.Context) (net.Conn, error), cb ...Callbacks) (*Server, error) {
	u, err := config.ParseUUID(uuidStr)
	if err != nil {
		return nil, err
	}
	s := &Server{
		listenAddr: listenAddr,
		uuid:       u,
		openStream: openStream,
	}
	if len(cb) > 0 {
		s.cb = cb[0]
	}
	return s, nil
}

func (s *Server) Addr() net.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.listener == nil {
		return nil
	}
	return s.listener.Addr()
}

func (s *Server) Serve(ctx context.Context) error {
	ln, err := net.Listen("tcp", s.listenAddr)
	if err != nil {
		return err
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = ln.Close()
		return nil
	}
	s.listener = ln
	s.mu.Unlock()

	go func() {
		<-ctx.Done()
		_ = s.Close()
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			s.mu.Lock()
			closed := s.closed
			s.mu.Unlock()
			if closed || ctx.Err() != nil {
				return nil
			}
			return err
		}
		go s.handleConn(ctx, conn)
	}
}

func (s *Server) Close() error {
	s.mu.Lock()
	s.closed = true
	ln := s.listener
	s.mu.Unlock()
	if ln != nil {
		return ln.Close()
	}
	return nil
}

func (s *Server) handleConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()

	br := bufio.NewReaderSize(conn, 4096)
	req, err := ReadRequest(br, s.uuid)
	if err != nil {
		return
	}

	stream, err := s.openStream(ctx)
	if err != nil {
		if s.cb.OnError != nil {
			s.cb.OnError("vless-open", err)
		}
		return
	}
	if s.cb.OnStreamOpen != nil {
		s.cb.OnStreamOpen()
	}
	defer func() {
		_ = stream.Close()
		if s.cb.OnStreamClose != nil {
			s.cb.OnStreamClose()
		}
	}()

	switch req.Cmd {
	case CmdTCP:
		if err := socks5.WriteStreamHeader(stream, socks5.CmdTCP, req.Target); err != nil {
			return
		}
		// Send VLESS v0 response header [version=0x00, addonsLen=0x00].
		if _, err := conn.Write([]byte{Version0, 0x00}); err != nil {
			return
		}
		relayConn(&bufferedConn{Conn: conn, r: br}, stream, s.cb.OnError)

	case CmdUDP:
		if err := socks5.WriteStreamHeader(stream, socks5.CmdUDP, "0.0.0.0:0"); err != nil {
			return
		}
		if _, err := conn.Write([]byte{Version0, 0x00}); err != nil {
			return
		}
		s.relayUDP(br, conn, stream, req.Target)
	}
}

func (s *Server) relayUDP(br *bufio.Reader, conn net.Conn, stream net.Conn, target string) {
	var wg sync.WaitGroup
	wg.Add(2)

	// VLESS UDP frames ([2B len][payload]) -> tunnel UDP frames
	go func() {
		defer wg.Done()
		defer stream.Close()
		var lenBuf [2]byte
		buf := make([]byte, socks5.MaxUDPPayload)
		for {
			if _, err := io.ReadFull(br, lenBuf[:]); err != nil {
				return
			}
			n := int(binary.BigEndian.Uint16(lenBuf[:]))
			if n > socks5.MaxUDPPayload {
				return
			}
			if _, err := io.ReadFull(br, buf[:n]); err != nil {
				return
			}
			if err := socks5.WriteUDPFrame(stream, target, buf[:n]); err != nil {
				return
			}
		}
	}()

	// Tunnel UDP frames -> VLESS UDP frames ([2B len][payload])
	go func() {
		defer wg.Done()
		defer conn.Close()
		buf := make([]byte, socks5.MaxUDPPayload)
		out := make([]byte, 2+socks5.MaxUDPPayload)
		for {
			_, payload, err := socks5.ReadUDPFrame(stream, buf)
			if err != nil {
				return
			}
			binary.BigEndian.PutUint16(out[0:2], uint16(len(payload)))
			copy(out[2:], payload)
			if _, err := conn.Write(out[:2+len(payload)]); err != nil {
				return
			}
		}
	}()

	wg.Wait()
}
