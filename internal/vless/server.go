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
	"net/netip"
	"strconv"
	"sync"
	"time"

	"kot/internal/config"
	"kot/internal/proxyutil"
	"kot/internal/tunnelproto"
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

type Callbacks struct {
	OnStreamOpen  func()
	OnStreamClose func()
	OnError       func(dir string, err error)
}

func relayConn(a, b net.Conn, onErr func(string, error)) {
	proxyutil.Relay(a, b, "vless<-tunnel", "tunnel<-vless", onErr)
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
		if !proxyutil.IsValidDomainBytes(dom) {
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
	listenAddr   string
	uuid         [16]byte
	openStream   func(ctx context.Context) (net.Conn, error)
	openDatagram func(ctx context.Context) (tunnelproto.DatagramSession, error)
	cb           Callbacks

	tcp proxyutil.TCPListener
}

// SetOpenDatagram registers an optional native zero-HoL datagram opener.
// When set and supported by the server, CmdUDP uses native datagrams and falls
// back transparently to CmdUDP smux streams on tunnelproto.ErrDatagramUnsupported.
func (s *Server) SetOpenDatagram(fn func(ctx context.Context) (tunnelproto.DatagramSession, error)) {
	s.openDatagram = fn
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

func (s *Server) Addr() net.Addr { return s.tcp.Addr() }

func (s *Server) Serve(ctx context.Context) error {
	return s.tcp.Serve(ctx, s.listenAddr, s.handleConn)
}

func (s *Server) Close() error { return s.tcp.Close() }

const vlessUDPIdleTimeout = 60 * time.Second

func (s *Server) handleConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()

	br := bufio.NewReaderSize(conn, 4096)
	req, err := ReadRequest(br, s.uuid)
	if err != nil {
		return
	}

	if req.Cmd == CmdUDP && s.openDatagram != nil {
		if dgram, derr := s.openDatagram(ctx); derr == nil {
			if s.cb.OnStreamOpen != nil {
				s.cb.OnStreamOpen()
			}
			defer func() {
				_ = dgram.Close()
				if s.cb.OnStreamClose != nil {
					s.cb.OnStreamClose()
				}
			}()
			if _, err := conn.Write([]byte{Version0, 0x00}); err != nil {
				return
			}
			s.relayUDPDatagram(br, conn, dgram, req.Target)
			return
		} else if !errors.Is(derr, tunnelproto.ErrDatagramUnsupported) {
			if s.cb.OnError != nil {
				s.cb.OnError("vless-datagram", derr)
			}
			return
		}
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
		// Coalesce stream header with any already-buffered initial client payload
		// to eliminate a tiny seq=0 chunk and avoid leaking a fixed header length.
		var hdrBuf [2 + 260 + 4096]byte
		out, err := tunnelproto.EncodeStreamHeader(hdrBuf[:0], tunnelproto.CmdTCP, req.Target)
		if err != nil {
			return
		}
		if n := br.Buffered(); n > 0 {
			if n > cap(hdrBuf)-len(out) {
				n = cap(hdrBuf) - len(out)
			}
			if peek, perr := br.Peek(n); perr == nil && len(peek) > 0 {
				out = append(out, peek...)
				_, _ = br.Discard(len(peek))
			}
		}
		if _, err := stream.Write(out); err != nil {
			return
		}
		// Send VLESS v0 response header [version=0x00, addonsLen=0x00].
		if _, err := conn.Write([]byte{Version0, 0x00}); err != nil {
			return
		}
		relayConn(proxyutil.NewBufferedConn(conn, br), stream, s.cb.OnError)

	case CmdUDP:
		if err := tunnelproto.WriteStreamHeader(stream, tunnelproto.CmdUDP, "0.0.0.0:0"); err != nil {
			return
		}
		if _, err := conn.Write([]byte{Version0, 0x00}); err != nil {
			return
		}
		s.relayUDP(br, conn, stream, req.Target)
	}
}

func relayVLESSUDPToTunnel(br *bufio.Reader, conn net.Conn, stream net.Conn, target string, wg *sync.WaitGroup) {
	defer wg.Done()
	defer stream.Close()
	var lenBuf [2]byte
	buf := make([]byte, tunnelproto.MaxUDPPayload)
	for {
		_ = conn.SetReadDeadline(time.Now().Add(vlessUDPIdleTimeout))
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
		if err := tunnelproto.WriteUDPFrame(stream, target, buf[:n]); err != nil {
			return
		}
	}
}

func relayTunnelUDPToVLESS(stream, conn net.Conn, wg *sync.WaitGroup) {
	defer wg.Done()
	defer conn.Close()
	buf := make([]byte, tunnelproto.MaxUDPPayload)
	out := make([]byte, 2+tunnelproto.MaxUDPPayload)
	for {
		_ = stream.SetReadDeadline(time.Now().Add(vlessUDPIdleTimeout))
		_, payload, err := tunnelproto.ReadUDPFrame(stream, buf)
		if err != nil {
			return
		}
		binary.BigEndian.PutUint16(out[0:2], uint16(len(payload)))
		copy(out[2:], payload)
		if _, err := conn.Write(out[:2+len(payload)]); err != nil {
			return
		}
	}
}

func (s *Server) relayUDP(br *bufio.Reader, conn net.Conn, stream net.Conn, target string) {
	var wg sync.WaitGroup
	wg.Add(2)
	go relayVLESSUDPToTunnel(br, conn, stream, target, &wg)
	go relayTunnelUDPToVLESS(stream, conn, &wg)
	wg.Wait()
}

func (s *Server) relayUDPDatagram(br *bufio.Reader, conn net.Conn, dgram tunnelproto.DatagramSession, target string) {
	var targetAP netip.AddrPort
	targetDom := target
	if ap, err := netip.ParseAddrPort(target); err == nil {
		targetAP = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
		targetDom = ""
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		defer dgram.Close()
		var lenBuf [2]byte
		buf := make([]byte, tunnelproto.MaxUDPPayload)
		for {
			_ = conn.SetReadDeadline(time.Now().Add(vlessUDPIdleTimeout))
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
			if err := dgram.Send(targetAP, targetDom, buf[:n]); err != nil {
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		defer conn.Close()
		buf := make([]byte, tunnelproto.MaxUDPPayload)
		out := make([]byte, 2+tunnelproto.MaxUDPPayload)
		for {
			_, _, payload, err := dgram.Receive(buf)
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
