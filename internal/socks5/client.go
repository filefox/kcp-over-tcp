package socks5

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
)

const (
	socks5Ver           byte = 0x05
	methodNoAuth        byte = 0x00
	methodUserPass      byte = 0x02
	methodNoAcceptable  byte = 0xFF
	userPassVer         byte = 0x01
	socksCmdConnect     byte = 0x01
	socksCmdUDPAssoc    byte = 0x03
	repSucceeded        byte = 0x00
	repGeneralFailure   byte = 0x01
	repCmdNotSupported  byte = 0x07
	repAddrNotSupported byte = 0x08
)

var copyBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 64*1024)
		return &b
	},
}

func relayConn(a, b net.Conn, onErr ...func(dir string, err error)) {
	var wg sync.WaitGroup
	wg.Add(2)
	var logErr func(string, error)
	if len(onErr) > 0 {
		logErr = onErr[0]
	}
	cp := func(dir string, dst, src net.Conn) {
		defer wg.Done()
		bp := copyBufPool.Get().(*[]byte)
		_, err := io.CopyBuffer(dst, src, *bp)
		copyBufPool.Put(bp)
		if err != nil && !errors.Is(err, io.EOF) && logErr != nil {
			logErr(dir, err)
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
	go cp("a<-b", a, b)
	go cp("b<-a", b, a)
	wg.Wait()
}

type StreamCallbacks struct {
	OnStreamOpen  func()
	OnStreamClose func()
	OnError       func(context string, err error)
}

type ClientServer struct {
	listenAddr string
	username   string
	password   string
	openStream func(ctx context.Context) (net.Conn, error)
	callbacks  StreamCallbacks

	mu       sync.Mutex
	listener net.Listener
	closed   bool
}

func NewClientServer(listenAddr, username, password string, openStream func(ctx context.Context) (net.Conn, error), cb ...StreamCallbacks) *ClientServer {
	s := &ClientServer{
		listenAddr: listenAddr,
		username:   username,
		password:   password,
		openStream: openStream,
	}
	if len(cb) > 0 {
		s.callbacks = cb[0]
	}
	return s
}

func (s *ClientServer) Addr() net.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.listener == nil {
		return nil
	}
	return s.listener.Addr()
}

func (s *ClientServer) Serve(ctx context.Context) error {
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

func (s *ClientServer) Close() error {
	s.mu.Lock()
	s.closed = true
	ln := s.listener
	s.mu.Unlock()
	if ln != nil {
		return ln.Close()
	}
	return nil
}

func (s *ClientServer) handleConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()

	if err := s.negotiateAuth(conn); err != nil {
		return
	}

	// Request header: VER(1) CMD(1) RSV(1) ATYP(1) DST.ADDR DST.PORT
	var reqHdr [3]byte
	if _, err := io.ReadFull(conn, reqHdr[:]); err != nil {
		return
	}
	if reqHdr[0] != socks5Ver {
		return
	}
	target, err := readAddress(conn)
	if err != nil {
		_ = writeSOCKS5Reply(conn, repAddrNotSupported, "0.0.0.0:0")
		return
	}

	switch reqHdr[1] {
	case socksCmdConnect:
		s.handleConnect(ctx, conn, target)
	case socksCmdUDPAssoc:
		s.handleUDPAssociate(ctx, conn)
	default:
		_ = writeSOCKS5Reply(conn, repCmdNotSupported, "0.0.0.0:0")
	}
}

func (s *ClientServer) negotiateAuth(conn net.Conn) error {
	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return err
	}
	if hdr[0] != socks5Ver {
		return errors.New("invalid socks version")
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(conn, methods); err != nil {
		return err
	}

	needAuth := s.username != "" || s.password != ""
	wantMethod := methodNoAuth
	if needAuth {
		wantMethod = methodUserPass
	}
	found := false
	for _, m := range methods {
		if m == wantMethod {
			found = true
			break
		}
	}
	if !found {
		_, _ = conn.Write([]byte{socks5Ver, methodNoAcceptable})
		return errors.New("no acceptable auth method")
	}
	if _, err := conn.Write([]byte{socks5Ver, wantMethod}); err != nil {
		return err
	}
	if !needAuth {
		return nil
	}

	// RFC 1929 Username/Password authentication
	var verLen [2]byte
	if _, err := io.ReadFull(conn, verLen[:]); err != nil {
		return err
	}
	if verLen[0] != userPassVer {
		_, _ = conn.Write([]byte{userPassVer, 0x01})
		return errors.New("unsupported userpass version")
	}
	uBuf := make([]byte, verLen[1])
	if _, err := io.ReadFull(conn, uBuf); err != nil {
		return err
	}
	var pLen [1]byte
	if _, err := io.ReadFull(conn, pLen[:]); err != nil {
		return err
	}
	pBuf := make([]byte, pLen[0])
	if _, err := io.ReadFull(conn, pBuf); err != nil {
		return err
	}
	if string(uBuf) != s.username || string(pBuf) != s.password {
		_, _ = conn.Write([]byte{userPassVer, 0x01})
		return errors.New("invalid credentials")
	}
	_, err := conn.Write([]byte{userPassVer, 0x00})
	return err
}

func writeSOCKS5Reply(w io.Writer, rep byte, bindAddr string) error {
	buf := make([]byte, 0, 3+260)
	buf = append(buf, socks5Ver, rep, 0x00)
	var err error
	buf, err = encodeAddress(buf, bindAddr)
	if err != nil {
		return err
	}
	_, err = w.Write(buf)
	return err
}

func (s *ClientServer) handleConnect(ctx context.Context, conn net.Conn, target string) {
	stream, err := s.openStream(ctx)
	if err != nil {
		_ = writeSOCKS5Reply(conn, repGeneralFailure, "0.0.0.0:0")
		return
	}
	if s.callbacks.OnStreamOpen != nil {
		s.callbacks.OnStreamOpen()
	}
	defer func() {
		_ = stream.Close()
		if s.callbacks.OnStreamClose != nil {
			s.callbacks.OnStreamClose()
		}
	}()

	if err := WriteStreamHeader(stream, CmdTCP, target); err != nil {
		_ = writeSOCKS5Reply(conn, repGeneralFailure, "0.0.0.0:0")
		return
	}
	if err := writeSOCKS5Reply(conn, repSucceeded, "0.0.0.0:0"); err != nil {
		return
	}
	relayConn(conn, stream, s.callbacks.OnError)
}

func (s *ClientServer) handleUDPAssociate(ctx context.Context, tcpConn net.Conn) {
	// Bind UDP on the same local IP as the accepted TCP control connection.
	bindIP := net.IPv4(127, 0, 0, 1)
	if ta, ok := tcpConn.LocalAddr().(*net.TCPAddr); ok && ta.IP != nil {
		if ip4 := ta.IP.To4(); ip4 != nil {
			bindIP = ip4
		} else {
			bindIP = ta.IP
		}
	}
	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: bindIP, Port: 0})
	if err != nil {
		_ = writeSOCKS5Reply(tcpConn, repGeneralFailure, "0.0.0.0:0")
		return
	}
	defer udpConn.Close()

	stream, err := s.openStream(ctx)
	if err != nil {
		_ = writeSOCKS5Reply(tcpConn, repGeneralFailure, "0.0.0.0:0")
		return
	}
	if s.callbacks.OnStreamOpen != nil {
		s.callbacks.OnStreamOpen()
	}
	defer func() {
		_ = stream.Close()
		if s.callbacks.OnStreamClose != nil {
			s.callbacks.OnStreamClose()
		}
	}()

	if err := WriteStreamHeader(stream, CmdUDP, "0.0.0.0:0"); err != nil {
		_ = writeSOCKS5Reply(tcpConn, repGeneralFailure, "0.0.0.0:0")
		return
	}

	if err := writeSOCKS5Reply(tcpConn, repSucceeded, udpConn.LocalAddr().String()); err != nil {
		return
	}

	var clientAddr atomic.Pointer[net.UDPAddr]
	done := make(chan struct{})
	var closeOnce sync.Once
	stopAll := func() {
		closeOnce.Do(func() {
			close(done)
			_ = udpConn.Close()
			_ = stream.Close()
		})
	}

	// Local UDP -> tunnel stream
	go func() {
		defer stopAll()
		buf := make([]byte, 65536)
		for {
			n, raddr, err := udpConn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			clientAddr.Store(raddr)
			target, payload, err := ParseSOCKS5UDPDatagram(buf[:n])
			if err != nil {
				continue
			}
			if err := WriteUDPFrame(stream, target, payload); err != nil {
				return
			}
		}
	}()

	// Tunnel stream -> local UDP
	go func() {
		defer stopAll()
		payloadBuf := make([]byte, MaxUDPPayload)
		outBuf := make([]byte, 0, MaxUDPPayload+300)
		for {
			fromAddr, payload, err := ReadUDPFrame(stream, payloadBuf)
			if err != nil {
				return
			}
			cli := clientAddr.Load()
			if cli == nil {
				continue
			}
			dgram, err := BuildSOCKS5UDPDatagram(outBuf, fromAddr, payload)
			if err != nil {
				continue
			}
			_, _ = udpConn.WriteToUDP(dgram, cli)
		}
	}()

	// RFC 1928: UDP association terminates when TCP control connection closes.
	var discard [16]byte
	for {
		if _, err := tcpConn.Read(discard[:]); err != nil {
			break
		}
	}
	stopAll()
	<-done
}

// unused helper check guard for binary import if needed in tests
var _ = binary.BigEndian
