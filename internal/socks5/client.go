package socks5

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"kot/internal/proxyutil"
	"kot/internal/tunnelproto"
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

func relayConn(a, b net.Conn, onErr ...func(dir string, err error)) {
	var logErr func(string, error)
	if len(onErr) > 0 {
		logErr = onErr[0]
	}
	proxyutil.Relay(a, b, "a<-b", "b<-a", logErr)
}

type StreamCallbacks struct {
	OnStreamOpen  func()
	OnStreamClose func()
	OnError       func(context string, err error)
}

type ClientServer struct {
	listenAddr   string
	username     string
	password     string
	openStream   func(ctx context.Context) (net.Conn, error)
	openDatagram func(ctx context.Context) (tunnelproto.DatagramSession, error)
	callbacks    StreamCallbacks

	tcp proxyutil.TCPListener
}

// SetOpenDatagram registers an optional native zero-HoL datagram opener.
// When set and supported by the server, UDP ASSOCIATE uses it and falls back
// transparently to CmdUDP smux streams on tunnelproto.ErrDatagramUnsupported.
func (s *ClientServer) SetOpenDatagram(fn func(ctx context.Context) (tunnelproto.DatagramSession, error)) {
	s.openDatagram = fn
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

func (s *ClientServer) Addr() net.Addr { return s.tcp.Addr() }

func (s *ClientServer) Serve(ctx context.Context) error {
	return s.tcp.Serve(ctx, s.listenAddr, s.handleConn)
}

func (s *ClientServer) Close() error { return s.tcp.Close() }

func (s *ClientServer) handleConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()

	_ = conn.SetReadDeadline(time.Now().Add(15 * time.Second))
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
	_ = conn.SetReadDeadline(time.Time{})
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
	if !proxyutil.CheckBasicCredentials(string(uBuf), string(pBuf), s.username, s.password) {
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

	var expectedIP netip.Addr
	if ta, ok := tcpConn.RemoteAddr().(*net.TCPAddr); ok && ta.IP != nil {
		if ip, ok := netip.AddrFromSlice(ta.IP); ok {
			expectedIP = ip.Unmap()
		}
	}

	if s.openDatagram != nil {
		if dgram, err := s.openDatagram(ctx); err == nil {
			s.serveUDPAssociateDatagram(tcpConn, udpConn, dgram, expectedIP)
			return
		} else if !errors.Is(err, tunnelproto.ErrDatagramUnsupported) {
			_ = writeSOCKS5Reply(tcpConn, repGeneralFailure, "0.0.0.0:0")
			return
		}
	}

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

	assoc := &socks5UDPAssoc{
		udpConn:    udpConn,
		stream:     stream,
		expectedIP: expectedIP,
		done:       make(chan struct{}),
	}
	go assoc.forwardLocalToTunnel()
	go assoc.forwardTunnelToLocal()

	// RFC 1928: UDP association terminates when TCP control connection closes.
	var discard [16]byte
	for {
		if _, err := tcpConn.Read(discard[:]); err != nil {
			break
		}
	}
	assoc.stop()
	<-assoc.done
}

func (s *ClientServer) serveUDPAssociateDatagram(tcpConn net.Conn, udpConn *net.UDPConn, dgram tunnelproto.DatagramSession, expectedIP netip.Addr) {
	if s.callbacks.OnStreamOpen != nil {
		s.callbacks.OnStreamOpen()
	}
	defer func() {
		_ = dgram.Close()
		if s.callbacks.OnStreamClose != nil {
			s.callbacks.OnStreamClose()
		}
	}()
	if err := writeSOCKS5Reply(tcpConn, repSucceeded, udpConn.LocalAddr().String()); err != nil {
		return
	}
	var (
		clientAddr atomic.Pointer[netip.AddrPort]
		closeOnce  sync.Once
		done       = make(chan struct{})
	)
	stop := func() {
		closeOnce.Do(func() {
			close(done)
			_ = udpConn.Close()
			_ = dgram.Close()
			_ = tcpConn.Close()
		})
	}
	go func() {
		defer stop()
		buf := make([]byte, 65536)
		for {
			n, raddr, err := udpConn.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			if expectedIP.IsValid() && raddr.Addr().Unmap() != expectedIP {
				continue
			}
			norm := netip.AddrPortFrom(raddr.Addr().Unmap(), raddr.Port())
			clientAddr.Store(&norm)
			ap, dom, payload, err := ParseSOCKS5UDPDatagramAddrPort(buf[:n])
			if err != nil {
				continue
			}
			if err := dgram.Send(ap, dom, payload); err != nil {
				return
			}
		}
	}()
	go func() {
		defer stop()
		payloadBuf := make([]byte, MaxUDPPayload)
		outBuf := make([]byte, 0, MaxUDPPayload+300)
		for {
			ap, dom, payload, err := dgram.Receive(payloadBuf)
			if err != nil {
				return
			}
			cli := clientAddr.Load()
			if cli == nil {
				continue
			}
			var pkt []byte
			if ap.IsValid() {
				pkt, err = BuildSOCKS5UDPDatagramAddrPort(outBuf, ap, payload)
			} else {
				pkt, err = BuildSOCKS5UDPDatagram(outBuf, dom, payload)
			}
			if err != nil {
				continue
			}
			_, _ = udpConn.WriteToUDPAddrPort(pkt, *cli)
		}
	}()
	var discard [16]byte
	for {
		if _, err := tcpConn.Read(discard[:]); err != nil {
			break
		}
	}
	stop()
	<-done
}

type socks5UDPAssoc struct {
	udpConn    *net.UDPConn
	stream     net.Conn
	expectedIP netip.Addr
	clientAddr atomic.Pointer[netip.AddrPort]
	closeOnce  sync.Once
	done       chan struct{}
}

func (a *socks5UDPAssoc) stop() {
	a.closeOnce.Do(func() {
		close(a.done)
		_ = a.udpConn.Close()
		_ = a.stream.Close()
	})
}

func (a *socks5UDPAssoc) forwardLocalToTunnel() {
	defer a.stop()
	buf := make([]byte, 65536)
	for {
		n, raddr, err := a.udpConn.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		if a.expectedIP.IsValid() && raddr.Addr().Unmap() != a.expectedIP {
			continue
		}
		norm := netip.AddrPortFrom(raddr.Addr().Unmap(), raddr.Port())
		a.clientAddr.Store(&norm)
		ap, dom, payload, err := ParseSOCKS5UDPDatagramAddrPort(buf[:n])
		if err != nil {
			continue
		}
		if ap.IsValid() {
			err = tunnelproto.WriteUDPFrameAddrPort(a.stream, ap, payload)
		} else {
			err = tunnelproto.WriteUDPFrame(a.stream, dom, payload)
		}
		if err != nil {
			return
		}
	}
}

func (a *socks5UDPAssoc) forwardTunnelToLocal() {
	defer a.stop()
	payloadBuf := make([]byte, MaxUDPPayload)
	outBuf := make([]byte, 0, MaxUDPPayload+300)
	for {
		ap, dom, payload, err := tunnelproto.ReadUDPFrameAddrPort(a.stream, payloadBuf)
		if err != nil {
			return
		}
		cli := a.clientAddr.Load()
		if cli == nil {
			continue
		}
		var dgram []byte
		if ap.IsValid() {
			dgram, err = BuildSOCKS5UDPDatagramAddrPort(outBuf, ap, payload)
		} else {
			dgram, err = BuildSOCKS5UDPDatagram(outBuf, dom, payload)
		}
		if err != nil {
			continue
		}
		_, _ = a.udpConn.WriteToUDPAddrPort(dgram, *cli)
	}
}
