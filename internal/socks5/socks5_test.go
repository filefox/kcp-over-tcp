package socks5

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"testing"
	"time"
)

func startTCPEchoServer(t *testing.T) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("tcp listen: %v", err)
	}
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
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func startUDPEchoServer(t *testing.T) (string, func()) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("udp listen: %v", err)
	}
	go func() {
		buf := make([]byte, 65536)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(buf[:n], addr)
		}
	}()
	return pc.LocalAddr().String(), func() { _ = pc.Close() }
}

func waitForAddr(t *testing.T, srv *ClientServer) string {
	t.Helper()
	for i := 0; i < 100; i++ {
		if a := srv.Addr(); a != nil {
			return a.String()
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("socks5 ClientServer did not bind")
	return ""
}

func dialSOCKS5Connect(t *testing.T, proxyAddr, user, pass, target string) (net.Conn, error) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
	if err != nil {
		return nil, err
	}

	// Auth negotiation
	if user == "" {
		_, _ = conn.Write([]byte{0x05, 0x01, 0x00})
	} else {
		_, _ = conn.Write([]byte{0x05, 0x01, 0x02})
	}
	var resp [2]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if user == "" && resp[1] != 0x00 {
		_ = conn.Close()
		return nil, io.ErrUnexpectedEOF
	}
	if user != "" {
		if resp[1] != 0x02 {
			_ = conn.Close()
			return nil, io.ErrUnexpectedEOF
		}
		authReq := []byte{0x01, byte(len(user))}
		authReq = append(authReq, user...)
		authReq = append(authReq, byte(len(pass)))
		authReq = append(authReq, pass...)
		_, _ = conn.Write(authReq)
		if _, err := io.ReadFull(conn, resp[:]); err != nil || resp[1] != 0x00 {
			_ = conn.Close()
			return nil, io.ErrUnexpectedEOF
		}
	}

	req := []byte{0x05, 0x01, 0x00}
	req, err = encodeAddress(req, target)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	_, _ = conn.Write(req)

	var repHdr [3]byte
	if _, err := io.ReadFull(conn, repHdr[:]); err != nil || repHdr[1] != 0x00 {
		_ = conn.Close()
		return nil, io.ErrUnexpectedEOF
	}
	if _, err := readAddress(conn); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

func TestSOCKS5TCPConnectAndAuth(t *testing.T) {
	echoAddr, stopEcho := startTCPEchoServer(t)
	defer stopEcho()

	pipeOpener := func(ctx context.Context) (net.Conn, error) {
		c1, c2 := net.Pipe()
		go HandleServerStream(ctx, c2, 5*time.Second)
		return c1, nil
	}

	// 1. No-auth CONNECT
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv := NewClientServer("127.0.0.1:0", "", "", pipeOpener)
	go func() { _ = srv.Serve(ctx) }()
	defer srv.Close()
	proxyAddr := waitForAddr(t, srv)

	conn, err := dialSOCKS5Connect(t, proxyAddr, "", "", echoAddr)
	if err != nil {
		t.Fatalf("no-auth CONNECT failed: %v", err)
	}
	payload := make([]byte, 32*1024)
	_, _ = rand.Read(payload)
	go func() { _, _ = conn.Write(payload) }()
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("ReadFull echo: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("TCP echo mismatch")
	}
	_ = conn.Close()

	// 2. RFC 1929 username/password auth
	authSrv := NewClientServer("127.0.0.1:0", "alice", "secret123", pipeOpener)
	go func() { _ = authSrv.Serve(ctx) }()
	defer authSrv.Close()
	authProxy := waitForAddr(t, authSrv)

	if c, err := dialSOCKS5Connect(t, authProxy, "", "", echoAddr); err == nil {
		_ = c.Close()
		t.Fatalf("expected no-auth to be rejected when credentials configured")
	}
	if c, err := dialSOCKS5Connect(t, authProxy, "alice", "wrong", echoAddr); err == nil {
		_ = c.Close()
		t.Fatalf("expected wrong password to be rejected")
	}
	c, err := dialSOCKS5Connect(t, authProxy, "alice", "secret123", echoAddr)
	if err != nil {
		t.Fatalf("valid auth CONNECT failed: %v", err)
	}
	_, _ = c.Write([]byte("hello-auth"))
	buf := make([]byte, 10)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "hello-auth" {
		t.Fatalf("auth echo got (%q, %v)", buf, err)
	}
	_ = c.Close()
}

func TestSOCKS5UDPAssociate(t *testing.T) {
	udpEchoAddr, stopEcho := startUDPEchoServer(t)
	defer stopEcho()

	pipeOpener := func(ctx context.Context) (net.Conn, error) {
		c1, c2 := net.Pipe()
		go HandleServerStream(ctx, c2, 5*time.Second)
		return c1, nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv := NewClientServer("127.0.0.1:0", "", "", pipeOpener)
	go func() { _ = srv.Serve(ctx) }()
	defer srv.Close()
	proxyAddr := waitForAddr(t, srv)

	ctrl, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer ctrl.Close()

	// Negotiate no-auth
	_, _ = ctrl.Write([]byte{0x05, 0x01, 0x00})
	var authResp [2]byte
	if _, err := io.ReadFull(ctrl, authResp[:]); err != nil || authResp[1] != 0x00 {
		t.Fatalf("auth failed: %v", err)
	}

	// UDP ASSOCIATE request (0.0.0.0:0)
	req := []byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0}
	_, _ = ctrl.Write(req)

	var repHdr [3]byte
	if _, err := io.ReadFull(ctrl, repHdr[:]); err != nil || repHdr[1] != 0x00 {
		t.Fatalf("UDP ASSOCIATE failed: hdr=%v err=%v", repHdr, err)
	}
	relayAddr, err := readAddress(ctrl)
	if err != nil {
		t.Fatalf("read relay addr: %v", err)
	}

	udpCli, err := net.Dial("udp", relayAddr)
	if err != nil {
		t.Fatalf("dial relay udp %s: %v", relayAddr, err)
	}
	defer udpCli.Close()

	msg := []byte("hello-socks5-udp-over-tunnel")
	dgram, err := BuildSOCKS5UDPDatagram(nil, udpEchoAddr, msg)
	if err != nil {
		t.Fatalf("BuildSOCKS5UDPDatagram: %v", err)
	}
	if _, err := udpCli.Write(dgram); err != nil {
		t.Fatalf("udp write: %v", err)
	}

	_ = udpCli.SetReadDeadline(time.Now().Add(2 * time.Second))
	respBuf := make([]byte, 2048)
	n, err := udpCli.Read(respBuf)
	if err != nil {
		t.Fatalf("udp read: %v", err)
	}
	fromAddr, payload, err := ParseSOCKS5UDPDatagram(respBuf[:n])
	if err != nil {
		t.Fatalf("ParseSOCKS5UDPDatagram: %v", err)
	}
	if fromAddr != udpEchoAddr || !bytes.Equal(payload, msg) {
		t.Fatalf("UDP echo got (%q, %q), want (%q, %q)", fromAddr, payload, udpEchoAddr, msg)
	}
}

func TestSOCKS5UDPRejectsOversizedDatagram(t *testing.T) {
	var buf bytes.Buffer
	oversized := make([]byte, MaxUDPPayload+1)
	if err := WriteUDPFrame(&buf, "127.0.0.1:53", oversized); err == nil {
		t.Fatalf("expected WriteUDPFrame to reject payload > MaxUDPPayload")
	}

	// Declared length larger than caller's read buffer must return explicit error without panic.
	var hdr [2]byte
	binary.BigEndian.PutUint16(hdr[:], 500)
	small := make([]byte, 100)
	if _, _, err := ReadUDPFrame(bytes.NewReader(hdr[:]), small); err == nil {
		t.Fatalf("expected ReadUDPFrame to reject declared length > len(buf)")
	}
	_ = strconv.Itoa(0)
}
