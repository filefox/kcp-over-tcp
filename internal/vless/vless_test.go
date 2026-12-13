package vless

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

	"kcp-over-tcp/internal/config"
	"kcp-over-tcp/internal/socks5"
)

func buildVLESSHeader(t *testing.T, uuidStr string, cmd byte, host string, port uint16) []byte {
	t.Helper()
	u, err := config.ParseUUID(uuidStr)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	buf.WriteByte(Version0)
	buf.Write(u[:])
	buf.WriteByte(0) // addonsLen = 0
	buf.WriteByte(cmd)
	var p [2]byte
	binary.BigEndian.PutUint16(p[:], port)
	buf.Write(p[:])
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			buf.WriteByte(AddrIPv4)
			buf.Write(ip4)
		} else {
			buf.WriteByte(AddrIPv6)
			buf.Write(ip.To16())
		}
	} else {
		buf.WriteByte(AddrDomain)
		buf.WriteByte(byte(len(host)))
		buf.WriteString(host)
	}
	return buf.Bytes()
}

func TestVLESSTCPAndUUIDAuth(t *testing.T) {
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	uuid := "11111111-2222-3333-4444-555555555555"
	pipeOpener := func(ctx context.Context) (net.Conn, error) {
		c1, c2 := net.Pipe()
		go socks5.HandleServerStream(ctx, c2, 5*time.Second)
		return c1, nil
	}

	srv, err := NewServer("127.0.0.1:0", uuid, pipeOpener)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.Serve(ctx) }()
	defer srv.Close()

	for srv.Addr() == nil {
		time.Sleep(10 * time.Millisecond)
	}
	echoPort := uint16(echoLn.Addr().(*net.TCPAddr).Port)

	// 1. Invalid UUID is rejected cleanly
	badConn, err := net.Dial("tcp", srv.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = badConn.Write(buildVLESSHeader(t, "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", CmdTCP, "127.0.0.1", echoPort))
	var resp [2]byte
	_ = badConn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	if _, err := io.ReadFull(badConn, resp[:]); err == nil {
		t.Fatalf("expected invalid UUID to be rejected")
	}
	_ = badConn.Close()

	// 2. Valid VLESS TCP request with coalesced initial payload (tests bufio preservation)
	conn, err := net.Dial("tcp", srv.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	payload := make([]byte, 32*1024)
	_, _ = rand.Read(payload)
	hdr := buildVLESSHeader(t, uuid, CmdTCP, "127.0.0.1", echoPort)
	coalesced := append(hdr, payload[:100]...)
	if _, err := conn.Write(coalesced); err != nil {
		t.Fatal(err)
	}
	go func() {
		_, _ = conn.Write(payload[100:])
	}()

	if _, err := io.ReadFull(conn, resp[:]); err != nil || resp != [2]byte{0x00, 0x00} {
		t.Fatalf("unexpected VLESS response header: %v %v", resp, err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("ReadFull echo: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("VLESS TCP echo mismatch")
	}
}

func TestVLESSUDP(t *testing.T) {
	udpEcho, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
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

	uuid := "22222222-3333-4444-5555-666666666666"
	pipeOpener := func(ctx context.Context) (net.Conn, error) {
		c1, c2 := net.Pipe()
		go socks5.HandleServerStream(ctx, c2, 5*time.Second)
		return c1, nil
	}

	srv, err := NewServer("127.0.0.1:0", uuid, pipeOpener)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.Serve(ctx) }()
	defer srv.Close()
	for srv.Addr() == nil {
		time.Sleep(10 * time.Millisecond)
	}

	host, portStr, _ := net.SplitHostPort(udpEcho.LocalAddr().String())
	portNum, _ := strconv.Atoi(portStr)

	conn, err := net.Dial("tcp", srv.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	hdr := buildVLESSHeader(t, uuid, CmdUDP, host, uint16(portNum))
	msg := []byte("hello-vless-udp-over-kcp-faketcp")
	frame := make([]byte, 2+len(msg))
	binary.BigEndian.PutUint16(frame[0:2], uint16(len(msg)))
	copy(frame[2:], msg)
	_, _ = conn.Write(append(hdr, frame...))

	var respHdr [2]byte
	if _, err := io.ReadFull(conn, respHdr[:]); err != nil || respHdr != [2]byte{0, 0} {
		t.Fatalf("VLESS UDP response header: %v %v", respHdr, err)
	}
	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		t.Fatalf("read VLESS UDP len: %v", err)
	}
	got := make([]byte, binary.BigEndian.Uint16(lenBuf[:]))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read VLESS UDP payload: %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("VLESS UDP echo got %q, want %q", got, msg)
	}
}

func TestForwardServer(t *testing.T) {
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	pipeOpener := func(ctx context.Context) (net.Conn, error) {
		c1, c2 := net.Pipe()
		go socks5.HandleServerStream(ctx, c2, 5*time.Second)
		return c1, nil
	}

	fwd := NewForwardServer("127.0.0.1:0", echoLn.Addr().String(), pipeOpener)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = fwd.Serve(ctx) }()
	defer fwd.Close()
	for fwd.Addr() == nil {
		time.Sleep(10 * time.Millisecond)
	}

	conn, err := net.Dial("tcp", fwd.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	_, _ = conn.Write([]byte("transparent-forward-test"))
	buf := make([]byte, 24)
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "transparent-forward-test" {
		t.Fatalf("forward echo got (%q, %v)", buf, err)
	}
}
