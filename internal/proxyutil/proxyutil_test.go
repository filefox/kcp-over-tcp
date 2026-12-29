package proxyutil

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

type mockResetConn struct {
	net.Conn
	closeWrites atomic.Int32
	resets      atomic.Int32
}

func (m *mockResetConn) CloseWrite() error {
	m.closeWrites.Add(1)
	return m.Conn.Close()
}

func (m *mockResetConn) CloseWithReset() error {
	m.resets.Add(1)
	return m.Conn.Close()
}

type errResetReaderConn struct {
	net.Conn
}

func (e *errResetReaderConn) Read([]byte) (int, error) {
	return 0, syscall.ECONNRESET
}

func TestTrackedConnCloseAndResetPropagation(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c2.Close()

	mr := &mockResetConn{Conn: c1}
	var closedCount atomic.Int32
	tc := NewTrackedConn(mr, func() {
		closedCount.Add(1)
	})

	if err := tc.CloseWithReset(); err != nil {
		t.Fatalf("CloseWithReset: %v", err)
	}
	if err := tc.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if got := mr.resets.Load(); got != 1 {
		t.Fatalf("resets = %d, want 1", got)
	}
	if got := closedCount.Load(); got != 1 {
		t.Fatalf("onClose count = %d, want 1", got)
	}
}

func TestRelayPropagatesECONNRESETToTrackedConn(t *testing.T) {
	a1, a2 := net.Pipe()
	b1, b2 := net.Pipe()
	defer a2.Close()
	defer b2.Close()

	mr := &mockResetConn{Conn: b1}
	var closedCount atomic.Int32
	dst := NewTrackedConn(mr, func() {
		closedCount.Add(1)
	})
	src := &errResetReaderConn{Conn: a1}

	_ = b2.Close()
	Relay(src, dst, "src<-dst", "dst<-src", nil)

	if got := mr.resets.Load(); got != 1 {
		t.Fatalf("expected Relay to call CloseWithReset on ECONNRESET, got %d", got)
	}
	if got := closedCount.Load(); got != 1 {
		t.Fatalf("expected TrackedConn onClose once, got %d", got)
	}
}

func TestBufferedConnDrainsReaderThenReadsUnderlying(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	br := bufio.NewReader(strings.NewReader("prefix-"))
	_, _ = br.Peek(3)
	bc := NewBufferedConn(c1, br)

	go func() {
		_, _ = c2.Write([]byte("tail"))
		_ = c2.Close()
	}()

	got, err := io.ReadAll(bc)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if !bytes.Equal(got, []byte("prefix-tail")) {
		t.Fatalf("got %q, want %q", got, "prefix-tail")
	}
}

func TestTCPListenerLifecycleAndHelpers(t *testing.T) {
	if !CheckBasicCredentials("alice", "s3cr3t", "alice", "s3cr3t") {
		t.Fatal("expected valid credentials to match")
	}
	if CheckBasicCredentials("alice", "wrong", "alice", "s3cr3t") {
		t.Fatal("expected wrong password to fail")
	}
	if !IsValidDomainBytes([]byte("example.com")) || IsValidDomainBytes([]byte("bad:host")) || IsValidDomainBytes(nil) {
		t.Fatal("unexpected IsValidDomainBytes result")
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var l TCPListener
	errCh := make(chan error, 1)
	go func() {
		errCh <- l.Serve(ctx, "127.0.0.1:0", func(_ context.Context, c net.Conn) {
			defer c.Close()
			_, _ = io.Copy(c, c)
		})
	}()

	deadline := time.Now().Add(2 * time.Second)
	for l.Addr() == nil && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if l.Addr() == nil {
		t.Fatal("listener did not bind")
	}

	conn, err := net.DialTimeout("tcp", l.Addr().String(), time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	_, _ = conn.Write([]byte("ping"))
	var buf [4]byte
	if _, err := io.ReadFull(conn, buf[:]); err != nil || string(buf[:]) != "ping" {
		t.Fatalf("echo got %q err=%v", buf, err)
	}
	_ = conn.Close()

	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("Serve returned unexpected error on cancel: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Serve did not exit on context cancel")
	}
}
