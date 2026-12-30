// Package proxyutil provides shared stream relaying, buffered connections,
// constant-time authentication, and error classification for inbound proxies.
package proxyutil

import (
	"bufio"
	"context"
	"crypto/subtle"
	"errors"
	"io"
	"net"
	"sync"
	"syscall"
	"time"
)

// CopyBufPool provides shared 64 KiB buffers for bidirectional stream relaying
// and HTTP body streaming across all inbound proxies.
var CopyBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 64*1024)
		return &b
	},
}

func relayHalf(dir string, dst, src net.Conn, onErr func(dir string, err error), wg *sync.WaitGroup) {
	defer wg.Done()
	bp := CopyBufPool.Get().(*[]byte)
	_, err := io.CopyBuffer(dst, src, *bp)
	CopyBufPool.Put(bp)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) && onErr != nil {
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

// Relay copies data bidirectionally between a and b using CopyBufPool.
// On clean EOF it propagates half-close (CloseWrite) when supported; on
// ECONNRESET it propagates CloseWithReset when supported.
func Relay(a, b net.Conn, dirAB, dirBA string, onErr func(dir string, err error)) {
	var wg sync.WaitGroup
	wg.Add(2)
	go relayHalf(dirAB, a, b, onErr, &wg)
	go relayHalf(dirBA, b, a, onErr, &wg)
	wg.Wait()
}

// CloseOnContextDone blocks until ctx is done and then closes c.
func CloseOnContextDone(ctx context.Context, c io.Closer) {
	<-ctx.Done()
	_ = c.Close()
}

// BufferedConn wraps a net.Conn with a *bufio.Reader used during handshake
// sniffing. Once the buffered bytes are drained, subsequent Read calls bypass
// the bufio.Reader completely.
type BufferedConn struct {
	net.Conn
	r *bufio.Reader
}

// NewBufferedConn returns a net.Conn that drains r before reading directly from c.
func NewBufferedConn(c net.Conn, r *bufio.Reader) *BufferedConn {
	return &BufferedConn{Conn: c, r: r}
}

func (b *BufferedConn) Read(p []byte) (int, error) {
	if b.r != nil {
		if b.r.Buffered() > 0 {
			return b.r.Read(p)
		}
		b.r = nil
	}
	return b.Conn.Read(p)
}

func (b *BufferedConn) CloseWrite() error {
	if cw, ok := b.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return b.Conn.Close()
}

// TrackedConn wraps a net.Conn and invokes onClose at most once when closed.
type TrackedConn struct {
	net.Conn
	closeOnce sync.Once
	onClose   func()
}

// NewTrackedConn wraps c so onClose runs once upon Close.
func NewTrackedConn(c net.Conn, onClose func()) *TrackedConn {
	return &TrackedConn{Conn: c, onClose: onClose}
}

func (c *TrackedConn) Close() error {
	err := c.Conn.Close()
	c.closeOnce.Do(func() {
		if c.onClose != nil {
			c.onClose()
		}
	})
	return err
}

func (c *TrackedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return c.Close()
}

func (c *TrackedConn) CloseWithReset() error {
	var err error
	if rc, ok := c.Conn.(interface{ CloseWithReset() error }); ok {
		err = rc.CloseWithReset()
	} else {
		err = c.Conn.Close()
	}
	c.closeOnce.Do(func() {
		if c.onClose != nil {
			c.onClose()
		}
	})
	return err
}

// TCPListener manages the listen/accept/close lifecycle shared by TCP inbound servers.
type TCPListener struct {
	mu       sync.Mutex
	listener net.Listener
	closed   bool
}

// Addr returns the active listener address, or nil if not serving.
func (l *TCPListener) Addr() net.Addr {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.listener == nil {
		return nil
	}
	return l.listener.Addr()
}

// Serve listens on addr and dispatches each accepted connection to handleConn
// in its own goroutine until ctx is cancelled or Close is called.
func (l *TCPListener) Serve(ctx context.Context, addr string, handleConn func(context.Context, net.Conn)) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		_ = ln.Close()
		return nil
	}
	l.listener = ln
	l.mu.Unlock()

	go CloseOnContextDone(ctx, l)

	backoff := 5 * time.Millisecond
	for {
		conn, err := ln.Accept()
		if err != nil {
			l.mu.Lock()
			closed := l.closed
			l.mu.Unlock()
			if closed || ctx.Err() != nil {
				return nil
			}
			if ne, ok := err.(net.Error); ok && (ne.Timeout() || ne.Temporary()) {
				time.Sleep(backoff)
				backoff = min(backoff*2, 100*time.Millisecond)
				continue
			}
			return err
		}
		backoff = 5 * time.Millisecond
		go handleConn(ctx, conn)
	}
}

// Close closes the underlying listener if open and prevents future Serve calls.
func (l *TCPListener) Close() error {
	l.mu.Lock()
	l.closed = true
	ln := l.listener
	l.mu.Unlock()
	if ln != nil {
		return ln.Close()
	}
	return nil
}

// CheckBasicCredentials compares username and password in constant time.
func CheckBasicCredentials(gotUser, gotPass, wantUser, wantPass string) bool {
	userOK := subtle.ConstantTimeCompare([]byte(gotUser), []byte(wantUser)) == 1
	passOK := subtle.ConstantTimeCompare([]byte(gotPass), []byte(wantPass)) == 1
	return userOK && passOK
}

// IsValidDomainBytes validates a wire-encoded hostname used by SOCKS5 and VLESS.
func IsValidDomainBytes(dom []byte) bool {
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
