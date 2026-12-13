package vless

import (
	"context"
	"net"
	"sync"

	"kcp-over-tcp/internal/socks5"
)

// ForwardServer exposes a local TCP port whose connections are transparently
// tunneled to a fixed remote target (e.g., an existing Xray/V2Ray/Trojan port on the server).
type ForwardServer struct {
	listenAddr string
	targetAddr string
	openStream func(ctx context.Context) (net.Conn, error)
	cb         Callbacks

	mu       sync.Mutex
	listener net.Listener
	closed   bool
}

func NewForwardServer(listenAddr, targetAddr string, openStream func(ctx context.Context) (net.Conn, error), cb ...Callbacks) *ForwardServer {
	f := &ForwardServer{
		listenAddr: listenAddr,
		targetAddr: targetAddr,
		openStream: openStream,
	}
	if len(cb) > 0 {
		f.cb = cb[0]
	}
	return f
}

func (f *ForwardServer) Addr() net.Addr {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.listener == nil {
		return nil
	}
	return f.listener.Addr()
}

func (f *ForwardServer) Serve(ctx context.Context) error {
	ln, err := net.Listen("tcp", f.listenAddr)
	if err != nil {
		return err
	}
	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		_ = ln.Close()
		return nil
	}
	f.listener = ln
	f.mu.Unlock()

	go func() {
		<-ctx.Done()
		_ = f.Close()
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			f.mu.Lock()
			closed := f.closed
			f.mu.Unlock()
			if closed || ctx.Err() != nil {
				return nil
			}
			return err
		}
		go f.handleConn(ctx, conn)
	}
}

func (f *ForwardServer) Close() error {
	f.mu.Lock()
	f.closed = true
	ln := f.listener
	f.mu.Unlock()
	if ln != nil {
		return ln.Close()
	}
	return nil
}

func (f *ForwardServer) handleConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	stream, err := f.openStream(ctx)
	if err != nil {
		if f.cb.OnError != nil {
			f.cb.OnError("forward-open", err)
		}
		return
	}
	if f.cb.OnStreamOpen != nil {
		f.cb.OnStreamOpen()
	}
	defer func() {
		_ = stream.Close()
		if f.cb.OnStreamClose != nil {
			f.cb.OnStreamClose()
		}
	}()

	if err := socks5.WriteStreamHeader(stream, socks5.CmdTCP, f.targetAddr); err != nil {
		return
	}
	relayConn(conn, stream, f.cb.OnError)
}
