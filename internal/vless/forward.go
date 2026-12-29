package vless

import (
	"context"
	"net"

	"kcp-over-tcp/internal/proxyutil"
	"kcp-over-tcp/internal/tunnelproto"
)

// ForwardServer exposes a local TCP port whose connections are transparently
// tunneled to a fixed remote target (e.g., an existing Xray/V2Ray/Trojan port on the server).
type ForwardServer struct {
	listenAddr string
	targetAddr string
	openStream func(ctx context.Context) (net.Conn, error)
	cb         Callbacks

	tcp proxyutil.TCPListener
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

func (f *ForwardServer) Addr() net.Addr { return f.tcp.Addr() }

func (f *ForwardServer) Serve(ctx context.Context) error {
	return f.tcp.Serve(ctx, f.listenAddr, f.handleConn)
}

func (f *ForwardServer) Close() error { return f.tcp.Close() }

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

	if err := tunnelproto.WriteStreamHeader(stream, tunnelproto.CmdTCP, f.targetAddr); err != nil {
		return
	}
	relayConn(conn, stream, f.cb.OnError)
}
