package socks5

import (
	"context"
	"net"
	"strconv"
	"sync"
	"time"

	"kcp-over-tcp/internal/netbind"
)

// ServerOptions configures server-side outbound dialing for relayed streams.
type ServerOptions struct {
	DialTimeout       time.Duration
	OutboundInterface string
}

// HandleServerStream processes an incoming multiplexed tunnel stream (CmdTCP or CmdUDP).
func HandleServerStream(ctx context.Context, stream net.Conn, dialTimeout time.Duration) {
	HandleServerStreamWithOptions(ctx, stream, ServerOptions{DialTimeout: dialTimeout})
}

// HandleServerStreamWithOptions processes an incoming multiplexed tunnel stream
// with optional outbound egress interface binding.
func HandleServerStreamWithOptions(ctx context.Context, stream net.Conn, opts ServerOptions) {
	defer stream.Close()
	dialTimeout := opts.DialTimeout
	if dialTimeout <= 0 {
		dialTimeout = 10 * time.Second
	}

	cmd, target, err := ReadStreamHeader(stream)
	if err != nil {
		return
	}

	switch cmd {
	case CmdTCP:
		handleServerTCP(ctx, stream, target, dialTimeout, opts.OutboundInterface)
	case CmdUDP:
		handleServerUDP(ctx, stream, opts.OutboundInterface)
	}
}

func handleServerTCP(ctx context.Context, stream net.Conn, target string, dialTimeout time.Duration, outboundIface string) {
	dialer := netbind.NewDialer(dialTimeout, outboundIface)
	targetConn, err := dialer.DialContext(ctx, "tcp", target)
	if err != nil {
		return
	}
	defer targetConn.Close()
	relayConn(stream, targetConn)
}

func normalizeUDPAddrString(addr net.Addr) string {
	ua, ok := addr.(*net.UDPAddr)
	if !ok {
		return addr.String()
	}
	ip := ua.IP
	if ip4 := ip.To4(); ip4 != nil {
		ip = ip4
	}
	return net.JoinHostPort(ip.String(), strconv.Itoa(ua.Port))
}

func handleServerUDP(ctx context.Context, stream net.Conn, outboundIface string) {
	udpConn, family, err := netbind.ListenPacket(ctx, outboundIface)
	if err != nil {
		return
	}
	defer udpConn.Close()

	var closeOnce sync.Once
	stop := func() {
		closeOnce.Do(func() {
			_ = udpConn.Close()
			_ = stream.Close()
		})
	}

	go func() {
		<-ctx.Done()
		stop()
	}()

	var wg sync.WaitGroup
	wg.Add(1)
	// Remote UDP target -> tunnel stream
	go func() {
		defer wg.Done()
		defer stop()
		buf := make([]byte, MaxUDPPayload)
		for {
			n, from, err := udpConn.ReadFrom(buf)
			if err != nil {
				return
			}
			if err := WriteUDPFrame(stream, normalizeUDPAddrString(from), buf[:n]); err != nil {
				return
			}
		}
	}()

	// Tunnel stream -> remote UDP target
	payloadBuf := make([]byte, MaxUDPPayload)
	for {
		target, payload, err := ReadUDPFrame(stream, payloadBuf)
		if err != nil {
			break
		}
		rctx, rcancel := context.WithTimeout(ctx, 5*time.Second)
		raddr, err := netbind.ResolveUDPAddr(rctx, target, outboundIface, family)
		rcancel()
		if err != nil {
			continue
		}
		if _, err := udpConn.WriteTo(payload, raddr); err != nil {
			continue
		}
	}
	stop()
	wg.Wait()
}
