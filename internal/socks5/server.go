package socks5

import (
	"context"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"kcp-over-tcp/internal/netbind"
	"kcp-over-tcp/internal/tunnelproto"
)

const udpCacheTTL = 30 * time.Second

type udpCacheEntry struct {
	target    string
	addr      *net.UDPAddr
	expiresAt time.Time
}

type udpAddrCache struct {
	entries [4]udpCacheEntry
	next    int
}

func (c *udpAddrCache) get(target string, now time.Time) *net.UDPAddr {
	for i := range c.entries {
		e := &c.entries[i]
		if e.addr != nil && e.target == target && now.Before(e.expiresAt) {
			return e.addr
		}
	}
	return nil
}

func (c *udpAddrCache) put(target string, addr *net.UDPAddr, now time.Time) {
	for i := range c.entries {
		if c.entries[i].target == target {
			c.entries[i] = udpCacheEntry{target: target, addr: addr, expiresAt: now.Add(udpCacheTTL)}
			return
		}
	}
	c.entries[c.next] = udpCacheEntry{target: target, addr: addr, expiresAt: now.Add(udpCacheTTL)}
	c.next = (c.next + 1) % len(c.entries)
}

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

	_ = stream.SetReadDeadline(time.Now().Add(15 * time.Second))
	cmd, target, err := ReadStreamHeader(stream)
	_ = stream.SetReadDeadline(time.Time{})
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
	targetConn, err := netbind.DialContext(ctx, "tcp", target, dialTimeout, outboundIface)
	if err != nil {
		if cw, ok := stream.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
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

func stopOnContextDone(ctx context.Context, done <-chan struct{}, stop func()) {
	select {
	case <-ctx.Done():
		stop()
	case <-done:
	}
}

func relayRemoteUDPToStream(udpConn net.PacketConn, stream net.Conn, stop func(), wg *sync.WaitGroup) {
	defer wg.Done()
	defer stop()
	buf := make([]byte, MaxUDPPayload)
	uc, isUDPConn := udpConn.(*net.UDPConn)
	for {
		if isUDPConn {
			n, fromAP, err := uc.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			if err := tunnelproto.WriteUDPFrameAddrPort(stream, fromAP, buf[:n]); err != nil {
				return
			}
			continue
		}
		n, from, err := udpConn.ReadFrom(buf)
		if err != nil {
			return
		}
		if err := tunnelproto.WriteUDPFrame(stream, normalizeUDPAddrString(from), buf[:n]); err != nil {
			return
		}
	}
}

func canWriteAddrPortDirect(family string, ap netip.AddrPort) bool {
	if !ap.IsValid() {
		return false
	}
	switch family {
	case "udp4":
		return ap.Addr().Unmap().Is4()
	case "udp6":
		return ap.Addr().Unmap().Is6()
	default:
		return true
	}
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

	done := make(chan struct{})
	defer close(done)
	go stopOnContextDone(ctx, done, stop)

	var wg sync.WaitGroup
	wg.Add(1)
	go relayRemoteUDPToStream(udpConn, stream, stop, &wg)

	uc, isUDPConn := udpConn.(*net.UDPConn)
	var cache udpAddrCache
	payloadBuf := make([]byte, MaxUDPPayload)
	for {
		ap, dom, payload, err := tunnelproto.ReadUDPFrameAddrPort(stream, payloadBuf)
		if err != nil {
			break
		}
		if isUDPConn && canWriteAddrPortDirect(family, ap) {
			_, _ = uc.WriteToUDPAddrPort(payload, ap)
			continue
		}
		target := dom
		if ap.IsValid() {
			target = ap.String()
		}
		now := time.Now()
		raddr := cache.get(target, now)
		if raddr == nil {
			rctx, rcancel := context.WithTimeout(ctx, 5*time.Second)
			raddr, err = netbind.ResolveUDPAddr(rctx, target, outboundIface, family)
			rcancel()
			if err != nil {
				continue
			}
			cache.put(target, raddr, now)
		}
		_, _ = udpConn.WriteTo(payload, raddr)
	}
	stop()
	wg.Wait()
}
