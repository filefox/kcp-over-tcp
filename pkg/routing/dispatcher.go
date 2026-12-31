package routing

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"kot/internal/netbind"
	"kot/internal/proxyutil"
	"kot/internal/tunnelproto"
	"kot/pkg/dns"
)

// Dispatcher connects autonomous inbounds (Mixed, TUN, TProxy) to FakeIP reverse
// lookup, protocol sniffing, rule routing, DNS hijack, and direct/proxy outbounds.
type Dispatcher struct {
	Router      *Router
	Balancer    *Balancer
	DNS         *dns.Engine
	Sniff       bool
	DialTimeout time.Duration
	DirectDial  func(ctx context.Context, network, addr string) (net.Conn, error)
	DirectUDP   func(ctx context.Context) (net.PacketConn, error)
	OnError     func(dir string, err error)
	OnTraffic   func(tx, rx uint64)
	OnStream    func(delta int64)
}

type trafficConn struct {
	net.Conn
	onTraffic func(tx, rx uint64)
}

func (c *trafficConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 && c.onTraffic != nil {
		c.onTraffic(0, uint64(n))
	}
	return n, err
}

func (c *trafficConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 && c.onTraffic != nil {
		c.onTraffic(uint64(n), 0)
	}
	return n, err
}

func (c *trafficConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return c.Conn.Close()
}

func (c *trafficConn) CloseWithReset() error {
	if rc, ok := c.Conn.(interface{ CloseWithReset() error }); ok {
		return rc.CloseWithReset()
	}
	return c.Conn.Close()
}

// HandleTCP processes an accepted TCP connection targeted at target (host:port or ip:port).
func (d *Dispatcher) HandleTCP(ctx context.Context, conn net.Conn, target string) error {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return err
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum < 1 || portNum > 65535 {
		return errors.New("routing: invalid target port")
	}
	port := uint16(portNum)

	var ip netip.Addr
	domain := host
	if parsed, perr := netip.ParseAddr(host); perr == nil {
		ip = parsed.Unmap()
		domain = ""
		if d.DNS != nil {
			if mapped, ok := d.DNS.LookupFakeIP(ip); ok {
				domain = mapped
				ip = netip.Addr{} // route by real domain and send domain remotely
			}
		}
	}

	if d.Sniff && domain == "" {
		sniffHost, _, wrapped := SniffTCP(conn, defaultSniffTimeout)
		conn = wrapped
		if sniffHost != "" {
			domain = sniffHost
		}
	}

	dec := Decision{Action: ActionProxy}
	if d.Router != nil {
		dec = d.Router.Decide(domain, ip, port)
	}
	switch dec.Action {
	case ActionBlock:
		return nil
	case ActionDirect:
		return d.relayDirectTCP(ctx, conn, domain, ip, port)
	default:
		effTarget := target
		if domain != "" {
			effTarget = net.JoinHostPort(domain, portStr)
		}
		return d.relayProxyTCP(ctx, conn, effTarget, dec.Endpoint)
	}
}

func (d *Dispatcher) relayDirectTCP(ctx context.Context, conn net.Conn, domain string, ip netip.Addr, port uint16) error {
	portStr := strconv.Itoa(int(port))
	addr := ""
	if ip.IsValid() {
		addr = net.JoinHostPort(ip.String(), portStr)
	} else if d.DNS != nil && domain != "" {
		if rip, err := d.DNS.ResolveDirectIP(ctx, domain, false); err == nil {
			addr = net.JoinHostPort(rip.String(), portStr)
		}
	}
	if addr == "" {
		addr = net.JoinHostPort(domain, portStr)
	}
	dialFn := d.DirectDial
	if dialFn == nil {
		timeout := d.DialTimeout
		if timeout <= 0 {
			timeout = 10 * time.Second
		}
		dialFn = func(cctx context.Context, network, a string) (net.Conn, error) {
			return netbind.DialBypassContext(cctx, network, a, timeout)
		}
	}
	remote, err := dialFn(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	defer remote.Close()
	proxyutil.Relay(conn, remote, "direct<-client", "client<-direct", d.OnError)
	return nil
}

func (d *Dispatcher) relayProxyTCP(ctx context.Context, conn net.Conn, target, endpoint string) error {
	if d.Balancer == nil {
		return ErrNoEndpoints
	}
	stream, _, err := d.Balancer.OpenStream(ctx, endpoint)
	if err != nil {
		return err
	}
	defer stream.Close()
	if d.OnStream != nil {
		d.OnStream(1)
		defer d.OnStream(-1)
	}
	if err := tunnelproto.WriteStreamHeader(stream, tunnelproto.CmdTCP, target); err != nil {
		return err
	}
	var rc net.Conn = stream
	if d.OnTraffic != nil {
		rc = &trafficConn{Conn: stream, onTraffic: d.OnTraffic}
	}
	proxyutil.Relay(conn, rc, "proxy<-client", "client<-proxy", d.OnError)
	return nil
}

// UDPRelay routes per-destination UDP packets across DNS hijack (:53), DIRECT
// bypass sockets, BLOCK, and PROXY (native zero-HoL Datagram with CmdUDP fallback).
type UDPRelay struct {
	ctx        context.Context
	cancel     context.CancelFunc
	dispatcher *Dispatcher
	replyFn    func(srcAddr string, payload []byte)

	mu         sync.Mutex
	directSock net.PacketConn
	proxyDG    tunnelproto.DatagramSession
	proxyStr   net.Conn
	proxyMode  uint8 // 0=uninit, 1=datagram, 2=stream
	closed     bool
	wg         sync.WaitGroup
}

// NewUDPRelay creates a routed UDP session that delivers replies via replyFn.
func (d *Dispatcher) NewUDPRelay(parent context.Context, replyFn func(srcAddr string, payload []byte)) *UDPRelay {
	ctx, cancel := context.WithCancel(parent)
	return &UDPRelay{
		ctx:        ctx,
		cancel:     cancel,
		dispatcher: d,
		replyFn:    replyFn,
	}
}

// WriteTo routes a single UDP payload to target (host:port or ip:port).
func (u *UDPRelay) WriteTo(target string, payload []byte) error {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return err
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum < 1 || portNum > 65535 {
		return errors.New("routing: invalid UDP target port")
	}
	port := uint16(portNum)

	var ip netip.Addr
	domain := host
	if parsed, perr := netip.ParseAddr(host); perr == nil {
		ip = parsed.Unmap()
		domain = ""
		if u.dispatcher.DNS != nil {
			if mapped, ok := u.dispatcher.DNS.LookupFakeIP(ip); ok {
				domain = mapped
				ip = netip.Addr{}
			}
		}
	}
	if u.dispatcher.Sniff && domain == "" {
		if sh, _ := SniffUDP(payload); sh != "" {
			domain = sh
		}
	}

	// DNS hijack inside routed UDP relay.
	if port == 53 && u.dispatcher.DNS != nil {
		qCopy := make([]byte, len(payload))
		copy(qCopy, payload)
		go func(srcAddr string, q []byte) {
			resp, err := u.dispatcher.DNS.Exchange(u.ctx, q)
			if err == nil && len(resp) > 0 && u.replyFn != nil {
				u.replyFn(srcAddr, resp)
			}
		}(target, qCopy)
		return nil
	}

	dec := Decision{Action: ActionProxy}
	if u.dispatcher.Router != nil {
		dec = u.dispatcher.Router.Decide(domain, ip, port)
	}
	switch dec.Action {
	case ActionBlock:
		return nil
	case ActionDirect:
		return u.writeDirect(domain, ip, port, payload)
	default:
		effTarget := target
		if domain != "" {
			effTarget = net.JoinHostPort(domain, portStr)
		}
		return u.writeProxy(effTarget, payload, dec.Endpoint)
	}
}

func (u *UDPRelay) writeDirect(domain string, ip netip.Addr, port uint16, payload []byte) error {
	var dstIP netip.Addr
	if ip.IsValid() {
		dstIP = ip
	} else if u.dispatcher.DNS != nil && domain != "" {
		rip, err := u.dispatcher.DNS.ResolveDirectIP(u.ctx, domain, false)
		if err != nil {
			return err
		}
		dstIP = rip
	} else {
		ips, err := net.DefaultResolver.LookupNetIP(u.ctx, "ip", domain)
		if err != nil || len(ips) == 0 {
			return err
		}
		dstIP = ips[0].Unmap()
	}

	u.mu.Lock()
	if u.closed {
		u.mu.Unlock()
		return net.ErrClosed
	}
	sock := u.directSock
	if sock == nil {
		var pc net.PacketConn
		var err error
		if u.dispatcher.DirectUDP != nil {
			pc, err = u.dispatcher.DirectUDP(u.ctx)
		} else {
			pc, err = netbind.ListenPacketBypass(u.ctx, "udp", ":0")
		}
		if err != nil {
			u.mu.Unlock()
			return err
		}
		u.directSock = pc
		sock = pc
		u.wg.Add(1)
		go func(c net.PacketConn) {
			defer u.wg.Done()
			buf := make([]byte, 65535)
			for {
				n, raddr, rerr := c.ReadFrom(buf)
				if rerr != nil {
					return
				}
				if u.replyFn != nil {
					u.replyFn(raddr.String(), buf[:n])
				}
			}
		}(pc)
	}
	u.mu.Unlock()
	_, err := sock.WriteTo(payload, net.UDPAddrFromAddrPort(netip.AddrPortFrom(dstIP, port)))
	return err
}

func (u *UDPRelay) writeProxy(target string, payload []byte, endpoint string) error {
	u.mu.Lock()
	if u.closed {
		u.mu.Unlock()
		return net.ErrClosed
	}
	if u.proxyMode == 0 {
		if u.dispatcher.Balancer == nil {
			u.mu.Unlock()
			return ErrNoEndpoints
		}
		if dg, _, err := u.dispatcher.Balancer.OpenDatagram(u.ctx, endpoint); err == nil {
			u.proxyDG = dg
			u.proxyMode = 1
			u.wg.Add(1)
			go func(sess tunnelproto.DatagramSession) {
				defer u.wg.Done()
				buf := make([]byte, 65535)
				for {
					ap, dom, payload, rerr := sess.Receive(buf)
					if rerr != nil {
						return
					}
					srcAddr := dom
					if ap.IsValid() {
						srcAddr = ap.String()
					}
					if u.replyFn != nil {
						u.replyFn(srcAddr, payload)
					}
				}
			}(dg)
		} else if errors.Is(err, tunnelproto.ErrDatagramUnsupported) {
			st, _, serr := u.dispatcher.Balancer.OpenStream(u.ctx, endpoint)
			if serr != nil {
				u.mu.Unlock()
				return serr
			}
			if serr = tunnelproto.WriteStreamHeader(st, tunnelproto.CmdUDP, "0.0.0.0:0"); serr != nil {
				_ = st.Close()
				u.mu.Unlock()
				return serr
			}
			u.proxyStr = st
			u.proxyMode = 2
			u.wg.Add(1)
			go func(c net.Conn) {
				defer u.wg.Done()
				buf := make([]byte, 65535)
				for {
					srcAddr, payload, rerr := tunnelproto.ReadUDPFrame(c, buf)
					if rerr != nil {
						return
					}
					if u.replyFn != nil {
						u.replyFn(srcAddr, payload)
					}
				}
			}(st)
		} else {
			u.mu.Unlock()
			return err
		}
	}
	mode := u.proxyMode
	dg := u.proxyDG
	st := u.proxyStr
	u.mu.Unlock()

	if mode == 1 {
		var ap netip.AddrPort
		dom := target
		if parsed, err := netip.ParseAddrPort(target); err == nil {
			ap = netip.AddrPortFrom(parsed.Addr().Unmap(), parsed.Port())
			dom = ""
		}
		return dg.Send(ap, dom, payload)
	}
	return tunnelproto.WriteUDPFrame(st, target, payload)
}

// Close shuts down direct and proxy UDP handles owned by this relay.
func (u *UDPRelay) Close() error {
	u.mu.Lock()
	if u.closed {
		u.mu.Unlock()
		return nil
	}
	u.closed = true
	ds := u.directSock
	dg := u.proxyDG
	st := u.proxyStr
	u.mu.Unlock()

	u.cancel()
	if ds != nil {
		_ = ds.Close()
	}
	if dg != nil {
		_ = dg.Close()
	}
	if st != nil {
		_ = st.Close()
	}
	u.wg.Wait()
	return nil
}
