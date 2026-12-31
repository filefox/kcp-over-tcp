//go:build !lite

package tun

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const (
	tunNICID        tcpip.NICID = 1
	udpIdleTimeout              = 60 * time.Second
)

// Stack runs a user-space gVisor TCP/IP stack over a PacketDevice, terminating
// TCP connections locally and forwarding DNS (:53) and UDP datagrams via Dispatcher.
type Stack struct {
	dev    PacketDevice
	ipSt   *stack.Stack
	linkEP *channel.Endpoint
	logger func(string, ...any)
	cancel context.CancelFunc
	wg     sync.WaitGroup
	once   sync.Once
}

// NewStackWithDevice attaches a gVisor netstack instance to dev and starts forwarding.
func NewStackWithDevice(parentCtx context.Context, dev PacketDevice, cfg StackConfig) (*Stack, error) {
	if dev == nil {
		return nil, errors.New("tun: nil device")
	}
	if cfg.Dispatcher == nil {
		return nil, errors.New("tun: nil dispatcher")
	}
	mtu := dev.MTU()
	if mtu <= 0 {
		mtu = 1500
	}
	ctx, cancel := context.WithCancel(parentCtx)
	ipSt := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{
			ipv4.NewProtocol,
			ipv6.NewProtocol,
		},
		TransportProtocols: []stack.TransportProtocolFactory{
			tcp.NewProtocol,
			udp.NewProtocol,
			icmp.NewProtocol4,
			icmp.NewProtocol6,
		},
	})
	ep := channel.New(512, uint32(mtu), "")
	if tcpErr := ipSt.CreateNIC(tunNICID, ep); tcpErr != nil {
		cancel()
		return nil, fmt.Errorf("tun: CreateNIC: %s", tcpErr)
	}
	if tcpErr := ipSt.SetPromiscuousMode(tunNICID, true); tcpErr != nil {
		cancel()
		return nil, fmt.Errorf("tun: SetPromiscuousMode: %s", tcpErr)
	}
	if tcpErr := ipSt.SetSpoofing(tunNICID, true); tcpErr != nil {
		cancel()
		return nil, fmt.Errorf("tun: SetSpoofing: %s", tcpErr)
	}
	ipSt.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: tunNICID},
		{Destination: header.IPv6EmptySubnet, NIC: tunNICID},
	})

	// Local TCP termination -> Dispatcher.HandleTCP.
	tcpFwd := tcp.NewForwarder(ipSt, 0, 1024, func(r *tcp.ForwarderRequest) {
		var wq waiter.Queue
		id := r.ID()
		tep, tcpErr := r.CreateEndpoint(&wq)
		if tcpErr != nil {
			r.Complete(true)
			return
		}
		r.Complete(false)
		conn := gonet.NewTCPConn(&wq, tep)
		dstIP, ok := netip.AddrFromSlice(id.LocalAddress.AsSlice())
		if !ok {
			_ = conn.Close()
			return
		}
		target := netip.AddrPortFrom(dstIP.Unmap(), id.LocalPort).String()
		go func() {
			defer conn.Close()
			if err := cfg.Dispatcher.HandleTCP(ctx, conn, target); err != nil && cfg.Logger != nil && ctx.Err() == nil {
				cfg.Logger("[tun][tcp] %s: %v", target, err)
			}
		}()
	})
	ipSt.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)

	// UDP forwarding: :53 -> DNS Engine; other UDP -> routed UDPRelay.
	udpFwd := udp.NewForwarder(ipSt, func(r *udp.ForwarderRequest) bool {
		var wq waiter.Queue
		id := r.ID()
		uep, tcpErr := r.CreateEndpoint(&wq)
		if tcpErr != nil {
			return false
		}
		uconn := gonet.NewUDPConn(&wq, uep)
		dstIP, ok := netip.AddrFromSlice(id.LocalAddress.AsSlice())
		if !ok {
			_ = uconn.Close()
			return false
		}
		target := netip.AddrPortFrom(dstIP.Unmap(), id.LocalPort).String()
		go handleTUNUDP(ctx, uconn, id.LocalPort, target, cfg)
		return true
	})
	ipSt.SetTransportProtocolHandler(udp.ProtocolNumber, udpFwd.HandlePacket)

	st := &Stack{
		dev:    dev,
		ipSt:   ipSt,
		linkEP: ep,
		logger: cfg.Logger,
		cancel: cancel,
	}
	st.wg.Add(2)
	go func() {
		defer st.wg.Done()
		st.pumpDeviceToStack(ctx, mtu)
	}()
	go func() {
		defer st.wg.Done()
		st.pumpStackToDevice(ctx)
	}()
	return st, nil
}

func handleTUNUDP(ctx context.Context, conn *gonet.UDPConn, dstPort uint16, target string, cfg StackConfig) {
	defer conn.Close()
	buf := make([]byte, 65535)

	if dstPort == 53 && cfg.Dispatcher.DNS != nil {
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		n, err := conn.Read(buf)
		if err != nil || n <= 0 {
			return
		}
		resp, err := cfg.Dispatcher.DNS.Exchange(ctx, buf[:n])
		if err == nil && len(resp) > 0 {
			_, _ = conn.Write(resp)
		}
		return
	}

	relay := cfg.Dispatcher.NewUDPRelay(ctx, func(_ string, payload []byte) {
		_, _ = conn.Write(payload)
	})
	defer relay.Close()
	for {
		_ = conn.SetReadDeadline(time.Now().Add(udpIdleTimeout))
		n, err := conn.Read(buf)
		if err != nil {
			return
		}
		if err := relay.WriteTo(target, buf[:n]); err != nil && cfg.Logger != nil && ctx.Err() == nil {
			cfg.Logger("[tun][udp] %s: %v", target, err)
		}
	}
}

func (s *Stack) pumpDeviceToStack(ctx context.Context, mtu int) {
	buf := make([]byte, mtu+64)
	errStreak := 0
	for {
		n, err := s.dev.ReadPacket(buf)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			errStreak++
			if errStreak >= 10 {
				if s.logger != nil {
					s.logger("[tun] fatal device read error after %d attempts: %v", errStreak, err)
				}
				_ = s.Close()
				return
			}
			time.Sleep(time.Duration(errStreak) * 10 * time.Millisecond)
			continue
		}
		errStreak = 0
		if n < 20 {
			continue
		}
		var proto tcpip.NetworkProtocolNumber
		switch buf[0] >> 4 {
		case 4:
			proto = ipv4.ProtocolNumber
		case 6:
			proto = ipv6.ProtocolNumber
		default:
			continue
		}
		pktBuf := stack.NewPacketBuffer(stack.PacketBufferOptions{
			Payload: buffer.MakeWithData(buf[:n]),
		})
		s.linkEP.InjectInbound(proto, pktBuf)
		pktBuf.DecRef()
	}
}

func (s *Stack) pumpStackToDevice(ctx context.Context) {
	for {
		pkt := s.linkEP.ReadContext(ctx)
		if pkt == nil {
			return
		}
		v := pkt.ToView()
		data := v.AsSlice()
		_ = s.dev.WritePacket(data)
		v.Release()
		pkt.DecRef()
	}
}

// DeviceName returns the underlying OS TUN interface name.
func (s *Stack) DeviceName() string {
	if s == nil || s.dev == nil {
		return ""
	}
	return s.dev.Name()
}

// Close tears down the gVisor stack, stops packet pumps, and removes OS TUN/routes.
func (s *Stack) Close() error {
	var err error
	s.once.Do(func() {
		s.cancel()
		s.linkEP.Close()
		s.ipSt.Close()
		err = s.dev.Close()
		s.wg.Wait()
	})
	return err
}

// Ensure gonet satisfies net.Conn (compile-time sanity).
var _ net.Conn = (*gonet.TCPConn)(nil)
