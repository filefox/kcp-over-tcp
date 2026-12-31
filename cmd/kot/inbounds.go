package main

import (
	"context"
	"fmt"
	"log"
	"net"
	"sync"

	"kot/internal/config"
	"kot/internal/httpproxy"
	"kot/internal/socks5"
	"kot/internal/stats"
	"kot/internal/tunnelproto"
	"kot/internal/vless"
)

type inboundServer interface {
	Serve(context.Context) error
	Close() error
}

type endpointInboundSet struct {
	cancel  context.CancelFunc
	servers []inboundServer
	wg      sync.WaitGroup
}

func (s *endpointInboundSet) stop() {
	if s == nil {
		return
	}
	if s.cancel != nil {
		s.cancel()
	}
	for _, srv := range s.servers {
		_ = srv.Close()
	}
	s.wg.Wait()
}

func runInboundServer(ctx context.Context, epName, proto string, srv inboundServer, wg *sync.WaitGroup, errCh chan<- error) {
	defer wg.Done()
	if err := srv.Serve(ctx); err != nil {
		if ctx.Err() != nil {
			return
		}
		errCh <- fmt.Errorf("[%s] %s: %w", epName, proto, err)
	}
}

func startEndpointInboundsManaged(
	parentCtx context.Context,
	ep *config.Config,
	openStream func(context.Context) (net.Conn, error),
	counters *stats.Counters,
	logger *log.Logger,
	errCh chan<- error,
	openDatagramOpt ...func(context.Context) (tunnelproto.DatagramSession, error),
) (*endpointInboundSet, error) {
	var openDatagram func(context.Context) (tunnelproto.DatagramSession, error)
	if len(openDatagramOpt) > 0 {
		openDatagram = openDatagramOpt[0]
	}
	childCtx, cancel := context.WithCancel(parentCtx)
	set := &endpointInboundSet{cancel: cancel}
	relayErrFn := func(proto string) func(string, error) {
		return func(dir string, err error) {
			logger.Printf("[%s][%s] relay error (%s): %v", ep.Name, proto, dir, err)
		}
	}

	var entries []struct {
		proto string
		srv   inboundServer
	}
	if ep.SOCKS5.Listen != "" {
		s5 := socks5.NewClientServer(ep.SOCKS5.Listen, ep.SOCKS5.Username, ep.SOCKS5.Password, openStream, socks5.StreamCallbacks{
			OnStreamOpen:  counters.IncStream,
			OnStreamClose: counters.DecStream,
			OnError:       relayErrFn("socks5"),
		})
		if openDatagram != nil && ep.Datagram.EnabledOrDefault() {
			s5.SetOpenDatagram(openDatagram)
		}
		logger.Printf("[%s] SOCKS5 listening on %s (cipher=%s tls=%v sni=%s fp=%s kcp=%s mtu=%d fec=%d/%d conns=%d)",
			ep.Name, ep.SOCKS5.Listen, ep.Cipher, ep.TLS.Enabled, ep.TLS.SNI, ep.TLS.Fingerprint, ep.KCP.Mode, ep.KCP.MTU, ep.KCP.DataShards, ep.KCP.ParityShards, ep.ConnNum)
		entries = append(entries, struct {
			proto string
			srv   inboundServer
		}{"socks5", s5})
	}

	if ep.HTTP.Listen != "" {
		hp := httpproxy.NewServer(ep.HTTP.Listen, ep.HTTP.Username, ep.HTTP.Password, openStream, httpproxy.Callbacks{
			OnStreamOpen:  counters.IncStream,
			OnStreamClose: counters.DecStream,
			OnError:       relayErrFn("http"),
		})
		logger.Printf("[%s] HTTP proxy listening on %s (cipher=%s tls=%v sni=%s fp=%s kcp=%s mtu=%d fec=%d/%d conns=%d)",
			ep.Name, ep.HTTP.Listen, ep.Cipher, ep.TLS.Enabled, ep.TLS.SNI, ep.TLS.Fingerprint, ep.KCP.Mode, ep.KCP.MTU, ep.KCP.DataShards, ep.KCP.ParityShards, ep.ConnNum)
		entries = append(entries, struct {
			proto string
			srv   inboundServer
		}{"http", hp})
	}

	if ep.VLESS.Listen != "" {
		vs, err := vless.NewServer(ep.VLESS.Listen, ep.VLESS.UUID, openStream, vless.Callbacks{
			OnStreamOpen:  counters.IncStream,
			OnStreamClose: counters.DecStream,
			OnError:       relayErrFn("vless"),
		})
		if err != nil {
			cancel()
			return nil, fmt.Errorf("[%s] init VLESS inbound failed: %w", ep.Name, err)
		}
		if openDatagram != nil && ep.Datagram.EnabledOrDefault() {
			vs.SetOpenDatagram(openDatagram)
		}
		logger.Printf("[%s] VLESS listening on %s (uuid=%s tls=%v sni=%s kcp=%s mtu=%d fec=%d/%d)",
			ep.Name, ep.VLESS.Listen, ep.VLESS.UUID, ep.TLS.Enabled, ep.TLS.SNI, ep.KCP.Mode, ep.KCP.MTU, ep.KCP.DataShards, ep.KCP.ParityShards)
		entries = append(entries, struct {
			proto string
			srv   inboundServer
		}{"vless", vs})
	}

	if ep.Forward.Listen != "" {
		fwd := vless.NewForwardServer(ep.Forward.Listen, ep.Forward.Target, openStream, vless.Callbacks{
			OnStreamOpen:  counters.IncStream,
			OnStreamClose: counters.DecStream,
			OnError:       relayErrFn("forward"),
		})
		logger.Printf("[%s] TCP forward listening on %s -> remote %s", ep.Name, ep.Forward.Listen, ep.Forward.Target)
		entries = append(entries, struct {
			proto string
			srv   inboundServer
		}{"forward", fwd})
	}

	for _, e := range entries {
		set.servers = append(set.servers, e.srv)
		set.wg.Add(1)
		go runInboundServer(childCtx, ep.Name, e.proto, e.srv, &set.wg, errCh)
	}
	return set, nil
}
