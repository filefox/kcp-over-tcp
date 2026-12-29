package main

import (
	"context"
	"fmt"
	"log"
	"sync"

	"kcp-over-tcp/internal/config"
	"kcp-over-tcp/internal/httpproxy"
	"kcp-over-tcp/internal/socks5"
	"kcp-over-tcp/internal/stats"
	"kcp-over-tcp/internal/tunnel"
	"kcp-over-tcp/internal/vless"
)

type inboundServer interface {
	Serve(context.Context) error
}

func runInboundServer(ctx context.Context, epName, proto string, srv inboundServer, wg *sync.WaitGroup, errCh chan<- error) {
	defer wg.Done()
	if err := srv.Serve(ctx); err != nil {
		errCh <- fmt.Errorf("[%s] %s: %w", epName, proto, err)
	}
}

func spawnInbound(ctx context.Context, epName, proto string, srv inboundServer, wg *sync.WaitGroup, errCh chan<- error) {
	wg.Add(1)
	go runInboundServer(ctx, epName, proto, srv, wg, errCh)
}

func startEndpointInbounds(
	ctx context.Context,
	ep *config.Config,
	pool *tunnel.ClientPool,
	counters *stats.Counters,
	logger *log.Logger,
	wg *sync.WaitGroup,
	errCh chan<- error,
) error {
	relayErrFn := func(proto string) func(string, error) {
		return func(dir string, err error) {
			logger.Printf("[%s][%s] relay error (%s): %v", ep.Name, proto, dir, err)
		}
	}

	if ep.SOCKS5.Listen != "" {
		s5 := socks5.NewClientServer(ep.SOCKS5.Listen, ep.SOCKS5.Username, ep.SOCKS5.Password, pool.OpenStream, socks5.StreamCallbacks{
			OnStreamOpen:  counters.IncStream,
			OnStreamClose: counters.DecStream,
			OnError:       relayErrFn("socks5"),
		})
		logger.Printf("[%s] SOCKS5 listening on %s (cipher=%s tls=%v sni=%s fp=%s kcp=%s mtu=%d fec=%d/%d conns=%d)",
			ep.Name, ep.SOCKS5.Listen, ep.Cipher, ep.TLS.Enabled, ep.TLS.SNI, ep.TLS.Fingerprint, ep.KCP.Mode, ep.KCP.MTU, ep.KCP.DataShards, ep.KCP.ParityShards, ep.ConnNum)
		spawnInbound(ctx, ep.Name, "socks5", s5, wg, errCh)
	}

	if ep.HTTP.Listen != "" {
		hp := httpproxy.NewServer(ep.HTTP.Listen, ep.HTTP.Username, ep.HTTP.Password, pool.OpenStream, httpproxy.Callbacks{
			OnStreamOpen:  counters.IncStream,
			OnStreamClose: counters.DecStream,
			OnError:       relayErrFn("http"),
		})
		logger.Printf("[%s] HTTP proxy listening on %s (cipher=%s tls=%v sni=%s fp=%s kcp=%s mtu=%d fec=%d/%d conns=%d)",
			ep.Name, ep.HTTP.Listen, ep.Cipher, ep.TLS.Enabled, ep.TLS.SNI, ep.TLS.Fingerprint, ep.KCP.Mode, ep.KCP.MTU, ep.KCP.DataShards, ep.KCP.ParityShards, ep.ConnNum)
		spawnInbound(ctx, ep.Name, "http", hp, wg, errCh)
	}

	if ep.VLESS.Listen != "" {
		vs, err := vless.NewServer(ep.VLESS.Listen, ep.VLESS.UUID, pool.OpenStream, vless.Callbacks{
			OnStreamOpen:  counters.IncStream,
			OnStreamClose: counters.DecStream,
			OnError:       relayErrFn("vless"),
		})
		if err != nil {
			return fmt.Errorf("[%s] init VLESS inbound failed: %w", ep.Name, err)
		}
		logger.Printf("[%s] VLESS listening on %s (uuid=%s tls=%v sni=%s kcp=%s mtu=%d fec=%d/%d)",
			ep.Name, ep.VLESS.Listen, ep.VLESS.UUID, ep.TLS.Enabled, ep.TLS.SNI, ep.KCP.Mode, ep.KCP.MTU, ep.KCP.DataShards, ep.KCP.ParityShards)
		spawnInbound(ctx, ep.Name, "vless", vs, wg, errCh)
	}

	if ep.Forward.Listen != "" {
		fwd := vless.NewForwardServer(ep.Forward.Listen, ep.Forward.Target, pool.OpenStream, vless.Callbacks{
			OnStreamOpen:  counters.IncStream,
			OnStreamClose: counters.DecStream,
			OnError:       relayErrFn("forward"),
		})
		logger.Printf("[%s] TCP forward listening on %s -> remote %s", ep.Name, ep.Forward.Listen, ep.Forward.Target)
		spawnInbound(ctx, ep.Name, "forward", fwd, wg, errCh)
	}
	return nil
}
