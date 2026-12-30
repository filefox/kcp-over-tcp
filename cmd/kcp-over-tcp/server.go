package main

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"time"

	"kcp-over-tcp/internal/config"
	"kcp-over-tcp/internal/crypto"
	"kcp-over-tcp/internal/faketcp"
	"kcp-over-tcp/internal/netbind"
	"kcp-over-tcp/internal/nfqueue"
	"kcp-over-tcp/internal/rawlink"
	"kcp-over-tcp/internal/socks5"
	"kcp-over-tcp/internal/stats"
	"kcp-over-tcp/internal/tunnel"
)

func splitServerPorts(cfg *config.Config, listenPorts []uint16, logger *log.Logger) (useSharePort bool, sharedPorts, dedicatedPorts []uint16) {
	useSharePort = cfg.SharePortEnabled()
	listenPort := listenPorts[0]
	if useSharePort && len(listenPorts) > 1 {
		listeners := detectKernelTCPListeners(listenPorts)
		explicitShare := cfg.SharePort != nil && *cfg.SharePort
		for _, p := range listenPorts {
			if listeners[p] || (explicitShare && p == listenPort) {
				if !listeners[p] {
					logger.Printf("WARNING: share_port=true kept primary port %d in NFQUEUE share mode even though no kernel TCP listener was found yet (protecting co-hosted web service during restarts)", p)
				}
				sharedPorts = append(sharedPorts, p)
			} else {
				dedicatedPorts = append(dedicatedPorts, p)
			}
		}
		if len(sharedPorts) == 0 {
			useSharePort = false
		}
		logger.Printf("server multi-port split: shared(NFQUEUE)=%v dedicated(RST-drop)=%v", sharedPorts, dedicatedPorts)
		return useSharePort, sharedPorts, dedicatedPorts
	}
	if useSharePort {
		return true, listenPorts, nil
	}
	return false, nil, listenPorts
}

func resolveFallbackAddr(cfg *config.Config, useSharePort bool, dedicatedPorts []uint16) string {
	if !cfg.TLS.Enabled || (useSharePort && len(dedicatedPorts) == 0) {
		return ""
	}
	fb := strings.TrimSpace(cfg.TLS.FallbackAddr)
	switch strings.ToLower(fb) {
	case "none", "off", "false":
		return ""
	case "":
		if len(cfg.TLS.ServerNames) > 0 && strings.TrimSpace(cfg.TLS.ServerNames[0]) != "" {
			return net.JoinHostPort(strings.TrimSpace(cfg.TLS.ServerNames[0]), "443")
		}
		return ""
	default:
		if _, _, err := net.SplitHostPort(fb); err == nil {
			return fb
		}
		return net.JoinHostPort(fb, "443")
	}
}

func runNFQueueLoop(ctx context.Context, nfq *nfqueue.Queue, srvConn *faketcp.ServerConn, logger *log.Logger) {
	buf := make([]byte, 16384)
	backoff := 10 * time.Millisecond
	for {
		if ctx.Err() != nil {
			return
		}
		pkt, ok, err := nfq.ReadPacket(buf)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			logger.Printf("nfqueue read error (retrying in %s): %v", backoff, err)
			timer := time.NewTimer(backoff)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			backoff = min(backoff*2, 2*time.Second)
			continue
		}
		backoff = 10 * time.Millisecond
		if !ok {
			continue
		}
		srvConn.HandleSharePacket(pkt.ID, pkt.Payload)
	}
}

type tlsProbeTarget struct {
	addr string
	sni  string
}

func collectTLSProbeTargets(cfg *config.Config, env *rawlink.NetEnv, sharedPorts []uint16, useSharePort bool, fallbackAddr string) []tlsProbeTarget {
	var targets []tlsProbeTarget
	if useSharePort && len(sharedPorts) > 0 {
		probeHosts := []string{"127.0.0.1"}
		if env.LocalIP.IsValid() && !env.LocalIP.IsUnspecified() && !env.LocalIP.IsLoopback() {
			probeHosts = append(probeHosts, env.LocalIP.String())
		}
		for _, h := range probeHosts {
			localAddr := net.JoinHostPort(h, fmt.Sprintf("%d", sharedPorts[0]))
			if len(cfg.TLS.ServerNames) > 0 {
				for _, sn := range cfg.TLS.ServerNames {
					if sn = strings.TrimSpace(sn); sn != "" {
						targets = append(targets, tlsProbeTarget{addr: localAddr, sni: sn})
					}
				}
			} else {
				targets = append(targets, tlsProbeTarget{addr: localAddr})
			}
		}
	}
	if fallbackAddr != "" {
		probeSNI := ""
		if len(cfg.TLS.ServerNames) > 0 {
			probeSNI = strings.TrimSpace(cfg.TLS.ServerNames[0])
		}
		targets = append(targets, tlsProbeTarget{addr: fallbackAddr, sni: probeSNI})
	} else if useSharePort && !isDisabledFallback(cfg.TLS.FallbackAddr) && len(cfg.TLS.ServerNames) > 0 {
		if sn := strings.TrimSpace(cfg.TLS.ServerNames[0]); sn != "" {
			targets = append(targets, tlsProbeTarget{addr: net.JoinHostPort(sn, "443"), sni: sn})
		}
	}
	return targets
}

func isDisabledFallback(fb string) bool {
	switch strings.ToLower(strings.TrimSpace(fb)) {
	case "none", "off", "false":
		return true
	default:
		return false
	}
}

func runTLSProfileProbe(ctx context.Context, targets []tlsProbeTarget, alpn []string, outboundIface string, srvConn *faketcp.ServerConn, logger *log.Logger) {
	dialer := netbind.NewDialer(2500*time.Millisecond, outboundIface)
	var lastErr error
	var lastAddr string
	for _, t := range targets {
		if ctx.Err() != nil {
			return
		}
		probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		profiles, err := crypto.ProbeSiteTLSWithDialer(probeCtx, dialer.DialContext, t.addr, t.sni, alpn, 3)
		cancel()
		if err != nil {
			lastErr = err
			lastAddr = t.addr
			continue
		}
		srvConn.SetTLSFlights(profiles)
		logger.Printf("TLS ServerHello profile sampled from %s (sni=%s, %d samples, cipher=0x%04x, group=0x%04x, ccs=%v, records=%v)",
			t.addr, t.sni, len(profiles), profiles[0].CipherSuite, profiles[0].KeyShareGroup, profiles[0].HasCCS, profiles[0].RecordSizes)
		return
	}
	if lastErr != nil {
		logger.Printf("TLS ServerHello profile probe skipped (%s): %v", lastAddr, lastErr)
	}
}

func startTLSProfileProbe(
	ctx context.Context,
	cfg *config.Config,
	env *rawlink.NetEnv,
	sharedPorts []uint16,
	useSharePort bool,
	fallbackAddr string,
	srvConn *faketcp.ServerConn,
	logger *log.Logger,
) {
	if !cfg.TLS.Enabled {
		return
	}
	targets := collectTLSProbeTargets(cfg, env, sharedPorts, useSharePort, fallbackAddr)
	if len(targets) == 0 {
		return
	}
	alpn := append([]string(nil), cfg.TLS.ALPN...)
	go runTLSProfileProbe(ctx, targets, alpn, cfg.OutboundInterface, srvConn, logger)
}

func discoverServerLinkSpec(cfg *config.Config, listenIP netip.Addr, listenPorts []uint16, useSharePort bool, queueNum uint16, logger *log.Logger) (*rawlink.NetEnv, rawlink.FilterSpec, bool, error) {
	targetHint := netip.IPv4Unspecified()
	if listenIP.Is6() {
		targetHint = netip.IPv6Unspecified()
	}
	localIPOverride := cfg.LocalIP
	if localIPOverride == "" && !listenIP.IsUnspecified() {
		localIPOverride = listenIP.String()
	}
	env, err := rawlink.DiscoverNetEnv(targetHint, cfg.Interface, localIPOverride, "")
	if err != nil {
		return nil, rawlink.FilterSpec{}, false, err
	}
	dualStack := listenIP.Is6() && listenIP.IsUnspecified() && cfg.LocalIP == ""
	if !listenIP.IsUnspecified() {
		env.LocalIP = listenIP
	} else if dualStack {
		env.LocalIP = netip.IPv6Unspecified()
	}
	listenPort := listenPorts[0]
	spec := rawlink.FilterSpec{
		IsServer:  true,
		DualStack: dualStack,
		SharePort: useSharePort,
		LocalIP:   env.LocalIP,
		Port:      listenPort,
		Ports:     listenPorts,
	}
	stackLabel := ""
	if dualStack {
		stackLabel = " (dual-stack IPv4+IPv6)"
	}
	if useSharePort {
		stackLabel += fmt.Sprintf(" (share_port nfqueue=%d)", queueNum)
	}
	listenDesc := netip.AddrPortFrom(env.LocalIP, listenPort).String()
	if len(listenPorts) > 1 {
		listenDesc = fmt.Sprintf("%s ports=%v", env.LocalIP, listenPorts)
	}
	outDesc := ""
	if cfg.OutboundInterface != "" {
		outDesc = fmt.Sprintf(" outbound_iface=%s", cfg.OutboundInterface)
	}
	logger.Printf("server iface=%s%s listen=%s%s mac=%s bpf=%q",
		env.InterfaceName, outDesc, listenDesc, stackLabel, net.HardwareAddr(env.LocalMAC[:]), spec.BPFString())
	return env, spec, dualStack, nil
}

func buildFakeTCPServerConfig(
	cfg *config.Config,
	env *rawlink.NetEnv,
	listenPorts, sharedPorts []uint16,
	dualStack, useSharePort, hasDynHijack bool,
	fallbackAddr string,
	nfq *nfqueue.Queue,
	counters *stats.Counters,
) faketcp.ServerConfig {
	var shareVerdict func(uint32, uint32, uint32)
	if nfq != nil {
		shareVerdict = func(id, verdict, mark uint32) {
			_ = nfq.Verdict(id, verdict, mark)
		}
	}
	return faketcp.ServerConfig{
		Env:                *env,
		ListenPort:         listenPorts[0],
		ListenPorts:        listenPorts,
		DualStack:          dualStack,
		SharePort:          useSharePort,
		SharePorts:         sharedPorts,
		ShareDestroyOrphan: useSharePort && hasDynHijack,
		ShareVerdict:       shareVerdict,
		PSK:                []byte(cfg.PSK),
		Cipher:             cfg.Cipher,
		TLS: crypto.TLSOptions{
			Enabled:     cfg.TLS.Enabled,
			ServerNames: cfg.TLS.ServerNames,
			Cipher:      cfg.Cipher,
		},
		FallbackAddr:      fallbackAddr,
		OutboundInterface: cfg.OutboundInterface,
		VerifyChecksum:    cfg.VerifyChecksumEnabled(),
		PendingLimit:      cfg.PendingLimit,
		PendingTimeout:    cfg.PendingTimeout,
		SessionTimeout:    cfg.SessionTimeout,
		Hooks: faketcp.Hooks{
			OnTx:          counters.AddTx,
			OnRx:          counters.AddRx,
			OnAuthDrop:    counters.IncAuthDrop,
			OnRxQueueDrop: counters.IncRxQueueDrop,
		},
	}
}

func runServer(ctx context.Context, cfg *config.Config, autoFW bool, fwBackend string, counters *stats.Counters, logger *log.Logger) int {
	if runtime.GOOS == "darwin" {
		logger.Println("server mode is not supported on macOS (darwin demo build is client-only); run the server on Linux")
		return 1
	}
	listenIP, listenPorts, err := cfg.ResolvedListenAddrPorts()
	if err != nil {
		logger.Printf("invalid listen config: %v", err)
		return 1
	}
	listenPort := listenPorts[0]
	useSharePort, sharedPorts, dedicatedPorts := splitServerPorts(cfg, listenPorts, logger)

	queueNum := cfg.ResolvedShareQueueNum()
	var nfq *nfqueue.Queue
	if useSharePort {
		nfq, err = nfqueue.Open(queueNum)
		if err != nil {
			logger.Printf("open nfqueue %d failed (required for share_port): %v", queueNum, err)
			return 1
		}
		defer nfq.Close()
	}

	hasDynHijack := false
	if len(sharedPorts) > 0 {
		var cleanupShareFW func()
		cleanupShareFW, hasDynHijack = setupServerFirewall(listenIP.String(), sharedPorts, true, queueNum, autoFW, fwBackend, logger)
		defer cleanupShareFW()
	}
	if len(dedicatedPorts) > 0 {
		cleanupDedFW, _ := setupServerFirewall(listenIP.String(), dedicatedPorts, false, queueNum, autoFW, fwBackend, logger)
		defer cleanupDedFW()
	}
	if cfg.OutboundInterface != "" {
		if err := netbind.ValidateInterface(cfg.OutboundInterface); err != nil {
			logger.Printf("invalid outbound_interface: %v", err)
			return 1
		}
	}

	env, spec, dualStack, err := discoverServerLinkSpec(cfg, listenIP, listenPorts, useSharePort, queueNum, logger)
	if err != nil {
		logger.Printf("network environment discovery failed: %v", err)
		return 1
	}
	link, err := rawlink.OpenLive(env.InterfaceName, spec)
	if err != nil {
		logger.Printf("open rawlink failed: %v", err)
		return 1
	}
	defer link.Close()

	fallbackAddr := resolveFallbackAddr(cfg, useSharePort, dedicatedPorts)
	srvConn, err := faketcp.ListenServer(link, buildFakeTCPServerConfig(
		cfg, env, listenPorts, sharedPorts, dualStack, useSharePort, hasDynHijack, fallbackAddr, nfq, counters,
	))
	if err != nil {
		logger.Printf("listen faketcp server failed: %v", err)
		return 1
	}
	defer srvConn.Close()

	if nfq != nil {
		go runNFQueueLoop(ctx, nfq, srvConn, logger)
	}
	startTLSProfileProbe(ctx, cfg, env, sharedPorts, useSharePort, fallbackAddr, srvConn, logger)

	tunSrv, err := tunnel.NewServer(srvConn, cfg, func(stream net.Conn) {
		counters.IncStream()
		defer counters.DecStream()
		socks5.HandleServerStreamWithOptions(ctx, stream, socks5.ServerOptions{
			DialTimeout:       10 * time.Second,
			OutboundInterface: cfg.OutboundInterface,
		})
	})
	if err != nil {
		logger.Printf("init tunnel server failed: %v", err)
		return 1
	}
	tunSrv.SetFECLogger(logger.Printf)
	defer tunSrv.Close()

	logger.Printf("Fake-TCP KCP server ready on %s (cipher=%s tls=%v kcp=%s mtu=%d fec=%d/%d)",
		netip.AddrPortFrom(env.LocalIP, listenPort), cfg.Cipher, cfg.TLS.Enabled, cfg.KCP.Mode, cfg.KCP.MTU, cfg.KCP.DataShards, cfg.KCP.ParityShards)

	if err := tunSrv.Serve(ctx); err != nil {
		logger.Printf("tunnel server exited with error: %v", err)
		return 1
	}
	return 0
}
