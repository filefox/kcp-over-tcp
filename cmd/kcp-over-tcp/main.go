package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"kcp-over-tcp/internal/clash"
	"kcp-over-tcp/internal/config"
	"kcp-over-tcp/internal/crypto"
	"kcp-over-tcp/internal/faketcp"
	"kcp-over-tcp/internal/firewall"
	"kcp-over-tcp/internal/httpproxy"
	"kcp-over-tcp/internal/nfqueue"
	"kcp-over-tcp/internal/rawlink"
	"kcp-over-tcp/internal/socks5"
	"kcp-over-tcp/internal/stats"
	"kcp-over-tcp/internal/tunnel"
	"kcp-over-tcp/internal/vless"
)

func main() {
	applyDefaultMemoryLimit()
	os.Exit(runCLI(os.Args[1:], os.Stdout, os.Stderr))
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: kcp-over-tcp <client|server|firewall-rules|clash-provider|version> [flags]")
	fmt.Fprintln(w, "Subcommands:")
	fmt.Fprintln(w, "  client          Run SOCKS5/HTTP/VLESS/Forward client over KCP-over-FakeTCP")
	fmt.Fprintln(w, "  server          Run KCP-over-FakeTCP proxy server")
	fmt.Fprintln(w, "  firewall-rules  Print exact OS firewall rules to suppress kernel RST packets")
	fmt.Fprintln(w, "  clash-provider  Print OpenClash/Mihomo proxy-providers YAML for configured endpoints")
	fmt.Fprintln(w, "  version         Print version information (aliases: -v, -V, -version, --version; --short for tag only)")
}

func runCLI(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}
	sub := args[0]
	switch sub {
	case "client":
		return runProxy("client", args[1:], stdout, stderr)
	case "server":
		return runProxy("server", args[1:], stdout, stderr)
	case "firewall-rules":
		return runFirewallRules(args[1:], stdout, stderr)
	case "clash-provider":
		return runClashProvider(args[1:], stdout, stderr)
	case "version", "-v", "-V", "-version", "--version":
		return runVersion(args[1:], stdout, stderr)
	case "-h", "--help", "help":
		printUsage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "unknown subcommand %q\n", sub)
		printUsage(stderr)
		return 2
	}
}

func runClashProvider(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("clash-provider", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("c", "", "path to YAML config file")
	publicHost := fs.String("host", "", "public/LAN IP advertised in Clash proxy entries")
	format := fs.String("format", "provider", "output format: provider, profile, or merge")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *cfgPath == "" {
		fmt.Fprintln(stderr, "error: -c <config.yaml> is required")
		return 2
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if err := cfg.Validate("client"); err != nil {
		fmt.Fprintf(stderr, "error: invalid config: %v\n", err)
		return 1
	}
	var yml string
	switch *format {
	case "provider", "":
		yml, err = clash.RenderProviderYAML(cfg, *publicHost)
	case "profile":
		yml, err = clash.RenderFullProfileYAML(cfg, *publicHost)
	case "merge":
		yml, err = clash.RenderMergeYAML(cfg, "")
	default:
		fmt.Fprintf(stderr, "error: unsupported -format %q (expected provider|profile|merge)\n", *format)
		return 2
	}
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	fmt.Fprint(stdout, yml)
	return 0
}

func runFirewallRules(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("firewall-rules", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("c", "", "path to YAML config file")
	mode := fs.String("mode", "", "mode override: client or server")
	osName := fs.String("os", runtime.GOOS, "target OS: linux, windows, or darwin (macOS, demo)")
	backend := fs.String("backend", "", "firewall backend: auto, iptables, nftables, netsh, or pf (macOS)")
	sharePort := fs.Bool("share-port", true, "render kernel-native port-sharing rules (NFQUEUE bypass for existing service like Caddy; use --share-port=false for standalone RST suppression)")
	queueNum := fs.Uint("queue-num", 0, "NFQUEUE number override for --share-port (default 4430)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *cfgPath == "" {
		fmt.Fprintln(stderr, "error: -c <config.yaml> is required")
		return 2
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	resolvedMode := *mode
	if resolvedMode == "" {
		if cfg.Mode != "" {
			resolvedMode = cfg.Mode
		} else if cfg.ServerAddr != "" || len(cfg.Endpoints) > 0 {
			resolvedMode = "client"
		} else {
			resolvedMode = "server"
		}
	}
	if err := cfg.Validate(resolvedMode); err != nil {
		fmt.Fprintf(stderr, "error: invalid config: %v\n", err)
		return 1
	}

	if resolvedMode == "client" {
		var targets []firewall.Target
		for _, ep := range cfg.ResolvedEndpoints() {
			ip, p, err := config.ParseIPHostPort(ep.ServerAddr)
			if err != nil {
				fmt.Fprintf(stderr, "error: %v\n", err)
				return 1
			}
			targets = append(targets, firewall.Target{IP: ip.String(), Port: p})
		}
		rules, err := firewall.RenderMultiClientRules(*osName, targets, *backend)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		for _, r := range rules {
			fmt.Fprintln(stdout, r)
		}
		return 0
	}

	listenIP, p, err := config.ParseIPHostPort(cfg.ListenAddr)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	sharePortSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "share-port" {
			sharePortSet = true
		}
	})
	useSharePort := cfg.SharePortEnabled()
	if sharePortSet {
		useSharePort = *sharePort
	}
	var rules []string
	if useSharePort {
		qn := cfg.ResolvedShareQueueNum()
		if *queueNum > 0 && *queueNum <= 65535 {
			qn = uint16(*queueNum)
		}
		rules, err = firewall.RenderSharePortRules(*osName, listenIP.String(), p, qn, *backend)
	} else {
		rules, err = firewall.RenderRules(*osName, "server", listenIP.String(), p, *backend)
	}
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	for _, r := range rules {
		fmt.Fprintln(stdout, r)
	}
	return 0
}

func runProxy(mode string, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet(mode, flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("c", "", "path to YAML config file")
	autoFW := fs.Bool("auto-firewall", true, "install firewall rules on startup and clean up on exit (use --auto-firewall=false to disable)")
	fwBackend := fs.String("firewall-backend", "auto", "firewall backend for --auto-firewall (auto|iptables|nftables|netsh|pf)")
	statsInterval := fs.Duration("stats-interval", 30*time.Second, "periodic stats logging interval (0 to disable)")
	pprofAddr := registerPprofFlag(fs)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *cfgPath == "" {
		fmt.Fprintln(stderr, "error: -c <config.yaml> is required")
		return 2
	}

	logger := log.New(stderr, "", log.LstdFlags)
	logger.Printf("starting %s (%s mode)", formatVersion(false), mode)
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		logger.Printf("load config failed: %v", err)
		return 1
	}
	if err := cfg.Validate(mode); err != nil {
		logger.Printf("config validation failed: %v", err)
		return 1
	}

	for _, warn := range firewall.CheckPlatformPreflight() {
		logger.Println(warn)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	stopPprof, ok := startPprofServer(*pprofAddr, logger)
	if !ok {
		return 1
	}
	defer stopPprof()

	counters := &stats.Counters{}
	counters.StartReporter(ctx, *statsInterval, logger.Printf)

	if mode == "client" {
		return runClient(ctx, cfg, *autoFW, *fwBackend, counters, logger)
	}
	return runServer(ctx, cfg, *autoFW, *fwBackend, counters, logger)
}

func setupServerFirewall(listenIP string, port uint16, sharePort bool, queueNum uint16, autoFW bool, backend string, logger *log.Logger) func() {
	if !autoFW {
		if sharePort {
			logger.Println("NOTE: host firewall was NOT modified (--auto-firewall=false). Ensure these share_port NFQUEUE rules are active:")
			if rules, err := firewall.RenderSharePortRules(runtime.GOOS, listenIP, port, queueNum, backend); err == nil {
				for _, r := range rules {
					logger.Printf("  %s", r)
				}
			} else {
				logger.Printf("share_port firewall rules unavailable for %s: %v", runtime.GOOS, err)
			}
			return func() {}
		}
		logger.Println("NOTE: host firewall was NOT modified (--auto-firewall=false). Ensure these RST-suppression rules are active:")
		if rules, err := firewall.RenderRules(runtime.GOOS, "server", listenIP, port, backend); err == nil {
			for _, r := range rules {
				logger.Printf("  %s", r)
			}
		} else {
			logger.Printf("firewall rules unavailable for %s: %v", runtime.GOOS, err)
		}
		return func() {}
	}
	var mgr *firewall.Manager
	var err error
	if sharePort {
		mgr, err = firewall.NewSharePortManager(runtime.GOOS, listenIP, port, queueNum, backend, nil)
	} else {
		mgr, err = firewall.NewManager(runtime.GOOS, "server", listenIP, port, backend, nil)
	}
	if err != nil {
		logger.Printf("WARNING: auto-firewall init failed (%v); kernel RST packets may disrupt Fake-TCP. Run as root / with CAP_NET_ADMIN or pass --auto-firewall=false to disable.", err)
		return func() {}
	}
	if err := mgr.Apply(); err != nil {
		logger.Printf("WARNING: auto-firewall apply failed (%v); kernel RST packets may disrupt Fake-TCP. Run as root / with CAP_NET_ADMIN or pass --auto-firewall=false to disable.", err)
		return func() {}
	}
	if sharePort {
		logger.Printf("applied auto-firewall share_port rules (backend=%s, queue=%d, fail-open bypass)", mgr.Backend(), queueNum)
	} else {
		logger.Printf("applied auto-firewall RST-suppression rules (backend=%s)", mgr.Backend())
	}
	return func() {
		if err := mgr.Cleanup(); err != nil {
			logger.Printf("cleanup firewall rules warning: %v", err)
		} else {
			logger.Printf("cleaned up auto-firewall rules (backend=%s)", mgr.Backend())
		}
	}
}

func setupClientFirewall(targets []firewall.Target, autoFW bool, backend string, logger *log.Logger) func() {
	if !autoFW {
		logger.Println("NOTE: host firewall was NOT modified (--auto-firewall=false). Ensure RST-suppression rules are active for all endpoints:")
		if rules, err := firewall.RenderMultiClientRules(runtime.GOOS, targets, backend); err == nil {
			for _, r := range rules {
				logger.Printf("  %s", r)
			}
		} else {
			logger.Printf("firewall rules unavailable for %s: %v", runtime.GOOS, err)
		}
		return func() {}
	}
	mgr, err := firewall.NewMultiClientManager(runtime.GOOS, targets, backend, nil)
	if err != nil {
		logger.Printf("WARNING: auto-firewall init failed (%v); kernel RST packets may disrupt Fake-TCP. Run as root / with CAP_NET_ADMIN or pass --auto-firewall=false to disable.", err)
		return func() {}
	}
	if err := mgr.Apply(); err != nil {
		logger.Printf("WARNING: auto-firewall apply failed (%v); kernel RST packets may disrupt Fake-TCP. Run as root / with CAP_NET_ADMIN or pass --auto-firewall=false to disable.", err)
		return func() {}
	}
	logger.Printf("applied auto-firewall RST-suppression rules for %d endpoint(s) (backend=%s)", len(targets), mgr.Backend())
	return func() {
		if err := mgr.Cleanup(); err != nil {
			logger.Printf("cleanup firewall rules warning: %v", err)
		} else {
			logger.Printf("cleaned up auto-firewall rules (backend=%s)", mgr.Backend())
		}
	}
}

func runClient(ctx context.Context, cfg *config.Config, autoFW bool, fwBackend string, counters *stats.Counters, logger *log.Logger) int {
	endpoints := cfg.ResolvedEndpoints()

	var fwTargets []firewall.Target
	for _, ep := range endpoints {
		ip, port, err := config.ParseIPHostPort(ep.ServerAddr)
		if err != nil {
			logger.Printf("endpoint %q invalid server_addr: %v", ep.Name, err)
			return 1
		}
		fwTargets = append(fwTargets, firewall.Target{IP: ip.String(), Port: port})
	}

	cleanupFW := setupClientFirewall(fwTargets, autoFW, fwBackend, logger)
	defer cleanupFW()

	if cfg.ClashProvider.Listen != "" {
		_, addr, err := clash.ServeProviderHTTP(ctx, cfg.ClashProvider.Listen, cfg, cfg.ClashProvider.PublicHost)
		if err != nil {
			logger.Printf("start clash_provider HTTP server failed: %v", err)
			return 1
		}
		logger.Printf("Clash HTTP server ready: profile=http://%s/clash.yaml provider=http://%s/proxies.yaml merge=http://%s/merge.yaml", addr.String(), addr.String(), addr.String())
	}

	var wg sync.WaitGroup
	errCh := make(chan error, len(endpoints)*4)
	var closers []func()
	defer func() {
		for _, fn := range closers {
			fn()
		}
	}()

	type resolvedClientEndpoint struct {
		ep         *config.Config
		env        *rawlink.NetEnv
		serverIP   netip.Addr
		serverPort uint16
	}
	type muxGroupKey struct {
		iface          string
		localIP        netip.Addr
		verifyChecksum bool
		bucket         int
	}
	type sharedMuxGroup struct {
		env            *rawlink.NetEnv
		verifyChecksum bool
		peers          []rawlink.RemotePeer
		endpoints      []string
		mux            *faketcp.ClientMux
	}

	resolved := make([]resolvedClientEndpoint, 0, len(endpoints))
	muxGroups := make(map[muxGroupKey]*sharedMuxGroup)
	const (
		maxPeersPerMuxV4 = 40
		maxPeersPerMuxV6 = 20
	)

	for _, ep := range endpoints {
		serverIP, serverPort, err := config.ParseIPHostPort(ep.ServerAddr)
		if err != nil {
			logger.Printf("[%s] invalid server_addr: %v", ep.Name, err)
			return 1
		}
		env, err := rawlink.DiscoverNetEnv(serverIP, ep.Interface, ep.LocalIP, ep.GatewayMAC)
		if err != nil {
			logger.Printf("[%s] network environment discovery failed: %v", ep.Name, err)
			return 1
		}
		resolved = append(resolved, resolvedClientEndpoint{
			ep:         ep,
			env:        env,
			serverIP:   serverIP,
			serverPort: serverPort,
		})

		vchk := ep.VerifyChecksumEnabled()
		maxPeersPerMux := maxPeersPerMuxV4
		if serverIP.Is6() {
			maxPeersPerMux = maxPeersPerMuxV6
		}
		bucket := 0
		var grp *sharedMuxGroup
		for {
			key := muxGroupKey{iface: env.InterfaceName, localIP: env.LocalIP, verifyChecksum: vchk, bucket: bucket}
			cand := muxGroups[key]
			if cand == nil {
				cand = &sharedMuxGroup{env: env, verifyChecksum: vchk}
				muxGroups[key] = cand
				grp = cand
				break
			}
			if len(cand.peers) < maxPeersPerMux {
				grp = cand
				break
			}
			bucket++
		}
		grp.peers = append(grp.peers, rawlink.RemotePeer{RemoteIP: serverIP, Port: serverPort})
		grp.endpoints = append(grp.endpoints, ep.Name)
	}

	epMux := make(map[string]*faketcp.ClientMux, len(endpoints))
	for key, grp := range muxGroups {
		spec := rawlink.FilterSpec{
			IsServer: false,
			LocalIP:  grp.env.LocalIP,
			RemoteIP: grp.peers[0].RemoteIP,
			Port:     grp.peers[0].Port,
			Peers:    grp.peers,
		}
		link, err := rawlink.OpenLive(key.iface, spec)
		if err != nil {
			logger.Printf("open rawlink(%s) failed: %v", key.iface, err)
			return 1
		}
		mux := faketcp.NewClientMux(link, grp.verifyChecksum)
		grp.mux = mux
		closers = append(closers, func() { _ = mux.Close() })
		logger.Printf("shared rawlink iface=%s local=%s endpoints=%d (%v) bpf=%q",
			key.iface, grp.env.LocalIP, len(grp.endpoints), grp.endpoints, spec.BPFString())
		for _, epName := range grp.endpoints {
			epMux[epName] = mux
		}
	}

	for _, item := range resolved {
		ep := item.ep
		env := item.env
		serverIP := item.serverIP
		serverPort := item.serverPort
		mux := epMux[ep.Name]

		logger.Printf("[%s] client iface=%s local=%s (%s) gw_mac=%s server=%s",
			ep.Name, env.InterfaceName, env.LocalIP, net.HardwareAddr(env.LocalMAC[:]),
			net.HardwareAddr(env.GatewayMAC[:]), netip.AddrPortFrom(serverIP, serverPort))

		var lastCipherMu sync.Mutex
		var lastCipher string
		hooks := faketcp.Hooks{
			OnTx:       counters.AddTx,
			OnRx:       counters.AddRx,
			OnAuthDrop: counters.IncAuthDrop,
			OnClose: func(err error) {
				if err != nil && err != faketcp.ErrConnClosed {
					logger.Printf("[%s][faketcp] client conn closed: %v", ep.Name, err)
				}
			},
			OnCipher: func(local, negotiated string) {
				lastCipherMu.Lock()
				changed := lastCipher != negotiated
				lastCipher = negotiated
				lastCipherMu.Unlock()
				if !changed {
					return
				}
				if local == "auto" || local == "" {
					logger.Printf("[%s][faketcp] negotiated cipher=%s (local=auto)", ep.Name, negotiated)
				} else if local != negotiated {
					logger.Printf("[%s][faketcp] WARNING: local cipher=%s overridden by server negotiated cipher=%s", ep.Name, local, negotiated)
				}
			},
		}
		tlsOpts := crypto.TLSOptions{
			Enabled:     ep.TLS.Enabled,
			SNI:         ep.TLS.SNI,
			ALPN:        ep.TLS.ALPN,
			Fingerprint: ep.TLS.Fingerprint,
			Cipher:      ep.Cipher,
		}

		pool, err := tunnel.NewClientPool(func(dctx context.Context) (*faketcp.ClientConn, error) {
			return faketcp.DialClientOnMux(dctx, mux, faketcp.ClientConfig{
				Env:               *env,
				ServerIP:          serverIP,
				ServerPort:        serverPort,
				PSK:               []byte(ep.PSK),
				Cipher:            ep.Cipher,
				TLS:               tlsOpts,
				VerifyChecksum:    ep.VerifyChecksumEnabled(),
				KeepaliveInterval: ep.KeepaliveInterval,
				HandshakeTimeout:  ep.PendingTimeout,
				Hooks:             hooks,
			})
		}, ep, counters.IncReconnect)
		if err != nil {
			logger.Printf("[%s] init tunnel client pool failed: %v", ep.Name, err)
			return 1
		}
		epName := ep.Name
		pool.SetFECLogger(func(format string, args ...any) {
			logger.Printf("[%s] "+format, append([]any{epName}, args...)...)
		})
		closers = append(closers, func() { _ = pool.Close() })

		if ep.SOCKS5.Listen != "" {
			s5 := socks5.NewClientServer(ep.SOCKS5.Listen, ep.SOCKS5.Username, ep.SOCKS5.Password, pool.OpenStream, socks5.StreamCallbacks{
				OnStreamOpen:  counters.IncStream,
				OnStreamClose: counters.DecStream,
				OnError: func(dir string, err error) {
					logger.Printf("[%s][socks5] relay error (%s): %v", ep.Name, dir, err)
				},
			})
			logger.Printf("[%s] SOCKS5 listening on %s (cipher=%s tls=%v sni=%s fp=%s kcp=%s mtu=%d fec=%d/%d conns=%d)",
				ep.Name, ep.SOCKS5.Listen, ep.Cipher, ep.TLS.Enabled, ep.TLS.SNI, ep.TLS.Fingerprint, ep.KCP.Mode, ep.KCP.MTU, ep.KCP.DataShards, ep.KCP.ParityShards, ep.ConnNum)
			wg.Add(1)
			go func() {
				defer wg.Done()
				if err := s5.Serve(ctx); err != nil {
					errCh <- fmt.Errorf("[%s] socks5: %w", ep.Name, err)
				}
			}()
		}

		if ep.HTTP.Listen != "" {
			hp := httpproxy.NewServer(ep.HTTP.Listen, ep.HTTP.Username, ep.HTTP.Password, pool.OpenStream, httpproxy.Callbacks{
				OnStreamOpen:  counters.IncStream,
				OnStreamClose: counters.DecStream,
				OnError: func(dir string, err error) {
					logger.Printf("[%s][http] relay error (%s): %v", ep.Name, dir, err)
				},
			})
			logger.Printf("[%s] HTTP proxy listening on %s (cipher=%s tls=%v sni=%s fp=%s kcp=%s mtu=%d fec=%d/%d conns=%d)",
				ep.Name, ep.HTTP.Listen, ep.Cipher, ep.TLS.Enabled, ep.TLS.SNI, ep.TLS.Fingerprint, ep.KCP.Mode, ep.KCP.MTU, ep.KCP.DataShards, ep.KCP.ParityShards, ep.ConnNum)
			wg.Add(1)
			go func() {
				defer wg.Done()
				if err := hp.Serve(ctx); err != nil {
					errCh <- fmt.Errorf("[%s] http: %w", ep.Name, err)
				}
			}()
		}

		if ep.VLESS.Listen != "" {
			vs, err := vless.NewServer(ep.VLESS.Listen, ep.VLESS.UUID, pool.OpenStream, vless.Callbacks{
				OnStreamOpen:  counters.IncStream,
				OnStreamClose: counters.DecStream,
				OnError: func(dir string, err error) {
					logger.Printf("[%s][vless] relay error (%s): %v", ep.Name, dir, err)
				},
			})
			if err != nil {
				logger.Printf("[%s] init VLESS inbound failed: %v", ep.Name, err)
				return 1
			}
			logger.Printf("[%s] VLESS listening on %s (uuid=%s tls=%v sni=%s kcp=%s mtu=%d fec=%d/%d)",
				ep.Name, ep.VLESS.Listen, ep.VLESS.UUID, ep.TLS.Enabled, ep.TLS.SNI, ep.KCP.Mode, ep.KCP.MTU, ep.KCP.DataShards, ep.KCP.ParityShards)
			wg.Add(1)
			go func() {
				defer wg.Done()
				if err := vs.Serve(ctx); err != nil {
					errCh <- fmt.Errorf("[%s] vless: %w", ep.Name, err)
				}
			}()
		}

		if ep.Forward.Listen != "" {
			fwd := vless.NewForwardServer(ep.Forward.Listen, ep.Forward.Target, pool.OpenStream, vless.Callbacks{
				OnStreamOpen:  counters.IncStream,
				OnStreamClose: counters.DecStream,
				OnError: func(dir string, err error) {
					logger.Printf("[%s][forward] relay error (%s): %v", ep.Name, dir, err)
				},
			})
			logger.Printf("[%s] TCP forward listening on %s -> remote %s", ep.Name, ep.Forward.Listen, ep.Forward.Target)
			wg.Add(1)
			go func() {
				defer wg.Done()
				if err := fwd.Serve(ctx); err != nil {
					errCh <- fmt.Errorf("[%s] forward: %w", ep.Name, err)
				}
			}()
		}
	}

	doneCh := make(chan struct{})
	go func() {
		wg.Wait()
		close(doneCh)
	}()

	select {
	case err := <-errCh:
		logger.Printf("inbound server failed: %v", err)
		return 1
	case <-doneCh:
		return 0
	}
}

func runServer(ctx context.Context, cfg *config.Config, autoFW bool, fwBackend string, counters *stats.Counters, logger *log.Logger) int {
	if runtime.GOOS == "darwin" {
		logger.Println("server mode is not supported on macOS (darwin demo build is client-only); run the server on Linux")
		return 1
	}
	listenIP, listenPort, err := config.ParseIPHostPort(cfg.ListenAddr)
	if err != nil {
		logger.Printf("invalid listen_addr: %v", err)
		return 1
	}

	useSharePort := cfg.SharePortEnabled()
	queueNum := cfg.ResolvedShareQueueNum()
	var nfq *nfqueue.Queue
	if useSharePort {
		var nfqErr error
		nfq, nfqErr = nfqueue.Open(queueNum)
		if nfqErr != nil {
			logger.Printf("open nfqueue %d failed (required for share_port): %v", queueNum, nfqErr)
			return 1
		}
		defer nfq.Close()
	}

	cleanupFW := setupServerFirewall(listenIP.String(), listenPort, useSharePort, queueNum, autoFW, fwBackend, logger)
	defer cleanupFW()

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
		logger.Printf("network environment discovery failed: %v", err)
		return 1
	}
	dualStack := listenIP.Is6() && listenIP.IsUnspecified() && cfg.LocalIP == ""
	if !listenIP.IsUnspecified() {
		env.LocalIP = listenIP
	} else if dualStack {
		// Listening on [::]:port / :port accepts both IPv4 and IPv6 on the NIC and replies from pkt.DstIP.
		env.LocalIP = netip.IPv6Unspecified()
	}
	spec := rawlink.FilterSpec{
		IsServer:  true,
		DualStack: dualStack,
		SharePort: useSharePort,
		LocalIP:   env.LocalIP,
		Port:      listenPort,
	}
	stackLabel := ""
	if dualStack {
		stackLabel = " (dual-stack IPv4+IPv6)"
	}
	if useSharePort {
		stackLabel += fmt.Sprintf(" (share_port nfqueue=%d)", queueNum)
	}
	logger.Printf("server iface=%s listen=%s%s mac=%s bpf=%q",
		env.InterfaceName, netip.AddrPortFrom(env.LocalIP, listenPort), stackLabel, net.HardwareAddr(env.LocalMAC[:]), spec.BPFString())

	link, err := rawlink.OpenLive(env.InterfaceName, spec)
	if err != nil {
		logger.Printf("open rawlink failed: %v", err)
		return 1
	}
	defer link.Close()

	fallbackAddr := ""
	if useSharePort {
		// In share_port mode, unauthenticated flows pass natively through the kernel
		// to the existing service listening on listenPort (e.g. Caddy on :443).
		fallbackAddr = ""
	} else if cfg.TLS.Enabled {
		fb := strings.TrimSpace(cfg.TLS.FallbackAddr)
		switch strings.ToLower(fb) {
		case "none", "off", "false":
			fallbackAddr = ""
		case "":
			if len(cfg.TLS.ServerNames) > 0 && strings.TrimSpace(cfg.TLS.ServerNames[0]) != "" {
				fallbackAddr = net.JoinHostPort(strings.TrimSpace(cfg.TLS.ServerNames[0]), "443")
			}
		default:
			if _, _, err := net.SplitHostPort(fb); err == nil {
				fallbackAddr = fb
			} else {
				fallbackAddr = net.JoinHostPort(fb, "443")
			}
		}
	}

	var shareVerdict func(uint32, uint32, uint32)
	if nfq != nil {
		shareVerdict = func(id, verdict, mark uint32) {
			_ = nfq.Verdict(id, verdict, mark)
		}
	}

	srvConn, err := faketcp.ListenServer(link, faketcp.ServerConfig{
		Env:          *env,
		ListenPort:   listenPort,
		DualStack:    dualStack,
		SharePort:    useSharePort,
		ShareVerdict: shareVerdict,
		PSK:          []byte(cfg.PSK),
		Cipher:     cfg.Cipher,
		TLS: crypto.TLSOptions{
			Enabled:     cfg.TLS.Enabled,
			ServerNames: cfg.TLS.ServerNames,
			Cipher:      cfg.Cipher,
		},
		FallbackAddr:   fallbackAddr,
		VerifyChecksum: cfg.VerifyChecksumEnabled(),
		PendingLimit:   cfg.PendingLimit,
		PendingTimeout: cfg.PendingTimeout,
		SessionTimeout: cfg.SessionTimeout,
		Hooks: faketcp.Hooks{
			OnTx:       counters.AddTx,
			OnRx:       counters.AddRx,
			OnAuthDrop: counters.IncAuthDrop,
		},
	})
	if err != nil {
		logger.Printf("listen faketcp server failed: %v", err)
		return 1
	}
	defer srvConn.Close()

	if nfq != nil {
		go func() {
			buf := make([]byte, 16384)
			for {
				if ctx.Err() != nil {
					return
				}
				pkt, ok, err := nfq.ReadPacket(buf)
				if err != nil {
					if ctx.Err() != nil {
						return
					}
					logger.Printf("nfqueue read error: %v", err)
					return
				}
				if !ok {
					continue
				}
				srvConn.HandleSharePacket(pkt.ID, pkt.Payload)
			}
		}()
	}

	// Sample real fallback site's TLS 1.3 ServerHello cipher suite and encrypted
	// record length profile in the background (non-blocking startup).
	probeAddr := fallbackAddr
	if probeAddr == "" && useSharePort && cfg.TLS.Enabled {
		probeAddr = net.JoinHostPort("127.0.0.1", fmt.Sprintf("%d", listenPort))
	}
	if cfg.TLS.Enabled && probeAddr != "" {
		probeSNI := ""
		if len(cfg.TLS.ServerNames) > 0 {
			probeSNI = strings.TrimSpace(cfg.TLS.ServerNames[0])
		}
		alpn := append([]string(nil), cfg.TLS.ALPN...)
		go func() {
			probeCtx, cancel := context.WithTimeout(ctx, 6*time.Second)
			defer cancel()
			profiles, err := crypto.ProbeSiteTLS(probeCtx, probeAddr, probeSNI, alpn, 3)
			if err != nil {
				logger.Printf("TLS ServerHello profile probe skipped (%s): %v", probeAddr, err)
				return
			}
			srvConn.SetTLSFlights(profiles)
			logger.Printf("TLS ServerHello profile sampled from %s (%d samples, cipher=0x%04x, ccs=%v, records=%v)",
				probeAddr, len(profiles), profiles[0].CipherSuite, profiles[0].HasCCS, profiles[0].RecordSizes)
		}()
	}

	tunSrv, err := tunnel.NewServer(srvConn, cfg, func(stream net.Conn) {
		counters.IncStream()
		defer counters.DecStream()
		socks5.HandleServerStream(ctx, stream, 10*time.Second)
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
