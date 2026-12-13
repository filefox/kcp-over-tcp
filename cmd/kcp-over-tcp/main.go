package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"runtime"
	"syscall"
	"time"

	"kcp-over-tcp/internal/config"
	"kcp-over-tcp/internal/crypto"
	"kcp-over-tcp/internal/faketcp"
	"kcp-over-tcp/internal/firewall"
	"kcp-over-tcp/internal/rawlink"
	"kcp-over-tcp/internal/socks5"
	"kcp-over-tcp/internal/stats"
	"kcp-over-tcp/internal/tunnel"
)

func main() {
	os.Exit(runCLI(os.Args[1:], os.Stdout, os.Stderr))
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: kcp-over-tcp <client|server|firewall-rules> [flags]")
	fmt.Fprintln(w, "Subcommands:")
	fmt.Fprintln(w, "  client          Run SOCKS5 client over KCP-over-FakeTCP")
	fmt.Fprintln(w, "  server          Run KCP-over-FakeTCP proxy server")
	fmt.Fprintln(w, "  firewall-rules  Print exact OS firewall rules to suppress kernel RST packets")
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
	case "-h", "--help", "help":
		printUsage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "unknown subcommand %q\n", sub)
		printUsage(stderr)
		return 2
	}
}

func runFirewallRules(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("firewall-rules", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("c", "", "path to YAML config file")
	mode := fs.String("mode", "", "mode override: client or server")
	osName := fs.String("os", runtime.GOOS, "target OS: linux or windows")
	backend := fs.String("backend", "", "firewall backend: iptables, nftables, or netsh")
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
		} else if cfg.ServerAddr != "" {
			resolvedMode = "client"
		} else {
			resolvedMode = "server"
		}
	}
	if err := cfg.Validate(resolvedMode); err != nil {
		fmt.Fprintf(stderr, "error: invalid config: %v\n", err)
		return 1
	}

	var serverIP string
	var port uint16
	if resolvedMode == "client" {
		ip4, p, err := config.ParseIPv4HostPort(cfg.ServerAddr)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		serverIP = net.IP(ip4[:]).String()
		port = p
	} else {
		_, p, err := config.ParseIPv4HostPort(cfg.ListenAddr)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		port = p
	}

	rules, err := firewall.RenderRules(*osName, resolvedMode, serverIP, port, *backend)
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
	autoFW := fs.Bool("auto-firewall", false, "install firewall rules on startup and clean up on exit")
	fwBackend := fs.String("firewall-backend", "", "firewall backend for --auto-firewall (iptables|nftables|netsh)")
	statsInterval := fs.Duration("stats-interval", 30*time.Second, "periodic stats logging interval (0 to disable)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *cfgPath == "" {
		fmt.Fprintln(stderr, "error: -c <config.yaml> is required")
		return 2
	}

	logger := log.New(stderr, "", log.LstdFlags)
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

	counters := &stats.Counters{}
	counters.StartReporter(ctx, *statsInterval, logger.Printf)

	if mode == "client" {
		return runClient(ctx, cfg, *autoFW, *fwBackend, counters, logger)
	}
	return runServer(ctx, cfg, *autoFW, *fwBackend, counters, logger)
}

func setupFirewall(mode, serverIP string, port uint16, autoFW bool, backend string, logger *log.Logger) func() {
	rules, err := firewall.RenderRules(runtime.GOOS, mode, serverIP, port, backend)
	if err != nil {
		logger.Printf("firewall rules unavailable for %s: %v", runtime.GOOS, err)
		return func() {}
	}
	if !autoFW {
		logger.Println("NOTE: host firewall was NOT modified. Ensure these RST-suppression rules are active:")
		for _, r := range rules {
			logger.Printf("  %s", r)
		}
		return func() {}
	}
	mgr, err := firewall.NewManager(runtime.GOOS, mode, serverIP, port, backend, nil)
	if err != nil {
		logger.Printf("firewall manager init failed: %v", err)
		return func() {}
	}
	if err := mgr.Apply(); err != nil {
		logger.Printf("apply --auto-firewall failed: %v", err)
		return func() {}
	}
	logger.Println("applied --auto-firewall RST-suppression rules")
	return func() {
		if err := mgr.Cleanup(); err != nil {
			logger.Printf("cleanup firewall rules warning: %v", err)
		} else {
			logger.Println("cleaned up --auto-firewall rules")
		}
	}
}

func runClient(ctx context.Context, cfg *config.Config, autoFW bool, fwBackend string, counters *stats.Counters, logger *log.Logger) int {
	serverIP, serverPort, err := config.ParseIPv4HostPort(cfg.ServerAddr)
	if err != nil {
		logger.Printf("invalid server_addr: %v", err)
		return 1
	}

	cleanupFW := setupFirewall("client", net.IP(serverIP[:]).String(), serverPort, autoFW, fwBackend, logger)
	defer cleanupFW()

	env, err := rawlink.DiscoverNetEnv(serverIP, cfg.Interface, cfg.LocalIP, cfg.GatewayMAC)
	if err != nil {
		logger.Printf("network environment discovery failed: %v", err)
		return 1
	}
	spec := rawlink.FilterSpec{
		IsServer: false,
		LocalIP:  env.LocalIP,
		RemoteIP: serverIP,
		Port:     serverPort,
	}
	logger.Printf("client iface=%s local=%s (%s) gw_mac=%s server=%s:%d bpf=%q",
		env.InterfaceName, net.IP(env.LocalIP[:]), net.HardwareAddr(env.LocalMAC[:]),
		net.HardwareAddr(env.GatewayMAC[:]), net.IP(serverIP[:]), serverPort, spec.BPFString())

	link, err := rawlink.OpenLive(env.InterfaceName, spec)
	if err != nil {
		logger.Printf("open rawlink failed: %v", err)
		return 1
	}
	mux := faketcp.NewClientMux(link, cfg.VerifyChecksumEnabled())
	defer mux.Close()

	hooks := faketcp.Hooks{
		OnTx:       counters.AddTx,
		OnRx:       counters.AddRx,
		OnAuthDrop: counters.IncAuthDrop,
		OnClose: func(err error) {
			if err != nil && err != faketcp.ErrConnClosed {
				logger.Printf("[faketcp] client conn closed: %v", err)
			}
		},
	}

	tlsOpts := crypto.TLSOptions{
		Enabled:     cfg.TLS.Enabled,
		SNI:         cfg.TLS.SNI,
		ALPN:        cfg.TLS.ALPN,
		Fingerprint: cfg.TLS.Fingerprint,
	}

	pool, err := tunnel.NewClientPool(func(dctx context.Context) (*faketcp.ClientConn, error) {
		return faketcp.DialClientOnMux(dctx, mux, faketcp.ClientConfig{
			Env:               *env,
			ServerIP:          serverIP,
			ServerPort:        serverPort,
			PSK:               []byte(cfg.PSK),
			Cipher:            cfg.Cipher,
			TLS:               tlsOpts,
			VerifyChecksum:    cfg.VerifyChecksumEnabled(),
			KeepaliveInterval: cfg.KeepaliveInterval,
			HandshakeTimeout:  cfg.PendingTimeout,
			Hooks:             hooks,
		})
	}, cfg, counters.IncReconnect)
	if err != nil {
		logger.Printf("init tunnel client pool failed: %v", err)
		return 1
	}
	defer pool.Close()

	s5 := socks5.NewClientServer(cfg.SOCKS5.Listen, cfg.SOCKS5.Username, cfg.SOCKS5.Password, pool.OpenStream, socks5.StreamCallbacks{
		OnStreamOpen:  counters.IncStream,
		OnStreamClose: counters.DecStream,
		OnError: func(dir string, err error) {
			logger.Printf("[socks5] relay error (%s): %v", dir, err)
		},
	})
	logger.Printf("SOCKS5 proxy listening on %s (cipher=%s tls=%v sni=%s fp=%s kcp=%s mtu=%d fec=%d/%d conns=%d)",
		cfg.SOCKS5.Listen, cfg.Cipher, cfg.TLS.Enabled, cfg.TLS.SNI, cfg.TLS.Fingerprint, cfg.KCP.Mode, cfg.KCP.MTU, cfg.KCP.DataShards, cfg.KCP.ParityShards, cfg.ConnNum)

	if err := s5.Serve(ctx); err != nil {
		logger.Printf("SOCKS5 server exited with error: %v", err)
		return 1
	}
	return 0
}

func runServer(ctx context.Context, cfg *config.Config, autoFW bool, fwBackend string, counters *stats.Counters, logger *log.Logger) int {
	listenIP, listenPort, err := config.ParseIPv4HostPort(cfg.ListenAddr)
	if err != nil {
		logger.Printf("invalid listen_addr: %v", err)
		return 1
	}

	cleanupFW := setupFirewall("server", "", listenPort, autoFW, fwBackend, logger)
	defer cleanupFW()

	localIPOverride := cfg.LocalIP
	if localIPOverride == "" && listenIP != ([4]byte{}) {
		localIPOverride = net.IP(listenIP[:]).String()
	}
	env, err := rawlink.DiscoverNetEnv([4]byte{}, cfg.Interface, localIPOverride, "")
	if err != nil {
		logger.Printf("network environment discovery failed: %v", err)
		return 1
	}
	if listenIP != ([4]byte{}) {
		env.LocalIP = listenIP
	}
	spec := rawlink.FilterSpec{
		IsServer: true,
		LocalIP:  env.LocalIP,
		Port:     listenPort,
	}
	logger.Printf("server iface=%s listen=%s:%d mac=%s bpf=%q",
		env.InterfaceName, net.IP(env.LocalIP[:]), listenPort, net.HardwareAddr(env.LocalMAC[:]), spec.BPFString())

	link, err := rawlink.OpenLive(env.InterfaceName, spec)
	if err != nil {
		logger.Printf("open rawlink failed: %v", err)
		return 1
	}
	defer link.Close()

	srvConn, err := faketcp.ListenServer(link, faketcp.ServerConfig{
		Env:        *env,
		ListenPort: listenPort,
		PSK:        []byte(cfg.PSK),
		Cipher:     cfg.Cipher,
		TLS: crypto.TLSOptions{
			Enabled:     cfg.TLS.Enabled,
			ServerNames: cfg.TLS.ServerNames,
		},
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

	tunSrv, err := tunnel.NewServer(srvConn, cfg, func(stream net.Conn) {
		counters.IncStream()
		defer counters.DecStream()
		socks5.HandleServerStream(ctx, stream, 10*time.Second)
	})
	if err != nil {
		logger.Printf("init tunnel server failed: %v", err)
		return 1
	}
	defer tunSrv.Close()

	logger.Printf("Fake-TCP KCP server ready on %s:%d (cipher=%s tls=%v kcp=%s mtu=%d fec=%d/%d)",
		net.IP(env.LocalIP[:]), listenPort, cfg.Cipher, cfg.TLS.Enabled, cfg.KCP.Mode, cfg.KCP.MTU, cfg.KCP.DataShards, cfg.KCP.ParityShards)

	if err := tunSrv.Serve(ctx); err != nil {
		logger.Printf("tunnel server exited with error: %v", err)
		return 1
	}
	return 0
}
