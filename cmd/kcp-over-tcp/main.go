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
	"kcp-over-tcp/internal/netbind"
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
		resolveCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		for _, ep := range cfg.ResolvedEndpoints() {
			ip, p, err := config.ResolveServerAddr(resolveCtx, ep.ServerAddr, ep.LocalIP)
			if err != nil {
				fmt.Fprintf(stderr, "error: %v\n", err)
				return 1
			}
			ports, err := ep.ResolvedServerPorts(p)
			if err != nil {
				fmt.Fprintf(stderr, "error: %v\n", err)
				return 1
			}
			for _, sp := range ports {
				targets = append(targets, firewall.Target{IP: ip.String(), Port: sp})
			}
		}
		targets = dedupFirewallTargets(targets)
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

	listenIP, ports, err := cfg.ResolvedListenAddrPorts()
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
		rules, err = firewall.RenderSharePortMultiRules(*osName, listenIP.String(), ports, qn, *backend)
	} else {
		rules, err = firewall.RenderServerMultiPortRules(*osName, listenIP.String(), ports, *backend)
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

func setupServerFirewall(listenIP string, ports []uint16, sharePort bool, queueNum uint16, autoFW bool, backend string, logger *log.Logger) (func(), bool) {
	if !autoFW {
		if sharePort {
			logger.Println("NOTE: host firewall was NOT modified (--auto-firewall=false). Ensure these share_port NFQUEUE rules are active:")
			if rules, err := firewall.RenderSharePortMultiRules(runtime.GOOS, listenIP, ports, queueNum, backend); err == nil {
				for _, r := range rules {
					logger.Printf("  %s", r)
				}
			} else {
				logger.Printf("share_port firewall rules unavailable for %s: %v", runtime.GOOS, err)
			}
			return func() {}, false
		}
		logger.Println("NOTE: host firewall was NOT modified (--auto-firewall=false). Ensure these RST-suppression rules are active:")
		if rules, err := firewall.RenderServerMultiPortRules(runtime.GOOS, listenIP, ports, backend); err == nil {
			for _, r := range rules {
				logger.Printf("  %s", r)
			}
		} else {
			logger.Printf("firewall rules unavailable for %s: %v", runtime.GOOS, err)
		}
		return func() {}, false
	}
	var mgr *firewall.Manager
	var err error
	if sharePort {
		mgr, err = firewall.NewSharePortMultiManager(runtime.GOOS, listenIP, ports, queueNum, backend, nil)
	} else {
		mgr, err = firewall.NewServerMultiPortManager(runtime.GOOS, listenIP, ports, backend, nil)
	}
	if err != nil {
		logger.Printf("WARNING: auto-firewall init failed (%v); kernel RST packets may disrupt Fake-TCP. Run as root / with CAP_NET_ADMIN or pass --auto-firewall=false to disable.", err)
		return func() {}, false
	}
	if err := mgr.Apply(); err != nil {
		logger.Printf("WARNING: auto-firewall apply failed (%v); kernel RST packets may disrupt Fake-TCP. Run as root / with CAP_NET_ADMIN or pass --auto-firewall=false to disable.", err)
		return func() {}, false
	}
	if sharePort {
		logger.Printf("applied auto-firewall share_port rules (backend=%s, queue=%d, fail-open bypass, dyn_hijack=%v)", mgr.Backend(), queueNum, mgr.HasDynamicHijackSet())
	} else {
		logger.Printf("applied auto-firewall RST-suppression rules (backend=%s)", mgr.Backend())
	}
	return func() {
		if err := mgr.Cleanup(); err != nil {
			logger.Printf("cleanup firewall rules warning: %v", err)
		} else {
			logger.Printf("cleaned up auto-firewall rules (backend=%s)", mgr.Backend())
		}
	}, mgr.HasDynamicHijackSet()
}

func dedupFirewallTargets(targets []firewall.Target) []firewall.Target {
	out := make([]firewall.Target, 0, len(targets))
	seen := make(map[firewall.Target]struct{}, len(targets))
	for _, t := range targets {
		if _, ok := seen[t]; ok {
			continue
		}
		seen[t] = struct{}{}
		out = append(out, t)
	}
	return out
}

func sameFirewallTargets(a, b []firewall.Target) bool {
	if len(a) != len(b) {
		return false
	}
	set := make(map[firewall.Target]struct{}, len(a))
	for _, t := range a {
		set[t] = struct{}{}
	}
	for _, t := range b {
		if _, ok := set[t]; !ok {
			return false
		}
	}
	return true
}

type clientFirewallState struct {
	autoFW  bool
	backend string
	logger  *log.Logger
	mgr     *firewall.Manager
	targets []firewall.Target
}

func newClientFirewallState(targets []firewall.Target, autoFW bool, backend string, logger *log.Logger) *clientFirewallState {
	dedup := dedupFirewallTargets(targets)
	s := &clientFirewallState{
		autoFW:  autoFW,
		backend: backend,
		logger:  logger,
		targets: dedup,
	}
	if !autoFW {
		logger.Println("NOTE: host firewall was NOT modified (--auto-firewall=false). Ensure RST-suppression rules are active for all endpoints:")
		if rules, err := firewall.RenderMultiClientRules(runtime.GOOS, dedup, backend); err == nil {
			for _, r := range rules {
				logger.Printf("  %s", r)
			}
		} else {
			logger.Printf("firewall rules unavailable for %s: %v", runtime.GOOS, err)
		}
		return s
	}
	mgr, err := firewall.NewMultiClientManager(runtime.GOOS, dedup, backend, nil)
	if err != nil {
		logger.Printf("WARNING: auto-firewall init failed (%v); kernel RST packets may disrupt Fake-TCP. Run as root / with CAP_NET_ADMIN or pass --auto-firewall=false to disable.", err)
		return s
	}
	if err := mgr.Apply(); err != nil {
		logger.Printf("WARNING: auto-firewall apply failed (%v); kernel RST packets may disrupt Fake-TCP. Run as root / with CAP_NET_ADMIN or pass --auto-firewall=false to disable.", err)
		return s
	}
	s.mgr = mgr
	logger.Printf("applied auto-firewall RST-suppression rules for %d target(s) (backend=%s)", len(dedup), mgr.Backend())
	return s
}

func (s *clientFirewallState) update(targets []firewall.Target) error {
	dedup := dedupFirewallTargets(targets)
	if sameFirewallTargets(s.targets, dedup) {
		return nil
	}
	if !s.autoFW {
		s.targets = dedup
		s.logger.Println("NOTE: DNS target changed and --auto-firewall=false; ensure RST-suppression rules are active for:")
		if rules, err := firewall.RenderMultiClientRules(runtime.GOOS, dedup, s.backend); err == nil {
			for _, r := range rules {
				s.logger.Printf("  %s", r)
			}
		}
		return nil
	}
	if s.mgr == nil {
		return nil
	}
	newMgr, err := firewall.NewMultiClientManager(runtime.GOOS, dedup, s.mgr.Backend(), nil)
	if err != nil {
		return err
	}
	backend := s.mgr.Backend()
	if backend == "iptables" || backend == "netsh" {
		_ = s.mgr.Cleanup()
	}
	if err := newMgr.Apply(); err != nil {
		return err
	}
	s.mgr = newMgr
	s.targets = dedup
	s.logger.Printf("updated auto-firewall RST-suppression rules for %d target(s) (backend=%s)", len(dedup), newMgr.Backend())
	return nil
}

func (s *clientFirewallState) cleanup() {
	if s.mgr == nil {
		return
	}
	if err := s.mgr.Cleanup(); err != nil {
		s.logger.Printf("cleanup firewall rules warning: %v", err)
	} else {
		s.logger.Printf("cleaned up auto-firewall rules (backend=%s)", s.mgr.Backend())
	}
	s.mgr = nil
}

type managedClientMux struct {
	mux  *faketcp.ClientMux
	refs int
}

func buildClashConfig(cfg *config.Config, resolvedAddrs []string) *config.Config {
	clashCfg := *cfg
	if len(cfg.Endpoints) == 0 {
		clashCfg.ServerAddr = resolvedAddrs[0]
		return &clashCfg
	}
	clashEps := make([]config.EndpointConfig, len(cfg.Endpoints))
	copy(clashEps, cfg.Endpoints)
	for i := range clashEps {
		clashEps[i].ServerAddr = resolvedAddrs[i]
	}
	clashCfg.Endpoints = clashEps
	return &clashCfg
}

func runClient(ctx context.Context, cfg *config.Config, autoFW bool, fwBackend string, counters *stats.Counters, logger *log.Logger) int {
	endpoints := cfg.ResolvedEndpoints()

	type resolvedClientEndpoint struct {
		ep            *config.Config
		rawServerAddr string
		isDomain      bool
		env           *rawlink.NetEnv
		serverIP      netip.Addr
		serverPort    uint16
		serverPorts   []uint16
		mux           *managedClientMux
		pool          *tunnel.ClientPool
		hooks         faketcp.Hooks
		tlsOpts       crypto.TLSOptions
	}

	resolved := make([]*resolvedClientEndpoint, len(endpoints))
	resolvedAddrs := make([]string, len(endpoints))
	var fwTargets []firewall.Target
	hasDomainEndpoint := false
	resolveCtx, cancelResolve := context.WithTimeout(ctx, 10*time.Second)
	for i, ep := range endpoints {
		rawAddr := ep.ServerAddr
		_, _, litIP, parseErr := config.ParseServerAddr(rawAddr)
		if parseErr != nil {
			cancelResolve()
			logger.Printf("endpoint %q invalid server_addr: %v", ep.Name, parseErr)
			return 1
		}
		isDomain := !litIP.IsValid()
		if isDomain {
			hasDomainEndpoint = true
		}
		ip, port, err := config.ResolveServerAddr(resolveCtx, rawAddr, ep.LocalIP)
		if err != nil {
			cancelResolve()
			logger.Printf("endpoint %q invalid server_addr: %v", ep.Name, err)
			return 1
		}
		if err := ep.ValidateResolvedMTU(ip); err != nil {
			cancelResolve()
			logger.Printf("[%s] %v", ep.Name, err)
			return 1
		}
		serverPorts, err := ep.ResolvedServerPorts(port)
		if err != nil {
			cancelResolve()
			logger.Printf("[%s] invalid server_ports: %v", ep.Name, err)
			return 1
		}
		resolvedAddr := netip.AddrPortFrom(ip, port).String()
		if strings.TrimSpace(rawAddr) != resolvedAddr {
			logger.Printf("[%s] resolved server %s -> %s", ep.Name, rawAddr, resolvedAddr)
		}
		// Keep ep.ServerAddr normalized to the resolved IP:port so AutoStripeMetrics
		// (keyed by resolved IP) and FEC memory keys match consistently.
		ep.ServerAddr = resolvedAddr
		resolvedAddrs[i] = resolvedAddr
		resolved[i] = &resolvedClientEndpoint{
			ep:            ep,
			rawServerAddr: rawAddr,
			isDomain:      isDomain,
			serverIP:      ip,
			serverPort:    port,
			serverPorts:   serverPorts,
		}
		for _, sp := range serverPorts {
			fwTargets = append(fwTargets, firewall.Target{IP: ip.String(), Port: sp})
		}
	}
	cancelResolve()

	fwState := newClientFirewallState(fwTargets, autoFW, fwBackend, logger)
	defer func() {
		// Briefly keep client RST-suppression rules active after pools emit close_notify+FIN
		// so server FIN|ACK replies arriving ~1 RTT later do not trigger a kernel RST leak.
		if autoFW {
			time.Sleep(250 * time.Millisecond)
		}
		fwState.cleanup()
	}()

	var clashSrv *clash.ProviderServer
	if cfg.ClashProvider.Listen != "" {
		ps, err := clash.StartProviderHTTP(ctx, cfg.ClashProvider.Listen, buildClashConfig(cfg, resolvedAddrs), cfg.ClashProvider.PublicHost)
		if err != nil {
			logger.Printf("start clash_provider HTTP server failed: %v", err)
			return 1
		}
		clashSrv = ps
		logger.Printf("Clash HTTP server ready: profile=http://%s/clash.yaml provider=http://%s/proxies.yaml merge=http://%s/merge.yaml", ps.Addr().String(), ps.Addr().String(), ps.Addr().String())
	}

	var wg sync.WaitGroup
	errCh := make(chan error, len(endpoints)*4)
	var muxMu sync.Mutex
	activeMuxes := make(map[*managedClientMux]struct{})
	defer func() {
		for _, item := range resolved {
			if item != nil && item.pool != nil {
				_ = item.pool.Close()
			}
		}
		muxMu.Lock()
		for mm := range activeMuxes {
			_ = mm.mux.Close()
			delete(activeMuxes, mm)
		}
		muxMu.Unlock()
	}()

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
		items          []*resolvedClientEndpoint
	}

	muxGroups := make(map[muxGroupKey]*sharedMuxGroup)
	const (
		maxPeersPerMuxV4 = 40
		maxPeersPerMuxV6 = 20
	)

	for _, item := range resolved {
		ep := item.ep
		env, err := rawlink.DiscoverNetEnv(item.serverIP, ep.Interface, ep.LocalIP, ep.GatewayMAC)
		if err != nil {
			logger.Printf("[%s] network environment discovery failed: %v", ep.Name, err)
			return 1
		}
		item.env = env

		vchk := ep.VerifyChecksumEnabled()
		maxPeersPerMux := maxPeersPerMuxV4
		if item.serverIP.Is6() {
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
			if len(cand.peers)+len(item.serverPorts) <= maxPeersPerMux {
				grp = cand
				break
			}
			bucket++
		}
		for _, sp := range item.serverPorts {
			grp.peers = append(grp.peers, rawlink.RemotePeer{RemoteIP: item.serverIP, Port: sp})
		}
		grp.items = append(grp.items, item)
	}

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
		mm := &managedClientMux{
			mux:  faketcp.NewClientMux(link, grp.verifyChecksum),
			refs: len(grp.items),
		}
		activeMuxes[mm] = struct{}{}
		epNames := make([]string, len(grp.items))
		for i, item := range grp.items {
			item.mux = mm
			epNames[i] = item.ep.Name
		}
		logger.Printf("shared rawlink iface=%s local=%s endpoints=%d (%v) bpf=%q",
			key.iface, grp.env.LocalIP, len(grp.items), epNames, spec.BPFString())
	}

	makeDialPortFn := func(item *resolvedClientEndpoint, mm *managedClientMux, env rawlink.NetEnv, serverIP netip.Addr) tunnel.DialFakeTCPPortFunc {
		ep := item.ep
		hooks := item.hooks
		tlsOpts := item.tlsOpts
		return func(dctx context.Context, serverPort uint16) (*faketcp.ClientConn, error) {
			return faketcp.DialClientOnMux(dctx, mm.mux, faketcp.ClientConfig{
				Env:               env,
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
		}
	}

	makeDialFn := func(item *resolvedClientEndpoint, mm *managedClientMux, env rawlink.NetEnv, serverIP netip.Addr, serverPort uint16) tunnel.DialFakeTCPFunc {
		dialPort := makeDialPortFn(item, mm, env, serverIP)
		return func(dctx context.Context) (*faketcp.ClientConn, error) {
			return dialPort(dctx, serverPort)
		}
	}

	for _, item := range resolved {
		ep := item.ep
		env := item.env
		serverIP := item.serverIP
		serverPort := item.serverPort

		logger.Printf("[%s] client iface=%s local=%s (%s) gw_mac=%s server=%s",
			ep.Name, env.InterfaceName, env.LocalIP, net.HardwareAddr(env.LocalMAC[:]),
			net.HardwareAddr(env.GatewayMAC[:]), netip.AddrPortFrom(serverIP, serverPort))

		var lastCipherMu sync.Mutex
		var lastCipher string
		item.hooks = faketcp.Hooks{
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
		item.tlsOpts = crypto.TLSOptions{
			Enabled:     ep.TLS.Enabled,
			SNI:         ep.TLS.SNI,
			ALPN:        ep.TLS.ALPN,
			Fingerprint: ep.TLS.Fingerprint,
			Cipher:      ep.Cipher,
		}

		pool, err := tunnel.NewClientPool(makeDialFn(item, item.mux, *env, serverIP, serverPort), ep, counters.IncReconnect)
		if err != nil {
			logger.Printf("[%s] init tunnel client pool failed: %v", ep.Name, err)
			return 1
		}
		if len(item.serverPorts) > 1 {
			pool.SetMultiPortDialer(item.serverPorts, makeDialPortFn(item, item.mux, *env, serverIP))
			logger.Printf("[%s] multi-port hunting enabled: ports=%v", ep.Name, item.serverPorts)
		}
		item.pool = pool
		epName := ep.Name
		pool.SetFECLogger(func(format string, args ...any) {
			logger.Printf("[%s] "+format, append([]any{epName}, args...)...)
		})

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

	dnsCtx, cancelDNS := context.WithCancel(ctx)
	var dnsWG sync.WaitGroup
	defer func() {
		cancelDNS()
		dnsWG.Wait()
	}()
	if hasDomainEndpoint {
		interval := cfg.DNSRefreshInterval
		logger.Printf("starting periodic DNS watcher (interval=%s)", interval)
		dnsWG.Add(1)
		go func() {
			defer dnsWG.Done()
			ticker := time.NewTicker(interval)
			defer ticker.Stop()
			for {
				select {
				case <-dnsCtx.Done():
					return
				case <-ticker.C:
				}
				changed := false
				for i, item := range resolved {
					if !item.isDomain {
						continue
					}
					probeCtx, cancelProbe := context.WithTimeout(dnsCtx, 10*time.Second)
					newIP, newPort, err := config.ResolveServerAddrPrefer(probeCtx, item.rawServerAddr, item.ep.LocalIP, item.serverIP)
					cancelProbe()
					if err != nil {
						if dnsCtx.Err() != nil {
							return
						}
						logger.Printf("[%s] DNS refresh failed for %s (keeping %s): %v",
							item.ep.Name, item.rawServerAddr, netip.AddrPortFrom(item.serverIP, item.serverPort), err)
						continue
					}
					if newIP == item.serverIP && newPort == item.serverPort {
						continue
					}
					if err := item.ep.ValidateResolvedMTU(newIP); err != nil {
						logger.Printf("[%s] DNS changed %s -> %s, but skipped: %v",
							item.ep.Name, item.serverIP, newIP, err)
						continue
					}
					oldAddr := netip.AddrPortFrom(item.serverIP, item.serverPort).String()
					newAddr := netip.AddrPortFrom(newIP, newPort).String()
					logger.Printf("[%s] DNS changed for %s: %s -> %s; switching...", item.ep.Name, item.rawServerAddr, oldAddr, newAddr)

					newEnv, err := rawlink.DiscoverNetEnv(newIP, item.ep.Interface, item.ep.LocalIP, item.ep.GatewayMAC)
					if err != nil {
						logger.Printf("[%s] DNS switch network discovery failed for %s (keeping %s): %v", item.ep.Name, newAddr, oldAddr, err)
						continue
					}
					newPorts, pErr := item.ep.ResolvedServerPorts(newPort)
					if pErr != nil {
						newPorts = []uint16{newPort}
					}
					newPeers := make([]rawlink.RemotePeer, 0, len(newPorts))
					for _, sp := range newPorts {
						newPeers = append(newPeers, rawlink.RemotePeer{RemoteIP: newIP, Port: sp})
					}
					newSpec := rawlink.FilterSpec{
						IsServer: false,
						LocalIP:  newEnv.LocalIP,
						RemoteIP: newIP,
						Port:     newPort,
						Peers:    newPeers,
					}
					newLink, err := rawlink.OpenLive(newEnv.InterfaceName, newSpec)
					if err != nil {
						logger.Printf("[%s] DNS switch open rawlink(%s) failed for %s (keeping %s): %v", item.ep.Name, newEnv.InterfaceName, newAddr, oldAddr, err)
						continue
					}
					newMM := &managedClientMux{
						mux:  faketcp.NewClientMux(newLink, item.ep.VerifyChecksumEnabled()),
						refs: 1,
					}

					// Update firewall rules before dialing the new IP so kernel RSTs cannot kill the new handshake.
					var nextTargets []firewall.Target
					for j, r := range resolved {
						if j == i {
							for _, sp := range newPorts {
								nextTargets = append(nextTargets, firewall.Target{IP: newIP.String(), Port: sp})
							}
						} else {
							for _, sp := range r.serverPorts {
								nextTargets = append(nextTargets, firewall.Target{IP: r.serverIP.String(), Port: sp})
							}
						}
					}
					if err := fwState.update(nextTargets); err != nil {
						logger.Printf("[%s] WARNING: DNS switch firewall update failed for %s: %v", item.ep.Name, newAddr, err)
					}

					oldMM := item.mux
					muxMu.Lock()
					activeMuxes[newMM] = struct{}{}
					muxMu.Unlock()

					item.serverIP = newIP
					item.serverPort = newPort
					item.serverPorts = newPorts
					item.env = newEnv
					item.mux = newMM
					resolvedAddrs[i] = newAddr
					changed = true

					var dpFn tunnel.DialFakeTCPPortFunc
					if len(newPorts) > 1 {
						dpFn = makeDialPortFn(item, newMM, *newEnv, newIP)
					}
					if err := item.pool.UpdateTargetPorts(newAddr, newPorts, makeDialFn(item, newMM, *newEnv, newIP, newPort), dpFn); err != nil {
						logger.Printf("[%s] DNS switch pool update warning for %s: %v", item.ep.Name, newAddr, err)
					}

					muxMu.Lock()
					oldMM.refs--
					closeOld := oldMM.refs <= 0
					if closeOld {
						delete(activeMuxes, oldMM)
					}
					muxMu.Unlock()
					if closeOld {
						_ = oldMM.mux.Close()
					}
					logger.Printf("[%s] switched server to %s (iface=%s local=%s gw_mac=%s)",
						item.ep.Name, newAddr, newEnv.InterfaceName, newEnv.LocalIP, net.HardwareAddr(newEnv.GatewayMAC[:]))
				}
				if changed && clashSrv != nil {
					if err := clashSrv.UpdateConfig(buildClashConfig(cfg, resolvedAddrs)); err != nil {
						logger.Printf("WARNING: update clash_provider config after DNS switch failed: %v", err)
					}
				}
			}
		}()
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
	listenIP, listenPorts, err := cfg.ResolvedListenAddrPorts()
	if err != nil {
		logger.Printf("invalid listen config: %v", err)
		return 1
	}
	listenPort := listenPorts[0]

	useSharePort := cfg.SharePortEnabled()
	var sharedPorts, dedicatedPorts []uint16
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
	} else if useSharePort {
		sharedPorts = listenPorts
	} else {
		dedicatedPorts = listenPorts
	}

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

	link, err := rawlink.OpenLive(env.InterfaceName, spec)
	if err != nil {
		logger.Printf("open rawlink failed: %v", err)
		return 1
	}
	defer link.Close()

	fallbackAddr := ""
	if cfg.TLS.Enabled && (!useSharePort || len(dedicatedPorts) > 0) {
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
		Env:                *env,
		ListenPort:         listenPort,
		ListenPorts:        listenPorts,
		DualStack:          dualStack,
		SharePort:          useSharePort,
		SharePorts:         sharedPorts,
		ShareDestroyOrphan: useSharePort && hasDynHijack,
		ShareVerdict:       shareVerdict,
		PSK:          []byte(cfg.PSK),
		Cipher:     cfg.Cipher,
		TLS: crypto.TLSOptions{
			Enabled:     cfg.TLS.Enabled,
			ServerNames: cfg.TLS.ServerNames,
			Cipher:      cfg.Cipher,
		},
		FallbackAddr:      fallbackAddr,
		OutboundInterface: cfg.OutboundInterface,
		VerifyChecksum:    cfg.VerifyChecksumEnabled(),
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
	if cfg.TLS.Enabled {
		type probeTarget struct {
			addr string
			sni  string
		}
		var targets []probeTarget
		if useSharePort && len(sharedPorts) > 0 {
			probeHosts := []string{"127.0.0.1"}
			if env.LocalIP.IsValid() && !env.LocalIP.IsUnspecified() && !env.LocalIP.IsLoopback() {
				probeHosts = append(probeHosts, env.LocalIP.String())
			}
			for _, h := range probeHosts {
				localAddr := net.JoinHostPort(h, fmt.Sprintf("%d", sharedPorts[0]))
				if len(cfg.TLS.ServerNames) > 0 {
					for _, sn := range cfg.TLS.ServerNames {
						sn = strings.TrimSpace(sn)
						if sn != "" {
							targets = append(targets, probeTarget{addr: localAddr, sni: sn})
						}
					}
				} else {
					targets = append(targets, probeTarget{addr: localAddr})
				}
			}
		}
		if fallbackAddr != "" {
			probeSNI := ""
			if len(cfg.TLS.ServerNames) > 0 {
				probeSNI = strings.TrimSpace(cfg.TLS.ServerNames[0])
			}
			targets = append(targets, probeTarget{addr: fallbackAddr, sni: probeSNI})
		} else if useSharePort && !strings.EqualFold(strings.TrimSpace(cfg.TLS.FallbackAddr), "none") &&
			!strings.EqualFold(strings.TrimSpace(cfg.TLS.FallbackAddr), "off") &&
			!strings.EqualFold(strings.TrimSpace(cfg.TLS.FallbackAddr), "false") &&
			len(cfg.TLS.ServerNames) > 0 && strings.TrimSpace(cfg.TLS.ServerNames[0]) != "" {
			sn := strings.TrimSpace(cfg.TLS.ServerNames[0])
			targets = append(targets, probeTarget{addr: net.JoinHostPort(sn, "443"), sni: sn})
		}
		if len(targets) > 0 {
			alpn := append([]string(nil), cfg.TLS.ALPN...)
			go func() {
				dialer := netbind.NewDialer(2500*time.Millisecond, cfg.OutboundInterface)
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
			}()
		}
	}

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
