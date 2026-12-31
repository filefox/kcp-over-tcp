package main

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/netip"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"kot/internal/config"
	"kot/internal/crypto"
	"kot/internal/faketcp"
	"kot/internal/netbind"
	"kot/internal/nfqueue"
	"kot/internal/rawlink"
	"kot/internal/socks5"
	"kot/internal/stats"
	"kot/internal/tunnel"
	"kot/pkg/transport/udpmasq"
	"kot/pkg/transport/xhttp"
)

type serverRuntime struct {
	reloadMu        sync.Mutex
	cfg             *config.Config
	cfgPath         string
	autoFW          bool
	fwBackend       string
	env             *rawlink.NetEnv
	listenIP        netip.Addr
	listenPorts     []uint16
	listenRanges    []config.PortRange
	useSharePort    bool
	sharedPorts     []uint16
	sharedRanges    []config.PortRange
	dedicatedPorts  []uint16
	dedicatedRanges []config.PortRange
	reservedXHTTP   uint16
	queueNum        uint16
	nfq             *nfqueue.Queue
	nfqCancel       context.CancelFunc
	udpNFQ          *nfqueue.Queue
	udpNFQCancel    context.CancelFunc
	fwState         *serverFirewallState
	activeLink      rawlink.RawLink
	outboundIface   atomic.Pointer[string]
	srvConn         *faketcp.ServerConn
	tunSrv          *tunnel.Server
	udpConn         *udpmasq.ServerConn
	udpTunSrv       *tunnel.Server
	xhttpSrv        *xhttp.Server
	streamTunSrv    *tunnel.Server
	counters        *stats.Counters
	logger          *log.Logger

	// Injectable hooks for deterministic unit/integration testing.
	discoverNetEnvFn  func(targetIP netip.Addr, ifaceOverride, localIPOverride, gatewayMACOverride string) (*rawlink.NetEnv, error)
	openLiveFn        func(ifaceName string, spec rawlink.FilterSpec) (rawlink.RawLink, error)
	openNFQFn         func(queueNum uint16) (*nfqueue.Queue, error)
	detectListenersFn func(ports []uint16) map[uint16]bool
}

func (sr *serverRuntime) discoverEnv(targetIP netip.Addr, ifaceOverride, localIPOverride, gatewayMACOverride string) (*rawlink.NetEnv, error) {
	if sr.discoverNetEnvFn != nil {
		return sr.discoverNetEnvFn(targetIP, ifaceOverride, localIPOverride, gatewayMACOverride)
	}
	return rawlink.DiscoverNetEnv(targetIP, ifaceOverride, localIPOverride, gatewayMACOverride)
}

func (sr *serverRuntime) currentOutboundInterface() string {
	if p := sr.outboundIface.Load(); p != nil {
		return *p
	}
	return ""
}

func (sr *serverRuntime) setOutboundInterface(iface string) {
	cp := iface
	sr.outboundIface.Store(&cp)
}

func (sr *serverRuntime) openLive(ifaceName string, spec rawlink.FilterSpec) (rawlink.RawLink, error) {
	if sr.openLiveFn != nil {
		return sr.openLiveFn(ifaceName, spec)
	}
	return rawlink.OpenLive(ifaceName, spec)
}

func (sr *serverRuntime) openNFQ(queueNum uint16) (*nfqueue.Queue, error) {
	if sr.openNFQFn != nil {
		return sr.openNFQFn(queueNum)
	}
	return nfqueue.Open(queueNum)
}

func (sr *serverRuntime) splitPorts(cfg *config.Config, listenPorts []uint16) (bool, []uint16, []uint16) {
	if sr.detectListenersFn != nil {
		return splitServerPortsWithDetector(cfg, listenPorts, sr.detectListenersFn, sr.logger)
	}
	return splitServerPorts(cfg, listenPorts, sr.logger)
}

func splitServerPorts(cfg *config.Config, listenPorts []uint16, logger *log.Logger) (useSharePort bool, sharedPorts, dedicatedPorts []uint16) {
	return splitServerPortsWithDetector(cfg, listenPorts, detectKernelTCPListeners, logger)
}

func splitServerPortsWithDetector(cfg *config.Config, listenPorts []uint16, detector func([]uint16) map[uint16]bool, logger *log.Logger) (useSharePort bool, sharedPorts, dedicatedPorts []uint16) {
	useSharePort = cfg.SharePortEnabled()
	listenPort := listenPorts[0]
	if useSharePort && len(listenPorts) > 1 {
		listeners := detector(listenPorts)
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
	return discoverServerLinkSpecWithFn(rawlink.DiscoverNetEnv, cfg, listenIP, listenPorts, useSharePort, queueNum, logger)
}

func discoverServerLinkSpecWithFn(discoverFn func(netip.Addr, string, string, string) (*rawlink.NetEnv, error), cfg *config.Config, listenIP netip.Addr, listenPorts []uint16, useSharePort bool, queueNum uint16, logger *log.Logger) (*rawlink.NetEnv, rawlink.FilterSpec, bool, error) {
	targetHint := netip.IPv4Unspecified()
	if listenIP.Is6() {
		targetHint = netip.IPv6Unspecified()
	}
	localIPOverride := cfg.LocalIP
	if localIPOverride == "" && !listenIP.IsUnspecified() {
		localIPOverride = listenIP.String()
	}
	env, err := discoverFn(targetHint, cfg.Interface, localIPOverride, "")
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

func splitServerPortRanges(cfg *config.Config, ranges []config.PortRange, logger *log.Logger) (useSharePort bool, sharedRanges, dedicatedRanges []config.PortRange) {
	useSharePort = cfg.SharePortEnabled()
	if !useSharePort {
		return false, nil, config.CoalescePortRanges(ranges)
	}
	total := config.TotalPortsInRanges(ranges)
	primary := ranges[0].Start
	if total > 1 {
		listeners := detectKernelTCPListenersInRanges(ranges)
		explicitShare := cfg.SharePort != nil && *cfg.SharePort
		if explicitShare && !listeners[primary] {
			logger.Printf("WARNING: share_port=true kept primary port %d in NFQUEUE share mode even though no kernel TCP listener was found yet (protecting co-hosted web service during restarts)", primary)
			listeners[primary] = true
		}
		if len(listeners) == 0 {
			return false, nil, config.CoalescePortRanges(ranges)
		}
		ded, shared := config.SubtractPortRanges(ranges, listeners)
		logger.Printf("server port-range split: shared(NFQUEUE)=%v dedicated(RST-drop)=%v", shared, ded)
		return len(shared) > 0, shared, ded
	}
	return true, config.CoalescePortRanges(ranges), nil
}

func resolveServerTransportPlan(cfg *config.Config) (wantAuto, wantFakeTCP, wantUDP, wantXHTTP bool) {
	for _, tx := range cfg.ResolvedServerTransports() {
		switch tx {
		case "auto":
			wantAuto = true
			wantFakeTCP = true
			wantUDP = true
			wantXHTTP = true
		case "faketcp":
			wantFakeTCP = true
		case "udp":
			wantUDP = true
		case "xhttp":
			wantXHTTP = true
		}
	}
	return
}

func effectiveServerUDPObfs(cfg *config.Config) string {
	obfs := strings.TrimSpace(cfg.UDP.Obfuscate)
	if strings.EqualFold(obfs, "auto") {
		return cfg.PSK
	}
	return obfs
}

func rangesContainPort(ranges []config.PortRange, target uint16) bool {
	for _, r := range ranges {
		if target >= r.Start && target <= r.End {
			return true
		}
	}
	return false
}

// selectAutoXHTTPPort chooses the automatic XHTTP listen port when xhttp.listen
// is empty: prefer 8443 whenever it is among the non-shared startup ports (so
// XHTTP runs over TLS+auth on a Cloudflare HTTPS origin port instead of 8080 or
// colliding with Fake-TCP on :443). Otherwise fall back to the first non-shared
// port when primaryPort is occupied/shared, or primaryPort if free.
func selectAutoXHTTPPort(primaryPort uint16, useSharePort bool, dedicatedRanges, listenRanges []config.PortRange, cfg *config.Config, logger *log.Logger) uint16 {
	const preferredXHTTPPort uint16 = 8443
	if useSharePort {
		if rangesContainPort(dedicatedRanges, preferredXHTTPPort) {
			return preferredXHTTPPort
		}
		if len(dedicatedRanges) > 0 && dedicatedRanges[0].Start > 0 {
			return dedicatedRanges[0].Start
		}
		return primaryPort
	}
	_, _, dedR := splitServerPortRanges(cfg, listenRanges, logger)
	if rangesContainPort(dedR, preferredXHTTPPort) {
		return preferredXHTTPPort
	}
	if rangesContainPort(listenRanges, preferredXHTTPPort) {
		if listeners := detectKernelTCPListenersInRanges([]config.PortRange{{Start: preferredXHTTPPort, End: preferredXHTTPPort}}); !listeners[preferredXHTTPPort] {
			return preferredXHTTPPort
		}
	}
	if len(dedR) > 0 && dedR[0].Start > 0 && dedR[0].Start != primaryPort {
		if listeners := detectKernelTCPListenersInRanges([]config.PortRange{{Start: primaryPort, End: primaryPort}}); listeners[primaryPort] {
			return dedR[0].Start
		}
	}
	return primaryPort
}

// resolveReservedXHTTPPort determines the TCP port that XHTTP should listen on.
func resolveReservedXHTTPPort(cfg *config.Config, primaryPort uint16, useSharePort bool, dedicatedRanges, listenRanges []config.PortRange, logger *log.Logger) uint16 {
	if raw := strings.TrimSpace(cfg.XHTTP.Listen); raw != "" {
		if _, pStr, err := net.SplitHostPort(raw); err == nil {
			var p uint16
			if n, perr := strconv.Atoi(pStr); perr == nil && n > 0 && n <= 65535 {
				p = uint16(n)
			}
			return p
		}
		return 0
	}
	return selectAutoXHTTPPort(primaryPort, useSharePort, dedicatedRanges, listenRanges, cfg, logger)
}

// planXHTTPPortCoexistence reconciles the XHTTP TCP listener port with Fake-TCP
// port ranges so every port in listenRanges stays Fake-TCP compatible whenever
// Linux share_port (NFQUEUE) is available:
//   - On Linux with share_port enabled: moves the XHTTP port from dedicatedRanges
//     into sharedRanges so Fake-TCP (via NFQUEUE hijack) and kernel XHTTP TLS
//     (via NFQUEUE pass-through) coexist natively on the exact same port.
//   - Otherwise (share_port disabled or non-Linux): excludes the XHTTP port from
//     dedicated Fake-TCP RST-drop rules so kernel XHTTP TCP traffic is not blocked.
func planXHTTPPortCoexistence(
	cfg *config.Config,
	primaryPort uint16,
	useSharePort bool,
	sharedRanges, dedicatedRanges, listenRanges []config.PortRange,
	isLinux bool,
	logger *log.Logger,
) (reservedPort uint16, outUseShare bool, outShared, outDedicated, outFakeTCP []config.PortRange, addedShareOnly bool) {
	outUseShare = useSharePort
	outShared = sharedRanges
	outDedicated = dedicatedRanges
	outFakeTCP = listenRanges

	xp := resolveReservedXHTTPPort(cfg, primaryPort, useSharePort, dedicatedRanges, listenRanges, logger)
	if xp == 0 || !rangesContainPort(dedicatedRanges, xp) {
		return 0, outUseShare, outShared, outDedicated, outFakeTCP, false
	}

	dedWithoutX, _ := config.SubtractPortRanges(dedicatedRanges, map[uint16]bool{xp: true})
	if isLinux && cfg.SharePortEnabled() {
		hadExternalShared := useSharePort && len(sharedRanges) > 0
		mergedShared := make([]config.PortRange, 0, len(sharedRanges)+1)
		mergedShared = append(mergedShared, sharedRanges...)
		mergedShared = append(mergedShared, config.PortRange{Start: xp, End: xp})
		mergedShared = config.CoalescePortRanges(mergedShared)
		if logger != nil {
			logger.Printf("sharing TCP port %d between Fake-TCP (share_port NFQUEUE) and XHTTP TLS (all listen_ports remain Fake-TCP compatible)", xp)
		}
		return xp, true, mergedShared, dedWithoutX, listenRanges, !hadExternalShared
	}

	allWithoutX, _ := config.SubtractPortRanges(listenRanges, map[uint16]bool{xp: true})
	if len(allWithoutX) > 0 {
		if logger != nil {
			logger.Printf("reserved TCP port %d exclusively for XHTTP (share_port unavailable; excluded from Fake-TCP RST-drop)", xp)
		}
		return xp, outUseShare, outShared, dedWithoutX, allWithoutX, false
	}
	return 0, outUseShare, outShared, outDedicated, outFakeTCP, false
}

func runServer(ctx context.Context, cfg *config.Config, cfgPath string, autoFW bool, fwBackend string, counters *stats.Counters, logger *log.Logger) int {
	wantAuto, wantFakeTCP, wantUDP, wantXHTTP := resolveServerTransportPlan(cfg)
	fakeTCPSole := wantFakeTCP && !wantAuto && !wantUDP && !wantXHTTP
	if runtime.GOOS == "darwin" && fakeTCPSole {
		logger.Println("faketcp server mode is not supported on macOS; use transports: [udp, xhttp] or auto for zero-privilege server")
		return 1
	}

	listenIP, listenRanges, err := cfg.ResolvedListenAddrPortRanges()
	if err != nil {
		logger.Printf("invalid listen config: %v", err)
		return 1
	}
	primaryPort := listenRanges[0].Start
	if cfg.OutboundInterface != "" {
		if err := netbind.ValidateInterface(cfg.OutboundInterface); err != nil {
			logger.Printf("invalid outbound_interface: %v", err)
			return 1
		}
	}

	sr := &serverRuntime{
		cfg:          cfg,
		cfgPath:      cfgPath,
		autoFW:       autoFW,
		fwBackend:    fwBackend,
		listenIP:     listenIP,
		listenRanges: listenRanges,
		queueNum:     cfg.ResolvedShareQueueNum(),
		counters:     counters,
		logger:       logger,
	}
	sr.setOutboundInterface(cfg.OutboundInterface)

	streamHandler := func(stream net.Conn) {
		counters.IncStream()
		defer counters.DecStream()
		socks5.HandleServerStreamWithOptions(ctx, stream, socks5.ServerOptions{
			DialTimeout:       10 * time.Second,
			OutboundInterface: sr.currentOutboundInterface(),
		})
	}

	// 1. Optional Tier-1 Fake-TCP (requires raw socket privilege on Linux/Windows).
	fakeTCPActive := false
	var reservedXHTTPPort uint16
	if wantFakeTCP && runtime.GOOS != "darwin" {
		if err := rawlink.ProbeRawPrivilege(); err != nil {
			if !wantAuto && fakeTCPSole {
				logger.Printf("faketcp server requires raw socket privileges: %v", err)
				return 1
			}
			logger.Printf("Fake-TCP server unavailable (%v); continuing with zero-privilege transports", err)
		} else {
			useSharePort, sharedRanges, dedicatedRanges := splitServerPortRanges(cfg, listenRanges, logger)
			fakeTCPRanges := listenRanges
			xhttpShareOnly := false
			if wantXHTTP {
				reservedXHTTPPort, useSharePort, sharedRanges, dedicatedRanges, fakeTCPRanges, xhttpShareOnly =
					planXHTTPPortCoexistence(cfg, primaryPort, useSharePort, sharedRanges, dedicatedRanges, listenRanges, runtime.GOOS == "linux", logger)
			}
			var nfq *nfqueue.Queue
			skipFakeTCP := false
			if useSharePort {
				q, qerr := nfqueue.Open(sr.queueNum)
				if qerr != nil {
					if !wantAuto && fakeTCPSole {
						logger.Printf("open nfqueue %d failed (required for share_port): %v", sr.queueNum, qerr)
						return 1
					}
					if xhttpShareOnly && reservedXHTTPPort > 0 {
						// NFQUEUE was only requested for XHTTP coexistence (no external web service on primary port);
						// fall back cleanly to running Fake-TCP on the remaining dedicated ports while XHTTP keeps its port.
						allWithoutX, _ := config.SubtractPortRanges(listenRanges, map[uint16]bool{reservedXHTTPPort: true})
						if len(allWithoutX) > 0 {
							logger.Printf("share_port nfqueue %d unavailable (%v); falling back to exclusive XHTTP port %d and Fake-TCP on %v", sr.queueNum, qerr, reservedXHTTPPort, allWithoutX)
							useSharePort = false
							sharedRanges = nil
							fakeTCPRanges = allWithoutX
						} else {
							logger.Printf("share_port nfqueue %d unavailable (%v); skipping Fake-TCP", sr.queueNum, qerr)
							skipFakeTCP = true
						}
					} else {
						logger.Printf("share_port nfqueue %d unavailable (%v); skipping Fake-TCP", sr.queueNum, qerr)
						skipFakeTCP = true
					}
				} else {
					nfq = q
				}
			}
			if !skipFakeTCP && (!useSharePort || nfq != nil) {
				targetHint := netip.IPv4Unspecified()
				if listenIP.Is6() {
					targetHint = netip.IPv6Unspecified()
				}
				localIPOverride := cfg.LocalIP
				if localIPOverride == "" && !listenIP.IsUnspecified() {
					localIPOverride = listenIP.String()
				}
				env, envErr := rawlink.DiscoverNetEnv(targetHint, cfg.Interface, localIPOverride, "")
				if envErr != nil {
					if nfq != nil {
						_ = nfq.Close()
					}
					if !wantAuto && fakeTCPSole {
						logger.Printf("network environment discovery failed: %v", envErr)
						return 1
					}
					logger.Printf("Fake-TCP net discovery skipped (%v); continuing with zero-privilege transports", envErr)
				} else {
					dualStack := listenIP.Is6() && listenIP.IsUnspecified() && cfg.LocalIP == ""
					if !listenIP.IsUnspecified() {
						env.LocalIP = listenIP
					} else if dualStack {
						env.LocalIP = netip.IPv6Unspecified()
					}
					spec := rawlink.FilterSpec{
						IsServer:   true,
						DualStack:  dualStack,
						SharePort:  useSharePort,
						LocalIP:    env.LocalIP,
						Port:       primaryPort,
						PortRanges: toRawPortRanges(fakeTCPRanges),
					}
					link, linkErr := rawlink.OpenLive(env.InterfaceName, spec)
					if linkErr != nil {
						if nfq != nil {
							_ = nfq.Close()
						}
						if !wantAuto && fakeTCPSole {
							logger.Printf("open rawlink failed: %v", linkErr)
							return 1
						}
						logger.Printf("Fake-TCP rawlink unavailable (%v); continuing with zero-privilege transports", linkErr)
					} else {
						fwState := newServerFirewallStateRanges(listenIP.String(), sharedRanges, dedicatedRanges, sr.queueNum, autoFW, fwBackend, logger)
						var dedPorts []uint16
						if len(dedicatedRanges) > 0 {
							dedPorts = []uint16{dedicatedRanges[0].Start}
						}
						fallbackAddr := resolveFallbackAddr(cfg, useSharePort, dedPorts)
						scfg := buildFakeTCPServerConfig(cfg, env, []uint16{primaryPort}, nil, dualStack, useSharePort, fwState.hasDynHijack, fallbackAddr, nfq, counters)
						scfg.ListenPorts = nil
						scfg.ListenPortRanges = toRawPortRanges(fakeTCPRanges)
						scfg.SharePortRanges = toRawPortRanges(sharedRanges)
						srvConn, srvErr := faketcp.ListenServer(link, scfg)
						if srvErr != nil {
							_ = link.Close()
							fwState.cleanup()
							if nfq != nil {
								_ = nfq.Close()
							}
							if !wantAuto && fakeTCPSole {
								logger.Printf("listen faketcp server failed: %v", srvErr)
								return 1
							}
							logger.Printf("Fake-TCP listen skipped (%v); continuing with zero-privilege transports", srvErr)
						} else {
							sr.env = env
							sr.useSharePort = useSharePort
							sr.sharedRanges = sharedRanges
							sr.dedicatedRanges = dedicatedRanges
							sr.reservedXHTTP = reservedXHTTPPort
							sr.nfq = nfq
							sr.fwState = fwState
							sr.activeLink = link
							sr.srvConn = srvConn
							if nfq != nil {
								nctx, ncancel := context.WithCancel(ctx)
								sr.nfqCancel = ncancel
								go runNFQueueLoop(nctx, nfq, srvConn, logger)
							}
							var sharedHint []uint16
							for _, r := range sharedRanges {
								if r.Start > 0 && r.Start != reservedXHTTPPort {
									sharedHint = []uint16{r.Start}
									break
								}
							}
							startTLSProfileProbe(ctx, cfg, env, sharedHint, useSharePort, fallbackAddr, srvConn, logger)
							tunSrv, terr := tunnel.NewServer(srvConn, cfg, streamHandler)
							if terr != nil {
								logger.Printf("init faketcp tunnel server failed: %v", terr)
								_ = srvConn.Close()
								_ = link.Close()
								fwState.cleanup()
								if nfq != nil {
									_ = nfq.Close()
								}
								return 1
							}
							tunSrv.SetOutboundInterfaceProvider(sr.currentOutboundInterface)
							tunSrv.SetFECLogger(logger.Printf)
							sr.tunSrv = tunSrv
							fakeTCPActive = true
							logger.Printf("Fake-TCP KCP server ready on %s ranges=%v (share_port=%v cipher=%s tls=%v kcp=%s)",
								env.LocalIP, fakeTCPRanges, useSharePort, cfg.Cipher, cfg.TLS.Enabled, cfg.KCP.Mode)
						}
					}
				}
			}
		}
	}

	defer func() {
		if sr.tunSrv != nil {
			_ = sr.tunSrv.Close()
		}
		if sr.udpTunSrv != nil {
			_ = sr.udpTunSrv.Close()
		}
		if sr.streamTunSrv != nil {
			_ = sr.streamTunSrv.Close()
		}
		if sr.xhttpSrv != nil {
			_ = sr.xhttpSrv.Close()
		}
		if sr.srvConn != nil {
			_ = sr.srvConn.Close()
		}
		sr.reloadMu.Lock()
		al := sr.activeLink
		sr.activeLink = nil
		sr.reloadMu.Unlock()
		if al != nil {
			_ = al.Close()
		}
		if sr.nfqCancel != nil {
			sr.nfqCancel()
		}
		if sr.nfq != nil {
			_ = sr.nfq.Close()
		}
		if sr.udpNFQCancel != nil {
			sr.udpNFQCancel()
		}
		if sr.udpNFQ != nil {
			_ = sr.udpNFQ.Close()
		}
		if sr.fwState != nil {
			sr.fwState.cleanup()
		}
	}()

	errCh := make(chan error, 4)
	var serveWG sync.WaitGroup
	started := 0

	if fakeTCPActive {
		started++
		serveWG.Add(1)
		go func() {
			defer serveWG.Done()
			if err := sr.tunSrv.Serve(ctx); err != nil {
				errCh <- fmt.Errorf("faketcp server: %w", err)
			}
		}()
	}

	// 2. Tier-2 Zero-Privilege UDP/HTTP3-Masquerade (coexists with Fake-TCP on the same port).
	if wantUDP {
		uConn, uerr := udpmasq.ListenServer(udpmasq.ServerConfig{
			ListenIP:       listenIP,
			ListenPort:     primaryPort,
			ListenRanges:   listenRanges,
			MaxBindPorts:   cfg.UDP.MaxBindPorts,
			PSK:            []byte(cfg.PSK),
			Cipher:         cfg.Cipher,
			ServerNames:    cfg.TLS.ServerNames,
			Obfs:           effectiveServerUDPObfs(cfg),
			MasqueradeAddr: cfg.UDP.MasqueradeAddr,
			SessionTimeout: cfg.SessionTimeout,
		})
		if uerr != nil {
			logger.Printf("udp-h3masq listen failed: %v", uerr)
			if !fakeTCPActive && !wantXHTTP {
				return 1
			}
		} else {
			uTun, uterr := tunnel.NewServer(uConn, cfg, streamHandler)
			if uterr != nil {
				_ = uConn.Close()
				logger.Printf("init udp-h3masq tunnel server failed: %v", uterr)
				if !fakeTCPActive && !wantXHTTP {
					return 1
				}
			} else {
				if sr.tunSrv != nil {
					uTun.ShareStripeHub(sr.tunSrv)
				}
				uTun.SetOutboundInterfaceProvider(sr.currentOutboundInterface)
				uTun.SetFECLogger(logger.Printf)
				sr.udpConn = uConn
				sr.udpTunSrv = uTun
				started++
				serveWG.Add(1)
				go func() {
					defer serveWG.Done()
					if err := uTun.Serve(ctx); err != nil {
						errCh <- fmt.Errorf("udp-h3masq server: %w", err)
					}
				}()
				if skipped := uConn.SkippedPorts(); len(skipped) > 0 {
					// If an existing web service (e.g. Caddy/Nginx HTTP/3) occupies UDP :443,
					// coexist via NFQUEUE (queueNum+1) just like Fake-TCP share_port.
					if cfg.SharePortEnabled() && runtime.GOOS == "linux" {
						udpQ := sr.queueNum + 1
						if uq, ucancel, ok := startSharedUDPSharePort(ctx, listenIP.String(), skipped, udpQ, autoFW, uConn, logger); ok {
							sr.udpNFQ = uq
							sr.udpNFQCancel = ucancel
						} else {
							logger.Printf("UDP/H3-Masquerade server ready (zero-privilege) ip=%s ports=%v skipped=%v", listenIP, uConn.BoundPorts(), skipped)
						}
					} else {
						logger.Printf("UDP/H3-Masquerade server ready (zero-privilege) ip=%s ports=%v skipped=%v", listenIP, uConn.BoundPorts(), skipped)
					}
				} else {
					logger.Printf("UDP/H3-Masquerade server ready (zero-privilege) ip=%s ports=%v", listenIP, uConn.BoundPorts())
				}
			}
		}
	}

	// 3. Tier-3 Zero-Privilege XHTTP (starts when xhttp.listen is set, an exclusive
	// XHTTP port like :8443 was reserved, or Fake-TCP is inactive).
	if wantXHTTP && (cfg.XHTTP.Listen != "" || reservedXHTTPPort > 0 || !fakeTCPActive) {
		xAddr := strings.TrimSpace(cfg.XHTTP.Listen)
		if xAddr == "" {
			xPort := reservedXHTTPPort
			if xPort == 0 {
				xPort = selectAutoXHTTPPort(primaryPort, sr.useSharePort, sr.dedicatedRanges, listenRanges, cfg, logger)
			}
			xAddr = net.JoinHostPort(listenIP.String(), fmt.Sprintf("%d", xPort))
		}
		xSrv, xerr := xhttp.ListenServer(xhttp.ServerConfig{
			ListenAddr:   xAddr,
			Path:         cfg.XHTTP.Path,
			PSK:          []byte(cfg.PSK),
			Cipher:       cfg.Cipher,
			UseTLS:       !cfg.XHTTP.PlainHTTP,
			FallbackAddr: cfg.TLS.FallbackAddr,
		})
		if xerr != nil {
			logger.Printf("xhttp listen on %s failed: %v", xAddr, xerr)
			if started == 0 {
				return 1
			}
		} else {
			hostTun := sr.tunSrv
			if hostTun == nil {
				hostTun = sr.udpTunSrv
			}
			if hostTun == nil {
				var stErr error
				hostTun, stErr = tunnel.NewServer(nil, cfg, streamHandler)
				if stErr != nil {
					_ = xSrv.Close()
					logger.Printf("init xhttp tunnel server failed: %v", stErr)
					return 1
				}
				hostTun.SetOutboundInterfaceProvider(sr.currentOutboundInterface)
				sr.streamTunSrv = hostTun
			}
			sr.xhttpSrv = xSrv
			started++
			serveWG.Add(1)
			go func() {
				defer serveWG.Done()
				if err := hostTun.ServeStreamListener(ctx, xSrv); err != nil {
					errCh <- fmt.Errorf("xhttp server: %w", err)
				}
			}()
			logger.Printf("XHTTP server ready (zero-privilege) addr=%s tls=%v path=%s", xSrv.Addr(), !cfg.XHTTP.PlainHTTP, cfg.XHTTP.Path)
		}
	}

	if started == 0 {
		logger.Println("no server transports could be started")
		return 1
	}

	go watchReloadSignal(ctx, func() { sr.reloadConfig(ctx) })

	select {
	case err := <-errCh:
		logger.Printf("tunnel server exited with error: %v", err)
		return 1
	case <-ctx.Done():
		serveWG.Wait()
		return 0
	}
}
