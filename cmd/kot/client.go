package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"kot/internal/clash"
	"kot/internal/config"
	"kot/internal/crypto"
	"kot/internal/faketcp"
	"kot/internal/firewall"
	"kot/internal/netbind"
	"kot/internal/rawlink"
	"kot/internal/stats"
	"kot/internal/tunnel"
	"kot/internal/tunnelproto"
	"kot/pkg/dns"
	"kot/pkg/inbound/mixed"
	"kot/pkg/inbound/sysproxy"
	"kot/pkg/inbound/tproxy"
	"kot/pkg/inbound/tun"
	"kot/pkg/routing"
	"kot/pkg/transport"
	"kot/pkg/transport/udpmasq"
	"kot/pkg/transport/xhttp"
)

type managedClientMux struct {
	mux                  *faketcp.ClientMux
	refs                 int
	timeoutMu            sync.Mutex
	failedEndpoints      map[string]int32
	consecTimeouts       atomic.Int32
	rebuilding           atomic.Bool
	lastRebuildNs        atomic.Int64
	onDialResult         func(err error)
	onEndpointDialResult func(epName string, err error)
}

type resolvedClientEndpoint struct {
	ep               *config.Config
	rawServerAddr    string
	isDomain         bool
	deferredDNS      atomic.Bool
	privChecked      bool
	useFakeTCP       bool
	unprivLocalIP    netip.Addr
	env              *rawlink.NetEnv
	serverIP         netip.Addr
	serverPort       uint16
	serverPorts      []uint16
	serverPortRanges []config.PortRange
	mux              *managedClientMux
	pool             *tunnel.ClientPool
	poolPtr          atomic.Pointer[tunnel.ClientPool]
	inbounds         *endpointInboundSet
	hooks            faketcp.Hooks
	tlsOpts          crypto.TLSOptions
}

func (e *resolvedClientEndpoint) currentPool() *tunnel.ClientPool {
	return e.poolPtr.Load()
}

func (e *resolvedClientEndpoint) openStream(ctx context.Context) (net.Conn, error) {
	pool := e.poolPtr.Load()
	if pool == nil {
		if e.deferredDNS.Load() {
			return nil, fmt.Errorf("endpoint %s: waiting for DNS resolution of %s", e.ep.Name, e.rawServerAddr)
		}
		return nil, tunnel.ErrPoolClosed
	}
	return pool.OpenStream(ctx)
}

func (e *resolvedClientEndpoint) openDatagram(ctx context.Context) (tunnelproto.DatagramSession, error) {
	pool := e.poolPtr.Load()
	if pool == nil {
		if e.deferredDNS.Load() {
			return nil, fmt.Errorf("endpoint %s: waiting for DNS resolution of %s", e.ep.Name, e.rawServerAddr)
		}
		return nil, tunnel.ErrPoolClosed
	}
	return pool.OpenDatagram(ctx)
}

type clientRuntime struct {
	cfg               *config.Config
	cfgPath           string
	counters          *stats.Counters
	logger            *log.Logger
	autoFW            bool
	fwBackend         string
	rootCtx           context.Context
	errCh             chan error
	stateMu           sync.RWMutex
	rebindMu          sync.Mutex
	resolved          []*resolvedClientEndpoint
	resolvedAddrs     []string
	hasDomainEndpoint bool
	fwState           *clientFirewallState
	clashSrv          *clash.ProviderServer
	clashCancel       context.CancelFunc
	clashListen       string
	dnsCancel         context.CancelFunc
	dnsWG             sync.WaitGroup
	muxMu             sync.Mutex
	activeMuxes       map[*managedClientMux]struct{}
	shuttingDown      atomic.Bool
	lastMuxRebuildNs  atomic.Int64

	// Autonomous v3.0.0 runtime components.
	balancer       *routing.Balancer
	router         *routing.Router
	dnsEng         *dns.Engine
	dispatcher     *routing.Dispatcher
	mixedSrv       *mixed.Server
	mixedCancel    context.CancelFunc
	mixedWG        sync.WaitGroup
	dnsSrvCancel   context.CancelFunc
	dnsSrvWG       sync.WaitGroup
	tunStack       *tun.Stack
	tproxySrv      *tproxy.Server
	sysProxyMgr    *sysproxy.Manager
	tunActive      atomic.Bool
	tproxyActive   atomic.Bool
	sysProxyActive atomic.Bool
	bypassIface    string
	bypassGateway  netip.Addr

	// Injectable hooks for deterministic unit/integration testing.
	probeFakeTCPFn   func() error
	rawPrivOnce      sync.Once
	rawPrivErr       error
	rawPrivLogged    atomic.Bool
	discoverNetEnvFn    func(targetIP netip.Addr, ifaceOverride, localIPOverride, gatewayMACOverride string) (*rawlink.NetEnv, error)
	openLiveFn          func(ifaceName string, spec rawlink.FilterSpec) (rawlink.RawLink, error)
	watchNetFn          func(ctx context.Context, opts rawlink.NetWatcherOptions) (<-chan rawlink.NetChangeEvent, error)
	probeLocalIPFn      func(serverIP netip.Addr, iface string) (netip.Addr, bool)
	resolveServerAddrFn func(ctx context.Context, rawAddr, localIP string, prefer netip.Addr) (netip.Addr, uint16, error)
	netWatchOpts        rawlink.NetWatcherOptions
}

func newClientRuntime(cfg *config.Config, cfgPath string, autoFW bool, fwBackend string, counters *stats.Counters, logger *log.Logger) *clientRuntime {
	return &clientRuntime{
		cfg:              cfg,
		cfgPath:          cfgPath,
		counters:         counters,
		logger:           logger,
		autoFW:           autoFW,
		fwBackend:        fwBackend,
		activeMuxes:      make(map[*managedClientMux]struct{}),
		discoverNetEnvFn: rawlink.DiscoverNetEnv,
		openLiveFn:       rawlink.OpenLive,
		watchNetFn:       rawlink.WatchNetChanges,
	}
}

func (r *clientRuntime) probeFakeTCP() error {
	if r.probeFakeTCPFn != nil {
		return r.probeFakeTCPFn()
	}
	r.rawPrivOnce.Do(func() {
		if os.Getenv("KOT_SKIP_RAW_PROBE") == "1" {
			reason := strings.TrimSpace(os.Getenv("KOT_SKIP_RAW_PROBE_REASON"))
			if reason == "" {
				reason = "cached unprivileged device result"
			}
			r.rawPrivErr = errors.New(reason)
			return
		}
		r.rawPrivErr = rawlink.ProbeRawPrivilege()
	})
	return r.rawPrivErr
}

func (r *clientRuntime) effectiveUDPObfs(ep *config.Config) string {
	obfs := strings.TrimSpace(ep.UDP.Obfuscate)
	if strings.EqualFold(obfs, "auto") {
		return ep.PSK
	}
	return obfs
}

func (r *clientRuntime) buildXHTTPClientConfig(item *resolvedClientEndpoint, serverIP netip.Addr) xhttp.ClientConfig {
	ep := item.ep
	host := strings.TrimSpace(ep.XHTTP.Host)
	if host == "" {
		host = ep.TLS.SNI
	}
	cfDomain := ""
	cfAuthToken := ""
	cfAuthHeader := ""
	cfHostFormat := ""
	var cfOriginPort uint16
	var cfPreferredIPs []string
	var cfAutoSelectIP *bool
	var cfDomains []xhttp.CFDomainEntry
	timeout := ep.PendingTimeout
	if ep.XHTTP.CFDynamic.IsEnabled() {
		cfDomain = ep.XHTTP.CFDynamic.Domain
		cfAuthToken = ep.XHTTP.CFDynamic.AuthToken
		cfAuthHeader = ep.XHTTP.CFDynamic.AuthHeader
		cfHostFormat = ep.XHTTP.CFDynamic.HostFormat
		cfOriginPort = ep.XHTTP.CFDynamic.OriginPort
		cfPreferredIPs = append([]string(nil), ep.XHTTP.CFDynamic.PreferredIPs...)
		cfAutoSelectIP = ep.XHTTP.CFDynamic.AutoSelectIP
		for _, d := range ep.XHTTP.CFDynamic.ResolvedDomains() {
			cfDomains = append(cfDomains, xhttp.CFDomainEntry{
				Domain:       d.Domain,
				AuthToken:    d.AuthToken,
				AuthHeader:   d.AuthHeader,
				HostFormat:   d.HostFormat,
				OriginPort:   d.OriginPort,
				PreferredIPs: append([]string(nil), d.PreferredIPs...),
				AutoSelectIP: d.AutoSelectIP,
			})
		}
		if timeout < 10*time.Second {
			timeout = 10 * time.Second
		}
	}
	return xhttp.ClientConfig{
		ServerIP:       serverIP,
		ServerPort:     item.serverPort,
		Host:           host,
		Path:           ep.XHTTP.Path,
		ProxyURL:       ep.XHTTP.Proxy,
		CFDomain:       cfDomain,
		CFAuthToken:    cfAuthToken,
		CFAuthHeader:   cfAuthHeader,
		CFHostFormat:   cfHostFormat,
		CFOriginPort:   cfOriginPort,
		CFPreferredIPs: cfPreferredIPs,
		CFAutoSelectIP: cfAutoSelectIP,
		CFDomains:      cfDomains,
		PSK:            []byte(ep.PSK),
		Cipher:         ep.Cipher,
		UseTLS:         !ep.XHTTP.PlainHTTP,
		SkipVerify:     ep.XHTTP.SkipVerifyEnabled(),
		Timeout:        timeout,
		Control:        netbind.BypassDialControl(ep.Interface),
	}
}

func (r *clientRuntime) buildXHTTPCandidate(item *resolvedClientEndpoint, serverIP netip.Addr) transport.Candidate {
	epName := item.ep.Name
	var lastErrLog atomic.Int64
	return transport.Candidate{
		Name: "xhttp",
		Dial: func(dctx context.Context, _ uint16) (*transport.DialResult, error) {
			sess, err := xhttp.DialClient(dctx, r.buildXHTTPClientConfig(item, serverIP))
			if err != nil {
				nowNs := time.Now().UnixNano()
				prev := lastErrLog.Load()
				if nowNs-prev >= int64(5*time.Second) && lastErrLog.CompareAndSwap(prev, nowNs) {
					msg := err.Error()
					if strings.Contains(msg, "status 521") || strings.Contains(msg, "status 525") || strings.Contains(msg, "status 526") {
						r.logger.Printf("[%s][xhttp] dial failed: %s (hint: check Worker origin_protocol/origin_port, default https:8443)", epName, msg)
					} else {
						r.logger.Printf("[%s][xhttp] dial failed: %s", epName, msg)
					}
				}
				return nil, err
			}
			return &transport.DialResult{Stream: sess, Caps: sess.Capabilities(), Port: item.serverPort}, nil
		},
	}
}

func (r *clientRuntime) buildUnprivilegedDialer(item *resolvedClientEndpoint, serverIP netip.Addr) transport.Dialer {
	ep := item.ep
	epName := ep.Name
	mode := ep.ResolvedTransport()
	obfs := r.effectiveUDPObfs(ep)
	var lastUDPErrLog atomic.Int64
	udpCand := transport.Candidate{
		Name:      "udp-h3masq",
		MultiPort: true,
		Dial: func(dctx context.Context, port uint16) (*transport.DialResult, error) {
			if port == 0 {
				port = item.serverPort
			}
			conn, err := udpmasq.DialClient(dctx, udpmasq.ClientConfig{
				ServerIP:         serverIP,
				ServerPort:       port,
				PSK:              []byte(ep.PSK),
				Cipher:           ep.Cipher,
				SNI:              ep.TLS.SNI,
				Fingerprint:      ep.TLS.Fingerprint,
				Obfs:             obfs,
				HandshakeTimeout: ep.PendingTimeout,
				Keepalive:        ep.KeepaliveInterval,
				Control:          netbind.BypassDialControl(ep.Interface),
			})
			if err != nil {
				nowNs := time.Now().UnixNano()
				prev := lastUDPErrLog.Load()
				if nowNs-prev >= int64(5*time.Second) && lastUDPErrLog.CompareAndSwap(prev, nowNs) {
					r.logger.Printf("[%s][udp] dial failed (%s:%d): %v", epName, serverIP, port, err)
				}
				return nil, err
			}
			return &transport.DialResult{Packet: conn, Caps: conn.Capabilities(), Port: port}, nil
		},
	}
	xhttpCand := r.buildXHTTPCandidate(item, serverIP)
	var he *transport.HappyEyeballsDialer
	switch mode {
	case "udp":
		he = transport.NewHappyEyeballsDialer("udp-h3masq", []transport.Candidate{udpCand}, 0)
	case "xhttp":
		he = transport.NewHappyEyeballsDialer("xhttp", []transport.Candidate{xhttpCand}, 0)
	default:
		he = transport.NewHappyEyeballsDialer("auto", []transport.Candidate{udpCand, xhttpCand}, 650*time.Millisecond)
	}
	he.SetOnSelect(func(winner string) {
		r.logger.Printf("[%s][transport] active=%s (Tier-%d)", epName, winner, transport.TierForName(winner))
	})
	return he
}

func (r *clientRuntime) buildClientDialer(item *resolvedClientEndpoint, mm *managedClientMux, env *rawlink.NetEnv, serverIP netip.Addr) transport.Dialer {
	ep := item.ep
	if ep.ResolvedTransport() != "auto" || !item.useFakeTCP || mm == nil || env == nil {
		return r.buildUnprivilegedDialer(item, serverIP)
	}
	dialPort := makeDialPortFn(item, mm, *env, serverIP)
	fakeCand := transport.Candidate{
		Name:      "faketcp",
		MultiPort: true,
		Dial: func(dctx context.Context, port uint16) (*transport.DialResult, error) {
			if port == 0 {
				port = item.serverPort
			}
			fc, err := dialPort(dctx, port)
			if err != nil {
				return nil, err
			}
			return &transport.DialResult{Packet: fc, Caps: fc.Capabilities(), Port: port}, nil
		},
	}
	obfs := r.effectiveUDPObfs(ep)
	udpCand := transport.Candidate{
		Name:      "udp-h3masq",
		MultiPort: true,
		Dial: func(dctx context.Context, port uint16) (*transport.DialResult, error) {
			if port == 0 {
				port = item.serverPort
			}
			conn, err := udpmasq.DialClient(dctx, udpmasq.ClientConfig{
				ServerIP:         serverIP,
				ServerPort:       port,
				PSK:              []byte(ep.PSK),
				Cipher:           ep.Cipher,
				SNI:              ep.TLS.SNI,
				Fingerprint:      ep.TLS.Fingerprint,
				Obfs:             obfs,
				HandshakeTimeout: ep.PendingTimeout,
				Keepalive:        ep.KeepaliveInterval,
				Control:          netbind.BypassDialControl(ep.Interface),
			})
			if err != nil {
				return nil, err
			}
			return &transport.DialResult{Packet: conn, Caps: conn.Capabilities(), Port: port}, nil
		},
	}
	xhttpCand := r.buildXHTTPCandidate(item, serverIP)
	he := transport.NewHappyEyeballsDialer("auto", []transport.Candidate{fakeCand, udpCand, xhttpCand}, 650*time.Millisecond)
	epName := ep.Name
	he.SetOnSelect(func(winner string) {
		r.logger.Printf("[%s][transport] active=%s (Tier-%d)", epName, winner, transport.TierForName(winner))
	})
	return he
}

func (r *clientRuntime) discoverNetEnv(targetIP netip.Addr, ifaceOverride, localIPOverride, gatewayMACOverride string) (*rawlink.NetEnv, error) {
	if r.discoverNetEnvFn != nil {
		return r.discoverNetEnvFn(targetIP, ifaceOverride, localIPOverride, gatewayMACOverride)
	}
	return rawlink.DiscoverNetEnv(targetIP, ifaceOverride, localIPOverride, gatewayMACOverride)
}

func (r *clientRuntime) openLive(ifaceName string, spec rawlink.FilterSpec) (rawlink.RawLink, error) {
	if r.openLiveFn != nil {
		return r.openLiveFn(ifaceName, spec)
	}
	return rawlink.OpenLive(ifaceName, spec)
}

func (r *clientRuntime) watchNet(ctx context.Context, opts rawlink.NetWatcherOptions) (<-chan rawlink.NetChangeEvent, error) {
	if r.watchNetFn != nil {
		return r.watchNetFn(ctx, opts)
	}
	return rawlink.WatchNetChanges(ctx, opts)
}

type statusSnapshot struct {
	TxPackets     uint64                  `json:"tx_packets"`
	RxPackets     uint64                  `json:"rx_packets"`
	TxBytes       uint64                  `json:"tx_bytes"`
	RxBytes       uint64                  `json:"rx_bytes"`
	AuthDrops     uint64                  `json:"auth_drops"`
	RxQueueDrops  uint64                  `json:"rx_queue_drops"`
	ActiveStreams int64                   `json:"active_streams"`
	Reconnects    uint64                  `json:"reconnects"`
	Endpoints     []tunnel.EndpointStatus `json:"endpoints"`
	Routing       *routingStatusSnapshot  `json:"routing,omitempty"`
}

func (r *clientRuntime) buildStatusSnapshot() any {
	r.stateMu.RLock()
	pools := make([]*tunnel.ClientPool, 0, len(r.resolved))
	for _, item := range r.resolved {
		if item != nil {
			if p := item.currentPool(); p != nil {
				pools = append(pools, p)
			}
		}
	}
	r.stateMu.RUnlock()
	eps := make([]tunnel.EndpointStatus, 0, len(pools))
	for _, p := range pools {
		eps = append(eps, p.Status())
	}
	return statusSnapshot{
		TxPackets:     r.counters.TxPackets.Load(),
		RxPackets:     r.counters.RxPackets.Load(),
		TxBytes:       r.counters.TxBytes.Load(),
		RxBytes:       r.counters.RxBytes.Load(),
		AuthDrops:     r.counters.AuthDrops.Load(),
		RxQueueDrops:  r.counters.RxQueueDrops.Load(),
		ActiveStreams: r.counters.ActiveStreams.Load(),
		Reconnects:    r.counters.Reconnects.Load(),
		Endpoints:     eps,
		Routing:       r.buildRoutingStatusSnapshot(),
	}
}

func (r *clientRuntime) resolveServerAddr(ctx context.Context, rawAddr, localIP string, prefer netip.Addr) (netip.Addr, uint16, error) {
	if r.resolveServerAddrFn != nil {
		return r.resolveServerAddrFn(ctx, rawAddr, localIP, prefer)
	}
	if prefer.IsValid() {
		return config.ResolveServerAddrPrefer(ctx, rawAddr, localIP, prefer)
	}
	return config.ResolveServerAddr(ctx, rawAddr, localIP)
}

func (r *clientRuntime) resolveEndpoints(ctx context.Context) ([]firewall.Target, error) {
	endpoints := r.cfg.ResolvedEndpoints()
	resolved := make([]*resolvedClientEndpoint, len(endpoints))
	resolvedAddrs := make([]string, len(endpoints))
	errs := make([]error, len(endpoints))
	isDomains := make([]bool, len(endpoints))

	// Resolve all endpoints in parallel with independent per-endpoint timeouts so
	// one slow or hanging DNS record never stalls or times out sibling endpoints.
	var wg sync.WaitGroup
	for i, ep := range endpoints {
		wg.Add(1)
		go func(idx int, epCfg *config.Config) {
			defer wg.Done()
			perCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			item, resolvedAddr, isDomain, err := r.resolveOneEndpointWithFn(perCtx, epCfg)
			resolved[idx] = item
			resolvedAddrs[idx] = resolvedAddr
			isDomains[idx] = isDomain
			errs[idx] = err
		}(i, ep)
	}
	wg.Wait()

	hasDomain := false
	resolvedOK := 0
	var firstErr error
	var fwTargets []firewall.Target
	for i, ep := range endpoints {
		if isDomains[i] {
			hasDomain = true
		}
		if errs[i] == nil {
			resolvedOK++
			if r.endpointUsesFakeTCP(resolved[i]) {
				fwTargets = append(fwTargets, targetsFromRanges(resolved[i].serverIP.String(), resolved[i].serverPortRanges)...)
			}
			continue
		}
		if firstErr == nil {
			firstErr = errs[i]
		}
		// Multi-node isolation: if a domain endpoint fails DNS resolution at startup
		// while at least one sibling endpoint exists, keep it in deferred-DNS mode
		// (retried by DNS watcher) instead of crashing the entire client.
		if len(endpoints) > 1 && isDomains[i] {
			item := &resolvedClientEndpoint{
				ep:            ep,
				rawServerAddr: ep.ServerAddr,
				isDomain:      true,
			}
			item.deferredDNS.Store(true)
			resolved[i] = item
			resolvedAddrs[i] = ep.ServerAddr
			hasDomain = true
			r.logger.Printf("WARNING: [%s] startup DNS resolution failed for %s (%v); starting in deferred-DNS mode without blocking other endpoints", ep.Name, ep.ServerAddr, errs[i])
			continue
		}
		return nil, errs[i]
	}
	if len(endpoints) > 0 && resolvedOK == 0 {
		return nil, firstErr
	}

	r.stateMu.Lock()
	r.resolved = resolved
	r.resolvedAddrs = resolvedAddrs
	r.hasDomainEndpoint = hasDomain
	r.stateMu.Unlock()
	return fwTargets, nil
}

func (r *clientRuntime) endpointUsesFakeTCP(item *resolvedClientEndpoint) bool {
	if item == nil || item.ep == nil {
		return false
	}
	if item.privChecked {
		return item.useFakeTCP
	}
	item.privChecked = true
	mode := item.ep.ResolvedTransport()
	if mode == "udp" || mode == "xhttp" {
		item.useFakeTCP = false
		return false
	}
	if mode == "faketcp" {
		item.useFakeTCP = true
		return true
	}
	// mode == "auto": probe raw socket privilege cleanly without failing.
	if err := r.probeFakeTCP(); err != nil {
		if r.rawPrivLogged.CompareAndSwap(false, true) {
			r.logger.Printf("[%s] Fake-TCP unavailable (%v); using zero-privilege auto transports (Tier-2 udp-h3masq -> Tier-3 xhttp)", item.ep.Name, err)
		}
		item.useFakeTCP = false
		return false
	}
	item.useFakeTCP = true
	return true
}

func toRawPortRanges(ranges []config.PortRange) []rawlink.PortRange {
	if len(ranges) == 0 {
		return nil
	}
	out := make([]rawlink.PortRange, len(ranges))
	for i, r := range ranges {
		out[i] = rawlink.PortRange{Start: r.Start, End: r.End}
	}
	return out
}

func (r *clientRuntime) resolveOneEndpointWithFn(resolveCtx context.Context, ep *config.Config) (*resolvedClientEndpoint, string, bool, error) {
	return resolveOneEndpointImpl(resolveCtx, ep, r.logger, func(c context.Context, rawAddr, localIP string) (netip.Addr, uint16, error) {
		return r.resolveServerAddr(c, rawAddr, localIP, netip.Addr{})
	})
}

func resolveOneEndpoint(resolveCtx context.Context, ep *config.Config, logger *log.Logger) (*resolvedClientEndpoint, string, bool, error) {
	return resolveOneEndpointImpl(resolveCtx, ep, logger, config.ResolveServerAddr)
}

func resolveOneEndpointImpl(
	resolveCtx context.Context,
	ep *config.Config,
	logger *log.Logger,
	resolveFn func(context.Context, string, string) (netip.Addr, uint16, error),
) (*resolvedClientEndpoint, string, bool, error) {
	rawAddr := ep.ServerAddr
	_, _, litIP, parseErr := config.ParseServerAddr(rawAddr)
	if parseErr != nil {
		return nil, "", false, fmt.Errorf("endpoint %q invalid server_addr: %w", ep.Name, parseErr)
	}
	isDomain := !litIP.IsValid()
	ip, port, err := resolveFn(resolveCtx, rawAddr, ep.LocalIP)
	if err != nil {
		return nil, "", isDomain, fmt.Errorf("endpoint %q invalid server_addr: %w", ep.Name, err)
	}
	if err := ep.ValidateResolvedMTU(ip); err != nil {
		return nil, "", false, fmt.Errorf("[%s] %w", ep.Name, err)
	}
	portRanges, err := ep.ResolvedServerPortRanges(port)
	if err != nil {
		return nil, "", false, fmt.Errorf("[%s] invalid server_ports: %w", ep.Name, err)
	}
	var serverPorts []uint16
	if config.TotalPortsInRanges(portRanges) <= config.MaxListenPorts {
		if expanded, e := ep.ResolvedServerPorts(port); e == nil {
			serverPorts = expanded
		}
	}
	if len(serverPorts) == 0 {
		serverPorts = config.SamplePortsFromRanges(portRanges, port, 64)
	}
	resolvedAddr := netip.AddrPortFrom(ip, port).String()
	if strings.TrimSpace(rawAddr) != resolvedAddr {
		logger.Printf("[%s] resolved server %s -> %s", ep.Name, rawAddr, resolvedAddr)
	}
	// Keep ep.ServerAddr normalized to the resolved IP:port so AutoStripeMetrics
	// (keyed by resolved IP) and FEC memory keys match consistently.
	ep.ServerAddr = resolvedAddr
	item := &resolvedClientEndpoint{
		ep:               ep,
		rawServerAddr:    rawAddr,
		isDomain:         isDomain,
		serverIP:         ip,
		serverPort:       port,
		serverPorts:      serverPorts,
		serverPortRanges: portRanges,
	}
	return item, resolvedAddr, isDomain, nil
}

func (r *clientRuntime) openSharedMuxGroups(items []*resolvedClientEndpoint) ([]*managedClientMux, error) {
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

	const (
		maxPeersPerMuxV4 = 40
		maxPeersPerMuxV6 = 20
	)
	muxGroups := make(map[muxGroupKey]*sharedMuxGroup)

	for _, item := range items {
		if item == nil || item.deferredDNS.Load() || !item.serverIP.IsValid() {
			continue
		}
		ep := item.ep
		if !r.endpointUsesFakeTCP(item) {
			continue
		}
		env := item.env
		if env == nil {
			var err error
			env, err = r.discoverNetEnv(item.serverIP, ep.Interface, ep.LocalIP, ep.GatewayMAC)
			if err != nil {
				if ep.ResolvedTransport() == "auto" {
					r.logger.Printf("[%s] Fake-TCP net discovery unavailable (%v); falling back to zero-privilege transports", ep.Name, err)
					item.useFakeTCP = false
					continue
				}
				return nil, fmt.Errorf("[%s] network environment discovery failed: %w", ep.Name, err)
			}
			item.env = env
		}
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
			if len(cand.peers)+len(item.serverPortRanges) <= maxPeersPerMux {
				grp = cand
				break
			}
			bucket++
		}
		for _, pr := range item.serverPortRanges {
			rp := rawlink.RemotePeer{RemoteIP: item.serverIP, Port: pr.Start}
			if pr.End > pr.Start {
				rp.PortEnd = pr.End
			}
			grp.peers = append(grp.peers, rp)
		}
		grp.items = append(grp.items, item)
	}

	var created []*managedClientMux
	for key, grp := range muxGroups {
		spec := rawlink.FilterSpec{
			IsServer: false,
			LocalIP:  grp.env.LocalIP,
			RemoteIP: grp.peers[0].RemoteIP,
			Port:     grp.peers[0].Port,
			Peers:    grp.peers,
		}
		link, err := r.openLive(key.iface, spec)
		if err != nil {
			allAuto := true
			for _, gi := range grp.items {
				if gi.ep.ResolvedTransport() != "auto" {
					allAuto = false
					break
				}
			}
			if allAuto {
				r.logger.Printf("rawlink(%s) unavailable (%v); falling back to zero-privilege transports", key.iface, err)
				for _, gi := range grp.items {
					gi.useFakeTCP = false
				}
				continue
			}
			for _, mm := range created {
				_ = mm.mux.Close()
			}
			return nil, fmt.Errorf("open rawlink(%s) failed: %w", key.iface, err)
		}
		mm := &managedClientMux{
			mux:  faketcp.NewClientMux(link, grp.verifyChecksum),
			refs: len(grp.items),
		}
		r.attachMuxRecovery(mm)
		created = append(created, mm)
		epNames := make([]string, len(grp.items))
		r.stateMu.Lock()
		for i, item := range grp.items {
			item.mux = mm
			epNames[i] = item.ep.Name
		}
		r.stateMu.Unlock()
		r.logger.Printf("shared rawlink iface=%s local=%s endpoints=%d (%v) bpf=%q",
			key.iface, grp.env.LocalIP, len(grp.items), epNames, spec.BPFString())
	}

	r.muxMu.Lock()
	for _, mm := range created {
		r.activeMuxes[mm] = struct{}{}
	}
	r.muxMu.Unlock()
	return created, nil
}

func (r *clientRuntime) initSharedMuxes() error {
	_, err := r.openSharedMuxGroups(r.resolved)
	return err
}

func makeDialPortFn(item *resolvedClientEndpoint, mm *managedClientMux, env rawlink.NetEnv, serverIP netip.Addr) tunnel.DialFakeTCPPortFunc {
	ep := item.ep
	hooks := item.hooks
	tlsOpts := item.tlsOpts
	return func(dctx context.Context, serverPort uint16) (*faketcp.ClientConn, error) {
		conn, err := faketcp.DialClientOnMux(dctx, mm.mux, faketcp.ClientConfig{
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
		if mm != nil {
			if mm.onEndpointDialResult != nil {
				mm.onEndpointDialResult(ep.Name, err)
			} else if mm.onDialResult != nil {
				mm.onDialResult(err)
			}
		}
		return conn, err
	}
}

func makeDialFn(item *resolvedClientEndpoint, mm *managedClientMux, env rawlink.NetEnv, serverIP netip.Addr, serverPort uint16) tunnel.DialFakeTCPFunc {
	dialPort := makeDialPortFn(item, mm, env, serverIP)
	return func(dctx context.Context) (*faketcp.ClientConn, error) {
		return dialPort(dctx, serverPort)
	}
}

func (r *clientRuntime) initPool(item *resolvedClientEndpoint) error {
	if item == nil || item.deferredDNS.Load() || !item.serverIP.IsValid() {
		return nil
	}
	ep := item.ep
	serverIP := item.serverIP
	serverPort := item.serverPort
	epName := ep.Name

	if !item.useFakeTCP || item.mux == nil || item.env == nil {
		if localIP, ok := r.probeLocalIP(serverIP, ep.Interface); ok {
			item.unprivLocalIP = localIP
		}
		dialer := r.buildUnprivilegedDialer(item, serverIP)
		pool, err := tunnel.NewClientPoolWithTransport(dialer, ep, r.counters.IncReconnect)
		if err != nil {
			return fmt.Errorf("[%s] init zero-privilege tunnel pool failed: %w", ep.Name, err)
		}
		if config.TotalPortsInRanges(item.serverPortRanges) > 1 {
			pool.SetPortRanges(item.serverPortRanges, serverPort)
			r.logger.Printf("[%s] port ranges enabled (zero-priv): %v", ep.Name, item.serverPortRanges)
		}
		item.pool = pool
		item.poolPtr.Store(pool)
		pool.SetFECLogger(func(format string, args ...any) {
			r.logger.Printf("[%s] "+format, append([]any{epName}, args...)...)
		})
		if ep.XHTTP.CFDynamic.IsEnabled() {
			r.logger.Printf("[%s] xhttp Cloudflare dynamic wildcard enabled: domains=%d (auth=hmac-sha256, auto-failover=429)", ep.Name, len(ep.XHTTP.CFDynamic.ResolvedDomains()))
		}
		if ep.ResolvedTransport() == "auto" {
			r.logger.Printf("[%s] auto 3-tier transport ready (unprivileged): Tier-2 udp-h3masq -> Tier-3 xhttp (Tier-1 faketcp skipped)", ep.Name)
		} else {
			r.logger.Printf("[%s] zero-privilege client ready: server=%s mode=%s (Tier-%d)", ep.Name, netip.AddrPortFrom(serverIP, serverPort), ep.ResolvedTransport(), transport.TierForName(ep.ResolvedTransport()))
		}
		return nil
	}

	env := item.env
	r.logger.Printf("[%s] client iface=%s local=%s (%s) gw_mac=%s server=%s",
		ep.Name, env.InterfaceName, env.LocalIP, net.HardwareAddr(env.LocalMAC[:]),
		net.HardwareAddr(env.GatewayMAC[:]), netip.AddrPortFrom(serverIP, serverPort))

	var lastCipherMu sync.Mutex
	var lastCipher string
	item.hooks = faketcp.Hooks{
		OnTx:          r.counters.AddTx,
		OnRx:          r.counters.AddRx,
		OnAuthDrop:    r.counters.IncAuthDrop,
		OnRxQueueDrop: r.counters.IncRxQueueDrop,
		OnClose: func(err error) {
			if err != nil && err != faketcp.ErrConnClosed {
				r.logger.Printf("[%s][faketcp] client conn closed: %v", ep.Name, err)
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
				r.logger.Printf("[%s][faketcp] negotiated cipher=%s (local=auto)", ep.Name, negotiated)
			} else if local != negotiated {
				r.logger.Printf("[%s][faketcp] WARNING: local cipher=%s overridden by server negotiated cipher=%s", ep.Name, local, negotiated)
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

	var pool *tunnel.ClientPool
	var err error
	if ep.XHTTP.CFDynamic.IsEnabled() {
		r.logger.Printf("[%s] xhttp Cloudflare dynamic wildcard enabled: domains=%d (auth=hmac-sha256, auto-failover=429)", ep.Name, len(ep.XHTTP.CFDynamic.ResolvedDomains()))
	}
	if ep.ResolvedTransport() == "auto" {
		dialer := r.buildClientDialer(item, item.mux, env, serverIP)
		pool, err = tunnel.NewClientPoolWithTransport(dialer, ep, r.counters.IncReconnect)
		if err != nil {
			return fmt.Errorf("[%s] init auto transport tunnel pool failed: %w", ep.Name, err)
		}
		if config.TotalPortsInRanges(item.serverPortRanges) > 1 {
			pool.SetPortRanges(item.serverPortRanges, serverPort)
			r.logger.Printf("[%s] multi-port hunting enabled (auto 3-tier): ranges=%v", ep.Name, item.serverPortRanges)
		}
		r.logger.Printf("[%s] auto 3-tier transport ready (privileged): Tier-1 faketcp -> Tier-2 udp-h3masq -> Tier-3 xhttp", ep.Name)
	} else {
		pool, err = tunnel.NewClientPool(makeDialFn(item, item.mux, *env, serverIP, serverPort), ep, r.counters.IncReconnect)
		if err != nil {
			return fmt.Errorf("[%s] init tunnel client pool failed: %w", ep.Name, err)
		}
		if config.TotalPortsInRanges(item.serverPortRanges) > 1 {
			pool.SetMultiPortDialer(item.serverPorts, makeDialPortFn(item, item.mux, *env, serverIP))
			pool.SetPortRanges(item.serverPortRanges, serverPort)
			r.logger.Printf("[%s] multi-port hunting enabled: ranges=%v", ep.Name, item.serverPortRanges)
		}
	}
	item.pool = pool
	item.poolPtr.Store(pool)
	pool.SetFECLogger(func(format string, args ...any) {
		r.logger.Printf("[%s] "+format, append([]any{epName}, args...)...)
	})
	return nil
}

func (r *clientRuntime) ensureDNSWatcher(parentCtx context.Context) {
	r.stateMu.RLock()
	need := r.hasDomainEndpoint
	interval := r.cfg.DNSRefreshInterval
	r.stateMu.RUnlock()

	if need && r.dnsCancel == nil {
		dctx, cancel := context.WithCancel(parentCtx)
		r.dnsCancel = cancel
		r.logger.Printf("starting periodic DNS watcher (interval=%s)", interval)
		r.dnsWG.Add(1)
		go r.runDNSWatcherWorker(dctx, &r.dnsWG)
	} else if !need && r.dnsCancel != nil {
		r.dnsCancel()
		r.dnsCancel = nil
	}
}

func (r *clientRuntime) stopDNSWatcher() {
	if r.dnsCancel != nil {
		r.dnsCancel()
		r.dnsCancel = nil
	}
	r.dnsWG.Wait()
}

func (r *clientRuntime) closeResources() {
	r.shuttingDown.Store(true)
	r.stateMu.RLock()
	items := append([]*resolvedClientEndpoint(nil), r.resolved...)
	r.stateMu.RUnlock()

	for _, item := range items {
		if item == nil {
			continue
		}
		if item.inbounds != nil {
			item.inbounds.stop()
		}
		if p := item.currentPool(); p != nil {
			_ = p.Close()
		}
	}
	r.muxMu.Lock()
	for mm := range r.activeMuxes {
		_ = mm.mux.Close()
		delete(r.activeMuxes, mm)
	}
	r.muxMu.Unlock()
}

func (r *clientRuntime) waitAllInbounds() {
	r.stateMu.RLock()
	items := append([]*resolvedClientEndpoint(nil), r.resolved...)
	r.stateMu.RUnlock()
	for _, item := range items {
		if item != nil && item.inbounds != nil {
			item.inbounds.wg.Wait()
		}
	}
}

func runClient(ctx context.Context, cfg *config.Config, cfgPath string, autoFW bool, fwBackend string, counters *stats.Counters, logger *log.Logger) int {
	rt := newClientRuntime(cfg, cfgPath, autoFW, fwBackend, counters, logger)
	rt.rootCtx = ctx

	if _, err := rt.resolveEndpoints(ctx); err != nil {
		logger.Println(err)
		return 1
	}

	rt.configureGlobalBypass()
	defer rt.clearGlobalBypass()
	defer rt.closeResources()

	if err := rt.initSharedMuxes(); err != nil {
		logger.Println(err)
		return 1
	}

	rt.stateMu.RLock()
	fwTargets := rt.buildAllFirewallTargetsLocked()
	rt.stateMu.RUnlock()
	needFW := len(fwTargets) > 0 && rawlink.NeedsHostFirewall()
	if needFW {
		rt.fwState = newClientFirewallState(fwTargets, autoFW, fwBackend, logger)
		if autoFW && rt.fwState.mgr == nil {
			// CAP_NET_RAW / Npcap succeeded, but host RST-suppression firewall rules could
			// not be installed (e.g. missing CAP_NET_ADMIN or disabled firewall without WinDivert).
			// Cleanly demote auto endpoints to zero-privilege Tier-2/Tier-3 instead of failing RSTs.
			for _, item := range rt.resolved {
				if item != nil && item.useFakeTCP && item.ep.ResolvedTransport() == "auto" {
					item.useFakeTCP = false
					if item.mux != nil {
						rt.releaseManagedMux(item.mux)
						item.mux = nil
					}
					logger.Printf("[%s] Tier-1 faketcp skipped (host RST-suppression firewall unavailable); falling back to Tier-2 udp-h3masq -> Tier-3 xhttp", item.ep.Name)
				}
			}
			needFW = false
		}
	} else {
		if len(fwTargets) > 0 && !rawlink.NeedsHostFirewall() {
			logger.Printf("WinDivert active: skipping host firewall RST-suppression rules")
		}
		rt.fwState = newClientFirewallState(nil, false, fwBackend, logger)
	}
	defer func() {
		// Briefly keep client RST-suppression rules active after pools emit close_notify+FIN
		// so server FIN|ACK replies arriving ~1 RTT later do not trigger a kernel RST leak.
		if autoFW && needFW {
			time.Sleep(250 * time.Millisecond)
		}
		rt.fwState.cleanup()
	}()

	if cfg.ClashProvider.Listen != "" {
		// Pass raw cfg (preserving domain names for DOMAIN,<host>,DIRECT rules)
		// alongside resolved IP-CIDR DIRECT rules.
		cctx, ccancel := context.WithCancel(ctx)
		ps, err := clash.StartProviderHTTP(cctx, cfg.ClashProvider.Listen, cfg, cfg.ClashProvider.PublicHost)
		if err != nil {
			ccancel()
			logger.Printf("start clash_provider HTTP server failed: %v", err)
			return 1
		}
		if err := ps.UpdateConfigWithIPs(cfg, rt.resolvedAddrs); err != nil {
			logger.Printf("WARNING: update clash_provider resolved IPs failed: %v", err)
		}
		ps.SetStatusProvider(rt.buildStatusSnapshot)
		ps.SetDelayProber(rt.probeEndpointByName)
		ps.SetReloadHandler(func() error {
			rt.reloadConfig(ctx)
			return nil
		})
		rt.clashSrv = ps
		rt.clashCancel = ccancel
		rt.clashListen = cfg.ClashProvider.Listen
		logger.Printf("Clash HTTP server ready: profile=http://%s/clash.yaml provider=http://%s/proxies.yaml merge=http://%s/merge.yaml status=http://%s/status.json",
			ps.Addr().String(), ps.Addr().String(), ps.Addr().String(), ps.Addr().String())
	}

	rt.errCh = make(chan error, max(len(rt.resolved)*4, 16))
	for _, item := range rt.resolved {
		if err := rt.initPool(item); err != nil {
			logger.Println(err)
			return 1
		}
		inb, err := startEndpointInboundsManaged(ctx, item.ep, item.openStream, counters, logger, rt.errCh, item.openDatagram)
		if err != nil {
			logger.Println(err)
			return 1
		}
		item.inbounds = inb
	}

	defer rt.closeAutonomousServices()
	if err := rt.startAutonomousServices(ctx); err != nil {
		logger.Println(err)
		return 1
	}

	bgCtx, cancelBG := context.WithCancel(ctx)
	var bgWG sync.WaitGroup
	defer func() {
		cancelBG()
		rt.stopDNSWatcher()
		bgWG.Wait()
	}()
	rt.ensureDNSWatcher(bgCtx)
	bgWG.Add(1)
	go func() {
		defer bgWG.Done()
		rt.runNetRoamWatcher(bgCtx)
	}()
	go watchReloadSignal(bgCtx, func() { rt.reloadConfig(ctx) })

	doneCh := make(chan struct{})
	go func() {
		<-ctx.Done()
		rt.waitAllInbounds()
		close(doneCh)
	}()

	select {
	case err := <-rt.errCh:
		logger.Printf("inbound server failed: %v", err)
		return 1
	case <-doneCh:
		return 0
	}
}

func (r *clientRuntime) runDNSWatcherWorker(ctx context.Context, wg *sync.WaitGroup) {
	defer wg.Done()
	r.runDNSWatcher(ctx)
}
