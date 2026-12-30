package main

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"kcp-over-tcp/internal/clash"
	"kcp-over-tcp/internal/config"
	"kcp-over-tcp/internal/crypto"
	"kcp-over-tcp/internal/faketcp"
	"kcp-over-tcp/internal/firewall"
	"kcp-over-tcp/internal/rawlink"
	"kcp-over-tcp/internal/stats"
	"kcp-over-tcp/internal/tunnel"
)

type managedClientMux struct {
	mux            *faketcp.ClientMux
	refs           int
	consecTimeouts atomic.Int32
	rebuilding     atomic.Bool
	lastRebuildNs  atomic.Int64
	onDialResult   func(err error)
}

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

type clientRuntime struct {
	cfg               *config.Config
	cfgPath           string
	counters          *stats.Counters
	logger            *log.Logger
	rootCtx           context.Context
	stateMu           sync.RWMutex
	rebindMu          sync.Mutex
	resolved          []*resolvedClientEndpoint
	resolvedAddrs     []string
	hasDomainEndpoint bool
	fwState           *clientFirewallState
	clashSrv          *clash.ProviderServer
	muxMu             sync.Mutex
	activeMuxes       map[*managedClientMux]struct{}
	drainingMuxes     []*managedClientMux
	shuttingDown      atomic.Bool
	lastMuxRebuildNs  atomic.Int64
	discoverNetEnvFn  func(targetIP netip.Addr, ifaceOverride, localIPOverride, gatewayMACOverride string) (*rawlink.NetEnv, error)
	openLiveFn        func(ifaceName string, spec rawlink.FilterSpec) (rawlink.RawLink, error)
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
}

func (r *clientRuntime) buildStatusSnapshot() any {
	eps := make([]tunnel.EndpointStatus, 0, len(r.resolved))
	for _, item := range r.resolved {
		if item != nil && item.pool != nil {
			eps = append(eps, item.pool.Status())
		}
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
	}
}

func (r *clientRuntime) reloadConfig(ctx context.Context) {
	if r.cfgPath == "" {
		return
	}
	newCfg, err := config.Load(r.cfgPath)
	if err != nil {
		r.logger.Printf("[reload] load %s failed: %v", r.cfgPath, err)
		return
	}
	if err := newCfg.Validate("client"); err != nil {
		r.logger.Printf("[reload] validate %s failed: %v", r.cfgPath, err)
		return
	}
	r.cfg = newCfg
	if r.clashSrv != nil {
		if err := r.clashSrv.UpdateConfigWithIPs(r.cfg, r.resolvedAddrs); err != nil {
			r.logger.Printf("[reload] update clash_provider failed: %v", err)
		}
	}
	for i, item := range r.resolved {
		if item.isDomain {
			r.refreshEndpointDNS(ctx, i, item)
		}
	}
	r.logger.Printf("[reload] reloaded %s successfully", r.cfgPath)
}

func (r *clientRuntime) resolveEndpoints(ctx context.Context) ([]firewall.Target, error) {
	endpoints := r.cfg.ResolvedEndpoints()
	r.resolved = make([]*resolvedClientEndpoint, len(endpoints))
	r.resolvedAddrs = make([]string, len(endpoints))

	var fwTargets []firewall.Target
	resolveCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	for i, ep := range endpoints {
		rawAddr := ep.ServerAddr
		_, _, litIP, parseErr := config.ParseServerAddr(rawAddr)
		if parseErr != nil {
			return nil, fmt.Errorf("endpoint %q invalid server_addr: %w", ep.Name, parseErr)
		}
		isDomain := !litIP.IsValid()
		if isDomain {
			r.hasDomainEndpoint = true
		}
		ip, port, err := config.ResolveServerAddr(resolveCtx, rawAddr, ep.LocalIP)
		if err != nil {
			return nil, fmt.Errorf("endpoint %q invalid server_addr: %w", ep.Name, err)
		}
		if err := ep.ValidateResolvedMTU(ip); err != nil {
			return nil, fmt.Errorf("[%s] %w", ep.Name, err)
		}
		serverPorts, err := ep.ResolvedServerPorts(port)
		if err != nil {
			return nil, fmt.Errorf("[%s] invalid server_ports: %w", ep.Name, err)
		}
		resolvedAddr := netip.AddrPortFrom(ip, port).String()
		if strings.TrimSpace(rawAddr) != resolvedAddr {
			r.logger.Printf("[%s] resolved server %s -> %s", ep.Name, rawAddr, resolvedAddr)
		}
		// Keep ep.ServerAddr normalized to the resolved IP:port so AutoStripeMetrics
		// (keyed by resolved IP) and FEC memory keys match consistently.
		ep.ServerAddr = resolvedAddr
		r.resolvedAddrs[i] = resolvedAddr
		r.resolved[i] = &resolvedClientEndpoint{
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
	return fwTargets, nil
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

func (r *clientRuntime) initSharedMuxes() error {
	_, err := r.openSharedMuxGroups(r.resolved)
	return err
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
		ep := item.ep
		r.stateMu.RLock()
		env := item.env
		r.stateMu.RUnlock()
		if env == nil {
			var err error
			env, err = r.discoverNetEnv(item.serverIP, ep.Interface, ep.LocalIP, ep.GatewayMAC)
			if err != nil {
				return nil, fmt.Errorf("[%s] network environment discovery failed: %w", ep.Name, err)
			}
			r.stateMu.Lock()
			item.env = env
			r.stateMu.Unlock()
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
		if mm != nil && mm.onDialResult != nil {
			mm.onDialResult(err)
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
	ep := item.ep
	env := item.env
	serverIP := item.serverIP
	serverPort := item.serverPort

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

	pool, err := tunnel.NewClientPool(makeDialFn(item, item.mux, *env, serverIP, serverPort), ep, r.counters.IncReconnect)
	if err != nil {
		return fmt.Errorf("[%s] init tunnel client pool failed: %w", ep.Name, err)
	}
	if len(item.serverPorts) > 1 {
		pool.SetMultiPortDialer(item.serverPorts, makeDialPortFn(item, item.mux, *env, serverIP))
		r.logger.Printf("[%s] multi-port hunting enabled: ports=%v", ep.Name, item.serverPorts)
	}
	item.pool = pool
	epName := ep.Name
	pool.SetFECLogger(func(format string, args ...any) {
		r.logger.Printf("[%s] "+format, append([]any{epName}, args...)...)
	})
	return nil
}

func (r *clientRuntime) closeResources() {
	r.shuttingDown.Store(true)
	for _, item := range r.resolved {
		if item != nil && item.pool != nil {
			_ = item.pool.Close()
		}
	}
	r.muxMu.Lock()
	for mm := range r.activeMuxes {
		_ = mm.mux.Close()
		delete(r.activeMuxes, mm)
	}
	r.muxMu.Unlock()
}

func runClient(ctx context.Context, cfg *config.Config, cfgPath string, autoFW bool, fwBackend string, counters *stats.Counters, logger *log.Logger) int {
	rt := &clientRuntime{
		cfg:         cfg,
		cfgPath:     cfgPath,
		counters:    counters,
		logger:      logger,
		rootCtx:     ctx,
		activeMuxes: make(map[*managedClientMux]struct{}),
	}

	fwTargets, err := rt.resolveEndpoints(ctx)
	if err != nil {
		logger.Println(err)
		return 1
	}

	rt.fwState = newClientFirewallState(fwTargets, autoFW, fwBackend, logger)
	defer func() {
		// Briefly keep client RST-suppression rules active after pools emit close_notify+FIN
		// so server FIN|ACK replies arriving ~1 RTT later do not trigger a kernel RST leak.
		if autoFW {
			time.Sleep(250 * time.Millisecond)
		}
		rt.fwState.cleanup()
	}()

	if cfg.ClashProvider.Listen != "" {
		// Pass raw cfg (preserving domain names for DOMAIN,<host>,DIRECT rules)
		// alongside resolved IP-CIDR DIRECT rules.
		ps, err := clash.StartProviderHTTP(ctx, cfg.ClashProvider.Listen, cfg, cfg.ClashProvider.PublicHost)
		if err != nil {
			logger.Printf("start clash_provider HTTP server failed: %v", err)
			return 1
		}
		if err := ps.UpdateConfigWithIPs(cfg, rt.resolvedAddrs); err != nil {
			logger.Printf("WARNING: update clash_provider resolved IPs failed: %v", err)
		}
		ps.SetStatusProvider(rt.buildStatusSnapshot)
		rt.clashSrv = ps
		logger.Printf("Clash HTTP server ready: profile=http://%s/clash.yaml provider=http://%s/proxies.yaml merge=http://%s/merge.yaml status=http://%s/status.json",
			ps.Addr().String(), ps.Addr().String(), ps.Addr().String(), ps.Addr().String())
	}

	defer rt.closeResources()

	if err := rt.initSharedMuxes(); err != nil {
		logger.Println(err)
		return 1
	}

	var wg sync.WaitGroup
	errCh := make(chan error, len(rt.resolved)*4)

	for _, item := range rt.resolved {
		if err := rt.initPool(item); err != nil {
			logger.Println(err)
			return 1
		}
		if err := startEndpointInbounds(ctx, item.ep, item.pool, counters, logger, &wg, errCh); err != nil {
			logger.Println(err)
			return 1
		}
	}

	dnsCtx, cancelDNS := context.WithCancel(ctx)
	var dnsWG sync.WaitGroup
	defer func() {
		cancelDNS()
		dnsWG.Wait()
	}()
	if rt.hasDomainEndpoint {
		logger.Printf("starting periodic DNS watcher (interval=%s)", cfg.DNSRefreshInterval)
		dnsWG.Add(1)
		go rt.runDNSWatcherWorker(dnsCtx, &dnsWG)
	}
	go watchReloadSignal(dnsCtx, func() { rt.reloadConfig(ctx) })

	doneCh := make(chan struct{})
	go waitGroupAndClose(&wg, doneCh)

	select {
	case err := <-errCh:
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

func waitGroupAndClose(wg *sync.WaitGroup, doneCh chan struct{}) {
	wg.Wait()
	close(doneCh)
}
