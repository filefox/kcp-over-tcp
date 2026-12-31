package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"syscall"
	"time"

	"kot/internal/config"
	"kot/internal/netbind"
	"kot/internal/rawlink"
	"kot/internal/tunnel"
	"kot/internal/tunnelproto"
	"kot/pkg/dns"
	"kot/pkg/inbound/mixed"
	"kot/pkg/inbound/sysproxy"
	"kot/pkg/inbound/tproxy"
	"kot/pkg/inbound/tun"
	"kot/pkg/routing"
)

type routingStatusSnapshot struct {
	Mode           string                  `json:"mode"`
	Balancer       string                  `json:"balancer"`
	Selected       string                  `json:"selected,omitempty"`
	Scores         []routing.EndpointScore `json:"scores,omitempty"`
	DirectCount    uint64                  `json:"direct_count"`
	ProxyCount     uint64                  `json:"proxy_count"`
	BlockCount     uint64                  `json:"block_count"`
	TUNActive      bool                    `json:"tun_active"`
	TProxyActive   bool                    `json:"tproxy_active"`
	SysProxyActive bool                    `json:"sysproxy_active"`
}

func isExpectedRelayErr(err error) bool {
	if err == nil {
		return true
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrClosedPipe) || errors.Is(err, net.ErrClosed) ||
		errors.Is(err, syscall.EPIPE) || errors.Is(err, syscall.ECONNRESET) {
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, "stream reset by peer") || strings.Contains(msg, "io: read/write on closed pipe")
}

func (r *clientRuntime) collectAntiLoopAddrsLocked() (serverIPs []netip.Addr, serverAddrs []string) {
	seenIP := make(map[netip.Addr]struct{}, len(r.resolved))
	seenAddr := make(map[string]struct{}, len(r.resolved)*2)
	addAddr := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" {
			return
		}
		if _, ok := seenAddr[s]; ok {
			return
		}
		seenAddr[s] = struct{}{}
		serverAddrs = append(serverAddrs, s)
	}
	for _, item := range r.resolved {
		if item == nil {
			continue
		}
		if item.serverIP.IsValid() {
			ip := item.serverIP.Unmap()
			if _, ok := seenIP[ip]; !ok {
				seenIP[ip] = struct{}{}
				serverIPs = append(serverIPs, ip)
			}
			addAddr(ip.String())
		}
		if item.rawServerAddr != "" {
			addAddr(item.rawServerAddr)
		}
	}
	return serverIPs, serverAddrs
}

func (r *clientRuntime) configureGlobalBypass() {
	if !r.cfg.TUN.Enabled && !r.cfg.TProxy.Enabled {
		return
	}
	bcfg := netbind.BypassConfig{}
	if r.cfg.TUN.Enabled {
		bcfg.FWMark = r.cfg.TUN.FWMark
		if bcfg.FWMark == 0 {
			bcfg.FWMark = config.DefaultTUNFWMark
		}
		tunName := strings.TrimSpace(r.cfg.TUN.Name)
		if tunName == "" {
			tunName = config.DefaultTUNName()
		}
		rawlink.SetIgnoredTunInterface(tunName)
	} else if r.cfg.TProxy.Enabled {
		bcfg.FWMark = r.cfg.TProxy.BypassMark
		if bcfg.FWMark == 0 {
			bcfg.FWMark = config.DefaultTProxyBypassMark
		}
	}
	// On non-Linux hosts without fwmark policy routing, bind outbound bypass
	// sockets to the discovered physical egress interface.
	if runtime.GOOS != "linux" {
		r.stateMu.RLock()
		var firstIP netip.Addr
		for _, item := range r.resolved {
			if item != nil && item.serverIP.IsValid() {
				firstIP = item.serverIP
				break
			}
		}
		r.stateMu.RUnlock()
		if firstIP.IsValid() {
			if env, err := r.discoverNetEnv(firstIP, r.cfg.Interface, r.cfg.LocalIP, r.cfg.GatewayMAC); err == nil && env != nil {
				osIface := strings.TrimSpace(env.OSInterface)
				if osIface == "" && !strings.HasPrefix(strings.ToUpper(strings.TrimSpace(env.InterfaceName)), `\DEVICE\NPF_`) {
					osIface = env.InterfaceName
				}
				bcfg.Interface = osIface
				r.stateMu.Lock()
				r.bypassIface = osIface
				r.bypassGateway = env.GatewayIP
				r.stateMu.Unlock()
			} else if err != nil {
				r.logger.Printf("[bypass] physical interface discovery failed: %v", err)
			}
		}
	}
	netbind.SetGlobalBypass(bcfg)
	r.logger.Printf("[bypass] global anti-loop bypass active (fwmark=0x%x iface=%q tun_ignore=%q)",
		bcfg.FWMark, bcfg.Interface, r.cfg.TUN.Name)
}

func (r *clientRuntime) clearGlobalBypass() {
	netbind.SetGlobalBypass(netbind.BypassConfig{})
	rawlink.SetIgnoredTunInterface("")
}

func (r *clientRuntime) buildBalancerHandlesLocked() []routing.EndpointHandle {
	handles := make([]routing.EndpointHandle, 0, len(r.resolved))
	for _, item := range r.resolved {
		if item == nil || item.ep == nil {
			continue
		}
		it := item
		name := it.ep.Name
		handles = append(handles, routing.EndpointHandle{
			Name:         name,
			Group:        it.ep.Group,
			OpenStream:   it.openStream,
			OpenDatagram: it.openDatagram,
			Status: func() tunnel.EndpointStatus {
				if p := it.currentPool(); p != nil {
					return p.Status()
				}
				return tunnel.EndpointStatus{Name: name}
			},
		})
	}
	return handles
}

func (r *clientRuntime) buildRoutingStatusSnapshot() *routingStatusSnapshot {
	r.stateMu.RLock()
	bal := r.balancer
	rt := r.router
	mode := r.cfg.Routing.Mode
	if mode == "" {
		mode = config.DefaultRoutingMode
	}
	r.stateMu.RUnlock()
	if bal == nil && rt == nil {
		return nil
	}
	snap := &routingStatusSnapshot{
		Mode:           mode,
		TUNActive:      r.tunActive.Load(),
		TProxyActive:   r.tproxyActive.Load(),
		SysProxyActive: r.sysProxyActive.Load(),
	}
	if bal != nil {
		bs := bal.Snapshot()
		snap.Balancer = bs.Strategy
		snap.Selected = bs.Selected
		snap.Scores = bs.Scores
	}
	if rt != nil {
		snap.DirectCount = rt.DirectCount.Load()
		snap.ProxyCount = rt.ProxyCount.Load()
		snap.BlockCount = rt.BlockCount.Load()
	}
	return snap
}

func (r *clientRuntime) sysProxyTargetAddr() string {
	if addr := strings.TrimSpace(r.cfg.Mixed.Listen); addr != "" {
		return addr
	}
	if addr := strings.TrimSpace(r.cfg.HTTP.Listen); addr != "" {
		return addr
	}
	if addr := strings.TrimSpace(r.cfg.SOCKS5.Listen); addr != "" {
		return addr
	}
	r.stateMu.RLock()
	defer r.stateMu.RUnlock()
	for _, item := range r.resolved {
		if item == nil || item.ep == nil {
			continue
		}
		if addr := strings.TrimSpace(item.ep.HTTP.Listen); addr != "" {
			return addr
		}
		if addr := strings.TrimSpace(item.ep.SOCKS5.Listen); addr != "" {
			return addr
		}
	}
	return ""
}

func (r *clientRuntime) startAutonomousServices(ctx context.Context) error {
	r.stateMu.Lock()
	serverIPs, serverAddrs := r.collectAntiLoopAddrsLocked()
	handles := r.buildBalancerHandlesLocked()
	cfg := r.cfg
	r.stateMu.Unlock()

	bal := routing.NewBalancer(cfg.Routing.Balancer, handles)
	router, err := routing.NewRouter(cfg.Routing, serverAddrs)
	if err != nil {
		return fmt.Errorf("init router failed: %w", err)
	}

	var dnsEng *dns.Engine
	if cfg.DNS.IsEnabled(cfg.TUN.Enabled) {
		dnsEng, err = dns.NewEngine(dns.Config{
			DirectUpstreams: cfg.DNS.Direct,
			ProxyUpstreams:  cfg.DNS.Proxy,
			FakeIP:          cfg.DNS.FakeIPEnabled(cfg.TUN.Enabled),
			FakeIPRange:     cfg.DNS.FakeIPRange,
			FakeIPRange6:    cfg.DNS.FakeIPRange6,
			CacheSize:       cfg.DNS.CacheSize,
			DecideDomain:    router.DecideDomain,
			DirectDial: func(dctx context.Context, network, addr string) (net.Conn, error) {
				return netbind.DialBypassContext(dctx, network, addr, 4*time.Second)
			},
			ProxyDialTCP: func(dctx context.Context, addr string) (net.Conn, error) {
				st, _, oerr := bal.OpenStream(dctx, "")
				if oerr != nil {
					return nil, oerr
				}
				if herr := tunnelproto.WriteStreamHeader(st, tunnelproto.CmdTCP, addr); herr != nil {
					_ = st.Close()
					return nil, herr
				}
				return st, nil
			},
		})
		if err != nil {
			return fmt.Errorf("init split DNS failed: %w", err)
		}
		if listen := strings.TrimSpace(cfg.DNS.Listen); listen != "" {
			dctx, dcancel := context.WithCancel(ctx)
			r.dnsSrvCancel = dcancel
			r.dnsSrvWG.Add(1)
			go func() {
				defer r.dnsSrvWG.Done()
				if serr := dnsEng.Serve(dctx, listen); serr != nil && dctx.Err() == nil {
					r.errCh <- fmt.Errorf("[dns] %w", serr)
				}
			}()
			r.logger.Printf("[dns] split DNS listening on %s (fake_ip=%v)", listen, cfg.DNS.FakeIPEnabled(cfg.TUN.Enabled))
		}
	}

	disp := &routing.Dispatcher{
		Router:   router,
		Balancer: bal,
		DNS:      dnsEng,
		Sniff:    cfg.Routing.SniffEnabled(),
		OnError: func(dir string, err error) {
			if isExpectedRelayErr(err) {
				return
			}
			r.logger.Printf("[routing] relay error (%s): %v", dir, err)
		},
		OnTraffic: func(tx, rx uint64) {
			if r.counters == nil {
				return
			}
			if tx > 0 {
				r.counters.TxBytes.Add(tx)
			}
			if rx > 0 {
				r.counters.RxBytes.Add(rx)
			}
		},
		OnStream: func(delta int64) {
			if r.counters != nil {
				r.counters.ActiveStreams.Add(delta)
			}
		},
	}

	r.stateMu.Lock()
	r.balancer = bal
	r.router = router
	r.dnsEng = dnsEng
	r.dispatcher = disp
	r.stateMu.Unlock()

	if listen := strings.TrimSpace(cfg.Mixed.Listen); listen != "" {
		ms, merr := mixed.NewServer(mixed.Config{
			ListenAddr: listen,
			Username:   cfg.Mixed.Username,
			Password:   cfg.Mixed.Password,
			UUID:       cfg.Mixed.UUID,
			Dispatcher: disp,
			OnError: func(dir string, err error) {
				if isExpectedRelayErr(err) {
					return
				}
				r.logger.Printf("[mixed] relay error (%s): %v", dir, err)
			},
		})
		if merr != nil {
			return fmt.Errorf("init mixed inbound failed: %w", merr)
		}
		mctx, mcancel := context.WithCancel(ctx)
		r.mixedSrv = ms
		r.mixedCancel = mcancel
		r.mixedWG.Add(1)
		go func() {
			defer r.mixedWG.Done()
			if serr := ms.Serve(mctx); serr != nil && mctx.Err() == nil {
				r.errCh <- fmt.Errorf("[mixed] %w", serr)
			}
		}()
		r.logger.Printf("[mixed] unified SOCKS5/SOCKS4/HTTP/VLESS listening on %s (mode=%s balancer=%s)",
			listen, cfg.Routing.Mode, cfg.Routing.Balancer)
	}

	if cfg.TUN.Enabled {
		tunName := strings.TrimSpace(cfg.TUN.Name)
		if tunName == "" {
			tunName = config.DefaultTUNName()
		}
		r.stateMu.RLock()
		bypassIface := r.bypassIface
		bypassGW := r.bypassGateway
		r.stateMu.RUnlock()
		st, terr := tun.Start(ctx, tun.DeviceConfig{
			Name:            tunName,
			Address:         cfg.TUN.Address,
			Address6:        cfg.TUN.Address6,
			MTU:             cfg.TUN.MTU,
			AutoRoute:       cfg.TUN.AutoRouteEnabled(),
			FWMark:          cfg.TUN.FWMark,
			RouteTable:      cfg.TUN.RouteTable,
			HijackDNS:       cfg.TUN.HijackDNSEnabled(),
			StrictRoute:     cfg.TUN.StrictRoute,
			ExcludedCIDRs:   cfg.TUN.ExcludedCIDRs,
			ServerIPs:       serverIPs,
			BypassInterface: bypassIface,
			BypassGateway:   bypassGW,
		}, tun.StackConfig{
			Dispatcher: disp,
			Logger:     r.logger.Printf,
		})
		if terr != nil {
			return fmt.Errorf("start TUN failed: %w", terr)
		}
		r.tunStack = st
		r.tunActive.Store(true)
		r.logger.Printf("[tun] active iface=%s addr=%s mtu=%d auto_route=%v",
			st.DeviceName(), cfg.TUN.Address, cfg.TUN.MTU, cfg.TUN.AutoRouteEnabled())
	}

	if cfg.TProxy.Enabled {
		ts, terr := tproxy.Start(ctx, tproxy.Config{
			Listen:        cfg.TProxy.Listen,
			Listen6:       cfg.TProxy.Listen6,
			AutoRules:     cfg.TProxy.AutoRulesEnabled(),
			LanOnly:       cfg.TProxy.LanOnly,
			TProxyMark:    cfg.TProxy.TProxyMark,
			BypassMark:    cfg.TProxy.BypassMark,
			RouteTable:    cfg.TProxy.RouteTable,
			ExcludedCIDRs: cfg.TProxy.ExcludedCIDRs,
			ServerIPs:     serverIPs,
			Dispatcher:    disp,
			Logger:        r.logger.Printf,
		})
		if terr != nil {
			return fmt.Errorf("start TProxy failed: %w", terr)
		}
		r.tproxySrv = ts
		r.tproxyActive.Store(true)
		r.logger.Printf("[tproxy] active listen=%s lan_only=%v auto_rules=%v",
			cfg.TProxy.Listen, cfg.TProxy.LanOnly, cfg.TProxy.AutoRulesEnabled())
	}

	if cfg.SysProxy.Enabled {
		addr := r.sysProxyTargetAddr()
		if addr == "" {
			r.logger.Printf("[sysproxy] WARNING: no mixed/http/socks5 listen address configured; skipping OS system proxy")
		} else {
			mgr, serr := sysproxy.Enable(addr, cfg.SysProxy.Bypass)
			if serr != nil {
				r.logger.Printf("[sysproxy] WARNING: enable OS system proxy (%s) failed: %v", addr, serr)
			} else {
				r.sysProxyMgr = mgr
				r.sysProxyActive.Store(true)
				r.logger.Printf("[sysproxy] enabled OS system proxy -> %s", addr)
			}
		}
	}

	return nil
}

func (r *clientRuntime) updateAutonomousOnReload(newCfg *config.Config) {
	r.stateMu.RLock()
	bal := r.balancer
	rt := r.router
	_, serverAddrs := r.collectAntiLoopAddrsLocked()
	handles := r.buildBalancerHandlesLocked()
	r.stateMu.RUnlock()

	if bal != nil {
		bal.Update(newCfg.Routing.Balancer, handles)
	}
	if rt != nil {
		if err := rt.Reload(newCfg.Routing, serverAddrs); err != nil {
			r.logger.Printf("[reload] WARNING: router reload failed: %v", err)
		}
	}
}

func (r *clientRuntime) closeAutonomousServices() {
	if r.sysProxyMgr != nil {
		if err := r.sysProxyMgr.Restore(); err != nil {
			r.logger.Printf("[sysproxy] restore warning: %v", err)
		}
		r.sysProxyMgr = nil
		r.sysProxyActive.Store(false)
	}
	if r.tproxySrv != nil {
		_ = r.tproxySrv.Close()
		r.tproxySrv = nil
		r.tproxyActive.Store(false)
	}
	if r.tunStack != nil {
		_ = r.tunStack.Close()
		r.tunStack = nil
		r.tunActive.Store(false)
	}
	if r.mixedCancel != nil {
		r.mixedCancel()
		r.mixedCancel = nil
	}
	if r.mixedSrv != nil {
		_ = r.mixedSrv.Close()
		r.mixedSrv = nil
	}
	r.mixedWG.Wait()
	if r.dnsSrvCancel != nil {
		r.dnsSrvCancel()
		r.dnsSrvCancel = nil
	}
	if r.dnsEng != nil {
		_ = r.dnsEng.Close()
	}
	r.dnsSrvWG.Wait()
}
