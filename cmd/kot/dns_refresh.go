package main

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"kot/internal/config"
	"kot/internal/faketcp"
	"kot/internal/firewall"
	"kot/internal/rawlink"
	"kot/internal/tunnel"
)

func (r *clientRuntime) runDNSWatcher(ctx context.Context) {
	r.stateMu.RLock()
	interval := r.cfg.DNSRefreshInterval
	r.stateMu.RUnlock()
	if interval <= 0 {
		interval = config.DefaultDNSRefreshInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		r.stateMu.RLock()
		snapshot := append([]*resolvedClientEndpoint(nil), r.resolved...)
		r.stateMu.RUnlock()

		var changed atomic.Bool
		sem := make(chan struct{}, 8)
		var wg sync.WaitGroup
		for i, item := range snapshot {
			if item == nil || !item.isDomain {
				continue
			}
			if ctx.Err() != nil {
				break
			}
			wg.Add(1)
			sem <- struct{}{}
			go func(idx int, epItem *resolvedClientEndpoint) {
				defer wg.Done()
				defer func() { <-sem }()
				if r.refreshEndpointDNS(ctx, idx, epItem) {
					changed.Store(true)
				}
			}(i, item)
		}
		wg.Wait()
		if changed.Load() && r.clashSrv != nil {
			r.stateMu.RLock()
			cfg := r.cfg
			addrs := append([]string(nil), r.resolvedAddrs...)
			r.stateMu.RUnlock()
			if err := r.clashSrv.UpdateConfigWithIPs(cfg, addrs); err != nil {
				r.logger.Printf("WARNING: update clash_provider config after DNS switch failed: %v", err)
			}
		}
	}
}

func (r *clientRuntime) openSwitchedEndpointMux(item *resolvedClientEndpoint, newIP netip.Addr, newPort uint16) (*rawlink.NetEnv, []uint16, *managedClientMux, error) {
	newEnv, err := r.discoverNetEnv(newIP, item.ep.Interface, item.ep.LocalIP, item.ep.GatewayMAC)
	if err != nil {
		return nil, nil, nil, err
	}
	newRanges, rErr := item.ep.ResolvedServerPortRanges(newPort)
	if rErr != nil {
		newRanges = []config.PortRange{{Start: newPort, End: newPort}}
	}
	var newPorts []uint16
	if config.TotalPortsInRanges(newRanges) <= config.MaxListenPorts {
		if expanded, e := item.ep.ResolvedServerPorts(newPort); e == nil {
			newPorts = expanded
		}
	}
	if len(newPorts) == 0 {
		newPorts = config.SamplePortsFromRanges(newRanges, newPort, 64)
	}
	newPeers := make([]rawlink.RemotePeer, 0, len(newRanges))
	for _, pr := range newRanges {
		rp := rawlink.RemotePeer{RemoteIP: newIP, Port: pr.Start}
		if pr.End > pr.Start {
			rp.PortEnd = pr.End
		}
		newPeers = append(newPeers, rp)
	}
	newSpec := rawlink.FilterSpec{
		IsServer: false,
		LocalIP:  newEnv.LocalIP,
		RemoteIP: newIP,
		Port:     newPort,
		Peers:    newPeers,
	}
	newLink, err := r.openLive(newEnv.InterfaceName, newSpec)
	if err != nil {
		return nil, nil, nil, err
	}
	newMM := &managedClientMux{
		mux:  faketcp.NewClientMux(newLink, item.ep.VerifyChecksumEnabled()),
		refs: 1,
	}
	r.attachMuxRecovery(newMM)
	return newEnv, newPorts, newMM, nil
}

func (r *clientRuntime) buildAllFirewallTargetsLocked() []firewall.Target {
	var targets []firewall.Target
	for _, ep := range r.resolved {
		if ep == nil || !ep.useFakeTCP || ep.deferredDNS.Load() || !ep.serverIP.IsValid() {
			continue
		}
		targets = append(targets, targetsFromRanges(ep.serverIP.String(), ep.serverPortRanges)...)
	}
	return targets
}

func (r *clientRuntime) buildMergedFirewallTargets(switchedIdx int, newIP netip.Addr, newRanges []config.PortRange) []firewall.Target {
	r.stateMu.RLock()
	defer r.stateMu.RUnlock()
	var nextTargets []firewall.Target
	for j, ep := range r.resolved {
		if ep == nil || !ep.useFakeTCP {
			continue
		}
		if j == switchedIdx {
			nextTargets = append(nextTargets, targetsFromRanges(newIP.String(), newRanges)...)
			// Retain previous targets briefly so draining slots on the old IP finish cleanly without kernel RSTs.
			if ep.serverIP.IsValid() {
				nextTargets = append(nextTargets, targetsFromRanges(ep.serverIP.String(), ep.serverPortRanges)...)
			}
			continue
		}
		if !ep.serverIP.IsValid() {
			continue
		}
		nextTargets = append(nextTargets, targetsFromRanges(ep.serverIP.String(), ep.serverPortRanges)...)
	}
	return nextTargets
}

func (r *clientRuntime) refreshEndpointDNS(ctx context.Context, idx int, item *resolvedClientEndpoint) bool {
	r.stateMu.RLock()
	curEP := item.ep
	curRaw := item.rawServerAddr
	curIP := item.serverIP
	curPort := item.serverPort
	isDeferred := item.deferredDNS.Load()
	r.stateMu.RUnlock()

	// Perform DNS resolution WITHOUT holding r.rebindMu so a slow or hanging
	// domain on one endpoint never blocks roaming, reload, or sibling DNS refresh.
	probeCtx, cancelProbe := context.WithTimeout(ctx, 10*time.Second)
	newIP, newPort, err := r.resolveServerAddr(probeCtx, curRaw, curEP.LocalIP, curIP)
	cancelProbe()
	if err != nil {
		if ctx.Err() == nil {
			if isDeferred {
				r.logger.Printf("[%s] deferred DNS resolution still failing for %s: %v", curEP.Name, curRaw, err)
			} else {
				r.logger.Printf("[%s] DNS refresh failed for %s (keeping %s): %v",
					curEP.Name, curRaw, netip.AddrPortFrom(curIP, curPort), err)
			}
		}
		return false
	}
	if !isDeferred && newIP == curIP && newPort == curPort {
		return false
	}
	if err := curEP.ValidateResolvedMTU(newIP); err != nil {
		r.logger.Printf("[%s] DNS resolved %s -> %s, but skipped: %v", curEP.Name, curIP, newIP, err)
		return false
	}

	r.rebindMu.Lock()
	defer r.rebindMu.Unlock()

	// Re-check under rebindMu in case another goroutine already applied this update.
	r.stateMu.RLock()
	curEP = item.ep
	curIP = item.serverIP
	curPort = item.serverPort
	isDeferred = item.deferredDNS.Load()
	r.stateMu.RUnlock()
	if !isDeferred && newIP == curIP && newPort == curPort {
		return false
	}

	newRanges, rErr := curEP.ResolvedServerPortRanges(newPort)
	if rErr != nil {
		newRanges = []config.PortRange{{Start: newPort, End: newPort}}
	}
	newAddr := netip.AddrPortFrom(newIP, newPort).String()

	// Late activation for an endpoint whose DNS was unreachable at startup.
	if isDeferred {
		var serverPorts []uint16
		if config.TotalPortsInRanges(newRanges) <= config.MaxListenPorts {
			if expanded, e := curEP.ResolvedServerPorts(newPort); e == nil {
				serverPorts = expanded
			}
		}
		if len(serverPorts) == 0 {
			serverPorts = config.SamplePortsFromRanges(newRanges, newPort, 64)
		}
		r.stateMu.Lock()
		item.serverIP = newIP
		item.serverPort = newPort
		item.serverPorts = serverPorts
		item.serverPortRanges = newRanges
		item.ep.ServerAddr = newAddr
		item.deferredDNS.Store(false)
		if idx < len(r.resolvedAddrs) {
			r.resolvedAddrs[idx] = newAddr
		}
		r.stateMu.Unlock()

		if r.endpointUsesFakeTCP(item) {
			if _, merr := r.openSharedMuxGroups([]*resolvedClientEndpoint{item}); merr != nil {
				r.logger.Printf("[%s] deferred activation rawlink setup failed for %s: %v", curEP.Name, newAddr, merr)
				r.stateMu.Lock()
				item.serverIP = netip.Addr{}
				item.deferredDNS.Store(true)
				r.stateMu.Unlock()
				return false
			}
			if r.fwState != nil {
				r.stateMu.RLock()
				targets := r.buildAllFirewallTargetsLocked()
				r.stateMu.RUnlock()
				if err := r.fwState.update(targets); err != nil {
					r.logger.Printf("[%s] WARNING: deferred activation firewall update failed: %v", curEP.Name, err)
				}
			}
		}
		if err := r.initPool(item); err != nil {
			r.logger.Printf("[%s] deferred activation pool init failed for %s: %v", curEP.Name, newAddr, err)
			r.stateMu.Lock()
			item.serverIP = netip.Addr{}
			item.deferredDNS.Store(true)
			r.stateMu.Unlock()
			return false
		}
		r.logger.Printf("[%s] deferred DNS resolved %s -> %s; endpoint now online", curEP.Name, curRaw, newAddr)
		return true
	}

	oldAddr := netip.AddrPortFrom(curIP, curPort).String()
	r.logger.Printf("[%s] DNS changed for %s: %s -> %s; probing before switch...", curEP.Name, curRaw, oldAddr, newAddr)

	if !item.useFakeTCP {
		dialer := r.buildUnprivilegedDialer(item, newIP)
		r.stateMu.Lock()
		item.serverIP = newIP
		item.serverPort = newPort
		item.serverPortRanges = newRanges
		item.ep.ServerAddr = newAddr
		if idx < len(r.resolvedAddrs) {
			r.resolvedAddrs[idx] = newAddr
		}
		pool := item.currentPool()
		r.stateMu.Unlock()
		if pool != nil {
			_ = pool.UpdateTransportTarget(newAddr, newRanges, newPort, dialer, true)
		}
		r.logger.Printf("[%s] switched zero-privilege server to %s", curEP.Name, newAddr)
		return true
	}

	newEnv, newPorts, newMM, err := r.openSwitchedEndpointMux(item, newIP, newPort)
	if err != nil {
		r.logger.Printf("[%s] DNS switch rawlink setup failed for %s (keeping %s): %v", curEP.Name, newAddr, oldAddr, err)
		return false
	}

	// Update firewall rules with union(old, new) before probing so neither handshake
	// nor draining old streams are killed by kernel RSTs.
	if r.fwState != nil {
		if err := r.fwState.update(r.buildMergedFirewallTargets(idx, newIP, newRanges)); err != nil {
			r.logger.Printf("[%s] WARNING: DNS switch firewall update failed for %s: %v", curEP.Name, newAddr, err)
		}
	}

	// Make-Before-Break probe: confirm the new IP completes a real Fake-TCP handshake
	// before shifting traffic away from the working old IP.
	newDialFn := makeDialFn(item, newMM, *newEnv, newIP, newPort)
	dialProbeCtx, cancelDialProbe := context.WithTimeout(ctx, 5*time.Second)
	probeConn, probeErr := newDialFn(dialProbeCtx)
	cancelDialProbe()
	if probeErr != nil {
		_ = newMM.mux.Close()
		r.logger.Printf("[%s] DNS probe to %s failed (keeping %s): %v", curEP.Name, newAddr, oldAddr, probeErr)
		return false
	}
	_ = probeConn.Close()

	r.muxMu.Lock()
	r.activeMuxes[newMM] = struct{}{}
	r.muxMu.Unlock()

	r.stateMu.Lock()
	oldMM := item.mux
	item.serverIP = newIP
	item.serverPort = newPort
	item.serverPorts = newPorts
	item.serverPortRanges = newRanges
	item.env = newEnv
	item.mux = newMM
	item.ep.ServerAddr = newAddr
	if idx < len(r.resolvedAddrs) {
		r.resolvedAddrs[idx] = newAddr
	}
	pool := item.currentPool()
	r.stateMu.Unlock()

	var dpFn tunnel.DialFakeTCPPortFunc
	if len(newPorts) > 1 {
		dpFn = makeDialPortFn(item, newMM, *newEnv, newIP)
	}
	if pool != nil {
		if curEP.ResolvedTransport() == "auto" {
			if err := pool.UpdateTransportTarget(newAddr, newRanges, newPort, r.buildClientDialer(item, newMM, newEnv, newIP), true); err != nil {
				r.logger.Printf("[%s] DNS switch pool update warning for %s: %v", curEP.Name, newAddr, err)
			}
		} else {
			if err := pool.UpdateTargetPortsGraceful(newAddr, newPorts, newDialFn, dpFn); err != nil {
				r.logger.Printf("[%s] DNS switch pool update warning for %s: %v", curEP.Name, newAddr, err)
			}
			pool.SetPortRanges(newRanges, newPort)
		}
	}

	// Defer releasing oldMM so draining slots finish in-flight streams gracefully.
	if oldMM != nil {
		time.AfterFunc(30*time.Second, func() {
			r.releaseManagedMux(oldMM)
		})
	}
	r.logger.Printf("[%s] switched server to %s (iface=%s local=%s gw_mac=%s)",
		curEP.Name, newAddr, newEnv.InterfaceName, newEnv.LocalIP, net.HardwareAddr(newEnv.GatewayMAC[:]))
	return true
}

func (r *clientRuntime) releaseManagedMux(mm *managedClientMux) {
	if mm == nil {
		return
	}
	r.muxMu.Lock()
	mm.refs--
	closeMux := mm.refs <= 0
	if closeMux {
		delete(r.activeMuxes, mm)
	}
	r.muxMu.Unlock()
	if closeMux {
		_ = mm.mux.Close()
	}
}
