package main

import (
	"context"
	"net"
	"net/netip"
	"time"

	"kcp-over-tcp/internal/config"
	"kcp-over-tcp/internal/faketcp"
	"kcp-over-tcp/internal/firewall"
	"kcp-over-tcp/internal/rawlink"
	"kcp-over-tcp/internal/tunnel"
)

func (r *clientRuntime) runDNSWatcher(ctx context.Context) {
	ticker := time.NewTicker(r.cfg.DNSRefreshInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		changed := false
		for i, item := range r.resolved {
			if !item.isDomain {
				continue
			}
			if r.refreshEndpointDNS(ctx, i, item) {
				changed = true
			}
			if ctx.Err() != nil {
				return
			}
		}
		if changed && r.clashSrv != nil {
			if err := r.clashSrv.UpdateConfigWithIPs(r.cfg, r.resolvedAddrs); err != nil {
				r.logger.Printf("WARNING: update clash_provider config after DNS switch failed: %v", err)
			}
		}
	}
}

func openSwitchedEndpointMux(item *resolvedClientEndpoint, newIP netip.Addr, newPort uint16) (*rawlink.NetEnv, []uint16, *managedClientMux, error) {
	newEnv, err := rawlink.DiscoverNetEnv(newIP, item.ep.Interface, item.ep.LocalIP, item.ep.GatewayMAC)
	if err != nil {
		return nil, nil, nil, err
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
		return nil, nil, nil, err
	}
	newMM := &managedClientMux{
		mux:  faketcp.NewClientMux(newLink, item.ep.VerifyChecksumEnabled()),
		refs: 1,
	}
	return newEnv, newPorts, newMM, nil
}

func (r *clientRuntime) buildSwitchedFirewallTargets(switchedIdx int, newIP netip.Addr, newPorts []uint16) []firewall.Target {
	var nextTargets []firewall.Target
	for j, ep := range r.resolved {
		if j == switchedIdx {
			for _, sp := range newPorts {
				nextTargets = append(nextTargets, firewall.Target{IP: newIP.String(), Port: sp})
			}
			continue
		}
		for _, sp := range ep.serverPorts {
			nextTargets = append(nextTargets, firewall.Target{IP: ep.serverIP.String(), Port: sp})
		}
	}
	return nextTargets
}

func (r *clientRuntime) buildMergedFirewallTargets(switchedIdx int, newIP netip.Addr, newPorts []uint16) []firewall.Target {
	nextTargets := r.buildSwitchedFirewallTargets(switchedIdx, newIP, newPorts)
	// Retain previous targets briefly so draining slots on the old IP finish cleanly without kernel RSTs.
	old := r.resolved[switchedIdx]
	for _, sp := range old.serverPorts {
		nextTargets = append(nextTargets, firewall.Target{IP: old.serverIP.String(), Port: sp})
	}
	return nextTargets
}

func (r *clientRuntime) refreshEndpointDNS(ctx context.Context, idx int, item *resolvedClientEndpoint) bool {
	probeCtx, cancelProbe := context.WithTimeout(ctx, 10*time.Second)
	newIP, newPort, err := config.ResolveServerAddrPrefer(probeCtx, item.rawServerAddr, item.ep.LocalIP, item.serverIP)
	cancelProbe()
	if err != nil {
		if ctx.Err() == nil {
			r.logger.Printf("[%s] DNS refresh failed for %s (keeping %s): %v",
				item.ep.Name, item.rawServerAddr, netip.AddrPortFrom(item.serverIP, item.serverPort), err)
		}
		return false
	}
	if newIP == item.serverIP && newPort == item.serverPort {
		return false
	}
	if err := item.ep.ValidateResolvedMTU(newIP); err != nil {
		r.logger.Printf("[%s] DNS changed %s -> %s, but skipped: %v", item.ep.Name, item.serverIP, newIP, err)
		return false
	}

	oldAddr := netip.AddrPortFrom(item.serverIP, item.serverPort).String()
	newAddr := netip.AddrPortFrom(newIP, newPort).String()
	r.logger.Printf("[%s] DNS changed for %s: %s -> %s; probing before switch...", item.ep.Name, item.rawServerAddr, oldAddr, newAddr)

	newEnv, newPorts, newMM, err := openSwitchedEndpointMux(item, newIP, newPort)
	if err != nil {
		r.logger.Printf("[%s] DNS switch rawlink setup failed for %s (keeping %s): %v", item.ep.Name, newAddr, oldAddr, err)
		return false
	}

	// Update firewall rules with union(old, new) before probing so neither handshake
	// nor draining old streams are killed by kernel RSTs.
	if err := r.fwState.update(r.buildMergedFirewallTargets(idx, newIP, newPorts)); err != nil {
		r.logger.Printf("[%s] WARNING: DNS switch firewall update failed for %s: %v", item.ep.Name, newAddr, err)
	}

	// Make-Before-Break probe: confirm the new IP completes a real Fake-TCP handshake
	// before shifting traffic away from the working old IP.
	newDialFn := makeDialFn(item, newMM, *newEnv, newIP, newPort)
	dialProbeCtx, cancelDialProbe := context.WithTimeout(ctx, 5*time.Second)
	probeConn, probeErr := newDialFn(dialProbeCtx)
	cancelDialProbe()
	if probeErr != nil {
		_ = newMM.mux.Close()
		r.logger.Printf("[%s] DNS probe to %s failed (keeping %s): %v", item.ep.Name, newAddr, oldAddr, probeErr)
		return false
	}
	_ = probeConn.Close()

	oldMM := item.mux
	r.attachMuxRecovery(newMM)
	r.muxMu.Lock()
	r.activeMuxes[newMM] = struct{}{}
	r.muxMu.Unlock()

	item.serverIP = newIP
	item.serverPort = newPort
	item.serverPorts = newPorts
	item.env = newEnv
	item.mux = newMM
	r.resolvedAddrs[idx] = newAddr

	var dpFn tunnel.DialFakeTCPPortFunc
	if len(newPorts) > 1 {
		dpFn = makeDialPortFn(item, newMM, *newEnv, newIP)
	}
	if err := item.pool.UpdateTargetPortsGraceful(newAddr, newPorts, newDialFn, dpFn); err != nil {
		r.logger.Printf("[%s] DNS switch pool update warning for %s: %v", item.ep.Name, newAddr, err)
	}

	// Defer releasing oldMM so draining slots finish in-flight streams gracefully.
	if oldMM != nil {
		time.AfterFunc(30*time.Second, func() {
			r.releaseManagedMux(oldMM)
		})
	}
	r.logger.Printf("[%s] switched server to %s (iface=%s local=%s gw_mac=%s)",
		item.ep.Name, newAddr, newEnv.InterfaceName, newEnv.LocalIP, net.HardwareAddr(newEnv.GatewayMAC[:]))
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
