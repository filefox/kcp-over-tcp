package main

import (
	"context"
	"net"
	"net/netip"
	"time"

	"kot/internal/config"
	"kot/internal/netbind"
	"kot/internal/rawlink"
	"kot/internal/tunnel"
)

var roamRetryDelays = []time.Duration{
	200 * time.Millisecond,
	500 * time.Millisecond,
	1 * time.Second,
	2 * time.Second,
	3 * time.Second,
	4 * time.Second,
	5 * time.Second,
}

func (r *clientRuntime) runNetRoamWatcher(ctx context.Context) {
	ch, err := r.watchNet(ctx, r.netWatchOpts)
	if err != nil {
		r.logger.Printf("WARNING: local network roaming watcher disabled: %v", err)
		return
	}
	r.logger.Printf("local network roaming watcher started")
	for {
		select {
		case <-ctx.Done():
			return
		case ev, ok := <-ch:
			if !ok {
				return
			}
			r.handleLocalNetChangeWithRetry(ctx, ev)
		}
	}
}

func (r *clientRuntime) handleLocalNetChangeWithRetry(ctx context.Context, ev rawlink.NetChangeEvent) {
	if r.handleLocalNetChange(ctx, ev) {
		return
	}
	for attempt, delay := range roamRetryDelays {
		t := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
		if r.handleLocalNetChange(ctx, ev) {
			return
		}
		r.logger.Printf("[roam] retry %d/%d still awaiting valid local network environment", attempt+1, len(roamRetryDelays))
	}
}

func sameL2Identity(a, b *rawlink.NetEnv) bool {
	if a == nil || b == nil {
		return false
	}
	return a.InterfaceName == b.InterfaceName &&
		a.LocalIP == b.LocalIP &&
		a.LocalMAC == b.LocalMAC
}

func isInterfaceUp(name string) bool {
	if name == "" {
		return false
	}
	ifc, err := net.InterfaceByName(name)
	return err == nil && (ifc.Flags&net.FlagUp) != 0
}

func isLocalIPUp(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() {
		return false
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return false
	}
	for _, ifc := range ifaces {
		if (ifc.Flags & net.FlagUp) == 0 {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			var cand net.IP
			switch v := a.(type) {
			case *net.IPNet:
				cand = v.IP
			case *net.IPAddr:
				cand = v.IP
			}
			if parsed, ok := netip.AddrFromSlice(cand); ok && parsed.Unmap() == ip {
				return true
			}
		}
	}
	return false
}

func probeOutboundLocalIP(serverIP netip.Addr, iface string) (netip.Addr, bool) {
	ip := serverIP.Unmap()
	if !ip.IsValid() {
		return netip.Addr{}, false
	}
	d := net.Dialer{
		Timeout: 500 * time.Millisecond,
		Control: netbind.BypassDialControl(iface),
	}
	conn, err := d.Dial("udp", net.JoinHostPort(ip.String(), "443"))
	if err != nil {
		return netip.Addr{}, false
	}
	defer conn.Close()
	ua, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok || ua == nil {
		return netip.Addr{}, false
	}
	addr, ok := netip.AddrFromSlice(ua.IP)
	if !ok {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

func (r *clientRuntime) probeLocalIP(serverIP netip.Addr, iface string) (netip.Addr, bool) {
	if r.probeLocalIPFn != nil {
		return r.probeLocalIPFn(serverIP, iface)
	}
	return probeOutboundLocalIP(serverIP, iface)
}

func (r *clientRuntime) handleLocalNetChange(ctx context.Context, ev rawlink.NetChangeEvent) bool {
	r.rebindMu.Lock()
	defer r.rebindMu.Unlock()

	r.stateMu.RLock()
	items := append([]*resolvedClientEndpoint(nil), r.resolved...)
	r.stateMu.RUnlock()
	if len(items) == 0 {
		return true
	}

	type pendingChange struct {
		item   *resolvedClientEndpoint
		oldEnv *rawlink.NetEnv
		newEnv *rawlink.NetEnv
		oldMM  *managedClientMux
	}

	var gwOnly []pendingChange
	var fullRebind []pendingChange
	allOK := true
	sleepWake := ev.Reason == rawlink.NetChangeSleepWake

	for _, item := range items {
		if item == nil || item.deferredDNS.Load() || !item.serverIP.IsValid() {
			continue
		}
		if !item.useFakeTCP {
			// Zero-privilege OS TCP/UDP sockets use the kernel ARP/NDP stack and never
			// depend on L2 gateway MAC / neighbor cache events.
			if !sleepWake && ev.Reason == rawlink.NetChangeNeighbor {
				continue
			}
			r.stateMu.RLock()
			ep := item.ep
			serverIP := item.serverIP
			serverPort := item.serverPort
			oldLocalIP := item.unprivLocalIP
			ranges := append([]config.PortRange(nil), item.serverPortRanges...)
			pool := item.currentPool()
			r.stateMu.RUnlock()
			if pool == nil || ep == nil {
				continue
			}
			newLocalIP, hasNewIP := r.probeLocalIP(serverIP, ep.Interface)
			if !sleepWake {
				if !hasNewIP {
					allOK = false
					r.logger.Printf("[%s][roam] zero-priv route probe failed (%s)", ep.Name, ev.Reason)
					continue
				}
				if oldLocalIP.IsValid() && oldLocalIP == newLocalIP {
					continue
				}
			}
			r.stateMu.Lock()
			if hasNewIP {
				item.unprivLocalIP = newLocalIP
			}
			r.stateMu.Unlock()
			hardReset := sleepWake || (oldLocalIP.IsValid() && !isLocalIPUp(oldLocalIP))
			newAddr := netip.AddrPortFrom(serverIP, serverPort).String()
			dialer := r.buildUnprivilegedDialer(item, serverIP)
			if err := pool.RebindTransportLocalNetwork(newAddr, ranges, serverPort, dialer, hardReset); err != nil {
				r.logger.Printf("[%s][roam] zero-priv pool rebind warning: %v", ep.Name, err)
			} else {
				r.logger.Printf("[%s][roam] rebound zero-privilege transport (%s, hard=%v, local=%s->%s)",
					ep.Name, ev.Reason, hardReset, oldLocalIP, newLocalIP)
			}
			continue
		}
		r.stateMu.RLock()
		ep := item.ep
		serverIP := item.serverIP
		oldEnv := item.env
		oldMM := item.mux
		r.stateMu.RUnlock()

		newEnv, err := r.discoverNetEnv(serverIP, ep.Interface, ep.LocalIP, ep.GatewayMAC)
		if err != nil {
			allOK = false
			r.logger.Printf("[%s][roam] discover net env failed (%s): %v", ep.Name, ev.Reason, err)
			continue
		}
		if !sleepWake && oldEnv != nil && sameL2Identity(oldEnv, newEnv) && oldEnv.GatewayMAC == newEnv.GatewayMAC {
			continue
		}
		chg := pendingChange{item: item, oldEnv: oldEnv, newEnv: newEnv, oldMM: oldMM}
		if !sleepWake && oldEnv != nil && sameL2Identity(oldEnv, newEnv) && oldEnv.GatewayMAC != newEnv.GatewayMAC {
			gwOnly = append(gwOnly, chg)
		} else {
			fullRebind = append(fullRebind, chg)
		}
	}

	// Fast path: only gateway MAC changed (AP roaming / DHCP gateway swap).
	// Patch outgoing Ethernet dst MAC in-place on live ClientConns so active TCP
	// streams survive without reconnect!
	for _, chg := range gwOnly {
		oldMAC := chg.oldEnv.GatewayMAC
		newMAC := chg.newEnv.GatewayMAC
		if chg.oldMM != nil {
			chg.oldMM.mux.UpdateGatewayMAC(oldMAC, newMAC)
		}
		r.stateMu.Lock()
		chg.item.env = chg.newEnv
		serverIP := chg.item.serverIP
		serverPort := chg.item.serverPort
		serverPorts := append([]uint16(nil), chg.item.serverPorts...)
		pool := chg.item.currentPool()
		r.stateMu.Unlock()

		newAddr := netip.AddrPortFrom(serverIP, serverPort).String()
		if chg.item.ep.ResolvedTransport() == "auto" {
			ranges := append([]config.PortRange(nil), chg.item.serverPortRanges...)
			if pool != nil {
				_ = pool.UpdateTransportDialerKeepActive(newAddr, ranges, serverPort, r.buildClientDialer(chg.item, chg.oldMM, chg.newEnv, serverIP))
			}
		} else {
			newDialFn := makeDialFn(chg.item, chg.oldMM, *chg.newEnv, serverIP, serverPort)
			var dpFn tunnel.DialFakeTCPPortFunc
			if len(serverPorts) > 1 {
				dpFn = makeDialPortFn(chg.item, chg.oldMM, *chg.newEnv, serverIP)
			}
			if pool != nil {
				_ = pool.UpdateDialerKeepActive(newAddr, serverPorts, newDialFn, dpFn)
			}
		}
		r.logger.Printf("[%s][roam] updated gateway MAC in-place: %s -> %s (iface=%s local=%s)",
			chg.item.ep.Name, net.HardwareAddr(oldMAC[:]), net.HardwareAddr(newMAC[:]),
			chg.newEnv.InterfaceName, chg.newEnv.LocalIP)
	}

	if len(fullRebind) == 0 {
		return allOK
	}

	// Full rebind path: NIC/LocalIP/LocalMAC changed or sleep/wake transition.
	rebindItems := make([]*resolvedClientEndpoint, len(fullRebind))
	savedEnvs := make([]*rawlink.NetEnv, len(fullRebind))
	savedMuxes := make([]*managedClientMux, len(fullRebind))
	savedFakeTCP := make([]bool, len(fullRebind))
	for i, chg := range fullRebind {
		rebindItems[i] = chg.item
		r.stateMu.Lock()
		savedEnvs[i] = chg.item.env
		savedMuxes[i] = chg.item.mux
		savedFakeTCP[i] = chg.item.useFakeTCP
		chg.item.env = chg.newEnv
		r.stateMu.Unlock()
	}

	if _, err := r.openSharedMuxGroups(rebindItems); err != nil {
		for i, chg := range fullRebind {
			r.stateMu.Lock()
			chg.item.env = savedEnvs[i]
			chg.item.mux = savedMuxes[i]
			chg.item.useFakeTCP = savedFakeTCP[i]
			r.stateMu.Unlock()
		}
		r.logger.Printf("[roam] open new rawlink mux failed (%s): %v", ev.Reason, err)
		return false
	}

	if r.fwState != nil {
		if err := r.fwState.reapply(); err != nil {
			r.logger.Printf("[roam] WARNING: firewall reapply failed: %v", err)
		}
	}

	hasDomain := false
	for _, chg := range fullRebind {
		r.stateMu.RLock()
		newMM := chg.item.mux
		serverIP := chg.item.serverIP
		serverPort := chg.item.serverPort
		serverPorts := append([]uint16(nil), chg.item.serverPorts...)
		pool := chg.item.currentPool()
		isDomain := chg.item.isDomain
		r.stateMu.RUnlock()

		if isDomain {
			hasDomain = true
		}

		hardReset := sleepWake ||
			chg.oldEnv == nil ||
			chg.oldEnv.LocalIP != chg.newEnv.LocalIP ||
			(chg.oldEnv.InterfaceName != chg.newEnv.InterfaceName && !isInterfaceUp(chg.oldEnv.InterfaceName))

		newAddr := netip.AddrPortFrom(serverIP, serverPort).String()
		if chg.item.ep.ResolvedTransport() == "auto" {
			r.stateMu.RLock()
			ranges := append([]config.PortRange(nil), chg.item.serverPortRanges...)
			r.stateMu.RUnlock()
			if pool != nil {
				if err := pool.RebindTransportLocalNetwork(newAddr, ranges, serverPort, r.buildClientDialer(chg.item, newMM, chg.newEnv, serverIP), hardReset); err != nil {
					r.logger.Printf("[%s][roam] pool rebind warning: %v", chg.item.ep.Name, err)
				}
			}
		} else {
			newDialFn := makeDialFn(chg.item, newMM, *chg.newEnv, serverIP, serverPort)
			var dpFn tunnel.DialFakeTCPPortFunc
			if len(serverPorts) > 1 {
				dpFn = makeDialPortFn(chg.item, newMM, *chg.newEnv, serverIP)
			}
			if pool != nil {
				if err := pool.RebindLocalNetwork(newAddr, serverPorts, newDialFn, dpFn, hardReset); err != nil {
					r.logger.Printf("[%s][roam] pool rebind warning: %v", chg.item.ep.Name, err)
				}
			}
		}
		if chg.oldMM != nil && chg.oldMM != newMM {
			oldMM := chg.oldMM
			if hardReset {
				r.releaseManagedMux(oldMM)
			} else {
				time.AfterFunc(10*time.Second, func() {
					r.releaseManagedMux(oldMM)
				})
			}
		}
		r.logger.Printf("[%s][roam] rebound local network (%s, hard=%v): iface=%s local=%s gw_mac=%s",
			chg.item.ep.Name, ev.Reason, hardReset, chg.newEnv.InterfaceName,
			chg.newEnv.LocalIP, net.HardwareAddr(chg.newEnv.GatewayMAC[:]))
	}

	if hasDomain && ctx.Err() == nil {
		go func() {
			r.stateMu.RLock()
			snapshot := append([]*resolvedClientEndpoint(nil), r.resolved...)
			r.stateMu.RUnlock()
			for i, item := range snapshot {
				if item != nil && item.isDomain {
					go r.refreshEndpointDNS(ctx, i, item)
				}
			}
		}()
	}
	return allOK
}
