package main

import (
	"context"
	"net/netip"
	"reflect"
	"time"

	"kot/internal/clash"
	"kot/internal/config"
	"kot/internal/crypto"
	"kot/internal/tunnel"
)

func sameEndpointInbounds(a, b *config.Config) bool {
	if a == nil || b == nil {
		return false
	}
	return a.SOCKS5 == b.SOCKS5 &&
		a.HTTP == b.HTTP &&
		a.VLESS == b.VLESS &&
		a.Forward == b.Forward
}

func normOptBool(p *bool, def bool) bool {
	if p == nil {
		return def
	}
	return *p
}

func sameXHTTPConfig(xa, xb config.XHTTPTransportConfig) bool {
	if xa.Path == "" {
		xa.Path = config.DefaultXHTTPPath
	}
	if xb.Path == "" {
		xb.Path = config.DefaultXHTTPPath
	}
	if xa.Host != xb.Host || xa.Path != xb.Path || xa.Proxy != xb.Proxy || xa.PlainHTTP != xb.PlainHTTP {
		return false
	}
	if normOptBool(xa.InsecureSkipVerify, true) != normOptBool(xb.InsecureSkipVerify, true) {
		return false
	}
	if xa.CFDynamic.IsEnabled() != xb.CFDynamic.IsEnabled() {
		return false
	}
	if !xa.CFDynamic.IsEnabled() && !xb.CFDynamic.IsEnabled() {
		return true
	}
	return reflect.DeepEqual(xa.CFDynamic.ResolvedDomains(), xb.CFDynamic.ResolvedDomains())
}

func sameEndpointTunnelCore(a, b *config.Config) bool {
	if a == nil || b == nil {
		return false
	}
	return a.PSK == b.PSK &&
		a.Cipher == b.Cipher &&
		a.ResolvedTransport() == b.ResolvedTransport() &&
		a.Interface == b.Interface &&
		a.LocalIP == b.LocalIP &&
		a.GatewayMAC == b.GatewayMAC &&
		a.VerifyChecksumEnabled() == b.VerifyChecksumEnabled() &&
		a.KeepaliveInterval == b.KeepaliveInterval &&
		a.PendingTimeout == b.PendingTimeout &&
		reflect.DeepEqual(a.UDP, b.UDP) &&
		sameXHTTPConfig(a.XHTTP, b.XHTTP) &&
		reflect.DeepEqual(a.PortHop, b.PortHop) &&
		reflect.DeepEqual(a.Datagram, b.Datagram) &&
		reflect.DeepEqual(a.DropWindow, b.DropWindow) &&
		reflect.DeepEqual(a.TLS, b.TLS)
}

func sameEndpointStructuralKCP(a, b *config.Config) bool {
	if a == nil || b == nil {
		return false
	}
	ka, kb := a.KCP, b.KCP
	ka.BandwidthMbps, kb.BandwidthMbps = 0, 0
	ka.MaxBandwidthMbps, kb.MaxBandwidthMbps = 0, 0
	ka.MaxDownBandwidthMbps, kb.MaxDownBandwidthMbps = 0, 0
	ka.MaxUpBandwidthMbps, kb.MaxUpBandwidthMbps = 0, 0
	return a.ConnNum == b.ConnNum &&
		a.StripeConns == b.StripeConns &&
		reflect.DeepEqual(ka, kb)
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
	if err := r.applyClientConfig(ctx, newCfg); err != nil {
		r.logger.Printf("[reload] apply %s failed: %v", r.cfgPath, err)
		return
	}
	r.logger.Printf("[reload] reloaded %s successfully", r.cfgPath)
}

func (r *clientRuntime) applyClientConfig(ctx context.Context, newCfg *config.Config) error {
	r.rebindMu.Lock()
	defer r.rebindMu.Unlock()

	if err := newCfg.Validate("client"); err != nil {
		return err
	}
	parentCtx := r.rootCtx
	if parentCtx == nil {
		parentCtx = ctx
	}
	if r.errCh == nil {
		r.errCh = make(chan error, 16)
	}

	// Pre-resolve all endpoints BEFORE mutating any live state.
	epCfgs := newCfg.ResolvedEndpoints()
	newItems := make([]*resolvedClientEndpoint, len(epCfgs))
	newAddrs := make([]string, len(epCfgs))
	hasDomain := false
	resolveCtx, cancelResolve := context.WithTimeout(ctx, 10*time.Second)
	defer cancelResolve()
	for i, ep := range epCfgs {
		item, resolvedAddr, isDom, err := resolveOneEndpoint(resolveCtx, ep, r.logger)
		if err != nil {
			return err
		}
		if isDom {
			hasDomain = true
		}
		newItems[i] = item
		newAddrs[i] = resolvedAddr
	}

	r.stateMu.RLock()
	oldByName := make(map[string]*resolvedClientEndpoint, len(r.resolved))
	for _, old := range r.resolved {
		if old != nil && old.ep != nil {
			oldByName[old.ep.Name] = old
		}
	}
	r.stateMu.RUnlock()

	finalResolved := make([]*resolvedClientEndpoint, len(newItems))
	matchedOld := make(map[*resolvedClientEndpoint]bool)
	var added []*resolvedClientEndpoint
	var deferredCloseMuxes []*managedClientMux
	var deferredClosePools []*tunnel.ClientPool
	var statsAdded, statsRemoved, statsUpdated, statsBWOnly, statsInboundOnly int

	for i, cand := range newItems {
		old := oldByName[cand.ep.Name]
		if old == nil {
			// Newly added endpoint.
			if _, err := r.openSharedMuxGroups([]*resolvedClientEndpoint{cand}); err != nil {
				return err
			}
			if err := r.initPool(cand); err != nil {
				r.releaseManagedMux(cand.mux)
				return err
			}
			inb, err := startEndpointInboundsManaged(parentCtx, cand.ep, cand.openStream, r.counters, r.logger, r.errCh, cand.openDatagram)
			if err != nil {
				if p := cand.currentPool(); p != nil {
					_ = p.Close()
				}
				r.releaseManagedMux(cand.mux)
				return err
			}
			cand.inbounds = inb
			finalResolved[i] = cand
			added = append(added, cand)
			statsAdded++
			continue
		}

		matchedOld[old] = true
		finalResolved[i] = old

		r.stateMu.RLock()
		oldEP := old.ep
		oldRaw := old.rawServerAddr
		oldIP := old.serverIP
		oldPort := old.serverPort
		oldPorts := append([]uint16(nil), old.serverPorts...)
		oldEnv := old.env
		oldMM := old.mux
		oldInb := old.inbounds
		oldPool := old.currentPool()
		r.stateMu.RUnlock()

		// Compare normalized ServerAddr copies.
		sameTarget := oldRaw == cand.rawServerAddr &&
			oldIP == cand.serverIP &&
			oldPort == cand.serverPort &&
			reflect.DeepEqual(oldPorts, cand.serverPorts)
		oldEPCmp := *oldEP
		oldEPCmp.ServerAddr = cand.ep.ServerAddr
		sameInb := sameEndpointInbounds(&oldEPCmp, cand.ep)
		sameCore := sameEndpointTunnelCore(&oldEPCmp, cand.ep)
		sameStructKCP := sameEndpointStructuralKCP(&oldEPCmp, cand.ep)
		sameBW := oldEPCmp.KCP.BandwidthMbps == cand.ep.KCP.BandwidthMbps &&
			oldEPCmp.KCP.MaxBandwidthMbps == cand.ep.KCP.MaxBandwidthMbps &&
			oldEPCmp.KCP.MaxDownBandwidthMbps == cand.ep.KCP.MaxDownBandwidthMbps &&
			oldEPCmp.KCP.MaxUpBandwidthMbps == cand.ep.KCP.MaxUpBandwidthMbps

		if sameTarget && sameInb && sameCore && sameStructKCP && sameBW {
			continue
		}

		// Case 1: Only bandwidth limits changed (zero stream drops).
		if sameTarget && sameInb && sameCore && sameStructKCP && !sameBW {
			r.stateMu.Lock()
			old.ep = cand.ep
			r.stateMu.Unlock()
			if oldPool != nil {
				oldPool.UpdateBandwidthLimits(cand.ep.KCP)
			}
			statsBWOnly++
			continue
		}

		// Case 2: Only inbound listeners changed (keep live tunnel pool untouched).
		if sameTarget && sameCore && sameStructKCP && !sameInb {
			if oldInb != nil {
				oldInb.stop()
			}
			newInb, err := startEndpointInboundsManaged(parentCtx, cand.ep, old.openStream, r.counters, r.logger, r.errCh, old.openDatagram)
			if err != nil {
				// Best-effort rollback so endpoint inbounds are not left stopped.
				if rbInb, rbErr := startEndpointInboundsManaged(parentCtx, old.ep, old.openStream, r.counters, r.logger, r.errCh, old.openDatagram); rbErr == nil {
					r.stateMu.Lock()
					old.inbounds = rbInb
					r.stateMu.Unlock()
				}
				return err
			}
			r.stateMu.Lock()
			old.ep = cand.ep
			old.inbounds = newInb
			r.stateMu.Unlock()
			if !sameBW && oldPool != nil {
				oldPool.UpdateBandwidthLimits(cand.ep.KCP)
			}
			statsInboundOnly++
			continue
		}

		// Case 3: Target/ports/PSK/TLS/Cipher/Transport changed, structural KCP intact -> graceful swap.
		wantFakeTCP := old.useFakeTCP
		if oldEP.ResolvedTransport() != cand.ep.ResolvedTransport() {
			wantFakeTCP = r.endpointUsesFakeTCP(cand)
		}
		needNewMux := wantFakeTCP && (!old.useFakeTCP || !sameTarget ||
			oldEP.Interface != cand.ep.Interface ||
			oldEP.LocalIP != cand.ep.LocalIP ||
			oldEP.GatewayMAC != cand.ep.GatewayMAC ||
			oldEP.VerifyChecksumEnabled() != cand.ep.VerifyChecksumEnabled())

		newMM := oldMM
		newEnv := oldEnv
		if !wantFakeTCP {
			newMM = nil
			newEnv = nil
			cand.useFakeTCP = false
		} else if needNewMux {
			cand.useFakeTCP = true
			if _, err := r.openSharedMuxGroups([]*resolvedClientEndpoint{cand}); err != nil {
				return err
			}
			wantFakeTCP = cand.useFakeTCP
			newMM = cand.mux
			newEnv = cand.env
		} else {
			cand.useFakeTCP = old.useFakeTCP
			cand.env = oldEnv
			cand.mux = oldMM
		}

		if sameStructKCP && oldPool != nil {
			r.stateMu.Lock()
			old.ep = cand.ep
			old.rawServerAddr = cand.rawServerAddr
			old.isDomain = cand.isDomain
			old.useFakeTCP = wantFakeTCP
			old.serverIP = cand.serverIP
			old.serverPort = cand.serverPort
			old.serverPorts = cand.serverPorts
			old.serverPortRanges = cand.serverPortRanges
			old.env = newEnv
			old.mux = newMM
			old.tlsOpts = crypto.TLSOptions{
				Enabled:     cand.ep.TLS.Enabled,
				SNI:         cand.ep.TLS.SNI,
				ALPN:        cand.ep.TLS.ALPN,
				Fingerprint: cand.ep.TLS.Fingerprint,
				Cipher:      cand.ep.Cipher,
			}
			r.stateMu.Unlock()

			newAddr := netip.AddrPortFrom(cand.serverIP, cand.serverPort).String()
			if old.useFakeTCP && newMM != nil && newEnv != nil {
				if cand.ep.ResolvedTransport() == "auto" {
					_ = oldPool.UpdateTransportTarget(newAddr, cand.serverPortRanges, cand.serverPort, r.buildClientDialer(old, newMM, newEnv, cand.serverIP), true)
				} else {
					newDialFn := makeDialFn(old, newMM, *newEnv, cand.serverIP, cand.serverPort)
					var dpFn tunnel.DialFakeTCPPortFunc
					if len(cand.serverPorts) > 1 {
						dpFn = makeDialPortFn(old, newMM, *newEnv, cand.serverIP)
					}
					_ = oldPool.UpdateTargetPortsGraceful(newAddr, cand.serverPorts, newDialFn, dpFn)
					oldPool.SetPortRanges(cand.serverPortRanges, cand.serverPort)
				}
			} else {
				dialer := r.buildUnprivilegedDialer(old, cand.serverIP)
				forceReconnect := !sameTarget || oldEP.PSK != cand.ep.PSK || oldEP.Cipher != cand.ep.Cipher || oldEP.ResolvedTransport() != cand.ep.ResolvedTransport()
				_ = oldPool.UpdateTransportTarget(newAddr, cand.serverPortRanges, cand.serverPort, dialer, forceReconnect)
			}
			if !sameBW {
				oldPool.UpdateBandwidthLimits(cand.ep.KCP)
			}
			if (needNewMux || !wantFakeTCP) && oldMM != nil && oldMM != newMM {
				deferredCloseMuxes = append(deferredCloseMuxes, oldMM)
			}
			if !sameInb {
				if oldInb != nil {
					oldInb.stop()
				}
				newInb, err := startEndpointInboundsManaged(parentCtx, cand.ep, old.openStream, r.counters, r.logger, r.errCh, old.openDatagram)
				if err != nil {
					if rbInb, rbErr := startEndpointInboundsManaged(parentCtx, old.ep, old.openStream, r.counters, r.logger, r.errCh, old.openDatagram); rbErr == nil {
						r.stateMu.Lock()
						old.inbounds = rbInb
						r.stateMu.Unlock()
					}
					return err
				}
				r.stateMu.Lock()
				old.inbounds = newInb
				r.stateMu.Unlock()
			}
			statsUpdated++
			continue
		}

		// Case 4: Structural KCP/pool change -> build new pool, swap poolPtr atomically, retire old pool.
		if err := r.initPool(cand); err != nil {
			if needNewMux && newMM != nil && newMM != oldMM {
				r.releaseManagedMux(newMM)
			}
			return err
		}
		if !sameInb {
			if oldInb != nil {
				oldInb.stop()
			}
			newInb, err := startEndpointInboundsManaged(parentCtx, cand.ep, old.openStream, r.counters, r.logger, r.errCh, old.openDatagram)
			if err != nil {
				_ = cand.currentPool().Close()
				if needNewMux && newMM != nil && newMM != oldMM {
					r.releaseManagedMux(newMM)
				}
				return err
			}
			r.stateMu.Lock()
			old.inbounds = newInb
			r.stateMu.Unlock()
		}
		r.stateMu.Lock()
		old.ep = cand.ep
		old.rawServerAddr = cand.rawServerAddr
		old.isDomain = cand.isDomain
		old.useFakeTCP = cand.useFakeTCP
		old.serverIP = cand.serverIP
		old.serverPort = cand.serverPort
		old.serverPorts = cand.serverPorts
		old.serverPortRanges = cand.serverPortRanges
		old.env = newEnv
		old.mux = newMM
		old.hooks = cand.hooks
		old.tlsOpts = cand.tlsOpts
		old.pool = cand.pool
		old.poolPtr.Store(cand.pool)
		r.stateMu.Unlock()
		if oldPool != nil {
			deferredClosePools = append(deferredClosePools, oldPool)
		}
		if (needNewMux || !wantFakeTCP) && oldMM != nil && oldMM != newMM {
			deferredCloseMuxes = append(deferredCloseMuxes, oldMM)
		}
		statsUpdated++
	}

	// Tear down removed endpoints.
	var removed []*resolvedClientEndpoint
	for _, old := range oldByName {
		if !matchedOld[old] {
			removed = append(removed, old)
		}
	}
	var removedPools []*tunnel.ClientPool
	var removedMuxes []*managedClientMux
	for _, rem := range removed {
		if rem.inbounds != nil {
			rem.inbounds.stop()
		}
		if p := rem.currentPool(); p != nil {
			removedPools = append(removedPools, p)
		}
		if rem.mux != nil {
			removedMuxes = append(removedMuxes, rem.mux)
		}
		statsRemoved++
	}
	_ = added

	r.stateMu.Lock()
	r.cfg = newCfg
	r.resolved = finalResolved
	r.resolvedAddrs = newAddrs
	r.hasDomainEndpoint = hasDomain
	finalTargets := r.buildAllFirewallTargetsLocked()
	r.stateMu.Unlock()

	if r.fwState != nil {
		if err := r.fwState.update(finalTargets); err != nil {
			r.logger.Printf("[reload] WARNING: firewall update failed: %v", err)
		}
	}
	r.updateClashProviderOnReload(parentCtx, newCfg, newAddrs)
	r.updateAutonomousOnReload(newCfg)
	r.ensureDNSWatcher(parentCtx)

	// Close removed pools asynchronously so a stalled/retrying old node never
	// blocks reload() or holds rebindMu while switching to the new node.
	for _, p := range removedPools {
		pool := p
		go func() { _ = pool.Close() }()
	}
	for _, mm := range removedMuxes {
		m := mm
		go func() { r.releaseManagedMux(m) }()
	}
	for _, p := range deferredClosePools {
		pool := p
		time.AfterFunc(2*time.Second, func() { _ = pool.Close() })
	}
	for _, mm := range deferredCloseMuxes {
		m := mm
		time.AfterFunc(10*time.Second, func() { r.releaseManagedMux(m) })
	}

	r.logger.Printf("[reload] diff applied: added=%d removed=%d updated=%d bw_only=%d inbound_only=%d",
		statsAdded, statsRemoved, statsUpdated, statsBWOnly, statsInboundOnly)
	return nil
}

func (r *clientRuntime) updateClashProviderOnReload(ctx context.Context, newCfg *config.Config, resolvedAddrs []string) {
	if newCfg.ClashProvider.Listen != r.clashListen {
		if r.clashCancel != nil {
			r.clashCancel()
			r.clashCancel = nil
		}
		r.clashSrv = nil
		r.clashListen = ""
		if newCfg.ClashProvider.Listen != "" {
			cctx, ccancel := context.WithCancel(ctx)
			ps, err := clash.StartProviderHTTP(cctx, newCfg.ClashProvider.Listen, newCfg, newCfg.ClashProvider.PublicHost)
			if err != nil {
				ccancel()
				r.logger.Printf("[reload] WARNING: start clash_provider failed: %v", err)
				return
			}
			ps.SetStatusProvider(r.buildStatusSnapshot)
			ps.SetDelayProber(r.probeEndpointByName)
			ps.SetReloadHandler(func() error {
				r.reloadConfig(ctx)
				return nil
			})
			r.clashSrv = ps
			r.clashCancel = ccancel
			r.clashListen = newCfg.ClashProvider.Listen
		}
	}
	if r.clashSrv != nil {
		if err := r.clashSrv.UpdateConfigWithIPs(newCfg, resolvedAddrs); err != nil {
			r.logger.Printf("[reload] update clash_provider failed: %v", err)
		}
	}
}
