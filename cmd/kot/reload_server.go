package main

import (
	"context"
	"fmt"
	"reflect"
	"runtime"
	"sort"

	"kot/internal/config"
	"kot/internal/crypto"
	"kot/internal/netbind"
	"kot/internal/nfqueue"
)

func sameUint16Slice(a, b []uint16) bool {
	if len(a) != len(b) {
		return false
	}
	ca := append([]uint16(nil), a...)
	cb := append([]uint16(nil), b...)
	sort.Slice(ca, func(i, j int) bool { return ca[i] < ca[j] })
	sort.Slice(cb, func(i, j int) bool { return cb[i] < cb[j] })
	for i := range ca {
		if ca[i] != cb[i] {
			return false
		}
	}
	return true
}

func samePortRanges(a, b []config.PortRange) bool {
	ca := config.CoalescePortRanges(a)
	cb := config.CoalescePortRanges(b)
	if len(ca) != len(cb) {
		return false
	}
	for i := range ca {
		if ca[i] != cb[i] {
			return false
		}
	}
	return true
}

func sameServerBandwidth(a, b config.KCPConfig) bool {
	return a.BandwidthMbps == b.BandwidthMbps &&
		a.MaxBandwidthMbps == b.MaxBandwidthMbps &&
		a.MaxDownBandwidthMbps == b.MaxDownBandwidthMbps &&
		a.MaxUpBandwidthMbps == b.MaxUpBandwidthMbps
}

func (sr *serverRuntime) reloadConfig(ctx context.Context) {
	if sr.cfgPath == "" {
		return
	}
	newCfg, err := config.Load(sr.cfgPath)
	if err != nil {
		sr.logger.Printf("[reload] load %s failed: %v", sr.cfgPath, err)
		return
	}
	if err := newCfg.Validate("server"); err != nil {
		sr.logger.Printf("[reload] validate %s failed: %v", sr.cfgPath, err)
		return
	}
	if err := sr.applyServerConfig(ctx, newCfg); err != nil {
		sr.logger.Printf("[reload] apply %s failed: %v", sr.cfgPath, err)
		return
	}
	sr.logger.Printf("[reload] reloaded server config %s successfully", sr.cfgPath)
}

func (sr *serverRuntime) applyServerConfig(ctx context.Context, newCfg *config.Config) error {
	sr.reloadMu.Lock()
	defer sr.reloadMu.Unlock()

	if err := newCfg.Validate("server"); err != nil {
		return err
	}
	if newCfg.OutboundInterface != "" {
		if err := netbind.ValidateInterface(newCfg.OutboundInterface); err != nil {
			return fmt.Errorf("invalid outbound_interface: %w", err)
		}
	}

	newListenIP, newListenRanges, err := newCfg.ResolvedListenAddrPortRanges()
	if err != nil {
		return fmt.Errorf("invalid listen config: %w", err)
	}
	newListenRanges = config.CoalescePortRanges(newListenRanges)

	var (
		newUseSharePort    bool
		newSharedRanges    []config.PortRange
		newDedicatedRanges []config.PortRange
	)
	if sr.detectListenersFn != nil && config.TotalPortsInRanges(newListenRanges) <= config.MaxListenPorts {
		_, newListenPorts, _ := newCfg.ResolvedListenAddrPorts()
		var sp, dp []uint16
		newUseSharePort, sp, dp = sr.splitPorts(newCfg, newListenPorts)
		for _, p := range sp {
			newSharedRanges = append(newSharedRanges, config.PortRange{Start: p, End: p})
		}
		for _, p := range dp {
			newDedicatedRanges = append(newDedicatedRanges, config.PortRange{Start: p, End: p})
		}
		newSharedRanges = config.CoalescePortRanges(newSharedRanges)
		newDedicatedRanges = config.CoalescePortRanges(newDedicatedRanges)
	} else {
		newUseSharePort, newSharedRanges, newDedicatedRanges = splitServerPortRanges(newCfg, newListenRanges, sr.logger)
	}
	newFakeTCPRanges := newListenRanges
	if sr.xhttpSrv != nil || sr.reservedXHTTP > 0 {
		_, newUseSharePort, newSharedRanges, newDedicatedRanges, newFakeTCPRanges, _ =
			planXHTTPPortCoexistence(newCfg, newListenRanges[0].Start, newUseSharePort, newSharedRanges, newDedicatedRanges, newListenRanges, runtime.GOOS == "linux", sr.logger)
	}
	newQueueNum := newCfg.ResolvedShareQueueNum()

	curListenRanges := sr.listenRanges
	if len(curListenRanges) == 0 && len(sr.listenPorts) > 0 {
		for _, p := range sr.listenPorts {
			curListenRanges = append(curListenRanges, config.PortRange{Start: p, End: p})
		}
	}
	curSharedRanges := sr.sharedRanges
	if len(curSharedRanges) == 0 && len(sr.sharedPorts) > 0 {
		for _, p := range sr.sharedPorts {
			curSharedRanges = append(curSharedRanges, config.PortRange{Start: p, End: p})
		}
	}

	bwChanged := !sameServerBandwidth(sr.cfg.KCP, newCfg.KCP)
	listenChanged := sr.srvConn != nil && (newListenIP != sr.listenIP ||
		!samePortRanges(newListenRanges, curListenRanges) ||
		newUseSharePort != sr.useSharePort ||
		!samePortRanges(newSharedRanges, curSharedRanges) ||
		newQueueNum != sr.queueNum)

	var oldDedHint, newDedHint []uint16
	if len(sr.dedicatedRanges) > 0 {
		oldDedHint = []uint16{sr.dedicatedRanges[0].Start}
	} else if len(sr.dedicatedPorts) > 0 {
		oldDedHint = sr.dedicatedPorts
	}
	if len(newDedicatedRanges) > 0 {
		newDedHint = []uint16{newDedicatedRanges[0].Start}
	}
	oldFallback := resolveFallbackAddr(sr.cfg, sr.useSharePort, oldDedHint)
	newFallback := resolveFallbackAddr(newCfg, newUseSharePort, newDedHint)
	rtChanged := sr.cfg.PSK != newCfg.PSK ||
		sr.cfg.Cipher != newCfg.Cipher ||
		!reflect.DeepEqual(sr.cfg.UDP, newCfg.UDP) ||
		!reflect.DeepEqual(sr.cfg.XHTTP, newCfg.XHTTP) ||
		!reflect.DeepEqual(sr.cfg.TLS, newCfg.TLS) ||
		oldFallback != newFallback ||
		sr.cfg.OutboundInterface != newCfg.OutboundInterface

	var changes []string

	// 1. Hot-update listen ports / RawLink / firewall (Make-Before-Break).
	if listenChanged {
		var newNFQ *nfqueue.Queue
		var newNFQCancel context.CancelFunc
		needNewNFQ := newUseSharePort && (sr.nfq == nil || newQueueNum != sr.queueNum)
		if needNewNFQ {
			q, err := sr.openNFQ(newQueueNum)
			if err != nil {
				return fmt.Errorf("open nfqueue %d failed: %w", newQueueNum, err)
			}
			newNFQ = q
		}
		primaryPort := newListenRanges[0].Start
		env, spec, _, err := discoverServerLinkSpecWithFn(sr.discoverEnv, newCfg, newListenIP, []uint16{primaryPort}, newUseSharePort, newQueueNum, sr.logger)
		if err != nil {
			if newNFQ != nil {
				_ = newNFQ.Close()
			}
			return err
		}
		spec.Ports = nil
		spec.PortRanges = toRawPortRanges(newFakeTCPRanges)
		newLink, err := sr.openLive(env.InterfaceName, spec)
		if err != nil {
			if newNFQ != nil {
				_ = newNFQ.Close()
			}
			return fmt.Errorf("open rawlink failed: %w", err)
		}

		activeNFQ := sr.nfq
		if newNFQ != nil {
			activeNFQ = newNFQ
		} else if !newUseSharePort {
			activeNFQ = nil
		}
		var shareVerdict func(uint32, uint32, uint32)
		if activeNFQ != nil {
			nfqRef := activeNFQ
			shareVerdict = func(id, verdict, mark uint32) {
				_ = nfqRef.Verdict(id, verdict, mark)
			}
		}

		hasDynHijack := false
		if sr.fwState != nil {
			hasDynHijack = sr.fwState.updateRanges(newListenIP.String(), newSharedRanges, newDedicatedRanges, newQueueNum)
		}

		// Swap RawLink + port ranges config BEFORE retiring old NFQUEUE loop.
		sr.srvConn.SwapListenRangesConfig(newLink, nil, toRawPortRanges(newFakeTCPRanges), nil, toRawPortRanges(newSharedRanges), newUseSharePort, newUseSharePort && hasDynHijack, shareVerdict)
		sr.activeLink = newLink

		if newNFQ != nil {
			oldNFQ := sr.nfq
			oldCancel := sr.nfqCancel
			nctx, ncancel := context.WithCancel(ctx)
			newNFQCancel = ncancel
			sr.nfq = newNFQ
			sr.nfqCancel = newNFQCancel
			go runNFQueueLoop(nctx, newNFQ, sr.srvConn, sr.logger)
			if oldCancel != nil {
				oldCancel()
			}
			if oldNFQ != nil {
				_ = oldNFQ.Close()
			}
		} else if !newUseSharePort && sr.nfq != nil {
			if sr.nfqCancel != nil {
				sr.nfqCancel()
				sr.nfqCancel = nil
			}
			_ = sr.nfq.Close()
			sr.nfq = nil
		}

		sr.env = env
		sr.listenIP = newListenIP
		sr.listenRanges = newListenRanges
		sr.listenPorts = nil
		sr.useSharePort = newUseSharePort
		sr.sharedRanges = newSharedRanges
		sr.sharedPorts = nil
		sr.dedicatedRanges = newDedicatedRanges
		sr.dedicatedPorts = nil
		sr.queueNum = newQueueNum
		changes = append(changes, fmt.Sprintf("listen_ranges=%v share_port=%v", newListenRanges, newUseSharePort))
	}

	// 2. Hot-update bandwidth ceilings across all active tunnel servers.
	if bwChanged {
		if sr.tunSrv != nil {
			sr.tunSrv.UpdateBandwidthConfig(newCfg.KCP)
		}
		if sr.udpTunSrv != nil {
			sr.udpTunSrv.UpdateBandwidthConfig(newCfg.KCP)
		}
		if sr.streamTunSrv != nil {
			sr.streamTunSrv.UpdateBandwidthConfig(newCfg.KCP)
		}
		changes = append(changes, fmt.Sprintf("bw=%d max=%d down=%d up=%d",
			newCfg.KCP.BandwidthMbps, newCfg.KCP.MaxBandwidthMbps, newCfg.KCP.MaxDownBandwidthMbps, newCfg.KCP.MaxUpBandwidthMbps))
	}

	// 3. Hot-update PSK / cipher / TLS / obfs / fallback / outbound_interface.
	if rtChanged {
		if sr.srvConn != nil {
			tlsOpts := crypto.TLSOptions{
				Enabled:     newCfg.TLS.Enabled,
				ServerNames: newCfg.TLS.ServerNames,
				Cipher:      newCfg.Cipher,
			}
			sr.srvConn.UpdateRuntimeConfig([]byte(newCfg.PSK), newCfg.Cipher, tlsOpts, newFallback, newCfg.OutboundInterface)
			if newCfg.TLS.Enabled && (!reflect.DeepEqual(sr.cfg.TLS.ServerNames, newCfg.TLS.ServerNames) || oldFallback != newFallback) {
				var sharedHint []uint16
				if len(sr.sharedRanges) > 0 {
					sharedHint = []uint16{sr.sharedRanges[0].Start}
				}
				startTLSProfileProbe(ctx, newCfg, sr.env, sharedHint, sr.useSharePort, newFallback, sr.srvConn, sr.logger)
			}
		}
		if sr.udpConn != nil {
			sr.udpConn.UpdateRuntimeConfig([]byte(newCfg.PSK), newCfg.Cipher, effectiveServerUDPObfs(newCfg), newCfg.UDP.MasqueradeAddr)
		}
		if sr.xhttpSrv != nil {
			sr.xhttpSrv.UpdateRuntimeConfig([]byte(newCfg.PSK), newCfg.Cipher, newCfg.XHTTP.Path, newCfg.TLS.FallbackAddr)
		}
		sr.setOutboundInterface(newCfg.OutboundInterface)
		changes = append(changes, "runtime(psk/cipher/tls/fallback/obfs)")
	}

	sr.cfg = newCfg
	if len(changes) == 0 {
		sr.logger.Printf("[reload] server config unchanged")
	} else {
		sr.logger.Printf("[reload] server applied changes: %v", changes)
	}
	return nil
}
