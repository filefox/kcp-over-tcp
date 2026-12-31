package main

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"kot/internal/config"
	"kot/internal/faketcp"
	"kot/internal/rawlink"
	"kot/internal/tunnel"
)

var (
	muxRebuildTimeoutThreshold int32 = 2
	muxRebuildCooldown               = 15 * time.Second
	muxDeadRebuildMinInterval        = 2 * time.Second
	muxAliveRXGrace                  = 5 * time.Second
)

func (r *clientRuntime) attachMuxRecovery(mm *managedClientMux) {
	if mm == nil || mm.mux == nil {
		return
	}
	mm.mux.SetOnDead(func(err error) {
		r.scheduleMuxRebuild(mm, fmt.Sprintf("readLoop exited: %v", err), true)
	})
	handleResult := func(epName string, err error) {
		if err == nil {
			mm.consecTimeouts.Store(0)
			mm.timeoutMu.Lock()
			clear(mm.failedEndpoints)
			mm.timeoutMu.Unlock()
			return
		}
		// Caller-canceled dials (e.g. Happy Eyeballs canceling a slower Fake-TCP
		// race when UDP/XHTTP won) do not indicate a dead local rawlink handle.
		if errors.Is(err, context.Canceled) {
			return
		}
		if errors.Is(err, faketcp.ErrSYNACKTimeout) {
			// If the shared mux is still receiving valid packets for registered
			// endpoints, the local rawlink is alive; a timeout reflects a slow or
			// unreachable remote VPS, not a dead capture handle.
			if lastRx := mm.mux.LastRxTime(); !lastRx.IsZero() && time.Since(lastRx) < muxAliveRXGrace {
				mm.consecTimeouts.Store(0)
				mm.timeoutMu.Lock()
				clear(mm.failedEndpoints)
				mm.timeoutMu.Unlock()
				return
			}
			n := mm.consecTimeouts.Add(1)
			// Multi-node isolation: when multiple endpoints share one rawlink mux,
			// repeated timeouts from a SINGLE unreachable VPS must NOT trigger a
			// mux rebuild that tears down healthy/idle sibling endpoints. Require
			// at least 2 distinct endpoints to time out before blaming the shared NIC.
			r.muxMu.Lock()
			sharedRefs := mm.refs
			r.muxMu.Unlock()
			if sharedRefs >= 2 && epName != "" {
				mm.timeoutMu.Lock()
				if mm.failedEndpoints == nil {
					mm.failedEndpoints = make(map[string]int32)
				}
				mm.failedEndpoints[epName]++
				distinct := len(mm.failedEndpoints)
				mm.timeoutMu.Unlock()
				if distinct < 2 {
					return
				}
			}
			if n >= muxRebuildTimeoutThreshold {
				r.scheduleMuxRebuild(mm, fmt.Sprintf("consecutive SYN-ACK timeouts (%d): %v", n, err), false)
			}
			return
		}
		// Only treat a dial failure as a dead shared mux when the mux itself is
		// actually closed; single-connection ErrConnClosed/ErrPeerReset must not
		// tear down healthy sibling endpoints sharing the same rawlink.
		if mm.mux.IsClosed() && !r.shuttingDown.Load() {
			r.scheduleMuxRebuild(mm, fmt.Sprintf("mux closed: %v", err), true)
		}
	}
	mm.onEndpointDialResult = handleResult
	mm.onDialResult = func(err error) { handleResult("", err) }
}

func (r *clientRuntime) scheduleMuxRebuild(oldMM *managedClientMux, reason string, isDead bool) {
	if oldMM == nil || r.shuttingDown.Load() {
		return
	}
	if r.rootCtx != nil && r.rootCtx.Err() != nil {
		return
	}
	nowNs := time.Now().UnixNano()
	if isDead {
		if last := oldMM.lastRebuildNs.Load(); last > 0 && nowNs-last < int64(muxDeadRebuildMinInterval) {
			wait := time.Duration(int64(muxDeadRebuildMinInterval) - (nowNs - last))
			time.AfterFunc(wait+10*time.Millisecond, func() {
				r.scheduleMuxRebuild(oldMM, reason+" (deferred)", true)
			})
			return
		}
	} else {
		if last := oldMM.lastRebuildNs.Load(); last > 0 && nowNs-last < int64(muxRebuildCooldown) {
			return
		}
	}
	if !oldMM.rebuilding.CompareAndSwap(false, true) {
		if isDead {
			// Single-shot SetOnDead collided with an in-flight rebuild: retry shortly
			// so recovery is never silently dropped if the in-flight rebuild fails.
			time.AfterFunc(muxDeadRebuildMinInterval, func() {
				r.scheduleMuxRebuild(oldMM, reason+" (retry)", true)
			})
		}
		return
	}
	ctx := r.rootCtx
	if ctx == nil {
		ctx = context.Background()
	}
	go func() {
		defer oldMM.rebuilding.Store(false)
		r.rebuildManagedMux(ctx, oldMM, reason, isDead)
	}()
}

func (r *clientRuntime) rebuildManagedMux(ctx context.Context, oldMM *managedClientMux, reason string, isDead bool) {
	r.rebindMu.Lock()
	defer r.rebindMu.Unlock()

	if r.shuttingDown.Load() || ctx.Err() != nil {
		return
	}
	nowNs := time.Now().UnixNano()
	if isDead {
		if last := oldMM.lastRebuildNs.Load(); last > 0 && nowNs-last < int64(muxDeadRebuildMinInterval) {
			return
		}
	} else if last := oldMM.lastRebuildNs.Load(); last > 0 && nowNs-last < int64(muxRebuildCooldown) {
		return
	}

	r.stateMu.RLock()
	var affected []*resolvedClientEndpoint
	for _, item := range r.resolved {
		if item != nil && item.useFakeTCP && item.mux == oldMM {
			affected = append(affected, item)
		}
	}
	r.stateMu.RUnlock()
	if len(affected) == 0 {
		return
	}

	savedEnvs := make([]*rawlink.NetEnv, len(affected))
	savedMuxes := make([]*managedClientMux, len(affected))
	savedFakeTCP := make([]bool, len(affected))
	epNames := make([]string, len(affected))
	for i, item := range affected {
		r.stateMu.RLock()
		oldEnv := item.env
		oldMux := item.mux
		oldFake := item.useFakeTCP
		ep := item.ep
		serverIP := item.serverIP
		r.stateMu.RUnlock()
		savedEnvs[i] = oldEnv
		savedMuxes[i] = oldMux
		savedFakeTCP[i] = oldFake
		epNames[i] = ep.Name
		if env, err := r.discoverNetEnv(serverIP, ep.Interface, ep.LocalIP, ep.GatewayMAC); err == nil && env != nil {
			r.stateMu.Lock()
			item.env = env
			r.stateMu.Unlock()
		}
	}

	created, err := r.openSharedMuxGroups(affected)
	if err != nil {
		for i, item := range affected {
			r.stateMu.Lock()
			item.env = savedEnvs[i]
			item.mux = savedMuxes[i]
			item.useFakeTCP = savedFakeTCP[i]
			r.stateMu.Unlock()
		}
		oldMM.lastRebuildNs.Store(time.Now().UnixNano())
		if !isDead {
			r.lastMuxRebuildNs.Store(time.Now().UnixNano())
		}
		r.logger.Printf("[mux-recover] failed to rebuild rawlink+mux (reason=%s, endpoints=%v): %v", reason, epNames, err)
		return
	}

	stamp := time.Now().UnixNano()
	oldMM.lastRebuildNs.Store(stamp)
	if !isDead {
		r.lastMuxRebuildNs.Store(stamp)
	}
	oldMM.consecTimeouts.Store(0)
	oldMM.timeoutMu.Lock()
	clear(oldMM.failedEndpoints)
	oldMM.timeoutMu.Unlock()

	for _, item := range affected {
		r.stateMu.Lock()
		stillFakeTCP := item.useFakeTCP
		newMM := item.mux
		newEnv := item.env
		serverIP := item.serverIP
		serverPort := item.serverPort
		serverPorts := append([]uint16(nil), item.serverPorts...)
		ranges := append([]config.PortRange(nil), item.serverPortRanges...)
		pool := item.currentPool()
		if !stillFakeTCP && item.mux == oldMM {
			item.mux = nil
		}
		r.stateMu.Unlock()

		if !stillFakeTCP {
			if pool != nil {
				newAddr := netip.AddrPortFrom(serverIP, serverPort).String()
				if err := pool.RebindTransportLocalNetwork(newAddr, ranges, serverPort, r.buildUnprivilegedDialer(item, serverIP), true); err != nil {
					r.logger.Printf("[%s][mux-recover] zero-priv fallback rebind warning: %v", item.ep.Name, err)
				}
			}
			r.releaseManagedMux(oldMM)
			continue
		}
		if newMM == oldMM {
			continue
		}

		newAddr := netip.AddrPortFrom(serverIP, serverPort).String()
		if pool != nil && newEnv != nil {
			if item.ep.ResolvedTransport() == "auto" {
				if err := pool.RebindTransportLocalNetwork(newAddr, ranges, serverPort, r.buildClientDialer(item, newMM, newEnv, serverIP), true); err != nil {
					r.logger.Printf("[%s][mux-recover] pool rebind warning: %v", item.ep.Name, err)
				}
			} else {
				newDialFn := makeDialFn(item, newMM, *newEnv, serverIP, serverPort)
				var dpFn tunnel.DialFakeTCPPortFunc
				if len(serverPorts) > 1 {
					dpFn = makeDialPortFn(item, newMM, *newEnv, serverIP)
				}
				if err := pool.RebindLocalNetwork(newAddr, serverPorts, newDialFn, dpFn, true); err != nil {
					r.logger.Printf("[%s][mux-recover] pool rebind warning: %v", item.ep.Name, err)
				}
			}
		}
		r.releaseManagedMux(oldMM)
	}

	r.logger.Printf("[mux-recover] rebuilt rawlink+mux (reason=%s, groups=%d, endpoints=%v)", reason, len(created), epNames)
}
