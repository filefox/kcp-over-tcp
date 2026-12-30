package tunnel

import "kot/pkg/transport"

// EndpointStatus captures a point-in-time read-only telemetry snapshot for a ClientPool.
type EndpointStatus struct {
	Name           string  `json:"name"`
	ServerAddr     string  `json:"server_addr"`
	Transport      string  `json:"transport,omitempty"`
	TransportTier  int     `json:"transport_tier,omitempty"`
	ActivePort     uint16  `json:"active_port,omitempty"`
	ActivePipes    int     `json:"active_pipes"`
	HealthySlots   int     `json:"healthy_slots"`
	SRTTMs         int32   `json:"srtt_ms"`
	LossPct        float64 `json:"loss_pct"`
	TargetMbps     float64 `json:"target_mbps"`
	EffectiveMbps  float64 `json:"effective_mbps"`
	WireMbps       float64 `json:"wire_mbps"`
	ActiveFECPct   int     `json:"active_fec_pct"`
	ParityShards   int     `json:"parity_shards"`
	AdaptiveMTU    int     `json:"adaptive_mtu,omitempty"`
	NativeDatagram bool    `json:"native_datagram,omitempty"`
	Reinject       bool    `json:"reinject"`
	ElasticStripe  bool    `json:"elastic_stripe"`
}

// Status returns a live, non-blocking read-only telemetry snapshot of this pool
// suitable for JSON export and load-balancer scoring. Slots that are currently
// disconnected or mid-dial are skipped via atomic/TryLock checks so one dead
// endpoint can never stall status queries or sibling balancer failover.
func (p *ClientPool) Status() EndpointStatus {
	cfg := p.currentCfg()
	activePipes := max(int(p.curAutoStripe.Load()), 1)
	if !cfg.AutoStripeEnabled() && int(cfg.StripeConns) > 0 {
		activePipes = min(min(int(cfg.StripeConns), len(p.slots)), stripeMaxPipes)
	}
	st := EndpointStatus{
		Name:           cfg.Name,
		ServerAddr:     p.currentServerAddr(),
		ActivePipes:    activePipes,
		NativeDatagram: p.nativeDgramCap.Load(),
		Reinject:       p.stripeReinject.Load(),
		ElasticStripe:  p.elasticStripeCap.Load(),
	}
	var bestSRTT int32
	var sumLoss float64
	var nSample int
	for _, slot := range p.slots {
		if slot == nil || !slot.hasSession.Load() {
			continue
		}
		if !slot.mu.TryLock() {
			continue
		}
		healthy := slot.isHealthyLocked()
		port := slot.port
		paced := slot.paced
		ps := slot.pktSess
		caps := slot.caps
		ks := slot.kcpSess
		slot.mu.Unlock()
		if !healthy {
			continue
		}
		st.HealthySlots++
		if st.Transport == "" && caps.Name != "" {
			st.Transport = caps.Name
			st.TransportTier = transport.TierForName(caps.Name)
		}
		if st.ActivePort == 0 && port != 0 {
			st.ActivePort = port
		}
		if paced != nil && ps != nil && ps.RemoteAddr() != nil {
			m := paced.PeerPipeMetrics(ps.RemoteAddr().String())
			if am := paced.AdaptiveKCPMTU(ps.RemoteAddr()); am > 0 {
				st.AdaptiveMTU = am
			}
			if m.SRTTMs <= 0 && ks != nil {
				m.SRTTMs = ks.GetTelemetry().SRTTMs
			}
			if m.SRTTMs > 0 && (bestSRTT == 0 || m.SRTTMs < bestSRTT) {
				bestSRTT = m.SRTTMs
			}
			sumLoss += m.LossRate
			nSample++
			bs := paced.Stats()
			if bs.TargetMbps > st.TargetMbps {
				st.TargetMbps = bs.TargetMbps
			}
			if bs.EffectiveTargetMbps > st.EffectiveMbps {
				st.EffectiveMbps = bs.EffectiveTargetMbps
			}
			if bs.WireMbps > st.WireMbps {
				st.WireMbps = bs.WireMbps
			}
			if bs.ActiveFECPct > st.ActiveFECPct {
				st.ActiveFECPct = bs.ActiveFECPct
				st.ParityShards = bs.ActiveParityShards
			}
		}
	}
	st.SRTTMs = bestSRTT
	if nSample > 0 {
		st.LossPct = (sumLoss / float64(nSample)) * 100.0
	}
	return st
}
