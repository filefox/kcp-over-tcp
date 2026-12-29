package tunnel

// EndpointStatus captures a point-in-time read-only telemetry snapshot for a ClientPool.
type EndpointStatus struct {
	Name          string  `json:"name"`
	ServerAddr    string  `json:"server_addr"`
	ActivePort    uint16  `json:"active_port,omitempty"`
	ActivePipes   int     `json:"active_pipes"`
	HealthySlots  int     `json:"healthy_slots"`
	SRTTMs        int32   `json:"srtt_ms"`
	LossPct       float64 `json:"loss_pct"`
	TargetMbps    float64 `json:"target_mbps"`
	EffectiveMbps float64 `json:"effective_mbps"`
	WireMbps      float64 `json:"wire_mbps"`
	ActiveFECPct  int     `json:"active_fec_pct"`
	ParityShards  int     `json:"parity_shards"`
	Reinject      bool    `json:"reinject"`
	ElasticStripe bool    `json:"elastic_stripe"`
}

// Status returns a live telemetry snapshot of this pool suitable for JSON export.
func (p *ClientPool) Status() EndpointStatus {
	st := EndpointStatus{
		Name:          p.cfg.Name,
		ServerAddr:    p.currentServerAddr(),
		ActivePipes:   p.activeStripeConns(),
		Reinject:      p.stripeReinject.Load(),
		ElasticStripe: p.elasticStripeCap.Load(),
	}
	var bestSRTT int32
	var sumLoss float64
	var nSample int
	for _, slot := range p.slots {
		slot.mu.Lock()
		healthy := slot.isHealthyLocked()
		port := slot.port
		paced := slot.paced
		fc := slot.fakeConn
		ks := slot.kcpSess
		slot.mu.Unlock()
		if !healthy {
			continue
		}
		st.HealthySlots++
		if st.ActivePort == 0 && port != 0 {
			st.ActivePort = port
		}
		if paced != nil && fc != nil && fc.RemoteAddr() != nil {
			m := paced.PeerPipeMetrics(fc.RemoteAddr().String())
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
