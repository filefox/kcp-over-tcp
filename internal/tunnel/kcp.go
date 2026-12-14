package tunnel

import (
	"time"

	kcp "github.com/xtaci/kcp-go/v5"
	"github.com/xtaci/smux"

	"kcp-over-tcp/internal/config"
)

// ApplyKCPConfig applies preset nodelay parameters, optional fine-grained overrides,
// Brutal admission pacing, MTU, and window sizes to a KCP session.
func ApplyKCPConfig(sess *kcp.UDPSession, cfg config.KCPConfig) {
	var nodelay, interval, resend, nc int
	fecEnabled := cfg.DataShards > 0 && cfg.ParityShards > 0

	switch cfg.Mode {
	case "normal":
		nodelay, interval, resend, nc = 0, 40, 2, 1
	case "fast":
		nodelay, interval, resend, nc = 0, 30, 2, 1
	case "fast3":
		nodelay, interval, resend, nc = 1, 10, 2, 1
	case "brutal":
		// Brutal mode: crisp 10ms tick, no TCP-style cwnd halving (pacing is handled
		// smoothly at the wire layer by PacedPacketConn), and FEC-aware resend threshold
		// (resend=3 when FEC is active so parity shards recover loss before premature fast-resend).
		nodelay, interval, nc = 1, 10, 1
		if fecEnabled {
			resend = 3
		} else {
			resend = 2
		}
	default: // fast2
		nodelay, interval, resend, nc = 1, 20, 2, 1
	}

	if cfg.NoDelay != nil {
		nodelay = *cfg.NoDelay
	}
	if cfg.Interval > 0 {
		interval = cfg.Interval
	}
	if cfg.Resend != nil {
		resend = *cfg.Resend
	}
	if cfg.NC != nil {
		nc = *cfg.NC
	}
	sess.SetNoDelay(nodelay, interval, resend, nc)

	sess.SetStreamMode(true)
	sess.SetWriteDelay(false)
	// In brutal mode, coalesce ACKs per 10ms tick by default (packing ~55 ACKs per packet,
	// cutting reverse-path PPS by ~40x while adding <=5ms avg ACK latency).
	ackNoDelay := cfg.Mode != "brutal"
	if cfg.ACKNoDelay != nil {
		ackNoDelay = *cfg.ACKNoDelay
	}
	sess.SetACKNoDelay(ackNoDelay)

	if cfg.MTU > 0 {
		sess.SetMtu(cfg.MTU)
	}
	if cfg.SndWnd > 0 && cfg.RcvWnd > 0 {
		sess.SetWindowSize(cfg.SndWnd, cfg.RcvWnd)
	}

	// When Brutal target bandwidth is configured, apply application-layer admission
	// pacing slightly below wire drain rate (0.98x target goodput) so kcp-go's async
	// sender.queue stays near-empty (0ms internal queueing delay, preventing spurious RTOs),
	// while PacedPacketConn smoothly drains data + FEC + loss-compensated retransmits at 1.08x / (1-loss).
	if cfg.BandwidthMbps > 0 {
		appBps := float64(cfg.BandwidthMbps) * 1_000_000.0 / 8.0 * 0.98
		if appBps > float64(^uint32(0)) {
			appBps = float64(^uint32(0))
		}
		sess.SetRateLimit(uint32(appBps))
	}
}

// NewSmuxConfig returns the high-BDP smux v2 configuration used by both client and server.
func NewSmuxConfig() *smux.Config {
	cfg := smux.DefaultConfig()
	cfg.Version = 2
	cfg.KeepAliveInterval = 10 * time.Second
	cfg.KeepAliveTimeout = 30 * time.Second
	cfg.MaxFrameSize = 65535
	cfg.MaxReceiveBuffer = 32 * 1024 * 1024
	cfg.MaxStreamBuffer = 16 * 1024 * 1024
	return cfg
}
