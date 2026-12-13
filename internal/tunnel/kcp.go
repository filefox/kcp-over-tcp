package tunnel

import (
	"time"

	kcp "github.com/xtaci/kcp-go/v5"
	"github.com/xtaci/smux"

	"kcp-over-tcp/internal/config"
)

// ApplyKCPConfig applies preset nodelay parameters, MTU, and window sizes to a KCP session.
func ApplyKCPConfig(sess *kcp.UDPSession, cfg config.KCPConfig) {
	switch cfg.Mode {
	case "normal":
		sess.SetNoDelay(0, 40, 2, 1)
	case "fast":
		sess.SetNoDelay(0, 30, 2, 1)
	case "fast3":
		sess.SetNoDelay(1, 10, 2, 1)
	default: // fast2
		sess.SetNoDelay(1, 20, 2, 1)
	}
	sess.SetStreamMode(true)
	sess.SetWriteDelay(false)
	sess.SetACKNoDelay(true)
	if cfg.MTU > 0 {
		sess.SetMtu(cfg.MTU)
	}
	if cfg.SndWnd > 0 && cfg.RcvWnd > 0 {
		sess.SetWindowSize(cfg.SndWnd, cfg.RcvWnd)
	}
}

// NewSmuxConfig returns the smux v2 configuration used by both client and server.
func NewSmuxConfig() *smux.Config {
	cfg := smux.DefaultConfig()
	cfg.Version = 2
	cfg.KeepAliveInterval = 10 * time.Second
	cfg.KeepAliveTimeout = 30 * time.Second
	cfg.MaxReceiveBuffer = 16 * 1024 * 1024
	cfg.MaxStreamBuffer = 4 * 1024 * 1024
	return cfg
}
