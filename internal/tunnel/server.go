package tunnel

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	kcp "github.com/xtaci/kcp-go/v5"
	"github.com/xtaci/smux"

	"kot/internal/config"
	"kot/pkg/transport"
)

var (
	serverDeadNoRx       = 35 * time.Second
	serverSilentDeadNoRx = 70 * time.Second
)

type Server struct {
	conn     transport.ServerPacketConn
	cfgMu    sync.RWMutex
	cfg      *config.Config
	handler  func(stream net.Conn)
	listener      *kcp.Listener
	paced         *PacedPacketConn
	streamMetrics *StreamMetricsTracker
	stripes       *stripeHub
	natTable      *datagramNATTable

	capsMu         sync.RWMutex
	hostReinject   map[string]bool
	peerClientKeys map[string]string

	sessMu   sync.Mutex
	sessions map[string]*kcp.UDPSession

	outboundIfaceFn func() string

	closeMu sync.Mutex
	closed  bool
}

func NewServer(conn transport.ServerPacketConn, cfg *config.Config, handler func(stream net.Conn)) (*Server, error) {
	if cfg == nil || handler == nil {
		return nil, errors.New("cfg and handler are required")
	}
	srv := &Server{
		conn:           conn,
		cfg:            cfg,
		handler:        handler,
		streamMetrics:  NewStreamMetricsTracker(),
		stripes:        newStripeHub(),
		hostReinject:   make(map[string]bool),
		peerClientKeys: make(map[string]string),
		sessions:       make(map[string]*kcp.UDPSession),
	}
	if conn != nil {
		// Built-in kcp-go BlockCrypt is explicitly disabled (nil); AEAD runs inside the transport.
		pktConn := WrapBrutalPacketConn(conn, cfg.KCP)
		paced, _ := pktConn.(*PacedPacketConn)
		lis, err := kcp.ServeConn(nil, cfg.KCP.DataShards, cfg.KCP.ParityShards, pktConn)
		if err != nil {
			return nil, err
		}
		srv.listener = lis
		srv.paced = paced
		conn.SetPeerCloseHandler(srv.closePeerSession)
	}
	return srv, nil
}

// ShareStripeHub binds s to share primary's striped-stream rendezvous hub so
// multi-pipe flows whose pipes arrive across co-hosted transports (e.g.
// Fake-TCP + UDP/H3-Masquerade during a client tier transition) still bond
// cleanly instead of timing out as orphaned pipes. Must be called before Serve.
func (s *Server) ShareStripeHub(primary *Server) {
	if s == nil || primary == nil || s == primary || primary.stripes == nil {
		return
	}
	old := s.stripes
	s.stripes = primary.stripes
	if old != nil && old != primary.stripes {
		old.close()
	}
}

// SetOutboundInterfaceProvider registers a dynamic lookup for the egress interface
// used by Full-Cone NAT UDP sockets (enabling zero-downtime hot reload).
func (s *Server) SetOutboundInterfaceProvider(fn func() string) {
	s.capsMu.Lock()
	s.outboundIfaceFn = fn
	s.capsMu.Unlock()
}

func (s *Server) currentOutboundIface() string {
	s.capsMu.RLock()
	fn := s.outboundIfaceFn
	s.capsMu.RUnlock()
	if fn != nil {
		return fn()
	}
	s.cfgMu.RLock()
	iface := s.cfg.OutboundInterface
	s.cfgMu.RUnlock()
	return iface
}

// AttachDatagramHandler binds native zero-HoL datagram relay (Full-Cone NAT) and
// size-probe echo handling to conn (useful when a single Server handles multiple
// packet transports such as Fake-TCP and UDP/H3-Masquerade simultaneously).
func (s *Server) AttachPacketTransport(ctx context.Context, conn transport.ServerPacketConn) {
	if conn == nil {
		return
	}
	s.cfgMu.RLock()
	dgCfg := s.cfg.Datagram
	s.cfgMu.RUnlock()
	s.capsMu.Lock()
	if s.natTable == nil {
		s.natTable = newDatagramNATTable(
			ctx,
			s.currentOutboundIface,
			dgCfg.NATTimeout,
			dgCfg.FEC,
			func(addr net.Addr) float64 {
				if s.paced == nil {
					return 0
				}
				return s.paced.EffectiveRawLoss(addr)
			},
			handleServerSizeProbe,
		)
	}
	nt := s.natTable
	s.capsMu.Unlock()
	conn.SetDatagramHandler(func(addr net.Addr, frameKind byte, payload []byte) {
		ck := s.clientKeyForAddr(addr)
		nt.HandleIncoming(ck, conn, addr, frameKind, payload)
	})
}

func (s *Server) clientKeyForAddr(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	s.capsMu.RLock()
	ck := s.peerClientKeys[addr.String()]
	s.capsMu.RUnlock()
	if ck != "" {
		return ck
	}
	return hostKey(addr)
}

// ServeStreamListener accepts authenticated reliable ordered streams (such as
// Tier-3 XHTTP), bypassing KCP and FEC completely and multiplexing smux directly.
func (s *Server) ServeStreamListener(ctx context.Context, ln net.Listener) error {
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	for {
		c, err := ln.Accept()
		if err != nil {
			s.closeMu.Lock()
			closed := s.closed
			s.closeMu.Unlock()
			if closed || ctx.Err() != nil {
				return nil
			}
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				time.Sleep(10 * time.Millisecond)
				continue
			}
			return err
		}
		go s.serveReliableStream(ctx, c)
	}
}

func (s *Server) serveReliableStream(ctx context.Context, c net.Conn) {
	var (
		wrappedConn net.Conn = c
		streamSess  transport.StreamSession
	)
	if s.streamMetrics != nil {
		wrappedConn, streamSess = s.streamMetrics.WrapConn(hostKey(c.RemoteAddr()), c, 50*time.Millisecond)
	}
	defer wrappedConn.Close()
	smuxSess, err := smux.Server(wrappedConn, NewStreamSmuxConfig())
	if err != nil {
		return
	}
	defer smuxSess.Close()
	go func() {
		select {
		case <-ctx.Done():
			_ = smuxSess.Close()
		case <-smuxSess.CloseChan():
		}
	}()
	var loadFn func() int
	var metricFn func() PipeMetrics
	if s.streamMetrics != nil && streamSess != nil {
		loadFn, metricFn = s.streamMetrics.PipeCallbacks(streamSess, smuxSess)
	}
	for {
		stream, err := smuxSess.AcceptStream()
		if err != nil {
			return
		}
		go s.dispatchStream(stream, c.RemoteAddr(), nil, loadFn, metricFn)
	}
}

func (s *Server) closePeerSession(addr net.Addr) {
	if addr == nil {
		return
	}
	k := addr.String()
	s.sessMu.Lock()
	sess := s.sessions[k]
	if sess != nil {
		delete(s.sessions, k)
	}
	s.sessMu.Unlock()
	if sess != nil {
		_ = sess.Close()
	}
}

func (s *Server) setPeerClientKey(addr net.Addr, clientKey string) {
	if addr == nil || clientKey == "" {
		return
	}
	s.capsMu.Lock()
	s.peerClientKeys[addr.String()] = clientKey
	s.capsMu.Unlock()
}

func (s *Server) clientKeyLocked(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	if ck := s.peerClientKeys[addr.String()]; ck != "" {
		return ck
	}
	return hostKey(addr)
}

func (s *Server) setHostReinject(addr net.Addr, enable bool) {
	s.capsMu.Lock()
	hk := s.clientKeyLocked(addr)
	s.hostReinject[hk] = enable
	s.capsMu.Unlock()
}

func (s *Server) hostReinjectEnabled(addr net.Addr) bool {
	if addr == nil {
		return false
	}
	s.capsMu.RLock()
	hk := s.peerClientKeys[addr.String()]
	if hk == "" {
		hk = hostKey(addr)
	}
	ok := s.hostReinject[hk]
	s.capsMu.RUnlock()
	return ok
}

func (s *Server) currentKCPConfig() config.KCPConfig {
	s.cfgMu.RLock()
	k := s.cfg.KCP
	s.cfgMu.RUnlock()
	return k
}

// UpdateBandwidthConfig hot-updates bandwidth ceilings for existing and future
// KCP sessions without tearing down active tunnels.
func (s *Server) UpdateBandwidthConfig(kcpCfg config.KCPConfig) {
	s.cfgMu.Lock()
	cp := *s.cfg
	cp.KCP.BandwidthMbps = kcpCfg.BandwidthMbps
	cp.KCP.MaxBandwidthMbps = kcpCfg.MaxBandwidthMbps
	cp.KCP.MaxDownBandwidthMbps = kcpCfg.MaxDownBandwidthMbps
	cp.KCP.MaxUpBandwidthMbps = kcpCfg.MaxUpBandwidthMbps
	s.cfg = &cp
	s.cfgMu.Unlock()
	if s.paced != nil {
		s.paced.UpdateGlobalLimits(cp.KCP)
	}
}

// SetFECLogger attaches an optional logger for adaptive FEC state transitions.
func (s *Server) SetFECLogger(fn func(string, ...any)) {
	if s.paced != nil {
		s.paced.SetLogf(fn)
	}
}

func (s *Server) closeOnContextDone(ctx context.Context) {
	<-ctx.Done()
	_ = s.Close()
}

// Serve accepts incoming KCP sessions until ctx is canceled or the server is closed.
// For stream-only servers (created with conn == nil), Serve waits until ctx is canceled.
func (s *Server) Serve(ctx context.Context) error {
	if s.conn == nil || s.listener == nil {
		<-ctx.Done()
		_ = s.Close()
		return nil
	}
	s.AttachPacketTransport(ctx, s.conn)
	go s.closeOnContextDone(ctx)

	for {
		kcpSess, err := s.listener.AcceptKCP()
		if err != nil {
			s.closeMu.Lock()
			closed := s.closed
			s.closeMu.Unlock()
			if closed || ctx.Err() != nil {
				return nil
			}
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				time.Sleep(10 * time.Millisecond)
				continue
			}
			return err
		}
		kcpCfg := s.currentKCPConfig()
		ApplyKCPConfig(kcpSess, kcpCfg)
		fecOn := kcpCfg.DataShards > 0 && kcpCfg.ParityShards > 0
		if safeMTU := s.conn.SafeKCPMTU(kcpSess.RemoteAddr(), fecOn); safeMTU > 0 && (kcpCfg.MTU == 0 || safeMTU < kcpCfg.MTU) {
			kcpSess.SetMtu(safeMTU)
		}
		go s.serveSession(ctx, kcpSess)
	}
}

func (s *Server) registerSession(sessKey string, kcpSess *kcp.UDPSession) {
	s.sessMu.Lock()
	prev := s.sessions[sessKey]
	s.sessions[sessKey] = kcpSess
	s.sessMu.Unlock()
	if prev != nil && prev != kcpSess {
		_ = prev.Close()
	}
}

func (s *Server) unregisterSession(sessKey string, kcpSess *kcp.UDPSession) {
	s.sessMu.Lock()
	if s.sessions[sessKey] == kcpSess {
		delete(s.sessions, sessKey)
	}
	s.sessMu.Unlock()
	s.capsMu.Lock()
	delete(s.peerClientKeys, sessKey)
	s.capsMu.Unlock()
}

func (s *Server) monitorSessionLiveness(ctx context.Context, peerAddr net.Addr, kcpSess *kcp.UDPSession, smuxSess *smux.Session) {
	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()
	createdAt := time.Now()
	for {
		select {
		case <-ctx.Done():
			_ = smuxSess.Close()
			return
		case <-smuxSess.CloseChan():
			return
		case now := <-ticker.C:
			if peerAddr == nil {
				continue
			}
			lastRx := s.conn.PeerLastAuthRxNano(peerAddr)
			if lastRx <= 0 {
				if now.Sub(createdAt) >= serverSilentDeadNoRx {
					_ = smuxSess.Close()
					return
				}
				continue
			}
			noRx := time.Duration(now.UnixNano() - lastRx)
			if noRx < serverDeadNoRx {
				continue
			}
			tm := kcpSess.GetTelemetry()
			if tm.DeadLink || (tm.InFlight > 0 && tm.MaxXmit >= 12) || noRx >= serverSilentDeadNoRx {
				_ = smuxSess.Close()
				_ = kcpSess.Close()
				s.conn.ClosePeer(peerAddr)
				return
			}
		}
	}
}

func (s *Server) serveSession(ctx context.Context, kcpSess *kcp.UDPSession) {
	defer kcpSess.Close()
	peerAddr := kcpSess.RemoteAddr()
	if peerAddr != nil {
		sessKey := peerAddr.String()
		s.registerSession(sessKey, kcpSess)
		defer s.unregisterSession(sessKey, kcpSess)
	}
	if s.paced != nil && peerAddr != nil {
		s.paced.RegisterKCPSession(peerAddr, kcpSess)
		s.paced.AttachSessionOOB(peerAddr, kcpSess)
		defer s.paced.UnregisterKCPSession(peerAddr, kcpSess)
	}
	smuxSess, err := smux.Server(kcpSess, NewSmuxConfig(s.conn.PeerIsTLSMode(peerAddr)))
	if err != nil {
		return
	}
	defer smuxSess.Close()

	go s.monitorSessionLiveness(ctx, peerAddr, kcpSess, smuxSess)

	loadFn, metricFn := s.paced.PipeCallbacks(peerAddr)
	for {
		stream, err := smuxSess.AcceptStream()
		if err != nil {
			return
		}
		go s.dispatchStream(stream, peerAddr, kcpSess, loadFn, metricFn)
	}
}

func (s *Server) dispatchStream(stream net.Conn, peerAddr net.Addr, kcpSess *kcp.UDPSession, loadFn func() int, metricFn func() PipeMetrics) {
	var first [1]byte
	for {
		if _, err := io.ReadFull(stream, first[:]); err != nil {
			_ = stream.Close()
			return
		}
		if first[0] == WarmStreamMagic {
			// Acknowledge warm probe so smux v2 immediately emits cmdUPD(32 MiB)
			// without invoking s.handler until real stream magic arrives.
			if _, err := stream.Write([]byte{0x00}); err != nil {
				_ = stream.Close()
				return
			}
			continue
		}
		break
	}
	if first[0] == CtrlMagic {
		s.handleCtrlStream(stream, peerAddr, kcpSess)
		return
	}
	if first[0] == StripeJoinMagic {
		flowID, err := readStripeJoinHeaderRest(stream)
		if err != nil || !s.stripes.joinPipe(flowID, stream, loadFn, metricFn) {
			_ = stream.Close()
		}
		return
	}
	if first[0] == StripeMagic {
		flowID, count, idx, err := readStripePipeHeaderRest(stream)
		if err != nil {
			_ = stream.Close()
			return
		}
		if bonded := s.stripes.addPipe(flowID, count, idx, stream, loadFn, metricFn); bonded != nil {
			if s.hostReinjectEnabled(peerAddr) {
				if kcpSess != nil && s.paced != nil && peerAddr != nil {
					pa := peerAddr
					paced := s.paced
					bonded.SetReinjectPolicy(func() (bool, time.Duration) {
						return paced.ReinjectPolicy(pa)
					})
					bonded.SetInteractiveDupPolicy(func() bool {
						return paced.InteractiveDupPolicy(pa)
					})
				}
				bonded.SetReinject(true)
			}
			s.handler(bonded)
		}
		return
	}
	s.handler(&prefixConn{Conn: stream, first: first[0]})
}

func (s *Server) Close() error {
	s.closeMu.Lock()
	if s.closed {
		s.closeMu.Unlock()
		return nil
	}
	s.closed = true
	s.closeMu.Unlock()
	s.capsMu.Lock()
	nt := s.natTable
	s.natTable = nil
	s.capsMu.Unlock()
	if nt != nil {
		nt.Close()
	}
	if s.stripes != nil {
		s.stripes.close()
	}
	var err1, err2 error
	if s.listener != nil {
		err1 = s.listener.Close()
	}
	if s.conn != nil {
		err2 = s.conn.Close()
	}
	if s.paced != nil {
		s.paced.stopGC()
	}
	if err1 != nil {
		return err1
	}
	return err2
}
