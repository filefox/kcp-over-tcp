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

	"kcp-over-tcp/internal/config"
	"kcp-over-tcp/internal/faketcp"
)

var (
	serverDeadNoRx       = 35 * time.Second
	serverSilentDeadNoRx = 70 * time.Second
)

type Server struct {
	conn     *faketcp.ServerConn
	cfg      *config.Config
	handler  func(stream net.Conn)
	listener *kcp.Listener
	paced    *PacedPacketConn
	stripes  *stripeHub

	capsMu         sync.RWMutex
	hostReinject   map[string]bool
	peerClientKeys map[string]string

	sessMu   sync.Mutex
	sessions map[string]*kcp.UDPSession

	closeMu sync.Mutex
	closed  bool
}

func NewServer(conn *faketcp.ServerConn, cfg *config.Config, handler func(stream net.Conn)) (*Server, error) {
	if conn == nil || cfg == nil || handler == nil {
		return nil, errors.New("conn, cfg, and handler are required")
	}
	// Built-in kcp-go BlockCrypt is explicitly disabled (nil); AEAD runs inside faketcp.
	pktConn := WrapBrutalPacketConn(conn, cfg.KCP)
	paced, _ := pktConn.(*PacedPacketConn)
	lis, err := kcp.ServeConn(nil, cfg.KCP.DataShards, cfg.KCP.ParityShards, pktConn)
	if err != nil {
		return nil, err
	}
	srv := &Server{
		conn:           conn,
		cfg:            cfg,
		handler:        handler,
		listener:       lis,
		paced:          paced,
		stripes:        newStripeHub(),
		hostReinject:   make(map[string]bool),
		peerClientKeys: make(map[string]string),
		sessions:       make(map[string]*kcp.UDPSession),
	}
	conn.SetPeerCloseHandler(srv.closePeerSession)
	return srv, nil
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
func (s *Server) Serve(ctx context.Context) error {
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
		ApplyKCPConfig(kcpSess, s.cfg.KCP)
		fecOn := s.cfg.KCP.DataShards > 0 && s.cfg.KCP.ParityShards > 0
		if safeMTU := s.conn.SafeKCPMTU(kcpSess.RemoteAddr(), fecOn); safeMTU > 0 && (s.cfg.KCP.MTU == 0 || safeMTU < s.cfg.KCP.MTU) {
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
				if s.paced != nil && peerAddr != nil {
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
	if s.stripes != nil {
		s.stripes.close()
	}
	err1 := s.listener.Close()
	err2 := s.conn.Close()
	if s.paced != nil {
		s.paced.stopGC()
	}
	if err1 != nil {
		return err1
	}
	return err2
}
