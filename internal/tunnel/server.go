package tunnel

import (
	"context"
	"errors"
	"net"
	"sync"

	kcp "github.com/xtaci/kcp-go/v5"
	"github.com/xtaci/smux"

	"kcp-over-tcp/internal/config"
	"kcp-over-tcp/internal/faketcp"
)

type Server struct {
	conn     *faketcp.ServerConn
	cfg      *config.Config
	handler  func(stream net.Conn)
	listener *kcp.Listener

	closeMu sync.Mutex
	closed  bool
}

func NewServer(conn *faketcp.ServerConn, cfg *config.Config, handler func(stream net.Conn)) (*Server, error) {
	if conn == nil || cfg == nil || handler == nil {
		return nil, errors.New("conn, cfg, and handler are required")
	}
	// Built-in kcp-go BlockCrypt is explicitly disabled (nil); AEAD runs inside faketcp.
	pktConn := WrapBrutalPacketConn(conn, cfg.KCP)
	lis, err := kcp.ServeConn(nil, cfg.KCP.DataShards, cfg.KCP.ParityShards, pktConn)
	if err != nil {
		return nil, err
	}
	return &Server{
		conn:     conn,
		cfg:      cfg,
		handler:  handler,
		listener: lis,
	}, nil
}

func (s *Server) Serve(ctx context.Context) error {
	go func() {
		<-ctx.Done()
		_ = s.Close()
	}()

	for {
		kcpSess, err := s.listener.AcceptKCP()
		if err != nil {
			s.closeMu.Lock()
			closed := s.closed
			s.closeMu.Unlock()
			if closed || ctx.Err() != nil {
				return nil
			}
			return err
		}
		ApplyKCPConfig(kcpSess, s.cfg.KCP)
		go s.serveSession(ctx, kcpSess)
	}
}

func (s *Server) serveSession(ctx context.Context, kcpSess *kcp.UDPSession) {
	defer kcpSess.Close()
	smuxSess, err := smux.Server(kcpSess, NewSmuxConfig())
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

	for {
		stream, err := smuxSess.AcceptStream()
		if err != nil {
			return
		}
		go s.handler(stream)
	}
}

func (s *Server) Close() error {
	s.closeMu.Lock()
	if s.closed {
		s.closeMu.Unlock()
		return nil
	}
	s.closed = true
	s.closeMu.Unlock()
	err1 := s.listener.Close()
	err2 := s.conn.Close()
	if err1 != nil {
		return err1
	}
	return err2
}
