package xhttp

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	pendingPairTimeout = 10 * time.Second
	maxPendingPairs    = 512
)

// ServerConfig configures a zero-privilege Tier-3 split-stream XHTTP server.
type ServerConfig struct {
	ListenAddr   string
	Path         string
	PSK          []byte
	Cipher       string
	UseTLS       bool
	CertFile     string
	KeyFile      string
	FallbackAddr string
}

type serverRuntimeCfg struct {
	psk    []byte
	cipher string
	path   string
}

type pendingPair struct {
	id            string
	createdAt     time.Time
	hasGet        bool
	hasPost       bool
	packetUp      bool
	pktStream     *packetUpStream
	postBody      io.ReadCloser
	postReady     chan struct{}
	postReadyOnce sync.Once
	postDone      chan struct{}
	postDoneOnce  sync.Once
	getReady      chan *aeadStreamConn
	remote        string
}

// Server implements net.Listener yielding authenticated AEAD split-stream sessions.
type Server struct {
	ln       net.Listener
	httpSrv  *http.Server
	rtCfg    atomic.Pointer[serverRuntimeCfg]
	nonces   *reqNonceCache
	fallback atomic.Pointer[httputil.ReverseProxy]

	mu      sync.Mutex
	pending map[string]*pendingPair

	acceptCh chan net.Conn
	doneCh   chan struct{}
	closed   atomic.Bool
	closeMu  sync.Mutex
}

var _ net.Listener = (*Server)(nil)

func generateEphemeralTLSCert() (tls.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-1 * time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}, nil
}

func buildFallbackProxy(addr string) *httputil.ReverseProxy {
	addr = strings.TrimSpace(addr)
	if addr == "" || strings.EqualFold(addr, "none") || strings.EqualFold(addr, "off") {
		return nil
	}
	raw := addr
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil
	}
	rp := httputil.NewSingleHostReverseProxy(u)
	if strings.EqualFold(u.Scheme, "https") {
		rp.Transport = &http.Transport{
			ForceAttemptHTTP2: true,
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: true,
			},
		}
	}
	return rp
}

// ListenServer binds a standard unprivileged TCP listener serving split GET/POST
// streams over HTTP/2+TLS (with ephemeral self-signed certificate if none provided)
// or plain HTTP.
func ListenServer(cfg ServerConfig) (*Server, error) {
	if cfg.ListenAddr == "" || len(cfg.PSK) == 0 {
		return nil, errors.New("xhttp: listen_addr and psk are required")
	}
	path := strings.TrimSpace(cfg.Path)
	if path == "" {
		path = "/api/v2/stream"
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	ln, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return nil, err
	}
	if cfg.UseTLS {
		var cert tls.Certificate
		if cfg.CertFile != "" && cfg.KeyFile != "" {
			cert, err = tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
		} else {
			cert, err = generateEphemeralTLSCert()
		}
		if err != nil {
			_ = ln.Close()
			return nil, err
		}
		ln = tls.NewListener(ln, &tls.Config{
			Certificates: []tls.Certificate{cert},
			NextProtos:   []string{"h2", "http/1.1"},
		})
	}
	s := &Server{
		ln:       ln,
		nonces:   newReqNonceCache(),
		pending:  make(map[string]*pendingPair),
		acceptCh: make(chan net.Conn, 128),
		doneCh:   make(chan struct{}),
	}
	s.rtCfg.Store(&serverRuntimeCfg{
		psk:    append([]byte(nil), cfg.PSK...),
		cipher: cfg.Cipher,
		path:   path,
	})
	s.fallback.Store(buildFallbackProxy(cfg.FallbackAddr))
	s.httpSrv = &http.Server{
		Handler:           s,
		ReadHeaderTimeout: 15 * time.Second,
		HTTP2: &http.HTTP2Config{
			MaxReadFrameSize:              256 * 1024,
			MaxReceiveBufferPerConnection: 3 * 1024 * 1024,
			MaxReceiveBufferPerStream:     3 * 1024 * 1024,
		},
	}
	go s.gcLoop()
	go func() {
		if err := s.httpSrv.Serve(ln); err != nil && !s.closed.Load() && !errors.Is(err, http.ErrServerClosed) {
			_ = s.Close()
		}
	}()
	return s, nil
}

// UpdateRuntimeConfig hot-updates PSK, cipher preference, path, and fallback proxy.
func (s *Server) UpdateRuntimeConfig(psk []byte, cipherName, path, fallbackAddr string) {
	if strings.TrimSpace(path) == "" {
		path = "/api/v2/stream"
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	s.rtCfg.Store(&serverRuntimeCfg{
		psk:    append([]byte(nil), psk...),
		cipher: cipherName,
		path:   path,
	})
	s.fallback.Store(buildFallbackProxy(fallbackAddr))
}

func (s *Server) serveFallback(w http.ResponseWriter, r *http.Request) {
	if rp := s.fallback.Load(); rp != nil {
		rp.ServeHTTP(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("<!doctype html><html><body>ok</body></html>"))
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rt := s.rtCfg.Load()
	if r.URL.Path != rt.path || (r.Method != http.MethodGet && r.Method != http.MethodPost) {
		s.serveFallback(w, r)
		return
	}
	streamID := r.URL.Query().Get("s")
	reqAuth := r.Header.Get(authHeaderName)
	if reqAuth == "" {
		reqAuth = r.Header.Get(legacyAuthHeaderName)
	}
	if !verifyReqAuthHeader(rt.psk, r.Method, streamID, reqAuth, time.Now(), s.nonces) {
		s.serveFallback(w, r)
		return
	}
	if r.Method == http.MethodGet {
		s.handleGet(w, r, streamID, rt)
		return
	}
	s.handlePost(w, r, streamID)
}

func (s *Server) getOrCreatePending(streamID, remote string) (*pendingPair, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if p := s.pending[streamID]; p != nil {
		return p, true
	}
	if len(s.pending) >= maxPendingPairs {
		return nil, false
	}
	p := &pendingPair{
		id:        streamID,
		createdAt: time.Now(),
		postReady: make(chan struct{}),
		postDone:  make(chan struct{}),
		getReady:  make(chan *aeadStreamConn, 1),
		remote:    remote,
	}
	s.pending[streamID] = p
	return p, true
}

func (s *Server) handlePost(w http.ResponseWriter, r *http.Request, streamID string) {
	if seqStr := r.URL.Query().Get("seq"); seqStr != "" {
		s.handlePacketUpPost(w, r, streamID, seqStr)
		return
	}
	p, ok := s.getOrCreatePending(streamID, r.RemoteAddr)
	if !ok {
		http.Error(w, "busy", http.StatusServiceUnavailable)
		return
	}
	s.mu.Lock()
	if p.hasPost {
		s.mu.Unlock()
		s.serveFallback(w, r)
		return
	}
	p.hasPost = true
	p.postBody = r.Body
	p.postReadyOnce.Do(func() { close(p.postReady) })
	s.mu.Unlock()

	select {
	case <-p.postDone:
	case <-r.Context().Done():
	case <-s.doneCh:
	}
	s.mu.Lock()
	if s.pending[streamID] == p {
		delete(s.pending, streamID)
	}
	s.mu.Unlock()
	w.WriteHeader(http.StatusOK)
}

func (s *Server) handlePacketUpPost(w http.ResponseWriter, r *http.Request, streamID, seqStr string) {
	seq, err := strconv.ParseUint(seqStr, 10, 64)
	if err != nil {
		s.serveFallback(w, r)
		return
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, maxPacketUpBody+1))
	if err != nil || len(data) > maxPacketUpBody {
		http.Error(w, "bad body", http.StatusBadRequest)
		return
	}
	p, ok := s.getOrCreatePending(streamID, r.RemoteAddr)
	if !ok {
		http.Error(w, "busy", http.StatusServiceUnavailable)
		return
	}
	s.mu.Lock()
	if !p.packetUp && p.hasPost {
		s.mu.Unlock()
		s.serveFallback(w, r)
		return
	}
	if p.pktStream == nil {
		p.pktStream = newPacketUpStream()
		p.packetUp = true
		p.hasPost = true
		p.postBody = p.pktStream.pr
		p.postReadyOnce.Do(func() { close(p.postReady) })
	}
	ps := p.pktStream
	s.mu.Unlock()

	if err := ps.push(seq, data); err != nil {
		http.Error(w, "busy", http.StatusServiceUnavailable)
		return
	}
	w.WriteHeader(http.StatusOK)
}

type flushWriter struct {
	mu     sync.Mutex
	closed bool
	w      io.Writer
	f      http.Flusher
}

func (fw *flushWriter) Write(p []byte) (int, error) {
	fw.mu.Lock()
	defer fw.mu.Unlock()
	if fw.closed {
		return 0, io.ErrClosedPipe
	}
	n, err := fw.w.Write(p)
	if err == nil && fw.f != nil {
		fw.f.Flush()
	}
	return n, err
}

func (fw *flushWriter) close() {
	fw.mu.Lock()
	fw.closed = true
	fw.mu.Unlock()
}

func (s *Server) handleGet(w http.ResponseWriter, r *http.Request, streamID string, rt *serverRuntimeCfg) {
	p, ok := s.getOrCreatePending(streamID, r.RemoteAddr)
	if !ok {
		http.Error(w, "busy", http.StatusServiceUnavailable)
		return
	}
	s.mu.Lock()
	if p.hasGet {
		s.mu.Unlock()
		s.serveFallback(w, r)
		return
	}
	p.hasGet = true
	s.mu.Unlock()

	// Wait for matching POST uplink to arrive (0ms channel wake-up).
	timer := time.NewTimer(pendingPairTimeout)
	defer timer.Stop()
	select {
	case <-p.postReady:
	case <-r.Context().Done():
		s.cleanupPending(streamID, p)
		return
	case <-s.doneCh:
		s.cleanupPending(streamID, p)
		return
	case <-timer.C:
		s.cleanupPending(streamID, p)
		http.Error(w, "pair timeout", http.StatusGatewayTimeout)
		return
	}
	s.mu.Lock()
	postBody := p.postBody
	pktStream := p.pktStream
	s.mu.Unlock()

	flusher, _ := w.(http.Flusher)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	if flusher != nil {
		flusher.Flush()
	}
	fw := &flushWriter{w: w, f: flusher}
	defer fw.close()
	ac, err := serverStreamHandshake(postBody, fw, rt.psk, streamID, rt.cipher)
	if err != nil {
		p.postDoneOnce.Do(func() { close(p.postDone) })
		if pktStream != nil {
			pktStream.close()
		}
		s.cleanupPending(streamID, p)
		return
	}
	ac.setAddrs(s.ln.Addr(), dummyAddr(r.RemoteAddr))
	ac.setCloseFn(func() error {
		p.postDoneOnce.Do(func() {
			close(p.postDone)
			if pktStream != nil {
				pktStream.close()
			} else {
				_ = postBody.Close()
			}
		})
		s.cleanupPending(streamID, p)
		return nil
	})
	select {
	case s.acceptCh <- ac:
	case <-s.doneCh:
		_ = ac.Close()
		return
	}
	// Hold GET response open until stream closes or request context cancels.
	select {
	case <-ac.Done():
	case <-r.Context().Done():
		_ = ac.Close()
	case <-s.doneCh:
		_ = ac.Close()
	}
}

func (s *Server) cleanupPending(streamID string, p *pendingPair) {
	s.mu.Lock()
	if s.pending[streamID] == p {
		delete(s.pending, streamID)
	}
	s.mu.Unlock()
}

func (s *Server) gcLoop() {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-s.doneCh:
			return
		case <-t.C:
			cutoff := time.Now().Add(-pendingPairTimeout)
			s.mu.Lock()
			for k, p := range s.pending {
				if p.createdAt.Before(cutoff) && (!p.hasGet || !p.hasPost) {
					if p.pktStream != nil {
						p.pktStream.close()
					}
					delete(s.pending, k)
				}
			}
			s.mu.Unlock()
		}
	}
}

func (s *Server) Accept() (net.Conn, error) {
	select {
	case c := <-s.acceptCh:
		return c, nil
	case <-s.doneCh:
		return nil, net.ErrClosed
	}
}

func (s *Server) Addr() net.Addr { return s.ln.Addr() }

func (s *Server) Close() error {
	s.closeMu.Lock()
	if s.closed.Swap(true) {
		s.closeMu.Unlock()
		return nil
	}
	close(s.doneCh)
	s.closeMu.Unlock()
	s.mu.Lock()
	for k, p := range s.pending {
		if p.pktStream != nil {
			p.pktStream.close()
		}
		delete(s.pending, k)
	}
	s.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = s.httpSrv.Shutdown(ctx)
	return s.ln.Close()
}
