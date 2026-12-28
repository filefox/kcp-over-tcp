package httpproxy

import (
	"bufio"
	"context"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"kcp-over-tcp/internal/socks5"
)

var copyBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 64*1024)
		return &b
	},
}

// Callbacks exposes stream lifecycle and error hooks matching socks5/vless inbounds.
type Callbacks struct {
	OnStreamOpen  func()
	OnStreamClose func()
	OnError       func(dir string, err error)
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) {
	if b.r != nil {
		if b.r.Buffered() > 0 {
			return b.r.Read(p)
		}
		b.r = nil
	}
	return b.Conn.Read(p)
}

func (b *bufferedConn) CloseWrite() error {
	if cw, ok := b.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return b.Conn.Close()
}

type trackedConn struct {
	net.Conn
	closeOnce sync.Once
	onClose   func()
}

func (c *trackedConn) Close() error {
	err := c.Conn.Close()
	c.closeOnce.Do(func() {
		if c.onClose != nil {
			c.onClose()
		}
	})
	return err
}

func (c *trackedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return c.Close()
}

func relayConn(a, b net.Conn, onErr func(string, error)) {
	var wg sync.WaitGroup
	wg.Add(2)
	cp := func(dir string, dst, src net.Conn) {
		defer wg.Done()
		bp := copyBufPool.Get().(*[]byte)
		_, err := io.CopyBuffer(dst, src, *bp)
		copyBufPool.Put(bp)
		if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) && onErr != nil {
			onErr(dir, err)
		}
		if err != nil && !errors.Is(err, io.EOF) {
			if errors.Is(err, syscall.ECONNRESET) {
				if rc, ok := dst.(interface{ CloseWithReset() error }); ok {
					_ = rc.CloseWithReset()
					return
				}
			}
			_ = dst.Close()
			return
		}
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = dst.Close()
		}
	}
	go cp("http<-tunnel", a, b)
	go cp("tunnel<-http", b, a)
	wg.Wait()
}

// Server exposes a local HTTP/HTTPS (CONNECT) proxy whose outbound TCP connections
// are forwarded over the multiplexed Fake-TCP KCP tunnel.
type Server struct {
	listenAddr string
	username   string
	password   string
	openStream func(ctx context.Context) (net.Conn, error)
	cb         Callbacks

	mu        sync.Mutex
	ctx       context.Context
	listener  net.Listener
	httpSrv   *http.Server
	transport *http.Transport
	closed    bool
}

func NewServer(listenAddr, username, password string, openStream func(ctx context.Context) (net.Conn, error), cb ...Callbacks) *Server {
	s := &Server{
		listenAddr: listenAddr,
		username:   username,
		password:   password,
		openStream: openStream,
		ctx:        context.Background(),
	}
	if len(cb) > 0 {
		s.cb = cb[0]
	}
	s.transport = &http.Transport{
		DialContext:           s.dialTunnel,
		DisableCompression:    true,
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          128,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       60 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
	return s
}

func (s *Server) Addr() net.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.listener == nil {
		return nil
	}
	return s.listener.Addr()
}

func (s *Server) Serve(ctx context.Context) error {
	ln, err := net.Listen("tcp", s.listenAddr)
	if err != nil {
		return err
	}

	srv := &http.Server{
		Handler:                      s,
		ReadHeaderTimeout:            30 * time.Second,
		DisableGeneralOptionsHandler: true,
	}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = ln.Close()
		return nil
	}
	s.ctx = ctx
	s.listener = ln
	s.httpSrv = srv
	s.mu.Unlock()

	go func() {
		<-ctx.Done()
		_ = s.Close()
	}()

	err = srv.Serve(ln)
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		s.mu.Lock()
		closed := s.closed
		s.mu.Unlock()
		if closed || ctx.Err() != nil {
			return nil
		}
		return err
	}
	return nil
}

func (s *Server) Close() error {
	s.mu.Lock()
	s.closed = true
	srv := s.httpSrv
	ln := s.listener
	s.mu.Unlock()

	s.transport.CloseIdleConnections()
	if srv != nil {
		return srv.Close()
	}
	if ln != nil {
		return ln.Close()
	}
	return nil
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !s.checkAuth(r) {
		w.Header().Set("Proxy-Authenticate", `Basic realm="kcp-over-tcp"`)
		http.Error(w, "Proxy Authentication Required", http.StatusProxyAuthRequired)
		return
	}

	if r.Method == http.MethodConnect {
		s.handleConnect(w, r)
		return
	}
	s.handleHTTP(w, r)
}

func (s *Server) checkAuth(r *http.Request) bool {
	if s.username == "" && s.password == "" {
		return true
	}
	auth := r.Header.Get("Proxy-Authorization")
	if auth == "" {
		return false
	}
	scheme, encoded, ok := strings.Cut(auth, " ")
	if !ok || !strings.EqualFold(strings.TrimSpace(scheme), "basic") {
		return false
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
	if err != nil {
		return false
	}
	user, pass, ok := strings.Cut(string(decoded), ":")
	if !ok {
		return false
	}
	userOK := subtle.ConstantTimeCompare([]byte(user), []byte(s.username)) == 1
	passOK := subtle.ConstantTimeCompare([]byte(pass), []byte(s.password)) == 1
	return userOK && passOK
}

func (s *Server) serverContext() context.Context {
	s.mu.Lock()
	ctx := s.ctx
	s.mu.Unlock()
	if ctx == nil {
		return context.Background()
	}
	return ctx
}

func normalizeTarget(authority, defaultPort string) (string, error) {
	authority = strings.TrimSpace(authority)
	if authority == "" {
		return "", errors.New("empty target host")
	}
	host, portStr, err := net.SplitHostPort(authority)
	if err != nil {
		// Handle bare host or bracketed IPv6 without port.
		bare := strings.TrimPrefix(strings.TrimSuffix(authority, "]"), "[")
		if bare == "" || strings.ContainsAny(bare, "[] \t\r\n") {
			return "", fmt.Errorf("invalid target host %q", authority)
		}
		if defaultPort == "" {
			return "", fmt.Errorf("missing port in %q", authority)
		}
		pNum, pErr := strconv.Atoi(defaultPort)
		if pErr != nil || pNum <= 0 || pNum > 65535 {
			return "", fmt.Errorf("invalid default port %q", defaultPort)
		}
		target := net.JoinHostPort(bare, strconv.Itoa(pNum))
		if _, _, serr := net.SplitHostPort(target); serr != nil {
			return "", fmt.Errorf("invalid target host %q: %w", authority, serr)
		}
		return target, nil
	}
	if host == "" || strings.ContainsAny(host, "[] \t\r\n") {
		return "", fmt.Errorf("empty or invalid host in %q", authority)
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum <= 0 || portNum > 65535 {
		return "", fmt.Errorf("invalid port %q", portStr)
	}
	target := net.JoinHostPort(host, strconv.Itoa(portNum))
	if _, _, serr := net.SplitHostPort(target); serr != nil {
		return "", fmt.Errorf("invalid target host %q: %w", authority, serr)
	}
	return target, nil
}

func (s *Server) dialTunnel(ctx context.Context, _, addr string) (net.Conn, error) {
	stream, err := s.openStream(ctx)
	if err != nil {
		if s.cb.OnError != nil {
			s.cb.OnError("http-open", err)
		}
		return nil, err
	}
	if err := socks5.WriteStreamHeader(stream, socks5.CmdTCP, addr); err != nil {
		_ = stream.Close()
		return nil, err
	}
	if s.cb.OnStreamOpen != nil {
		s.cb.OnStreamOpen()
	}
	return &trackedConn{
		Conn:    stream,
		onClose: s.cb.OnStreamClose,
	}, nil
}

func (s *Server) handleConnect(w http.ResponseWriter, r *http.Request) {
	rawTarget := r.Host
	if rawTarget == "" {
		rawTarget = r.URL.Host
	}
	target, err := normalizeTarget(rawTarget, "443")
	if err != nil {
		http.Error(w, "Bad Request: "+err.Error(), http.StatusBadRequest)
		return
	}

	stream, err := s.dialTunnel(s.serverContext(), "tcp", target)
	if err != nil {
		http.Error(w, "Bad Gateway", http.StatusBadGateway)
		return
	}
	defer stream.Close()

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "Hijacking not supported", http.StatusInternalServerError)
		return
	}
	clientConn, brw, err := hj.Hijack()
	if err != nil {
		return
	}
	defer clientConn.Close()

	if _, err := io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}

	relayConn(&bufferedConn{Conn: clientConn, r: brw.Reader}, stream, s.cb.OnError)
}

func (s *Server) handleHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Host == "" {
		http.Error(w, "Bad Request: proxy request requires absolute URL", http.StatusBadRequest)
		return
	}

	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""
	if outReq.URL.Scheme == "" {
		outReq.URL.Scheme = "http"
	}
	if outReq.Host == "" {
		outReq.Host = outReq.URL.Host
	}
	removeHopByHopHeaders(outReq.Header)
	if _, hasUA := outReq.Header["User-Agent"]; !hasUA {
		// Prevent Go's http.Transport from injecting "Go-http-client/1.1".
		outReq.Header.Set("User-Agent", "")
	}

	resp, err := s.transport.RoundTrip(outReq)
	if err != nil {
		http.Error(w, "Bad Gateway", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	removeHopByHopHeaders(resp.Header)
	copyHeader(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)

	bp := copyBufPool.Get().(*[]byte)
	defer copyBufPool.Put(bp)
	buf := *bp
	flusher, canFlush := w.(http.Flusher)
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				break
			}
			if canFlush {
				flusher.Flush()
			}
		}
		if rerr != nil {
			break
		}
	}
}

var hopByHopHeaders = []string{
	"Connection",
	"Proxy-Connection",
	"Keep-Alive",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"Te",
	"Trailer",
	"Transfer-Encoding",
	"Upgrade",
}

func removeHopByHopHeaders(h http.Header) {
	for _, connVal := range h.Values("Connection") {
		for _, field := range strings.Split(connVal, ",") {
			if name := strings.TrimSpace(field); name != "" {
				h.Del(name)
			}
		}
	}
	for _, name := range hopByHopHeaders {
		h.Del(name)
	}
}

func copyHeader(dst, src http.Header) {
	for k, vv := range src {
		for _, v := range vv {
			dst.Add(k, v)
		}
	}
}
