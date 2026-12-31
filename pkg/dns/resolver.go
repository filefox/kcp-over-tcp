package dns

import (
	"bytes"
	"container/list"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Action represents the DNS split-routing decision for a domain.
type Action uint8

const (
	ActionProxy Action = iota
	ActionDirect
	ActionBlock
)

type cacheKey struct {
	name  string
	qtype uint16
	via   Action
}

type cacheEntry struct {
	key       cacheKey
	wire      []byte
	expiresAt time.Time
}

type ttlCache struct {
	mu      sync.Mutex
	maxSize int
	entries map[cacheKey]*list.Element
	lru     *list.List
}

func newTTLCache(maxSize int) *ttlCache {
	if maxSize <= 0 {
		maxSize = 4096
	}
	return &ttlCache{
		maxSize: maxSize,
		entries: make(map[cacheKey]*list.Element, 256),
		lru:     list.New(),
	}
}

func (c *ttlCache) get(key cacheKey, now time.Time) ([]byte, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	elem, ok := c.entries[key]
	if !ok {
		return nil, false
	}
	ent := elem.Value.(*cacheEntry)
	if now.After(ent.expiresAt) {
		delete(c.entries, key)
		c.lru.Remove(elem)
		return nil, false
	}
	c.lru.MoveToFront(elem)
	return ent.wire, true
}

func (c *ttlCache) put(key cacheKey, wire []byte, ttl time.Duration, now time.Time) {
	if ttl <= 0 {
		return
	}
	if ttl > 10*time.Minute {
		ttl = 10 * time.Minute
	}
	if ttl < 5*time.Second {
		ttl = 5 * time.Second
	}
	cp := make([]byte, len(wire))
	copy(cp, wire)
	c.mu.Lock()
	defer c.mu.Unlock()
	if elem, ok := c.entries[key]; ok {
		ent := elem.Value.(*cacheEntry)
		ent.wire = cp
		ent.expiresAt = now.Add(ttl)
		c.lru.MoveToFront(elem)
		return
	}
	for c.lru.Len() >= c.maxSize {
		back := c.lru.Back()
		if back == nil {
			break
		}
		delete(c.entries, back.Value.(*cacheEntry).key)
		c.lru.Remove(back)
	}
	elem := c.lru.PushFront(&cacheEntry{key: key, wire: cp, expiresAt: now.Add(ttl)})
	c.entries[key] = elem
}

// Config configures a split DNS engine.
type Config struct {
	DirectUpstreams []string
	ProxyUpstreams  []string
	FakeIP          bool
	FakeIPRange     string
	FakeIPRange6    string
	CacheSize       int
	QueryTimeout    time.Duration

	DecideDomain func(domain string) Action
	DirectDial   func(ctx context.Context, network, addr string) (net.Conn, error)
	ProxyDialTCP func(ctx context.Context, addr string) (net.Conn, error)
}

// Engine handles RFC 1035 DNS queries with FakeIP, split routing, DoH/TCP/UDP upstreams,
// and TTL caching.
type Engine struct {
	cfg       Config
	fakeIP    *FakeIPPool
	cache     *ttlCache
	directCli *http.Client
	proxyCli  *http.Client

	queryID atomic.Uint32

	mu       sync.Mutex
	udpConn  *net.UDPConn
	tcpLn    net.Listener
	closed   bool
}

// NewEngine creates a split DNS Engine.
func NewEngine(cfg Config) (*Engine, error) {
	if cfg.QueryTimeout <= 0 {
		cfg.QueryTimeout = 4 * time.Second
	}
	if cfg.DirectDial == nil {
		d := &net.Dialer{Timeout: cfg.QueryTimeout}
		cfg.DirectDial = d.DialContext
	}
	if len(cfg.DirectUpstreams) == 0 {
		cfg.DirectUpstreams = []string{"223.5.5.5:53", "119.29.29.29:53"}
	}
	if len(cfg.ProxyUpstreams) == 0 {
		cfg.ProxyUpstreams = []string{"https://1.1.1.1/dns-query", "8.8.8.8:53"}
	}
	var pool *FakeIPPool
	if cfg.FakeIP {
		r4 := cfg.FakeIPRange
		if r4 == "" {
			r4 = "198.18.0.0/15"
		}
		var err error
		pool, err = NewFakeIPPool(r4, cfg.FakeIPRange6, 16384)
		if err != nil {
			return nil, err
		}
	}
	directTr := &http.Transport{
		DialContext:     cfg.DirectDial,
		MaxIdleConns:    16,
		IdleConnTimeout: 60 * time.Second,
	}
	var proxyCli *http.Client
	if cfg.ProxyDialTCP != nil {
		proxyTr := &http.Transport{
			DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
				return cfg.ProxyDialTCP(ctx, addr)
			},
			MaxIdleConns:    16,
			IdleConnTimeout: 60 * time.Second,
		}
		proxyCli = &http.Client{Transport: proxyTr, Timeout: cfg.QueryTimeout}
	}
	return &Engine{
		cfg:       cfg,
		fakeIP:    pool,
		cache:     newTTLCache(cfg.CacheSize),
		directCli: &http.Client{Transport: directTr, Timeout: cfg.QueryTimeout},
		proxyCli:  proxyCli,
	}, nil
}

// FakeIP returns the underlying FakeIPPool (nil when FakeIP is disabled).
func (e *Engine) FakeIP() *FakeIPPool {
	if e == nil {
		return nil
	}
	return e.fakeIP
}

// LookupFakeIP maps a FakeIP address back to its domain name.
func (e *Engine) LookupFakeIP(addr netip.Addr) (string, bool) {
	if e == nil || e.fakeIP == nil {
		return "", false
	}
	return e.fakeIP.Lookup(addr)
}

// Exchange processes a raw RFC 1035 DNS query message and returns a wire response.
func (e *Engine) Exchange(ctx context.Context, req []byte) ([]byte, error) {
	msg, err := ParseQuery(req)
	if err != nil {
		return nil, err
	}
	action := ActionProxy
	if e.cfg.DecideDomain != nil {
		action = e.cfg.DecideDomain(msg.Question.Name)
	}
	switch action {
	case ActionBlock:
		return BuildEmptyResponse(req, msg, RCodeNXDomain), nil
	case ActionProxy:
		if e.fakeIP != nil && (msg.Question.QType == TypeA || msg.Question.QType == TypeAAAA) {
			if ip, ok := e.fakeIP.Allocate(msg.Question.Name, msg.Question.QType); ok {
				return BuildAddrResponse(req, msg, ip, 1), nil
			}
			// If IPv6 FakeIP is disabled for AAAA, return NOERROR empty instead of leaking.
			if msg.Question.QType == TypeAAAA {
				return BuildEmptyResponse(req, msg, RCodeNoError), nil
			}
		}
	}

	key := cacheKey{name: msg.Question.Name, qtype: msg.Question.QType, via: action}
	now := time.Now()
	if cached, ok := e.cache.get(key, now); ok {
		return RewriteID(cached, msg.ID), nil
	}

	qctx, cancel := context.WithTimeout(ctx, e.cfg.QueryTimeout)
	defer cancel()
	var resp []byte
	if action == ActionDirect || e.cfg.ProxyDialTCP == nil {
		resp, err = e.queryUpstreams(qctx, req, e.cfg.DirectUpstreams, false)
	} else {
		resp, err = e.queryUpstreams(qctx, req, e.cfg.ProxyUpstreams, true)
	}
	if err != nil {
		return BuildEmptyResponse(req, msg, RCodeServFail), err
	}
	_, minTTL := ExtractAnswerIPsAndMinTTL(resp)
	if minTTL > 0 {
		e.cache.put(key, resp, time.Duration(minTTL)*time.Second, now)
	}
	return RewriteID(resp, msg.ID), nil
}

// ResolveDirectIP resolves host via configured DIRECT upstreams (no DNS leak or FakeIP).
func (e *Engine) ResolveDirectIP(ctx context.Context, host string, preferV6 bool) (netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Unmap(), nil
	}
	order := []uint16{TypeA, TypeAAAA}
	if preferV6 {
		order = []uint16{TypeAAAA, TypeA}
	}
	var lastErr error
	for _, qt := range order {
		id := uint16(e.queryID.Add(1))
		req := BuildQuery(id, host, qt)
		key := cacheKey{name: strings.ToLower(strings.TrimSuffix(host, ".")), qtype: qt, via: ActionDirect}
		var resp []byte
		var err error
		if cached, ok := e.cache.get(key, time.Now()); ok {
			resp = cached
		} else {
			qctx, cancel := context.WithTimeout(ctx, e.cfg.QueryTimeout)
			resp, err = e.queryUpstreams(qctx, req, e.cfg.DirectUpstreams, false)
			cancel()
			if err == nil {
				_, minTTL := ExtractAnswerIPsAndMinTTL(resp)
				if minTTL > 0 {
					e.cache.put(key, resp, time.Duration(minTTL)*time.Second, time.Now())
				}
			}
		}
		if err != nil {
			lastErr = err
			continue
		}
		ips, _ := ExtractAnswerIPsAndMinTTL(resp)
		if len(ips) > 0 {
			return ips[0].Unmap(), nil
		}
	}
	if lastErr != nil {
		return netip.Addr{}, lastErr
	}
	return netip.Addr{}, errors.New("dns: no A/AAAA record found for " + host)
}

func (e *Engine) queryUpstreams(ctx context.Context, req []byte, upstreams []string, viaProxy bool) ([]byte, error) {
	if len(upstreams) == 0 {
		return nil, errors.New("dns: no upstreams configured")
	}
	type res struct {
		wire []byte
		err  error
	}
	qctx, cancel := context.WithCancel(ctx)
	defer cancel()
	ch := make(chan res, len(upstreams))
	for _, u := range upstreams {
		go func(upstream string) {
			w, err := e.queryOne(qctx, req, upstream, viaProxy)
			ch <- res{wire: w, err: err}
		}(u)
	}
	var lastErr error
	for i := 0; i < len(upstreams); i++ {
		r := <-ch
		if r.err == nil && len(r.wire) >= 12 {
			cancel()
			return r.wire, nil
		}
		if r.err != nil {
			lastErr = r.err
		}
	}
	if lastErr == nil {
		lastErr = errors.New("dns: all upstreams failed")
	}
	return nil, lastErr
}

func (e *Engine) queryOne(ctx context.Context, req []byte, upstream string, viaProxy bool) ([]byte, error) {
	u := strings.TrimSpace(upstream)
	switch {
	case strings.HasPrefix(u, "https://"):
		return e.queryDoH(ctx, req, u, viaProxy)
	case strings.HasPrefix(u, "tcp://"):
		addr := strings.TrimPrefix(u, "tcp://")
		return e.queryTCP(ctx, req, addr, viaProxy)
	default:
		addr := strings.TrimPrefix(u, "udp://")
		if _, _, err := net.SplitHostPort(addr); err != nil {
			addr = net.JoinHostPort(addr, "53")
		}
		if viaProxy {
			// Proxy DNS over TCP inside the reliable tunnel stream for zero packet-loss flakiness.
			return e.queryTCP(ctx, req, addr, true)
		}
		return e.queryUDP(ctx, req, addr)
	}
}

func (e *Engine) queryDoH(ctx context.Context, req []byte, urlStr string, viaProxy bool) ([]byte, error) {
	cli := e.directCli
	if viaProxy && e.proxyCli != nil {
		cli = e.proxyCli
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, urlStr, bytes.NewReader(req))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/dns-message")
	httpReq.Header.Set("Accept", "application/dns-message")
	resp, err := cli.Do(httpReq)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, errors.New("dns: DoH status " + resp.Status)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 65536))
}

func (e *Engine) queryUDP(ctx context.Context, req []byte, addr string) ([]byte, error) {
	conn, err := e.cfg.DirectDial(ctx, "udp", addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(e.cfg.QueryTimeout))
	}
	if _, err := conn.Write(req); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

func (e *Engine) queryTCP(ctx context.Context, req []byte, addr string, viaProxy bool) ([]byte, error) {
	var conn net.Conn
	var err error
	if viaProxy && e.cfg.ProxyDialTCP != nil {
		conn, err = e.cfg.ProxyDialTCP(ctx, addr)
	} else {
		conn, err = e.cfg.DirectDial(ctx, "tcp", addr)
	}
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(e.cfg.QueryTimeout))
	}
	frame := make([]byte, 2+len(req))
	binary.BigEndian.PutUint16(frame[0:2], uint16(len(req)))
	copy(frame[2:], req)
	if _, err := conn.Write(frame); err != nil {
		return nil, err
	}
	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return nil, err
	}
	respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if respLen < 12 {
		return nil, ErrShortMessage
	}
	resp := make([]byte, respLen)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return nil, err
	}
	return resp, nil
}

// Serve listens on listenAddr for both UDP and TCP DNS queries until ctx is cancelled.
func (e *Engine) Serve(ctx context.Context, listenAddr string) error {
	pc, err := net.ListenPacket("udp", listenAddr)
	if err != nil {
		return err
	}
	udpConn := pc.(*net.UDPConn)
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		_ = udpConn.Close()
		return err
	}
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		_ = udpConn.Close()
		_ = ln.Close()
		return nil
	}
	e.udpConn = udpConn
	e.tcpLn = ln
	e.mu.Unlock()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		e.serveUDP(ctx, udpConn)
	}()
	go func() {
		defer wg.Done()
		e.serveTCP(ctx, ln)
	}()
	<-ctx.Done()
	_ = e.Close()
	wg.Wait()
	return nil
}

func (e *Engine) serveUDP(ctx context.Context, conn *net.UDPConn) {
	buf := make([]byte, 4096)
	for {
		n, addr, err := conn.ReadFromUDP(buf)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			return
		}
		q := make([]byte, n)
		copy(q, buf[:n])
		go func(dst *net.UDPAddr, req []byte) {
			resp, err := e.Exchange(ctx, req)
			if err != nil && len(resp) == 0 {
				return
			}
			_, _ = conn.WriteToUDP(resp, dst)
		}(addr, q)
	}
}

func (e *Engine) serveTCP(ctx context.Context, ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(10 * time.Second))
			var lenBuf [2]byte
			if _, err := io.ReadFull(c, lenBuf[:]); err != nil {
				return
			}
			n := int(binary.BigEndian.Uint16(lenBuf[:]))
			if n < 12 || n > 65535 {
				return
			}
			req := make([]byte, n)
			if _, err := io.ReadFull(c, req); err != nil {
				return
			}
			resp, err := e.Exchange(ctx, req)
			if err != nil && len(resp) == 0 {
				return
			}
			var outLen [2]byte
			binary.BigEndian.PutUint16(outLen[:], uint16(len(resp)))
			_, _ = c.Write(outLen[:])
			_, _ = c.Write(resp)
		}(conn)
	}
}

// Close shuts down active DNS listeners and idle HTTP clients.
func (e *Engine) Close() error {
	e.mu.Lock()
	e.closed = true
	uc := e.udpConn
	ln := e.tcpLn
	e.mu.Unlock()
	if e.directCli != nil {
		e.directCli.CloseIdleConnections()
	}
	if e.proxyCli != nil {
		e.proxyCli.CloseIdleConnections()
	}
	var firstErr error
	if uc != nil {
		if err := uc.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if ln != nil {
		if err := ln.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}
