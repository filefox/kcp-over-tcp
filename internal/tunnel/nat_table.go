package tunnel

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"kot/internal/netbind"
	"kot/internal/tunnelproto"
	"kot/pkg/transport"
)

type natSessionKey struct {
	clientKey string
	sessionID uint16
}

type natPeerRoute struct {
	conn     transport.ServerPacketConn
	peerAddr net.Addr
}

type natBinding struct {
	key        natSessionKey
	pc         net.PacketConn
	family     string
	route      atomic.Pointer[natPeerRoute]
	lastUsedNs atomic.Int64
	dgramSeq   atomic.Uint32
	fecEnc     *datagramFECEncoder
	addrCache  sync.Map // domain string -> *natCachedAddr
	closeOnce  sync.Once
	closed     atomic.Bool
}

type natCachedAddr struct {
	addr      *net.UDPAddr
	expiresAt time.Time
}

func (b *natBinding) close() {
	b.closeOnce.Do(func() {
		b.closed.Store(true)
		if b.fecEnc != nil {
			b.fecEnc.Close()
		}
		_ = b.pc.Close()
	})
}

// datagramNATTable implements server-side session-level Full-Cone NAT
// (RFC 4787 Endpoint-Independent Mapping and Filtering). Every (clientKey, sessionID)
// owns one persistent UDP socket bound to :0 so outbound packets to any remote
// target reuse the same external port, and inbound replies from any remote source
// route straight back to the client's most recent active transport peer.
type datagramNATTable struct {
	ctx           context.Context
	outboundFn    func() string
	timeout       time.Duration
	fecMode       string
	lossFn        func(addr net.Addr) float64
	reasm         datagramReassembler
	fecDec        *datagramFECDecoder
	probeFn       func(conn transport.ServerPacketConn, peerAddr net.Addr, raw []byte)
	mu            sync.Mutex
	bindings      map[natSessionKey]*natBinding
	clientRoutes  map[string]*natPeerRoute
	gcStop        chan struct{}
	gcOnce        sync.Once
	closed        bool
}

func newDatagramNATTable(
	ctx context.Context,
	outboundFn func() string,
	timeout time.Duration,
	fecMode string,
	lossFn func(addr net.Addr) float64,
	probeFn func(conn transport.ServerPacketConn, peerAddr net.Addr, raw []byte),
) *datagramNATTable {
	if timeout <= 0 {
		timeout = 120 * time.Second
	}
	if fecMode == "" {
		fecMode = "auto"
	}
	t := &datagramNATTable{
		ctx:          ctx,
		outboundFn:   outboundFn,
		timeout:      timeout,
		fecMode:      fecMode,
		lossFn:       lossFn,
		fecDec:       newDatagramFECDecoder(),
		probeFn:      probeFn,
		bindings:     make(map[natSessionKey]*natBinding),
		clientRoutes: make(map[string]*natPeerRoute),
		gcStop:       make(chan struct{}),
	}
	go t.gcLoop()
	return t
}

func (t *datagramNATTable) gcLoop() {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-t.gcStop:
			return
		case now := <-ticker.C:
			cutoff := now.Add(-t.timeout).UnixNano()
			var expired []*natBinding
			t.mu.Lock()
			for k, b := range t.bindings {
				if b.lastUsedNs.Load() < cutoff {
					delete(t.bindings, k)
					expired = append(expired, b)
				}
			}
			t.mu.Unlock()
			for _, b := range expired {
				b.close()
				t.fecDec.DeleteSession(b.key.clientKey, b.key.sessionID)
			}
		}
	}
}

func (t *datagramNATTable) Close() {
	t.gcOnce.Do(func() {
		close(t.gcStop)
		t.mu.Lock()
		t.closed = true
		var all []*natBinding
		for k, b := range t.bindings {
			delete(t.bindings, k)
			all = append(all, b)
		}
		t.mu.Unlock()
		for _, b := range all {
			b.close()
		}
	})
}

func (t *datagramNATTable) UpdateClientRoute(clientKey string, conn transport.ServerPacketConn, peerAddr net.Addr) {
	if clientKey == "" || conn == nil || peerAddr == nil {
		return
	}
	rt := &natPeerRoute{conn: conn, peerAddr: peerAddr}
	t.mu.Lock()
	t.clientRoutes[clientKey] = rt
	for k, b := range t.bindings {
		if k.clientKey == clientKey {
			b.route.Store(rt)
		}
	}
	t.mu.Unlock()
}

func (t *datagramNATTable) HandleIncoming(clientKey string, conn transport.ServerPacketConn, peerAddr net.Addr, frameKind byte, payload []byte) {
	if len(payload) == 0 || conn == nil || peerAddr == nil {
		return
	}
	now := time.Now()
	if frameKind == transport.FrameKindDatagramFEC {
		if rec, ok := t.fecDec.IngestParity(clientKey, payload, now); ok {
			t.handleDecodedWire(clientKey, conn, peerAddr, rec, now, false)
		}
		return
	}
	t.handleDecodedWire(clientKey, conn, peerAddr, payload, now, true)
}

func (t *datagramNATTable) handleDecodedWire(clientKey string, conn transport.ServerPacketConn, peerAddr net.Addr, wire []byte, now time.Time, feedFEC bool) {
	df, err := decodeDatagramFrame(wire)
	if err != nil {
		return
	}
	if df.sessionID == dgramControlSessID {
		if t.probeFn != nil {
			t.probeFn(conn, peerAddr, wire)
		}
		return
	}
	if df.isClose {
		t.closeBinding(natSessionKey{clientKey: clientKey, sessionID: df.sessionID})
		return
	}

	if feedFEC && df.fragCount == 1 {
		for _, rec := range t.fecDec.RecordData(clientKey, df.sessionID, df.datagramID, wire, now) {
			t.handleDecodedWire(clientKey, conn, peerAddr, rec, now, false)
		}
	}

	body, complete := t.reasm.push(clientKey, df, now)
	if !complete {
		return
	}
	ap, dom, udpPayload, err := decodeDatagramBody(body)
	if err != nil {
		return
	}

	key := natSessionKey{clientKey: clientKey, sessionID: df.sessionID}
	b := t.getOrCreateBinding(key, conn, peerAddr, now)
	if b == nil {
		return
	}
	b.lastUsedNs.Store(now.UnixNano())
	t.sendToRemote(b, ap, dom, udpPayload, now)
}

func (t *datagramNATTable) closeBinding(key natSessionKey) {
	t.mu.Lock()
	b := t.bindings[key]
	if b != nil {
		delete(t.bindings, key)
	}
	t.mu.Unlock()
	if b != nil {
		b.close()
	}
	t.fecDec.DeleteSession(key.clientKey, key.sessionID)
}

func (t *datagramNATTable) getOrCreateBinding(key natSessionKey, conn transport.ServerPacketConn, peerAddr net.Addr, now time.Time) *natBinding {
	rt := &natPeerRoute{conn: conn, peerAddr: peerAddr}
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return nil
	}
	t.clientRoutes[key.clientKey] = rt
	if b := t.bindings[key]; b != nil && !b.closed.Load() {
		b.route.Store(rt)
		t.mu.Unlock()
		return b
	}
	t.mu.Unlock()

	iface := ""
	if t.outboundFn != nil {
		iface = t.outboundFn()
	}
	pc, family, err := netbind.ListenPacket(t.ctx, iface)
	if err != nil {
		return nil
	}
	b := &natBinding{
		key:    key,
		pc:     pc,
		family: family,
	}
	b.route.Store(rt)
	b.lastUsedNs.Store(now.UnixNano())
	if t.fecMode != "off" {
		b.fecEnc = newDatagramFECEncoder(
			key.sessionID,
			t.fecMode,
			func() float64 {
				cur := b.route.Load()
				if cur == nil || t.lossFn == nil {
					return 0
				}
				return t.lossFn(cur.peerAddr)
			},
			func(fecFrame []byte) {
				cur := b.route.Load()
				if cur == nil || cur.conn == nil || cur.peerAddr == nil || b.closed.Load() {
					return
				}
				_, _ = cur.conn.WriteDatagram(cur.peerAddr, transport.FrameKindDatagramFEC, fecFrame)
			},
		)
	}

	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		b.close()
		return nil
	}
	if existing := t.bindings[key]; existing != nil && !existing.closed.Load() {
		existing.route.Store(rt)
		t.mu.Unlock()
		b.close()
		return existing
	}
	t.bindings[key] = b
	t.mu.Unlock()

	go t.readLoop(b)
	return b
}

func (t *datagramNATTable) sendToRemote(b *natBinding, ap netip.AddrPort, domain string, payload []byte, now time.Time) {
	uc, isUDP := b.pc.(*net.UDPConn)
	if isUDP && ap.IsValid() {
		addr := ap.Addr().Unmap()
		if b.family == "udp" || (b.family == "udp4" && addr.Is4()) || (b.family == "udp6" && addr.Is6()) {
			_, _ = uc.WriteToUDPAddrPort(payload, netip.AddrPortFrom(addr, ap.Port()))
			return
		}
	}
	target := domain
	if ap.IsValid() {
		target = ap.String()
	}
	var raddr *net.UDPAddr
	if v, ok := b.addrCache.Load(target); ok {
		ce := v.(*natCachedAddr)
		if now.Before(ce.expiresAt) {
			if ce.addr == nil {
				return
			}
			raddr = ce.addr
		}
	}
	if raddr == nil {
		iface := ""
		if t.outboundFn != nil {
			iface = t.outboundFn()
		}
		// Copy payload before resolving asynchronously so caller can safely reuse its buffer.
		cp := make([]byte, len(payload))
		copy(cp, payload)
		go func() {
			rctx, cancel := context.WithTimeout(t.ctx, 4*time.Second)
			resolved, err := netbind.ResolveUDPAddr(rctx, target, iface, b.family)
			cancel()
			if err != nil {
				b.addrCache.Store(target, &natCachedAddr{addr: nil, expiresAt: time.Now().Add(10 * time.Second)})
				return
			}
			b.addrCache.Store(target, &natCachedAddr{addr: resolved, expiresAt: time.Now().Add(30 * time.Second)})
			_, _ = b.pc.WriteTo(cp, resolved)
		}()
		return
	}
	_, _ = b.pc.WriteTo(payload, raddr)
}

func (t *datagramNATTable) readLoop(b *natBinding) {
	defer func() {
		t.closeBinding(b.key)
	}()
	buf := make([]byte, tunnelproto.MaxUDPPayload)
	var bodyBuf []byte
	uc, isUDP := b.pc.(*net.UDPConn)
	for {
		var (
			n      int
			fromAP netip.AddrPort
			fromS  string
			err    error
		)
		if isUDP {
			n, fromAP, err = uc.ReadFromUDPAddrPort(buf)
			if err == nil && fromAP.Addr().IsValid() {
				fromAP = netip.AddrPortFrom(fromAP.Addr().Unmap(), fromAP.Port())
			}
		} else {
			var from net.Addr
			n, from, err = b.pc.ReadFrom(buf)
			if err == nil && from != nil {
				if ua, ok := from.(*net.UDPAddr); ok {
					if ip, ok := netip.AddrFromSlice(ua.IP); ok {
						fromAP = netip.AddrPortFrom(ip.Unmap(), uint16(ua.Port))
					}
				}
				if !fromAP.IsValid() {
					fromS = from.String()
				}
			}
		}
		if err != nil {
			return
		}
		b.lastUsedNs.Store(time.Now().UnixNano())
		rt := b.route.Load()
		if rt == nil || rt.conn == nil || rt.peerAddr == nil {
			continue
		}
		bodyBuf, err = encodeDatagramBody(bodyBuf[:0], fromAP, fromS, buf[:n])
		if err != nil {
			continue
		}
		dgID := uint16(b.dgramSeq.Add(1))
		maxFrag := defaultDgramFragMax
		if safe := rt.conn.SafeKCPMTU(rt.peerAddr, false); safe > dgramHdrLen+64 && safe-dgramHdrLen < maxFrag {
			maxFrag = safe - dgramHdrLen
		}
		_ = splitDatagramFragments(b.key.sessionID, dgID, bodyBuf, maxFrag, func(frame []byte) {
			_, _ = rt.conn.WriteDatagram(rt.peerAddr, transport.FrameKindDatagram, frame)
			if b.fecEnc != nil && len(frame) >= dgramHdrLen && frame[5] == 1 {
				if parity, ok := b.fecEnc.Observe(dgID, frame); ok {
					_, _ = rt.conn.WriteDatagram(rt.peerAddr, transport.FrameKindDatagramFEC, parity)
				}
			}
		})
	}
}
