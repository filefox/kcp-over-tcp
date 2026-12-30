package udpmasq

import (
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const (
	masqMaxPeers    = 256
	masqIdleTimeout = 30 * time.Second
)

type masqEntry struct {
	key        string
	clientAddr *net.UDPAddr
	replySock  atomic.Pointer[net.UDPConn]
	upstream   *net.UDPConn
	lastSeen   atomic.Int64
	closed     atomic.Bool
}

// masqueradeRelay forwards unauthenticated UDP datagrams (e.g. probes or scanners)
// to a configured HTTP/3 or QUIC origin so the port behaves like a real UDP service.
type masqueradeRelay struct {
	targetAddr atomic.Pointer[net.UDPAddr]
	mu         sync.Mutex
	peers      map[string]*masqEntry
	done       chan struct{}
	closed     atomic.Bool
}

func newMasqueradeRelay(addr string) *masqueradeRelay {
	m := &masqueradeRelay{
		peers: make(map[string]*masqEntry),
		done:  make(chan struct{}),
	}
	m.setTarget(addr)
	go m.gcLoop()
	return m
}

func (m *masqueradeRelay) setTarget(addr string) {
	if addr == "" {
		m.targetAddr.Store(nil)
		return
	}
	ua, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		m.targetAddr.Store(nil)
		return
	}
	m.targetAddr.Store(ua)
}

func (m *masqueradeRelay) forward(replySock *net.UDPConn, clientAddr *net.UDPAddr, pkt []byte) {
	target := m.targetAddr.Load()
	if target == nil || m.closed.Load() || len(pkt) == 0 {
		return
	}
	key := clientAddr.String()
	nowNs := time.Now().UnixNano()

	m.mu.Lock()
	e := m.peers[key]
	if e == nil {
		if len(m.peers) >= masqMaxPeers {
			// Evict the stalest entry when bounded capacity is reached.
			var oldestKey string
			var oldestNs int64
			for k, cand := range m.peers {
				ls := cand.lastSeen.Load()
				if oldestKey == "" || ls < oldestNs {
					oldestKey, oldestNs = k, ls
				}
			}
			if oldestKey != "" {
				if victim := m.peers[oldestKey]; victim != nil {
					victim.close()
				}
				delete(m.peers, oldestKey)
			}
		}
		up, err := net.DialUDP("udp", nil, target)
		if err != nil {
			m.mu.Unlock()
			return
		}
		e = &masqEntry{
			key:        key,
			clientAddr: cloneUDPAddr(clientAddr),
			upstream:   up,
		}
		e.replySock.Store(replySock)
		e.lastSeen.Store(nowNs)
		m.peers[key] = e
		go m.relayBack(e)
	} else {
		e.replySock.Store(replySock)
		e.lastSeen.Store(nowNs)
	}
	up := e.upstream
	m.mu.Unlock()

	_, _ = up.Write(pkt)
}

func (m *masqueradeRelay) relayBack(e *masqEntry) {
	var buf [2048]byte
	for {
		_ = e.upstream.SetReadDeadline(time.Now().Add(5 * time.Second))
		n, err := e.upstream.Read(buf[:])
		if err != nil {
			if e.closed.Load() || m.closed.Load() {
				return
			}
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				if time.Now().UnixNano()-e.lastSeen.Load() > int64(masqIdleTimeout) {
					m.remove(e)
					return
				}
				continue
			}
			m.remove(e)
			return
		}
		if n > 0 && !e.closed.Load() {
			e.lastSeen.Store(time.Now().UnixNano())
			if rs := e.replySock.Load(); rs != nil {
				_, _ = rs.WriteToUDP(buf[:n], e.clientAddr)
			}
		}
	}
}

func (m *masqueradeRelay) remove(e *masqEntry) {
	m.mu.Lock()
	if cur := m.peers[e.key]; cur == e {
		delete(m.peers, e.key)
	}
	m.mu.Unlock()
	e.close()
}

func (m *masqueradeRelay) gcLoop() {
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-m.done:
			return
		case <-t.C:
			cutoff := time.Now().Add(-masqIdleTimeout).UnixNano()
			var stale []*masqEntry
			m.mu.Lock()
			for k, e := range m.peers {
				if e.lastSeen.Load() < cutoff {
					stale = append(stale, e)
					delete(m.peers, k)
				}
			}
			m.mu.Unlock()
			for _, e := range stale {
				e.close()
			}
		}
	}
}

func (m *masqueradeRelay) close() {
	if m.closed.Swap(true) {
		return
	}
	close(m.done)
	m.mu.Lock()
	all := make([]*masqEntry, 0, len(m.peers))
	for k, e := range m.peers {
		all = append(all, e)
		delete(m.peers, k)
	}
	m.mu.Unlock()
	for _, e := range all {
		e.close()
	}
}

func (e *masqEntry) close() {
	if e.closed.Swap(true) {
		return
	}
	_ = e.upstream.Close()
}

func cloneUDPAddr(a *net.UDPAddr) *net.UDPAddr {
	if a == nil {
		return nil
	}
	ip := make(net.IP, len(a.IP))
	copy(ip, a.IP)
	return &net.UDPAddr{IP: ip, Port: a.Port, Zone: a.Zone}
}
