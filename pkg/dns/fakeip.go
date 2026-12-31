package dns

import (
	"container/list"
	"encoding/binary"
	"errors"
	"net/netip"
	"strings"
	"sync"
)

const defaultFakeIPMax = 16384

type fakeEntry struct {
	domain string
	addr   netip.Addr
}

type fakePoolFamily struct {
	prefix   netip.Prefix
	base     netip.Addr
	total    uint64
	cursor   uint64
	maxItems int

	byDomain map[string]*list.Element
	byAddr   map[netip.Addr]*list.Element
	lru      *list.List
}

func newFakePoolFamily(prefix netip.Prefix, maxItems int) (*fakePoolFamily, error) {
	prefix = prefix.Masked()
	if !prefix.IsValid() {
		return nil, errors.New("dns: invalid fake-ip prefix")
	}
	bits := 32 - prefix.Bits()
	if prefix.Addr().Is6() {
		bits = 128 - prefix.Bits()
	}
	if bits < 4 {
		return nil, errors.New("dns: fake-ip prefix too small")
	}
	var total uint64
	if bits >= 32 {
		total = 1 << 24
	} else {
		total = uint64(1) << bits
	}
	// Reserve first 4 addresses (.0 network, .1 TUN gateway, .2 TUN DNS, .3 /30 broadcast).
	if total <= 5 {
		return nil, errors.New("dns: fake-ip prefix has insufficient usable addresses")
	}
	if maxItems <= 0 {
		maxItems = defaultFakeIPMax
	}
	if uint64(maxItems) > total-5 {
		maxItems = int(total - 5)
	}
	return &fakePoolFamily{
		prefix:   prefix,
		base:     prefix.Addr(),
		total:    total,
		cursor:   4, // skip .0, .1, .2, .3
		maxItems: maxItems,
		byDomain: make(map[string]*list.Element, 256),
		byAddr:   make(map[netip.Addr]*list.Element, 256),
		lru:      list.New(),
	}, nil
}

func (f *fakePoolFamily) addrAt(offset uint64) netip.Addr {
	if f.base.Is4() {
		b := f.base.As4()
		v := binary.BigEndian.Uint32(b[:]) + uint32(offset)
		binary.BigEndian.PutUint32(b[:], v)
		return netip.AddrFrom4(b)
	}
	b := f.base.As16()
	lo := binary.BigEndian.Uint64(b[8:16]) + offset
	binary.BigEndian.PutUint64(b[8:16], lo)
	return netip.AddrFrom16(b)
}

func (f *fakePoolFamily) allocate(domain string) netip.Addr {
	if elem, ok := f.byDomain[domain]; ok {
		f.lru.MoveToFront(elem)
		return elem.Value.(*fakeEntry).addr
	}
	if f.lru.Len() >= f.maxItems {
		back := f.lru.Back()
		if back != nil {
			ent := back.Value.(*fakeEntry)
			delete(f.byDomain, ent.domain)
			delete(f.byAddr, ent.addr)
			f.lru.Remove(back)
			// Reuse evicted FakeIP immediately.
			ent.domain = domain
			elem := f.lru.PushFront(ent)
			f.byDomain[domain] = elem
			f.byAddr[ent.addr] = elem
			return ent.addr
		}
	}
	var addr netip.Addr
	for i := uint64(0); i < f.total; i++ {
		off := f.cursor
		f.cursor++
		if f.cursor >= f.total-1 {
			f.cursor = 4
		}
		cand := f.addrAt(off)
		if _, used := f.byAddr[cand]; !used {
			addr = cand
			break
		}
	}
	if !addr.IsValid() {
		addr = f.addrAt(4)
	}
	ent := &fakeEntry{domain: domain, addr: addr}
	elem := f.lru.PushFront(ent)
	f.byDomain[domain] = elem
	f.byAddr[addr] = elem
	return addr
}

func (f *fakePoolFamily) lookup(addr netip.Addr) (string, bool) {
	if elem, ok := f.byAddr[addr]; ok {
		f.lru.MoveToFront(elem)
		return elem.Value.(*fakeEntry).domain, true
	}
	return "", false
}

// FakeIPPool maintains bidirectional LRU mappings for IPv4 and IPv6 FakeIP ranges.
type FakeIPPool struct {
	mu sync.Mutex
	v4 *fakePoolFamily
	v6 *fakePoolFamily
}

// NewFakeIPPool constructs a dual-stack FakeIP pool (range6 may be empty to disable IPv6 FakeIP).
func NewFakeIPPool(range4, range6 string, maxItems int) (*FakeIPPool, error) {
	p := &FakeIPPool{}
	if strings.TrimSpace(range4) != "" {
		pfx, err := netip.ParsePrefix(strings.TrimSpace(range4))
		if err != nil || !pfx.Addr().Is4() {
			return nil, errors.New("dns: invalid IPv4 fake_ip_range")
		}
		f, err := newFakePoolFamily(pfx, maxItems)
		if err != nil {
			return nil, err
		}
		p.v4 = f
	}
	if strings.TrimSpace(range6) != "" {
		pfx, err := netip.ParsePrefix(strings.TrimSpace(range6))
		if err != nil || !pfx.Addr().Is6() {
			return nil, errors.New("dns: invalid IPv6 fake_ip_range6")
		}
		f, err := newFakePoolFamily(pfx, maxItems)
		if err != nil {
			return nil, err
		}
		p.v6 = f
	}
	return p, nil
}

// Allocate returns a FakeIP for domain and qtype (TypeA or TypeAAAA).
func (p *FakeIPPool) Allocate(domain string, qtype uint16) (netip.Addr, bool) {
	if p == nil {
		return netip.Addr{}, false
	}
	domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	if domain == "" {
		return netip.Addr{}, false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	switch qtype {
	case TypeA:
		if p.v4 == nil {
			return netip.Addr{}, false
		}
		return p.v4.allocate(domain), true
	case TypeAAAA:
		if p.v6 == nil {
			return netip.Addr{}, false
		}
		return p.v6.allocate(domain), true
	default:
		return netip.Addr{}, false
	}
}

// Lookup resolves a FakeIP back to its original domain name.
func (p *FakeIPPool) Lookup(addr netip.Addr) (string, bool) {
	if p == nil || !addr.IsValid() {
		return "", false
	}
	addr = addr.Unmap()
	p.mu.Lock()
	defer p.mu.Unlock()
	if addr.Is4() && p.v4 != nil {
		return p.v4.lookup(addr)
	}
	if addr.Is6() && p.v6 != nil {
		return p.v6.lookup(addr)
	}
	return "", false
}

// Contains reports whether addr falls inside either configured FakeIP CIDR range.
func (p *FakeIPPool) Contains(addr netip.Addr) bool {
	if p == nil || !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	if addr.Is4() && p.v4 != nil {
		return p.v4.prefix.Contains(addr)
	}
	if addr.Is6() && p.v6 != nil {
		return p.v6.prefix.Contains(addr)
	}
	return false
}
