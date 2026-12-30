package routing

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"errors"
	"io"
	"net/netip"
	"os"
	"strings"
)

type domainNode struct {
	exact    bool
	suffix   bool
	children map[string]*domainNode
}

// DomainTrie performs fast reversed-label exact and suffix domain matching.
type DomainTrie struct {
	root domainNode
}

func normalizeDomain(d string) string {
	d = strings.ToLower(strings.TrimSpace(d))
	d = strings.TrimSuffix(d, ".")
	d = strings.TrimPrefix(d, "*.")
	d = strings.TrimPrefix(d, ".")
	return d
}

func (t *DomainTrie) insert(domain string, isSuffix bool) {
	domain = normalizeDomain(domain)
	if domain == "" {
		return
	}
	labels := strings.Split(domain, ".")
	cur := &t.root
	for i := len(labels) - 1; i >= 0; i-- {
		lbl := labels[i]
		if lbl == "" {
			continue
		}
		if cur.children == nil {
			cur.children = make(map[string]*domainNode, 4)
		}
		next := cur.children[lbl]
		if next == nil {
			next = &domainNode{}
			cur.children[lbl] = next
		}
		cur = next
	}
	if isSuffix {
		cur.suffix = true
	} else {
		cur.exact = true
	}
}

func (t *DomainTrie) AddExact(domain string)  { t.insert(domain, false) }
func (t *DomainTrie) AddSuffix(domain string) { t.insert(domain, true) }

// Match returns true if domain matches any exact or suffix rule in the trie.
func (t *DomainTrie) Match(domain string) bool {
	if t == nil {
		return false
	}
	domain = normalizeDomain(domain)
	if domain == "" {
		return false
	}
	labels := strings.Split(domain, ".")
	cur := &t.root
	for i := len(labels) - 1; i >= 0; i-- {
		if cur.children == nil {
			return false
		}
		next := cur.children[labels[i]]
		if next == nil {
			return false
		}
		cur = next
		if cur.suffix {
			return true
		}
	}
	return cur.exact
}

// IPPrefixSet holds IPv4/IPv6 CIDR prefixes for fast membership lookup.
type IPPrefixSet struct {
	v4 []netip.Prefix
	v6 []netip.Prefix
}

func (s *IPPrefixSet) Add(p netip.Prefix) {
	p = p.Masked()
	if !p.IsValid() {
		return
	}
	if p.Addr().Is4() {
		s.v4 = append(s.v4, p)
	} else {
		s.v6 = append(s.v6, p)
	}
}

func (s *IPPrefixSet) AddString(cidr string) error {
	p, err := netip.ParsePrefix(strings.TrimSpace(cidr))
	if err != nil {
		return err
	}
	s.Add(p)
	return nil
}

func (s *IPPrefixSet) Contains(addr netip.Addr) bool {
	if s == nil || !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	if addr.Is4() {
		for _, p := range s.v4 {
			if p.Contains(addr) {
				return true
			}
		}
		return false
	}
	for _, p := range s.v6 {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// RuleSet stores domain, keyword, CIDR, and port entries parsed from an .srs or text file.
type RuleSet struct {
	Domains  DomainTrie
	Keywords []string
	CIDRs    IPPrefixSet
	Ports    map[uint16]bool
}

func (rs *RuleSet) Match(domain string, ip netip.Addr, port uint16) bool {
	if rs == nil {
		return false
	}
	if domain != "" {
		if rs.Domains.Match(domain) {
			return true
		}
		ld := strings.ToLower(domain)
		for _, kw := range rs.Keywords {
			if strings.Contains(ld, kw) {
				return true
			}
		}
	}
	if ip.IsValid() && rs.CIDRs.Contains(ip) {
		return true
	}
	if port != 0 && len(rs.Ports) > 0 && rs.Ports[port] {
		return true
	}
	return false
}

// LoadRuleSet loads either a sing-box binary .srs file (magic "SRS", zlib) or
// a plain-text rule list (.list / Clash rule lines).
func LoadRuleSet(path string) (*RuleSet, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(data) >= 4 && data[0] == 'S' && data[1] == 'R' && data[2] == 'S' {
		return ParseSRS(data)
	}
	return ParseTextRuleSet(data), nil
}

// ParseTextRuleSet parses plain-text rule lists (one entry per line, supporting
// Clash prefixes like DOMAIN, DOMAIN-SUFFIX, DOMAIN-KEYWORD, IP-CIDR, IP-CIDR6).
func ParseTextRuleSet(data []byte) *RuleSet {
	rs := &RuleSet{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
			continue
		}
		parts := strings.Split(line, ",")
		if len(parts) >= 2 {
			typ := strings.ToUpper(strings.TrimSpace(parts[0]))
			val := strings.TrimSpace(parts[1])
			switch typ {
			case "DOMAIN", "FULL":
				rs.Domains.AddExact(val)
				continue
			case "DOMAIN-SUFFIX", "SUFFIX":
				rs.Domains.AddSuffix(val)
				continue
			case "DOMAIN-KEYWORD", "KEYWORD":
				rs.Keywords = append(rs.Keywords, strings.ToLower(val))
				continue
			case "IP-CIDR", "IP-CIDR6", "CIDR":
				_ = rs.CIDRs.AddString(val)
				continue
			}
		}
		if strings.Contains(line, "/") {
			if rs.CIDRs.AddString(line) == nil {
				continue
			}
		}
		if strings.HasPrefix(line, "+.") || strings.HasPrefix(line, "*.") || strings.HasPrefix(line, ".") {
			rs.Domains.AddSuffix(line)
		} else {
			rs.Domains.AddSuffix(line)
		}
	}
	return rs
}

// ParseSRS decodes a compact sing-box binary rule-set (.srs v1-v3) extracting
// domain, domain_suffix, domain_keyword, ip_cidr, port, and port_range items.
func ParseSRS(data []byte) (*RuleSet, error) {
	if len(data) < 5 || data[0] != 'S' || data[1] != 'R' || data[2] != 'S' {
		return nil, errors.New("routing: invalid SRS magic header")
	}
	ver := data[3]
	if ver < 1 || ver > 3 {
		return nil, errors.New("routing: unsupported SRS version")
	}
	zr, err := zlib.NewReader(bytes.NewReader(data[4:]))
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	raw, err := io.ReadAll(io.LimitReader(zr, 32*1024*1024))
	if err != nil {
		return nil, err
	}
	rs := &RuleSet{}
	r := bytes.NewReader(raw)
	nRules, err := binary.ReadUvarint(r)
	if err != nil {
		return nil, err
	}
	for i := uint64(0); i < nRules; i++ {
		if err := readSRSRule(r, rs); err != nil {
			return nil, err
		}
	}
	return rs, nil
}

func readSRSRule(r *bytes.Reader, rs *RuleSet) error {
	mode, err := r.ReadByte()
	if err != nil {
		return err
	}
	if mode == 1 { // logical rule
		_, err = r.ReadByte() // mode (and/or)
		if err != nil {
			return err
		}
		cnt, err := binary.ReadUvarint(r)
		if err != nil {
			return err
		}
		for i := uint64(0); i < cnt; i++ {
			if err := readSRSRule(r, rs); err != nil {
				return err
			}
		}
		_, _ = r.ReadByte() // invert
		return nil
	}
	for {
		itemType, err := r.ReadByte()
		if err != nil {
			return err
		}
		if itemType == 0xFF { // end of rule
			return nil
		}
		switch itemType {
		case 0: // domain exact list
			list, err := readSRSStringList(r)
			if err != nil {
				return err
			}
			for _, d := range list {
				rs.Domains.AddExact(d)
			}
		case 1: // domain_suffix list
			list, err := readSRSStringList(r)
			if err != nil {
				return err
			}
			for _, d := range list {
				rs.Domains.AddSuffix(d)
			}
		case 2: // domain_keyword list
			list, err := readSRSStringList(r)
			if err != nil {
				return err
			}
			for _, kw := range list {
				rs.Keywords = append(rs.Keywords, strings.ToLower(kw))
			}
		case 6: // ip_cidr (count + raw prefix bytes)
			cnt, err := binary.ReadUvarint(r)
			if err != nil {
				return err
			}
			for i := uint64(0); i < cnt; i++ {
				alen, err := r.ReadByte()
				if err != nil || (alen != 4 && alen != 16) {
					return errors.New("routing: invalid SRS ip_cidr addr length")
				}
				ipBytes := make([]byte, alen)
				if _, err := io.ReadFull(r, ipBytes); err != nil {
					return err
				}
				bits, err := r.ReadByte()
				if err != nil {
					return err
				}
				addr, _ := netip.AddrFromSlice(ipBytes)
				rs.CIDRs.Add(netip.PrefixFrom(addr, int(bits)))
			}
		case 8: // port list
			cnt, err := binary.ReadUvarint(r)
			if err != nil {
				return err
			}
			if rs.Ports == nil {
				rs.Ports = make(map[uint16]bool, cnt)
			}
			for i := uint64(0); i < cnt; i++ {
				var pb [2]byte
				if _, err := io.ReadFull(r, pb[:]); err != nil {
					return err
				}
				rs.Ports[binary.BigEndian.Uint16(pb[:])] = true
			}
		default:
			// Unknown/unsupported item type stops further parsing cleanly.
			return nil
		}
	}
}

func readSRSStringList(r *bytes.Reader) ([]string, error) {
	cnt, err := binary.ReadUvarint(r)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, cnt)
	for i := uint64(0); i < cnt; i++ {
		slen, err := binary.ReadUvarint(r)
		if err != nil || slen > 4096 {
			return nil, errors.New("routing: invalid SRS string length")
		}
		buf := make([]byte, slen)
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		out = append(out, string(buf))
	}
	return out, nil
}
