package routing

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"

	"kot/internal/config"
	"kot/pkg/dns"
)

// Action represents the routing outcome for a connection or DNS query.
type Action uint8

const (
	ActionProxy Action = iota
	ActionDirect
	ActionBlock
)

// Decision pairs a routing action with an optional explicit endpoint target (e.g. "jp").
type Decision struct {
	Action   Action
	Endpoint string
}

type ruleEntry struct {
	matchType string // DOMAIN, DOMAIN-SUFFIX, DOMAIN-KEYWORD, IP-CIDR, DST-PORT
	value     string
	cidr      netip.Prefix
	port      uint16
	decision  Decision
}

type compiledRuleSet struct {
	set      *RuleSet
	decision Decision
}

type routerState struct {
	mode string

	// Anti-loop rules always win over user/global/builtin rules.
	serverDomains DomainTrie
	serverCIDRs   IPPrefixSet

	blockDomains  DomainTrie
	blockCIDRs    IPPrefixSet
	directDomains DomainTrie
	directCIDRs   IPPrefixSet
	proxyDomains  DomainTrie
	proxyCIDRs    IPPrefixSet

	rules    []ruleEntry
	ruleSets []compiledRuleSet

	builtinDirectDomains DomainTrie
	builtinDirectCIDRs   IPPrefixSet
	builtinBlockDomains  DomainTrie
}

// Router evaluates connections and DNS queries across anti-loop, explicit,
// rule-set (.srs/text), and built-in rules with zero-lock atomic hot-reload.
type Router struct {
	state atomic.Pointer[routerState]

	DirectCount atomic.Uint64
	ProxyCount  atomic.Uint64
	BlockCount  atomic.Uint64
}

// NewRouter builds a Router from config plus anti-loop server IPs/domains.
func NewRouter(cfg config.RoutingConfig, serverAddrs []string) (*Router, error) {
	r := &Router{}
	if err := r.Reload(cfg, serverAddrs); err != nil {
		return nil, err
	}
	return r, nil
}

// Reload atomically replaces all routing rules, mode, and anti-loop entries.
func (r *Router) Reload(cfg config.RoutingConfig, serverAddrs []string) error {
	st := &routerState{
		mode: strings.ToLower(strings.TrimSpace(cfg.Mode)),
	}
	if st.mode == "" {
		st.mode = config.DefaultRoutingMode
	}

	// Anti-loop: inject every configured server IP/host as strict DIRECT.
	for _, raw := range serverAddrs {
		host := strings.TrimSpace(raw)
		if host == "" {
			continue
		}
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		host = strings.Trim(host, "[]")
		if ip, err := netip.ParseAddr(host); err == nil {
			ip = ip.Unmap()
			bits := 32
			if ip.Is6() {
				bits = 128
			}
			st.serverCIDRs.Add(netip.PrefixFrom(ip, bits))
		} else if host != "" {
			st.serverDomains.AddExact(host)
		}
	}

	for _, d := range cfg.BlockDomains {
		st.blockDomains.AddSuffix(d)
	}
	for _, d := range cfg.DirectDomains {
		st.directDomains.AddSuffix(d)
	}
	for _, d := range cfg.ProxyDomains {
		st.proxyDomains.AddSuffix(d)
	}
	for _, c := range cfg.BlockCIDRs {
		if err := st.blockCIDRs.AddString(c); err != nil {
			return fmt.Errorf("routing block_cidrs %q: %w", c, err)
		}
	}
	for _, c := range cfg.DirectCIDRs {
		if err := st.directCIDRs.AddString(c); err != nil {
			return fmt.Errorf("routing direct_cidrs %q: %w", c, err)
		}
	}
	for _, c := range cfg.ProxyCIDRs {
		if err := st.proxyCIDRs.AddString(c); err != nil {
			return fmt.Errorf("routing proxy_cidrs %q: %w", c, err)
		}
	}

	for _, line := range cfg.Rules {
		ent, err := parseRuleLine(line)
		if err != nil {
			return err
		}
		if ent != nil {
			st.rules = append(st.rules, *ent)
		}
	}
	for _, rsCfg := range cfg.RuleSets {
		dec, err := parseAction(rsCfg.Action)
		if err != nil {
			return fmt.Errorf("rule_set %q: %w", rsCfg.Path, err)
		}
		rs, err := LoadRuleSet(rsCfg.Path)
		if err != nil {
			return fmt.Errorf("load rule_set %q: %w", rsCfg.Path, err)
		}
		st.ruleSets = append(st.ruleSets, compiledRuleSet{set: rs, decision: dec})
	}

	if cfg.BuiltinRulesEnabled() {
		for _, c := range builtinDirectCIDRs {
			_ = st.builtinDirectCIDRs.AddString(c)
		}
		for _, d := range builtinDirectSuffixes {
			st.builtinDirectDomains.AddSuffix(d)
		}
		for _, d := range builtinBlockSuffixes {
			st.builtinBlockDomains.AddSuffix(d)
		}
	}
	r.state.Store(st)
	return nil
}

func parseAction(raw string) (Decision, error) {
	s := strings.TrimSpace(raw)
	up := strings.ToUpper(s)
	switch {
	case up == "DIRECT":
		return Decision{Action: ActionDirect}, nil
	case up == "PROXY":
		return Decision{Action: ActionProxy}, nil
	case up == "BLOCK" || up == "REJECT":
		return Decision{Action: ActionBlock}, nil
	case strings.HasPrefix(up, "PROXY:"):
		return Decision{Action: ActionProxy, Endpoint: strings.TrimSpace(s[6:])}, nil
	default:
		return Decision{}, fmt.Errorf("unsupported routing action %q", raw)
	}
}

func parseRuleLine(line string) (*ruleEntry, error) {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return nil, nil
	}
	parts := strings.Split(line, ",")
	if len(parts) < 2 {
		return nil, fmt.Errorf("invalid routing rule %q", line)
	}
	typ := strings.ToUpper(strings.TrimSpace(parts[0]))
	if typ == "MATCH" {
		dec, err := parseAction(parts[1])
		if err != nil {
			return nil, err
		}
		return &ruleEntry{matchType: "MATCH", decision: dec}, nil
	}
	if len(parts) < 3 {
		return nil, fmt.Errorf("invalid routing rule %q", line)
	}
	val := strings.TrimSpace(parts[1])
	dec, err := parseAction(parts[2])
	if err != nil {
		return nil, err
	}
	ent := &ruleEntry{matchType: typ, value: strings.ToLower(val), decision: dec}
	switch typ {
	case "IP-CIDR", "IP-CIDR6":
		p, err := netip.ParsePrefix(val)
		if err != nil {
			return nil, fmt.Errorf("invalid CIDR in rule %q: %w", line, err)
		}
		ent.cidr = p.Masked()
	case "DST-PORT":
		pn, err := strconv.Atoi(val)
		if err != nil || pn < 1 || pn > 65535 {
			return nil, fmt.Errorf("invalid port in rule %q", line)
		}
		ent.port = uint16(pn)
	case "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD":
	default:
		return nil, fmt.Errorf("unsupported rule type %q", typ)
	}
	return ent, nil
}

// Mode returns the active routing mode ("rule", "global", or "direct").
func (r *Router) Mode() string {
	st := r.state.Load()
	if st == nil {
		return config.DefaultRoutingMode
	}
	return st.mode
}

// DecideDomain returns a DNS-layer action for domain.
func (r *Router) DecideDomain(domain string) dns.Action {
	dec := r.DecideNoCount(domain, netip.Addr{}, 0)
	switch dec.Action {
	case ActionDirect:
		return dns.ActionDirect
	case ActionBlock:
		return dns.ActionBlock
	default:
		return dns.ActionProxy
	}
}

// Decide evaluates (domain, ip, port) and increments live telemetry counters.
func (r *Router) Decide(domain string, ip netip.Addr, port uint16) Decision {
	dec := r.DecideNoCount(domain, ip, port)
	switch dec.Action {
	case ActionDirect:
		r.DirectCount.Add(1)
	case ActionBlock:
		r.BlockCount.Add(1)
	default:
		r.ProxyCount.Add(1)
	}
	return dec
}

// DecideNoCount evaluates (domain, ip, port) without incrementing telemetry counters.
func (r *Router) DecideNoCount(domain string, ip netip.Addr, port uint16) Decision {
	st := r.state.Load()
	if st == nil {
		return Decision{Action: ActionProxy}
	}
	dom := normalizeDomain(domain)
	if ip.IsValid() {
		ip = ip.Unmap()
	}

	// Anti-loop always wins.
	if (dom != "" && st.serverDomains.Match(dom)) || (ip.IsValid() && st.serverCIDRs.Contains(ip)) {
		return Decision{Action: ActionDirect}
	}
	// Always keep loopback and private LAN direct.
	if ip.IsValid() && st.builtinDirectCIDRs.Contains(ip) {
		return Decision{Action: ActionDirect}
	}

	switch st.mode {
	case "direct":
		return Decision{Action: ActionDirect}
	case "global":
		return Decision{Action: ActionProxy}
	}

	// Explicit ordered rules first.
	for _, ent := range st.rules {
		switch ent.matchType {
		case "MATCH":
			return ent.decision
		case "DOMAIN":
			if dom != "" && dom == ent.value {
				return ent.decision
			}
		case "DOMAIN-SUFFIX":
			if dom != "" && (dom == ent.value || strings.HasSuffix(dom, "."+ent.value)) {
				return ent.decision
			}
		case "DOMAIN-KEYWORD":
			if dom != "" && strings.Contains(dom, ent.value) {
				return ent.decision
			}
		case "IP-CIDR", "IP-CIDR6":
			if ip.IsValid() && ent.cidr.Contains(ip) {
				return ent.decision
			}
		case "DST-PORT":
			if port != 0 && port == ent.port {
				return ent.decision
			}
		}
	}

	if (dom != "" && st.blockDomains.Match(dom)) || (ip.IsValid() && st.blockCIDRs.Contains(ip)) {
		return Decision{Action: ActionBlock}
	}
	if (dom != "" && st.directDomains.Match(dom)) || (ip.IsValid() && st.directCIDRs.Contains(ip)) {
		return Decision{Action: ActionDirect}
	}
	if (dom != "" && st.proxyDomains.Match(dom)) || (ip.IsValid() && st.proxyCIDRs.Contains(ip)) {
		return Decision{Action: ActionProxy}
	}
	for _, rs := range st.ruleSets {
		if rs.set.Match(dom, ip, port) {
			return rs.decision
		}
	}
	if dom != "" && st.builtinBlockDomains.Match(dom) {
		return Decision{Action: ActionBlock}
	}
	if dom != "" && st.builtinDirectDomains.Match(dom) {
		return Decision{Action: ActionDirect}
	}
	return Decision{Action: ActionProxy}
}
