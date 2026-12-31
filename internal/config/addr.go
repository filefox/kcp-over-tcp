package config

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
)

// ParseServerAddr parses a client server_addr supporting IPv4, bracketed/bare IPv6,
// or DNS hostname, with an optional ":port" suffix. When no port is specified,
// DefaultServerPort (443) is used. For literal IPs, the returned netip.Addr is valid
// and normalized (unmapped). For hostnames, the returned netip.Addr is invalid.
func ParseServerAddr(addr string) (host string, port uint16, ip netip.Addr, err error) {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return "", 0, netip.Addr{}, errors.New("address is empty")
	}

	// Bare IPv4 or IPv6 literal without port.
	if parsed, parseErr := netip.ParseAddr(addr); parseErr == nil {
		if parsed.Zone() != "" {
			return "", 0, netip.Addr{}, fmt.Errorf("address %q must not contain an IPv6 zone", addr)
		}
		parsed = parsed.Unmap()
		return parsed.String(), DefaultServerPort, parsed, nil
	}

	// Bracketed IPv6 literal without port (e.g. "[2001:db8::1]").
	if strings.HasPrefix(addr, "[") && strings.HasSuffix(addr, "]") {
		inner := addr[1 : len(addr)-1]
		parsed, parseErr := netip.ParseAddr(inner)
		if parseErr != nil || !parsed.Is6() || parsed.Zone() != "" {
			return "", 0, netip.Addr{}, fmt.Errorf("bracketed host %q must be a valid IPv6 address", addr)
		}
		parsed = parsed.Unmap()
		return parsed.String(), DefaultServerPort, parsed, nil
	}

	// host:port form.
	if h, portStr, splitErr := net.SplitHostPort(addr); splitErr == nil {
		if h == "" {
			return "", 0, netip.Addr{}, fmt.Errorf("host is required in %q", addr)
		}
		portNum, convErr := strconv.Atoi(portStr)
		if convErr != nil || portNum <= 0 || portNum > 65535 {
			return "", 0, netip.Addr{}, fmt.Errorf("invalid port %q", portStr)
		}
		if strings.HasPrefix(addr, "[") {
			parsed, parseErr := netip.ParseAddr(h)
			if parseErr != nil || !parsed.Is6() || parsed.Zone() != "" {
				return "", 0, netip.Addr{}, fmt.Errorf("bracketed host %q must be a valid IPv6 address", h)
			}
			parsed = parsed.Unmap()
			return parsed.String(), uint16(portNum), parsed, nil
		}
		if parsed, parseErr := netip.ParseAddr(h); parseErr == nil {
			if parsed.Zone() != "" {
				return "", 0, netip.Addr{}, fmt.Errorf("host %q must not contain an IPv6 zone", h)
			}
			parsed = parsed.Unmap()
			return parsed.String(), uint16(portNum), parsed, nil
		}
		if !isValidHostname(h) {
			return "", 0, netip.Addr{}, fmt.Errorf("host %q must be a valid IP address or domain name", h)
		}
		return h, uint16(portNum), netip.Addr{}, nil
	} else if strings.Contains(addr, ":") {
		return "", 0, netip.Addr{}, fmt.Errorf("split host:port %q: %w", addr, splitErr)
	}

	// Bare hostname without port.
	if !isValidHostname(addr) {
		return "", 0, netip.Addr{}, fmt.Errorf("host %q must be a valid IP address or domain name", addr)
	}
	return addr, DefaultServerPort, netip.Addr{}, nil
}

func isValidHostname(host string) bool {
	if host == "" {
		return false
	}
	// Allow a single trailing dot for FQDNs.
	h := strings.TrimSuffix(host, ".")
	if h == "" || len(h) > 253 {
		return false
	}
	labels := strings.Split(h, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
			isDigit := c >= '0' && c <= '9'
			if !isAlpha && !isDigit && c != '-' {
				return false
			}
		}
	}
	// Reject all-numeric final labels (e.g. "12345" or malformed IPv4 "999.999.999.999").
	last := labels[len(labels)-1]
	allDigits := true
	for i := 0; i < len(last); i++ {
		if last[i] < '0' || last[i] > '9' {
			allDigits = false
			break
		}
	}
	return !allDigits
}

var lookupNetIP = func(ctx context.Context, network, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, network, host)
}

// ResolveServerAddr parses a client server_addr (with default port 443 when omitted)
// and resolves DNS hostnames to a single normalized netip.Addr.
// If localIP is specified, the resolved address matches its IP family.
// Otherwise IPv4 is preferred when available, falling back to IPv6.
func ResolveServerAddr(ctx context.Context, addr, localIP string) (netip.Addr, uint16, error) {
	return ResolveServerAddrPrefer(ctx, addr, localIP, netip.Addr{})
}

// ResolveServerAddrPrefer behaves like ResolveServerAddr, except when preferIP
// is valid and still present in the DNS answer (matching localIP's family if set),
// preferIP is kept to avoid flapping across round-robin DNS records.
func ResolveServerAddrPrefer(ctx context.Context, addr, localIP string, preferIP netip.Addr) (netip.Addr, uint16, error) {
	host, port, ip, err := ParseServerAddr(addr)
	if err != nil {
		return netip.Addr{}, 0, err
	}
	if ip.IsValid() {
		return ip, port, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if preferIP.IsValid() {
		preferIP = preferIP.Unmap()
	}
	addrs, err := lookupNetIP(ctx, "ip", host)
	if err != nil {
		return netip.Addr{}, 0, fmt.Errorf("resolve server host %q: %w", host, err)
	}
	var wantV6 *bool
	if localIP != "" {
		if lip, parseErr := netip.ParseAddr(localIP); parseErr == nil && lip.Zone() == "" {
			v6 := lip.Unmap().Is6()
			wantV6 = &v6
		}
	}
	var firstV4, firstV6 netip.Addr
	for _, a := range addrs {
		if !a.IsValid() || a.Zone() != "" {
			continue
		}
		a = a.Unmap()
		if wantV6 != nil && a.Is6() != *wantV6 {
			continue
		}
		if preferIP.IsValid() && a == preferIP {
			return preferIP, port, nil
		}
		if a.Is4() && !firstV4.IsValid() {
			firstV4 = a
		} else if a.Is6() && !firstV6.IsValid() {
			firstV6 = a
		}
	}
	if wantV6 != nil {
		if *wantV6 && firstV6.IsValid() {
			return firstV6, port, nil
		}
		if !*wantV6 && firstV4.IsValid() {
			return firstV4, port, nil
		}
		fam := "IPv4"
		if *wantV6 {
			fam = "IPv6"
		}
		return netip.Addr{}, 0, fmt.Errorf("resolved server host %q has no %s address matching local_ip %s", host, fam, localIP)
	}
	if firstV4.IsValid() {
		return firstV4, port, nil
	}
	if firstV6.IsValid() {
		return firstV6, port, nil
	}
	return netip.Addr{}, 0, fmt.Errorf("no IP address found for server host %q", host)
}

func parsePortSpecs(specs []string, portSet map[uint16]struct{}, maxPorts int, fieldName string) error {
	addPort := func(p int) error {
		if p <= 0 || p > 65535 {
			return fmt.Errorf("invalid %s port %d: must be in [1, 65535]", fieldName, p)
		}
		portSet[uint16(p)] = struct{}{}
		if len(portSet) > maxPorts {
			return fmt.Errorf("too many %s ports: max %d", fieldName, maxPorts)
		}
		return nil
	}
	for _, raw := range specs {
		for _, tok := range strings.Split(raw, ",") {
			tok = strings.TrimSpace(tok)
			if tok == "" {
				continue
			}
			if loStr, hiStr, isRange := strings.Cut(tok, "-"); isRange {
				lo, err := strconv.Atoi(strings.TrimSpace(loStr))
				if err != nil {
					return fmt.Errorf("invalid %s range %q", fieldName, tok)
				}
				hi, err := strconv.Atoi(strings.TrimSpace(hiStr))
				if err != nil {
					return fmt.Errorf("invalid %s range %q", fieldName, tok)
				}
				if lo <= 0 || hi <= 0 || lo > 65535 || hi > 65535 || lo > hi {
					return fmt.Errorf("invalid %s range %q", fieldName, tok)
				}
				if hi-lo+1 > maxPorts {
					return fmt.Errorf("%s range %q exceeds max %d ports", fieldName, tok, maxPorts)
				}
				for p := lo; p <= hi; p++ {
					if err := addPort(p); err != nil {
						return err
					}
				}
				continue
			}
			p, err := strconv.Atoi(tok)
			if err != nil {
				return fmt.Errorf("invalid %s entry %q", fieldName, tok)
			}
			if err := addPort(p); err != nil {
				return err
			}
		}
	}
	return nil
}

// ResolvedServerPortRanges returns coalesced server port intervals for a client
// endpoint without enumerating large ranges (such as "40000-45000").
func (c *Config) ResolvedServerPortRanges(primaryPort uint16) ([]PortRange, error) {
	if primaryPort == 0 {
		return nil, errors.New("primary server port must be > 0")
	}
	if len(c.ServerPorts) == 0 {
		return []PortRange{{Start: primaryPort, End: primaryPort}}, nil
	}
	return ParsePortRangeSpecs(c.ServerPorts, primaryPort, MaxPortRanges, "server_ports")
}

// ResolvedListenAddrPortRanges parses server listen_addr and optional listen_ports
// into a normalized bind IP and coalesced PortRange intervals without enumerating
// large ranges. If only listen_ports is set, the bind IP defaults to "::".
func (c *Config) ResolvedListenAddrPortRanges() (netip.Addr, []PortRange, error) {
	if c.ListenAddr == "" && len(c.ListenPorts) == 0 {
		return netip.Addr{}, nil, errors.New("listen_addr or listen_ports is required")
	}
	var ip netip.Addr
	var basePort uint16
	if c.ListenAddr != "" {
		parsedIP, bp, err := ParseIPHostPort(c.ListenAddr)
		if err != nil {
			return netip.Addr{}, nil, fmt.Errorf("invalid listen_addr: %w", err)
		}
		ip = parsedIP
		basePort = bp
	} else {
		ip = netip.IPv6Unspecified()
	}
	ranges, err := ParsePortRangeSpecs(c.ListenPorts, basePort, MaxPortRanges, "listen_ports")
	if err != nil {
		return netip.Addr{}, nil, err
	}
	return ip, ranges, nil
}

// ResolvedServerPorts returns the deduplicated list of server ports for a client endpoint,
// always preserving primaryPort (from server_addr) as index 0, followed by sorted additional
// ports parsed from server_ports (supporting single ports, commas, and ranges like "40443-40450").
func (c *Config) ResolvedServerPorts(primaryPort uint16) ([]uint16, error) {
	if primaryPort == 0 {
		return nil, errors.New("primary server port must be > 0")
	}
	if len(c.ServerPorts) == 0 {
		return []uint16{primaryPort}, nil
	}
	portSet := map[uint16]struct{}{primaryPort: {}}
	if err := parsePortSpecs(c.ServerPorts, portSet, MaxListenPorts, "server_ports"); err != nil {
		return nil, err
	}
	extra := make([]uint16, 0, len(portSet)-1)
	for p := range portSet {
		if p != primaryPort {
			extra = append(extra, p)
		}
	}
	sort.Slice(extra, func(i, j int) bool { return extra[i] < extra[j] })
	out := make([]uint16, 0, len(portSet))
	out = append(out, primaryPort)
	out = append(out, extra...)
	return out, nil
}

// ResolvedListenAddrPorts parses server listen_addr and optional listen_ports
// (single ports like "8443", comma-separated "443,8443", or ranges "40000-40005")
// into a normalized bind IP and deduplicated, sorted list of TCP ports.
// If only listen_ports is set, the bind IP defaults to "::" (dual-stack).
func (c *Config) ResolvedListenAddrPorts() (netip.Addr, []uint16, error) {
	if c.ListenAddr == "" && len(c.ListenPorts) == 0 {
		return netip.Addr{}, nil, errors.New("listen_addr or listen_ports is required")
	}
	var ip netip.Addr
	portSet := make(map[uint16]struct{})
	if c.ListenAddr != "" {
		parsedIP, basePort, err := ParseIPHostPort(c.ListenAddr)
		if err != nil {
			return netip.Addr{}, nil, fmt.Errorf("invalid listen_addr: %w", err)
		}
		ip = parsedIP
		portSet[basePort] = struct{}{}
	} else {
		ip = netip.IPv6Unspecified()
	}

	if err := parsePortSpecs(c.ListenPorts, portSet, MaxListenPorts, "listen_ports"); err != nil {
		return netip.Addr{}, nil, err
	}

	if len(portSet) == 0 {
		return netip.Addr{}, nil, errors.New("listen_ports must specify at least one port")
	}
	ports := make([]uint16, 0, len(portSet))
	for p := range portSet {
		ports = append(ports, p)
	}
	sort.Slice(ports, func(i, j int) bool { return ports[i] < ports[j] })
	return ip, ports, nil
}

// ParseIPHostPort parses an IPv4, bracketed IPv6, or wildcard ":port" host:port string
// (e.g. "203.0.113.10:443", "[2001:db8::10]:443", "[::]:443", or ":443") into a
// normalized netip.Addr and TCP port. An empty host ":port" maps to "::" (dual-stack).
func ParseIPHostPort(addr string) (netip.Addr, uint16, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return netip.Addr{}, 0, fmt.Errorf("split host:port %q: %w", addr, err)
	}
	var ip netip.Addr
	if host == "" {
		ip = netip.IPv6Unspecified()
	} else {
		parsed, err := netip.ParseAddr(host)
		if err != nil || parsed.Zone() != "" {
			return netip.Addr{}, 0, fmt.Errorf("host %q must be a valid IPv4 or IPv6 address", host)
		}
		ip = parsed.Unmap()
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum <= 0 || portNum > 65535 {
		return netip.Addr{}, 0, fmt.Errorf("invalid port %q", portStr)
	}
	return ip, uint16(portNum), nil
}

// ParseUUID parses a canonical 36-char hyphenated UUID or 32-char hex string into 16 bytes.
func ParseUUID(s string) ([16]byte, error) {
	var out [16]byte
	clean := strings.ReplaceAll(strings.TrimSpace(s), "-", "")
	if len(clean) != 32 {
		return out, fmt.Errorf("uuid %q must contain 32 hex chars", s)
	}
	b, err := hex.DecodeString(clean)
	if err != nil || len(b) != 16 {
		return out, fmt.Errorf("invalid hex in uuid %q", s)
	}
	copy(out[:], b)
	return out, nil
}

// ParseIPv4HostPort is retained for legacy v1 fuzz coverage.
func ParseIPv4HostPort(addr string) ([4]byte, uint16, error) {
	var ip4 [4]byte
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return ip4, 0, fmt.Errorf("split host:port %q: %w", addr, err)
	}
	ip := net.ParseIP(host)
	if ip == nil || ip.To4() == nil {
		return ip4, 0, fmt.Errorf("host %q must be an IPv4 address in v1", host)
	}
	copy(ip4[:], ip.To4())
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum <= 0 || portNum > 65535 {
		return ip4, 0, fmt.Errorf("invalid port %q", portStr)
	}
	return ip4, uint16(portNum), nil
}
