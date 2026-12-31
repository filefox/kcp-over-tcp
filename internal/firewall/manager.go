package firewall

import (
	"errors"
	"fmt"
	"os/exec"
	"strings"
)

type Manager struct {
	osName           string
	backend          string
	bestEffortV4     bool // dual-stack iptables: tolerate IPv4-only or IPv6-only hosts
	dynamicHijackSet bool // true only when nftables dynamic @hijack_v4/@hijack_v6 sets are active
	batchNetsh       bool // true when using default Windows netsh execution (single-process stdin batch)
	applySplit       int  // number of IPv4 rules in applyRules when bestEffortV4 is true
	cleanSplit       int  // number of IPv4 rules in cleanupRules when bestEffortV4 is true
	applyRules       []string
	cleanupRules     []string
	appliedClean     []string
	execFn           func(cmd string) error
	fallback         *Manager
}

// Backend returns the active firewall backend name (updated if auto-fallback occurs during Apply).
func (m *Manager) Backend() string {
	return m.backend
}

// HasDynamicHijackSet reports whether dynamic nftables @hijack_v4/@hijack_v6 drop sets are active.
func (m *Manager) HasDynamicHijackSet() bool {
	return m != nil && m.dynamicHijackSet
}

func appendFallback(head, next *Manager) {
	if head == nil || next == nil {
		return
	}
	cur := head
	for cur.fallback != nil {
		cur = cur.fallback
	}
	cur.fallback = next
}

func newAutoLinuxManager(lookPath func(string) (string, error), build func(backend string) (*Manager, error)) (*Manager, error) {
	cands, err := detectLinuxCandidates(lookPath)
	if err != nil {
		return nil, err
	}
	primary, err := build(cands[0])
	if err != nil {
		return nil, err
	}
	if len(cands) > 1 {
		if fb, err := build(cands[1]); err == nil {
			appendFallback(primary, fb)
		}
	}
	return primary, nil
}

func newAutoManager(osName, mode, serverIP string, serverPort uint16, execFn func(cmd string) error, lookPath func(string) (string, error)) (*Manager, error) {
	osNameLower := strings.ToLower(osName)
	if osNameLower != "linux" {
		b, err := DetectBackend(osNameLower)
		if err != nil {
			return nil, err
		}
		return NewManager(osNameLower, mode, serverIP, serverPort, b, execFn)
	}
	return newAutoLinuxManager(lookPath, func(b string) (*Manager, error) {
		return NewManager(osNameLower, mode, serverIP, serverPort, b, execFn)
	})
}

func NewManager(osName, mode, serverIP string, serverPort uint16, backend string, execFn func(cmd string) error) (*Manager, error) {
	if strings.EqualFold(backend, "auto") {
		return newAutoManager(osName, mode, serverIP, serverPort, execFn, lookPathWithSbin)
	}
	applyRules, err := RenderRules(osName, mode, serverIP, serverPort, backend)
	if err != nil {
		return nil, err
	}
	cleanupRules, err := RenderCleanupRules(osName, mode, serverIP, serverPort, backend)
	if err != nil {
		return nil, err
	}
	if backend == "" {
		backend = DefaultBackend(osName)
	}
	useBatchNetsh := execFn == nil && strings.EqualFold(backend, "netsh")
	if execFn == nil {
		execFn = defaultExec(osName)
	}
	backendLower := strings.ToLower(backend)
	return &Manager{
		osName:       strings.ToLower(osName),
		backend:      backendLower,
		bestEffortV4: mode == "server" && isDualStackIPT(backendLower, serverIP),
		batchNetsh:   useBatchNetsh,
		applyRules:   applyRules,
		cleanupRules: cleanupRules,
		execFn:       execFn,
	}, nil
}

// NewServerMultiPortManager creates a standalone RST-suppression firewall Manager
// covering one or more server listen ports.
func NewServerMultiPortManager(osName, listenIP string, ports []uint16, backend string, execFn func(cmd string) error) (*Manager, error) {
	ranges, err := coalescePortsToRanges(ports)
	if err != nil {
		return nil, err
	}
	return NewServerPortRangeManager(osName, listenIP, ranges, backend, execFn)
}

// NewServerPortRangeManager creates a standalone RST-suppression firewall Manager
// covering coalesced server port intervals with O(1) rules per interval.
func NewServerPortRangeManager(osName, listenIP string, ranges []PortRange, backend string, execFn func(cmd string) error) (*Manager, error) {
	normRanges, err := normalizePortRanges(ranges)
	if err != nil {
		return nil, err
	}
	if len(normRanges) == 1 && normRanges[0].Start == normRanges[0].End {
		return NewManager(osName, "server", listenIP, normRanges[0].Start, backend, execFn)
	}
	osNameLower := strings.ToLower(osName)
	if strings.EqualFold(backend, "auto") {
		if osNameLower != "linux" {
			return nil, fmt.Errorf("multi-port server firewall rules are only supported on linux, got %q", osNameLower)
		}
		return newAutoLinuxManager(lookPathWithSbin, func(b string) (*Manager, error) {
			return NewServerPortRangeManager(osNameLower, listenIP, normRanges, b, execFn)
		})
	}
	resolved, err := resolveBackend(osNameLower, backend)
	if err != nil {
		return nil, err
	}
	applyRules, err := RenderServerPortRangeRules(osNameLower, listenIP, normRanges, resolved)
	if err != nil {
		return nil, err
	}
	var cleanupRules []string
	switch resolved {
	case "nftables":
		cleanupRules = []string{fmt.Sprintf("nft delete table inet %s", nftTableName)}
	case "iptables":
		cleanupRules = make([]string, len(applyRules))
		for i, r := range applyRules {
			cleanupRules[i] = strings.Replace(r, " -I ", " -D ", 1)
		}
	default:
		return nil, fmt.Errorf("unsupported linux backend %q (expected iptables or nftables)", resolved)
	}
	if execFn == nil {
		execFn = defaultExec(osNameLower)
	}
	return &Manager{
		osName:       osNameLower,
		backend:      resolved,
		bestEffortV4: isDualStackIPT(resolved, listenIP),
		applySplit:   len(applyRules) / 2,
		cleanSplit:   len(cleanupRules) / 2,
		applyRules:   applyRules,
		cleanupRules: cleanupRules,
		execFn:       execFn,
	}, nil
}

// NewSharePortManager creates a firewall Manager for kernel-native port sharing (share_port: true).
func NewSharePortManager(osName, listenIP string, port, queueNum uint16, backend string, execFn func(cmd string) error) (*Manager, error) {
	return NewSharePortMultiManager(osName, listenIP, []uint16{port}, queueNum, backend, execFn)
}

func newAutoSharePortMultiManager(osName, listenIP string, ports []uint16, queueNum uint16, execFn func(cmd string) error, lookPath func(string) (string, error)) (*Manager, error) {
	ranges, err := coalescePortsToRanges(ports)
	if err != nil {
		return nil, err
	}
	return newAutoSharePortRangeManager(osName, listenIP, ranges, queueNum, execFn, lookPath)
}

func newAutoSharePortRangeManager(osName, listenIP string, ranges []PortRange, queueNum uint16, execFn func(cmd string) error, lookPath func(string) (string, error)) (*Manager, error) {
	osNameLower := strings.ToLower(osName)
	if osNameLower != "linux" {
		return nil, fmt.Errorf("share_port firewall rules are only supported on linux, got %q", osNameLower)
	}
	return newAutoLinuxManager(lookPath, func(b string) (*Manager, error) {
		return NewSharePortRangeManager(osNameLower, listenIP, ranges, queueNum, b, execFn)
	})
}

// NewSharePortMultiManager creates a firewall Manager for multi-port kernel-native port sharing.
func NewSharePortMultiManager(osName, listenIP string, ports []uint16, queueNum uint16, backend string, execFn func(cmd string) error) (*Manager, error) {
	ranges, err := coalescePortsToRanges(ports)
	if err != nil {
		return nil, err
	}
	return NewSharePortRangeManager(osName, listenIP, ranges, queueNum, backend, execFn)
}

// NewSharePortRangeManager creates a firewall Manager for range-based kernel-native port sharing.
func NewSharePortRangeManager(osName, listenIP string, ranges []PortRange, queueNum uint16, backend string, execFn func(cmd string) error) (*Manager, error) {
	normRanges, err := normalizePortRanges(ranges)
	if err != nil {
		return nil, err
	}
	osNameLower := strings.ToLower(osName)
	if strings.EqualFold(backend, "auto") {
		return newAutoSharePortRangeManager(osNameLower, listenIP, normRanges, queueNum, execFn, lookPathWithSbin)
	}
	applyRules, err := RenderSharePortRangeRules(osNameLower, listenIP, normRanges, queueNum, backend)
	if err != nil {
		return nil, err
	}
	cleanupRules, err := RenderSharePortRangeCleanupRules(osNameLower, listenIP, normRanges, queueNum, backend)
	if err != nil {
		return nil, err
	}
	if backend == "" {
		backend = DefaultBackend(osNameLower)
	}
	if execFn == nil {
		execFn = defaultExec(osNameLower)
	}
	resolvedBackend := strings.ToLower(backend)
	mgr := &Manager{
		osName:           osNameLower,
		backend:          resolvedBackend,
		bestEffortV4:     isDualStackIPT(resolvedBackend, listenIP),
		dynamicHijackSet: resolvedBackend == "nftables",
		applySplit:       len(applyRules) / 2,
		cleanSplit:       len(cleanupRules) / 2,
		applyRules:       applyRules,
		cleanupRules:     cleanupRules,
		execFn:           execFn,
	}
	if resolvedBackend == "nftables" {
		if legacyRules, err := renderSharePortRangeNFTLegacyRules(listenIP, normRanges, queueNum); err == nil {
			appendFallback(mgr, &Manager{
				osName:       osNameLower,
				backend:      "nftables",
				applyRules:   legacyRules,
				cleanupRules: cleanupRules,
				execFn:       execFn,
			})
		}
	}
	return mgr, nil
}

func newAutoMultiClientManager(osName string, targets []Target, execFn func(cmd string) error, lookPath func(string) (string, error)) (*Manager, error) {
	osNameLower := strings.ToLower(osName)
	if osNameLower != "linux" {
		b, err := DetectBackend(osNameLower)
		if err != nil {
			return nil, err
		}
		return NewMultiClientManager(osNameLower, targets, b, execFn)
	}
	return newAutoLinuxManager(lookPath, func(b string) (*Manager, error) {
		return NewMultiClientManager(osNameLower, targets, b, execFn)
	})
}

// NewMultiClientManager creates a firewall Manager covering one or more client server endpoints
// without clobbering shared nftables tables across endpoints.
func NewMultiClientManager(osName string, targets []Target, backend string, execFn func(cmd string) error) (*Manager, error) {
	if len(targets) == 0 {
		return nil, errors.New("at least one target is required")
	}
	if strings.EqualFold(backend, "auto") {
		return newAutoMultiClientManager(osName, targets, execFn, lookPathWithSbin)
	}
	if len(targets) == 1 && targets[0].PortEnd <= targets[0].Port {
		return NewManager(osName, "client", targets[0].IP, targets[0].Port, backend, execFn)
	}

	osNameLower := strings.ToLower(osName)
	backendLower := strings.ToLower(backend)
	if backendLower == "" {
		backendLower = DefaultBackend(osNameLower)
	}
	useBatchNetsh := execFn == nil && backendLower == "netsh"
	if execFn == nil {
		execFn = defaultExec(osNameLower)
	}

	var applyRules, cleanupRules []string
	switch backendLower {
	case "netsh":
		if osNameLower != "windows" {
			return nil, fmt.Errorf("netsh backend is only supported on windows, got %q", osNameLower)
		}
		var err error
		applyRules, cleanupRules, err = buildGroupedNetshClientRules(targets)
		if err != nil {
			return nil, err
		}
	case "pf":
		if osNameLower != "darwin" {
			return nil, fmt.Errorf("pf backend is only supported on darwin, got %q", osNameLower)
		}
		for _, t := range targets {
			if _, err := parseFirewallIP(t.IP); err != nil || t.Port == 0 {
				return nil, fmt.Errorf("invalid pf target %s:%d", t.IP, t.Port)
			}
		}
		// A single anchor load must carry every endpoint (each -f replaces the anchor).
		applyRules = renderPFRules(targets)
		cleanupRules = pfCleanupRules()
	case "nftables":
		applyRules = nftBaseTableChains(nftTableName)
		for _, t := range targets {
			ip, err := parseFirewallIP(t.IP)
			if err != nil || t.Port == 0 {
				return nil, fmt.Errorf("invalid nftables target %s:%d", t.IP, t.Port)
			}
			ipFam := "ip"
			if ip.Is6() {
				ipFam = "ip6"
			}
			pExpr := nftPortRangeExpr([]PortRange{t.portRange()})
			applyRules = append(applyRules,
				fmt.Sprintf("nft add rule inet %s raw_prerouting %s saddr %s tcp sport %s notrack", nftTableName, ipFam, ip.String(), pExpr),
				fmt.Sprintf("nft add rule inet %s raw_output %s daddr %s tcp dport %s notrack", nftTableName, ipFam, ip.String(), pExpr),
				fmt.Sprintf("nft add rule inet %s filter_input %s saddr %s tcp sport %s drop", nftTableName, ipFam, ip.String(), pExpr),
				fmt.Sprintf("nft add rule inet %s filter_output %s daddr %s tcp dport %s tcp flags '&' rst == rst drop", nftTableName, ipFam, ip.String(), pExpr),
			)
		}
		cleanupRules = []string{fmt.Sprintf("nft delete table inet %s", nftTableName)}
	default:
		for i, t := range targets {
			pr := t.portRange()
			if pr.End <= pr.Start {
				r, err := RenderRules(osNameLower, "client", t.IP, pr.Start, backendLower)
				if err != nil {
					return nil, err
				}
				c, err := RenderCleanupRules(osNameLower, "client", t.IP, pr.Start, backendLower)
				if err != nil {
					return nil, err
				}
				if backendLower == "netsh" {
					suffix := fmt.Sprintf("-%d", i+1)
					for j := range r {
						r[j] = strings.Replace(r[j], winRuleInName, winRuleInName+suffix, 1)
						r[j] = strings.Replace(r[j], winRuleOutName, winRuleOutName+suffix, 1)
					}
					for j := range c {
						c[j] = strings.Replace(c[j], winRuleInName, winRuleInName+suffix, 1)
						c[j] = strings.Replace(c[j], winRuleOutName, winRuleOutName+suffix, 1)
					}
				}
				applyRules = append(applyRules, r...)
				cleanupRules = append(cleanupRules, c...)
				continue
			}
			ip, err := parseFirewallIP(t.IP)
			if err != nil {
				return nil, fmt.Errorf("client mode requires valid IPv4 or IPv6 serverIP, got %q", t.IP)
			}
			switch backendLower {
			case "iptables":
				bin := "iptables"
				if ip.Is6() {
					bin = "ip6tables"
				}
				r := []string{
					fmt.Sprintf("%s -t raw -I PREROUTING -s %s -p tcp --sport %d:%d -j CT --notrack", bin, ip.String(), pr.Start, pr.End),
					fmt.Sprintf("%s -t raw -I OUTPUT -d %s -p tcp --dport %d:%d -j CT --notrack", bin, ip.String(), pr.Start, pr.End),
					fmt.Sprintf("%s -I INPUT -s %s -p tcp --sport %d:%d -j DROP", bin, ip.String(), pr.Start, pr.End),
					fmt.Sprintf("%s -I OUTPUT -d %s -p tcp --dport %d:%d --tcp-flags RST RST -j DROP", bin, ip.String(), pr.Start, pr.End),
				}
				c := make([]string, len(r))
				for j, cmd := range r {
					c[j] = strings.Replace(cmd, " -I ", " -D ", 1)
				}
				applyRules = append(applyRules, r...)
				cleanupRules = append(cleanupRules, c...)
			case "netsh":
				inName := fmt.Sprintf("%s-%d", winRuleInName, i+1)
				outName := fmt.Sprintf("%s-%d", winRuleOutName, i+1)
				applyRules = append(applyRules,
					fmt.Sprintf(`netsh advfirewall firewall add rule name="%s" dir=in action=block protocol=TCP remoteip=%s remoteport=%d-%d`, inName, ip.String(), pr.Start, pr.End),
					fmt.Sprintf(`netsh advfirewall firewall add rule name="%s" dir=out action=block protocol=TCP remoteip=%s remoteport=%d-%d`, outName, ip.String(), pr.Start, pr.End),
				)
				cleanupRules = append(cleanupRules,
					fmt.Sprintf(`netsh advfirewall firewall delete rule name="%s"`, inName),
					fmt.Sprintf(`netsh advfirewall firewall delete rule name="%s"`, outName),
				)
			default:
				return nil, fmt.Errorf("unsupported backend %q for port range target", backendLower)
			}
		}
	}

	return &Manager{
		osName:       osNameLower,
		backend:      backendLower,
		batchNetsh:   useBatchNetsh,
		applyRules:   applyRules,
		cleanupRules: cleanupRules,
		execFn:       execFn,
	}, nil
}

// buildGroupedNetshClientRules coalesces targets by remote IP into comma-separated
// remoteport expressions (e.g. remoteport=443,2083,2087,2096,8443), reducing dozens
// of per-port rules down to 2 rules per server IP.
func buildGroupedNetshClientRules(targets []Target) (applyRules, cleanupRules []string, err error) {
	type ipGroup struct {
		ip     string
		ranges []PortRange
	}
	idxByIP := make(map[string]int, len(targets))
	groups := make([]ipGroup, 0, len(targets))
	for _, t := range targets {
		ip, perr := parseFirewallIP(t.IP)
		if perr != nil {
			return nil, nil, fmt.Errorf("client mode requires valid IPv4 or IPv6 serverIP, got %q", t.IP)
		}
		pr := t.portRange()
		if pr.Start == 0 {
			return nil, nil, errors.New("serverPort must be > 0")
		}
		ipStr := ip.String()
		if idx, ok := idxByIP[ipStr]; ok {
			groups[idx].ranges = append(groups[idx].ranges, pr)
		} else {
			idxByIP[ipStr] = len(groups)
			groups = append(groups, ipGroup{ip: ipStr, ranges: []PortRange{pr}})
		}
	}
	for i, g := range groups {
		norm, nerr := normalizePortRanges(g.ranges)
		if nerr != nil {
			return nil, nil, nerr
		}
		parts := make([]string, len(norm))
		for j, r := range norm {
			if r.End > r.Start {
				parts[j] = fmt.Sprintf("%d-%d", r.Start, r.End)
			} else {
				parts[j] = fmt.Sprintf("%d", r.Start)
			}
		}
		portExpr := strings.Join(parts, ",")
		inName := fmt.Sprintf("%s-%d", winRuleInName, i+1)
		outName := fmt.Sprintf("%s-%d", winRuleOutName, i+1)
		applyRules = append(applyRules,
			fmt.Sprintf(`netsh advfirewall firewall add rule name="%s" dir=in action=block protocol=TCP remoteip=%s remoteport=%s`, inName, g.ip, portExpr),
			fmt.Sprintf(`netsh advfirewall firewall add rule name="%s" dir=out action=block protocol=TCP remoteip=%s remoteport=%s`, outName, g.ip, portExpr),
		)
		cleanupRules = append(cleanupRules,
			fmt.Sprintf(`netsh advfirewall firewall delete rule name="%s"`, inName),
			fmt.Sprintf(`netsh advfirewall firewall delete rule name="%s"`, outName),
		)
	}
	return applyRules, cleanupRules, nil
}

func buildNetshBatchScript(cmds []string) string {
	var b strings.Builder
	for _, raw := range cmds {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		if len(line) >= 6 && strings.EqualFold(line[:6], "netsh ") {
			line = strings.TrimSpace(line[6:])
		}
		if line == "" {
			continue
		}
		b.WriteString(line)
		b.WriteString("\r\n")
	}
	if b.Len() == 0 {
		return ""
	}
	b.WriteString("bye\r\n")
	return b.String()
}

func (m *Manager) applyOnce() error {
	// Dual-stack iptables server mode: apply IPv4 (iptables) and IPv6 (ip6tables)
	// rule groups independently so IPv4-only hosts (without ip6tables/IPv6) and
	// IPv6-only hosts (without iptables) both succeed cleanly.
	if m.bestEffortV4 && len(m.applyRules) > 0 {
		aSplit := m.applySplit
		cSplit := m.cleanSplit
		if aSplit <= 0 {
			aSplit = len(m.applyRules) / 2
		}
		if cSplit <= 0 {
			cSplit = len(m.cleanupRules) / 2
		}
		var v4Err, v6Err error
		v4Applied := make([]string, 0, cSplit)
		for i := 0; i < aSplit; i++ {
			if err := m.execFn(m.applyRules[i]); err != nil {
				v4Err = err
				for _, c := range v4Applied {
					_ = m.execFn(c)
				}
				v4Applied = nil
				break
			}
		}
		if v4Err == nil {
			v4Applied = append(v4Applied, m.cleanupRules[:cSplit]...)
		}
		v6Applied := make([]string, 0, len(m.cleanupRules)-cSplit)
		for i := aSplit; i < len(m.applyRules); i++ {
			if err := m.execFn(m.applyRules[i]); err != nil {
				v6Err = err
				break
			}
		}
		if v6Err == nil {
			v6Applied = append(v6Applied, m.cleanupRules[cSplit:]...)
		}
		m.appliedClean = append(v4Applied, v6Applied...)
		if v4Err != nil && v6Err != nil {
			return fmt.Errorf("apply dual-stack firewall failed (iptables: %v; ip6tables: %v)", v4Err, v6Err)
		}
		return nil
	}

	// Pre-clean stale rules on Windows/nftables for idempotency.
	if m.batchNetsh {
		_ = runNetshBatch(m.cleanupRules)
		if err := runNetshBatch(m.applyRules); err == nil {
			return nil
		}
		// Fall back to rule-by-rule execution to report the exact failing rule.
	} else if m.backend == "netsh" || m.backend == "nftables" {
		for _, cmd := range m.cleanupRules {
			_ = m.execFn(cmd)
		}
	}
	for _, cmd := range m.applyRules {
		if err := m.execFn(cmd); err != nil {
			return fmt.Errorf("apply firewall rule %q: %w", cmd, err)
		}
	}
	return nil
}

func (m *Manager) Apply() error {
	if m.fallback == nil {
		return m.applyOnce()
	}
	var errs []string
	for cur := m; cur != nil; cur = cur.fallback {
		err := cur.applyOnce()
		if err == nil {
			if cur != m {
				m.backend = cur.backend
				m.bestEffortV4 = cur.bestEffortV4
				m.dynamicHijackSet = cur.dynamicHijackSet
				m.applySplit = cur.applySplit
				m.cleanSplit = cur.cleanSplit
				m.applyRules = cur.applyRules
				m.cleanupRules = cur.cleanupRules
				m.appliedClean = cur.appliedClean
			}
			m.fallback = nil
			return nil
		}
		errs = append(errs, fmt.Sprintf("%s: %v", cur.backend, err))
		if cur.backend == "nftables" {
			_ = cur.Cleanup()
		}
	}
	return fmt.Errorf("apply firewall failed (%s)", strings.Join(errs, "; "))
}

func (m *Manager) Cleanup() error {
	rules := m.cleanupRules
	if m.bestEffortV4 && len(m.appliedClean) > 0 {
		rules = m.appliedClean
	}
	if m.batchNetsh {
		if err := runNetshBatch(rules); err == nil {
			return nil
		}
	}
	var errs []string
	for _, cmd := range rules {
		if err := m.execFn(cmd); err != nil {
			errs = append(errs, fmt.Sprintf("%s (%v)", cmd, err))
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("cleanup firewall rules failed: %s", strings.Join(errs, "; "))
	}
	return nil
}

func execUnixCmd(cmdStr string) error {
	wrapped := iptablesIdempotentCmd(cmdStr)
	c := exec.Command("sh", "-c", `export PATH="/usr/sbin:/sbin:$PATH"; `+wrapped)
	out, err := c.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func defaultExec(osName string) func(string) error {
	return func(cmdStr string) error {
		return execPlatformCmd(osName, cmdStr)
	}
}
