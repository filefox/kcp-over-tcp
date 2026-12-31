package main

import (
	"log"
	"runtime"

	"kot/internal/config"
	"kot/internal/firewall"
)

func toFWPortRanges(ranges []config.PortRange) []firewall.PortRange {
	if len(ranges) == 0 {
		return nil
	}
	out := make([]firewall.PortRange, len(ranges))
	for i, r := range ranges {
		out[i] = firewall.PortRange{Start: r.Start, End: r.End}
	}
	return out
}

func targetsFromRanges(ip string, ranges []config.PortRange) []firewall.Target {
	out := make([]firewall.Target, 0, len(ranges))
	for _, r := range ranges {
		t := firewall.Target{IP: ip, Port: r.Start}
		if r.End > r.Start {
			t.PortEnd = r.End
		}
		out = append(out, t)
	}
	return out
}

func newServerFirewallStateRanges(listenIP string, sharedRanges, dedicatedRanges []config.PortRange, queueNum uint16, autoFW bool, backend string, logger *log.Logger) *serverFirewallState {
	st := &serverFirewallState{
		autoFW:   autoFW,
		backend:  backend,
		logger:   logger,
		listenIP: listenIP,
		queueNum: queueNum,
	}
	if len(sharedRanges) > 0 {
		mgr, dyn := applyOneServerFirewallRanges(listenIP, toFWPortRanges(sharedRanges), true, queueNum, autoFW, backend, logger)
		st.shareMgr = mgr
		st.hasDynHijack = dyn
	}
	if len(dedicatedRanges) > 0 {
		mgr, _ := applyOneServerFirewallRanges(listenIP, toFWPortRanges(dedicatedRanges), false, queueNum, autoFW, backend, logger)
		st.dedMgr = mgr
	}
	return st
}

func applyOneServerFirewallRanges(listenIP string, ranges []firewall.PortRange, sharePort bool, queueNum uint16, autoFW bool, backend string, logger *log.Logger) (*firewall.Manager, bool) {
	if !autoFW {
		if sharePort {
			rules, err := firewall.RenderSharePortRangeRules(runtime.GOOS, listenIP, ranges, queueNum, backend)
			logRenderedFirewallRules(logger,
				"NOTE: host firewall was NOT modified (--auto-firewall=false). Ensure these share_port NFQUEUE rules are active:",
				"share_port firewall rules unavailable", rules, err)
			return nil, false
		}
		rules, err := firewall.RenderServerPortRangeRules(runtime.GOOS, listenIP, ranges, backend)
		logRenderedFirewallRules(logger,
			"NOTE: host firewall was NOT modified (--auto-firewall=false). Ensure these RST-suppression rules are active:",
			"firewall rules unavailable", rules, err)
		return nil, false
	}
	var (
		mgr *firewall.Manager
		err error
	)
	if sharePort {
		mgr, err = firewall.NewSharePortRangeManager(runtime.GOOS, listenIP, ranges, queueNum, backend, nil)
	} else {
		mgr, err = firewall.NewServerPortRangeManager(runtime.GOOS, listenIP, ranges, backend, nil)
	}
	if err != nil {
		logger.Printf("WARNING: auto-firewall init failed (%v); kernel RST packets may disrupt Fake-TCP. Run as root / with CAP_NET_ADMIN or pass --auto-firewall=false to disable.", err)
		return nil, false
	}
	if err := mgr.Apply(); err != nil {
		logger.Printf("WARNING: auto-firewall apply failed (%v); kernel RST packets may disrupt Fake-TCP. Run as root / with CAP_NET_ADMIN or pass --auto-firewall=false to disable.", err)
		return nil, false
	}
	if sharePort {
		logger.Printf("applied auto-firewall share_port rules (backend=%s, queue=%d, fail-open bypass, dyn_hijack=%v)", mgr.Backend(), queueNum, mgr.HasDynamicHijackSet())
	} else {
		logger.Printf("applied auto-firewall RST-suppression rules (backend=%s)", mgr.Backend())
	}
	return mgr, mgr.HasDynamicHijackSet()
}

func (s *serverFirewallState) updateRanges(listenIP string, sharedRanges, dedicatedRanges []config.PortRange, queueNum uint16) bool {
	if s.shareMgr != nil {
		_ = s.shareMgr.Cleanup()
		s.shareMgr = nil
	}
	if s.dedMgr != nil {
		_ = s.dedMgr.Cleanup()
		s.dedMgr = nil
	}
	s.listenIP = listenIP
	s.queueNum = queueNum
	s.hasDynHijack = false
	if len(sharedRanges) > 0 {
		mgr, dyn := applyOneServerFirewallRanges(listenIP, toFWPortRanges(sharedRanges), true, queueNum, s.autoFW, s.backend, s.logger)
		s.shareMgr = mgr
		s.hasDynHijack = dyn
	}
	if len(dedicatedRanges) > 0 {
		mgr, _ := applyOneServerFirewallRanges(listenIP, toFWPortRanges(dedicatedRanges), false, queueNum, s.autoFW, s.backend, s.logger)
		s.dedMgr = mgr
	}
	return s.hasDynHijack
}

func logRenderedFirewallRules(logger *log.Logger, header, errPrefix string, rules []string, err error) {
	logger.Println(header)
	if err != nil {
		logger.Printf("%s for %s: %v", errPrefix, runtime.GOOS, err)
		return
	}
	for _, r := range rules {
		logger.Printf("  %s", r)
	}
}

func setupServerFirewall(listenIP string, ports []uint16, sharePort bool, queueNum uint16, autoFW bool, backend string, logger *log.Logger) (func(), bool) {
	if !autoFW {
		if sharePort {
			rules, err := firewall.RenderSharePortMultiRules(runtime.GOOS, listenIP, ports, queueNum, backend)
			logRenderedFirewallRules(logger,
				"NOTE: host firewall was NOT modified (--auto-firewall=false). Ensure these share_port NFQUEUE rules are active:",
				"share_port firewall rules unavailable", rules, err)
			return func() {}, false
		}
		rules, err := firewall.RenderServerMultiPortRules(runtime.GOOS, listenIP, ports, backend)
		logRenderedFirewallRules(logger,
			"NOTE: host firewall was NOT modified (--auto-firewall=false). Ensure these RST-suppression rules are active:",
			"firewall rules unavailable", rules, err)
		return func() {}, false
	}

	var (
		mgr *firewall.Manager
		err error
	)
	if sharePort {
		mgr, err = firewall.NewSharePortMultiManager(runtime.GOOS, listenIP, ports, queueNum, backend, nil)
	} else {
		mgr, err = firewall.NewServerMultiPortManager(runtime.GOOS, listenIP, ports, backend, nil)
	}
	if err != nil {
		logger.Printf("WARNING: auto-firewall init failed (%v); kernel RST packets may disrupt Fake-TCP. Run as root / with CAP_NET_ADMIN or pass --auto-firewall=false to disable.", err)
		return func() {}, false
	}
	if err := mgr.Apply(); err != nil {
		logger.Printf("WARNING: auto-firewall apply failed (%v); kernel RST packets may disrupt Fake-TCP. Run as root / with CAP_NET_ADMIN or pass --auto-firewall=false to disable.", err)
		return func() {}, false
	}
	if sharePort {
		logger.Printf("applied auto-firewall share_port rules (backend=%s, queue=%d, fail-open bypass, dyn_hijack=%v)", mgr.Backend(), queueNum, mgr.HasDynamicHijackSet())
	} else {
		logger.Printf("applied auto-firewall RST-suppression rules (backend=%s)", mgr.Backend())
	}
	return func() {
		if err := mgr.Cleanup(); err != nil {
			logger.Printf("cleanup firewall rules warning: %v", err)
		} else {
			logger.Printf("cleaned up auto-firewall rules (backend=%s)", mgr.Backend())
		}
	}, mgr.HasDynamicHijackSet()
}

func dedupFirewallTargets(targets []firewall.Target) []firewall.Target {
	out := make([]firewall.Target, 0, len(targets))
	seen := make(map[firewall.Target]struct{}, len(targets))
	for _, t := range targets {
		if _, ok := seen[t]; ok {
			continue
		}
		seen[t] = struct{}{}
		out = append(out, t)
	}
	return out
}

func sameFirewallTargets(a, b []firewall.Target) bool {
	if len(a) != len(b) {
		return false
	}
	set := make(map[firewall.Target]struct{}, len(a))
	for _, t := range a {
		set[t] = struct{}{}
	}
	for _, t := range b {
		if _, ok := set[t]; !ok {
			return false
		}
	}
	return true
}

type clientFirewallState struct {
	autoFW  bool
	backend string
	logger  *log.Logger
	mgr     *firewall.Manager
	targets []firewall.Target
}

func newClientFirewallState(targets []firewall.Target, autoFW bool, backend string, logger *log.Logger) *clientFirewallState {
	dedup := dedupFirewallTargets(targets)
	s := &clientFirewallState{
		autoFW:  autoFW,
		backend: backend,
		logger:  logger,
		targets: dedup,
	}
	if len(dedup) == 0 {
		return s
	}
	if !autoFW {
		rules, err := firewall.RenderMultiClientRules(runtime.GOOS, dedup, backend)
		logRenderedFirewallRules(logger,
			"NOTE: host firewall was NOT modified (--auto-firewall=false). Ensure RST-suppression rules are active for all endpoints:",
			"firewall rules unavailable", rules, err)
		return s
	}
	mgr, err := firewall.NewMultiClientManager(runtime.GOOS, dedup, backend, nil)
	if err != nil {
		logger.Printf("WARNING: auto-firewall init failed (%v); kernel RST packets may disrupt Fake-TCP. Run as root / with CAP_NET_ADMIN or pass --auto-firewall=false to disable.", err)
		return s
	}
	if err := mgr.Apply(); err != nil {
		logger.Printf("WARNING: auto-firewall apply failed (%v); kernel RST packets may disrupt Fake-TCP. Run as root / with CAP_NET_ADMIN or pass --auto-firewall=false to disable.", err)
		return s
	}
	s.mgr = mgr
	logger.Printf("applied auto-firewall RST-suppression rules for %d target(s) (backend=%s)", len(dedup), mgr.Backend())
	return s
}

func (s *clientFirewallState) reapply() error {
	if !s.autoFW || s.mgr == nil {
		return nil
	}
	backend := s.mgr.Backend()
	newMgr, err := firewall.NewMultiClientManager(runtime.GOOS, s.targets, backend, nil)
	if err != nil {
		return err
	}
	if backend == "iptables" || backend == "netsh" {
		_ = s.mgr.Cleanup()
	}
	if err := newMgr.Apply(); err != nil {
		if backend == "iptables" || backend == "netsh" {
			if rbErr := s.mgr.Apply(); rbErr != nil {
				s.logger.Printf("ERROR: firewall reapply rollback failed: %v", rbErr)
			}
		}
		return err
	}
	s.mgr = newMgr
	s.logger.Printf("reapplied auto-firewall RST-suppression rules for %d target(s) (backend=%s)", len(s.targets), backend)
	return nil
}

func (s *clientFirewallState) update(targets []firewall.Target) error {
	dedup := dedupFirewallTargets(targets)
	if sameFirewallTargets(s.targets, dedup) {
		return nil
	}
	if !s.autoFW {
		s.targets = dedup
		s.logger.Println("NOTE: DNS target changed and --auto-firewall=false; ensure RST-suppression rules are active for:")
		if rules, err := firewall.RenderMultiClientRules(runtime.GOOS, dedup, s.backend); err == nil {
			for _, r := range rules {
				s.logger.Printf("  %s", r)
			}
		}
		return nil
	}
	if s.mgr == nil {
		return nil
	}
	newMgr, err := firewall.NewMultiClientManager(runtime.GOOS, dedup, s.mgr.Backend(), nil)
	if err != nil {
		return err
	}
	backend := s.mgr.Backend()
	if backend == "iptables" || backend == "netsh" {
		_ = s.mgr.Cleanup()
	}
	if err := newMgr.Apply(); err != nil {
		if backend == "iptables" || backend == "netsh" {
			if rbErr := s.mgr.Apply(); rbErr != nil {
				s.logger.Printf("ERROR: firewall reapply rollback failed: %v", rbErr)
			}
		}
		return err
	}
	s.mgr = newMgr
	s.targets = dedup
	s.logger.Printf("updated auto-firewall RST-suppression rules for %d target(s) (backend=%s)", len(dedup), newMgr.Backend())
	return nil
}

func (s *clientFirewallState) cleanup() {
	if s.mgr == nil {
		return
	}
	if err := s.mgr.Cleanup(); err != nil {
		s.logger.Printf("cleanup firewall rules warning: %v", err)
	} else {
		s.logger.Printf("cleaned up auto-firewall rules (backend=%s)", s.mgr.Backend())
	}
	s.mgr = nil
}

type serverFirewallState struct {
	autoFW       bool
	backend      string
	logger       *log.Logger
	shareMgr     *firewall.Manager
	dedMgr       *firewall.Manager
	listenIP     string
	sharedPorts  []uint16
	dedPorts     []uint16
	queueNum     uint16
	hasDynHijack bool
}

func newServerFirewallState(listenIP string, sharedPorts, dedicatedPorts []uint16, queueNum uint16, autoFW bool, backend string, logger *log.Logger) *serverFirewallState {
	st := &serverFirewallState{
		autoFW:      autoFW,
		backend:     backend,
		logger:      logger,
		listenIP:    listenIP,
		sharedPorts: append([]uint16(nil), sharedPorts...),
		dedPorts:    append([]uint16(nil), dedicatedPorts...),
		queueNum:    queueNum,
	}
	if len(sharedPorts) > 0 {
		mgr, dyn := applyOneServerFirewall(listenIP, sharedPorts, true, queueNum, autoFW, backend, logger)
		st.shareMgr = mgr
		st.hasDynHijack = dyn
	}
	if len(dedicatedPorts) > 0 {
		mgr, _ := applyOneServerFirewall(listenIP, dedicatedPorts, false, queueNum, autoFW, backend, logger)
		st.dedMgr = mgr
	}
	return st
}

func applyOneServerFirewall(listenIP string, ports []uint16, sharePort bool, queueNum uint16, autoFW bool, backend string, logger *log.Logger) (*firewall.Manager, bool) {
	if !autoFW {
		if sharePort {
			rules, err := firewall.RenderSharePortMultiRules(runtime.GOOS, listenIP, ports, queueNum, backend)
			logRenderedFirewallRules(logger,
				"NOTE: host firewall was NOT modified (--auto-firewall=false). Ensure these share_port NFQUEUE rules are active:",
				"share_port firewall rules unavailable", rules, err)
			return nil, false
		}
		rules, err := firewall.RenderServerMultiPortRules(runtime.GOOS, listenIP, ports, backend)
		logRenderedFirewallRules(logger,
			"NOTE: host firewall was NOT modified (--auto-firewall=false). Ensure these RST-suppression rules are active:",
			"firewall rules unavailable", rules, err)
		return nil, false
	}
	var (
		mgr *firewall.Manager
		err error
	)
	if sharePort {
		mgr, err = firewall.NewSharePortMultiManager(runtime.GOOS, listenIP, ports, queueNum, backend, nil)
	} else {
		mgr, err = firewall.NewServerMultiPortManager(runtime.GOOS, listenIP, ports, backend, nil)
	}
	if err != nil {
		logger.Printf("WARNING: auto-firewall init failed (%v); kernel RST packets may disrupt Fake-TCP. Run as root / with CAP_NET_ADMIN or pass --auto-firewall=false to disable.", err)
		return nil, false
	}
	if err := mgr.Apply(); err != nil {
		logger.Printf("WARNING: auto-firewall apply failed (%v); kernel RST packets may disrupt Fake-TCP. Run as root / with CAP_NET_ADMIN or pass --auto-firewall=false to disable.", err)
		return nil, false
	}
	if sharePort {
		logger.Printf("applied auto-firewall share_port rules (backend=%s, queue=%d, fail-open bypass, dyn_hijack=%v)", mgr.Backend(), queueNum, mgr.HasDynamicHijackSet())
	} else {
		logger.Printf("applied auto-firewall RST-suppression rules (backend=%s)", mgr.Backend())
	}
	return mgr, mgr.HasDynamicHijackSet()
}

func (s *serverFirewallState) update(listenIP string, sharedPorts, dedicatedPorts []uint16, queueNum uint16) bool {
	if s.shareMgr != nil {
		_ = s.shareMgr.Cleanup()
		s.shareMgr = nil
	}
	if s.dedMgr != nil {
		_ = s.dedMgr.Cleanup()
		s.dedMgr = nil
	}
	s.listenIP = listenIP
	s.sharedPorts = append([]uint16(nil), sharedPorts...)
	s.dedPorts = append([]uint16(nil), dedicatedPorts...)
	s.queueNum = queueNum
	s.hasDynHijack = false
	if len(sharedPorts) > 0 {
		mgr, dyn := applyOneServerFirewall(listenIP, sharedPorts, true, queueNum, s.autoFW, s.backend, s.logger)
		s.shareMgr = mgr
		s.hasDynHijack = dyn
	}
	if len(dedicatedPorts) > 0 {
		mgr, _ := applyOneServerFirewall(listenIP, dedicatedPorts, false, queueNum, s.autoFW, s.backend, s.logger)
		s.dedMgr = mgr
	}
	return s.hasDynHijack
}

func (s *serverFirewallState) cleanup() {
	if s.shareMgr != nil {
		if err := s.shareMgr.Cleanup(); err != nil {
			s.logger.Printf("cleanup firewall rules warning: %v", err)
		} else {
			s.logger.Printf("cleaned up auto-firewall rules (backend=%s)", s.shareMgr.Backend())
		}
		s.shareMgr = nil
	}
	if s.dedMgr != nil {
		if err := s.dedMgr.Cleanup(); err != nil {
			s.logger.Printf("cleanup firewall rules warning: %v", err)
		} else {
			s.logger.Printf("cleaned up auto-firewall rules (backend=%s)", s.dedMgr.Backend())
		}
		s.dedMgr = nil
	}
}
