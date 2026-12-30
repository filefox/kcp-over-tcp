package main

import (
	"log"
	"runtime"

	"kcp-over-tcp/internal/firewall"
)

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
				s.logger.Printf("ERROR: firewall update rollback failed: %v", rbErr)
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
