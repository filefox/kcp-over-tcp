//go:build darwin && !ios

package sysproxy

import (
	"fmt"
	"os/exec"
	"strings"
)

const darwinNetworksetup = "/usr/sbin/networksetup"

func runNetworksetup(args ...string) (string, error) {
	out, err := exec.Command(darwinNetworksetup, args...).CombinedOutput()
	text := string(out)
	if err != nil {
		return text, fmt.Errorf("%w (%s)", err, strings.TrimSpace(text))
	}
	if darwinOutputHasError(text) {
		return text, fmt.Errorf("networksetup error: %s", strings.TrimSpace(text))
	}
	return text, nil
}

func listDarwinServices() ([]string, string, error) {
	out, err := exec.Command(darwinNetworksetup, "-listallnetworkservices").Output()
	if err != nil {
		return nil, "", err
	}
	var svcs []string
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "An asterisk") || strings.HasPrefix(line, "*") {
			continue
		}
		svcs = append(svcs, line)
	}
	// Detect the primary network service backing the default route (e.g. "Wi-Fi").
	var primary string
	if rOut, rErr := exec.Command("/sbin/route", "-n", "get", "default").Output(); rErr == nil {
		if dev := parseDarwinDefaultInterface(string(rOut)); dev != "" {
			if oOut, oErr := exec.Command(darwinNetworksetup, "-listnetworkserviceorder").Output(); oErr == nil {
				primary = parseDarwinServiceOrder(string(oOut))[dev]
			}
		}
	}
	if primary != "" {
		ordered := make([]string, 0, len(svcs))
		ordered = append(ordered, primary)
		for _, s := range svcs {
			if !strings.EqualFold(s, primary) {
				ordered = append(ordered, s)
			}
		}
		svcs = ordered
	}
	return svcs, primary, nil
}

func parseDarwinBypassOutput(out string) []string {
	trimmed := strings.TrimSpace(out)
	if trimmed == "" || strings.Contains(strings.ToLower(trimmed), "aren't any bypass domains") {
		return []string{"Empty"}
	}
	var items []string
	for _, line := range strings.Split(trimmed, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			items = append(items, line)
		}
	}
	if len(items) == 0 {
		return []string{"Empty"}
	}
	return items
}

func verifyDarwinWebProxy(svc, host, port string) bool {
	out, err := exec.Command(darwinNetworksetup, "-getwebproxy", svc).Output()
	if err != nil {
		return false
	}
	en, srv, p := parseDarwinProxyState(string(out))
	return en && strings.EqualFold(srv, host) && p == port
}

func runDarwinPrivilegedScript(shScript string) error {
	appleScript := fmt.Sprintf("do shell script %s with administrator privileges", appleScriptStringLiteral(shScript))
	out, err := exec.Command("/usr/bin/osascript", "-e", appleScript).CombinedOutput()
	if err != nil {
		return fmt.Errorf("macOS admin authorization failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func enablePlatform(host, port string, bypass []string) (func() error, error) {
	svcs, primary, err := listDarwinServices()
	if err != nil {
		return nil, fmt.Errorf("sysproxy(darwin): list services: %w", err)
	}
	if len(svcs) == 0 {
		return nil, fmt.Errorf("sysproxy(darwin): no active network services")
	}
	macBypass := normalizeDarwinBypass(bypass)

	type appliedSvc struct {
		name       string
		prevBypass []string
	}
	var applied []appliedSvc
	var primaryApplied bool
	var lastErr error

	for _, svc := range svcs {
		prevOut, _ := exec.Command(darwinNetworksetup, "-getproxybypassdomains", svc).Output()
		prevBypass := parseDarwinBypassOutput(string(prevOut))

		_, _ = runNetworksetup("-setautoproxystate", svc, "off")
		if _, err := runNetworksetup("-setwebproxy", svc, host, port); err != nil {
			lastErr = err
			continue
		}
		_, _ = runNetworksetup("-setwebproxystate", svc, "on")
		_, _ = runNetworksetup("-setsecurewebproxy", svc, host, port)
		_, _ = runNetworksetup("-setsecurewebproxystate", svc, "on")
		_, _ = runNetworksetup("-setsocksfirewallproxy", svc, host, port)
		_, _ = runNetworksetup("-setsocksfirewallproxystate", svc, "on")
		if len(macBypass) > 0 {
			args := append([]string{"-setproxybypassdomains", svc}, macBypass...)
			_, _ = runNetworksetup(args...)
		}
		if verifyDarwinWebProxy(svc, host, port) {
			applied = append(applied, appliedSvc{name: svc, prevBypass: prevBypass})
			if primary == "" || strings.EqualFold(svc, primary) {
				primaryApplied = true
			}
		}
	}

	// If direct networksetup failed or did not take effect on the primary active
	// service (e.g. macOS Sequoia requires admin authorization), fall back to
	// a single batched native macOS admin prompt via osascript.
	if len(applied) == 0 || (primary != "" && !primaryApplied) {
		targetSvcs := svcs
		if primary != "" {
			targetSvcs = []string{primary}
		}
		snaps := make([]appliedSvc, 0, len(targetSvcs))
		for _, svc := range targetSvcs {
			prevOut, _ := exec.Command(darwinNetworksetup, "-getproxybypassdomains", svc).Output()
			snaps = append(snaps, appliedSvc{name: svc, prevBypass: parseDarwinBypassOutput(string(prevOut))})
		}
		script := buildDarwinEnableScript(targetSvcs, host, port, macBypass)
		if privErr := runDarwinPrivilegedScript(script); privErr == nil {
			applied = nil
			for _, item := range snaps {
				if verifyDarwinWebProxy(item.name, host, port) {
					applied = append(applied, item)
					if primary == "" || strings.EqualFold(item.name, primary) {
						primaryApplied = true
					}
				}
			}
		} else if len(applied) == 0 {
			return nil, fmt.Errorf("sysproxy(darwin): failed to configure system proxy (direct=%v; elevated=%v)", lastErr, privErr)
		}
	}

	if len(applied) == 0 || (primary != "" && !primaryApplied) {
		return nil, fmt.Errorf("sysproxy(darwin): proxy settings did not take effect on primary service %q (%v)", primary, lastErr)
	}

	return func() error {
		var needPriv []appliedSvc
		for _, item := range applied {
			_, _ = runNetworksetup("-setwebproxystate", item.name, "off")
			_, _ = runNetworksetup("-setsecurewebproxystate", item.name, "off")
			_, _ = runNetworksetup("-setsocksfirewallproxystate", item.name, "off")
			if len(item.prevBypass) > 0 {
				args := append([]string{"-setproxybypassdomains", item.name}, item.prevBypass...)
				_, _ = runNetworksetup(args...)
			}
			if verifyDarwinWebProxy(item.name, host, port) {
				needPriv = append(needPriv, item)
			}
		}
		if len(needPriv) > 0 {
			var b strings.Builder
			b.WriteString("set -e\n")
			for _, item := range needPriv {
				qSvc := shQuoteDarwin(item.name)
				fmt.Fprintf(&b, "/usr/sbin/networksetup -setwebproxystate %s off\n", qSvc)
				fmt.Fprintf(&b, "/usr/sbin/networksetup -setsecurewebproxystate %s off\n", qSvc)
				fmt.Fprintf(&b, "/usr/sbin/networksetup -setsocksfirewallproxystate %s off\n", qSvc)
				if len(item.prevBypass) > 0 {
					fmt.Fprintf(&b, "/usr/sbin/networksetup -setproxybypassdomains %s", qSvc)
					for _, d := range item.prevBypass {
						b.WriteByte(' ')
						b.WriteString(shQuoteDarwin(d))
					}
					b.WriteByte('\n')
				}
			}
			_ = runDarwinPrivilegedScript(b.String())
		}
		return nil
	}, nil
}
