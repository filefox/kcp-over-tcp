//go:build darwin && !ios

package sysproxy

import (
	"fmt"
	"os/exec"
	"strings"
)

func listDarwinServices() ([]string, error) {
	out, err := exec.Command("networksetup", "-listallnetworkservices").Output()
	if err != nil {
		return nil, err
	}
	var svcs []string
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "An asterisk") || strings.HasPrefix(line, "*") {
			continue
		}
		svcs = append(svcs, line)
	}
	return svcs, nil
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

func enablePlatform(host, port string, bypass []string) (func() error, error) {
	svcs, err := listDarwinServices()
	if err != nil {
		return nil, fmt.Errorf("sysproxy(darwin): list services: %w", err)
	}
	if len(svcs) == 0 {
		return nil, fmt.Errorf("sysproxy(darwin): no active network services")
	}
	type appliedSvc struct {
		name       string
		prevBypass []string
	}
	var applied []appliedSvc
	for _, svc := range svcs {
		prevOut, _ := exec.Command("networksetup", "-getproxybypassdomains", svc).Output()
		prevBypass := parseDarwinBypassOutput(string(prevOut))

		if err := exec.Command("networksetup", "-setwebproxy", svc, host, port).Run(); err != nil {
			continue
		}
		_ = exec.Command("networksetup", "-setwebproxystate", svc, "on").Run()
		_ = exec.Command("networksetup", "-setsecurewebproxy", svc, host, port).Run()
		_ = exec.Command("networksetup", "-setsecurewebproxystate", svc, "on").Run()
		_ = exec.Command("networksetup", "-setsocksfirewallproxy", svc, host, port).Run()
		_ = exec.Command("networksetup", "-setsocksfirewallproxystate", svc, "on").Run()
		if len(bypass) > 0 {
			args := append([]string{"-setproxybypassdomains", svc}, bypass...)
			_ = exec.Command("networksetup", args...).Run()
		}
		applied = append(applied, appliedSvc{name: svc, prevBypass: prevBypass})
	}
	if len(applied) == 0 {
		return nil, fmt.Errorf("sysproxy(darwin): failed to configure any network service")
	}
	return func() error {
		for _, item := range applied {
			_ = exec.Command("networksetup", "-setwebproxystate", item.name, "off").Run()
			_ = exec.Command("networksetup", "-setsecurewebproxystate", item.name, "off").Run()
			_ = exec.Command("networksetup", "-setsocksfirewallproxystate", item.name, "off").Run()
			if len(item.prevBypass) > 0 {
				args := append([]string{"-setproxybypassdomains", item.name}, item.prevBypass...)
				_ = exec.Command("networksetup", args...).Run()
			}
		}
		return nil
	}, nil
}
