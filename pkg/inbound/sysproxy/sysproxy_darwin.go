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

func enablePlatform(host, port string, bypass []string) (func() error, error) {
	svcs, err := listDarwinServices()
	if err != nil {
		return nil, fmt.Errorf("sysproxy(darwin): list services: %w", err)
	}
	if len(svcs) == 0 {
		return nil, fmt.Errorf("sysproxy(darwin): no active network services")
	}
	var applied []string
	for _, svc := range svcs {
		_ = exec.Command("networksetup", "-setwebproxy", svc, host, port).Run()
		_ = exec.Command("networksetup", "-setsecurewebproxy", svc, host, port).Run()
		_ = exec.Command("networksetup", "-setsocksfirewallproxy", svc, host, port).Run()
		args := append([]string{"-setproxybypassdomains", svc}, bypass...)
		_ = exec.Command("networksetup", args...).Run()
		applied = append(applied, svc)
	}
	return func() error {
		for _, svc := range applied {
			_ = exec.Command("networksetup", "-setwebproxystate", svc, "off").Run()
			_ = exec.Command("networksetup", "-setsecurewebproxystate", svc, "off").Run()
			_ = exec.Command("networksetup", "-setsocksfirewallproxystate", svc, "off").Run()
		}
		return nil
	}, nil
}
