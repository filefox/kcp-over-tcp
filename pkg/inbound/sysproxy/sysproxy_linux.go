//go:build linux

package sysproxy

import (
	"os/exec"
	"strings"
)

func enablePlatform(host, port string, bypass []string) (func() error, error) {
	// Best-effort GNOME gsettings configuration; gracefully no-op on headless servers.
	if _, err := exec.LookPath("gsettings"); err != nil {
		return nil, nil
	}
	prevModeBytes, err := exec.Command("gsettings", "get", "org.gnome.system.proxy", "mode").Output()
	if err != nil {
		return nil, nil // headless / no DBus session
	}
	prevMode := strings.TrimSpace(string(prevModeBytes))
	if err := exec.Command("gsettings", "set", "org.gnome.system.proxy", "mode", "manual").Run(); err != nil {
		return nil, nil
	}
	_ = exec.Command("gsettings", "set", "org.gnome.system.proxy.http", "host", host).Run()
	_ = exec.Command("gsettings", "set", "org.gnome.system.proxy.http", "port", port).Run()
	_ = exec.Command("gsettings", "set", "org.gnome.system.proxy.https", "host", host).Run()
	_ = exec.Command("gsettings", "set", "org.gnome.system.proxy.https", "port", port).Run()
	_ = exec.Command("gsettings", "set", "org.gnome.system.proxy.socks", "host", host).Run()
	_ = exec.Command("gsettings", "set", "org.gnome.system.proxy.socks", "port", port).Run()
	if len(bypass) > 0 {
		quoted := make([]string, 0, len(bypass))
		for _, b := range bypass {
			if b == "<local>" {
				continue
			}
			quoted = append(quoted, "'"+strings.ReplaceAll(b, "'", "")+"'")
		}
		if len(quoted) > 0 {
			_ = exec.Command("gsettings", "set", "org.gnome.system.proxy", "ignore-hosts", "["+strings.Join(quoted, ", ")+"]").Run()
		}
	}
	return func() error {
		if prevMode == "" {
			prevMode = "'none'"
		}
		_ = exec.Command("gsettings", "set", "org.gnome.system.proxy", "mode", strings.Trim(prevMode, "'")).Run()
		return nil
	}, nil
}
