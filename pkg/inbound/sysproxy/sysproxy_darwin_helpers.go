package sysproxy

import (
	"fmt"
	"strings"
)

// parseDarwinDefaultInterface extracts the interface name (e.g. "en0") from
// `route -n get default` output.
func parseDarwinDefaultInterface(out string) string {
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(strings.ToLower(line), "interface:") {
			return strings.TrimSpace(line[len("interface:"):])
		}
	}
	return ""
}

// parseDarwinServiceOrder parses `networksetup -listnetworkserviceorder` and
// returns a map from BSD device (e.g. "en0") to network service name (e.g. "Wi-Fi").
func parseDarwinServiceOrder(out string) map[string]string {
	devToSvc := make(map[string]string)
	var curSvc string
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		// Device line like: "(Hardware Port: Wi-Fi, Device: en0)"
		if curSvc != "" && strings.Contains(line, "Device:") {
			if idx := strings.Index(line, "Device:"); idx >= 0 {
				dev := strings.TrimSpace(line[idx+len("Device:"):])
				dev = strings.TrimRight(dev, ")")
				dev = strings.TrimSpace(dev)
				if dev != "" {
					devToSvc[dev] = curSvc
				}
			}
			continue
		}
		// Header line like: "(1) Wi-Fi" or "(*) Bluetooth PAN"
		if strings.HasPrefix(line, "(") {
			if idx := strings.Index(line, ")"); idx > 0 && idx+1 < len(line) {
				tag := strings.TrimSpace(line[1:idx])
				name := strings.TrimSpace(line[idx+1:])
				if tag == "*" || name == "" {
					curSvc = ""
				} else {
					curSvc = name
				}
			}
		}
	}
	return devToSvc
}

// parseDarwinProxyState parses `networksetup -getwebproxy / -getsecurewebproxy / -getsocksfirewallproxy`.
func parseDarwinProxyState(out string) (enabled bool, server string, port string) {
	for _, line := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		k = strings.ToLower(strings.TrimSpace(k))
		v = strings.TrimSpace(v)
		switch k {
		case "enabled":
			enabled = strings.EqualFold(v, "yes")
		case "server":
			server = v
		case "port":
			port = v
		}
	}
	return enabled, server, port
}

func darwinOutputHasError(out string) bool {
	low := strings.ToLower(out)
	return strings.Contains(low, "** error:") ||
		strings.Contains(low, "requires admin") ||
		strings.Contains(low, "not authorized")
}

// normalizeDarwinBypass translates Windows-style bypass tokens (e.g. "<local>")
// into native macOS networksetup bypass entries.
func normalizeDarwinBypass(bypass []string) []string {
	seen := make(map[string]struct{}, len(bypass)+4)
	var out []string
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" {
			return
		}
		k := strings.ToLower(s)
		if _, ok := seen[k]; ok {
			return
		}
		seen[k] = struct{}{}
		out = append(out, s)
	}
	for _, item := range bypass {
		trimmed := strings.TrimSpace(item)
		if strings.EqualFold(trimmed, "<local>") {
			add("*.local")
			add("169.254/16")
			continue
		}
		add(trimmed)
	}
	add("127.0.0.1")
	add("localhost")
	add("*.local")
	add("169.254/16")
	return out
}

func shQuoteDarwin(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func buildDarwinEnableScript(services []string, host, port string, bypass []string) string {
	var b strings.Builder
	b.WriteString("set -e\n")
	for _, svc := range services {
		qSvc := shQuoteDarwin(svc)
		qHost := shQuoteDarwin(host)
		qPort := shQuoteDarwin(port)
		fmt.Fprintf(&b, "/usr/sbin/networksetup -setautoproxystate %s off 2>/dev/null || true\n", qSvc)
		fmt.Fprintf(&b, "/usr/sbin/networksetup -setwebproxy %s %s %s\n", qSvc, qHost, qPort)
		fmt.Fprintf(&b, "/usr/sbin/networksetup -setwebproxystate %s on\n", qSvc)
		fmt.Fprintf(&b, "/usr/sbin/networksetup -setsecurewebproxy %s %s %s\n", qSvc, qHost, qPort)
		fmt.Fprintf(&b, "/usr/sbin/networksetup -setsecurewebproxystate %s on\n", qSvc)
		fmt.Fprintf(&b, "/usr/sbin/networksetup -setsocksfirewallproxy %s %s %s\n", qSvc, qHost, qPort)
		fmt.Fprintf(&b, "/usr/sbin/networksetup -setsocksfirewallproxystate %s on\n", qSvc)
		if len(bypass) > 0 {
			fmt.Fprintf(&b, "/usr/sbin/networksetup -setproxybypassdomains %s", qSvc)
			for _, d := range bypass {
				b.WriteByte(' ')
				b.WriteString(shQuoteDarwin(d))
			}
			b.WriteByte('\n')
		}
	}
	return b.String()
}

func appleScriptStringLiteral(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	s = strings.ReplaceAll(s, "\n", `\n`)
	return `"` + s + `"`
}
