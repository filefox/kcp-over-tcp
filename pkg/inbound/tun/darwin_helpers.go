package tun

import "strings"

// parseDarwinNetworkServices parses the output of `networksetup -listallnetworkservices`,
// filtering header text and disabled (* prefixed) services.
func parseDarwinNetworkServices(out string) []string {
	var svcs []string
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "An asterisk") || strings.HasPrefix(line, "*") {
			continue
		}
		svcs = append(svcs, line)
	}
	return svcs
}

// parseDarwinDNSServers parses the output of `networksetup -getdnsservers <service>`.
// Returns ["Empty"] when DHCP/default DNS is in use.
func parseDarwinDNSServers(out string) []string {
	trimmed := strings.TrimSpace(out)
	if trimmed == "" || strings.Contains(strings.ToLower(trimmed), "aren't any dns servers") {
		return []string{"Empty"}
	}
	var servers []string
	for _, line := range strings.Split(trimmed, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		servers = append(servers, line)
	}
	if len(servers) == 0 {
		return []string{"Empty"}
	}
	return servers
}
