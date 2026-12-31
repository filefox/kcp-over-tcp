//go:build darwin && !ios

package firewall

import "os"

// CheckPlatformPreflight returns macOS startup warnings when running without root.
func CheckPlatformPreflight() []string {
	if os.Geteuid() != 0 {
		return []string{
			"WARNING: raw /dev/bpf capture/injection and pf rules require root; run with sudo.",
		}
	}
	return nil
}
