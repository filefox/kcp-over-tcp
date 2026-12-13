//go:build !windows

package firewall

// CheckPlatformPreflight returns platform-specific startup warnings.
func CheckPlatformPreflight() []string {
	return nil
}
