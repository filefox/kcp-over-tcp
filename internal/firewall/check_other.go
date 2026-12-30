//go:build !windows && !(darwin && !ios)

package firewall

// CheckPlatformPreflight returns platform-specific startup warnings.
func CheckPlatformPreflight() []string {
	return nil
}
