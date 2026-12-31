//go:build !windows && !(darwin && !ios) && !linux

package sysproxy

func enablePlatform(_, _ string, _ []string) (func() error, error) {
	return nil, nil
}
