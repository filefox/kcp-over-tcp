//go:build !windows

package firewall

import (
	"errors"
	"strings"
)

func execPlatformCmd(osName, cmdStr string) error {
	if strings.EqualFold(osName, "windows") {
		return errors.New("windows firewall execution is only supported on windows")
	}
	return execUnixCmd(cmdStr)
}

func runNetshBatch(_ []string) error {
	return errors.New("netsh batch execution is only supported on windows")
}
