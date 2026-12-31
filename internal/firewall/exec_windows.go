//go:build windows

package firewall

import (
	"fmt"
	"os/exec"
	"strings"
	"syscall"
)

func execPlatformCmd(osName, cmdStr string) error {
	if strings.EqualFold(osName, "windows") {
		c := exec.Command("cmd", "/C", cmdStr)
		c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
		out, err := c.CombinedOutput()
		if err != nil {
			return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
		}
		return nil
	}
	return execUnixCmd(cmdStr)
}

// runNetshBatch executes multiple "netsh ..." commands inside a single netsh.exe
// process via stdin, cutting Windows multi-endpoint startup from ~14s (dozens of
// serial cmd+netsh processes) down to ~200ms.
func runNetshBatch(cmds []string) error {
	script := buildNetshBatchScript(cmds)
	if script == "" {
		return nil
	}
	c := exec.Command("netsh")
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	c.Stdin = strings.NewReader(script)
	out, err := c.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}
