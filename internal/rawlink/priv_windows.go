//go:build windows

package rawlink

import (
	"fmt"
	"sync"
	"syscall"

	"kot/pkg/transport"
)

var (
	winAdminOnce sync.Once
	winIsAdmin   bool
)

func isWindowsAdmin() bool {
	winAdminOnce.Do(func() {
		shell32 := syscall.NewLazyDLL("shell32.dll")
		proc := shell32.NewProc("IsUserAnAdmin")
		if err := proc.Find(); err != nil {
			return
		}
		r1, _, _ := proc.Call()
		winIsAdmin = r1 != 0
	})
	return winIsAdmin
}

// ProbeRawPrivilege checks whether Administrator privilege and WinDivert/Npcap
// are currently usable on Windows.
func ProbeRawPrivilege() error {
	if !isWindowsAdmin() {
		return fmt.Errorf("%w: Administrator privilege required for raw packet capture on Windows", transport.ErrPrivilegeUnavailable)
	}
	if isWinDivertAvailable() {
		return nil
	}
	if err := initWpcap(); err == nil {
		return nil
	}
	return fmt.Errorf("%w: neither WinDivert.dll nor Npcap (wpcap.dll) is available", transport.ErrPrivilegeUnavailable)
}

// NeedsHostFirewall returns false when WinDivert intercepts packets before tcpip.sys.
func NeedsHostFirewall() bool {
	if activeWinDivertCount.Load() > 0 || (isWindowsAdmin() && isWinDivertAvailable()) {
		return false
	}
	return true
}
