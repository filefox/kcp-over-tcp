//go:build !linux && !windows && !darwin

package netbind

import "syscall"

func applyBypassControl(cfg BypassConfig, _ string, _ string, _ string, c syscall.RawConn) error {
	if cfg.ProtectFD == nil {
		return nil
	}
	var pErr error
	if ctrlErr := c.Control(func(fd uintptr) {
		pErr = cfg.ProtectFD(fd)
	}); ctrlErr != nil {
		return ctrlErr
	}
	return pErr
}
