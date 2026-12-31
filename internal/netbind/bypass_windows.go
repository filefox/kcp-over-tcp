//go:build windows

package netbind

import "syscall"

func applyBypassControl(cfg BypassConfig, iface, network, address string, c syscall.RawConn) error {
	if cfg.ProtectFD != nil {
		var pErr error
		if ctrlErr := c.Control(func(fd uintptr) {
			pErr = cfg.ProtectFD(fd)
		}); ctrlErr != nil {
			return ctrlErr
		}
		if pErr != nil {
			return pErr
		}
	}
	if iface != "" {
		return bindIfaceWindows(iface, network, address, c)
	}
	return nil
}
