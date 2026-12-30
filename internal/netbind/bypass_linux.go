//go:build linux

package netbind

import (
	"syscall"

	"golang.org/x/sys/unix"
)

func applyBypassControl(cfg BypassConfig, iface, network, address string, c syscall.RawConn) error {
	dstIP, hasDst := parseAddressIP(address)
	skipSrcBind := hasDst && dstIP.IsLinkLocalUnicast()

	var sockErr error
	ctrlErr := c.Control(func(fd uintptr) {
		if cfg.ProtectFD != nil {
			if err := cfg.ProtectFD(fd); err != nil {
				sockErr = err
				return
			}
		}
		if cfg.FWMark != 0 {
			if err := unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, int(cfg.FWMark)); err != nil {
				sockErr = err
				return
			}
		}
		if iface != "" {
			if err := unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, iface); err != nil {
				sockErr = err
				return
			}
			if !skipSrcBind && (network == "tcp4" || network == "tcp6" || network == "udp4" || network == "udp6") {
				bindSourceIP(int(fd), network, iface, false)
			}
		}
	})
	if ctrlErr != nil {
		return ctrlErr
	}
	return sockErr
}
