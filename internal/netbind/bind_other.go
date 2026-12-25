//go:build !linux && !darwin && !windows

package netbind

import (
	"fmt"
	"runtime"
	"syscall"
)

func dialerControl(ifaceName string) func(network, address string, c syscall.RawConn) error {
	return func(network, address string, c syscall.RawConn) error {
		return fmt.Errorf("outbound_interface %q is not supported on %s", ifaceName, runtime.GOOS)
	}
}

func listenControl(ifaceName string) func(network, address string, c syscall.RawConn) error {
	return func(network, address string, c syscall.RawConn) error {
		return fmt.Errorf("outbound_interface %q is not supported on %s", ifaceName, runtime.GOOS)
	}
}
