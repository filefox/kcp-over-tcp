//go:build !linux && !windows && !(darwin && !ios)

package tun

import "errors"

func OpenDevice(_ DeviceConfig) (PacketDevice, error) {
	return nil, errors.New("tun: OS TUN device unsupported on this platform")
}
