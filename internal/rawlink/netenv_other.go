//go:build !linux && !windows && !darwin

package rawlink

import (
	"errors"
	"fmt"
	"net"
)

func DiscoverNetEnv(targetIP [4]byte, ifaceOverride, localIPOverride, gatewayMACOverride string) (*NetEnv, error) {
	if ifaceOverride == "" || localIPOverride == "" || (targetIP != ([4]byte{}) && gatewayMACOverride == "") {
		return nil, errors.New("automatic NetEnv discovery is only implemented on Linux and Windows; specify interface, local_ip, and gateway_mac manually")
	}
	iface, err := net.InterfaceByName(ifaceOverride)
	if err != nil {
		return nil, fmt.Errorf("interface %q: %w", ifaceOverride, err)
	}
	localIP, err := parseOverrideIPv4(localIPOverride)
	if err != nil {
		return nil, err
	}
	env := &NetEnv{
		InterfaceName: iface.Name,
		LocalIP:       localIP,
	}
	if len(iface.HardwareAddr) == 6 {
		copy(env.LocalMAC[:], iface.HardwareAddr)
	}
	if gatewayMACOverride != "" {
		mac, err := parseOverrideMAC(gatewayMACOverride)
		if err != nil {
			return nil, err
		}
		env.GatewayMAC = mac
	}
	return env, nil
}
