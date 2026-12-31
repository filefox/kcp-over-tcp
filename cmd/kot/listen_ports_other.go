//go:build !linux

package main

import "kot/internal/config"

func detectKernelTCPListeners(_ []uint16) map[uint16]bool {
	return nil
}

func detectKernelTCPListenersInRanges(_ []config.PortRange) map[uint16]bool {
	return nil
}
