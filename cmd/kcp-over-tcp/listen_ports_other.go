//go:build !linux

package main

func detectKernelTCPListeners(_ []uint16) map[uint16]bool {
	return nil
}
