//go:build linux

package main

import (
	"bufio"
	"os"
	"strconv"
	"strings"
)

// detectKernelTCPListeners parses /proc/net/tcp and /proc/net/tcp6 and returns
// the subset of ports that currently have an active kernel TCP_LISTEN (0x0A) socket.
func detectKernelTCPListeners(ports []uint16) map[uint16]bool {
	want := make(map[uint16]struct{}, len(ports))
	for _, p := range ports {
		want[p] = struct{}{}
	}
	found := make(map[uint16]bool)
	for _, path := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		f, err := os.Open(path)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		// Skip header line.
		sc.Scan()
		for sc.Scan() {
			fields := strings.Fields(sc.Text())
			if len(fields) < 4 || fields[3] != "0A" {
				continue
			}
			_, portHex, ok := strings.Cut(fields[1], ":")
			if !ok {
				continue
			}
			p, err := strconv.ParseUint(portHex, 16, 16)
			if err != nil {
				continue
			}
			port := uint16(p)
			if _, wanted := want[port]; wanted {
				found[port] = true
			}
		}
		_ = f.Close()
	}
	return found
}
