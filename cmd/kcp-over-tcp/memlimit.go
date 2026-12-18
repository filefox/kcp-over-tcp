package main

import (
	"os"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
)

const (
	memMiB                = int64(1024 * 1024)
	memGiB                = int64(1024) * memMiB
	constrainedHostCap    = 2 * memGiB
	minSoftMemoryLimit    = 128 * memMiB
	maxSoftMemoryLimit    = 512 * memMiB
)

// applyDefaultMemoryLimit sets a soft Go runtime memory ceiling via debug.SetMemoryLimit
// on memory-constrained hosts (<= 2 GiB RAM/cgroup limit) when GOMEMLIMIT is not explicitly set.
func applyDefaultMemoryLimit() {
	if os.Getenv("GOMEMLIMIT") != "" {
		return
	}
	total := detectTotalMemoryBytes()
	if total <= 0 || total > constrainedHostCap {
		return
	}
	limit := total / 4
	if limit < minSoftMemoryLimit {
		limit = minSoftMemoryLimit
	}
	if limit > maxSoftMemoryLimit {
		limit = maxSoftMemoryLimit
	}
	debug.SetMemoryLimit(limit)
}

func detectTotalMemoryBytes() int64 {
	if runtime.GOOS != "linux" {
		return 0
	}
	var best int64
	updateMin := func(v int64) {
		if v > 0 && (best == 0 || v < best) {
			best = v
		}
	}

	if data, err := os.ReadFile("/proc/meminfo"); err == nil {
		updateMin(parseProcMemTotalBytes(string(data)))
	}
	if data, err := os.ReadFile("/sys/fs/cgroup/memory.max"); err == nil {
		updateMin(parseCgroupLimitBytes(string(data)))
	}
	if data, err := os.ReadFile("/sys/fs/cgroup/memory/memory.limit_in_bytes"); err == nil {
		updateMin(parseCgroupLimitBytes(string(data)))
	}
	return best
}

func parseProcMemTotalBytes(content string) int64 {
	for _, line := range strings.Split(content, "\n") {
		if !strings.HasPrefix(line, "MemTotal:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 {
			if kb, err := strconv.ParseInt(fields[1], 10, 64); err == nil && kb > 0 {
				return kb * 1024
			}
		}
		break
	}
	return 0
}

func parseCgroupLimitBytes(content string) int64 {
	s := strings.TrimSpace(content)
	if s == "" || s == "max" {
		return 0
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil || v <= 0 || v >= 1<<50 {
		return 0
	}
	return v
}
