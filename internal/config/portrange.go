package config

import (
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// MaxPortRanges bounds the number of coalesced port intervals accepted in a
// single listen_ports or server_ports specification (each interval may span up
// to [1, 65535] with O(1) cBPF and nftables cost).
const MaxPortRanges = 64

// PortRange represents an inclusive TCP/UDP port interval [Start, End].
type PortRange struct {
	Start uint16 `yaml:"start"`
	End   uint16 `yaml:"end"`
}

// Contains reports whether p lies within [Start, End].
func (r PortRange) Contains(p uint16) bool {
	return p >= r.Start && p <= r.End
}

// Count returns the number of ports in [Start, End].
func (r PortRange) Count() int {
	if r.End < r.Start || r.Start == 0 {
		return 0
	}
	return int(r.End) - int(r.Start) + 1
}

// String formats a single port as "443" and a range as "40000-45000".
func (r PortRange) String() string {
	if r.Start == r.End {
		return strconv.Itoa(int(r.Start))
	}
	return fmt.Sprintf("%d-%d", r.Start, r.End)
}

// CoalescePortRanges returns a sorted slice of disjoint, non-adjacent intervals.
func CoalescePortRanges(in []PortRange) []PortRange {
	if len(in) == 0 {
		return nil
	}
	valid := make([]PortRange, 0, len(in))
	for _, r := range in {
		if r.Start == 0 || r.End == 0 {
			continue
		}
		if r.End < r.Start {
			r.Start, r.End = r.End, r.Start
		}
		valid = append(valid, r)
	}
	if len(valid) == 0 {
		return nil
	}
	sort.Slice(valid, func(i, j int) bool {
		if valid[i].Start != valid[j].Start {
			return valid[i].Start < valid[j].Start
		}
		return valid[i].End < valid[j].End
	})
	out := make([]PortRange, 0, len(valid))
	cur := valid[0]
	for _, next := range valid[1:] {
		if uint32(next.Start) <= uint32(cur.End)+1 {
			if next.End > cur.End {
				cur.End = next.End
			}
			continue
		}
		out = append(out, cur)
		cur = next
	}
	out = append(out, cur)
	return out
}

// TotalPortsInRanges returns the sum of ports across coalesced ranges.
func TotalPortsInRanges(ranges []PortRange) int {
	total := 0
	for _, r := range CoalescePortRanges(ranges) {
		total += r.Count()
	}
	return total
}

// SubtractPortRanges partitions ranges into intervals excluded by exclude and
// intervals retained outside exclude (used to split share_port listeners from
// dedicated port ranges without enumerating every port).
func SubtractPortRanges(ranges []PortRange, exclude map[uint16]bool) (kept, removed []PortRange) {
	coalesced := CoalescePortRanges(ranges)
	if len(exclude) == 0 {
		return coalesced, nil
	}
	exPorts := make([]uint16, 0, len(exclude))
	for p, ok := range exclude {
		if ok && p != 0 {
			exPorts = append(exPorts, p)
		}
	}
	sort.Slice(exPorts, func(i, j int) bool { return exPorts[i] < exPorts[j] })
	if len(exPorts) == 0 {
		return coalesced, nil
	}
	for _, r := range coalesced {
		cur := uint32(r.Start)
		end := uint32(r.End)
		for _, p := range exPorts {
			pu := uint32(p)
			if pu < cur {
				continue
			}
			if pu > end {
				break
			}
			if pu > cur {
				kept = append(kept, PortRange{Start: uint16(cur), End: uint16(pu - 1)})
			}
			removed = append(removed, PortRange{Start: p, End: p})
			cur = pu + 1
		}
		if cur <= end {
			kept = append(kept, PortRange{Start: uint16(cur), End: uint16(end)})
		}
	}
	return CoalescePortRanges(kept), CoalescePortRanges(removed)
}

// ParsePortRangeSpecs parses comma-separated single ports and lo-hi intervals
// into coalesced PortRange entries without enumerating individual ports.
func ParsePortRangeSpecs(specs []string, basePort uint16, maxRanges int, fieldName string) ([]PortRange, error) {
	if maxRanges <= 0 {
		maxRanges = MaxPortRanges
	}
	var raw []PortRange
	if basePort != 0 {
		raw = append(raw, PortRange{Start: basePort, End: basePort})
	}
	for _, spec := range specs {
		for _, tok := range strings.Split(spec, ",") {
			tok = strings.TrimSpace(tok)
			if tok == "" {
				continue
			}
			if loStr, hiStr, isRange := strings.Cut(tok, "-"); isRange {
				lo, err := strconv.Atoi(strings.TrimSpace(loStr))
				if err != nil {
					return nil, fmt.Errorf("invalid %s range %q", fieldName, tok)
				}
				hi, err := strconv.Atoi(strings.TrimSpace(hiStr))
				if err != nil {
					return nil, fmt.Errorf("invalid %s range %q", fieldName, tok)
				}
				if lo <= 0 || hi <= 0 || lo > 65535 || hi > 65535 || lo > hi {
					return nil, fmt.Errorf("invalid %s range %q", fieldName, tok)
				}
				raw = append(raw, PortRange{Start: uint16(lo), End: uint16(hi)})
				continue
			}
			p, err := strconv.Atoi(tok)
			if err != nil || p <= 0 || p > 65535 {
				return nil, fmt.Errorf("invalid %s entry %q", fieldName, tok)
			}
			raw = append(raw, PortRange{Start: uint16(p), End: uint16(p)})
		}
	}
	coalesced := CoalescePortRanges(raw)
	if len(coalesced) == 0 {
		return nil, fmt.Errorf("%s must specify at least one port", fieldName)
	}
	if len(coalesced) > maxRanges {
		return nil, fmt.Errorf("too many %s intervals: %d > max %d", fieldName, len(coalesced), maxRanges)
	}
	return coalesced, nil
}

// PortAtIndex returns the idx-th port across coalesced ranges (0-indexed).
func PortAtIndex(ranges []PortRange, idx int) (uint16, bool) {
	if idx < 0 {
		return 0, false
	}
	rem := idx
	for _, r := range ranges {
		cnt := r.Count()
		if rem < cnt {
			return uint16(int(r.Start) + rem), true
		}
		rem -= cnt
	}
	return 0, false
}

// FormatPortRanges returns compact string tokens (e.g. ["40000-45000", "45500"])
// excluding primary if primary is > 0.
func FormatPortRanges(ranges []PortRange, primary uint16) []string {
	var filtered []PortRange
	if primary != 0 {
		filtered, _ = SubtractPortRanges(ranges, map[uint16]bool{primary: true})
	} else {
		filtered = CoalescePortRanges(ranges)
	}
	if len(filtered) == 0 {
		return nil
	}
	out := make([]string, 0, len(filtered))
	for _, r := range filtered {
		out = append(out, r.String())
	}
	return out
}

// SamplePortsFromRanges deterministically selects up to maxCount ports from
// ranges, always including primary when primary > 0. When total ports <= maxCount,
// every port in ranges is returned sorted ascending. Both client and server
// produce the exact same subset so zero-privilege UDP port hopping matches
// without binding thousands of OS sockets.
func SamplePortsFromRanges(ranges []PortRange, primary uint16, maxCount int) []uint16 {
	coalesced := CoalescePortRanges(ranges)
	if len(coalesced) == 0 {
		if primary != 0 {
			return []uint16{primary}
		}
		return nil
	}
	if maxCount <= 0 {
		maxCount = 64
	}
	total := TotalPortsInRanges(coalesced)
	if total <= maxCount {
		out := make([]uint16, 0, total+1)
		seenPrimary := false
		for _, r := range coalesced {
			for p := uint32(r.Start); p <= uint32(r.End); p++ {
				up := uint16(p)
				if up == primary {
					seenPrimary = true
				}
				out = append(out, up)
			}
		}
		if primary != 0 && !seenPrimary {
			out = append([]uint16{primary}, out...)
		}
		return out
	}

	picked := make(map[uint16]struct{}, maxCount)
	if primary != 0 {
		picked[primary] = struct{}{}
	}
	slots := maxCount - len(picked)
	if slots <= 0 {
		if primary != 0 {
			return []uint16{primary}
		}
		return nil
	}
	if slots == 1 {
		if p, ok := PortAtIndex(coalesced, 0); ok {
			picked[p] = struct{}{}
		}
	} else {
		for i := 0; i < slots; i++ {
			idx := int(int64(i) * int64(total-1) / int64(slots-1))
			if p, ok := PortAtIndex(coalesced, idx); ok {
				picked[p] = struct{}{}
			}
		}
		// Fill any duplicate collision deterministically from front.
		for idx := 0; len(picked) < maxCount && idx < total; idx++ {
			if p, ok := PortAtIndex(coalesced, idx); ok {
				picked[p] = struct{}{}
			}
		}
	}
	out := make([]uint16, 0, len(picked))
	for p := range picked {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	if primary != 0 {
		// Keep primary at index 0 to match ResolvedServerPorts convention.
		for i, p := range out {
			if p == primary {
				copy(out[1:i+1], out[0:i])
				out[0] = primary
				break
			}
		}
	}
	return out
}

// ExpandPortRanges flattens ranges into individual ports up to limit.
func ExpandPortRanges(ranges []PortRange, limit int) ([]uint16, error) {
	coalesced := CoalescePortRanges(ranges)
	total := TotalPortsInRanges(coalesced)
	if limit > 0 && total > limit {
		return nil, errors.New("port range exceeds enumeration limit")
	}
	out := make([]uint16, 0, total)
	for _, r := range coalesced {
		for p := uint32(r.Start); p <= uint32(r.End); p++ {
			out = append(out, uint16(p))
		}
	}
	return out, nil
}
