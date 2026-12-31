package rawlink

import (
	"fmt"
	"strings"
)

func winDivertPortClause(field string, r PortRange) string {
	if r.Start == r.End {
		return fmt.Sprintf("%s == %d", field, r.Start)
	}
	return fmt.Sprintf("(%s >= %d and %s <= %d)", field, r.Start, field, r.End)
}

// buildWinDivertFilter compiles a FilterSpec into a WinDivert 2.x filter
// expression supporting IPv4, IPv6, and O(1) port ranges.
func buildWinDivertFilter(spec FilterSpec) string {
	if spec.IsServer {
		ranges := spec.serverPortRanges()
		if len(ranges) == 0 {
			return "tcp"
		}
		parts := make([]string, len(ranges))
		for i, r := range ranges {
			parts[i] = winDivertPortClause("tcp.DstPort", r)
		}
		portExpr := strings.Join(parts, " or ")
		if len(parts) > 1 {
			portExpr = "(" + portExpr + ")"
		}
		if spec.DualStack || !spec.LocalIP.IsValid() || spec.LocalIP.IsUnspecified() {
			return "inbound and tcp and " + portExpr
		}
		if spec.LocalIP.Unmap().Is6() {
			return fmt.Sprintf("inbound and ipv6 and ip6.DstAddr == %s and tcp and %s", spec.LocalIP.Unmap().String(), portExpr)
		}
		return fmt.Sprintf("inbound and ip and ip.DstAddr == %s and tcp and %s", spec.LocalIP.Unmap().String(), portExpr)
	}

	peers := spec.clientPeers()
	if len(peers) == 0 {
		return "false"
	}
	clauses := make([]string, 0, len(peers))
	for _, p := range peers {
		ip := p.RemoteIP.Unmap()
		addrField := "ip.SrcAddr"
		fam := "ip"
		if ip.Is6() {
			addrField = "ipv6.SrcAddr"
			fam = "ipv6"
		}
		pc := winDivertPortClause("tcp.SrcPort", p.portRange())
		clauses = append(clauses, fmt.Sprintf("(%s and %s == %s and %s)", fam, addrField, ip.String(), pc))
	}
	expr := strings.Join(clauses, " or ")
	if len(clauses) > 1 {
		expr = "(" + expr + ")"
	}
	if spec.LocalIP.IsValid() && !spec.LocalIP.IsUnspecified() {
		lip := spec.LocalIP.Unmap()
		dstField := "ip.DstAddr"
		if lip.Is6() {
			dstField = "ipv6.DstAddr"
		}
		return fmt.Sprintf("inbound and tcp and %s == %s and %s", dstField, lip.String(), expr)
	}
	return "inbound and tcp and " + expr
}
