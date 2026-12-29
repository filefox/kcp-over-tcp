package firewall

import (
	"fmt"
	"strconv"
	"strings"
)

func nftBaseTableChains(table string) []string {
	return []string{
		fmt.Sprintf("nft add table inet %s", table),
		fmt.Sprintf("nft add chain inet %s raw_prerouting '{ type filter hook prerouting priority raw; policy accept; }'", table),
		fmt.Sprintf("nft add chain inet %s raw_output '{ type filter hook output priority raw; policy accept; }'", table),
		fmt.Sprintf("nft add chain inet %s filter_input '{ type filter hook input priority filter; policy accept; }'", table),
		fmt.Sprintf("nft add chain inet %s filter_output '{ type filter hook output priority filter; policy accept; }'", table),
	}
}

func nftPortExpr(ports []uint16) string {
	if len(ports) == 1 {
		return strconv.Itoa(int(ports[0]))
	}
	parts := make([]string, len(ports))
	for i, p := range ports {
		parts[i] = strconv.Itoa(int(p))
	}
	return "{ " + strings.Join(parts, ", ") + " }"
}

// iptPortMatchChunks splits ports into iptables-compatible match flags
// (using plain --dport/--sport for 1 port, or -m multiport in chunks of 15).
func iptPortMatchChunks(dir string, ports []uint16) []string {
	if len(ports) == 1 {
		return []string{fmt.Sprintf("--%s %d", dir, ports[0])}
	}
	const maxPerMultiport = 15
	var out []string
	for i := 0; i < len(ports); i += maxPerMultiport {
		chunk := ports[i:min(i+maxPerMultiport, len(ports))]
		if len(chunk) == 1 {
			out = append(out, fmt.Sprintf("--%s %d", dir, chunk[0]))
			continue
		}
		parts := make([]string, len(chunk))
		for j, p := range chunk {
			parts[j] = strconv.Itoa(int(p))
		}
		out = append(out, fmt.Sprintf("-m multiport --%ss %s", dir, strings.Join(parts, ",")))
	}
	return out
}

func (li listenIPInfo) nftAddrMatch() (inMatch, outMatch string) {
	if li.ipStr == "" {
		return "", ""
	}
	fam := "ip"
	if li.isV6 {
		fam = "ip6"
	}
	return fmt.Sprintf("%s daddr %s ", fam, li.ipStr), fmt.Sprintf("%s saddr %s ", fam, li.ipStr)
}

func (li listenIPInfo) iptAddrMatch() (dMatch, sMatch string) {
	if li.ipStr == "" {
		return "", ""
	}
	return fmt.Sprintf("-d %s ", li.ipStr), fmt.Sprintf("-s %s ", li.ipStr)
}

func (li listenIPInfo) iptBinaries() []string {
	if li.isDualStack {
		return []string{"iptables", "ip6tables"}
	}
	if li.isV6 {
		return []string{"ip6tables"}
	}
	return []string{"iptables"}
}

func renderLinuxServerRules(listenIP string, normPorts []uint16, backend string) ([]string, error) {
	li, err := parseListenIP(listenIP)
	if err != nil {
		return nil, fmt.Errorf("server mode %w", err)
	}
	switch backend {
	case "nftables":
		pExpr := nftPortExpr(normPorts)
		rules := nftBaseTableChains(nftTableName)
		return append(rules,
			fmt.Sprintf("nft add rule inet %s raw_prerouting tcp dport %s notrack", nftTableName, pExpr),
			fmt.Sprintf("nft add rule inet %s raw_output tcp sport %s notrack", nftTableName, pExpr),
			fmt.Sprintf("nft add rule inet %s filter_input tcp dport %s drop", nftTableName, pExpr),
			fmt.Sprintf("nft add rule inet %s filter_output tcp sport %s tcp flags '&' rst == rst drop", nftTableName, pExpr),
		), nil
	case "iptables":
		dChunks := iptPortMatchChunks("dport", normPorts)
		sChunks := iptPortMatchChunks("sport", normPorts)
		var out []string
		for _, bin := range li.iptBinaries() {
			for _, dc := range dChunks {
				out = append(out, fmt.Sprintf("%s -t raw -I PREROUTING -p tcp %s -j CT --notrack", bin, dc))
			}
			for _, sc := range sChunks {
				out = append(out, fmt.Sprintf("%s -t raw -I OUTPUT -p tcp %s -j CT --notrack", bin, sc))
			}
			for _, dc := range dChunks {
				out = append(out, fmt.Sprintf("%s -I INPUT -p tcp %s -j DROP", bin, dc))
			}
			for _, sc := range sChunks {
				out = append(out, fmt.Sprintf("%s -I OUTPUT -p tcp %s --tcp-flags RST RST -j DROP", bin, sc))
			}
		}
		return out, nil
	default:
		return nil, fmt.Errorf("unsupported linux backend %q (expected iptables or nftables)", backend)
	}
}

func renderLinuxRules(mode, serverIP string, serverPort uint16, backend string) ([]string, error) {
	if mode == "server" {
		return renderLinuxServerRules(serverIP, []uint16{serverPort}, backend)
	}
	isV6 := false
	if serverIP != "" {
		if ip, err := parseFirewallIP(serverIP); err == nil {
			isV6 = ip.Is6()
			serverIP = ip.String()
		}
	}
	switch backend {
	case "iptables":
		bin := "iptables"
		if isV6 {
			bin = "ip6tables"
		}
		return []string{
			fmt.Sprintf("%s -t raw -I PREROUTING -s %s -p tcp --sport %d -j CT --notrack", bin, serverIP, serverPort),
			fmt.Sprintf("%s -t raw -I OUTPUT -d %s -p tcp --dport %d -j CT --notrack", bin, serverIP, serverPort),
			fmt.Sprintf("%s -I INPUT -s %s -p tcp --sport %d -j DROP", bin, serverIP, serverPort),
			fmt.Sprintf("%s -I OUTPUT -d %s -p tcp --dport %d --tcp-flags RST RST -j DROP", bin, serverIP, serverPort),
		}, nil
	case "nftables":
		ipFam := "ip"
		if isV6 {
			ipFam = "ip6"
		}
		rules := nftBaseTableChains(nftTableName)
		return append(rules,
			fmt.Sprintf("nft add rule inet %s raw_prerouting %s saddr %s tcp sport %d notrack", nftTableName, ipFam, serverIP, serverPort),
			fmt.Sprintf("nft add rule inet %s raw_output %s daddr %s tcp dport %d notrack", nftTableName, ipFam, serverIP, serverPort),
			fmt.Sprintf("nft add rule inet %s filter_input %s saddr %s tcp sport %d drop", nftTableName, ipFam, serverIP, serverPort),
			fmt.Sprintf("nft add rule inet %s filter_output %s daddr %s tcp dport %d tcp flags '&' rst == rst drop", nftTableName, ipFam, serverIP, serverPort),
		), nil
	default:
		return nil, fmt.Errorf("unsupported linux backend %q (expected iptables or nftables)", backend)
	}
}

// RenderSharePortRules returns Linux firewall commands for kernel-native port sharing
// (share_port: true), allowing an existing TCP service on port (e.g. Caddy on :443) to
// keep handling all unauthenticated traffic natively in the kernel while diverting only
// authenticated kcp-over-tcp flows to rawlink. Uses --queue-bypass / `queue ... bypass`
// so the existing service stays reachable even if kcp-over-tcp stops unexpectedly.
func RenderSharePortRules(osName, listenIP string, port, queueNum uint16, backend string) ([]string, error) {
	return RenderSharePortMultiRules(osName, listenIP, []uint16{port}, queueNum, backend)
}

// RenderSharePortMultiRules returns Linux firewall commands for kernel-native port
// sharing across one or more server ports sharing a single NFQUEUE number.
func RenderSharePortMultiRules(osName, listenIP string, ports []uint16, queueNum uint16, backend string) ([]string, error) {
	if !strings.EqualFold(osName, "linux") {
		return nil, fmt.Errorf("share_port firewall rules are only supported on linux, got %q", osName)
	}
	normPorts, err := normalizePorts(ports)
	if err != nil {
		return nil, err
	}
	if queueNum == 0 {
		queueNum = 4430
	}
	resolved, err := resolveBackend("linux", backend)
	if err != nil {
		return nil, err
	}
	li, err := parseListenIP(listenIP)
	if err != nil {
		return nil, err
	}
	switch resolved {
	case "nftables":
		return renderSharePortNFTRules(li, normPorts, queueNum), nil
	case "iptables":
		return renderSharePortIPTRules(li, normPorts, queueNum), nil
	default:
		return nil, fmt.Errorf("unsupported linux backend %q (expected iptables or nftables)", resolved)
	}
}

func appendDualFamilyNFTRules(rules []string, wantV4, wantV6 bool, v4Rule, v6Rule string) []string {
	if wantV4 {
		rules = append(rules, v4Rule)
	}
	if wantV6 {
		rules = append(rules, v6Rule)
	}
	return rules
}

func renderSharePortNFTRules(li listenIPInfo, normPorts []uint16, queueNum uint16) []string {
	pExpr := nftPortExpr(normPorts)
	wantV4 := li.ipStr == "" || !li.isV6
	wantV6 := li.ipStr == "" || li.isV6
	inMatch, outMatch := li.nftAddrMatch()

	rules := []string{
		fmt.Sprintf("nft add table inet %s", nftShareTable),
		fmt.Sprintf("nft add chain inet %s filter_input '{ type filter hook input priority filter; policy accept; }'", nftShareTable),
		fmt.Sprintf("nft add chain inet %s filter_output '{ type filter hook output priority filter; policy accept; }'", nftShareTable),
	}
	rules = appendDualFamilyNFTRules(rules, wantV4, wantV6,
		fmt.Sprintf("nft add set inet %s hijack_v4 '{ type ipv4_addr . inet_service . inet_service; size 65535; flags dynamic,timeout; timeout 5m; }'", nftShareTable),
		fmt.Sprintf("nft add set inet %s hijack_v6 '{ type ipv6_addr . inet_service . inet_service; size 65535; flags dynamic,timeout; timeout 5m; }'", nftShareTable),
	)
	rules = append(rules,
		fmt.Sprintf(`nft add rule inet %s filter_input iifname "lo" return`, nftShareTable),
		fmt.Sprintf("nft add rule inet %s filter_input %stcp dport %s meta mark 0x%x ct mark set 0x%x accept", nftShareTable, inMatch, pExpr, MarkSharePass, MarkSharePass),
	)
	rules = appendDualFamilyNFTRules(rules, wantV4, wantV6,
		fmt.Sprintf("nft 'add rule inet %s filter_input %stcp dport %s meta mark 0x%x update @hijack_v4 { ip saddr . tcp sport . tcp dport timeout 5m } ct mark set 0x%x drop'", nftShareTable, inMatch, pExpr, MarkShareHijack, MarkShareHijack),
		fmt.Sprintf("nft 'add rule inet %s filter_input %stcp dport %s meta mark 0x%x update @hijack_v6 { ip6 saddr . tcp sport . tcp dport timeout 5m } ct mark set 0x%x drop'", nftShareTable, inMatch, pExpr, MarkShareHijack, MarkShareHijack),
	)
	rules = append(rules,
		fmt.Sprintf("nft add rule inet %s filter_input %stcp dport %s meta mark 0x%x ct mark set 0x%x drop", nftShareTable, inMatch, pExpr, MarkShareHijack, MarkShareHijack),
	)
	// Separate SYN delete rules BEFORE @hijack drop and SYN accept so NFT_BREAK
	// on a non-existent set element never skips accepting the new SYN.
	rules = appendDualFamilyNFTRules(rules, wantV4, wantV6,
		fmt.Sprintf("nft 'add rule inet %s filter_input %stcp dport %s tcp flags & (fin|syn|rst|ack) == syn delete @hijack_v4 { ip saddr . tcp sport . tcp dport }'", nftShareTable, inMatch, pExpr),
		fmt.Sprintf("nft 'add rule inet %s filter_input %stcp dport %s tcp flags & (fin|syn|rst|ack) == syn delete @hijack_v6 { ip6 saddr . tcp sport . tcp dport }'", nftShareTable, inMatch, pExpr),
	)
	rules = append(rules,
		fmt.Sprintf("nft 'add rule inet %s filter_input %stcp dport %s tcp flags & (fin|syn|rst|ack) == syn ct mark set 0 accept'", nftShareTable, inMatch, pExpr),
	)
	// Fast-path @hijack kernel drop + 5m refresh before ct mark, fin|rst, and queue.
	rules = appendDualFamilyNFTRules(rules, wantV4, wantV6,
		fmt.Sprintf("nft 'add rule inet %s filter_input %stcp dport %s ip saddr . tcp sport . tcp dport @hijack_v4 update @hijack_v4 { ip saddr . tcp sport . tcp dport timeout 5m } drop'", nftShareTable, inMatch, pExpr),
		fmt.Sprintf("nft 'add rule inet %s filter_input %stcp dport %s ip6 saddr . tcp sport . tcp dport @hijack_v6 update @hijack_v6 { ip6 saddr . tcp sport . tcp dport timeout 5m } drop'", nftShareTable, inMatch, pExpr),
	)
	rules = append(rules,
		fmt.Sprintf("nft add rule inet %s filter_input %stcp dport %s ct mark 0x%x accept", nftShareTable, inMatch, pExpr, MarkSharePass),
		fmt.Sprintf("nft add rule inet %s filter_input %stcp dport %s ct mark 0x%x drop", nftShareTable, inMatch, pExpr, MarkShareHijack),
		fmt.Sprintf("nft 'add rule inet %s filter_input %stcp dport %s tcp flags & (fin|rst) != 0 accept'", nftShareTable, inMatch, pExpr),
		fmt.Sprintf("nft add rule inet %s filter_input %stcp dport %s meta mark 0 queue num %d bypass", nftShareTable, inMatch, pExpr, queueNum),
		fmt.Sprintf(`nft add rule inet %s filter_output oifname "lo" return`, nftShareTable),
	)
	rules = appendDualFamilyNFTRules(rules, wantV4, wantV6,
		fmt.Sprintf("nft 'add rule inet %s filter_output %stcp sport %s ip daddr . tcp dport . tcp sport @hijack_v4 drop'", nftShareTable, outMatch, pExpr),
		fmt.Sprintf("nft 'add rule inet %s filter_output %stcp sport %s ip6 daddr . tcp dport . tcp sport @hijack_v6 drop'", nftShareTable, outMatch, pExpr),
	)
	return append(rules,
		fmt.Sprintf("nft add rule inet %s filter_output %stcp sport %s ct mark 0x%x drop", nftShareTable, outMatch, pExpr, MarkShareHijack),
	)
}

func renderSharePortIPTRules(li listenIPInfo, normPorts []uint16, queueNum uint16) []string {
	dChunks := iptPortMatchChunks("dport", normPorts)
	sChunks := iptPortMatchChunks("sport", normPorts)
	dMatch, sMatch := li.iptAddrMatch()
	var out []string
	for _, bin := range li.iptBinaries() {
		out = append(out,
			fmt.Sprintf("%s -N %s 2>/dev/null || %s -F %s", bin, iptShareChain, bin, iptShareChain),
			fmt.Sprintf("%s -A %s -m mark --mark 0x%x -j CONNMARK --set-mark 0x%x", bin, iptShareChain, MarkSharePass, MarkSharePass),
			fmt.Sprintf("%s -A %s -m mark --mark 0x%x -j ACCEPT", bin, iptShareChain, MarkSharePass),
			fmt.Sprintf("%s -A %s -m mark --mark 0x%x -j CONNMARK --set-mark 0x%x", bin, iptShareChain, MarkShareHijack, MarkShareHijack),
			fmt.Sprintf("%s -A %s -m mark --mark 0x%x -j DROP", bin, iptShareChain, MarkShareHijack),
			fmt.Sprintf("%s -A %s -m connmark --mark 0x%x -j ACCEPT", bin, iptShareChain, MarkSharePass),
			fmt.Sprintf("%s -A %s -m connmark --mark 0x%x -j DROP", bin, iptShareChain, MarkShareHijack),
			fmt.Sprintf("%s -A %s -p tcp --tcp-flags FIN,SYN,RST,ACK SYN -j CONNMARK --set-mark 0", bin, iptShareChain),
			fmt.Sprintf("%s -A %s -p tcp --tcp-flags FIN,SYN,RST,ACK SYN -j ACCEPT", bin, iptShareChain),
			fmt.Sprintf("%s -A %s -p tcp --tcp-flags FIN FIN -j ACCEPT", bin, iptShareChain),
			fmt.Sprintf("%s -A %s -p tcp --tcp-flags RST RST -j ACCEPT", bin, iptShareChain),
			fmt.Sprintf("%s -A %s -m mark --mark 0 -j NFQUEUE --queue-num %d --queue-bypass", bin, iptShareChain, queueNum),
		)
		for _, dc := range dChunks {
			out = append(out, fmt.Sprintf("%s -I INPUT ! -i lo %s-p tcp %s -j %s", bin, dMatch, dc, iptShareChain))
		}
		for _, sc := range sChunks {
			out = append(out, fmt.Sprintf("%s -I OUTPUT ! -o lo %s-p tcp %s -m connmark --mark 0x%x -j DROP", bin, sMatch, sc, MarkShareHijack))
		}
	}
	return out
}

// RenderSharePortCleanupRules returns shell commands to remove share_port firewall rules.
func RenderSharePortCleanupRules(osName, listenIP string, port, queueNum uint16, backend string) ([]string, error) {
	return RenderSharePortMultiCleanupRules(osName, listenIP, []uint16{port}, queueNum, backend)
}

// RenderSharePortMultiCleanupRules returns shell commands to remove multi-port share_port rules.
func RenderSharePortMultiCleanupRules(osName, listenIP string, ports []uint16, queueNum uint16, backend string) ([]string, error) {
	if !strings.EqualFold(osName, "linux") {
		return nil, fmt.Errorf("share_port firewall rules are only supported on linux, got %q", osName)
	}
	normPorts, err := normalizePorts(ports)
	if err != nil {
		return nil, err
	}
	resolved, err := resolveBackend("linux", backend)
	if err != nil {
		return nil, err
	}
	li, err := parseListenIP(listenIP)
	if err != nil {
		return nil, err
	}
	switch resolved {
	case "nftables":
		return []string{fmt.Sprintf("nft delete table inet %s", nftShareTable)}, nil
	case "iptables":
		dChunks := iptPortMatchChunks("dport", normPorts)
		sChunks := iptPortMatchChunks("sport", normPorts)
		dMatch, sMatch := li.iptAddrMatch()
		var out []string
		for _, bin := range li.iptBinaries() {
			for _, dc := range dChunks {
				out = append(out, fmt.Sprintf("%s -D INPUT ! -i lo %s-p tcp %s -j %s", bin, dMatch, dc, iptShareChain))
			}
			for _, sc := range sChunks {
				out = append(out, fmt.Sprintf("%s -D OUTPUT ! -o lo %s-p tcp %s -m connmark --mark 0x%x -j DROP", bin, sMatch, sc, MarkShareHijack))
			}
			out = append(out,
				fmt.Sprintf("%s -F %s", bin, iptShareChain),
				fmt.Sprintf("%s -X %s", bin, iptShareChain),
			)
		}
		return out, nil
	default:
		return nil, fmt.Errorf("unsupported linux backend %q (expected iptables or nftables)", resolved)
	}
}

// renderSharePortMultiNFTLegacyRules emits a ct-mark-only nftables ruleset
// compatible with older Linux kernels (< 5.3) lacking dynamic timeout sets or
// packet-path `delete @set`.
func renderSharePortMultiNFTLegacyRules(listenIP string, normPorts []uint16, queueNum uint16) ([]string, error) {
	if queueNum == 0 {
		queueNum = 4430
	}
	li, err := parseListenIP(listenIP)
	if err != nil {
		return nil, err
	}
	pExpr := nftPortExpr(normPorts)
	inMatch, outMatch := li.nftAddrMatch()
	return []string{
		fmt.Sprintf("nft add table inet %s", nftShareTable),
		fmt.Sprintf("nft add chain inet %s filter_input '{ type filter hook input priority filter; policy accept; }'", nftShareTable),
		fmt.Sprintf("nft add chain inet %s filter_output '{ type filter hook output priority filter; policy accept; }'", nftShareTable),
		fmt.Sprintf(`nft add rule inet %s filter_input iifname "lo" return`, nftShareTable),
		fmt.Sprintf("nft add rule inet %s filter_input %stcp dport %s meta mark 0x%x ct mark set 0x%x accept", nftShareTable, inMatch, pExpr, MarkSharePass, MarkSharePass),
		fmt.Sprintf("nft add rule inet %s filter_input %stcp dport %s meta mark 0x%x ct mark set 0x%x drop", nftShareTable, inMatch, pExpr, MarkShareHijack, MarkShareHijack),
		fmt.Sprintf("nft add rule inet %s filter_input %stcp dport %s ct mark 0x%x accept", nftShareTable, inMatch, pExpr, MarkSharePass),
		fmt.Sprintf("nft add rule inet %s filter_input %stcp dport %s ct mark 0x%x drop", nftShareTable, inMatch, pExpr, MarkShareHijack),
		fmt.Sprintf("nft 'add rule inet %s filter_input %stcp dport %s tcp flags & (fin|syn|rst|ack) == syn ct mark set 0 accept'", nftShareTable, inMatch, pExpr),
		fmt.Sprintf("nft 'add rule inet %s filter_input %stcp dport %s tcp flags & (fin|rst) != 0 accept'", nftShareTable, inMatch, pExpr),
		fmt.Sprintf("nft add rule inet %s filter_input %stcp dport %s meta mark 0 queue num %d bypass", nftShareTable, inMatch, pExpr, queueNum),
		fmt.Sprintf(`nft add rule inet %s filter_output oifname "lo" return`, nftShareTable),
		fmt.Sprintf("nft add rule inet %s filter_output %stcp sport %s ct mark 0x%x drop", nftShareTable, outMatch, pExpr, MarkShareHijack),
	}, nil
}
