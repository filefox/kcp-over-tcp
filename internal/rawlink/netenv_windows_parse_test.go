package rawlink

import (
	"net/netip"
	"testing"
)

func TestParseWindowsDefaultRoutesSkipsClashTUN(t *testing.T) {
	sample := `
===========================================================================
IPv4 Route Table
===========================================================================
Active Routes:
Network Destination        Netmask          Gateway       Interface  Metric
          0.0.0.0          0.0.0.0         On-link       198.18.0.1      1
          0.0.0.0          0.0.0.0      198.18.0.2       198.18.0.1      5
          0.0.0.0          0.0.0.0     192.168.1.1    192.168.1.100     35
          0.0.0.0          0.0.0.0    192.168.50.1    192.168.50.20     25
===========================================================================
`
	routes := parseWindowsDefaultRoutes(sample)
	if len(routes) != 2 {
		t.Fatalf("got %d physical routes, want 2: %+v", len(routes), routes)
	}
	// Sorted by metric ascending: 192.168.50.1 (metric 25) before 192.168.1.1 (metric 35).
	if netip.AddrFrom4(routes[0].Gateway).String() != "192.168.50.1" || netip.AddrFrom4(routes[0].LocalIP).String() != "192.168.50.20" {
		t.Errorf("unexpected route[0]: %+v", routes[0])
	}
	if netip.AddrFrom4(routes[1].Gateway).String() != "192.168.1.1" || netip.AddrFrom4(routes[1].LocalIP).String() != "192.168.1.100" {
		t.Errorf("unexpected route[1]: %+v", routes[1])
	}
}

func TestParseWindowsIPv6RoutesAndNeighbors(t *testing.T) {
	routeSample := `
IPv6 Route Table
===========================================================================
Active Routes:
 If Metric Network Destination      Gateway
 18    281 ::/0                     fe80::2
 12     50 ::/0                     fe80::1
  1    331 ::1/128                  On-link
===========================================================================
`
	routes := parseWindowsDefaultRoutesV6(routeSample)
	if len(routes) != 2 {
		t.Fatalf("got %d IPv6 routes, want 2: %+v", len(routes), routes)
	}
	if routes[0].IfIndex != 12 || routes[0].Gateway != netip.MustParseAddr("fe80::1") {
		t.Fatalf("unexpected v6 route[0]: %+v", routes[0])
	}

	neighSample := `
Interface 12: Ethernet

Internet Address                              Physical Address   Type
--------------------------------------------  -----------------  -----------
fe80::1                                       aa-bb-cc-dd-ee-ff  Reachable (Router)
`
	mac, ok := parseWindowsIPv6Neighbors(neighSample, netip.MustParseAddr("fe80::1"))
	if !ok || mac != [6]byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff} {
		t.Fatalf("parseWindowsIPv6Neighbors: ok=%v mac=%x", ok, mac)
	}
}

func TestIsVirtualAdapterName(t *testing.T) {
	for _, v := range []string{"Meta", "Clash", "Wintun Userspace Tunnel", "Tailscale", "vEthernet (WSL)"} {
		if !isVirtualAdapterName(v) {
			t.Errorf("expected %q to be detected as virtual adapter", v)
		}
	}
	for _, p := range []string{"Ethernet", "以太网", "WLAN", "Wi-Fi", "Intel(R) Ethernet Controller"} {
		if isVirtualAdapterName(p) {
			t.Errorf("expected %q to be detected as physical adapter", p)
		}
	}
}
