package rawlink

import "testing"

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
	if formatIPv4(routes[0].Gateway) != "192.168.50.1" || formatIPv4(routes[0].LocalIP) != "192.168.50.20" {
		t.Errorf("unexpected route[0]: %+v", routes[0])
	}
	if formatIPv4(routes[1].Gateway) != "192.168.1.1" || formatIPv4(routes[1].LocalIP) != "192.168.1.100" {
		t.Errorf("unexpected route[1]: %+v", routes[1])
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
