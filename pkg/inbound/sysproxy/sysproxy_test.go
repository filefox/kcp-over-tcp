package sysproxy

import (
	"strings"
	"testing"
)

func TestDarwinSysProxyHelpers(t *testing.T) {
	routeOut := `
   route to: default
destination: default
       mask: default
    gateway: 192.168.1.1
  interface: en0
      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>
`
	if got := parseDarwinDefaultInterface(routeOut); got != "en0" {
		t.Fatalf("parseDarwinDefaultInterface = %q, want en0", got)
	}

	orderOut := `An asterisk (*) denotes that a network service is disabled.
(1) USB 10/100/1000 LAN
(Hardware Port: USB 10/100/1000 LAN, Device: en5)

(2) Wi-Fi
(Hardware Port: Wi-Fi, Device: en0)

(*) Bluetooth PAN
(Hardware Port: Bluetooth PAN, Device: en4)
`
	m := parseDarwinServiceOrder(orderOut)
	if m["en0"] != "Wi-Fi" || m["en5"] != "USB 10/100/1000 LAN" || m["en4"] != "" {
		t.Fatalf("unexpected service order map: %+v", m)
	}

	en, srv, port := parseDarwinProxyState("Enabled: Yes\nServer: 127.0.0.1\nPort: 7890\nAuthenticated Proxy Enabled: 0\n")
	if !en || srv != "127.0.0.1" || port != "7890" {
		t.Fatalf("unexpected proxy state: en=%v srv=%q port=%q", en, srv, port)
	}

	if !darwinOutputHasError("** Error: Command requires admin privileges.") {
		t.Fatal("expected darwinOutputHasError to detect ** Error:")
	}

	bypass := normalizeDarwinBypass([]string{"localhost", "127.*", "<local>"})
	joined := strings.Join(bypass, ",")
	if strings.Contains(joined, "<local>") || !strings.Contains(joined, "*.local") || !strings.Contains(joined, "169.254/16") {
		t.Fatalf("unexpected darwin bypass list: %v", bypass)
	}

	script := buildDarwinEnableScript([]string{"Wi-Fi"}, "127.0.0.1", "7890", []string{"localhost", "*.local"})
	for _, want := range []string{"/usr/sbin/networksetup -setwebproxy 'Wi-Fi' '127.0.0.1' '7890'", "-setautoproxystate 'Wi-Fi' off", "-setsocksfirewallproxystate 'Wi-Fi' on"} {
		if !strings.Contains(script, want) {
			t.Fatalf("script missing %q:\n%s", want, script)
		}
	}
}
