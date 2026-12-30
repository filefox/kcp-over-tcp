package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"gopkg.in/yaml.v3"

	"kot/internal/config"
	"kot/internal/firewall"
	"kot/internal/rawlink"
	"kot/internal/stats"
	"kot/pkg/uri"
)

func generateRandomPSK() (string, error) {
	var b [24]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}

func detectPublicIPv4(timeout time.Duration) string {
	cli := &http.Client{Timeout: timeout}
	for _, endpoint := range []string{
		"https://api.ipify.org",
		"https://checkip.amazonaws.com",
		"https://ifconfig.me/ip",
	} {
		req, err := http.NewRequest(http.MethodGet, endpoint, nil)
		if err != nil {
			continue
		}
		resp, err := cli.Do(req)
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 128))
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			continue
		}
		addr, err := netip.ParseAddr(strings.TrimSpace(string(body)))
		if err == nil && addr.Is4() && !addr.IsPrivate() && !addr.IsLoopback() && !addr.IsUnspecified() {
			return addr.String()
		}
	}
	return ""
}

func detectAdvertisedHost() string {
	if env, err := rawlink.DiscoverNetEnv(netip.IPv4Unspecified(), "", "", ""); err == nil && env.LocalIP.IsValid() && !env.LocalIP.IsUnspecified() && !env.LocalIP.IsLoopback() {
		if env.LocalIP.Is4() && !env.LocalIP.IsPrivate() {
			return env.LocalIP.String()
		}
		if pub := detectPublicIPv4(2500 * time.Millisecond); pub != "" {
			return pub
		}
		return env.LocalIP.String()
	}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		var privateCand string
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok || ipNet.IP == nil || ipNet.IP.IsLoopback() {
				continue
			}
			addr, ok := netip.AddrFromSlice(ipNet.IP)
			if !ok {
				continue
			}
			addr = addr.Unmap()
			if !addr.IsGlobalUnicast() || addr.IsMulticast() {
				continue
			}
			if addr.Is4() && !addr.IsPrivate() {
				return addr.String()
			}
			if privateCand == "" && addr.Is4() {
				privateCand = addr.String()
			}
		}
		if pub := detectPublicIPv4(2500 * time.Millisecond); pub != "" {
			return pub
		}
		if privateCand != "" {
			return privateCand
		}
	}
	return "<SERVER_IP>"
}

func isTerminalReader(r io.Reader) bool {
	f, ok := r.(*os.File)
	if !ok {
		return false
	}
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & os.ModeCharDevice) != 0
}

func promptString(br *bufio.Reader, out io.Writer, label, def string) string {
	if def != "" {
		fmt.Fprintf(out, "%s [%s]: ", label, def)
	} else {
		fmt.Fprintf(out, "%s: ", label)
	}
	line, err := br.ReadString('\n')
	if err != nil && line == "" {
		return def
	}
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return def
	}
	return trimmed
}

func renderMinimalServerYAML(listenAddr string, listenPorts []string, psk, sni, txMode string, sharePort bool, maxBW int) string {
	var b strings.Builder
	b.WriteString("# kot v3.0.0 minimal server config (optimal defaults active automatically:\n")
	b.WriteString("# auto transports [Fake-TCP + UDP/H3-Masquerade + XHTTP], TLS 1.3 X25519MLKEM768,\n")
	b.WriteString("# kcp.mode=brutal, auto_tune=true, auto_fec=true [10/3 base])\n")
	b.WriteString("mode: server\n")
	fmt.Fprintf(&b, "psk: %q\n", psk)
	fmt.Fprintf(&b, "listen_addr: %q\n", listenAddr)
	if len(listenPorts) > 0 {
		b.WriteString("listen_ports:\n")
		for _, p := range listenPorts {
			fmt.Fprintf(&b, "  - %q\n", p)
		}
	}
	if txMode != "" && txMode != "auto" {
		b.WriteString("transports:\n")
		fmt.Fprintf(&b, "  - %q\n", txMode)
	}
	if !sharePort {
		b.WriteString("share_port: false\n")
	}
	if sni != "" && sni != config.DefaultTLSSNI {
		b.WriteString("tls:\n")
		b.WriteString("  server_names:\n")
		fmt.Fprintf(&b, "    - %q\n", sni)
	}
	if maxBW > 0 {
		b.WriteString("kcp:\n")
		fmt.Fprintf(&b, "  max_bandwidth_mbps: %d\n", maxBW)
	}
	return b.String()
}

func renderQRForOutput(rawURI string, asciiQR bool) (string, error) {
	if asciiQR {
		return uri.RenderQRASCII(rawURI)
	}
	return uri.RenderQRHalfBlock(rawURI)
}

func runInit(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(stderr)
	outPath := fs.String("o", "server.yaml", "output path for generated server YAML config")
	outPathLong := fs.String("output", "", "output path for generated server YAML config (alias for -o)")
	force := fs.Bool("force", false, "overwrite existing output file")
	host := fs.String("host", "", "public IP or domain advertised in kot:// share URI")
	name := fs.String("name", "node-1", "node name fragment for kot:// share URI")
	listen := fs.String("listen", "[::]:443", "server listen address and primary port")
	listenPortsRaw := fs.String("listen-ports", "", "optional extra listen ports/ranges (comma-separated; default: 2087,2083,2096,8443 alongside :443)")
	psk := fs.String("psk", "", "pre-shared key (auto-generated random secret if omitted)")
	sni := fs.String("sni", config.DefaultTLSSNI, "TLS 1.3 SNI server name")
	sharePort := fs.Bool("share-port", true, "enable kernel-native :443 port sharing via NFQUEUE")
	txMode := fs.String("transport", "auto", "server transport mode (auto|faketcp|udp|xhttp)")
	maxBW := fs.Int("max-bw", 0, "optional max_bandwidth_mbps ceiling (0 = auto default)")
	noQR := fs.Bool("no-qr", false, "do not render terminal QR code")
	asciiQR := fs.Bool("ascii-qr", false, "render pure ASCII QR code instead of UTF-8 half-blocks")
	nonInteractive := fs.Bool("non-interactive", false, "do not prompt; use flags and auto-detected defaults")
	dryRun := fs.Bool("dry-run", false, "print config and share URI without writing file")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	targetPath := *outPath
	if *outPathLong != "" {
		targetPath = *outPathLong
	}

	advHost := strings.TrimSpace(*host)
	if advHost == "" {
		advHost = detectAdvertisedHost()
	}

	listenAddr := strings.TrimSpace(*listen)
	nodeName := strings.TrimSpace(*name)
	sniVal := strings.TrimSpace(*sni)
	pskVal := strings.TrimSpace(*psk)

	if !*nonInteractive && isTerminalReader(stdin) {
		br := bufio.NewReader(stdin)
		fmt.Fprintln(stdout, "kot v3.0.0 server initializer (press Enter to accept defaults)")
		advHost = promptString(br, stdout, "Public host/IP for kot:// URI", advHost)
		listenAddr = promptString(br, stdout, "Listen addr:port", listenAddr)
		sniVal = promptString(br, stdout, "TLS SNI", sniVal)
		nodeName = promptString(br, stdout, "Node name", nodeName)
	}

	if pskVal == "" {
		var err error
		pskVal, err = generateRandomPSK()
		if err != nil {
			fmt.Fprintf(stderr, "error: generate PSK: %v\n", err)
			return 1
		}
	}

	var listenPorts []string
	if strings.TrimSpace(*listenPortsRaw) != "" {
		for _, tok := range strings.Split(*listenPortsRaw, ",") {
			if tok = strings.TrimSpace(tok); tok != "" {
				listenPorts = append(listenPorts, tok)
			}
		}
	} else if _, pStr, err := net.SplitHostPort(listenAddr); err == nil && pStr == "443" {
		// Default to Cloudflare HTTPS-compatible ports with :8443 first so XHTTP
		// (TLS + auth) and CF Worker origin reuse work out of the box even when :443
		// is shared with an existing web service.
		listenPorts = []string{"8443", "2087", "2083", "2096"}
	}

	txVal := strings.ToLower(strings.TrimSpace(*txMode))
	yml := renderMinimalServerYAML(listenAddr, listenPorts, pskVal, sniVal, txVal, *sharePort, *maxBW)
	cfg, err := config.Parse([]byte(yml))
	if err != nil {
		fmt.Fprintf(stderr, "error: generated config parse failed: %v\n", err)
		return 1
	}
	if err := cfg.Validate("server"); err != nil {
		fmt.Fprintf(stderr, "error: generated config invalid: %v\n", err)
		return 1
	}

	if _, ports, err := cfg.ResolvedListenAddrPorts(); err == nil {
		if listeners := detectKernelTCPListeners(ports); len(listeners) > 0 {
			fmt.Fprintf(stdout, "Detected existing kernel TCP listener(s) on %v (share_port=%v)\n", listeners, cfg.SharePortEnabled())
		}
	}

	if !*dryRun {
		if !*force {
			if _, statErr := os.Stat(targetPath); statErr == nil {
				fmt.Fprintf(stderr, "error: %s already exists (pass --force to overwrite)\n", targetPath)
				return 1
			}
		}
		if dir := filepath.Dir(targetPath); dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				fmt.Fprintf(stderr, "error: mkdir %s: %v\n", dir, err)
				return 1
			}
		}
		if err := os.WriteFile(targetPath, []byte(yml), 0o600); err != nil {
			fmt.Fprintf(stderr, "error: write %s: %v\n", targetPath, err)
			return 1
		}
		fmt.Fprintf(stdout, "Wrote server config: %s (chmod 600)\n", targetPath)
	} else {
		fmt.Fprintln(stdout, "--- generated server.yaml ---")
		fmt.Fprint(stdout, yml)
		fmt.Fprintln(stdout, "---")
	}

	ep, err := uri.FromServerConfig(cfg, advHost, nodeName)
	if err != nil {
		fmt.Fprintf(stderr, "error: build kot:// URI: %v\n", err)
		return 1
	}
	shareURI := ep.String()
	fmt.Fprintf(stdout, "\nShare URI:\n%s\n", shareURI)
	if !*noQR {
		if qr, err := renderQRForOutput(shareURI, *asciiQR); err == nil {
			fmt.Fprintf(stdout, "\n%s\n", qr)
		} else {
			fmt.Fprintf(stderr, "warning: render QR failed: %v\n", err)
		}
	}
	if txVal == "udp" || txVal == "xhttp" {
		fmt.Fprintf(stdout, "Server start (zero-privilege):\n  kot server -c %s\n", targetPath)
		fmt.Fprintf(stdout, "Client one-line start (zero-privilege):\n  kot run --transport %s %q\n", txVal, shareURI)
	} else {
		fmt.Fprintf(stdout, "Server start:\n  kot server -c %s\n", targetPath)
		fmt.Fprintf(stdout, "Client one-line start:\n  kot run %q\n", shareURI)
	}
	return 0
}

func discoverDefaultConfigPath() string {
	candidates := []string{
		"/etc/kot/server.yaml",
		"/etc/kot/client.yaml",
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		candidates = append(candidates,
			filepath.Join(home, ".config", "kot", "server.yaml"),
			filepath.Join(home, ".config", "kot", "client.yaml"),
		)
	}
	candidates = append(candidates, "server.yaml", "client.yaml")
	for _, p := range candidates {
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			return p
		}
	}
	return ""
}

func runShare(args []string, stdout, stderr io.Writer, defaultNoQR bool) int {
	cmdName := "share"
	if defaultNoQR {
		cmdName = "url"
	}
	fs := flag.NewFlagSet(cmdName, flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("c", "", "path to YAML config file (auto-discovers /etc/kot/*.yaml if omitted)")
	host := fs.String("host", "", "public server host/IP override (server mode)")
	name := fs.String("name", "", "node name override (server mode)")
	noQR := fs.Bool("no-qr", defaultNoQR, "do not render terminal QR code")
	asciiQR := fs.Bool("ascii-qr", false, "render pure ASCII QR code")
	exportCF := fs.Bool("cf", false, "export kot-cf:// quick-override URL(s) from xhttp.cf_dynamic")

	boolFlags := map[string]bool{
		"-no-qr":     true,
		"--no-qr":    true,
		"-ascii-qr":  true,
		"--ascii-qr": true,
		"-cf":        true,
		"--cf":       true,
		"-h":         true,
		"--help":     true,
		"-help":      true,
	}
	flags, pos := reorderRunArgs(args, boolFlags)
	if err := fs.Parse(flags); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	path := strings.TrimSpace(*cfgPath)
	if path == "" && len(pos) > 0 {
		path = strings.TrimSpace(pos[0])
	}
	if path == "" {
		path = discoverDefaultConfigPath()
	}
	if path == "" {
		fmt.Fprintf(stderr, "error: no config found; pass -c <config.yaml> (usage: kot %s [-c config.yaml] [--host <ip>] [--cf])\n", cmdName)
		return 2
	}
	cfg, err := config.Load(path)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	mode := cfg.Mode
	if mode == "" {
		if cfg.ServerAddr != "" || len(cfg.Endpoints) > 0 {
			mode = "client"
		} else {
			mode = "server"
		}
	}
	if err := cfg.Validate(mode); err != nil {
		fmt.Fprintf(stderr, "error: invalid config: %v\n", err)
		return 1
	}

	if *exportCF {
		domains := cfg.XHTTP.CFDynamic.ResolvedDomains()
		if len(domains) == 0 {
			fmt.Fprintf(stderr, "error: no xhttp.cf_dynamic domains configured in %s\n", path)
			return 1
		}
		for _, d := range domains {
			ov := &uri.CFOverride{
				Domain:             d.Domain,
				AuthToken:          d.AuthToken,
				AuthHeader:         d.AuthHeader,
				HostFormat:         d.HostFormat,
				OriginPort:         d.OriginPort,
				Path:               cfg.XHTTP.Path,
				PreferredIPs:       d.PreferredIPs,
				AutoSelectIP:       d.AutoSelectIP,
				InsecureSkipVerify: cfg.XHTTP.InsecureSkipVerify,
			}
			if cfg.XHTTP.PlainHTTP {
				p := true
				ov.PlainHTTP = &p
			}
			fmt.Fprintln(stdout, ov.String())
		}
		return 0
	}

	var eps []*uri.Endpoint
	if mode == "server" {
		advHost := strings.TrimSpace(*host)
		if advHost == "" {
			advHost = detectAdvertisedHost()
		}
		ep, err := uri.FromServerConfig(cfg, advHost, *name)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		eps = []*uri.Endpoint{ep}
	} else {
		eps, err = uri.FromClientConfig(cfg)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
	}

	for _, ep := range eps {
		rawURI := ep.String()
		fmt.Fprintln(stdout, rawURI)
		if !*noQR {
			if qr, err := renderQRForOutput(rawURI, *asciiQR); err == nil {
				fmt.Fprint(stdout, qr)
			} else {
				fmt.Fprintf(stderr, "warning: render QR failed: %v\n", err)
			}
		}
	}
	return 0
}

// stringSliceFlag collects repeatable string flags (e.g. --cf).
type stringSliceFlag []string

func (s *stringSliceFlag) String() string { return strings.Join(*s, ",") }
func (s *stringSliceFlag) Set(v string) error {
	if trimmed := strings.TrimSpace(v); trimmed != "" {
		*s = append(*s, trimmed)
	}
	return nil
}

// reorderRunArgs separates flag arguments from positional URIs so both
// `cmd [flags] <uri>` and `cmd <uri> [flags]` work seamlessly with flag.FlagSet.
func reorderRunArgs(args []string, boolFlags map[string]bool) (flags []string, pos []string) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			flags = append(flags, a)
			if !strings.Contains(a, "=") && !boolFlags[a] && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
			continue
		}
		pos = append(pos, a)
	}
	return flags, pos
}

func runCFImport(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("cf-import", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("c", "", "path to client YAML config file")
	replace := fs.Bool("replace", false, "replace existing cf_dynamic domains instead of merging by domain")
	prefIPsRaw := fs.String("preferred-ips", "", "optional comma-separated Cloudflare edge IPs/domains override (e.g. saas.sin.fan)")
	epName := fs.String("endpoint", "", "optional endpoints[].name to override instead of top-level xhttp")
	dryRun := fs.Bool("dry-run", false, "print resulting xhttp YAML block without modifying config file")

	boolFlags := map[string]bool{
		"-replace":  true,
		"--replace": true,
		"-dry-run":  true,
		"--dry-run": true,
		"-h":        true,
		"--help":    true,
		"-help":     true,
	}
	flags, pos := reorderRunArgs(args, boolFlags)
	if err := fs.Parse(flags); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if strings.TrimSpace(*cfgPath) == "" || len(pos) == 0 {
		fmt.Fprintln(stderr, "error: usage: kot cf-import -c <client.yaml> [--replace] [--preferred-ips <list>] [--endpoint <name>] [--dry-run] <kot-cf://...> [kot-cf://...]")
		return 2
	}

	overrides := make([]*uri.CFOverride, 0, len(pos))
	for _, raw := range pos {
		ov, err := uri.ParseCF(raw)
		if err != nil {
			fmt.Fprintf(stderr, "error: invalid kot-cf:// URI: %v\n", err)
			return 2
		}
		overrides = append(overrides, ov)
	}

	origData, err := os.ReadFile(*cfgPath)
	if err != nil {
		fmt.Fprintf(stderr, "error: read %s: %v\n", *cfgPath, err)
		return 1
	}
	fi, statErr := os.Stat(*cfgPath)
	mode := os.FileMode(0o600)
	if statErr == nil {
		mode = fi.Mode().Perm()
	}

	var prefIPs []string
	if strings.TrimSpace(*prefIPsRaw) != "" {
		prefIPs = strings.Split(*prefIPsRaw, ",")
	}
	patched, err := uri.ApplyCFOverridesToYAML(origData, overrides, uri.CFImportOptions{
		Replace:      *replace,
		Endpoint:     strings.TrimSpace(*epName),
		PreferredIPs: prefIPs,
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: apply cf override: %v\n", err)
		return 1
	}

	if *dryRun {
		section, err := uri.ExtractXHTTPSection(patched, strings.TrimSpace(*epName))
		if err != nil {
			fmt.Fprintf(stderr, "error: format preview: %v\n", err)
			return 1
		}
		fmt.Fprint(stdout, section)
		return 0
	}

	bakPath := fmt.Sprintf("%s.bak.%d", *cfgPath, time.Now().Unix())
	if err := os.WriteFile(bakPath, origData, mode); err != nil {
		fmt.Fprintf(stderr, "error: write backup %s: %v\n", bakPath, err)
		return 1
	}
	tmpPath := fmt.Sprintf("%s.tmp.%d", *cfgPath, os.Getpid())
	if err := os.WriteFile(tmpPath, patched, mode); err != nil {
		fmt.Fprintf(stderr, "error: write temp %s: %v\n", tmpPath, err)
		return 1
	}
	if err := os.Rename(tmpPath, *cfgPath); err != nil {
		_ = os.Remove(tmpPath)
		fmt.Fprintf(stderr, "error: replace %s: %v\n", *cfgPath, err)
		return 1
	}

	domains := make([]string, 0, len(overrides))
	for _, ov := range overrides {
		domains = append(domains, ov.Domain)
	}
	targetDesc := "top-level xhttp"
	if n := strings.TrimSpace(*epName); n != "" {
		targetDesc = fmt.Sprintf("endpoint %q", n)
	}
	fmt.Fprintf(stdout, "Updated %s (%s): imported %d CF wildcard domain(s) [%s]\n", *cfgPath, targetDesc, len(overrides), strings.Join(domains, ", "))
	fmt.Fprintf(stdout, "Backup saved: %s\n", bakPath)
	fmt.Fprintln(stdout, "Reload running client: kill -HUP $(pidof kot)")
	return 0
}

func buildConfigFromRunArgs(args []string, stderr io.Writer) (cfg *config.Config, autoFW bool, fwBackend string, statsInterval time.Duration, pprofAddr string, savePath string, code int) {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	socksListen := fs.String("socks5", config.DefaultSOCKS5Listen, "local SOCKS5 inbound listen address (empty to disable)")
	httpListen := fs.String("http", "", "optional local HTTP/HTTPS proxy inbound listen address")
	vlessListen := fs.String("vless", "", "optional local VLESS inbound listen address")
	vlessUUID := fs.String("vless-uuid", "", "UUID for --vless inbound")
	mixedListen := fs.String("mixed", "", "optional single-port mixed SOCKS5/SOCKS4/HTTP/VLESS inbound (e.g. 127.0.0.1:7890)")
	tunEnabled := fs.Bool("tun", false, "enable built-in TUN virtual NIC with local TCP termination and split DNS")
	sysProxy := fs.Bool("system-proxy", false, "automatically configure and restore OS system proxy")
	routingMode := fs.String("routing-mode", "", "routing mode override (rule|global|direct)")
	iface := fs.String("interface", "", "explicit local L2 Ethernet interface override")
	localIP := fs.String("local-ip", "", "explicit local IP override")
	gwMAC := fs.String("gateway-mac", "", "explicit gateway MAC override")
	txMode := fs.String("transport", "", "client transport override (auto|faketcp|udp|xhttp)")
	var cfURIs stringSliceFlag
	fs.Var(&cfURIs, "cf", "Cloudflare wildcard quick-override URL (kot-cf://...); repeatable for multi-domain failover")
	maxBW := fs.Int("max-bw", 0, "optional max_bandwidth_mbps override")
	maxDown := fs.Int("max-down", 0, "optional max_down_bandwidth_mbps override")
	maxUp := fs.Int("max-up", 0, "optional max_up_bandwidth_mbps override")
	save := fs.String("save", "", "optional path to save resolved client YAML config (does not start tunnel if --dry-run)")
	afw := fs.Bool("auto-firewall", true, "install firewall rules on startup and clean up on exit")
	fwb := fs.String("firewall-backend", "auto", "firewall backend for --auto-firewall (auto|iptables|nftables|netsh|pf)")
	si := fs.Duration("stats-interval", 30*time.Second, "periodic stats logging interval (0 to disable)")
	pp := registerPprofFlag(fs)

	runBoolFlags := map[string]bool{
		"-auto-firewall":  true,
		"--auto-firewall": true,
		"-tun":            true,
		"--tun":           true,
		"-system-proxy":   true,
		"--system-proxy":  true,
		"-h":              true,
		"--help":          true,
		"-help":           true,
	}
	flags, pos := reorderRunArgs(args, runBoolFlags)
	if err := fs.Parse(flags); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil, false, "", 0, "", "", 0
		}
		return nil, false, "", 0, "", "", 2
	}
	if len(pos) != 1 {
		fmt.Fprintln(stderr, "error: usage: kot run [flags] <kot://...>")
		return nil, false, "", 0, "", "", 2
	}
	ep, err := uri.Parse(pos[0])
	if err != nil {
		fmt.Fprintf(stderr, "error: invalid kot:// URI: %v\n", err)
		return nil, false, "", 0, "", "", 2
	}
	cfg, err = ep.ToClientConfig()
	if err != nil {
		fmt.Fprintf(stderr, "error: invalid URI config: %v\n", err)
		return nil, false, "", 0, "", "", 1
	}
	if len(cfURIs) > 0 {
		overrides := make([]*uri.CFOverride, 0, len(cfURIs))
		for _, rawCF := range cfURIs {
			ov, cerr := uri.ParseCF(rawCF)
			if cerr != nil {
				fmt.Fprintf(stderr, "error: invalid --cf URI: %v\n", cerr)
				return nil, false, "", 0, "", "", 2
			}
			overrides = append(overrides, ov)
		}
		if cerr := uri.ApplyCFOverridesToConfig(cfg, overrides); cerr != nil {
			fmt.Fprintf(stderr, "error: apply --cf override: %v\n", cerr)
			return nil, false, "", 0, "", "", 1
		}
	}

	cfg.SOCKS5.Listen = strings.TrimSpace(*socksListen)
	cfg.HTTP.Listen = strings.TrimSpace(*httpListen)
	cfg.VLESS.Listen = strings.TrimSpace(*vlessListen)
	cfg.VLESS.UUID = strings.TrimSpace(*vlessUUID)
	if strings.TrimSpace(*mixedListen) != "" {
		cfg.Mixed.Listen = strings.TrimSpace(*mixedListen)
	}
	if *tunEnabled {
		cfg.TUN.Enabled = true
	}
	if *sysProxy {
		cfg.SysProxy.Enabled = true
		if cfg.Mixed.Listen == "" && cfg.HTTP.Listen == "" && cfg.SOCKS5.Listen == "" {
			cfg.Mixed.Listen = "127.0.0.1:7890"
		}
	}
	socksSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "socks5" {
			socksSet = true
		}
	})
	if !socksSet && (cfg.Mixed.Listen != "" || cfg.TUN.Enabled) {
		cfg.SOCKS5.Listen = ""
	}
	if strings.TrimSpace(*routingMode) != "" {
		cfg.Routing.Mode = strings.ToLower(strings.TrimSpace(*routingMode))
	}
	cfg.ApplyDefaults()
	if *iface != "" {
		cfg.Interface = strings.TrimSpace(*iface)
	}
	if *localIP != "" {
		cfg.LocalIP = strings.TrimSpace(*localIP)
	}
	if *gwMAC != "" {
		cfg.GatewayMAC = strings.TrimSpace(*gwMAC)
	}
	if strings.TrimSpace(*txMode) != "" {
		cfg.Transport = strings.ToLower(strings.TrimSpace(*txMode))
	}
	if *maxBW > 0 {
		cfg.KCP.MaxBandwidthMbps = *maxBW
	}
	if *maxDown > 0 {
		cfg.KCP.MaxDownBandwidthMbps = *maxDown
	}
	if *maxUp > 0 {
		cfg.KCP.MaxUpBandwidthMbps = *maxUp
	}
	if err := cfg.Validate("client"); err != nil {
		fmt.Fprintf(stderr, "error: invalid config: %v\n", err)
		return nil, false, "", 0, "", "", 1
	}
	effAutoFW := *afw
	switch cfg.ResolvedTransport() {
	case "udp", "xhttp":
		effAutoFW = false
	case "auto":
		if effAutoFW && rawlink.ProbeRawPrivilege() != nil {
			effAutoFW = false
		}
	}
	return cfg, effAutoFW, *fwb, *si, *pp, strings.TrimSpace(*save), -1
}

func runFromURI(args []string, stdout, stderr io.Writer) int {
	cfg, autoFW, fwBackend, statsInterval, pprofAddr, savePath, code := buildConfigFromRunArgs(args, stderr)
	if code != -1 {
		return code
	}
	if savePath != "" {
		data, err := yaml.Marshal(cfg)
		if err != nil {
			fmt.Fprintf(stderr, "error: marshal config: %v\n", err)
			return 1
		}
		if err := os.WriteFile(savePath, data, 0o600); err != nil {
			fmt.Fprintf(stderr, "error: write %s: %v\n", savePath, err)
			return 1
		}
		fmt.Fprintf(stdout, "Saved client config to %s\n", savePath)
	}

	logger := log.New(stderr, "", log.LstdFlags)
	logger.Printf("starting %s (client mode via kot:// URI, rawlink=%s)", formatVersion(false), rawlink.CaptureBackend())
	if rawlink.ProbeRawPrivilege() == nil && rawlink.NeedsHostFirewall() {
		for _, warn := range firewall.CheckPlatformPreflight() {
			logger.Println(warn)
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	stopPprof, ok := startPprofServer(pprofAddr, logger)
	if !ok {
		return 1
	}
	defer stopPprof()

	counters := &stats.Counters{}
	counters.StartReporter(ctx, statsInterval, logger.Printf)
	return runClient(ctx, cfg, savePath, autoFW, fwBackend, counters, logger)
}
