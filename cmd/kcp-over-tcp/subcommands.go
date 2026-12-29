package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"runtime"
	"time"

	"kcp-over-tcp/internal/clash"
	"kcp-over-tcp/internal/config"
	"kcp-over-tcp/internal/firewall"
)

func runClashProvider(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("clash-provider", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("c", "", "path to YAML config file")
	publicHost := fs.String("host", "", "public/LAN IP advertised in Clash proxy entries")
	format := fs.String("format", "provider", "output format: provider, profile, or merge")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *cfgPath == "" {
		fmt.Fprintln(stderr, "error: -c <config.yaml> is required")
		return 2
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if err := cfg.Validate("client"); err != nil {
		fmt.Fprintf(stderr, "error: invalid config: %v\n", err)
		return 1
	}
	var yml string
	switch *format {
	case "provider", "":
		yml, err = clash.RenderProviderYAML(cfg, *publicHost)
	case "profile":
		yml, err = clash.RenderFullProfileYAML(cfg, *publicHost)
	case "merge":
		yml, err = clash.RenderMergeYAML(cfg, "")
	default:
		fmt.Fprintf(stderr, "error: unsupported -format %q (expected provider|profile|merge)\n", *format)
		return 2
	}
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	fmt.Fprint(stdout, yml)
	return 0
}

func renderClientFirewallSubcmd(cfg *config.Config, osName, backend string) ([]string, error) {
	var targets []firewall.Target
	resolveCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, ep := range cfg.ResolvedEndpoints() {
		ip, p, err := config.ResolveServerAddr(resolveCtx, ep.ServerAddr, ep.LocalIP)
		if err != nil {
			return nil, err
		}
		ports, err := ep.ResolvedServerPorts(p)
		if err != nil {
			return nil, err
		}
		for _, sp := range ports {
			targets = append(targets, firewall.Target{IP: ip.String(), Port: sp})
		}
	}
	return firewall.RenderMultiClientRules(osName, dedupFirewallTargets(targets), backend)
}

func renderServerFirewallSubcmd(cfg *config.Config, osName, backend string, useSharePort bool, queueNum uint) ([]string, error) {
	listenIP, ports, err := cfg.ResolvedListenAddrPorts()
	if err != nil {
		return nil, err
	}
	if useSharePort {
		qn := cfg.ResolvedShareQueueNum()
		if queueNum > 0 && queueNum <= 65535 {
			qn = uint16(queueNum)
		}
		return firewall.RenderSharePortMultiRules(osName, listenIP.String(), ports, qn, backend)
	}
	return firewall.RenderServerMultiPortRules(osName, listenIP.String(), ports, backend)
}

func runFirewallRules(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("firewall-rules", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("c", "", "path to YAML config file")
	mode := fs.String("mode", "", "mode override: client or server")
	osName := fs.String("os", runtime.GOOS, "target OS: linux, windows, or darwin (macOS, demo)")
	backend := fs.String("backend", "", "firewall backend: auto, iptables, nftables, netsh, or pf (macOS)")
	sharePort := fs.Bool("share-port", true, "render kernel-native port-sharing rules (NFQUEUE bypass for existing service like Caddy; use --share-port=false for standalone RST suppression)")
	queueNum := fs.Uint("queue-num", 0, "NFQUEUE number override for --share-port (default 4430)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *cfgPath == "" {
		fmt.Fprintln(stderr, "error: -c <config.yaml> is required")
		return 2
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	resolvedMode := *mode
	if resolvedMode == "" {
		switch {
		case cfg.Mode != "":
			resolvedMode = cfg.Mode
		case cfg.ServerAddr != "" || len(cfg.Endpoints) > 0:
			resolvedMode = "client"
		default:
			resolvedMode = "server"
		}
	}
	if err := cfg.Validate(resolvedMode); err != nil {
		fmt.Fprintf(stderr, "error: invalid config: %v\n", err)
		return 1
	}

	var rules []string
	if resolvedMode == "client" {
		rules, err = renderClientFirewallSubcmd(cfg, *osName, *backend)
	} else {
		useSharePort := cfg.SharePortEnabled()
		fs.Visit(func(f *flag.Flag) {
			if f.Name == "share-port" {
				useSharePort = *sharePort
			}
		})
		rules, err = renderServerFirewallSubcmd(cfg, *osName, *backend, useSharePort, *queueNum)
	}
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	for _, r := range rules {
		fmt.Fprintln(stdout, r)
	}
	return 0
}
