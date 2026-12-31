// Command kot runs the Fake-TCP KCP proxy client, server, and CLI utilities.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"kot/internal/config"
	"kot/internal/firewall"
	"kot/internal/rawlink"
	"kot/internal/stats"
)

func main() {
	applyDefaultMemoryLimit()
	os.Exit(runCLI(os.Args[1:], os.Stdout, os.Stderr))
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: kot <init|run|share|url|cf-import|client|server|probe|firewall-rules|clash-provider|update|version> [flags]")
	fmt.Fprintln(w, "Subcommands:")
	fmt.Fprintln(w, "  init            Generate minimal v3.0.0 server config, kot:// share URI, and QR code (supports --transport auto|faketcp|udp|xhttp)")
	fmt.Fprintln(w, "  run             Start client directly from a kot:// share URI (supports --cf, --mixed, --tun, --system-proxy, --routing-mode)")
	fmt.Fprintln(w, "  share           Print kot:// share URI(s) and terminal QR code(s) (auto-discovers config; --cf exports kot-cf://)")
	fmt.Fprintln(w, "  url             Fast export raw kot:// (or --cf kot-cf://) import URL(s) without QR code")
	fmt.Fprintln(w, "  cf-import       Import kot-cf:// quick-override URL(s) into client YAML (xhttp.cf_dynamic)")
	fmt.Fprintln(w, "  client          Run autonomous client (Mixed/TUN/TProxy/DNS/Routing or VLESS/SOCKS5/HTTP/Forward)")
	fmt.Fprintln(w, "  server          Run multi-transport proxy server (Fake-TCP + zero-privilege UDP-H3Masq + XHTTP)")
	fmt.Fprintln(w, "  probe           Run Clash-style real HTTP URLTest delay probes through configured endpoint tunnels")
	fmt.Fprintln(w, "  firewall-rules  Print exact OS firewall rules to suppress kernel RST packets")
	fmt.Fprintln(w, "  clash-provider  Print OpenClash/Mihomo proxy-providers YAML for configured endpoints")
	fmt.Fprintln(w, "  update          Check for new kot releases and self-update with SHA256 verification (use --check to inspect only)")
	fmt.Fprintln(w, "  version         Print version information (aliases: -v, -V, -version, --version; --short for tag only)")
}

func runCLI(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}
	sub := args[0]
	switch sub {
	case "init":
		return runInit(args[1:], os.Stdin, stdout, stderr)
	case "run":
		return runFromURI(args[1:], stdout, stderr)
	case "share":
		return runShare(args[1:], stdout, stderr, false)
	case "url":
		return runShare(args[1:], stdout, stderr, true)
	case "cf-import":
		return runCFImport(args[1:], stdout, stderr)
	case "client":
		return runProxy("client", args[1:], stdout, stderr)
	case "server":
		return runProxy("server", args[1:], stdout, stderr)
	case "probe":
		return runProbe(args[1:], stdout, stderr)
	case "firewall-rules":
		return runFirewallRules(args[1:], stdout, stderr)
	case "clash-provider":
		return runClashProvider(args[1:], stdout, stderr)
	case "update", "self-update", "upgrade":
		return runUpdate(args[1:], stdout, stderr)
	case "version", "-v", "-V", "-version", "--version":
		return runVersion(args[1:], stdout, stderr)
	case "-h", "--help", "help":
		printUsage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "unknown subcommand %q\n", sub)
		printUsage(stderr)
		return 2
	}
}

func runProxy(mode string, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet(mode, flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("c", "", "path to YAML config file")
	autoFW := fs.Bool("auto-firewall", true, "install firewall rules on startup and clean up on exit (use --auto-firewall=false to disable)")
	fwBackend := fs.String("firewall-backend", "auto", "firewall backend for --auto-firewall (auto|iptables|nftables|netsh|pf)")
	statsInterval := fs.Duration("stats-interval", 30*time.Second, "periodic stats logging interval (0 to disable)")
	pprofAddr := registerPprofFlag(fs)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *cfgPath == "" {
		fmt.Fprintln(stderr, "error: -c <config.yaml> is required")
		return 2
	}

	logger := log.New(stderr, "", log.LstdFlags)
	logger.Printf("starting %s (%s mode, rawlink=%s)", formatVersion(false), mode, rawlink.CaptureBackend())
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		logger.Printf("load config failed: %v", err)
		return 1
	}
	if err := cfg.Validate(mode); err != nil {
		logger.Printf("config validation failed: %v", err)
		return 1
	}

	if rawlink.ProbeRawPrivilege() == nil && rawlink.NeedsHostFirewall() {
		for _, warn := range firewall.CheckPlatformPreflight() {
			logger.Println(warn)
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	stopPprof, ok := startPprofServer(*pprofAddr, logger)
	if !ok {
		return 1
	}
	defer stopPprof()

	counters := &stats.Counters{}
	counters.StartReporter(ctx, *statsInterval, logger.Printf)

	if mode == "client" {
		return runClient(ctx, cfg, *cfgPath, *autoFW, *fwBackend, counters, logger)
	}
	return runServer(ctx, cfg, *cfgPath, *autoFW, *fwBackend, counters, logger)
}
