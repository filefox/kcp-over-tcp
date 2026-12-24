package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"runtime"
	"runtime/debug"
	"strings"
)

var (
	version   = "v1.6.3"
	commit    = ""
	buildDate = ""
)

func resolvedVersion() string {
	v := strings.TrimSpace(version)
	if v == "" {
		return "dev"
	}
	return v
}

func resolvedCommit() string {
	c := strings.TrimSpace(commit)
	if c == "" {
		if info, ok := debug.ReadBuildInfo(); ok {
			for _, setting := range info.Settings {
				if setting.Key == "vcs.revision" && strings.TrimSpace(setting.Value) != "" {
					c = strings.TrimSpace(setting.Value)
					break
				}
			}
		}
	}
	if len(c) > 7 {
		c = c[:7]
	}
	return c
}

func formatVersion(short bool) string {
	ver := resolvedVersion()
	if short {
		return ver
	}
	meta := []string{runtime.GOOS + "/" + runtime.GOARCH}
	if c := resolvedCommit(); c != "" {
		meta = append(meta, "commit "+c)
	}
	if d := strings.TrimSpace(buildDate); d != "" {
		meta = append(meta, "built "+d)
	}
	return fmt.Sprintf("kcp-over-tcp %s (%s)", ver, strings.Join(meta, ", "))
}

func runVersion(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("version", flag.ContinueOnError)
	fs.SetOutput(stderr)
	short := fs.Bool("short", false, "print only the version number")
	shortAlias := fs.Bool("s", false, "shorthand for --short")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "unexpected argument(s): %s\n", strings.Join(fs.Args(), " "))
		return 2
	}
	fmt.Fprintln(stdout, formatVersion(*short || *shortAlias))
	return 0
}
