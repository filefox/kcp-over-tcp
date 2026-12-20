package main

import (
	"bytes"
	"fmt"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

func TestVersionCLIAliases(t *testing.T) {
	origVer, origCommit, origDate := version, commit, buildDate
	t.Cleanup(func() {
		version, commit, buildDate = origVer, origCommit, origDate
	})
	version = "v1.5.2"
	commit = ""
	buildDate = ""

	semverRe := regexp.MustCompile(`[0-9]+\.[0-9]+\.[0-9]+`)
	wantPlatform := runtime.GOOS + "/" + runtime.GOARCH

	for _, arg := range []string{"version", "-v", "-V", "-version", "--version"} {
		t.Run(arg, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := runCLI([]string{arg}, &stdout, &stderr)
			if code != 0 {
				t.Fatalf("runCLI(%q) exit=%d stderr=%q", arg, code, stderr.String())
			}
			if stderr.Len() != 0 {
				t.Fatalf("runCLI(%q) unexpected stderr=%q", arg, stderr.String())
			}
			out := stdout.String()
			if !strings.HasPrefix(out, "kcp-over-tcp v1.5.2 (") {
				t.Fatalf("runCLI(%q) stdout=%q, want prefix %q", arg, out, "kcp-over-tcp v1.5.2 (")
			}
			if !strings.Contains(out, wantPlatform) {
				t.Fatalf("runCLI(%q) stdout=%q, want platform %q", arg, out, wantPlatform)
			}
			matches := semverRe.FindAllString(out, -1)
			if len(matches) != 1 || matches[0] != "1.5.2" {
				t.Fatalf("runCLI(%q) semver matches=%v in %q, want [1.5.2]", arg, matches, out)
			}
		})
	}
}

func TestVersionCLIShort(t *testing.T) {
	origVer, origCommit, origDate := version, commit, buildDate
	t.Cleanup(func() {
		version, commit, buildDate = origVer, origCommit, origDate
	})
	version = "v1.5.2"
	commit = "abcdef123456"
	buildDate = "2026-12-20T09:40:00Z"

	cases := [][]string{
		{"version", "--short"},
		{"version", "-short"},
		{"version", "-s"},
		{"--version", "--short"},
		{"-v", "-s"},
	}
	for _, args := range cases {
		name := strings.Join(args, " ")
		t.Run(name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := runCLI(args, &stdout, &stderr)
			if code != 0 {
				t.Fatalf("runCLI(%v) exit=%d stderr=%q", args, code, stderr.String())
			}
			if stderr.Len() != 0 {
				t.Fatalf("runCLI(%v) unexpected stderr=%q", args, stderr.String())
			}
			if stdout.String() != "v1.5.2\n" {
				t.Fatalf("runCLI(%v) stdout=%q, want %q", args, stdout.String(), "v1.5.2\n")
			}
		})
	}
}

func TestFormatVersionMetadataAndFallback(t *testing.T) {
	origVer, origCommit, origDate := version, commit, buildDate
	t.Cleanup(func() {
		version, commit, buildDate = origVer, origCommit, origDate
	})

	version = "v2.0.0"
	commit = "abcdef1234567890"
	buildDate = "2026-12-20T09:40:00Z"

	want := fmt.Sprintf("kcp-over-tcp v2.0.0 (%s/%s, commit abcdef1, built 2026-12-20T09:40:00Z)", runtime.GOOS, runtime.GOARCH)
	if got := formatVersion(false); got != want {
		t.Fatalf("formatVersion(false) = %q, want %q", got, want)
	}
	if got := formatVersion(true); got != "v2.0.0" {
		t.Fatalf("formatVersion(true) = %q, want %q", got, "v2.0.0")
	}

	version = ""
	if got := formatVersion(true); got != "dev" {
		t.Fatalf("empty version formatVersion(true) = %q, want %q", got, "dev")
	}
}

func TestVersionCLIHelpAndErrors(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := runCLI([]string{"version", "-h"}, &stdout, &stderr); code != 0 {
		t.Fatalf("version -h exit=%d stderr=%q", code, stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := runCLI([]string{"version", "--no-such-flag"}, &stdout, &stderr); code != 2 || stderr.Len() == 0 {
		t.Fatalf("version --no-such-flag exit=%d stderr=%q, want exit=2 with stderr", code, stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := runCLI([]string{"version", "extra-arg"}, &stdout, &stderr); code != 2 || stderr.Len() == 0 {
		t.Fatalf("version extra-arg exit=%d stderr=%q, want exit=2 with stderr", code, stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := runCLI([]string{"--help"}, &stdout, &stderr); code != 0 {
		t.Fatalf("--help exit=%d stderr=%q", code, stderr.String())
	}
	helpOut := stdout.String()
	if !strings.Contains(helpOut, "version") || !strings.Contains(helpOut, "--version") {
		t.Fatalf("--help output missing version documentation:\n%s", helpOut)
	}
}
