package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestCompareSemver(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"v2.1.5", "v3.0.0-demo", -1},
		{"v3.0.0-demo", "v3.0.0", -1},
		{"v3.0.0-demo", "v3.0.0-demo.2", -1},
		{"v3.0.0-demo.2", "v3.0.0-demo.10", -1},
		{"v3.0.0", "v3.0.0", 0},
		{"v3.0.1", "v3.0.0", 1},
		{"0.3.0-demo", "v0.3.1", -1},
		{"v0.4.0", "v0.3.9", 1},
	}
	for _, tc := range cases {
		got := compareSemver(tc.a, tc.b)
		if got != tc.want {
			t.Errorf("compareSemver(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestSelectKotReleaseAsset(t *testing.T) {
	assets := []ghReleaseAsset{
		{Name: "kot-linux-amd64.tar.gz", BrowserDownloadURL: "https://example.com/linux-amd64"},
		{Name: "kot-linux-amd64-lite.tar.gz", BrowserDownloadURL: "https://example.com/linux-amd64-lite"},
		{Name: "kot-linux-armv7-lite.tar.gz", BrowserDownloadURL: "https://example.com/linux-armv7-lite"},
		{Name: "kot-windows-amd64.zip", BrowserDownloadURL: "https://example.com/win"},
		{Name: "kot-darwin-arm64-demo.tar.gz", BrowserDownloadURL: "https://example.com/mac-arm64"},
		{Name: "SHA256SUMS.txt", BrowserDownloadURL: "https://example.com/sums"},
	}

	a, sums := selectKotReleaseAsset(assets, "linux", "amd64", false)
	if a == nil || a.Name != "kot-linux-amd64.tar.gz" || sums == nil {
		t.Fatalf("linux/amd64 full: got %+v sums=%+v", a, sums)
	}
	a, _ = selectKotReleaseAsset(assets, "linux", "amd64", true)
	if a == nil || a.Name != "kot-linux-amd64-lite.tar.gz" {
		t.Fatalf("linux/amd64 lite: got %+v", a)
	}
	a, _ = selectKotReleaseAsset(assets, "linux", "arm", false)
	if a == nil || a.Name != "kot-linux-armv7-lite.tar.gz" {
		t.Fatalf("linux/arm fallback lite: got %+v", a)
	}
	a, _ = selectKotReleaseAsset(assets, "windows", "amd64", false)
	if a == nil || a.Name != "kot-windows-amd64.zip" {
		t.Fatalf("windows/amd64: got %+v", a)
	}
	a, _ = selectKotReleaseAsset(assets, "darwin", "arm64", false)
	if a == nil || a.Name != "kot-darwin-arm64-demo.tar.gz" {
		t.Fatalf("darwin/arm64: got %+v", a)
	}
}

func TestParseSHA256SumsAndExtract(t *testing.T) {
	sumContent := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  kot-linux-amd64.tar.gz\n" +
		"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb *kot-windows-amd64.zip\n"
	s1, ok1 := parseSHA256Sums(sumContent, "kot-linux-amd64.tar.gz")
	if !ok1 || s1 != "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" {
		t.Fatalf("parse tar sum failed: ok=%v sum=%q", ok1, s1)
	}
	s2, ok2 := parseSHA256Sums(sumContent, "kot-windows-amd64.zip")
	if !ok2 || s2 != "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" {
		t.Fatalf("parse zip sum failed: ok=%v sum=%q", ok2, s2)
	}

	// Build a minimal tar.gz with fake ELF binary and extract it
	tmp := t.TempDir()
	fakeELF := append([]byte{0x7f, 'E', 'L', 'F'}, []byte("fake-kot-binary-payload")...)
	tgzPath := filepath.Join(tmp, "kot-linux-amd64.tar.gz")
	{
		f, err := os.Create(tgzPath)
		if err != nil {
			t.Fatal(err)
		}
		gz := gzip.NewWriter(f)
		tw := tar.NewWriter(gz)
		_ = tw.WriteHeader(&tar.Header{Name: "kot", Mode: 0o755, Size: int64(len(fakeELF))})
		_, _ = tw.Write(fakeELF)
		_ = tw.Close()
		_ = gz.Close()
		_ = f.Close()
	}
	dstELF := filepath.Join(tmp, "out-kot")
	if err := extractKotBinaryFromArchive(tgzPath, "linux", dstELF); err != nil {
		t.Fatalf("extractKotBinaryFromArchive tar.gz: %v", err)
	}
	gotELF, _ := os.ReadFile(dstELF)
	if !bytes.Equal(gotELF, fakeELF) {
		t.Fatalf("extracted ELF mismatch")
	}

	// Build a minimal zip with fake PE binary and extract it
	fakePE := append([]byte{'M', 'Z', 0x90, 0x00}, []byte("fake-kot-exe")...)
	zipPath := filepath.Join(tmp, "kot-windows-amd64.zip")
	{
		f, err := os.Create(zipPath)
		if err != nil {
			t.Fatal(err)
		}
		zw := zip.NewWriter(f)
		w, _ := zw.Create("kot.exe")
		_, _ = w.Write(fakePE)
		_ = zw.Close()
		_ = f.Close()
	}
	dstPE := filepath.Join(tmp, "out-kot.exe")
	if err := extractKotBinaryFromArchive(zipPath, "windows", dstPE); err != nil {
		t.Fatalf("extractKotBinaryFromArchive zip: %v", err)
	}
	gotPE, _ := os.ReadFile(dstPE)
	if !bytes.Equal(gotPE, fakePE) {
		t.Fatalf("extracted PE mismatch")
	}
}

func TestRunUpdateCheckJSON(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/repos/filefox/kot/releases" {
			rels := []ghRelease{
				{
					TagName:     "v3.1.0-demo",
					Prerelease:  true,
					HTMLURL:     "https://github.com/filefox/kot/releases/tag/v3.1.0-demo",
					PublishedAt: "2026-12-31T00:00:00Z",
					Body:        "Test release notes",
					Assets: []ghReleaseAsset{
						{Name: "kot-linux-amd64.tar.gz", BrowserDownloadURL: "https://example.com/a", Size: 12345},
						{Name: "kot-windows-amd64.zip", BrowserDownloadURL: "https://example.com/w", Size: 12345},
						{Name: "kot-darwin-arm64.tar.gz", BrowserDownloadURL: "https://example.com/m", Size: 12345},
						{Name: "SHA256SUMS.txt", BrowserDownloadURL: "https://example.com/s", Size: 128},
					},
				},
				{
					TagName:    "v2.1.5",
					Prerelease: false,
				},
			}
			_ = json.NewEncoder(w).Encode(rels)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	var stdout, stderr bytes.Buffer
	code := runUpdate([]string{"--check", "--json", "--prerelease", "--api-base", srv.URL}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("runUpdate --check failed (%d): %s", code, stderr.String())
	}
	var res updateCheckResult
	if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
		t.Fatalf("decode JSON: %v (%s)", err, stdout.String())
	}
	if res.LatestVersion != "v3.1.0-demo" || !res.UpdateAvailable || !res.Prerelease {
		t.Fatalf("unexpected check result: %+v", res)
	}

	// Verify downloadWithSHA256 computes matching digest.
	payload := []byte("hello-update-check")
	wantSum := sha256.Sum256(payload)
	dlSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(payload)
	}))
	defer dlSrv.Close()
	cli, _ := newUpdateHTTPClient("", 0)
	gotSum, n, err := downloadWithSHA256(t.Context(), cli, dlSrv.URL, filepath.Join(t.TempDir(), "f.bin"))
	if err != nil || n != int64(len(payload)) || gotSum != hex.EncodeToString(wantSum[:]) {
		t.Fatalf("downloadWithSHA256 failed: sum=%s n=%d err=%v (want %s)", gotSum, n, err, fmt.Sprintf("%x", wantSum))
	}
}

func TestFetchLatestReleaseFallbackOnRateLimit(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/repos/filefox/kot/releases", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"message":"API rate limit exceeded"}`))
	})
	mux.HandleFunc("/filefox/kot/releases.atom", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <entry>
    <id>tag:github.com,2008:Repository/1/v3.2.0-demo</id>
    <updated>2026-12-31T06:00:00Z</updated>
    <link rel="alternate" type="text/html" href="https://github.com/filefox/kot/releases/tag/v3.2.0-demo"/>
    <title>kot v3.2.0-demo</title>
    <content type="html">&lt;p&gt;Demo notes&lt;/p&gt;</content>
  </entry>
  <entry>
    <id>tag:github.com,2008:Repository/1/v2.1.5</id>
    <updated>2026-12-30T06:00:00Z</updated>
    <link rel="alternate" type="text/html" href="https://github.com/filefox/kot/releases/tag/v2.1.5"/>
    <title>v2.1.5</title>
  </entry>
</feed>`))
	})
	mux.HandleFunc("/filefox/kot/releases/latest", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"tag_name":"v2.1.5"}`))
	})
	mux.HandleFunc("/filefox/kot/releases/expanded_assets/v3.2.0-demo", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`<a href="/filefox/kot/releases/download/v3.2.0-demo/kot-linux-amd64.tar.gz">bin</a><a href="/filefox/kot/releases/download/v3.2.0-demo/SHA256SUMS.txt">sums</a>`))
	})
	mux.HandleFunc("/filefox/kot/releases/expanded_assets/v2.1.5", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`<a href="/filefox/kot/releases/download/v2.1.5/kot-linux-amd64.tar.gz">bin</a>`))
	})

	ts := httptest.NewServer(mux)
	defer ts.Close()

	cli, _ := newUpdateHTTPClient("", 0)
	relPre, err := fetchLatestReleaseWithFallback(t.Context(), cli, ts.URL, ts.URL, "filefox/kot", true, "")
	if err != nil {
		t.Fatalf("prerelease web fallback failed: %v", err)
	}
	if relPre.TagName != "v3.2.0-demo" || !relPre.Prerelease || len(relPre.Assets) != 2 {
		t.Fatalf("unexpected prerelease fallback: %+v", relPre)
	}

	relStable, err := fetchLatestReleaseWithFallback(t.Context(), cli, ts.URL, ts.URL, "filefox/kot", false, "")
	if err != nil {
		t.Fatalf("stable web fallback failed: %v", err)
	}
	if relStable.TagName != "v2.1.5" || relStable.Prerelease || len(relStable.Assets) != 1 {
		t.Fatalf("unexpected stable fallback: %+v", relStable)
	}
}
