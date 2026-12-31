package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"flag"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const (
	defaultUpdateRepo   = "filefox/kot"
	defaultGitHubAPI    = "https://api.github.com"
	defaultGitHubWeb    = "https://github.com"
	maxUpdateAssetBytes = 128 << 20 // 128 MiB safety cap
)

type ghReleaseAsset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
	Size               int64  `json:"size"`
}

type ghRelease struct {
	TagName     string           `json:"tag_name"`
	Name        string           `json:"name"`
	Body        string           `json:"body"`
	Draft       bool             `json:"draft"`
	Prerelease  bool             `json:"prerelease"`
	HTMLURL     string           `json:"html_url"`
	PublishedAt string           `json:"published_at"`
	Assets      []ghReleaseAsset `json:"assets"`
}

type updateCheckResult struct {
	CurrentVersion  string `json:"current_version"`
	CurrentCommit   string `json:"current_commit,omitempty"`
	LatestVersion   string `json:"latest_version"`
	UpdateAvailable bool   `json:"update_available"`
	Prerelease      bool   `json:"prerelease"`
	ReleaseURL      string `json:"release_url,omitempty"`
	PublishedAt     string `json:"published_at,omitempty"`
	AssetName       string `json:"asset_name,omitempty"`
	AssetURL        string `json:"asset_url,omitempty"`
	AssetSize       int64  `json:"asset_size,omitempty"`
	ChecksumsURL    string `json:"checksums_url,omitempty"`
	Notes           string `json:"notes,omitempty"`
	Applied         bool   `json:"applied,omitempty"`
	ExecutablePath  string `json:"executable_path,omitempty"`
}

type parsedSemver struct {
	major int
	minor int
	patch int
	pre   []string
	valid bool
}

func parseSemverTag(raw string) parsedSemver {
	s := strings.TrimSpace(raw)
	if idx := strings.IndexByte(s, '+'); idx >= 0 {
		s = s[:idx]
	}
	// Find optional leading v/V or embedded vX.Y.Z
	if len(s) > 0 && (s[0] == 'v' || s[0] == 'V') {
		s = s[1:]
	}
	var preStr string
	if idx := strings.IndexByte(s, '-'); idx >= 0 {
		preStr = s[idx+1:]
		s = s[:idx]
	}
	parts := strings.Split(s, ".")
	if len(parts) < 2 || len(parts) > 3 {
		return parsedSemver{}
	}
	maj, err1 := strconv.Atoi(parts[0])
	min, err2 := strconv.Atoi(parts[1])
	pat := 0
	var err3 error
	if len(parts) == 3 {
		pat, err3 = strconv.Atoi(parts[2])
	}
	if err1 != nil || err2 != nil || err3 != nil || maj < 0 || min < 0 || pat < 0 {
		return parsedSemver{}
	}
	var pre []string
	if preStr != "" {
		pre = strings.Split(preStr, ".")
	}
	return parsedSemver{major: maj, minor: min, patch: pat, pre: pre, valid: true}
}

// compareSemver returns -1 if a < b, 0 if a == b, +1 if a > b.
func compareSemver(a, b string) int {
	pa := parseSemverTag(a)
	pb := parseSemverTag(b)
	if !pa.valid || !pb.valid {
		return strings.Compare(strings.TrimSpace(a), strings.TrimSpace(b))
	}
	if pa.major != pb.major {
		if pa.major < pb.major {
			return -1
		}
		return 1
	}
	if pa.minor != pb.minor {
		if pa.minor < pb.minor {
			return -1
		}
		return 1
	}
	if pa.patch != pb.patch {
		if pa.patch < pb.patch {
			return -1
		}
		return 1
	}
	// Release without prerelease > release with prerelease (SemVer 2.0.0 §11)
	if len(pa.pre) == 0 && len(pb.pre) == 0 {
		return 0
	}
	if len(pa.pre) == 0 {
		return 1
	}
	if len(pb.pre) == 0 {
		return -1
	}
	n := len(pa.pre)
	if len(pb.pre) < n {
		n = len(pb.pre)
	}
	for i := 0; i < n; i++ {
		if pa.pre[i] == pb.pre[i] {
			continue
		}
		na, errA := strconv.Atoi(pa.pre[i])
		nb, errB := strconv.Atoi(pb.pre[i])
		switch {
		case errA == nil && errB == nil:
			if na < nb {
				return -1
			}
			return 1
		case errA == nil:
			return -1
		case errB == nil:
			return 1
		default:
			if pa.pre[i] < pb.pre[i] {
				return -1
			}
			return 1
		}
	}
	if len(pa.pre) < len(pb.pre) {
		return -1
	}
	if len(pa.pre) > len(pb.pre) {
		return 1
	}
	return 0
}

func goArchAssetAlias(goarch string) string {
	switch goarch {
	case "arm":
		return "armv7"
	default:
		return goarch
	}
}

func selectKotReleaseAsset(assets []ghReleaseAsset, goos, goarch string, lite bool) (asset *ghReleaseAsset, checksums *ghReleaseAsset) {
	arch := goArchAssetAlias(goarch)
	for i := range assets {
		if strings.EqualFold(assets[i].Name, "SHA256SUMS.txt") || strings.EqualFold(assets[i].Name, "SHA256SUMS") {
			checksums = &assets[i]
			break
		}
	}

	var prefs []string
	switch goos {
	case "windows":
		prefs = []string{
			fmt.Sprintf("kot-windows-%s.zip", arch),
			fmt.Sprintf("kot-windows-%s-lite.zip", arch),
		}
	case "darwin":
		prefs = []string{
			fmt.Sprintf("kot-darwin-%s.tar.gz", arch),
			fmt.Sprintf("kot-darwin-%s-demo.tar.gz", arch),
		}
	default:
		if lite {
			prefs = []string{
				fmt.Sprintf("kot-%s-%s-lite.tar.gz", goos, arch),
				fmt.Sprintf("kot-%s-%s.tar.gz", goos, arch),
			}
		} else {
			prefs = []string{
				fmt.Sprintf("kot-%s-%s.tar.gz", goos, arch),
				fmt.Sprintf("kot-%s-%s-lite.tar.gz", goos, arch),
			}
		}
	}
	for _, want := range prefs {
		for i := range assets {
			if strings.EqualFold(assets[i].Name, want) {
				return &assets[i], checksums
			}
		}
	}
	// Flexible fallback matching OS + arch + expected archive extension
	ext := ".tar.gz"
	if goos == "windows" {
		ext = ".zip"
	}
	for i := range assets {
		low := strings.ToLower(assets[i].Name)
		if strings.HasPrefix(low, "kot-") && strings.Contains(low, goos) && strings.Contains(low, arch) && strings.HasSuffix(low, ext) {
			return &assets[i], checksums
		}
	}
	return nil, checksums
}

func parseSHA256Sums(content, filename string) (string, bool) {
	base := filepath.Base(filename)
	for _, raw := range strings.Split(content, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		sum := strings.ToLower(fields[0])
		name := strings.TrimPrefix(fields[1], "*")
		if len(sum) == 64 && (strings.EqualFold(name, filename) || strings.EqualFold(filepath.Base(name), base)) {
			return sum, true
		}
	}
	return "", false
}

func applyMirrorPrefix(rawURL, mirror string) string {
	m := strings.TrimSpace(mirror)
	if m == "" {
		return rawURL
	}
	if !strings.HasSuffix(m, "/") {
		m += "/"
	}
	return m + rawURL
}

func newUpdateHTTPClient(proxyRaw string, timeout time.Duration) (*http.Client, error) {
	tr := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
	}
	if strings.TrimSpace(proxyRaw) != "" {
		pu, err := url.Parse(strings.TrimSpace(proxyRaw))
		if err != nil || pu.Host == "" {
			return nil, fmt.Errorf("invalid --proxy URL %q", proxyRaw)
		}
		tr.Proxy = http.ProxyURL(pu)
	}
	return &http.Client{Transport: tr, Timeout: timeout}, nil
}

type atomFeed struct {
	Entries []atomEntry `xml:"entry"`
}

type atomEntry struct {
	ID      string     `xml:"id"`
	Title   string     `xml:"title"`
	Updated string     `xml:"updated"`
	Links   []atomLink `xml:"link"`
	Content string     `xml:"content"`
}

type atomLink struct {
	Rel  string `xml:"rel,attr"`
	Href string `xml:"href,attr"`
}

var (
	updateHTMLTagRe    = regexp.MustCompile(`<[^>]+>`)
	updateMultiBlankRe = regexp.MustCompile(`\n{3,}`)
)

func updateGitHubToken() string {
	for _, k := range []string{"GITHUB_TOKEN", "GH_TOKEN"} {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return v
		}
	}
	return ""
}

func stripUpdateHTML(raw string) string {
	s := strings.ReplaceAll(raw, "<br>", "\n")
	s = strings.ReplaceAll(s, "<br/>", "\n")
	s = strings.ReplaceAll(s, "</p>", "\n")
	s = strings.ReplaceAll(s, "</li>", "\n")
	s = updateHTMLTagRe.ReplaceAllString(s, "")
	s = html.UnescapeString(s)
	lines := strings.Split(s, "\n")
	for i := range lines {
		lines[i] = strings.TrimSpace(lines[i])
	}
	out := strings.TrimSpace(updateMultiBlankRe.ReplaceAllString(strings.Join(lines, "\n"), "\n\n"))
	if len(out) > 4096 {
		out = out[:4096]
	}
	return out
}

func extractUpdateAtomTag(e atomEntry) string {
	for _, l := range e.Links {
		if idx := strings.Index(l.Href, "/releases/tag/"); idx >= 0 {
			tag := l.Href[idx+len("/releases/tag/"):]
			if q := strings.IndexAny(tag, "?#"); q >= 0 {
				tag = tag[:q]
			}
			if dec, err := url.PathUnescape(tag); err == nil && strings.TrimSpace(dec) != "" {
				return strings.TrimSpace(dec)
			}
			if strings.TrimSpace(tag) != "" {
				return strings.TrimSpace(tag)
			}
		}
	}
	if idx := strings.LastIndex(e.ID, "/"); idx >= 0 && idx+1 < len(e.ID) {
		return strings.TrimSpace(e.ID[idx+1:])
	}
	return ""
}

func fetchWebResource(ctx context.Context, cli *http.Client, rawURL, accept, mirror string) ([]byte, string, error) {
	urls := []string{rawURL}
	if m := strings.TrimSpace(mirror); m != "" {
		urls = append(urls, applyMirrorPrefix(rawURL, m))
	}
	var lastErr error
	for _, target := range urls {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if err != nil {
			lastErr = err
			continue
		}
		if accept != "" {
			req.Header.Set("Accept", accept)
		}
		req.Header.Set("User-Agent", "kot/"+resolvedVersion())
		resp, err := cli.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		data, rerr := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		finalURL := ""
		if resp.Request != nil && resp.Request.URL != nil {
			finalURL = resp.Request.URL.String()
		}
		status := resp.StatusCode
		_ = resp.Body.Close()
		if rerr != nil {
			lastErr = rerr
			continue
		}
		if status < 200 || status >= 300 {
			lastErr = fmt.Errorf("HTTP %d", status)
			continue
		}
		return data, finalURL, nil
	}
	return nil, "", lastErr
}

func fetchLatestReleaseViaWeb(ctx context.Context, cli *http.Client, webBase, repo string, includePrerelease bool, mirror string) (*ghRelease, error) {
	webBase = strings.TrimRight(strings.TrimSpace(webBase), "/")
	if webBase == "" {
		return nil, errors.New("web fallback disabled")
	}
	var entries []atomEntry
	if atomBytes, _, err := fetchWebResource(ctx, cli, fmt.Sprintf("%s/%s/releases.atom", webBase, repo), "application/atom+xml, application/xml, text/xml", mirror); err == nil {
		var feed atomFeed
		if xml.Unmarshal(atomBytes, &feed) == nil {
			entries = feed.Entries
		}
	}

	var chosen *ghRelease
	if !includePrerelease {
		if body, finalURL, err := fetchWebResource(ctx, cli, fmt.Sprintf("%s/%s/releases/latest", webBase, repo), "application/json", mirror); err == nil {
			var meta struct {
				TagName string `json:"tag_name"`
			}
			tag := ""
			if json.Unmarshal(body, &meta) == nil && strings.TrimSpace(meta.TagName) != "" {
				tag = strings.TrimSpace(meta.TagName)
			} else if idx := strings.Index(finalURL, "/releases/tag/"); idx >= 0 {
				t := finalURL[idx+len("/releases/tag/"):]
				if q := strings.IndexAny(t, "?#"); q >= 0 {
					t = t[:q]
				}
				if dec, err := url.PathUnescape(t); err == nil {
					tag = strings.TrimSpace(dec)
				} else {
					tag = strings.TrimSpace(t)
				}
			}
			if tag != "" {
				chosen = &ghRelease{
					TagName: tag,
					Name:    tag,
					HTMLURL: fmt.Sprintf("%s/%s/releases/tag/%s", webBase, repo, url.PathEscape(tag)),
				}
				for _, e := range entries {
					if strings.EqualFold(extractUpdateAtomTag(e), tag) {
						chosen.PublishedAt = strings.TrimSpace(e.Updated)
						chosen.Body = stripUpdateHTML(e.Content)
						break
					}
				}
			}
		}
	}
	if chosen == nil {
		for _, e := range entries {
			tag := extractUpdateAtomTag(e)
			if tag == "" {
				continue
			}
			isPre := len(parseSemverTag(tag).pre) > 0 ||
				strings.Contains(strings.ToLower(e.Title), "pre-release") ||
				strings.Contains(strings.ToLower(e.Title), "prerelease")
			if isPre && !includePrerelease {
				continue
			}
			cand := &ghRelease{
				TagName:     tag,
				Name:        strings.TrimSpace(e.Title),
				Body:        stripUpdateHTML(e.Content),
				Prerelease:  isPre,
				HTMLURL:     fmt.Sprintf("%s/%s/releases/tag/%s", webBase, repo, url.PathEscape(tag)),
				PublishedAt: strings.TrimSpace(e.Updated),
			}
			if chosen == nil || compareSemver(cand.TagName, chosen.TagName) > 0 {
				chosen = cand
			}
		}
	}
	if chosen == nil {
		return nil, fmt.Errorf("no matching release found in %s (prerelease=%v)", repo, includePrerelease)
	}

	escRepo := regexp.QuoteMeta(repo)
	escTag := regexp.QuoteMeta(url.PathEscape(chosen.TagName))
	re := regexp.MustCompile(`(?i)href="(/[^"]*` + escRepo + `/releases/download/(?:` + escTag + `|` + regexp.QuoteMeta(chosen.TagName) + `)/([^"?#]+))"`)
	if expBytes, _, err := fetchWebResource(ctx, cli, fmt.Sprintf("%s/%s/releases/expanded_assets/%s", webBase, repo, url.PathEscape(chosen.TagName)), "text/html", mirror); err == nil {
		seen := make(map[string]struct{})
		for _, m := range re.FindAllStringSubmatch(string(expBytes), -1) {
			if len(m) < 3 {
				continue
			}
			name, err := url.PathUnescape(m[2])
			if err != nil || strings.TrimSpace(name) == "" {
				name = m[2]
			}
			if _, ok := seen[name]; ok {
				continue
			}
			seen[name] = struct{}{}
			chosen.Assets = append(chosen.Assets, ghReleaseAsset{
				Name:               name,
				BrowserDownloadURL: fmt.Sprintf("%s/%s/releases/download/%s/%s", webBase, repo, url.PathEscape(chosen.TagName), url.PathEscape(name)),
			})
		}
	}
	if len(chosen.Assets) == 0 {
		sumsURL := fmt.Sprintf("%s/%s/releases/download/%s/SHA256SUMS.txt", webBase, repo, url.PathEscape(chosen.TagName))
		if sumsBytes, _, err := fetchWebResource(ctx, cli, sumsURL, "text/plain", mirror); err == nil {
			seen := make(map[string]struct{})
			for _, raw := range strings.Split(string(sumsBytes), "\n") {
				fields := strings.Fields(strings.TrimSpace(raw))
				if len(fields) < 2 || len(fields[0]) != 64 {
					continue
				}
				name := filepath.Base(strings.TrimPrefix(fields[1], "*"))
				if name == "" || name == "." || name == "/" {
					continue
				}
				if _, ok := seen[name]; ok {
					continue
				}
				seen[name] = struct{}{}
				chosen.Assets = append(chosen.Assets, ghReleaseAsset{
					Name:               name,
					BrowserDownloadURL: fmt.Sprintf("%s/%s/releases/download/%s/%s", webBase, repo, url.PathEscape(chosen.TagName), url.PathEscape(name)),
				})
			}
			if len(chosen.Assets) > 0 {
				if _, ok := seen["SHA256SUMS.txt"]; !ok {
					chosen.Assets = append(chosen.Assets, ghReleaseAsset{
						Name:               "SHA256SUMS.txt",
						BrowserDownloadURL: sumsURL,
					})
				}
			}
		}
	}
	return chosen, nil
}

func fetchLatestRelease(ctx context.Context, cli *http.Client, apiBase, repo string, includePrerelease bool) (*ghRelease, error) {
	return fetchLatestReleaseWithFallback(ctx, cli, apiBase, "", repo, includePrerelease, "")
}

func fetchLatestReleaseWithFallback(ctx context.Context, cli *http.Client, apiBase, webBase, repo string, includePrerelease bool, mirror string) (*ghRelease, error) {
	apiBase = strings.TrimRight(strings.TrimSpace(apiBase), "/")
	if apiBase == "" {
		apiBase = defaultGitHubAPI
	}
	if strings.TrimSpace(webBase) == "" && apiBase == defaultGitHubAPI {
		webBase = defaultGitHubWeb
	}
	endpoint := fmt.Sprintf("%s/repos/%s/releases?per_page=15", apiBase, repo)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "kot/"+resolvedVersion())
	if tok := updateGitHubToken(); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}

	resp, err := cli.Do(req)
	if err != nil {
		if webBase != "" {
			if rel, webErr := fetchLatestReleaseViaWeb(ctx, cli, webBase, repo, includePrerelease, mirror); webErr == nil {
				return rel, nil
			}
		}
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		apiErr := fmt.Errorf("GitHub API returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
		if webBase != "" {
			if rel, webErr := fetchLatestReleaseViaWeb(ctx, cli, webBase, repo, includePrerelease, mirror); webErr == nil {
				return rel, nil
			}
		}
		return nil, apiErr
	}
	var releases []ghRelease
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&releases); err != nil {
		return nil, fmt.Errorf("decode releases JSON: %w", err)
	}

	var best *ghRelease
	for i := range releases {
		r := &releases[i]
		if r.Draft || strings.TrimSpace(r.TagName) == "" {
			continue
		}
		if r.Prerelease && !includePrerelease {
			continue
		}
		if best == nil || compareSemver(r.TagName, best.TagName) > 0 {
			best = r
		}
	}
	if best == nil {
		return nil, fmt.Errorf("no matching release found in %s (prerelease=%v)", repo, includePrerelease)
	}
	return best, nil
}

func downloadWithSHA256(ctx context.Context, cli *http.Client, targetURL, dstPath string) (string, int64, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return "", 0, err
	}
	req.Header.Set("User-Agent", "kot/"+resolvedVersion())
	resp, err := cli.Do(req)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", 0, fmt.Errorf("download failed: HTTP %d", resp.StatusCode)
	}
	f, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return "", 0, err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, maxUpdateAssetBytes+1))
	closeErr := f.Close()
	if err != nil {
		_ = os.Remove(dstPath)
		return "", 0, err
	}
	if closeErr != nil {
		_ = os.Remove(dstPath)
		return "", 0, closeErr
	}
	if n > maxUpdateAssetBytes {
		_ = os.Remove(dstPath)
		return "", 0, fmt.Errorf("asset exceeds %d MiB limit", maxUpdateAssetBytes>>20)
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

func extractKotBinaryFromArchive(archivePath, goos, dstPath string) error {
	wantNames := []string{"kot"}
	if goos == "windows" {
		wantNames = []string{"kot.exe"}
	}
	matchName := func(p string) bool {
		base := filepath.Base(p)
		for _, w := range wantNames {
			if strings.EqualFold(base, w) {
				return true
			}
		}
		return false
	}

	low := strings.ToLower(archivePath)
	if strings.HasSuffix(low, ".zip") {
		zr, err := zip.OpenReader(archivePath)
		if err != nil {
			return fmt.Errorf("open zip: %w", err)
		}
		defer zr.Close()
		for _, f := range zr.File {
			if f.FileInfo().IsDir() || !matchName(f.Name) {
				continue
			}
			rc, err := f.Open()
			if err != nil {
				return err
			}
			err = writeExtractedBinary(rc, dstPath)
			_ = rc.Close()
			return err
		}
		return errors.New("kot binary not found inside zip archive")
	}

	af, err := os.Open(archivePath)
	if err != nil {
		return err
	}
	defer af.Close()
	gz, err := gzip.NewReader(af)
	if err != nil {
		return fmt.Errorf("open gzip: %w", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("read tar: %w", err)
		}
		if hdr.Typeflag != tar.TypeReg || !matchName(hdr.Name) {
			continue
		}
		return writeExtractedBinary(tr, dstPath)
	}
	return errors.New("kot binary not found inside tar.gz archive")
}

func writeExtractedBinary(r io.Reader, dstPath string) error {
	var head [4]byte
	n, err := io.ReadFull(r, head[:])
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) {
		return fmt.Errorf("read extracted binary header: %w", err)
	}
	if n < 2 {
		return errors.New("extracted binary is empty or truncated")
	}
	// Sanity-check executable magic: ELF (\x7fELF), PE (MZ), or Mach-O (FE/CF/CA)
	isELF := n == 4 && bytes.Equal(head[:], []byte{0x7f, 'E', 'L', 'F'})
	isPE := head[0] == 'M' && head[1] == 'Z'
	isMachO := n == 4 && ((head[0] == 0xcf && head[1] == 0xfa) || (head[0] == 0xfe && head[1] == 0xed) || (head[0] == 0xca && head[1] == 0xfe))
	if !isELF && !isPE && !isMachO {
		return fmt.Errorf("extracted file does not appear to be a valid executable (header=%x)", head[:n])
	}

	out, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	if _, err := out.Write(head[:n]); err != nil {
		_ = out.Close()
		_ = os.Remove(dstPath)
		return err
	}
	if _, err := io.Copy(out, io.LimitReader(r, maxUpdateAssetBytes)); err != nil {
		_ = out.Close()
		_ = os.Remove(dstPath)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(dstPath)
		return err
	}
	return os.Chmod(dstPath, 0o755)
}

func replaceExecutable(targetPath, newBinPath string) error {
	dir := filepath.Dir(targetPath)
	staged := filepath.Join(dir, fmt.Sprintf(".kot-update-%d.tmp", time.Now().UnixNano()))
	in, err := os.Open(newBinPath)
	if err != nil {
		return err
	}
	out, err := os.OpenFile(staged, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		_ = in.Close()
		return fmt.Errorf("create staged binary in %s (check write permissions): %w", dir, err)
	}
	_, copyErr := io.Copy(out, in)
	_ = in.Close()
	closeErr := out.Close()
	if copyErr != nil {
		_ = os.Remove(staged)
		return copyErr
	}
	if closeErr != nil {
		_ = os.Remove(staged)
		return closeErr
	}
	_ = os.Chmod(staged, 0o755)

	if runtime.GOOS == "windows" {
		oldPath := targetPath + ".old"
		_ = os.Remove(oldPath)
		if err := os.Rename(targetPath, oldPath); err != nil {
			_ = os.Remove(staged)
			return fmt.Errorf("rename running executable: %w", err)
		}
		if err := os.Rename(staged, targetPath); err != nil {
			_ = os.Rename(oldPath, targetPath)
			_ = os.Remove(staged)
			return fmt.Errorf("install new executable: %w", err)
		}
		return nil
	}

	bakPath := targetPath + ".bak"
	if orig, rerr := os.ReadFile(targetPath); rerr == nil {
		_ = os.WriteFile(bakPath, orig, 0o755)
	}
	if err := os.Rename(staged, targetPath); err != nil {
		_ = os.Remove(staged)
		return fmt.Errorf("replace executable %s: %w", targetPath, err)
	}
	return nil
}

func runUpdate(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("update", flag.ContinueOnError)
	fs.SetOutput(stderr)
	checkOnly := fs.Bool("check", false, "only check for updates without downloading or installing")
	checkAlias := fs.Bool("c", false, "shorthand for --check")
	jsonOut := fs.Bool("json", false, "print update check/apply result as JSON")
	prerelease := fs.Bool("prerelease", strings.Contains(resolvedVersion(), "-"), "include prerelease/demo builds (auto-enabled on prerelease builds)")
	force := fs.Bool("force", false, "reinstall even if current version is already up to date")
	lite := fs.Bool("lite", isLiteBuild, "download -lite build variant (auto-detected)")
	proxyURL := fs.String("proxy", "", "optional HTTP/SOCKS5 proxy URL for GitHub requests")
	mirrorURL := fs.String("mirror", "", "optional GitHub download mirror prefix (e.g. https://gh-proxy.com/)")
	repo := fs.String("repo", defaultUpdateRepo, "GitHub repository in owner/name format")
	apiBase := fs.String("api-base", defaultGitHubAPI, "GitHub API base URL")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	apiCli, err := newUpdateHTTPClient(*proxyURL, 20*time.Second)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	rel, err := fetchLatestReleaseWithFallback(ctx, apiCli, *apiBase, "", strings.TrimSpace(*repo), *prerelease, *mirrorURL)
	if err != nil {
		fmt.Fprintf(stderr, "error: check updates failed: %v\n", err)
		return 1
	}

	curVer := resolvedVersion()
	asset, checksums := selectKotReleaseAsset(rel.Assets, runtime.GOOS, runtime.GOARCH, *lite)
	hasUpdate := compareSemver(curVer, rel.TagName) < 0

	res := updateCheckResult{
		CurrentVersion:  curVer,
		CurrentCommit:   resolvedCommit(),
		LatestVersion:   rel.TagName,
		UpdateAvailable: hasUpdate,
		Prerelease:      rel.Prerelease,
		ReleaseURL:      rel.HTMLURL,
		PublishedAt:     rel.PublishedAt,
		Notes:           strings.TrimSpace(rel.Body),
	}
	if asset != nil {
		res.AssetName = asset.Name
		res.AssetURL = asset.BrowserDownloadURL
		res.AssetSize = asset.Size
	}
	if checksums != nil {
		res.ChecksumsURL = checksums.BrowserDownloadURL
	}

	if *checkOnly || *checkAlias {
		if *jsonOut {
			_ = json.NewEncoder(stdout).Encode(res)
			return 0
		}
		fmt.Fprintf(stdout, "Current version : %s", curVer)
		if res.CurrentCommit != "" {
			fmt.Fprintf(stdout, " (commit %s)", res.CurrentCommit)
		}
		fmt.Fprintln(stdout)
		fmt.Fprintf(stdout, "Latest version  : %s", rel.TagName)
		if rel.Prerelease {
			fmt.Fprint(stdout, " [prerelease]")
		}
		fmt.Fprintln(stdout)
		if asset != nil {
			if asset.Size > 0 {
				fmt.Fprintf(stdout, "Platform asset  : %s (%.2f MiB)\n", asset.Name, float64(asset.Size)/(1024*1024))
			} else {
				fmt.Fprintf(stdout, "Platform asset  : %s\n", asset.Name)
			}
		}
		if hasUpdate {
			fmt.Fprintf(stdout, "Status          : update available! Run `kot update` to install.\n")
			if rel.HTMLURL != "" {
				fmt.Fprintf(stdout, "Release URL     : %s\n", rel.HTMLURL)
			}
		} else {
			fmt.Fprintln(stdout, "Status          : already up to date.")
		}
		return 0
	}

	if !hasUpdate && !*force {
		if *jsonOut {
			_ = json.NewEncoder(stdout).Encode(res)
			return 0
		}
		fmt.Fprintf(stdout, "kot %s is already up to date (latest: %s). Use --force to reinstall.\n", curVer, rel.TagName)
		return 0
	}
	if asset == nil {
		fmt.Fprintf(stderr, "error: no release asset found for %s/%s (lite=%v) in %s\n", runtime.GOOS, runtime.GOARCH, *lite, rel.TagName)
		return 1
	}

	exePath, err := os.Executable()
	if err != nil {
		fmt.Fprintf(stderr, "error: locate current executable: %v\n", err)
		return 1
	}
	if resolved, rerr := filepath.EvalSymlinks(exePath); rerr == nil {
		exePath = resolved
	}
	res.ExecutablePath = exePath

	dlCli, err := newUpdateHTTPClient(*proxyURL, 4*time.Minute)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}

	tmpDir, err := os.MkdirTemp("", "kot-update-*")
	if err != nil {
		fmt.Fprintf(stderr, "error: create temp dir: %v\n", err)
		return 1
	}
	defer os.RemoveAll(tmpDir)

	var expectedSum string
	if checksums != nil {
		sumPath := filepath.Join(tmpDir, "SHA256SUMS.txt")
		sumURL := applyMirrorPrefix(checksums.BrowserDownloadURL, *mirrorURL)
		if _, _, serr := downloadWithSHA256(ctx, dlCli, sumURL, sumPath); serr == nil {
			if rawSums, rerr := os.ReadFile(sumPath); rerr == nil {
				if sum, ok := parseSHA256Sums(string(rawSums), asset.Name); ok {
					expectedSum = sum
				}
			}
		}
	}

	dlURL := applyMirrorPrefix(asset.BrowserDownloadURL, *mirrorURL)
	if !*jsonOut {
		fmt.Fprintf(stdout, "Downloading %s (%s)...\n", asset.Name, rel.TagName)
	}
	archivePath := filepath.Join(tmpDir, asset.Name)
	gotSum, _, err := downloadWithSHA256(ctx, dlCli, dlURL, archivePath)
	if err != nil {
		fmt.Fprintf(stderr, "error: download %s: %v\n", asset.Name, err)
		return 1
	}
	if expectedSum != "" && !strings.EqualFold(gotSum, expectedSum) {
		fmt.Fprintf(stderr, "error: SHA256 mismatch for %s (got %s, want %s)\n", asset.Name, gotSum, expectedSum)
		return 1
	}

	extractedBin := filepath.Join(tmpDir, "kot-new")
	if err := extractKotBinaryFromArchive(archivePath, runtime.GOOS, extractedBin); err != nil {
		fmt.Fprintf(stderr, "error: extract archive: %v\n", err)
		return 1
	}
	if err := replaceExecutable(exePath, extractedBin); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	res.Applied = true

	if *jsonOut {
		_ = json.NewEncoder(stdout).Encode(res)
		return 0
	}
	fmt.Fprintf(stdout, "Successfully updated kot (%s -> %s) at %s\n", curVer, rel.TagName, exePath)
	if runtime.GOOS == "linux" {
		fmt.Fprintln(stdout, "If running as a systemd service, restart it with: systemctl restart kot-client (or kot-server)")
	}
	return 0
}
