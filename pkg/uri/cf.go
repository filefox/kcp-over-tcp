package uri

import (
	"bytes"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"kot/internal/config"
)

// CFScheme is the canonical URI scheme for Cloudflare wildcard dynamic routing
// quick-override links exported by scripts/cf-worker-deploy.{sh,py}.
const CFScheme = "kot-cf"

const defaultCFAuthHeader = "X-Client-Signature"

var cfHeaderNameRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// CFOverride represents a parsed kot-cf:// quick-override URI for Tier-3 XHTTP
// Cloudflare wildcard dynamic origin routing (xhttp.cf_dynamic).
type CFOverride struct {
	Name               string
	Domain             string
	AuthToken          string
	AuthHeader         string
	HostFormat         string
	OriginPort         uint16
	Path               string
	PreferredIPs       []string
	AutoSelectIP       *bool
	PlainHTTP          *bool
	InsecureSkipVerify *bool
}

// CFImportOptions controls how one or more CFOverride entries are applied to a
// client YAML config file.
type CFImportOptions struct {
	Replace      bool
	Endpoint     string
	PreferredIPs []string
}

func normalizeCSVList(items []string) []string {
	seen := make(map[string]struct{}, len(items))
	out := make([]string, 0, len(items))
	for _, raw := range items {
		for _, tok := range strings.Split(raw, ",") {
			tok = strings.TrimSpace(tok)
			if tok == "" {
				continue
			}
			if _, dup := seen[tok]; dup {
				continue
			}
			seen[tok] = struct{}{}
			out = append(out, tok)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// ParseCF parses a kot-cf:// quick-override URI into a validated CFOverride.
// Canonical format:
//
//	kot-cf://<auth_token>@<domain>?hdr=<header>&fmt=<masked|dashed>&path=<path>&ips=<ip1,ip2>#<name>
func ParseCF(raw string) (*CFOverride, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("kot-cf URI is empty")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("parse kot-cf URI: %w", err)
	}
	if !strings.EqualFold(u.Scheme, CFScheme) {
		return nil, fmt.Errorf("unsupported URI scheme %q: expected %s://", u.Scheme, CFScheme)
	}
	if u.User == nil {
		return nil, errors.New("kot-cf URI missing auth_token userinfo (kot-cf://<auth_token>@<domain>)")
	}
	token := u.User.Username()
	if pass, hasPass := u.User.Password(); hasPass {
		token = token + ":" + pass
	}
	token = strings.TrimSpace(token)
	if token == "" {
		return nil, errors.New("kot-cf URI auth_token must not be empty")
	}

	domain := config.NormalizeWildcardDomain(u.Hostname())
	if domain == "" {
		return nil, errors.New("kot-cf URI missing wildcard base domain")
	}

	q := u.Query()
	hdr := strings.TrimSpace(q.Get("hdr"))
	if hdr == "" {
		hdr = strings.TrimSpace(q.Get("header"))
	}
	if hdr != "" && !cfHeaderNameRe.MatchString(hdr) {
		return nil, fmt.Errorf("invalid kot-cf auth header %q: only [A-Za-z0-9_-] allowed", hdr)
	}

	fmtMode := strings.ToLower(strings.TrimSpace(q.Get("fmt")))
	if fmtMode == "" {
		fmtMode = strings.ToLower(strings.TrimSpace(q.Get("format")))
	}
	if fmtMode != "" && fmtMode != "masked" && fmtMode != "dashed" {
		return nil, fmt.Errorf("invalid kot-cf host format %q: expected masked or dashed", fmtMode)
	}

	path := strings.TrimSpace(q.Get("path"))
	if path != "" && !strings.HasPrefix(path, "/") {
		path = "/" + path
	}

	var prefs []string
	if rawIPs := strings.TrimSpace(q.Get("ips")); rawIPs != "" {
		prefs = normalizeCSVList([]string{rawIPs})
	}

	ov := &CFOverride{
		Name:         strings.TrimSpace(u.Fragment),
		Domain:       domain,
		AuthToken:    token,
		AuthHeader:   hdr,
		HostFormat:   fmtMode,
		Path:         path,
		PreferredIPs: prefs,
	}
	if portNum, hasPort, perr := parseOptionalInt(q, "port", 1, 65535); perr != nil {
		return nil, perr
	} else if hasPort {
		ov.OriginPort = uint16(portNum)
	}
	if ov.AutoSelectIP, err = parseOptionalBool(q, "auto_ip"); err != nil {
		return nil, err
	}
	if ov.PlainHTTP, err = parseOptionalBool(q, "plain"); err != nil {
		return nil, err
	}
	if ov.InsecureSkipVerify, err = parseOptionalBool(q, "insecure"); err != nil {
		return nil, err
	}
	return ov, nil
}

// String formats c as a compact canonical kot-cf:// URI, omitting defaults.
func (c *CFOverride) String() string {
	domain := config.NormalizeWildcardDomain(c.Domain)
	u := &url.URL{
		Scheme: CFScheme,
		User:   url.User(strings.TrimSpace(c.AuthToken)),
		Host:   domain,
	}
	q := url.Values{}
	if hdr := strings.TrimSpace(c.AuthHeader); hdr != "" && hdr != defaultCFAuthHeader {
		q.Set("hdr", hdr)
	}
	if fmtMode := strings.ToLower(strings.TrimSpace(c.HostFormat)); fmtMode != "" && fmtMode != "masked" {
		q.Set("fmt", fmtMode)
	}
	if c.OriginPort > 0 {
		q.Set("port", strconv.Itoa(int(c.OriginPort)))
	}
	if p := strings.TrimSpace(c.Path); p != "" {
		if !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
		if p != config.DefaultXHTTPPath {
			q.Set("path", p)
		}
	}
	if prefs := normalizeCSVList(c.PreferredIPs); len(prefs) > 0 {
		q.Set("ips", strings.Join(prefs, ","))
	}
	if c.AutoSelectIP != nil && !*c.AutoSelectIP {
		q.Set("auto_ip", "false")
	}
	if c.PlainHTTP != nil && *c.PlainHTTP {
		q.Set("plain", "true")
	}
	if c.InsecureSkipVerify != nil && !*c.InsecureSkipVerify {
		q.Set("insecure", "false")
	}
	if len(q) > 0 {
		u.RawQuery = q.Encode()
	}
	if name := strings.TrimSpace(c.Name); name != "" {
		u.Fragment = name
	}
	return u.String()
}

func (c *CFOverride) effectiveHeader() string {
	if h := strings.TrimSpace(c.AuthHeader); h != "" {
		return h
	}
	return defaultCFAuthHeader
}

func (c *CFOverride) effectiveFormat() string {
	if f := strings.ToLower(strings.TrimSpace(c.HostFormat)); f != "" {
		return f
	}
	return "masked"
}

func (c *CFOverride) effectivePath() string {
	if p := strings.TrimSpace(c.Path); p != "" {
		if !strings.HasPrefix(p, "/") {
			return "/" + p
		}
		return p
	}
	return config.DefaultXHTTPPath
}

// ApplyToConfig applies one or more CFOverride entries directly onto a client
// Config (used by `kot run --cf ...`).
func ApplyCFOverridesToConfig(cfg *config.Config, overrides []*CFOverride) error {
	if cfg == nil {
		return errors.New("config is nil")
	}
	if len(overrides) == 0 {
		return nil
	}
	enabled := true
	plain := false
	insecure := true
	first := overrides[0]
	if first.PlainHTTP != nil {
		plain = *first.PlainHTTP
	}
	if first.InsecureSkipVerify != nil {
		insecure = *first.InsecureSkipVerify
	}
	cfg.XHTTP.Path = first.effectivePath()
	cfg.XHTTP.PlainHTTP = plain
	cfg.XHTTP.InsecureSkipVerify = &insecure
	cfg.XHTTP.CFDynamic.Enabled = &enabled

	if len(overrides) == 1 {
		cfg.XHTTP.CFDynamic.Domain = first.Domain
		cfg.XHTTP.CFDynamic.AuthToken = first.AuthToken
		cfg.XHTTP.CFDynamic.AuthHeader = first.effectiveHeader()
		cfg.XHTTP.CFDynamic.HostFormat = first.effectiveFormat()
		cfg.XHTTP.CFDynamic.OriginPort = first.OriginPort
		cfg.XHTTP.CFDynamic.Domains = nil
		if len(first.PreferredIPs) > 0 {
			cfg.XHTTP.CFDynamic.PreferredIPs = append([]string(nil), first.PreferredIPs...)
		}
		if first.AutoSelectIP != nil {
			v := *first.AutoSelectIP
			cfg.XHTTP.CFDynamic.AutoSelectIP = &v
		}
		return nil
	}

	// Multiple domains: populate domains[] pool and clear ambiguous single fields.
	cfg.XHTTP.CFDynamic.Domain = ""
	cfg.XHTTP.CFDynamic.AuthToken = ""
	cfg.XHTTP.CFDynamic.AuthHeader = ""
	cfg.XHTTP.CFDynamic.HostFormat = ""
	cfg.XHTTP.CFDynamic.OriginPort = 0
	seen := make(map[string]int, len(overrides))
	pool := make([]config.XHTTPCloudflareDomain, 0, len(overrides))
	for _, ov := range overrides {
		entry := config.XHTTPCloudflareDomain{
			Domain:       ov.Domain,
			AuthToken:    ov.AuthToken,
			AuthHeader:   ov.effectiveHeader(),
			HostFormat:   ov.effectiveFormat(),
			OriginPort:   ov.OriginPort,
			PreferredIPs: append([]string(nil), ov.PreferredIPs...),
			AutoSelectIP: ov.AutoSelectIP,
		}
		if idx, exists := seen[ov.Domain]; exists {
			pool[idx] = entry
		} else {
			seen[ov.Domain] = len(pool)
			pool = append(pool, entry)
		}
	}
	cfg.XHTTP.CFDynamic.Domains = pool
	return nil
}

// --- Comment-preserving YAML AST helpers for `kot cf-import` ---

func yamlMapFind(m *yaml.Node, key string) (idx int, val *yaml.Node) {
	if m == nil || m.Kind != yaml.MappingNode {
		return -1, nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return i, m.Content[i+1]
		}
	}
	return -1, nil
}

func yamlMapSet(m *yaml.Node, key string, val *yaml.Node) {
	if idx, _ := yamlMapFind(m, key); idx >= 0 {
		m.Content[idx+1] = val
		return
	}
	m.Content = append(m.Content,
		&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key},
		val,
	)
}

func yamlMapDelete(m *yaml.Node, key string) {
	if idx, _ := yamlMapFind(m, key); idx >= 0 {
		m.Content = append(m.Content[:idx], m.Content[idx+2:]...)
	}
}

func yamlMapEnsureMapping(m *yaml.Node, key string) *yaml.Node {
	if _, v := yamlMapFind(m, key); v != nil && v.Kind == yaml.MappingNode {
		return v
	}
	sub := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	yamlMapSet(m, key, sub)
	return sub
}

func yamlStr(v string) *yaml.Node {
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: v, Style: yaml.DoubleQuotedStyle}
}

func yamlBool(v bool) *yaml.Node {
	txt := "false"
	if v {
		txt = "true"
	}
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: txt}
}

func yamlStrSeq(items []string) *yaml.Node {
	seq := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq", Style: yaml.FlowStyle}
	for _, s := range items {
		seq.Content = append(seq.Content, yamlStr(s))
	}
	return seq
}

func yamlNodeToDomain(n *yaml.Node, inherit config.XHTTPCloudflareDomain) (config.XHTTPCloudflareDomain, error) {
	var d config.XHTTPCloudflareDomain
	if err := n.Decode(&d); err != nil {
		return d, err
	}
	d.Domain = config.NormalizeWildcardDomain(d.Domain)
	if d.AuthToken == "" {
		d.AuthToken = inherit.AuthToken
	}
	if d.AuthHeader == "" {
		d.AuthHeader = inherit.AuthHeader
	}
	if d.HostFormat == "" {
		d.HostFormat = inherit.HostFormat
	}
	if d.OriginPort == 0 {
		d.OriginPort = inherit.OriginPort
	}
	if len(d.PreferredIPs) == 0 && len(inherit.PreferredIPs) > 0 {
		d.PreferredIPs = append([]string(nil), inherit.PreferredIPs...)
	}
	if d.AutoSelectIP == nil {
		d.AutoSelectIP = inherit.AutoSelectIP
	}
	return d, nil
}

func domainToYAMLNode(d config.XHTTPCloudflareDomain) *yaml.Node {
	m := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	yamlMapSet(m, "domain", yamlStr(d.Domain))
	yamlMapSet(m, "auth_token", yamlStr(d.AuthToken))
	if h := strings.TrimSpace(d.AuthHeader); h != "" {
		yamlMapSet(m, "auth_header", yamlStr(h))
	}
	if f := strings.ToLower(strings.TrimSpace(d.HostFormat)); f != "" {
		yamlMapSet(m, "host_format", yamlStr(f))
	}
	if d.OriginPort > 0 {
		yamlMapSet(m, "origin_port", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!int", Value: strconv.Itoa(int(d.OriginPort))})
	}
	if prefs := normalizeCSVList(d.PreferredIPs); len(prefs) > 0 {
		yamlMapSet(m, "preferred_ips", yamlStrSeq(prefs))
	}
	if d.AutoSelectIP != nil {
		yamlMapSet(m, "auto_select_ip", yamlBool(*d.AutoSelectIP))
	}
	return m
}

func findTargetMapping(root *yaml.Node, endpointName string) (*yaml.Node, error) {
	epName := strings.TrimSpace(endpointName)
	if epName == "" {
		return root, nil
	}
	_, epsNode := yamlMapFind(root, "endpoints")
	if epsNode == nil || epsNode.Kind != yaml.SequenceNode {
		return nil, fmt.Errorf("endpoint %q not found (config has no endpoints[] list)", epName)
	}
	for _, item := range epsNode.Content {
		if item.Kind != yaml.MappingNode {
			continue
		}
		if _, nameNode := yamlMapFind(item, "name"); nameNode != nil && strings.TrimSpace(nameNode.Value) == epName {
			return item, nil
		}
	}
	return nil, fmt.Errorf("endpoint %q not found in endpoints[]", epName)
}

// ApplyCFOverridesToYAML patches a client YAML document in place (preserving
// comments and unrelated settings), validates the resulting client config, and
// returns the formatted YAML bytes.
func ApplyCFOverridesToYAML(data []byte, overrides []*CFOverride, opts CFImportOptions) ([]byte, error) {
	if len(overrides) == 0 {
		return nil, errors.New("at least one kot-cf:// URI is required")
	}

	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("parse YAML: %w", err)
	}
	if doc.Kind == 0 || len(doc.Content) == 0 {
		return nil, errors.New("client YAML config is empty")
	}
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode {
		return nil, errors.New("client YAML root must be a mapping")
	}

	target, err := findTargetMapping(root, opts.Endpoint)
	if err != nil {
		return nil, err
	}

	xhttpNode := yamlMapEnsureMapping(target, "xhttp")
	first := overrides[0]
	yamlMapSet(xhttpNode, "path", yamlStr(first.effectivePath()))
	plain := false
	if first.PlainHTTP != nil {
		plain = *first.PlainHTTP
	}
	yamlMapSet(xhttpNode, "plain_http", yamlBool(plain))
	insecure := true
	if first.InsecureSkipVerify != nil {
		insecure = *first.InsecureSkipVerify
	}
	yamlMapSet(xhttpNode, "insecure_skip_verify", yamlBool(insecure))

	cfNode := yamlMapEnsureMapping(xhttpNode, "cf_dynamic")
	yamlMapSet(cfNode, "enabled", yamlBool(true))

	// Snapshot existing single-domain and domains[] state before editing.
	var existingParent config.XHTTPCloudflareDomain
	if _, v := yamlMapFind(cfNode, "domain"); v != nil {
		existingParent.Domain = config.NormalizeWildcardDomain(v.Value)
	}
	if _, v := yamlMapFind(cfNode, "auth_token"); v != nil {
		existingParent.AuthToken = strings.TrimSpace(v.Value)
	}
	if _, v := yamlMapFind(cfNode, "auth_header"); v != nil {
		existingParent.AuthHeader = strings.TrimSpace(v.Value)
	}
	if _, v := yamlMapFind(cfNode, "host_format"); v != nil {
		existingParent.HostFormat = strings.ToLower(strings.TrimSpace(v.Value))
	}
	if _, v := yamlMapFind(cfNode, "origin_port"); v != nil {
		var p int
		if err := v.Decode(&p); err == nil && p > 0 && p <= 65535 {
			existingParent.OriginPort = uint16(p)
		}
	}
	if _, v := yamlMapFind(cfNode, "preferred_ips"); v != nil {
		_ = v.Decode(&existingParent.PreferredIPs)
	}
	if _, v := yamlMapFind(cfNode, "auto_select_ip"); v != nil {
		var b bool
		if err := v.Decode(&b); err == nil {
			existingParent.AutoSelectIP = &b
		}
	}
	_, existingDomainsNode := yamlMapFind(cfNode, "domains")
	hasExistingDomains := existingDomainsNode != nil && existingDomainsNode.Kind == yaml.SequenceNode && len(existingDomainsNode.Content) > 0

	optPrefs := normalizeCSVList(opts.PreferredIPs)
	if len(optPrefs) > 0 {
		yamlMapSet(cfNode, "preferred_ips", yamlStrSeq(optPrefs))
	} else if len(first.PreferredIPs) > 0 && len(overrides) == 1 && !hasExistingDomains {
		yamlMapSet(cfNode, "preferred_ips", yamlStrSeq(first.PreferredIPs))
	}
	if first.AutoSelectIP != nil && len(overrides) == 1 && !hasExistingDomains {
		yamlMapSet(cfNode, "auto_select_ip", yamlBool(*first.AutoSelectIP))
	}

	singleMode := len(overrides) == 1 && (opts.Replace || (!hasExistingDomains && (existingParent.Domain == "" || existingParent.Domain == first.Domain)))
	if singleMode {
		yamlMapSet(cfNode, "domain", yamlStr(first.Domain))
		yamlMapSet(cfNode, "auth_token", yamlStr(first.AuthToken))
		yamlMapSet(cfNode, "auth_header", yamlStr(first.effectiveHeader()))
		yamlMapSet(cfNode, "host_format", yamlStr(first.effectiveFormat()))
		if first.OriginPort > 0 {
			yamlMapSet(cfNode, "origin_port", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!int", Value: strconv.Itoa(int(first.OriginPort))})
		} else {
			yamlMapDelete(cfNode, "origin_port")
		}
		yamlMapDelete(cfNode, "domains")
	} else {
		var pool []config.XHTTPCloudflareDomain
		seen := make(map[string]int)
		addOrUpdate := func(d config.XHTTPCloudflareDomain) {
			if d.Domain == "" {
				return
			}
			if idx, ok := seen[d.Domain]; ok {
				pool[idx] = d
				return
			}
			seen[d.Domain] = len(pool)
			pool = append(pool, d)
		}
		if !opts.Replace {
			if existingParent.Domain != "" {
				addOrUpdate(config.XHTTPCloudflareDomain{
					Domain:       existingParent.Domain,
					AuthToken:    existingParent.AuthToken,
					AuthHeader:   existingParent.AuthHeader,
					HostFormat:   existingParent.HostFormat,
					OriginPort:   existingParent.OriginPort,
					PreferredIPs: existingParent.PreferredIPs,
					AutoSelectIP: existingParent.AutoSelectIP,
				})
			}
			if hasExistingDomains {
				for _, item := range existingDomainsNode.Content {
					d, derr := yamlNodeToDomain(item, existingParent)
					if derr != nil {
						return nil, fmt.Errorf("decode existing cf_dynamic.domains entry: %w", derr)
					}
					addOrUpdate(d)
				}
			}
		}
		for _, ov := range overrides {
			d := config.XHTTPCloudflareDomain{
				Domain:       ov.Domain,
				AuthToken:    ov.AuthToken,
				AuthHeader:   ov.effectiveHeader(),
				HostFormat:   ov.effectiveFormat(),
				OriginPort:   ov.OriginPort,
				PreferredIPs: append([]string(nil), ov.PreferredIPs...),
				AutoSelectIP: ov.AutoSelectIP,
			}
			addOrUpdate(d)
		}

		// Clear ambiguous single-domain fields so each entry carries its own secret cleanly.
		yamlMapDelete(cfNode, "domain")
		yamlMapDelete(cfNode, "auth_token")
		yamlMapDelete(cfNode, "auth_header")
		yamlMapDelete(cfNode, "host_format")
		yamlMapDelete(cfNode, "origin_port")
		seq := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
		for _, d := range pool {
			seq.Content = append(seq.Content, domainToYAMLNode(d))
		}
		yamlMapSet(cfNode, "domains", seq)
	}

	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(&doc); err != nil {
		return nil, fmt.Errorf("encode YAML: %w", err)
	}
	if err := enc.Close(); err != nil {
		return nil, fmt.Errorf("close YAML encoder: %w", err)
	}

	out := buf.Bytes()
	parsed, err := config.Parse(out)
	if err != nil {
		return nil, fmt.Errorf("patched config parse failed: %w", err)
	}
	if err := parsed.Validate("client"); err != nil {
		return nil, fmt.Errorf("patched config validation failed: %w", err)
	}
	return out, nil
}

// ExtractXHTTPSection returns the formatted xhttp mapping block from data
// (either top-level or for a named endpoint) for preview/dry-run output.
func ExtractXHTTPSection(data []byte, endpointName string) (string, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return "", err
	}
	if doc.Kind == 0 || len(doc.Content) == 0 {
		return "", errors.New("empty YAML")
	}
	target, err := findTargetMapping(doc.Content[0], endpointName)
	if err != nil {
		return "", err
	}
	_, xhttpNode := yamlMapFind(target, "xhttp")
	if xhttpNode == nil {
		return "", errors.New("xhttp section not found")
	}
	wrap := &yaml.Node{
		Kind:    yaml.MappingNode,
		Tag:     "!!map",
		Content: []*yaml.Node{{Kind: yaml.ScalarNode, Tag: "!!str", Value: "xhttp"}, xhttpNode},
	}
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(wrap); err != nil {
		return "", err
	}
	_ = enc.Close()
	return buf.String(), nil
}
