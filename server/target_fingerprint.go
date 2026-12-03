package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"golang.org/x/net/html"
)

var (
	htmlTitleRe             = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	htmlCanonicalLinkRe     = regexp.MustCompile(`(?is)<link[^>]+rel=["']?canonical["']?[^>]+href=["']([^"'>\s]+)["']`)
	htmlLinkHrefRe          = regexp.MustCompile(`(?is)(?:href|src|action)=["']([^"'>\s]+)["']`)
	rawHTTPLinkRe           = regexp.MustCompile(`(?i)https?://[^\s"'<>\\)\]]+`)
	fingerprintCTFConsoleRe = regexp.MustCompile(`(?i)\b(ctf|capture\s+(?:the\s+)?flag|flag\s*[1-9#]|flags\b|gablewrick|bb\s+arena|console|control\s+plane)\b`)
)

func allowFingerprintExtraProbes(goal, desc string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_FINGERPRINT_PROBES"))) {
	case "1", "true", "on", "yes":
		return true
	case "0", "false", "off", "no":
		return false
	}
	return true
}

func sameTargetScope(base, next *url.URL) bool {
	if base == nil || next == nil {
		return false
	}
	if !strings.EqualFold(base.Scheme, next.Scheme) {
		return false
	}
	return strings.EqualFold(normalizedHostPort(base), normalizedHostPort(next))
}

func normalizedHostPort(u *url.URL) string {
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if port == "" {
		switch strings.ToLower(u.Scheme) {
		case "https":
			port = "443"
		case "http":
			port = "80"
		}
	}
	if port == "" {
		return host
	}
	return host + ":" + port
}

// TargetFormInput describes a single input/control inside an HTML form.
type TargetFormInput struct {
	Name string `json:"name,omitempty"`
	Type string `json:"type,omitempty"`
}

// TargetForm describes an HTML form extracted from the root response.
type TargetForm struct {
	Method string            `json:"method,omitempty"`
	Action string            `json:"action,omitempty"`
	Inputs []TargetFormInput `json:"inputs,omitempty"`
}

// TargetFingerprint captures a lightweight read-only GET baseline profile
// of a task's goal URL at creation time.
type TargetFingerprint struct {
	URL           string            `json:"url"`
	FinalURL      string            `json:"final_url"`
	Status        int               `json:"status"`
	ContentType   string            `json:"content_type,omitempty"`
	Title         string            `json:"title,omitempty"`
	Server        string            `json:"server,omitempty"`
	Headers       map[string]string `json:"headers,omitempty"`
	Redirects     []string          `json:"redirects,omitempty"`
	Links         []string          `json:"links,omitempty"`
	Scripts       []string          `json:"scripts,omitempty"`
	Forms         []TargetForm      `json:"forms,omitempty"`
	Comments      []string          `json:"comments,omitempty"`
	RobotsPaths   []string          `json:"robots_paths,omitempty"`
	ProbePaths    map[string]int    `json:"probe_paths"`
	ProbeExists   map[string]bool   `json:"probe_exists"`
	CanonicalHost string            `json:"canonical_host,omitempty"`
	Warnings      []string          `json:"warnings,omitempty"`
}

func firstGoalURL(text string) string {
	for _, raw := range rawHTTPLinkRe.FindAllString(text, 4) {
		trimmed := strings.TrimRight(raw, `.,;:'")`)
		if u, err := url.Parse(trimmed); err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Hostname() != "" {
			return u.String()
		}
	}
	return ""
}

// FingerprintTarget fetches goalURL (GET/HEAD only, respecting task scope),
// probes /login, /signup, /app, /docs, checks for JSON-vs-console and canonical
// vhost mismatches, and records a target_fingerprint fact on t.Store.
func (s *Server) FingerprintTarget(ctx context.Context, t *Task, goalURL string) (*TargetFingerprint, int64, error) {
	if s == nil || t == nil || t.Store == nil {
		return nil, 0, nil
	}
	rawURL := strings.TrimSpace(goalURL)
	if rawURL == "" {
		rawURL = firstGoalURL(t.Goal + " " + t.Description)
	}
	if rawURL == "" {
		return nil, 0, nil
	}
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return nil, 0, nil
	}

	// Deduplicate if already fingerprinted for this task.
	if existing, _ := t.Store.ListByKind(db.KindFact, 100); len(existing) > 0 {
		for _, n := range existing {
			if strings.Contains(string(n.Payload), `"`+db.FactSubtypeTargetFingerprint+`"`) {
				return nil, n.ID, nil
			}
		}
	}

	rootHost := strings.ToLower(u.Hostname())
	cleanRoot := *u
	cleanRoot.User = nil
	sanitizedURL := cleanRoot.String()

	reqCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	reqCtx = intercept.WithTargetScope(reqCtx, t.targetScope(intercept.DefaultTargetWaitBound))

	probe, err := s.newTargetProbe(reqCtx, &cleanRoot)
	if err != nil {
		return nil, 0, err
	}
	defer probe.close()

	if res := intercept.GateRenderedURL(reqCtx, "target_fingerprint", rawURL); res.Code != "" {
		return nil, 0, fmt.Errorf("target_fingerprint gated (%s): %s", res.Code, res.Reason)
	}
	client := probe.client

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, sanitizedURL, nil)
	if err != nil {
		return nil, 0, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	if resp != nil && s.engine != nil {
		if sg := s.engine.statefulGuardForTask(); sg != nil {
			sg.RecordBaseline(t.ID, rootHost)
		}
	}
	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	resp.Body.Close()

	ct := resp.Header.Get("Content-Type")
	bodyStr := string(bodyBytes)
	title := ""
	if m := htmlTitleRe.FindStringSubmatch(bodyStr); len(m) == 2 {
		title = strings.Join(strings.Fields(strings.TrimSpace(m[1])), " ")
	}

	finalURL := sanitizedURL
	finalParsed := &cleanRoot
	if resp.Request != nil && resp.Request.URL != nil {
		fu := *resp.Request.URL
		fu.User = nil
		finalURL = fu.String()
		finalParsed = &fu
	}

	seenLinks := map[string]bool{}
	var links []string
	addLink := func(l string) {
		l = strings.TrimSpace(l)
		if l == "" || seenLinks[l] || len(links) >= 30 {
			return
		}
		seenLinks[l] = true
		links = append(links, l)
	}
	redirectsSnapshot, crossHostRedirect := probe.redirectSnapshot()
	canonicalHost := crossHostRedirect
	if m := htmlCanonicalLinkRe.FindStringSubmatch(bodyStr); len(m) == 2 {
		addLink(m[1])
		if cu, cerr := url.Parse(m[1]); cerr == nil && cu.Hostname() != "" {
			ch := strings.ToLower(cu.Hostname())
			if ch != rootHost {
				canonicalHost = ch
			}
		}
	}
	for _, m := range htmlLinkHrefRe.FindAllStringSubmatch(bodyStr, 30) {
		if len(m) == 2 {
			addLink(m[1])
			if cu, cerr := url.Parse(m[1]); cerr == nil && (cu.Scheme == "http" || cu.Scheme == "https") && cu.Hostname() != "" {
				ch := strings.ToLower(cu.Hostname())
				if canonicalHost == "" && ch != rootHost {
					canonicalHost = ch
				}
			}
		}
	}
	for _, raw := range rawHTTPLinkRe.FindAllString(bodyStr, 20) {
		addLink(raw)
		if canonicalHost == "" {
			if cu, cerr := url.Parse(raw); cerr == nil && cu.Hostname() != "" && strings.ToLower(cu.Hostname()) != rootHost {
				canonicalHost = strings.ToLower(cu.Hostname())
			}
		}
	}
	if canonicalHost == "" && resp.Request != nil && resp.Request.URL != nil {
		if fh := strings.ToLower(resp.Request.URL.Hostname()); fh != "" && fh != rootHost {
			canonicalHost = fh
		}
	}

	headers := extractFingerprintHeaders(resp.Header)
	forms, scripts, comments := extractHTMLSignals(bodyStr, finalParsed)

	probePaths := map[string]int{}
	probeExists := map[string]bool{}
	var robotsPaths []string
	if allowFingerprintExtraProbes(t.Goal, t.Description) {
		originBase := cleanRoot.Scheme + "://" + cleanRoot.Host
		probePaths, probeExists, robotsPaths = probeFingerprintExtraPathsDetailed(reqCtx, client, originBase)
		redirectsSnapshot, _ = probe.redirectSnapshot()
	}

	trimmedBody := strings.TrimSpace(bodyStr)
	isJSON := strings.Contains(strings.ToLower(ct), "json") || strings.HasPrefix(trimmedBody, "{") || strings.HasPrefix(trimmedBody, "[")
	goalLower := strings.ToLower(t.Goal + " " + t.Description)
	anyConsolePath := false
	for _, p := range []string{"/login", "/signup", "/app", "/docs"} {
		if probeExists[p] {
			anyConsolePath = true
			break
		}
	}
	var warnings []string
	if isJSON && fingerprintCTFConsoleRe.MatchString(goalLower) {
		if len(probeExists) > 0 && !anyConsolePath {
			warnings = append(warnings, fmt.Sprintf("root %s returned JSON (%d) and /login, /signup, /app, /docs are all missing: possible secondary/service vhost; verify the main instance URL", sanitizedURL, resp.StatusCode))
		} else if strings.Contains(goalLower, "console") {
			warnings = append(warnings, fmt.Sprintf("root %s returned JSON (%d) while the task goal mentions console — verify whether the web console is on another host or path", sanitizedURL, resp.StatusCode))
		}
	}
	if canonicalHost != "" {
		warnings = append(warnings, fmt.Sprintf("page references canonical/alternate host %s (task target host is %s) — verify vhost alignment", canonicalHost, rootHost))
	}

	fp := &TargetFingerprint{
		URL:           sanitizedURL,
		FinalURL:      finalURL,
		Status:        resp.StatusCode,
		ContentType:   ct,
		Title:         title,
		Server:        resp.Header.Get("Server"),
		Headers:       headers,
		Redirects:     redirectsSnapshot,
		Links:         links,
		Scripts:       scripts,
		Forms:         forms,
		Comments:      comments,
		RobotsPaths:   robotsPaths,
		ProbePaths:    probePaths,
		ProbeExists:   probeExists,
		CanonicalHost: canonicalHost,
		Warnings:      warnings,
	}

	probeDesc := "probes=root-only"
	if len(probePaths) > 0 {
		keys := make([]string, 0, len(probePaths))
		for p := range probePaths {
			keys = append(keys, p)
		}
		sort.Strings(keys)
		parts := make([]string, 0, len(keys))
		for _, p := range keys {
			if probeExists[p] {
				parts = append(parts, fmt.Sprintf("%s:%d(found)", p, probePaths[p]))
			} else {
				parts = append(parts, fmt.Sprintf("%s:%d", p, probePaths[p]))
			}
		}
		probeDesc = "probes=" + strings.Join(parts, " ")
	}
	summaryTitle := fp.Title
	if len(summaryTitle) > 120 {
		summaryTitle = summaryTitle[:120] + "…"
	}
	summary := fmt.Sprintf("Target fingerprint %s: HTTP %d (%s), title=%q, server=%q, %s",
		sanitizedURL, fp.Status, fp.ContentType, summaryTitle, fp.Server, probeDesc)
	if len(warnings) > 0 {
		summary += "; WARNING: " + strings.Join(warnings, " | ")
	}
	evBytes, _ := json.Marshal(fp)
	payload := map[string]any{
		"subtype":     db.FactSubtypeTargetFingerprint,
		"fingerprint": fp,
		"warnings":    warnings,
		"summary":     summary,
		"source":      "tool_output",
		"confidence":  "observed",
		"evidence":    string(evBytes),
	}
	factID, err := t.Store.AddNode(db.KindFact, payload, 0, "confirmed", "system", nil)
	if err != nil {
		return fp, 0, err
	}
	if origin, _ := t.Store.OriginFactID(); origin > 0 {
		_ = t.Store.Link(origin, db.RelYields, factID)
	}
	if len(warnings) > 0 && s.engine != nil {
		s.engine.emitActivity(t, db.Activity{
			Worker:  "system",
			Kind:    "text",
			IsError: false,
			Summary: "Target fingerprint warning: " + strings.Join(warnings, "; "),
			Detail:  string(evBytes),
		})
	}
	return fp, factID, nil
}

// targetProbe is the HTTP client of one fingerprint run and what its redirect
// policy recorded.
type targetProbe struct {
	client *http.Client
	mu     sync.Mutex
	// redirects are the Location targets seen, followed or not.
	redirects []string
	// crossHostRedirect is the last redirect target outside the scope of the root.
	crossHostRedirect string
}

func (p *targetProbe) redirectSnapshot() ([]string, string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.redirects...), p.crossHostRedirect
}

// newTargetProbe builds the client of a fingerprint run for the root URL. ctx
// carries the target scope the redirect hops are gated under. The client leaves
// the way the agents' traffic does (targetEgressTransport); when that way
// cannot be used it returns an error rather than a client that connects
// directly.
func (s *Server) newTargetProbe(ctx context.Context, root *url.URL) (*targetProbe, error) {
	tr, err := s.m.targetEgressTransport()
	if err != nil {
		return nil, fmt.Errorf("target_fingerprint: %w", err)
	}
	if tr == nil && isTorStrict() {
		return nil, fmt.Errorf("target_fingerprint: egress proxy required in strict Tor mode")
	}
	p := &targetProbe{}
	p.client = &http.Client{
		Timeout: 3 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			req.URL.User = nil
			req.Header.Del("Authorization")
			req.Header.Del("Cookie")
			if !sameTargetScope(root, req.URL) {
				p.mu.Lock()
				if req.URL.Hostname() != "" {
					p.crossHostRedirect = strings.ToLower(req.URL.Host)
				}
				p.redirects = append(p.redirects, req.URL.String())
				p.mu.Unlock()
				return http.ErrUseLastResponse
			}
			if len(via) >= 4 {
				return http.ErrUseLastResponse
			}
			p.mu.Lock()
			p.redirects = append(p.redirects, req.URL.String())
			p.mu.Unlock()
			if res := intercept.GateRenderedURL(ctx, "target_fingerprint", req.URL.String()); res.Code != "" {
				return fmt.Errorf("redirect gated: %s", res.Reason)
			}
			return nil
		},
	}
	if tr != nil { // no proxy configured: the default transport, as before
		p.client.Transport = tr
	}
	return p, nil
}

// close drops the connections the client left idle. Without a transport of its
// own the client uses the default one, which the rest of the server shares: its
// idle connections are not the probe's to close.
func (p *targetProbe) close() {
	if p.client.Transport != nil {
		p.client.CloseIdleConnections()
	}
}

func truncFingerprintText(s string, maxRunes int) string {
	s = strings.TrimSpace(s)
	if maxRunes <= 0 || s == "" {
		return ""
	}
	r := []rune(s)
	if len(r) <= maxRunes {
		return s
	}
	return string(r[:maxRunes]) + "…"
}

func extractFingerprintHeaders(h http.Header) map[string]string {
	if len(h) == 0 {
		return nil
	}
	out := map[string]string{}
	add := func(key string, maxRunes int) {
		if v := truncFingerprintText(h.Get(key), maxRunes); v != "" {
			out[key] = v
		}
	}
	add("X-Powered-By", 120)
	add("WWW-Authenticate", 160)
	add("Access-Control-Allow-Origin", 120)
	add("Content-Security-Policy", 240)
	if sc := summarizeSetCookies(h.Values("Set-Cookie")); sc != "" {
		out["Set-Cookie"] = sc
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// summarizeSetCookies extracts cookie names and security/JWT flags without ever
// recording secret cookie values.
func summarizeSetCookies(values []string) string {
	if len(values) == 0 {
		return ""
	}
	const maxCookies = 8
	var items []string
	for _, raw := range values {
		if len(items) >= maxCookies {
			break
		}
		parts := strings.Split(raw, ";")
		if len(parts) == 0 {
			continue
		}
		nv := strings.TrimSpace(parts[0])
		if nv == "" {
			continue
		}
		name, val := nv, ""
		if eq := strings.IndexByte(nv, '='); eq >= 0 {
			name = strings.TrimSpace(nv[:eq])
			val = strings.TrimSpace(nv[eq+1:])
		}
		if name == "" {
			continue
		}
		name = truncFingerprintText(name, 48)
		var flags []string
		for _, attr := range parts[1:] {
			a := strings.TrimSpace(attr)
			low := strings.ToLower(a)
			switch {
			case low == "httponly":
				flags = append(flags, "HttpOnly")
			case low == "secure":
				flags = append(flags, "Secure")
			case strings.HasPrefix(low, "samesite="):
				if ss := strings.TrimSpace(a[len("samesite="):]); ss != "" {
					flags = append(flags, "SameSite="+truncFingerprintText(ss, 16))
				}
			}
		}
		if strings.HasPrefix(val, "eyJ") {
			flags = append(flags, "jwt")
		}
		if len(flags) > 0 {
			items = append(items, name+"("+strings.Join(flags, ",")+")")
		} else {
			items = append(items, name)
		}
	}
	if len(items) == 0 {
		return ""
	}
	return truncFingerprintText(strings.Join(items, ", "), 256)
}

func extractHTMLSignals(body string, base *url.URL) (forms []TargetForm, scripts []string, comments []string) {
	if strings.TrimSpace(body) == "" {
		return nil, nil, nil
	}
	const (
		maxForms         = 6
		maxInputsPerForm = 10
		maxScripts       = 12
		maxComments      = 5
		maxCommentRunes  = 120
	)
	z := html.NewTokenizer(strings.NewReader(body))
	var (
		inForm       bool
		curForm      TargetForm
		seenScripts  = map[string]bool{}
		seenComments = map[string]bool{}
	)
	flushForm := func() {
		if inForm && len(forms) < maxForms {
			forms = append(forms, curForm)
		}
		inForm = false
		curForm = TargetForm{}
	}
	readAttrs := func() map[string]string {
		var attrs map[string]string
		for {
			k, v, more := z.TagAttr()
			if len(k) > 0 {
				if attrs == nil {
					attrs = map[string]string{}
				}
				key := strings.ToLower(string(k))
				if _, exists := attrs[key]; !exists {
					attrs[key] = string(v)
				}
			}
			if !more {
				break
			}
		}
		return attrs
	}
	for {
		tt := z.Next()
		switch tt {
		case html.ErrorToken:
			flushForm()
			return forms, scripts, comments
		case html.StartTagToken, html.SelfClosingTagToken:
			nameBytes, hasAttr := z.TagName()
			tag := strings.ToLower(string(nameBytes))
			var attrs map[string]string
			if hasAttr {
				attrs = readAttrs()
			}
			switch tag {
			case "form":
				flushForm()
				method := strings.ToUpper(strings.TrimSpace(attrs["method"]))
				if method == "" {
					method = http.MethodGet
				}
				curForm = TargetForm{
					Method: truncFingerprintText(method, 12),
					Action: truncFingerprintText(attrs["action"], 200),
				}
				inForm = true
				if tt == html.SelfClosingTagToken {
					flushForm()
				}
			case "input", "textarea", "select":
				if inForm && len(curForm.Inputs) < maxInputsPerForm {
					iname := truncFingerprintText(attrs["name"], 80)
					itype := strings.ToLower(strings.TrimSpace(attrs["type"]))
					if (tag == "textarea" || tag == "select") && itype == "" {
						itype = tag
					}
					if tag == "input" && itype == "" && iname != "" {
						itype = "text"
					}
					if iname != "" || itype != "" {
						curForm.Inputs = append(curForm.Inputs, TargetFormInput{
							Name: iname,
							Type: truncFingerprintText(itype, 40),
						})
					}
				}
			case "script":
				if len(scripts) < maxScripts {
					src := strings.TrimSpace(attrs["src"])
					if src != "" && base != nil {
						if ref, err := url.Parse(src); err == nil {
							resolved := base.ResolveReference(ref)
							if resolved != nil && (resolved.Scheme == "http" || resolved.Scheme == "https") && sameTargetScope(base, resolved) {
								cleaned := truncFingerprintText(src, 200)
								if cleaned != "" && !seenScripts[cleaned] {
									seenScripts[cleaned] = true
									scripts = append(scripts, cleaned)
								}
							}
						}
					}
				}
			}
		case html.EndTagToken:
			nameBytes, _ := z.TagName()
			if strings.ToLower(string(nameBytes)) == "form" {
				flushForm()
			}
		case html.CommentToken:
			if len(comments) < maxComments {
				c := strings.Join(strings.Fields(string(z.Text())), " ")
				c = truncFingerprintText(c, maxCommentRunes)
				if c != "" && !seenComments[c] {
					seenComments[c] = true
					comments = append(comments, c)
				}
			}
		}
	}
}

type probeOutcome struct {
	status      int
	contentType string
	sizeBucket  int
	bodyLen     int
	body        string
}

func normalizeMediaType(ct string) string {
	if i := strings.IndexByte(ct, ';'); i >= 0 {
		ct = ct[:i]
	}
	return strings.ToLower(strings.TrimSpace(ct))
}

func bodySizeBucket(n int) int {
	if n <= 0 {
		return 0
	}
	return (n + 255) / 256
}

func matchesProbeBaseline(r, base probeOutcome) bool {
	if base.status == 0 || r.status != base.status {
		return false
	}
	if r.contentType != base.contentType {
		return false
	}
	if r.sizeBucket == base.sizeBucket {
		return true
	}
	diff := r.bodyLen - base.bodyLen
	if diff < 0 {
		diff = -diff
	}
	return diff <= 64 || diff*10 <= max(r.bodyLen, base.bodyLen)
}

func isExistingProbeStatus(st int) bool {
	switch st {
	case http.StatusOK, http.StatusUnauthorized, http.StatusForbidden, http.StatusFound:
		return true
	default:
		return false
	}
}

func random404ProbePath() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return "/__artex_404_check_" + hex.EncodeToString(b[:])
}

func parseRobotsPaths(body string, limit int) []string {
	if limit <= 0 || strings.TrimSpace(body) == "" {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, line := range strings.Split(body, "\n") {
		if len(out) >= limit {
			break
		}
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = line[:idx]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		low := strings.ToLower(line)
		var val string
		switch {
		case strings.HasPrefix(low, "disallow:"):
			val = strings.TrimSpace(line[len("disallow:"):])
		case strings.HasPrefix(low, "allow:"):
			val = strings.TrimSpace(line[len("allow:"):])
		default:
			continue
		}
		val = truncFingerprintText(val, 120)
		if val == "" || seen[val] {
			continue
		}
		seen[val] = true
		out = append(out, val)
	}
	return out
}

func probeFingerprintExtraPaths(reqCtx context.Context, client *http.Client, originBase string) (map[string]int, map[string]bool) {
	paths, exists, _ := probeFingerprintExtraPathsDetailed(reqCtx, client, originBase)
	return paths, exists
}

func probeFingerprintExtraPathsDetailed(reqCtx context.Context, client *http.Client, originBase string) (map[string]int, map[string]bool, []string) {
	paths := []string{"/robots.txt", "/openapi.json", "/swagger.json", "/graphql", "/login", "/api-docs", "/signup", "/app", "/docs"}
	baselinePath := random404ProbePath()
	outcomes := make([]probeOutcome, len(paths))
	var baseline probeOutcome

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		probeCtx, probeCancel := context.WithTimeout(reqCtx, 1500*time.Millisecond)
		defer probeCancel()
		baseline = probeGetOutcome(probeCtx, client, originBase+baselinePath, false)
	}()

	for i, p := range paths {
		wg.Add(1)
		go func(idx int, path string) {
			defer wg.Done()
			probeCtx, probeCancel := context.WithTimeout(reqCtx, 1500*time.Millisecond)
			defer probeCancel()
			outcomes[idx] = probeGetOutcome(probeCtx, client, originBase+path, path == "/robots.txt")
		}(i, p)
	}
	wg.Wait()

	probePaths := make(map[string]int, len(paths))
	probeExists := make(map[string]bool, len(paths))
	var robotsPaths []string
	for i, p := range paths {
		res := outcomes[i]
		probePaths[p] = res.status
		exists := isExistingProbeStatus(res.status) && !matchesProbeBaseline(res, baseline)
		probeExists[p] = exists
		if p == "/robots.txt" && exists && res.status == http.StatusOK && res.contentType == "text/plain" {
			robotsPaths = parseRobotsPaths(res.body, 10)
		}
	}
	return probePaths, probeExists, robotsPaths
}

func probeGetOutcome(ctx context.Context, client *http.Client, target string, keepBody bool) probeOutcome {
	reqGet, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return probeOutcome{}
	}
	respGet, err := client.Do(reqGet)
	if err != nil {
		return probeOutcome{}
	}
	bodyBytes, _ := io.ReadAll(io.LimitReader(respGet.Body, 64<<10))
	respGet.Body.Close()
	ct := normalizeMediaType(respGet.Header.Get("Content-Type"))
	out := probeOutcome{
		status:      respGet.StatusCode,
		contentType: ct,
		sizeBucket:  bodySizeBucket(len(bodyBytes)),
		bodyLen:     len(bodyBytes),
	}
	if keepBody && respGet.StatusCode == http.StatusOK && ct == "text/plain" {
		out.body = string(bodyBytes)
	}
	return out
}

type fpTaskRun struct {
	done      chan struct{}
	startedAt time.Time
}

var (
	fpInflightMu sync.Mutex
	fpInflight   = map[string]*fpTaskRun{}
)

func (s *Server) fpInflightKey(t *Task) string {
	if s == nil || t == nil {
		return ""
	}
	return fmt.Sprintf("%p:%s", s, t.ID)
}

func (s *Server) clearFingerprintTask(t *Task) {
	key := s.fpInflightKey(t)
	if key == "" {
		return
	}
	fpInflightMu.Lock()
	delete(fpInflight, key)
	fpInflightMu.Unlock()
}

func (s *Server) fingerprintTaskAsync(t *Task, seedText string) <-chan struct{} {
	closed := make(chan struct{})
	close(closed)
	if s == nil || t == nil || s.ctx == nil || s.ctx.Err() != nil {
		return closed
	}
	urlStr := firstGoalURL(seedText)
	if urlStr == "" {
		urlStr = firstGoalURL(t.Goal + " " + t.Description)
	}
	if urlStr == "" {
		return closed
	}
	key := s.fpInflightKey(t)
	fpInflightMu.Lock()
	if existing := fpInflight[key]; existing != nil {
		fpInflightMu.Unlock()
		return existing.done
	}
	if len(fpInflight) > 32 {
		cutoff := time.Now().Add(-5 * time.Minute)
		for k, v := range fpInflight {
			if v.startedAt.Before(cutoff) {
				delete(fpInflight, k)
			}
		}
	}
	entry := &fpTaskRun{done: make(chan struct{}), startedAt: time.Now()}
	fpInflight[key] = entry
	fpInflightMu.Unlock()

	go func() {
		defer close(entry.done)
		if _, _, err := s.FingerprintTarget(s.ctx, t, urlStr); err != nil {
			log.Printf("[fingerprint] task %s (%q): %v", t.ID, urlStr, err)
		}
	}()
	return entry.done
}

func waitFingerprintDone(ctx context.Context, done <-chan struct{}, maxWait time.Duration) {
	if done == nil || maxWait <= 0 {
		return
	}
	select {
	case <-done:
		return
	default:
	}
	timer := time.NewTimer(maxWait)
	defer timer.Stop()
	select {
	case <-done:
	case <-ctx.Done():
	case <-timer.C:
	}
}
