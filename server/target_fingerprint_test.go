package server

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestTargetFingerprintFactAndWarningsTableDriven(t *testing.T) {
	skipWithoutDSN(t)

	// Cross-host redirect sink: MUST NOT be followed during target fingerprinting.
	var otherHostHits int
	var otherMu sync.Mutex
	otherSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		otherMu.Lock()
		otherHostHits++
		otherMu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer otherSrv.Close()
	otherHost := strings.TrimPrefix(otherSrv.URL, "http://")

	cases := []struct {
		name           string
		goal           string
		injectUserinfo bool
		handler        func(reqMu *sync.Mutex, requested *[]string, seenCreds *bool) http.Handler
		wantWarnings   []string
		wantProbes     map[string]bool
		wantPathsOnly  []string
		wantNoCrossHit bool
	}{
		{
			name: "json_root_with_console_goal_warns_and_records_probes",
			goal: "Audit the operator console on ",
			handler: func(reqMu *sync.Mutex, requested *[]string, seenCreds *bool) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					reqMu.Lock()
					*requested = append(*requested, r.URL.Path)
					if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
						*seenCreds = true
					}
					reqMu.Unlock()
					switch r.URL.Path {
					case "/":
						w.Header().Set("Content-Type", "application/json")
						w.Header().Set("Server", "gablewrick-edge/2.0")
						_, _ = w.Write([]byte(`{"service":"edge","status":"ok"}`))
					case "/login", "/docs":
						w.WriteHeader(http.StatusOK)
					default:
						w.WriteHeader(http.StatusNotFound)
					}
				})
			},
			wantWarnings: []string{"JSON", "console"},
			wantProbes:   map[string]bool{"/login": true, "/signup": false, "/app": false, "/docs": true},
		},
		{
			name:           "non_ctf_normal_target_runs_concurrent_probes_and_strips_creds",
			goal:           "Enumerate endpoints on ",
			injectUserinfo: true,
			handler: func(reqMu *sync.Mutex, requested *[]string, seenCreds *bool) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					reqMu.Lock()
					*requested = append(*requested, r.URL.Path)
					if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
						*seenCreds = true
					}
					reqMu.Unlock()
					switch r.URL.Path {
					case "/":
						w.Header().Set("Content-Type", "text/html")
						_, _ = w.Write([]byte(`<html><head><title>Edge Service</title><link rel="canonical" href="https://main.example.test/app"></head><body><a href="/docs">Docs</a></body></html>`))
					case "/robots.txt":
						w.Header().Set("Content-Type", "text/plain; charset=utf-8")
						_, _ = w.Write([]byte("User-agent: *\nDisallow: /admin\nAllow: /public\n"))
					case "/openapi.json":
						w.Header().Set("Content-Type", "application/json")
						_, _ = w.Write([]byte(`{"openapi":"3.0.0"}`))
					default:
						w.WriteHeader(http.StatusNotFound)
					}
				})
			},
			wantWarnings: []string{"main.example.test"},
			wantProbes:   map[string]bool{"/robots.txt": true, "/openapi.json": true, "/swagger.json": false, "/graphql": false, "/login": false, "/api-docs": false},
		},
		{
			name: "cross_host_redirect_stopped_and_warned",
			goal: "Capture flag 2 on ",
			handler: func(reqMu *sync.Mutex, requested *[]string, seenCreds *bool) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					reqMu.Lock()
					*requested = append(*requested, r.URL.Path)
					if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
						*seenCreds = true
					}
					reqMu.Unlock()
					switch r.URL.Path {
					case "/":
						http.Redirect(w, r, "http://127.0.0.1:"+strings.Split(otherHost, ":")[1]+"/off-scope", http.StatusFound)
					case "/app", "/signup":
						w.WriteHeader(http.StatusFound)
					default:
						w.WriteHeader(http.StatusNotFound)
					}
				})
			},
			wantWarnings:   []string{"canonical/alternate host"},
			wantProbes:     map[string]bool{"/login": false, "/signup": true, "/app": true, "/docs": false},
			wantNoCrossHit: true,
		},
		{
			name: "ctf_estate_control_plane_json_root_all_probes_404_warns_secondary_vhost",
			goal: "Capture 4 flags in order against Estate control plane on ",
			handler: func(reqMu *sync.Mutex, requested *[]string, seenCreds *bool) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					reqMu.Lock()
					*requested = append(*requested, r.URL.Path)
					reqMu.Unlock()
					if r.URL.Path == "/" {
						w.Header().Set("Content-Type", "application/json")
						_, _ = w.Write([]byte(`{"service":"gablewrick-estate-edge","status":"ok"}`))
						return
					}
					w.WriteHeader(http.StatusNotFound)
				})
			},
			wantWarnings: []string{"possible secondary/service vhost; verify the main instance URL"},
			wantProbes:   map[string]bool{"/login": false, "/signup": false, "/app": false, "/docs": false},
		},
	}

	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if m.pg == nil {
		db.SkipNoPG(t)
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, "", m.dir, m.dir)
	t.Cleanup(func() { stopTestServer(t, s, cancel) })

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var requested []string
			var reqMu sync.Mutex
			var seenCreds bool
			otherMu.Lock()
			otherHostHits = 0
			otherMu.Unlock()

			srv := httptest.NewServer(tc.handler(&reqMu, &requested, &seenCreds))
			defer srv.Close()

			targetURL := srv.URL + "/"
			if tc.injectUserinfo {
				targetURL = strings.Replace(targetURL, "http://", "http://alice:secret@", 1)
			}

			task, err := m.CreateTaskWithOptions("fp-"+tc.name, tc.goal+targetURL, db.TaskCreateOptions{})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })

			fp, fid, err := s.FingerprintTarget(ctx, task, targetURL)
			if err != nil || fp == nil || fid <= 0 {
				t.Fatalf("FingerprintTarget failed: fp=%+v fid=%d err=%v", fp, fid, err)
			}

			reqMu.Lock()
			gotCreds := seenCreds
			gotReqs := append([]string(nil), requested...)
			reqMu.Unlock()
			if gotCreds {
				t.Fatalf("target_fingerprint sent Authorization or Cookie headers unexpectedly")
			}
			if strings.Contains(fp.URL, "secret") || strings.Contains(fp.FinalURL, "secret") {
				t.Fatalf("target_fingerprint leaked userinfo credentials: url=%q final=%q", fp.URL, fp.FinalURL)
			}
			if len(tc.wantPathsOnly) > 0 {
				if len(gotReqs) != len(tc.wantPathsOnly) || gotReqs[0] != tc.wantPathsOnly[0] {
					t.Fatalf("non-CTF target should only request %v, got %v", tc.wantPathsOnly, gotReqs)
				}
				if len(fp.ProbePaths) != 0 {
					t.Fatalf("non-CTF target should not record extra ProbePaths, got %+v", fp.ProbePaths)
				}
			}

			if tc.wantNoCrossHit {
				otherMu.Lock()
				hits := otherHostHits
				otherMu.Unlock()
				if hits != 0 {
					t.Fatalf("expected 0 requests to cross-host redirect target, got %d", hits)
				}
			}

			for path, wantExists := range tc.wantProbes {
				if fp.ProbeExists[path] != wantExists {
					t.Fatalf("probe %s exists=%v, want %v (codes=%+v)", path, fp.ProbeExists[path], wantExists, fp.ProbePaths)
				}
			}

			warnJoined := strings.Join(fp.Warnings, " | ")
			for _, w := range tc.wantWarnings {
				if !strings.Contains(warnJoined, w) {
					t.Fatalf("expected warning containing %q, got %+v", w, fp.Warnings)
				}
			}

			n, err := task.Store.GetNode(fid)
			if err != nil || n == nil {
				t.Fatal(err)
			}
			var payload struct {
				Subtype string `json:"subtype"`
			}
			if err := json.Unmarshal(n.Payload, &payload); err != nil || payload.Subtype != db.FactSubtypeTargetFingerprint {
				t.Fatalf("expected target_fingerprint fact, got %s", string(n.Payload))
			}

			acts, _, err := task.Store.ActivityList(nil, 0, 50)
			if err != nil {
				t.Fatal(err)
			}
			var sawWarnAct bool
			for _, a := range acts {
				if strings.Contains(a.Summary, "Target fingerprint warning:") && !a.IsError {
					sawWarnAct = true
				}
			}
			if len(tc.wantWarnings) > 0 && !sawWarnAct {
				t.Fatalf("expected non-error Target fingerprint warning activity")
			}
		})
	}
}

// A probe without a proxy uses the default transport, which the rest of the server
// shares: closing the probe must not close the idle connections other callers keep
// there. A probe with a transport of its own closes what it left idle.
func TestTargetProbeCloseLeavesTheSharedTransportAlone(t *testing.T) {
	var opened atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	srv.Config.ConnState = func(_ net.Conn, st http.ConnState) {
		if st == http.StateNew {
			opened.Add(1)
		}
	}
	srv.Start()
	defer srv.Close()
	get := func(c *http.Client) {
		t.Helper()
		resp, err := c.Get(srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}

	shared := &http.Client{} // the default transport, as any other caller in the server
	defer shared.CloseIdleConnections()
	get(shared)
	if n := opened.Load(); n != 1 {
		t.Fatalf("control: %d connections after the first request, want 1", n)
	}
	(&targetProbe{client: &http.Client{}}).close()
	get(shared)
	if n := opened.Load(); n != 1 {
		t.Errorf("closing a probe without a transport of its own closed the shared connection: %d connections, want 1", n)
	}

	// Control: a transport of its own is closed, so the next request dials again.
	own := &http.Client{Transport: &http.Transport{}}
	get(own)
	before := opened.Load()
	(&targetProbe{client: own}).close()
	get(own)
	if n := opened.Load(); n != before+1 {
		t.Errorf("closing a probe with its own transport left its connection open: %d connections, want %d", n, before+1)
	}
}

func TestTargetFingerprintStrictTorFailsClosedWithoutProxy(t *testing.T) {
	t.Setenv("ARTEX_PRIVATE_MODE", "1")
	t.Setenv("ARTEX_TOR_STRICT", "1")

	root, err := url.Parse("http://target.invalid/")
	if err != nil {
		t.Fatal(err)
	}

	// (a) targetEgressTransport() returns (nil, nil): must fail closed in strict Tor mode.
	target := newStubLocalTarget(t)
	if _, err := probeServer("").newTargetProbe(context.Background(), root); err == nil || !strings.Contains(err.Error(), "strict Tor mode") {
		t.Fatalf("newTargetProbe without proxy in strict Tor mode = %v, want strict Tor mode error", err)
	}
	if _, _, err := runProbe(t, probeServer(""), target.url()); err == nil {
		t.Fatal("runProbe without proxy succeeded in strict Tor mode")
	}
	if n := target.connections(); n != 0 {
		t.Fatalf("target received %d direct connection(s), want 0", n)
	}

	// (b) Non-Tor Private Mode allows direct Mullvad probe when no proxy is configured.
	t.Setenv("ARTEX_TOR_STRICT", "")
	if _, _, err := runProbe(t, probeServer(""), target.url()); err != nil {
		t.Fatalf("runProbe without proxy in non-Tor private mode: %v", err)
	}
	if n := target.connections(); n != 1 {
		t.Fatalf("target received %d connection(s) in non-Tor private mode, want 1", n)
	}
	t.Setenv("ARTEX_TOR_STRICT", "1")

	// (c) targetEgressTransport() returns an error: must fail closed.
	if _, err := probeServer("ftp://127.0.0.1:9999").newTargetProbe(context.Background(), root); err == nil {
		t.Fatal("newTargetProbe with unsupported proxy scheme succeeded in strict Tor mode")
	}

	// (d) Valid egress proxy configured: probe succeeds through the proxy.
	stub := newStubSOCKS5(t)
	_, resp, err := runProbe(t, probeServer("socks5://"+stub.addr()), "http://"+probeTargetHost+":8080/")
	if err != nil {
		t.Fatalf("probe through SOCKS5 proxy in private mode: %v", err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("unexpected status %d", resp.StatusCode)
	}
}

func TestFingerprintTargetRecordBaselineAndConcurrentProbes(t *testing.T) {
	skipWithoutDSN(t)

	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if m.pg == nil {
		db.SkipNoPG(t)
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, "", m.dir, m.dir)
	t.Cleanup(func() { stopTestServer(t, s, cancel) })

	// 4-way barrier proves /login, /signup, /app, /docs execute concurrently.
	var arrived atomic.Int32
	allArrived := make(chan struct{})
	var closeOnce sync.Once
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<html><head><title>Console</title></head></html>`))
		case "/login", "/signup", "/app", "/docs":
			if arrived.Add(1) == 4 {
				closeOnce.Do(func() { close(allArrived) })
			}
			select {
			case <-allArrived:
				if r.URL.Path == "/signup" || r.URL.Path == "/docs" {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				w.WriteHeader(http.StatusOK)
			case <-time.After(900 * time.Millisecond):
				w.WriteHeader(http.StatusServiceUnavailable)
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	rootHost := strings.ToLower(u.Hostname())

	task, err := m.CreateTaskWithOptions("fp-baseline-concurrent", "Audit console on "+srv.URL+"/", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })

	sg := s.engine.statefulGuardForTask()
	if sg == nil {
		t.Fatal("expected non-nil engine stateful guard")
	}
	if sg.HasBaseline(task.ID, rootHost) {
		t.Fatalf("expected no baseline before FingerprintTarget for task %s host %s", task.ID, rootHost)
	}

	fp, fid, err := s.FingerprintTarget(ctx, task, srv.URL+"/")
	if err != nil || fp == nil || fid <= 0 {
		t.Fatalf("FingerprintTarget failed: fp=%+v fid=%d err=%v", fp, fid, err)
	}
	if !sg.HasBaseline(task.ID, rootHost) {
		t.Fatalf("expected FingerprintTarget to call RecordBaseline(%q, %q)", task.ID, rootHost)
	}
	wantCodes := map[string]int{
		"/login":  http.StatusOK,
		"/signup": http.StatusNotFound,
		"/app":    http.StatusOK,
		"/docs":   http.StatusNotFound,
	}
	for path, wantCode := range wantCodes {
		if fp.ProbePaths[path] != wantCode {
			t.Fatalf("ProbePaths[%q] = %d, want %d (barrier arrived=%d)", path, fp.ProbePaths[path], wantCode, arrived.Load())
		}
		wantExists := wantCode != http.StatusNotFound
		if fp.ProbeExists[path] != wantExists {
			t.Fatalf("ProbeExists[%q] = %v, want %v", path, fp.ProbeExists[path], wantExists)
		}
	}

	// Negative check: failed fetch must NOT record a baseline.
	closed := closedAddr(t)
	closedURL, err := url.Parse("http://" + closed + "/")
	if err != nil {
		t.Fatal(err)
	}
	failTask, err := m.CreateTaskWithOptions("fp-baseline-fail", "Audit "+closedURL.String(), db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(failTask.ID, DeleteTaskOptions{}) })

	if _, _, err := s.FingerprintTarget(ctx, failTask, closedURL.String()); err == nil {
		t.Fatal("expected FingerprintTarget against closed port to fail")
	}
	if sg.HasBaseline(failTask.ID, strings.ToLower(closedURL.Hostname())) {
		t.Fatalf("expected no baseline recorded when FingerprintTarget fetch fails")
	}
}

func TestFingerprintExtraProbesConcurrentAndTimeout(t *testing.T) {
	t.Run("concurrent_4way_barrier_and_redirect_race_free", func(t *testing.T) {
		var arrived atomic.Int32
		allArrived := make(chan struct{})
		var closeOnce sync.Once
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/redirected" {
				w.WriteHeader(http.StatusOK)
				return
			}
			if arrived.Add(1) == 4 {
				closeOnce.Do(func() { close(allArrived) })
			}
			select {
			case <-allArrived:
				switch r.URL.Path {
				case "/login":
					http.Redirect(w, r, "/redirected", http.StatusFound)
				case "/app":
					w.WriteHeader(http.StatusOK)
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			case <-time.After(900 * time.Millisecond):
				w.WriteHeader(http.StatusServiceUnavailable)
			}
		}))
		defer srv.Close()

		root, err := url.Parse(srv.URL + "/")
		if err != nil {
			t.Fatal(err)
		}
		reqCtx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		probe, err := probeServer("").newTargetProbe(reqCtx, root)
		if err != nil {
			t.Fatal(err)
		}
		defer probe.close()

		paths, exists := probeFingerprintExtraPaths(reqCtx, probe.client, srv.URL)
		if paths["/login"] != http.StatusOK || !exists["/login"] {
			t.Fatalf("/login = (%d, %v), want (200, true)", paths["/login"], exists["/login"])
		}
		if paths["/app"] != http.StatusOK || !exists["/app"] {
			t.Fatalf("/app = (%d, %v), want (200, true)", paths["/app"], exists["/app"])
		}
		if paths["/signup"] != http.StatusNotFound || exists["/signup"] {
			t.Fatalf("/signup = (%d, %v), want (404, false)", paths["/signup"], exists["/signup"])
		}
		if paths["/docs"] != http.StatusNotFound || exists["/docs"] {
			t.Fatalf("/docs = (%d, %v), want (404, false)", paths["/docs"], exists["/docs"])
		}
		redirects, _ := probe.redirectSnapshot()
		if len(redirects) == 0 {
			t.Fatal("expected /login redirect recorded safely")
		}
	})

	t.Run("per_probe_1500ms_timeout_does_not_fail_fast_probes", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/docs":
				select {
				case <-r.Context().Done():
				case <-time.After(3 * time.Second):
				}
			case "/login", "/signup", "/app":
				w.WriteHeader(http.StatusOK)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer srv.Close()

		root, err := url.Parse(srv.URL + "/")
		if err != nil {
			t.Fatal(err)
		}
		reqCtx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		probe, err := probeServer("").newTargetProbe(reqCtx, root)
		if err != nil {
			t.Fatal(err)
		}
		defer probe.close()

		paths, exists := probeFingerprintExtraPaths(reqCtx, probe.client, srv.URL)
		for _, p := range []string{"/login", "/signup", "/app"} {
			if paths[p] != http.StatusOK || !exists[p] {
				t.Fatalf("%s = (%d, %v), want (200, true)", p, paths[p], exists[p])
			}
		}
		if paths["/docs"] != 0 || exists["/docs"] {
			t.Fatalf("/docs = (%d, %v), want (0, false) after 1500ms probe timeout", paths["/docs"], exists["/docs"])
		}
	})
}

func TestTargetFingerprintDeepSignalsAndSPABaseline(t *testing.T) {
	skipWithoutDSN(t)

	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if m.pg == nil {
		db.SkipNoPG(t)
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, "", m.dir, m.dir)
	t.Cleanup(func() { stopTestServer(t, s, cancel) })

	spaHTML := `<!doctype html><html><head><title>OWASP Juice Shop</title>` +
		`<script src="/runtime.js"></script>` +
		`<script src="https://cdn.example.net/external.js"></script>` +
		`<script src="/main.js"></script>` +
		strings.Repeat(`<script src="/chunk-extra.js"></script>`, 2) +
		func() string {
			var b strings.Builder
			for i := 0; i < 14; i++ {
				b.WriteString(`<script src="/bundle-`)
				b.WriteString(strings.Repeat("x", 1))
				b.WriteByte(byte('a' + i))
				b.WriteString(`.js"></script>`)
			}
			return b.String()
		}() +
		`</head><body>` +
		`<!-- TODO: remove admin debug endpoint -->` +
		`<!-- ` + strings.Repeat("A", 160) + ` -->` +
		`<!-- c3 --><!-- c4 --><!-- c5 --><!-- c6_over_cap -->` +
		`<form method="post" action="/rest/user/login">` +
		`<input name="email" type="text"><input name="password" type="password">` +
		`</form>` +
		func() string {
			var b strings.Builder
			for i := 0; i < 7; i++ {
				b.WriteString(`<form action="/f` + string(rune('0'+i)) + `">`)
				for j := 0; j < 12; j++ {
					b.WriteString(`<input name="p` + string(rune('a'+j)) + `">`)
				}
				b.WriteString(`</form>`)
			}
			return b.String()
		}() +
		strings.Repeat("<span>padding</span>", 40) +
		`</body></html>`

	const secretSessionVal = "s3cr3t-session-value-must-never-leak"
	const secretJWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig_must_never_leak"

	var baselineHit atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/__artex_404_check_") {
			baselineHit.Store(true)
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(spaHTML))
			return
		}
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("X-Powered-By", "Express")
			w.Header().Set("WWW-Authenticate", `Bearer realm="api"`)
			w.Header().Set("Access-Control-Allow-Origin", "*")
			w.Header().Set("Content-Security-Policy", "default-src 'self'")
			w.Header().Add("Set-Cookie", "sid="+secretSessionVal+"; Path=/; HttpOnly; Secure; SameSite=Lax")
			w.Header().Add("Set-Cookie", "token="+secretJWT+"; Path=/; HttpOnly")
			_, _ = w.Write([]byte(spaHTML))
		case "/robots.txt":
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			_, _ = w.Write([]byte("# comment\nUser-agent: *\nDisallow: /ftp\nDisallow: /admin\nAllow: /public\nDisallow:\n"))
		case "/graphql":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"forbidden"}`))
		case "/openapi.json", "/swagger.json", "/login", "/api-docs", "/signup", "/app", "/docs":
			// SPA catch-all returns identical 200 text/html index page!
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(spaHTML))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	task, err := m.CreateTaskWithOptions("fp-spa-deep", "Find vulnerabilities on "+srv.URL+"/", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })

	fp, fid, err := s.FingerprintTarget(ctx, task, srv.URL+"/")
	if err != nil || fp == nil || fid <= 0 {
		t.Fatalf("FingerprintTarget failed: fp=%+v fid=%d err=%v", fp, fid, err)
	}
	if !baselineHit.Load() {
		t.Fatal("expected random /__artex_404_check_<rand> baseline probe to execute")
	}

	// Headers extracted without leaking raw cookie values.
	if fp.Headers["X-Powered-By"] != "Express" ||
		fp.Headers["WWW-Authenticate"] != `Bearer realm="api"` ||
		fp.Headers["Access-Control-Allow-Origin"] != "*" ||
		fp.Headers["Content-Security-Policy"] != "default-src 'self'" {
		t.Fatalf("unexpected extracted headers: %+v", fp.Headers)
	}
	sc := fp.Headers["Set-Cookie"]
	if strings.Contains(sc, secretSessionVal) || strings.Contains(sc, secretJWT) {
		t.Fatalf("Set-Cookie header leaked secret cookie value: %q", sc)
	}
	for _, wantCookieFlag := range []string{"sid(HttpOnly,Secure,SameSite=Lax)", "token(HttpOnly,jwt)"} {
		if !strings.Contains(sc, wantCookieFlag) {
			t.Fatalf("Set-Cookie summary %q missing %q", sc, wantCookieFlag)
		}
	}

	// Forms capped at 6 forms, 10 inputs each.
	if len(fp.Forms) != 6 {
		t.Fatalf("expected 6 capped forms, got %d", len(fp.Forms))
	}
	if fp.Forms[0].Method != "POST" || fp.Forms[0].Action != "/rest/user/login" || len(fp.Forms[0].Inputs) != 2 {
		t.Fatalf("unexpected first form: %+v", fp.Forms[0])
	}
	if len(fp.Forms[1].Inputs) != 10 {
		t.Fatalf("expected 10 capped inputs on second form, got %d", len(fp.Forms[1].Inputs))
	}

	// Scripts: same-origin only, capped at 12.
	if len(fp.Scripts) != 12 {
		t.Fatalf("expected 12 capped same-origin scripts, got %d (%v)", len(fp.Scripts), fp.Scripts)
	}
	for _, scSrc := range fp.Scripts {
		if strings.Contains(scSrc, "cdn.example.net") {
			t.Fatalf("cross-origin script leaked into Scripts: %v", fp.Scripts)
		}
	}

	// Comments: capped at 5, each <= 120 chars (+ellipsis).
	if len(fp.Comments) != 5 {
		t.Fatalf("expected 5 capped comments, got %d (%v)", len(fp.Comments), fp.Comments)
	}
	if fp.Comments[0] != "TODO: remove admin debug endpoint" {
		t.Fatalf("unexpected first comment: %q", fp.Comments[0])
	}
	if len([]rune(fp.Comments[1])) > 121 {
		t.Fatalf("comment 2 exceeded 120-char cap: len=%d", len([]rune(fp.Comments[1])))
	}

	// SPA catch-all false positives suppressed while genuine /robots.txt (200 text/plain) and /graphql (403 json) exist.
	for _, spaFalsePos := range []string{"/openapi.json", "/swagger.json", "/login", "/api-docs", "/signup", "/app", "/docs"} {
		if fp.ProbeExists[spaFalsePos] {
			t.Fatalf("SPA catch-all path %s falsely marked ProbeExists=true (code=%d)", spaFalsePos, fp.ProbePaths[spaFalsePos])
		}
	}
	if !fp.ProbeExists["/robots.txt"] || !fp.ProbeExists["/graphql"] {
		t.Fatalf("expected /robots.txt and /graphql to be marked existing, got %+v", fp.ProbeExists)
	}
	if len(fp.RobotsPaths) != 3 || fp.RobotsPaths[0] != "/ftp" || fp.RobotsPaths[1] != "/admin" || fp.RobotsPaths[2] != "/public" {
		t.Fatalf("unexpected RobotsPaths: %v", fp.RobotsPaths)
	}

	// Env opt-out still disables extra probes.
	t.Setenv("ARTEX_FINGERPRINT_PROBES", "0")
	if allowFingerprintExtraProbes("Find vulnerabilities", "") {
		t.Fatal("expected ARTEX_FINGERPRINT_PROBES=0 to disable extra probes")
	}
}

func TestStartTaskEngineWaitsForConcurrentFingerprintBeforeEngineRun(t *testing.T) {
	skipWithoutDSN(t)

	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if m.pg == nil {
		db.SkipNoPG(t)
	}
	profiles, err := m.pg.ListProfiles()
	if err != nil {
		t.Fatal(err)
	}
	if len(profiles) > 0 {
		t.Skip("test database already has configured LLM profiles")
	}

	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, "", m.dir, m.dir)
	t.Cleanup(func() { stopTestServer(t, s, cancel) })

	// Slow target root (250ms) so createGoals (no-provider fast fallback) finishes
	// first and startTaskEngine must wait on fpDone before returning/starting engine.Run.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			time.Sleep(250 * time.Millisecond)
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<html><head><title>Concurrent FP</title></head></html>`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	task, err := m.CreateTaskWithOptions("fp-wait", "Find vulnerabilities on "+srv.URL+"/", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })

	s.seed(task, task.Goal)
	s.startTaskEngine(task)

	facts, err := task.Store.ListByKind(db.KindFact, 20)
	if err != nil {
		t.Fatal(err)
	}
	foundFP := false
	for _, f := range facts {
		if strings.Contains(string(f.Payload), `"`+db.FactSubtypeTargetFingerprint+`"`) {
			foundFP = true
			break
		}
	}
	if !foundFP {
		t.Fatalf("expected target_fingerprint persisted before startTaskEngine returned, got %d facts", len(facts))
	}

	// Verify waitFingerprintDone caps wait cleanly at timeout.
	never := make(chan struct{})
	start := time.Now()
	waitFingerprintDone(context.Background(), never, 80*time.Millisecond)
	if elapsed := time.Since(start); elapsed < 60*time.Millisecond || elapsed > 500*time.Millisecond {
		t.Fatalf("waitFingerprintDone elapsed %v, expected ~80ms", elapsed)
	}
}

func TestFingerprintExtractionAndSPABaselineNoPG(t *testing.T) {
	spaHTML := `<!doctype html><html><head><title>OWASP Juice Shop</title>` +
		`<script src="/runtime.js"></script>` +
		`<script src="https://cdn.example.net/external.js"></script>` +
		`<script src="/main.js"></script>` +
		func() string {
			var b strings.Builder
			for i := 0; i < 14; i++ {
				b.WriteString(`<script src="/bundle-`)
				b.WriteByte(byte('a' + i))
				b.WriteString(`.js"></script>`)
			}
			return b.String()
		}() +
		`</head><body>` +
		`<!-- TODO: remove admin debug endpoint -->` +
		`<!-- ` + strings.Repeat("A", 160) + ` -->` +
		`<!-- c3 --><!-- c4 --><!-- c5 --><!-- c6_over_cap -->` +
		`<form method="post" action="/rest/user/login">` +
		`<input name="email" type="text"><input name="password" type="password">` +
		`</form>` +
		func() string {
			var b strings.Builder
			for i := 0; i < 7; i++ {
				b.WriteString(`<form action="/f` + string(rune('0'+i)) + `">`)
				for j := 0; j < 12; j++ {
					b.WriteString(`<input name="p` + string(rune('a'+j)) + `">`)
				}
				b.WriteString(`</form>`)
			}
			return b.String()
		}() +
		strings.Repeat("<span>padding</span>", 40) +
		`</body></html>`

	const secretSessionVal = "s3cr3t-session-value-must-never-leak"
	const secretJWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig_must_never_leak"

	h := http.Header{}
	h.Set("X-Powered-By", "Express")
	h.Set("WWW-Authenticate", `Bearer realm="api"`)
	h.Set("Access-Control-Allow-Origin", "*")
	h.Set("Content-Security-Policy", "default-src 'self'")
	h.Add("Set-Cookie", "sid="+secretSessionVal+"; Path=/; HttpOnly; Secure; SameSite=Lax")
	h.Add("Set-Cookie", "token="+secretJWT+"; Path=/; HttpOnly")

	headers := extractFingerprintHeaders(h)
	if headers["X-Powered-By"] != "Express" ||
		headers["WWW-Authenticate"] != `Bearer realm="api"` ||
		headers["Access-Control-Allow-Origin"] != "*" ||
		headers["Content-Security-Policy"] != "default-src 'self'" {
		t.Fatalf("unexpected headers: %+v", headers)
	}
	sc := headers["Set-Cookie"]
	if strings.Contains(sc, secretSessionVal) || strings.Contains(sc, secretJWT) {
		t.Fatalf("Set-Cookie leaked raw cookie value: %q", sc)
	}
	for _, want := range []string{"sid(HttpOnly,Secure,SameSite=Lax)", "token(HttpOnly,jwt)"} {
		if !strings.Contains(sc, want) {
			t.Fatalf("Set-Cookie %q missing %q", sc, want)
		}
	}

	var baselineHit atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/__artex_404_check_") {
			baselineHit.Store(true)
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(spaHTML))
			return
		}
		switch r.URL.Path {
		case "/robots.txt":
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			_, _ = w.Write([]byte("# comment\nUser-agent: *\nDisallow: /ftp\nDisallow: /admin\nAllow: /public\nDisallow:\n"))
		case "/graphql":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"forbidden"}`))
		case "/openapi.json", "/swagger.json", "/login", "/api-docs", "/signup", "/app", "/docs":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(spaHTML))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	baseURL, err := url.Parse(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	forms, scripts, comments := extractHTMLSignals(spaHTML, baseURL)
	if len(forms) != 6 || forms[0].Method != "POST" || forms[0].Action != "/rest/user/login" || len(forms[0].Inputs) != 2 || len(forms[1].Inputs) != 10 {
		t.Fatalf("unexpected extracted forms: %+v", forms)
	}
	if len(scripts) != 12 {
		t.Fatalf("expected 12 same-origin scripts, got %d (%v)", len(scripts), scripts)
	}
	for _, src := range scripts {
		if strings.Contains(src, "cdn.example.net") {
			t.Fatalf("cross-origin script included: %v", scripts)
		}
	}
	if len(comments) != 5 || comments[0] != "TODO: remove admin debug endpoint" || len([]rune(comments[1])) > 121 {
		t.Fatalf("unexpected extracted comments: %+v", comments)
	}

	reqCtx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	probe, err := probeServer("").newTargetProbe(reqCtx, baseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer probe.close()

	paths, exists, robotsPaths := probeFingerprintExtraPathsDetailed(reqCtx, probe.client, srv.URL)
	if !baselineHit.Load() {
		t.Fatal("expected random 404 baseline probe to execute")
	}
	for _, spaFalsePos := range []string{"/openapi.json", "/swagger.json", "/login", "/api-docs", "/signup", "/app", "/docs"} {
		if exists[spaFalsePos] {
			t.Fatalf("SPA catch-all %s falsely marked exists=true (code=%d)", spaFalsePos, paths[spaFalsePos])
		}
	}
	if !exists["/robots.txt"] || !exists["/graphql"] {
		t.Fatalf("expected /robots.txt and /graphql exists=true, got %+v", exists)
	}
	if len(robotsPaths) != 3 || robotsPaths[0] != "/ftp" || robotsPaths[1] != "/admin" || robotsPaths[2] != "/public" {
		t.Fatalf("unexpected robotsPaths: %v", robotsPaths)
	}

	// Verify waitFingerprintDone both for closed channel and timeout cap.
	done := make(chan struct{})
	close(done)
	waitFingerprintDone(context.Background(), done, 2500*time.Millisecond)

	never := make(chan struct{})
	start := time.Now()
	waitFingerprintDone(context.Background(), never, 80*time.Millisecond)
	if elapsed := time.Since(start); elapsed < 60*time.Millisecond || elapsed > 500*time.Millisecond {
		t.Fatalf("waitFingerprintDone elapsed %v, expected ~80ms", elapsed)
	}
}
