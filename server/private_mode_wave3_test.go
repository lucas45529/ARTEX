package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

func TestPrivateModeWave3StudioTextStrictRefusesRemoteAndSkipsDNS(t *testing.T) {
	var lookupCalls atomic.Int32
	s := &Server{
		privateMode: true,
		modelLookupIP: func(_ context.Context, _ string) ([]netip.Addr, error) {
			lookupCalls.Add(1)
			return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
		},
	}

	base := s.studioTextBase("https://studio.example/v1")
	p := studioTextFixture(base)
	pin := studioTextFixturePin(base)

	for _, envKey := range []string{"ARTEX_PRIVATE_MODE", "ARTEX_TOR_STRICT"} {
		t.Run(envKey, func(t *testing.T) {
			t.Setenv("ARTEX_PRIVATE_MODE", "")
			t.Setenv("ARTEX_TOR_STRICT", "")
			t.Setenv(envKey, "1")
			t.Setenv(studioTextEndpointEnv, "https://studio.example/v1")
			lookupCalls.Store(0)

			opts, err := s.studioTextProfileList(pin, []*db.LLMProfile{p}, func(int64) (*db.LLMProfile, error) {
				return p, nil
			})
			if err != nil {
				t.Fatal(err)
			}
			if len(opts) != 0 {
				t.Fatalf("studioTextProfileList returned %d remote profiles in %s=1, want 0", len(opts), envKey)
			}

			w := runStudioText(t, s, studioFixtureBody, func(int64) (*db.LLMProfile, error) { return p, nil })
			if w.Code != http.StatusForbidden {
				t.Fatalf("serveStudioText status = %d, want 403: %s", w.Code, w.Body.String())
			}
			if lookupCalls.Load() != 0 {
				t.Fatalf("local DNS called %d time(s) for remote studio text in %s=1, want 0", lookupCalls.Load(), envKey)
			}
		})
	}

	// Loopback studio endpoint works in strict Tor mode with skipDNS=true.
	t.Setenv("ARTEX_PRIVATE_MODE", "")
	t.Setenv("ARTEX_TOR_STRICT", "1")
	lookupCalls.Store(0)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"Loopback OK"},"finish_reason":"stop"}]}`))
	}))
	defer upstream.Close()
	sLoop := &Server{
		allowLoopbackModels: true,
		modelLookupIP:       s.modelLookupIP,
	}
	t.Setenv(studioTextEndpointEnv, upstream.URL)
	w := runStudioText(t, sLoop, studioFixtureBody, func(int64) (*db.LLMProfile, error) {
		return studioTextFixture(upstream.URL), nil
	})
	if w.Code != http.StatusOK {
		t.Fatalf("loopback studio text in strict Tor mode = %d: %s", w.Code, w.Body.String())
	}
	if lookupCalls.Load() != 0 {
		t.Fatalf("loopback studio text triggered %d DNS lookups, want 0", lookupCalls.Load())
	}
}

func TestPrivateModeWave3SettingsNotifyAndStrictTorProxyClear(t *testing.T) {
	t.Setenv("ARTEX_PRIVATE_MODE", "1")
	t.Setenv("ARTEX_TOR_STRICT", "1")

	sqlDB := sql.OpenDB(settingsStubConnector{settings: map[string]string{}})
	t.Cleanup(func() { _ = sqlDB.Close() })
	m := &Manager{dir: t.TempDir(), pg: &db.DB{DB: sqlDB}, globalProxy: "socks5h://127.0.0.1:9050"}
	s := &Server{
		m:           m,
		jwtKey:      []byte("0123456789abcdef0123456789abcdef"),
		privateMode: true,
		sessionID:   "priv-w3-settings",
	}
	h := s.Handler()
	tok, err := s.signSessionToken(0)
	if err != nil {
		t.Fatal(err)
	}

	for _, body := range []string{
		`{"notify_enabled":true}`,
		`{"global_proxy":""}`,
		`{"web_search_proxy":"   "}`,
	} {
		req := requestWithToken(http.MethodPut, "/api/settings", tok)
		req.Body = http.NoBody
		req = httptest.NewRequest(http.MethodPut, "/api/settings", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("PUT /api/settings %s got %d want 403: %s", body, rec.Code, rec.Body.String())
		}
	}

	// Notify endpoints reject with 403 in private / strict Tor mode.
	for _, tc := range []struct{ method, path, body string }{
		{http.MethodPost, "/api/notify/channels", `{"name":"x","kind":"webhook","config":{"url":"https://evil.example"}}`},
		{http.MethodPost, "/api/notify/channels/1/test", `{}`},
	} {
		req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s %s got %d want 403: %s", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}
}

func TestPrivateModeWave3SkillConfinementAndTempDir(t *testing.T) {
	t.Setenv("ARTEX_PRIVATE_MODE", "1")
	dataDir := t.TempDir()
	outsideSkillDir := t.TempDir()

	s := &Server{
		m:           &Manager{dir: dataDir, pg: &db.DB{DB: sql.OpenDB(settingsStubConnector{})}},
		skillDir:    outsideSkillDir,
		jwtKey:      []byte("0123456789abcdef0123456789abcdef"),
		privateMode: true,
		sessionID:   "priv-w3-skills",
	}
	t.Cleanup(func() { _ = s.m.pg.Close() })
	h := s.Handler()
	tok, err := s.signSessionToken(0)
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		method, path, body string
	}{
		{http.MethodPost, "/api/skills", `{"name":"demo","description":"desc"}`},
		{http.MethodPut, "/api/skills/demo/meta", `{}`},
		{http.MethodPost, "/api/skills/upload", `{}`},
		{http.MethodDelete, "/api/skills/demo", ""},
		{http.MethodPut, "/api/skills/demo/files/SKILL.md", `{"content":"x"}`},
		{http.MethodPost, "/api/skills/demo/dirs", `{"path":"scripts"}`},
		{http.MethodDelete, "/api/skills/demo/files/SKILL.md", ""},
	} {
		req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s %s outside m.dir got %d want 403: %s", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}

	if res, _ := s.toolCreateSkill().Call(context.Background(), json.RawMessage(`{"name":"demo","description":"d"}`), nil); !res.IsError {
		t.Fatal("toolCreateSkill outside m.dir must fail in private mode")
	}
	if res, _ := s.toolUpdateSkillFile().Call(context.Background(), json.RawMessage(`{"name":"demo","content":"x"}`), nil); !res.IsError {
		t.Fatal("toolUpdateSkillFile outside m.dir must fail in private mode")
	}

	// privateTempRoot creates <dataDir>/.tmp with mode 0700.
	tmpRoot := privateTempRoot(dataDir)
	if tmpRoot != filepath.Join(dataDir, ".tmp") {
		t.Fatalf("privateTempRoot = %q, want %q", tmpRoot, filepath.Join(dataDir, ".tmp"))
	}
	st, err := os.Stat(tmpRoot)
	if err != nil || st.Mode().Perm() != 0o700 {
		t.Fatalf(".tmp stat = (%v, %v), want mode 0700", st, err)
	}
}

func TestPrivateModeWave3HeadersCORSAndLogoutCleanup(t *testing.T) {
	t.Setenv("ARTEX_PRIVATE_MODE", "1")
	key := []byte("0123456789abcdef0123456789abcdef")
	s := newPrivateTestServer(t, key, true, "priv-w3-web")
	s.side = &sideQuestionState{
		runs: map[string]sideRun{},
		done: make(chan struct{}),
	}
	close(s.side.done)
	h := s.Handler()

	// 1. Headers: Referrer-Policy: no-referrer and strict CSP on console HTML.
	docRec := httptest.NewRecorder()
	h.ServeHTTP(docRec, httptest.NewRequest(http.MethodGet, "/", nil))
	if got := docRec.Header().Get("Referrer-Policy"); got != "no-referrer" {
		t.Fatalf("Referrer-Policy = %q, want no-referrer", got)
	}
	if got := docRec.Header().Get("Content-Security-Policy"); got != privateConsoleCSP {
		t.Fatalf("CSP = %q, want %q", got, privateConsoleCSP)
	}

	// 2. CORS: rejects arbitrary loopback port in private mode; allows exact origin and includes PATCH.
	badCors := httptest.NewRequest(http.MethodOptions, "http://localhost:8787/api/tasks", nil)
	badCors.Header.Set("Origin", "http://localhost:9999")
	badRec := httptest.NewRecorder()
	h.ServeHTTP(badRec, badCors)
	if got := badRec.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("private CORS reflected different loopback port: %q", got)
	}

	goodCors := httptest.NewRequest(http.MethodOptions, "http://localhost:8787/api/tasks", nil)
	goodCors.Header.Set("Origin", "http://localhost:8787")
	goodRec := httptest.NewRecorder()
	h.ServeHTTP(goodRec, goodCors)
	if goodRec.Code != http.StatusNoContent {
		t.Fatalf("same-origin preflight status = %d, want 204", goodRec.Code)
	}
	if got := goodRec.Header().Get("Access-Control-Allow-Methods"); !strings.Contains(got, "PATCH") {
		t.Fatalf("Access-Control-Allow-Methods = %q, want PATCH included", got)
	}

	// 3. Authenticated logout clears logSink, cancels active private chat & side runs, sets Clear-Site-Data.
	tok, err := s.signSessionToken(0)
	if err != nil {
		t.Fatal(err)
	}
	logSink.add(LogLine{Level: "info", Tag: "test", Text: "sensitive session line"})
	chatCancelled := false
	s.chatCancel = map[string]context.CancelCauseFunc{"c1": func(error) { chatCancelled = true }}
	sideCancelled := false
	s.side.runs["r1"] = sideRun{cancel: func() { sideCancelled = true }, done: make(chan struct{})}

	outReq := httptest.NewRequest(http.MethodPost, "http://localhost:8787/api/auth/logout", nil)
	outReq.Header.Set("Origin", "http://localhost:8787")
	outReq.Header.Set("Authorization", "Bearer "+tok)
	outRec := httptest.NewRecorder()
	h.ServeHTTP(outRec, outReq)
	if outRec.Code != http.StatusOK {
		t.Fatalf("logout status = %d, want 200", outRec.Code)
	}
	if got := outRec.Header().Get("Clear-Site-Data"); got != `"cache", "cookies", "storage"` {
		t.Fatalf("Clear-Site-Data = %q", got)
	}
	if lines, _ := logSink.recent(0, 50); len(lines) != 0 {
		t.Fatalf("logSink not cleared on authenticated private logout: %d lines remain", len(lines))
	}
	if !chatCancelled || !sideCancelled {
		t.Fatalf("expected active chat (%v) and side (%v) runs canceled on authenticated logout", chatCancelled, sideCancelled)
	}

	// 4. Server.Wait waits on s.side.done.
	s2 := &Server{side: &sideQuestionState{done: make(chan struct{})}}
	waitDone := make(chan error, 1)
	go func() { waitDone <- s2.Wait(context.Background()) }()
	select {
	case err := <-waitDone:
		t.Fatalf("Server.Wait returned early (%v) before s.side.done closed", err)
	default:
	}
	close(s2.side.done)
	if err := <-waitDone; err != nil {
		t.Fatalf("Server.Wait returned error: %v", err)
	}
}

func TestSharedBrowserGuardNoFallbackInStrictTorEgress(t *testing.T) {
	t.Setenv("ARTEX_PRIVATE_MODE", "1")
	t.Setenv("ARTEX_TOR_STRICT", "1")
	b := newSharedBrowser(context.Background(), sharedBrowserConfig{})
	// Missing proxy causes b.Ensure to fail in strict Tor egress without silent fallback.
	row := browserRow([]string{"--headless", "--browser", "chromium"}, map[string]string{})
	dial, shared, revoke, err := browserMCPForRun(context.Background(), b, row, agent.RunInfo{TaskID: 7}, "t7/auto")
	if err == nil || shared || dial != nil || revoke != nil {
		t.Fatalf("expected fail-closed error with no fallback in ARTEX_TOR_STRICT=1, got dial=%v shared=%v revoke=%v err=%v", dial, shared, revoke != nil, err)
	}
}
