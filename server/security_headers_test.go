package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

const (
	wantNoStoreCacheControl = "no-store, no-cache, must-revalidate"
	wantNoStorePragma       = "no-cache"
	wantNoStoreExpires      = "0"
)

func assertNoStoreHeaders(t *testing.T, label string, h http.Header) {
	t.Helper()
	if got := h.Get("Cache-Control"); got != wantNoStoreCacheControl {
		t.Errorf("%s: Cache-Control = %q, want %q", label, got, wantNoStoreCacheControl)
	}
	if got := h.Get("Pragma"); got != wantNoStorePragma {
		t.Errorf("%s: Pragma = %q, want %q", label, got, wantNoStorePragma)
	}
	if got := h.Get("Expires"); got != wantNoStoreExpires {
		t.Errorf("%s: Expires = %q, want %q", label, got, wantNoStoreExpires)
	}
}

func TestSecurityHeadersAPINoStore(t *testing.T) {
	t.Setenv("ARTEX_PRIVATE_MODE", "")
	t.Setenv("ARTEX_EPHEMERAL_JWT", "")

	jwtKey := []byte("0123456789abcdef0123456789abcdef")
	s := &Server{jwtKey: jwtKey, m: &Manager{}}
	tok, err := signJWT(jwtKey)
	if err != nil {
		t.Fatalf("signJWT: %v", err)
	}
	handler := s.Handler()

	cases := []struct {
		name string
		path string
		auth bool
	}{
		{"conversations authed", "/api/conversations", true},
		{"conversations unauthed", "/api/conversations", false},
		{"conversation messages authed", "/api/conversations/1/messages", true},
		{"auth status", "/api/auth/status", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			if tc.auth {
				req.Header.Set("Authorization", "Bearer "+tok)
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			assertNoStoreHeaders(t, tc.path, rec.Result().Header)
		})
	}

	// Non-API console requests do not receive no-store headers outside private mode.
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if got := rec.Result().Header.Get("Cache-Control"); got == wantNoStoreCacheControl {
		t.Errorf("non-private /: unexpected Cache-Control = %q", got)
	}
}

func TestSecurityHeadersPreservesExplicitAPIHeader(t *testing.T) {
	t.Setenv("ARTEX_PRIVATE_MODE", "")
	t.Setenv("ARTEX_EPHEMERAL_JWT", "")

	fsys := webuiTestFS()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/explicit", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})
	mux.HandleFunc("GET /api/default", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})
	mux.HandleFunc("GET /index.html", func(w http.ResponseWriter, r *http.Request) {
		serveWebAsset(w, r, fsys, "index.html", false)
	})
	mux.HandleFunc("GET /"+testAssetPath, func(w http.ResponseWriter, r *http.Request) {
		serveWebAsset(w, r, fsys, testAssetPath, true)
	})

	handler := (&Server{}).securityHeaders(mux)

	recExplicit := httptest.NewRecorder()
	handler.ServeHTTP(recExplicit, httptest.NewRequest(http.MethodGet, "/api/explicit", nil))
	if got := recExplicit.Result().Header.Get("Cache-Control"); got != "no-store" {
		t.Errorf("/api/explicit: Cache-Control = %q, want %q", got, "no-store")
	}

	recDefault := httptest.NewRecorder()
	handler.ServeHTTP(recDefault, httptest.NewRequest(http.MethodGet, "/api/default", nil))
	assertNoStoreHeaders(t, "/api/default", recDefault.Result().Header)

	recHTML := httptest.NewRecorder()
	handler.ServeHTTP(recHTML, httptest.NewRequest(http.MethodGet, "/index.html", nil))
	if got := recHTML.Result().Header.Get("Cache-Control"); got != revalidateValue {
		t.Errorf("/index.html: Cache-Control = %q, want %q", got, revalidateValue)
	}

	recAsset := httptest.NewRecorder()
	handler.ServeHTTP(recAsset, httptest.NewRequest(http.MethodGet, "/"+testAssetPath, nil))
	if got := recAsset.Result().Header.Get("Cache-Control"); got != immutableValue {
		t.Errorf("static asset: Cache-Control = %q, want %q", got, immutableValue)
	}
}

func TestSecurityHeadersPrivateModeNoStore(t *testing.T) {
	fsys := webuiTestFS()
	assetMux := http.NewServeMux()
	assetMux.HandleFunc("GET /index.html", func(w http.ResponseWriter, r *http.Request) {
		serveWebAsset(w, r, fsys, "index.html", false)
	})
	assetMux.HandleFunc("GET /"+testAssetPath, func(w http.ResponseWriter, r *http.Request) {
		serveWebAsset(w, r, fsys, testAssetPath, true)
	})
	assetMux.HandleFunc("GET /api/conversations", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, []any{})
	})

	for _, envName := range []string{"ARTEX_PRIVATE_MODE", "ARTEX_EPHEMERAL_JWT"} {
		t.Run(envName, func(t *testing.T) {
			t.Setenv("ARTEX_PRIVATE_MODE", "")
			t.Setenv("ARTEX_EPHEMERAL_JWT", "")
			t.Setenv(envName, "1")

			s := &Server{m: &Manager{}}
			fullHandler := s.Handler()
			for _, path := range []string{"/", "/settings/", "/api/auth/status"} {
				rec := httptest.NewRecorder()
				fullHandler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
				assertNoStoreHeaders(t, envName+" full "+path, rec.Result().Header)
			}

			wrappedAssets := s.securityHeaders(assetMux)
			for _, path := range []string{"/index.html", "/" + testAssetPath, "/api/conversations"} {
				rec := httptest.NewRecorder()
				wrappedAssets.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
				assertNoStoreHeaders(t, envName+" asset "+path, rec.Result().Header)
			}
		})
	}
}
