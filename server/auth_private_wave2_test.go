package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/sys/unix"
)

func TestAuthPrivateCookieIsBrowserSessionOnly(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")

	for _, priv := range []bool{false, true} {
		name := "normal"
		if priv {
			name = "private"
		}
		t.Run(name, func(t *testing.T) {
			s := newPrivateTestServer(t, key, priv, "sid-cookie-test")
			h := s.Handler()

			w := httptest.NewRecorder()
			h.ServeHTTP(w, loginRequest(oldPassword))
			if w.Code != http.StatusOK {
				t.Fatalf("login status=%d body=%s", w.Code, w.Body.String())
			}
			c := sessionCookieOf(w)
			if c == nil {
				t.Fatal("missing artex_token cookie")
			}
			if priv {
				if c.MaxAge != 0 || !c.Expires.IsZero() {
					t.Fatalf("private cookie must be session-only (MaxAge=0, zero Expires), got MaxAge=%d Expires=%v", c.MaxAge, c.Expires)
				}
			} else if want := int(jwtTTL / time.Second); c.MaxAge != want {
				t.Fatalf("normal cookie MaxAge=%d want %d", c.MaxAge, want)
			}
		})
	}
}

func TestVerifyJWTSessionHardenedClaimsAndPrivateFailClosed(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	now := time.Now()

	hs512Tok, err := jwt.NewWithClaims(jwt.SigningMethodHS512, sessionClaims{
		Pwd: 0,
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   "ARTEX",
			ExpiresAt: jwt.NewNumericDate(now.Add(time.Hour)),
			IssuedAt:  jwt.NewNumericDate(now),
		},
	}).SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	if verifyJWT(hs512Tok, key, 0) {
		t.Fatal("verifyJWT accepted HS512 token; only HS256 must be valid")
	}
	if got := jwtSubject(hs512Tok, key); got != "" {
		t.Fatalf("jwtSubject accepted HS512 token: %q", got)
	}

	noExpTok, err := jwt.NewWithClaims(jwt.SigningMethodHS256, sessionClaims{
		Pwd: 0,
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:  "ARTEX",
			IssuedAt: jwt.NewNumericDate(now),
		},
	}).SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	if verifyJWT(noExpTok, key, 0) {
		t.Fatal("verifyJWT accepted token without exp")
	}
	if got := jwtSubject(noExpTok, key); got != "" {
		t.Fatalf("jwtSubject accepted token without exp: %q", got)
	}

	wrongSubTok, err := jwt.NewWithClaims(jwt.SigningMethodHS256, sessionClaims{
		Pwd: 0,
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   "other-user",
			ExpiresAt: jwt.NewNumericDate(now.Add(time.Hour)),
			IssuedAt:  jwt.NewNumericDate(now),
		},
	}).SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	if verifyJWT(wrongSubTok, key, 0) {
		t.Fatal("verifyJWT accepted unexpected subject")
	}

	noIatTok, err := jwt.NewWithClaims(jwt.SigningMethodHS256, sessionClaims{
		Pwd: 0,
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   "ARTEX",
			ExpiresAt: jwt.NewNumericDate(now.Add(time.Hour)),
		},
	}).SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	if verifyJWT(noIatTok, key, 0) {
		t.Fatal("verifyJWT accepted token without iat")
	}

	nonzeroPwdTok, err := signJWTVersion(key, 1)
	if err != nil {
		t.Fatal(err)
	}
	if verifyJWT(nonzeroPwdTok, key, 0) {
		t.Fatal("verifyJWT accepted pwd=1 token when server pwdVersion=0")
	}

	// Private mode with empty sessionID must fail closed.
	sNoSID := &Server{jwtKey: bytes.Clone(key), privateMode: true}
	tok, err := signJWT(key)
	if err != nil {
		t.Fatal(err)
	}
	if sNoSID.sessionOK(tok) {
		t.Fatal("private server with empty sessionID must reject tokens")
	}
}

func TestWipePrivateSessionScrubsKeyAndArtifacts(t *testing.T) {
	t.Setenv("ARTEX_PRIVATE_MODE", "1")
	dataDir := t.TempDir()
	key := []byte("0123456789abcdef0123456789abcdef")
	origCopy := bytes.Clone(key)

	s := newPrivateTestServer(t, key, true, "sid-wipe-test")
	s.m.dir = dataDir
	h := s.Handler()

	loginW := httptest.NewRecorder()
	h.ServeHTTP(loginW, loginRequest(oldPassword))
	tok := bodyToken(t, loginW)
	if !s.sessionOK(tok) {
		t.Fatal("pre-wipe token should be valid")
	}

	// Seed private artifacts that must be wiped on exit.
	for _, rel := range []string{
		filepath.Join("drafts", "draft-1", "uploads", "a.txt"),
		filepath.Join("sessions", "conv-9", "uploads", "b.txt"),
		filepath.Join("spill", "sessions", "conv-9", "out.txt"),
		filepath.Join("transcripts", "conv-9.jsonl"),
		filepath.Join("noa", "chat-conv-9", "archive.json"),
		filepath.Join(sharedBrowserProfileDir, "session-conv-9", "Preferences"),
		filepath.Join("traffic", "traffic.db"),
		filepath.Join("evidence", "ev-1.bin"),
		filepath.Join("tasks", "1", "main", "out.txt"),
		filepath.Join("archives", "task-1.tar.zst"),
		filepath.Join("exec-home", "cache.txt"),
		filepath.Join("exec-scope", "10001", "x"),
		filepath.Join("exec-scripts", "tool.py"),
		filepath.Join(".tmp", "artex-finding-export-1", "a.md"),
	} {
		createDeleteFixture(t, dataDir, rel, false)
	}
	normaDir := filepath.Join(os.TempDir(), "norma")
	if err := os.MkdirAll(normaDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(normaDir, "task.output"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	s.trackPrivateConversation(9)

	// Concurrently read sessionOK while wiping under -race.
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 50 {
				_ = s.sessionOK(tok)
			}
		}()
	}
	s.WipePrivateSession()
	wg.Wait()

	if s.sessionOK(tok) {
		t.Fatal("post-wipe token must be rejected")
	}
	if _, err := s.signSessionToken(0); err == nil {
		t.Fatal("post-wipe signSessionToken must fail")
	}
	if bytes.Equal(key, origCopy) {
		t.Fatal("jwtKey slice was not zeroed on WipePrivateSession")
	}
	for _, sub := range []string{
		"drafts", "sessions", "transcripts", "noa", sharedBrowserProfileDir,
		"traffic", "evidence", "tasks", "spill", "archives",
		"exec-home", "exec-scope", "exec-scripts", ".tmp",
	} {
		assertPathMissing(t, filepath.Join(dataDir, sub))
	}
	assertPathMissing(t, normaDir)
}

func TestLogoutSessionAuthConcurrency(t *testing.T) {
	t.Setenv("ARTEX_PRIVATE_MODE", "1")
	key := []byte("0123456789abcdef0123456789abcdef")
	s := newPrivateTestServer(t, key, true, "sid-concurrent-logout")
	h := s.Handler()

	var mu sync.Mutex
	var issued []string
	var wg sync.WaitGroup
	for i := range 6 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			for range 20 {
				lw := httptest.NewRecorder()
				h.ServeHTTP(lw, loginRequest(oldPassword))
				if lw.Code != http.StatusOK {
					t.Errorf("login status=%d, want 200: %s", lw.Code, lw.Body.String())
					continue
				}
				var out struct {
					Token string `json:"token"`
				}
				if err := json.Unmarshal(lw.Body.Bytes(), &out); err != nil || out.Token == "" {
					t.Errorf("login missing token: err=%v body=%s", err, lw.Body.String())
					continue
				}
				mu.Lock()
				issued = append(issued, out.Token)
				mu.Unlock()

				sr := requestWithToken(http.MethodPost, "/api/auth/session", out.Token)
				sr.Header.Set("Sec-Fetch-Site", "same-origin")
				sw := httptest.NewRecorder()
				h.ServeHTTP(sw, sr)
				if sw.Code != http.StatusOK && sw.Code != http.StatusUnauthorized {
					t.Errorf("/api/auth/session status=%d, want 200 or 401: %s", sw.Code, sw.Body.String())
				}

				if idx%2 == 0 {
					outReq := httptest.NewRequest(http.MethodPost, "/api/auth/logout", nil)
					outReq.Header.Set("Origin", "http://example.com")
					outReq.Header.Set("Sec-Fetch-Site", "same-origin")
					ow := httptest.NewRecorder()
					h.ServeHTTP(ow, outReq)
					if ow.Code != http.StatusOK {
						t.Errorf("logout status=%d, want 200", ow.Code)
					}
					if got := ow.Header().Get("Clear-Site-Data"); got != `"cache", "cookies", "storage"` {
						t.Errorf("logout Clear-Site-Data = %q", got)
					}
				}
			}
		}(i)
	}
	wg.Wait()

	// Final logout invalidates every previously issued token.
	finalOut := httptest.NewRequest(http.MethodPost, "/api/auth/logout", nil)
	finalOut.Header.Set("Origin", "http://example.com")
	finalW := httptest.NewRecorder()
	h.ServeHTTP(finalW, finalOut)
	if finalW.Code != http.StatusOK {
		t.Fatalf("final logout status=%d", finalW.Code)
	}
	for _, tok := range issued {
		if s.sessionOK(tok) {
			t.Fatal("token remained valid after logout")
		}
	}
}

func TestExecPrivAndIsolationEnvBoolVariants(t *testing.T) {
	keyDir := t.TempDir()
	jwtPath := filepath.Join(keyDir, "jwt.key")
	secretPath := filepath.Join(keyDir, "secret.key")

	// Loose 0644 jwt.key on a read-only keyDir must be skipped by both
	// restrictKeyFiles and isolationSpec for all envBool truthy variants.
	if err := os.WriteFile(jwtPath, []byte("loose-jwt"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secretPath, []byte("strict-secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(keyDir, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(keyDir, 0o755) })

	ops := keyFileOps{
		expectedUID: uint32(os.Geteuid()),
		chown:       func(p string) error { return &os.PathError{Op: "chown", Path: p, Err: unix.EROFS} },
		chmod:       func(p string, _ os.FileMode) error { return &os.PathError{Op: "chmod", Path: p, Err: unix.EROFS} },
	}

	for _, val := range []string{"true", "yes", "on", " 1 ", "TRUE"} {
		for _, envName := range []string{"ARTEX_PRIVATE_MODE", "ARTEX_EPHEMERAL_JWT"} {
			t.Run(envName+"="+strings.TrimSpace(val), func(t *testing.T) {
				t.Setenv("ARTEX_PRIVATE_MODE", "")
				t.Setenv("ARTEX_EPHEMERAL_JWT", "")
				t.Setenv(envName, val)

				if err := restrictKeyFiles(keyDir, ops); err != nil {
					t.Fatalf("restrictKeyFiles(%s=%q) failed: %v", envName, val, err)
				}
				spec := isolationSpec(ExecPrivilege{UID: 10001, GID: 10001}, IsolationTargets{KeyDir: keyDir})
				for _, u := range spec.Unreadable {
					if filepath.Base(u) == "jwt.key" {
						t.Fatalf("isolationSpec included jwt.key in ephemeral mode (%s=%q)", envName, val)
					}
				}
				foundSecret := false
				for _, u := range spec.Unreadable {
					if filepath.Base(u) == "secret.key" {
						foundSecret = true
					}
				}
				if !foundSecret {
					t.Fatalf("isolationSpec omitted secret.key")
				}
			})
		}
	}
}
