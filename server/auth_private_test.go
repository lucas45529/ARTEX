package server

import (
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"

	"github.com/Autumn-27/artex/db"
)

type settingsStubConnector struct {
	settings map[string]string
}

func (c settingsStubConnector) Connect(context.Context) (driver.Conn, error) {
	return settingsStubConn{settings: c.settings}, nil
}

func (c settingsStubConnector) Driver() driver.Driver { return settingsStubDriver{} }

type settingsStubDriver struct{}

func (settingsStubDriver) Open(string) (driver.Conn, error) {
	return nil, errors.New("settings stub driver must be opened through its connector")
}

type settingsStubConn struct {
	settings map[string]string
}

func (settingsStubConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("not supported") }
func (settingsStubConn) Close() error                        { return nil }
func (settingsStubConn) Begin() (driver.Tx, error)           { return nil, errors.New("not supported") }

func (c settingsStubConn) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	if strings.Contains(query, "FROM settings WHERE key=$1") && len(args) == 1 {
		key, _ := args[0].Value.(string)
		if val, ok := c.settings[key]; ok {
			return &settingsStubRows{value: val}, nil
		}
		return &settingsStubRows{empty: true}, nil
	}
	return nil, errors.New("unexpected query in settingsStubConn")
}

type settingsStubRows struct {
	value string
	empty bool
	done  bool
}

func (r *settingsStubRows) Columns() []string { return []string{"value"} }
func (r *settingsStubRows) Close() error      { return nil }
func (r *settingsStubRows) Next(dest []driver.Value) error {
	if r.empty || r.done {
		return io.EOF
	}
	r.done = true
	dest[0] = r.value
	return nil
}

func newPrivateTestServer(t *testing.T, key []byte, privateMode bool, sessionID string) *Server {
	t.Helper()
	hash, err := bcrypt.GenerateFromPassword([]byte(oldPassword), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	sqlDB := sql.OpenDB(settingsStubConnector{
		settings: map[string]string{
			authPassKey: string(hash),
		},
	})
	t.Cleanup(func() { _ = sqlDB.Close() })
	clk := newFakeClock()
	return &Server{
		m:           &Manager{pg: &db.DB{DB: sqlDB}},
		jwtKey:      key,
		privateMode: privateMode,
		sessionID:   sessionID,
		loginLimit:  newLoginLimiter(clk.now),
		pwdLimit:    newLoginLimiter(clk.now),
	}
}

func TestPrivateModeEphemeralJWTKey(t *testing.T) {
	const diskKey = "disk-key-0123456789abcdefghijklm"

	for _, envVar := range []string{"ARTEX_PRIVATE_MODE", "ARTEX_EPHEMERAL_JWT"} {
		t.Run(envVar, func(t *testing.T) {
			t.Setenv("ARTEX_PRIVATE_MODE", "")
			t.Setenv("ARTEX_EPHEMERAL_JWT", "")
			t.Setenv(envVar, "1")

			keyDir, dataDir, baseDir := jwtKeyDirs(t)
			if err := os.MkdirAll(keyDir, 0o700); err != nil {
				t.Fatal(err)
			}
			keyFile := filepath.Join(keyDir, jwtKeyFilename)
			if err := os.WriteFile(keyFile, []byte(diskKey), 0o444); err != nil {
				t.Fatal(err)
			}
			legacyData := filepath.Join(dataDir, jwtKeyFilename)
			legacyBase := filepath.Join(baseDir, jwtKeyFilename)
			if err := os.WriteFile(legacyData, []byte(diskKey), 0o444); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(legacyBase, []byte(diskKey), 0o444); err != nil {
				t.Fatal(err)
			}

			k1, err := loadOrCreateJWTKey(keyDir, dataDir)
			if err != nil {
				t.Fatalf("loadOrCreateJWTKey failed with existing RO jwt.key: %v", err)
			}
			k2, err := loadOrCreateJWTKey(keyDir, dataDir)
			if err != nil {
				t.Fatalf("second loadOrCreateJWTKey failed: %v", err)
			}
			if len(k1) != 32 || len(k2) != 32 {
				t.Fatalf("ephemeral key lengths=(%d,%d), want (32,32)", len(k1), len(k2))
			}
			if bytes.Equal(k1, []byte(diskKey)) || bytes.Equal(k2, []byte(diskKey)) {
				t.Fatal("ephemeral jwtKey matched disk jwt.key")
			}
			if bytes.Equal(k1, k2) {
				t.Fatal("two ephemeral jwtKey generations returned identical keys")
			}

			// Must also succeed without creating a key file when keyDir does not exist.
			missingKeyDir := filepath.Join(t.TempDir(), "no-such-keys")
			k3, err := loadOrCreateJWTKey(missingKeyDir, dataDir)
			if err != nil {
				t.Fatalf("loadOrCreateJWTKey with missing keyDir failed: %v", err)
			}
			if len(k3) != 32 {
				t.Fatalf("len(k3)=%d want 32", len(k3))
			}
			assertMissing(t, filepath.Join(missingKeyDir, jwtKeyFilename))
			if _, err := os.Stat(legacyData); err != nil {
				t.Fatalf("legacy data key should remain untouched: %v", err)
			}
			if _, err := os.Stat(legacyBase); err != nil {
				t.Fatalf("legacy base key should remain untouched: %v", err)
			}

			// A token signed with the pre-existing disk key must be rejected (401).
			s := newPrivateTestServer(t, k1, envVar == "ARTEX_PRIVATE_MODE", "test-sid")
			h := s.Handler()
			diskTok, err := signJWT([]byte(diskKey))
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest(http.MethodGet, "/api/tasks", nil)
			req.Header.Set("Authorization", "Bearer "+diskTok)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			if w.Code != http.StatusUnauthorized {
				t.Fatalf("token signed with disk jwt.key got %d, want 401", w.Code)
			}
		})
	}
}

func TestResolveAuthRuntimeSessionID(t *testing.T) {
	t.Run("private mode generates 16-byte hex sessionID when unset", func(t *testing.T) {
		t.Setenv("ARTEX_PRIVATE_MODE", "1")
		t.Setenv("ARTEX_EPHEMERAL_JWT", "")
		t.Setenv("ARTEX_SESSION_ID", "")

		keyDir, dataDir, _ := jwtKeyDirs(t)
		key1, priv1, sid1, err := resolveAuthRuntime(keyDir, dataDir)
		if err != nil {
			t.Fatal(err)
		}
		key2, priv2, sid2, err := resolveAuthRuntime(keyDir, dataDir)
		if err != nil {
			t.Fatal(err)
		}
		if !priv1 || !priv2 {
			t.Fatal("expected privateMode=true")
		}
		if len(key1) != 32 || bytes.Equal(key1, key2) {
			t.Fatalf("expected fresh 32-byte RAM keys, got len=%d equal=%v", len(key1), bytes.Equal(key1, key2))
		}
		raw1, err := hex.DecodeString(sid1)
		if err != nil || len(raw1) != 16 {
			t.Fatalf("sid1=%q want 16-byte hex (err=%v)", sid1, err)
		}
		if sid1 == sid2 {
			t.Fatalf("two private starts generated identical sessionID %q", sid1)
		}
		assertMissing(t, filepath.Join(keyDir, jwtKeyFilename))
	})

	t.Run("private mode honors explicit ARTEX_SESSION_ID", func(t *testing.T) {
		t.Setenv("ARTEX_PRIVATE_MODE", "1")
		t.Setenv("ARTEX_EPHEMERAL_JWT", "")
		t.Setenv("ARTEX_SESSION_ID", "explicit-sid-123")

		keyDir, dataDir, _ := jwtKeyDirs(t)
		_, priv, sid, err := resolveAuthRuntime(keyDir, dataDir)
		if err != nil {
			t.Fatal(err)
		}
		if !priv || sid != "explicit-sid-123" {
			t.Fatalf("got priv=%v sid=%q, want true / explicit-sid-123", priv, sid)
		}
	})

	t.Run("normal mode preserves disk jwt.key", func(t *testing.T) {
		t.Setenv("ARTEX_PRIVATE_MODE", "")
		t.Setenv("ARTEX_EPHEMERAL_JWT", "")
		t.Setenv("ARTEX_SESSION_ID", "")

		keyDir, dataDir, _ := jwtKeyDirs(t)
		key1, priv, sid, err := resolveAuthRuntime(keyDir, dataDir)
		if err != nil {
			t.Fatal(err)
		}
		if priv || sid != "" {
			t.Fatalf("got priv=%v sid=%q, want false / empty", priv, sid)
		}
		key2, _, _, err := resolveAuthRuntime(keyDir, dataDir)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(key1, key2) {
			t.Fatal("normal mode did not reload persisted jwt.key")
		}
	})
}

func TestSessionClaimsSIDBinding(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	s := newPrivateTestServer(t, key, true, "sid-bound-abc")
	h := s.Handler()

	// Empty sid token must be rejected (401).
	emptySIDTok, err := signJWT(key)
	if err != nil {
		t.Fatal(err)
	}
	// Wrong sid token must be rejected (401).
	wrongSIDTok, err := jwt.NewWithClaims(jwt.SigningMethodHS256, sessionClaims{
		Pwd: 0,
		SID: "other-sid",
		Gen: 0,
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   "ARTEX",
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(jwtTTL)),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
		},
	}).SignedString(key)
	if err != nil {
		t.Fatal(err)
	}

	for name, tok := range map[string]string{
		"empty sid": emptySIDTok,
		"wrong sid": wrongSIDTok,
	} {
		req := httptest.NewRequest(http.MethodGet, "/api/tasks", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("%s: got %d want 401", name, w.Code)
		}
	}

	// Login issues a token bound to s.sessionID and current s.sessionGen.
	loginW := httptest.NewRecorder()
	h.ServeHTTP(loginW, loginRequest(oldPassword))
	tok := bodyToken(t, loginW)

	claims := &sessionClaims{}
	parsed, err := jwt.ParseWithClaims(tok, claims, func(*jwt.Token) (any, error) { return key, nil })
	if err != nil || !parsed.Valid {
		t.Fatalf("parse issued token: %v", err)
	}
	if claims.SID != "sid-bound-abc" || claims.Gen != 0 {
		t.Fatalf("claims={SID:%q, Gen:%d} want {SID:%q, Gen:0}", claims.SID, claims.Gen, "sid-bound-abc")
	}

	// Valid SID token passes requireAuth.
	protected := s.requireAuth(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	okW := httptest.NewRecorder()
	protected.ServeHTTP(okW, requestWithToken(http.MethodGet, "/api/tasks", tok))
	if okW.Code != http.StatusNoContent {
		t.Fatalf("valid bound token got %d want 204", okW.Code)
	}
}

func TestLogoutIncrementsSessionGenAndInvalidatesTokens(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	s := newPrivateTestServer(t, key, true, "sid-logout-test")
	h := s.Handler()
	protected := s.requireAuth(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))

	loginW := httptest.NewRecorder()
	h.ServeHTTP(loginW, loginRequest(oldPassword))
	tok1 := bodyToken(t, loginW)

	if got := s.sessionGen.Load(); got != 0 {
		t.Fatalf("initial sessionGen=%d want 0", got)
	}
	w := httptest.NewRecorder()
	protected.ServeHTTP(w, requestWithToken(http.MethodGet, "/api/tasks", tok1))
	if w.Code != http.StatusNoContent {
		t.Fatalf("pre-logout token status=%d want 204", w.Code)
	}

	// Cross-site logout must be refused and must NOT increment sessionGen.
	crossLogout := httptest.NewRequest(http.MethodPost, "/api/auth/logout", nil)
	crossLogout.Header.Set("Origin", "https://evil.example")
	crossLogout.Header.Set("Sec-Fetch-Site", "cross-site")
	crossW := httptest.NewRecorder()
	h.ServeHTTP(crossW, crossLogout)
	if crossW.Code != http.StatusForbidden {
		t.Fatalf("cross-site logout status=%d want 403", crossW.Code)
	}
	if s.sessionGen.Load() != 0 {
		t.Fatalf("cross-site logout changed sessionGen to %d", s.sessionGen.Load())
	}

	// Same-origin logout increments sessionGen and invalidates tok1 immediately.
	logoutReq := httptest.NewRequest(http.MethodPost, "/api/auth/logout", nil)
	logoutReq.Header.Set("Origin", "http://example.com")
	logoutReq.Header.Set("Sec-Fetch-Site", "same-origin")
	logoutW := httptest.NewRecorder()
	h.ServeHTTP(logoutW, logoutReq)
	if logoutW.Code != http.StatusOK {
		t.Fatalf("logout status=%d want 200", logoutW.Code)
	}
	if got := s.sessionGen.Load(); got != 1 {
		t.Fatalf("post-logout sessionGen=%d want 1", got)
	}

	// Previously issued bearer token must now get 401 everywhere.
	w = httptest.NewRecorder()
	protected.ServeHTTP(w, requestWithToken(http.MethodGet, "/api/tasks", tok1))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("post-logout protected request got %d want 401", w.Code)
	}
	sessReq := requestWithToken(http.MethodPost, "/api/auth/session", tok1)
	sessReq.Header.Set("Sec-Fetch-Site", "same-origin")
	sessW := httptest.NewRecorder()
	h.ServeHTTP(sessW, sessReq)
	if sessW.Code != http.StatusUnauthorized {
		t.Fatalf("post-logout /api/auth/session got %d want 401", sessW.Code)
	}
	healthW := httptest.NewRecorder()
	h.ServeHTTP(healthW, requestWithToken(http.MethodGet, "/api/health", tok1))
	if healthW.Code != http.StatusOK || strings.TrimSpace(healthW.Body.String()) != `{"ok":true}` {
		t.Fatalf("post-logout /api/health leaked authenticated fields: %s", healthW.Body.String())
	}

	// New login issues gen=1 token which works, while tok1 remains rejected.
	loginW2 := httptest.NewRecorder()
	h.ServeHTTP(loginW2, loginRequest(oldPassword))
	tok2 := bodyToken(t, loginW2)
	w = httptest.NewRecorder()
	protected.ServeHTTP(w, requestWithToken(http.MethodGet, "/api/tasks", tok2))
	if w.Code != http.StatusNoContent {
		t.Fatalf("post-relogin token status=%d want 204", w.Code)
	}
	w = httptest.NewRecorder()
	protected.ServeHTTP(w, requestWithToken(http.MethodGet, "/api/tasks", tok1))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("old token after relogin status=%d want 401", w.Code)
	}
}

func TestAuthStatusAndHealthPrivateModeFields(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")

	cases := []struct {
		name        string
		privateMode bool
		sessionID   string
		wantSIDKey  bool
	}{
		{name: "normal", privateMode: false, sessionID: "", wantSIDKey: false},
		{name: "normal with explicit session_id", privateMode: false, sessionID: "sid-explicit", wantSIDKey: true},
		{name: "private mode", privateMode: true, sessionID: "0123456789abcdef0123456789abcdef", wantSIDKey: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := newPrivateTestServer(t, key, tc.privateMode, tc.sessionID)
			h := s.Handler()

			// GET /api/auth/status
			statusW := httptest.NewRecorder()
			h.ServeHTTP(statusW, httptest.NewRequest(http.MethodGet, "/api/auth/status", nil))
			if statusW.Code != http.StatusOK {
				t.Fatalf("/api/auth/status code=%d body=%s", statusW.Code, statusW.Body.String())
			}
			var statusBody map[string]any
			if err := json.Unmarshal(statusW.Body.Bytes(), &statusBody); err != nil {
				t.Fatal(err)
			}
			if statusBody["initialized"] != true {
				t.Fatalf("initialized=%v want true", statusBody["initialized"])
			}
			if statusBody["private_mode"] != tc.privateMode {
				t.Fatalf("private_mode=%v want %v", statusBody["private_mode"], tc.privateMode)
			}
			gotSID, hasSID := statusBody["session_id"]
			if hasSID != tc.wantSIDKey || (tc.wantSIDKey && gotSID != tc.sessionID) {
				t.Fatalf("authStatus session_id=(%v,%v) want (%v,%q)", hasSID, gotSID, tc.wantSIDKey, tc.sessionID)
			}

			// Unauthenticated GET /api/health stays minimal.
			unauthHealthW := httptest.NewRecorder()
			h.ServeHTTP(unauthHealthW, httptest.NewRequest(http.MethodGet, "/api/health", nil))
			if unauthHealthW.Code != http.StatusOK || strings.TrimSpace(unauthHealthW.Body.String()) != `{"ok":true}` {
				t.Fatalf("unauthenticated /api/health=%d %s want 200 {\"ok\":true}", unauthHealthW.Code, unauthHealthW.Body.String())
			}

			// Authenticated GET /api/health includes private_mode and session_id when set/private.
			loginW := httptest.NewRecorder()
			h.ServeHTTP(loginW, loginRequest(oldPassword))
			tok := bodyToken(t, loginW)

			authHealthW := httptest.NewRecorder()
			h.ServeHTTP(authHealthW, requestWithToken(http.MethodGet, "/api/health", tok))
			if authHealthW.Code != http.StatusOK {
				t.Fatalf("authenticated /api/health code=%d", authHealthW.Code)
			}
			var healthBody map[string]any
			if err := json.Unmarshal(authHealthW.Body.Bytes(), &healthBody); err != nil {
				t.Fatal(err)
			}
			if healthBody["private_mode"] != tc.privateMode {
				t.Fatalf("health private_mode=%v want %v", healthBody["private_mode"], tc.privateMode)
			}
			gotHealthSID, hasHealthSID := healthBody["session_id"]
			if hasHealthSID != tc.wantSIDKey || (tc.wantSIDKey && gotHealthSID != tc.sessionID) {
				t.Fatalf("health session_id=(%v,%v) want (%v,%q)", hasHealthSID, gotHealthSID, tc.wantSIDKey, tc.sessionID)
			}
		})
	}
}
