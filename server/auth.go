package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
)

const (
	jwtKeyFilename    = "jwt.key"
	authPassKey       = "auth.password_hash"
	authPwdVersionKey = "auth.password_version"
	authSessionGenKey = "auth.session_gen"
	jwtTTL            = 7 * 24 * time.Hour
	keyChars          = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

	// The lower bound matches the setup page's frontend validation — validation that
	// lives only in the frontend is as good as none: hitting the API directly bypasses
	// it. The upper bound is bcrypt's hard limit: past 72 bytes GenerateFromPassword returns ErrPasswordTooLong; rejecting early beats a cryptic "password encryption failed".
	// Both apply to new passwords only (init, change-password); login never checks
	// length, so passwords set under the old 8-character minimum still log in.
	minPasswordRunes = 12
	maxPasswordBytes = 72

	pwdLimitTokenPrefix = "tok:"
)

// errDataSourceUnavailable is the uniform reply when a password-related read fails.
// These handlers must never mistake a failed read for "not set": authInit once let an
// unauthenticated request through on a database error, overwriting the admin password.
const errDataSourceUnavailable = "Data source temporarily unavailable, please retry later"

// pwdState values. The zero value is unread, which still accepts a valid token
// at version 0. unreadable means a startup read failed and every token is rejected.
const (
	pwdUnread int32 = iota
	pwdReady
	pwdUnreadable
)

// validatePassword returns an empty string when passing, otherwise a reason ready to show the user.
func validatePassword(pw string) string {
	if utf8.RuneCountInString(pw) < minPasswordRunes {
		return fmt.Sprintf("Password must be at least %d characters", minPasswordRunes)
	}
	if len(pw) > maxPasswordBytes {
		return fmt.Sprintf("Password must not exceed %d bytes", maxPasswordBytes)
	}
	return ""
}

// jwtLegacyBaseDir is the second legacy key location (the executable's directory,
// where releases before ARTEX_JWT_KEY_DIR wrote the key). A var so tests can point it
// at a temp dir.
var jwtLegacyBaseDir = config.BaseDir

func envBool(name string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(name))) {
	case "1", "true", "on", "yes":
		return true
	}
	return false
}

func isPrivateMode() bool {
	return envBool("ARTEX_PRIVATE_MODE")
}

func isEphemeralJWT() bool {
	return isPrivateMode() || envBool("ARTEX_EPHEMERAL_JWT")
}

func generateEphemeralJWTKey() ([]byte, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return nil, fmt.Errorf("generate ephemeral jwt key: %w", err)
	}
	return buf, nil
}

func generateSessionID() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate session id: %w", err)
	}
	return hex.EncodeToString(buf), nil
}

func resolveAuthRuntime(keyDir, dataDir string) (jwtKey []byte, privateMode bool, sessionID string, err error) {
	privateMode = isPrivateMode()
	jwtKey, err = loadOrCreateJWTKey(keyDir, dataDir)
	if err != nil {
		return nil, false, "", err
	}
	sessionID = strings.TrimSpace(os.Getenv("ARTEX_SESSION_ID"))
	if privateMode && sessionID == "" {
		sessionID, err = generateSessionID()
		if err != nil {
			return nil, false, "", err
		}
	}
	return jwtKey, privateMode, sessionID, nil
}

// loadOrCreateJWTKey reads the 32-byte signing key from keyDir/jwt.key. keyDir is
// ARTEX_JWT_KEY_DIR (the /app/keys volume in Docker) or the project base dir, NOT
// the browsable workspace root (dataDir) — the signing key must never be
// listable/downloadable via the file manager. When keyDir/jwt.key is missing, a key
// at dataDir/jwt.key, then at BaseDir()/jwt.key, is migrated (key preserved, so
// sessions stay valid) and the old file removed. Otherwise a random key is
// generated. An existing key file is never overwritten.
//
// When ARTEX_PRIVATE_MODE=1 or ARTEX_EPHEMERAL_JWT=1, a fresh 32-byte key is
// generated in process RAM and jwt.key on disk is never read or written.
func loadOrCreateJWTKey(keyDir, dataDir string) ([]byte, error) {
	if isEphemeralJWT() {
		return generateEphemeralJWTKey()
	}
	if err := os.MkdirAll(keyDir, 0o700); err != nil {
		return nil, fmt.Errorf("create jwt key dir: %w", err)
	}
	path := filepath.Join(keyDir, jwtKeyFilename)
	if _, err := os.Stat(path); os.IsNotExist(err) {
		if err := migrateJWTKey(path, dataDir); err != nil {
			return nil, err
		}
	}
	data, err := os.ReadFile(path)
	if err == nil {
		key := strings.TrimSpace(string(data))
		if len(key) < 32 {
			return nil, fmt.Errorf("jwt key %s is shorter than 32 bytes; fix or remove it (it is never overwritten)", path)
		}
		return []byte(key), nil
	}
	if !os.IsNotExist(err) {
		return nil, fmt.Errorf("read jwt key: %w", err)
	}
	buf := make([]byte, 32)
	for i := range buf {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(keyChars))))
		if err != nil {
			return nil, fmt.Errorf("generate jwt key: %w", err)
		}
		buf[i] = keyChars[n.Int64()]
	}
	if err := writeNewJWTKey(path, buf); err != nil {
		return nil, fmt.Errorf("write jwt key: %w", err)
	}
	log.Printf("[auth] new JWT key written to %s", path)
	return buf, nil
}

// migrateJWTKey copies the first legacy key found (dataDir, then BaseDir) to dst
// and removes the old file. Candidates equal to dst are skipped.
func migrateJWTKey(dst, dataDir string) error {
	for _, src := range []string{
		filepath.Join(dataDir, jwtKeyFilename),
		filepath.Join(jwtLegacyBaseDir(), jwtKeyFilename),
	} {
		if samePath(src, dst) {
			continue
		}
		data, err := os.ReadFile(src)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			log.Printf("[auth] cannot read legacy JWT key %s: %v", src, err)
			continue
		}
		if err := writeNewJWTKey(dst, data); err != nil {
			return fmt.Errorf("migrate jwt key from %s: %w", src, err)
		}
		if err := os.Remove(src); err != nil {
			log.Printf("[auth] JWT key copied to %s but the old file %s could not be removed: %v", dst, src, err)
		}
		log.Printf("[auth] JWT key migrated from %s to %s", src, dst)
		return nil
	}
	return nil
}

// writeNewJWTKey creates path with mode 0600, failing if it already exists.
func writeNewJWTKey(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		_ = os.Remove(path)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return err
	}
	return nil
}

func samePath(a, b string) bool {
	if absA, err := filepath.Abs(a); err == nil {
		a = absA
	}
	if absB, err := filepath.Abs(b); err == nil {
		b = absB
	}
	return a == b
}

// sessionClaims carries the password version, optional session binding ID,
// and server-side logout generation counter the token was signed under.
// Two changes in the same second get different versions, so a cutoff based on
// the issued-at second cannot leave the older token valid.
type sessionClaims struct {
	Pwd int64  `json:"pwd"`
	SID string `json:"sid,omitempty"`
	Gen int64  `json:"gen,omitempty"`
	jwt.RegisteredClaims
}

// signJWT issues a 7-day HS256 token for user ARTEX at password version 0.
func signJWT(key []byte) (string, error) {
	return signJWTVersion(key, 0)
}

// signJWTVersion issues a 7-day HS256 token bound to a password version.
func signJWTVersion(key []byte, version int64) (string, error) {
	return signJWTSession(key, version, "", 0)
}

// signJWTSession issues a 7-day HS256 token bound to password version, session ID,
// and server-side session generation.
func signJWTSession(key []byte, version int64, sid string, gen int64) (string, error) {
	return jwt.NewWithClaims(jwt.SigningMethodHS256, sessionClaims{
		Pwd: version,
		SID: sid,
		Gen: gen,
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   "ARTEX",
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(jwtTTL)),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
		},
	}).SignedString(key)
}

func (s *Server) signSessionToken(version int64) (string, error) {
	if s.privateWiped.Load() {
		return "", fmt.Errorf("private session wiped")
	}
	s.jwtMu.RLock()
	key := bytes.Clone(s.jwtKey)
	sid := s.sessionID
	s.jwtMu.RUnlock()
	if s.privateWiped.Load() || len(key) == 0 || (s.privateMode && sid == "") {
		return "", fmt.Errorf("signing key unavailable")
	}
	return signJWTSession(key, version, sid, s.sessionGen.Load())
}

// verifyJWT returns true when tokenStr is a valid, non-expired HS256 token.
// version 0 means no password change is stored yet, and any valid token is
// accepted. A later version requires the token's pwd claim to equal it.
func verifyJWT(tokenStr string, key []byte, version int64) bool {
	return verifyJWTSession(tokenStr, key, version, "", 0)
}

// verifyJWTSession validates HS256 signature, expiry, subject, issued-at, password
// version, optional session ID binding, and server-side session generation.
func verifyJWTSession(tokenStr string, key []byte, version int64, expectedSID string, expectedGen int64) bool {
	if len(key) == 0 {
		return false
	}
	claims := &sessionClaims{}
	t, err := jwt.ParseWithClaims(
		tokenStr,
		claims,
		func(t *jwt.Token) (any, error) {
			if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok || t.Method.Alg() != jwt.SigningMethodHS256.Alg() {
				return nil, fmt.Errorf("unexpected signing method")
			}
			return key, nil
		},
		jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}),
		jwt.WithExpirationRequired(),
	)
	if err != nil || !t.Valid {
		return false
	}
	if claims.Subject != "ARTEX" || claims.IssuedAt == nil || claims.IssuedAt.Time.IsZero() {
		return false
	}
	if claims.Pwd != version {
		return false
	}
	if expectedSID != "" && subtle.ConstantTimeCompare([]byte(claims.SID), []byte(expectedSID)) != 1 {
		return false
	}
	if claims.Gen != expectedGen {
		return false
	}
	return true
}

// sessionOK reports whether token is still a session for the password version,
// session ID, and logout generation this process currently holds. A failed version
// read or wiped private state rejects every token.
func (s *Server) sessionOK(token string) bool {
	if s == nil || s.privateWiped.Load() || s.pwdState.Load() == pwdUnreadable {
		return false
	}
	s.jwtMu.RLock()
	key := bytes.Clone(s.jwtKey)
	sid := s.sessionID
	s.jwtMu.RUnlock()
	if s.privateWiped.Load() || len(key) == 0 {
		return false
	}
	if s.privateMode && sid == "" {
		return false
	}
	return verifyJWTSession(token, key, s.pwdVersion.Load(), sid, s.sessionGen.Load())
}

func (s *Server) passwordHashKey() string {
	if s.authHashKey != "" {
		return s.authHashKey
	}
	return authPassKey
}

func (s *Server) passwordVersionKey() string {
	if s.authVersionKey != "" {
		return s.authVersionKey
	}
	return authPwdVersionKey
}

// applyPasswordVersion records a version that was just committed.
func (s *Server) applyPasswordVersion(n int64) {
	s.pwdVersion.Store(n)
	s.pwdState.Store(pwdReady)
}

// jwtSubject returns the subject of tokenStr when it is a valid, non-expired
// HS256 token, and "" otherwise.
func jwtSubject(tokenStr string, key []byte) string {
	if len(key) == 0 {
		return ""
	}
	var claims jwt.RegisteredClaims
	t, err := jwt.ParseWithClaims(
		tokenStr,
		&claims,
		func(t *jwt.Token) (any, error) {
			if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok || t.Method.Alg() != jwt.SigningMethodHS256.Alg() {
				return nil, fmt.Errorf("unexpected signing method")
			}
			return key, nil
		},
		jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}),
		jwt.WithExpirationRequired(),
	)
	if err != nil || !t.Valid {
		return ""
	}
	return claims.Subject
}

// approver is who a human decision is recorded for: the subject of the
// request's session token.
func (s *Server) approver(r *http.Request) string {
	tok := extractToken(r)
	if !s.sessionOK(tok) {
		return ""
	}
	s.jwtMu.RLock()
	key := bytes.Clone(s.jwtKey)
	s.jwtMu.RUnlock()
	return jwtSubject(tok, key)
}

// sessionCookieName is the cookie that carries the session token next to the
// bearer header. The server sets it HttpOnly; a cookie that arrives without the
// attribute (the launcher app sets its own) is accepted all the same.
const sessionCookieName = "artex_token"

// extractToken reads the JWT from Authorization: Bearer or the session cookie.
// URLs must never carry reusable session credentials, including for SSE.
func extractToken(r *http.Request) string {
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
		return strings.TrimPrefix(h, "Bearer ")
	}
	if c, err := r.Cookie(sessionCookieName); err == nil && c.Value != "" {
		return c.Value
	}
	return ""
}

// setSessionCookie hands the session token to the browser as a cookie that
// scripts cannot read. Cookies are shared by every port of a host, so a script
// cookie would be readable by any page the operator opens on another local
// port. SameSite=Strict keeps it off requests that start on another site; the
// lifetime is the token's; Secure follows the request's transport (see isHTTPS).
func (s *Server) setSessionCookie(w http.ResponseWriter, r *http.Request, token string) {
	maxAge := int(jwtTTL / time.Second)
	if s.privateMode {
		// Browser-session cookie in private mode: never persisted across restarts.
		maxAge = 0
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    token,
		Path:     "/",
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   s.isHTTPS(r),
		SameSite: http.SameSiteStrictMode,
	})
}

// clearSessionCookie tells the browser to drop the cookie. A script cannot do
// that to an HttpOnly cookie, so logout and a dead cookie go through here. It
// repeats the attributes of setSessionCookie so the browser matches the cookie
// it stored.
func (s *Server) clearSessionCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		Expires:  time.Unix(0, 0),
		HttpOnly: true,
		Secure:   s.isHTTPS(r),
		SameSite: http.SameSiteStrictMode,
	})
}

// clearRejectedCookie is called when the request's token was not a session: if
// that token came from the cookie, the cookie is dead weight and is expired.
// A bad bearer token leaves the cookie alone.
func (s *Server) clearRejectedCookie(w http.ResponseWriter, r *http.Request) {
	if cookieAuthenticated(r) {
		s.clearSessionCookie(w, r)
	}
}

// POST /api/auth/logout — increments server-side session generation and expires
// the session cookie. It asks for no token: it has to work when the session is
// already gone. Like login it refuses a request from another origin, so a
// foreign page cannot end the operator's session.
func (s *Server) authLogout(w http.ResponseWriter, r *http.Request) {
	if s.refuseCrossSite(w, r) {
		return
	}
	priv := s.privateMode || isPrivateMode()
	authed := s.sessionOK(extractToken(r))
	s.sessionMu.Lock()
	gen := s.sessionGen.Add(1)
	s.clearSessionCookie(w, r)
	if !s.privateMode && s.m != nil && s.m.pg != nil {
		_ = s.m.pg.SetSetting(authSessionGenKey, strconv.FormatInt(gen, 10))
	}
	s.sessionMu.Unlock()
	if priv {
		w.Header().Set("Clear-Site-Data", `"cache", "cookies", "storage"`)
		if authed {
			logSink.Clear()
			s.stopActivePrivateRuns()
		}
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// POST /api/auth/session — sets the session cookie for the bearer token the
// request carries. The UI keeps its token in localStorage and sends it as a
// header, which needs no cookie; the route guard of `next dev` (web/src/proxy.ts)
// reads the cookie. A client whose token outlived its cookie (expired, cleared,
// withheld by SameSite=Strict on a link from another site) asks for it here.
// Only a bearer token counts, not the cookie itself.
func (s *Server) authSession(w http.ResponseWriter, r *http.Request) {
	if s.refuseCrossSite(w, r) {
		return
	}
	h := r.Header.Get("Authorization")
	tok := strings.TrimPrefix(h, "Bearer ")
	s.sessionMu.RLock()
	defer s.sessionMu.RUnlock()
	if !strings.HasPrefix(h, "Bearer ") || !s.sessionOK(tok) {
		writeErr(w, 401, "token is invalid or expired")
		return
	}
	s.setSessionCookie(w, r, tok)
	writeJSON(w, 200, map[string]any{"ok": true})
}

// cookieAuthenticated reports whether extractToken takes the session from the
// artex_token cookie. The browser attaches that cookie on its own, to requests
// a foreign page makes as well; a bearer token is put there by the caller.
func cookieAuthenticated(r *http.Request) bool {
	if strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
		return false
	}
	c, err := r.Cookie(sessionCookieName)
	return err == nil && c.Value != ""
}

// sameOrigin reports whether the browser states that the request comes from a
// page of this server: Sec-Fetch-Site is same-origin, or Origin names the
// scheme, host and port the request was sent to. Scripts can set neither
// header. A request that carries neither is not same-origin.
func sameOrigin(r *http.Request) bool {
	if r.Header.Get("Sec-Fetch-Site") == "same-origin" {
		return true
	}
	return originMatchesRequest(r)
}

// originMatchesRequest checks strictly whether the Origin header matches the
// request's scheme and host:port, without trusting Sec-Fetch-Site. Used by
// cors() before echoing Access-Control-Allow-Origin so a non-browser caller or
// proxy cannot trigger reflection of an arbitrary Origin via Sec-Fetch-Site.
func originMatchesRequest(r *http.Request) bool {
	return originMatchesScheme(r, r.TLS != nil)
}

// originMatchesScheme is originMatchesRequest with the scheme the request was
// sent over given by the caller: https, or http.
func originMatchesScheme(r *http.Request, https bool) bool {
	o, err := url.Parse(r.Header.Get("Origin"))
	if err != nil || o.Host == "" {
		return false
	}
	scheme := "http"
	if https {
		scheme = "https"
	}
	return strings.EqualFold(o.Scheme, scheme) && hostWithPort(o.Host, scheme) == hostWithPort(r.Host, scheme)
}

// crossSiteBrowserRequest reports whether the browser marks the request as
// coming from another origin. Sec-Fetch-Site, when present, is the browser's
// own statement: anything but same-origin (or none, an address typed by the
// user) is foreign, and same-origin stands even when Origin differs from the
// Host this server sees, as behind `next dev` (the proxy rewrites Host) or a
// TLS-terminating proxy. Without it Origin is compared with the request, as
// in originMatchesRequest, over the scheme the browser used: https also when
// a trusted proxy ended TLS and says so (isHTTPS), or a browser that sends no
// fetch metadata could not log in behind such a proxy. A request with neither
// header (the launcher's client, curl) is not a browser request and is not
// foreign. Scripts cannot set either header, so a page cannot present itself
// as same-origin.
func (s *Server) crossSiteBrowserRequest(r *http.Request) bool {
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" {
		return site != "same-origin" && site != "none"
	}
	if r.Header.Get("Origin") == "" {
		return false
	}
	return !originMatchesScheme(r, s.isHTTPS(r))
}

// refuseCrossSite answers 403 and reports true for a request that
// crossSiteBrowserRequest flags. The auth endpoints that count attempts or
// change the session call it before anything is counted or changed: every
// local client shares one address, so a page on another origin could otherwise
// use up the operator's budget.
func (s *Server) refuseCrossSite(w http.ResponseWriter, r *http.Request) bool {
	if !s.crossSiteBrowserRequest(r) {
		return false
	}
	writeErr(w, 403, "request refused: it comes from another origin than the console")
	return true
}

// hostWithPort returns host in lower case with its port, the scheme's default
// when host names none.
func hostWithPort(host, scheme string) string {
	u := url.URL{Host: host}
	port := u.Port()
	if port == "" {
		port = "80"
		if scheme == "https" {
			port = "443"
		}
	}
	return strings.ToLower(u.Hostname()) + ":" + port
}

// loopbackOrigin reports whether the Origin and the request target are both
// loopback names, on any port. `next dev` serves the console on :3000 and opens
// the live streams directly against the Go backend on :8787, which is a
// cross-origin request that the strict same-origin policy refuses. Only cors()
// uses this: sameOrigin() keeps its strict check for cookie-based writes.
func loopbackOrigin(r *http.Request) bool {
	o, err := url.Parse(r.Header.Get("Origin"))
	if err != nil || o.Host == "" {
		return false
	}
	target := url.URL{Host: r.Host}
	return isLoopbackHost(o.Hostname()) && isLoopbackHost(target.Hostname())
}

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// requireAuth wraps h with JWT validation.
// /api/auth/*, /api/health and /api/ready are exempt.
// A state-changing request whose session is the cookie must be same-origin
// (see sameOrigin), so that a foreign page cannot act with the operator's
// session. Requests that carry a bearer token, and GET and HEAD, are not checked.
func (s *Server) requireAuth(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if strings.HasPrefix(p, "/api/auth/") || p == "/api/health" || p == "/api/ready" {
			h.ServeHTTP(w, r)
			return
		}
		tok := extractToken(r)
		if tok == "" {
			writeErr(w, 401, "Unauthorized")
			return
		}
		if !s.sessionOK(tok) {
			s.clearRejectedCookie(w, r)
			writeErr(w, 401, "token is invalid or expired")
			return
		}
		switch r.Method {
		case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
			if cookieAuthenticated(r) && !sameOrigin(r) {
				writeErr(w, 403, "cross-origin request refused: a cookie session can change state only from the console's own origin; send the token as Authorization: Bearer instead")
				return
			}
		}
		h.ServeHTTP(w, r)
	})
}

// GET /api/auth/status — reports whether the admin password has been initialised.
// A read failure must answer 503, not initialized:false: on initialized:false the
// frontend ships the user to /setup to set a password (login/page.tsx); wrapping a
// database outage in a 200 pushes the user toward overwriting the existing password.
func (s *Server) authStatus(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	hash, _, err := pg.GetSetting(s.passwordHashKey())
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	s.jwtMu.RLock()
	sid := s.sessionID
	s.jwtMu.RUnlock()
	out := map[string]any{
		"initialized":  hash != "",
		"private_mode": s.privateMode,
	}
	if s.privateMode || sid != "" {
		out["session_id"] = sid
	}
	writeJSON(w, 200, out)
}

// setupTokenOut is where the setup token is printed: the stderr of the process.
// It is a variable so that tests can capture it.
var setupTokenOut io.Writer = os.Stderr

// initSetupToken generates the one-time setup token when no admin password is set
// and prints it on the server console. Without it, anyone who can reach the port
// before the operator could claim the instance through POST /api/auth/init.
// The token goes to stderr directly, not through the standard logger: the log
// sink keeps every line for /api/logs and persists it.
func (s *Server) initSetupToken() {
	if s.m == nil || s.m.pg == nil {
		return
	}
	var hash string
	var err error
	for attempt := 1; attempt <= 3; attempt++ {
		var ok bool
		hash, ok, err = s.m.pg.GetSetting(s.passwordHashKey())
		if err == nil {
			if ok && hash != "" {
				return
			}
			break
		}
		log.Printf("[auth] password lookup attempt %d/3: %v", attempt, err)
		if attempt < 3 {
			time.Sleep(time.Duration(attempt) * 100 * time.Millisecond)
		}
	}
	if err != nil {
		log.Printf("[auth] password lookup failed; not issuing a setup token: %v", err)
		return
	}
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		log.Fatalf("[auth] generate setup token: %v", err)
	}
	token := hex.EncodeToString(buf)
	s.setupMu.Lock()
	s.setupToken = token
	s.setupMu.Unlock()
	fmt.Fprintln(setupTokenOut, time.Now().Format("2006/01/02 15:04:05"), "[auth] no admin password is set. Setup token for the /setup page:", token)
	log.Printf("[auth] no admin password is set. The setup token for the /setup page was printed on the server console (stderr); it is not kept in this log")
}

// loadPasswordVersion reads auth.password_version. A missing key leaves the
// version at zero, which accepts every valid token. A read that still fails
// after three tries rejects every token. Login calls this again when the
// state is unreadable, and stays closed if that read fails too.
func (s *Server) loadPasswordVersion() {
	if s.m == nil || s.m.pg == nil {
		return
	}
	var raw string
	var ok bool
	var err error
	for attempt := 1; attempt <= 3; attempt++ {
		raw, ok, err = s.m.pg.GetSetting(s.passwordVersionKey())
		if err == nil {
			break
		}
		log.Printf("[auth] password version attempt %d/3: %v", attempt, err)
		if attempt < 3 {
			time.Sleep(time.Duration(attempt) * 100 * time.Millisecond)
		}
	}
	if err != nil {
		log.Printf("[auth] password version unreadable; rejecting sessions until login can read it: %v", err)
		s.pwdState.Store(pwdUnreadable)
		return
	}
	if !ok || raw == "" {
		s.pwdVersion.Store(0)
		s.pwdState.Store(pwdReady)
		return
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || n < 0 {
		log.Printf("[auth] password version %q is not a counter; rejecting sessions until login can read it", raw)
		s.pwdState.Store(pwdUnreadable)
		return
	}
	s.applyPasswordVersion(n)
}

// checkSetupToken compares got with the active setup token in constant time.
// It fails when no token is active.
func (s *Server) checkSetupToken(got string) bool {
	s.setupMu.Lock()
	defer s.setupMu.Unlock()
	return s.setupToken != "" && subtle.ConstantTimeCompare([]byte(got), []byte(s.setupToken)) == 1
}

// POST /api/auth/init — sets the password for the first time; rejected if already set.
// Requires the setup token from the server log.
func (s *Server) authInit(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	existing, _, err := pg.GetSetting(s.passwordHashKey())
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if existing != "" {
		writeErr(w, 403, "Password is already set")
		return
	}
	var req struct {
		Password   string `json:"password"`
		SetupToken string `json:"setup_token"`
	}
	if err := decode(w, r, &req); err != nil || req.Password == "" {
		writeErr(w, 400, "Password cannot be empty")
		return
	}
	// 403, not 401: the frontend treats any 401 as an expired session and redirects to /login.
	if !s.checkSetupToken(req.SetupToken) {
		writeErr(w, 403, "Invalid setup token. The server log prints it at startup while no password is set")
		return
	}
	if msg := validatePassword(req.Password); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
	if err != nil {
		writeErr(w, 500, "Password encryption failed")
		return
	}
	// The hash and version commit in one transaction. ON CONFLICT DO NOTHING on the
	// hash keeps the first password: the GetSetting above is only a fast-fail path.
	// bcrypt runs tens of milliseconds, another request may set the password meanwhile, and the read check itself can fail under an outage.
	version, inserted, err := pg.InsertPassword(s.passwordHashKey(), string(hash), s.passwordVersionKey())
	if err != nil {
		writeErr(w, 500, "Save failed: "+err.Error())
		return
	}
	if !inserted {
		writeErr(w, 403, "Password is already set")
		return
	}
	s.setupMu.Lock()
	s.setupToken = ""
	s.setupMu.Unlock()
	s.applyPasswordVersion(version)
	s.sessionMu.RLock()
	tok, err := s.signSessionToken(version)
	if err != nil {
		s.sessionMu.RUnlock()
		writeErr(w, 500, "token generation failed")
		return
	}
	s.setSessionCookie(w, r, tok)
	s.sessionMu.RUnlock()
	writeJSON(w, 200, map[string]any{"token": tok})
}

// POST /api/auth/change-password — changes the admin password. Requires a valid
// token (this route is under /api/auth/* which requireAuth exempts, so the token
// is validated here) AND the current password.
func (s *Server) authChangePassword(w http.ResponseWriter, r *http.Request) {
	if s.refuseCrossSite(w, r) {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	if !s.sessionOK(extractToken(r)) {
		s.clearRejectedCookie(w, r)
		writeErr(w, 401, "Unauthorized")
		return
	}
	if wait := s.passwordChangeWait(r); wait > 0 {
		secs := int((wait + time.Second - 1) / time.Second)
		w.Header().Set("Retry-After", strconv.Itoa(secs))
		writeErr(w, 429, fmt.Sprintf("Too many password change attempts, try again in %d seconds", secs))
		return
	}
	var req struct {
		OldPassword string `json:"old_password"`
		NewPassword string `json:"new_password"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, "Invalid request format")
		return
	}
	if req.NewPassword == "" {
		writeErr(w, 400, "New password cannot be empty")
		return
	}
	if msg := validatePassword(req.NewPassword); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	hash, ok, err := pg.GetSetting(s.passwordHashKey())
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if !ok || hash == "" {
		writeErr(w, 403, "Password not initialized; set a password first")
		return
	}
	if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(req.OldPassword)); err != nil {
		writeErr(w, 401, "Current password is wrong")
		return
	}
	newHash, err := bcrypt.GenerateFromPassword([]byte(req.NewPassword), bcrypt.DefaultCost)
	if err != nil {
		writeErr(w, 500, "Password encryption failed")
		return
	}
	// Hash and version commit together. A failed write returns 500 and leaves
	// the previous session valid. This response has no replacement token.
	version, err := pg.RotatePassword(s.passwordHashKey(), string(newHash), s.passwordVersionKey())
	if err != nil {
		writeErr(w, 500, "Save failed: "+err.Error())
		return
	}
	s.passwordChangeReset(r)
	s.applyPasswordVersion(version)
	writeJSON(w, 200, map[string]any{"ok": true})
}

// passwordChangeWait records one authenticated change-password attempt against
// the client IP and the session token. Either bucket can block; rotating the
// source address with a stolen token still hits the token bucket.
func (s *Server) passwordChangeWait(r *http.Request) time.Duration {
	if s.pwdLimit == nil {
		return 0
	}
	ip := clientIP(r, s.trustedProxies)
	tok := pwdLimitTokenPrefix + extractToken(r)
	return max(s.pwdLimit.allow(ip), s.pwdLimit.allow(tok))
}

func (s *Server) passwordChangeReset(r *http.Request) {
	if s.pwdLimit == nil {
		return
	}
	s.pwdLimit.reset(clientIP(r, s.trustedProxies))
	s.pwdLimit.reset(pwdLimitTokenPrefix + extractToken(r))
}

// POST /api/auth/login — validates username/password and returns a JWT.
func (s *Server) authLogin(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	s.login(w, r, pg.GetSetting)
}

// login is authLogin past the data-source check; getSetting is pg.GetSetting,
// a parameter so tests can run it without PostgreSQL. A request the browser
// marks as coming from another origin is refused first and not counted. Every
// other attempt counts against the caller's IP (s.loginLimit, keyed by clientIP) and a successful
// one clears it. There is no per-account lockout and no password length check here.
func (s *Server) login(w http.ResponseWriter, r *http.Request, getSetting func(string) (string, bool, error)) {
	if s.refuseCrossSite(w, r) {
		return
	}
	ip := clientIP(r, s.trustedProxies)
	if wait := s.loginLimit.allow(ip); wait > 0 {
		secs := int((wait + time.Second - 1) / time.Second)
		w.Header().Set("Retry-After", strconv.Itoa(secs))
		writeErr(w, 429, fmt.Sprintf("Too many login attempts, try again in %d seconds", secs))
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, "Invalid request format")
		return
	}
	if req.Username != "ARTEX" {
		writeErr(w, 401, "Incorrect username or password")
		return
	}
	hash, ok, err := getSetting(s.passwordHashKey())
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if !ok || hash == "" {
		writeErr(w, 403, "Password not initialized; set a password first")
		return
	}
	if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(req.Password)); err != nil {
		writeErr(w, 401, "Incorrect username or password")
		return
	}
	s.loginLimit.reset(ip)
	if s.pwdState.Load() == pwdUnreadable {
		s.loadPasswordVersion()
	}
	if s.pwdState.Load() == pwdUnreadable {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	s.sessionMu.RLock()
	tok, err := s.signSessionToken(s.pwdVersion.Load())
	if err != nil {
		s.sessionMu.RUnlock()
		writeErr(w, 500, "token generation failed")
		return
	}
	s.setSessionCookie(w, r, tok)
	s.sessionMu.RUnlock()
	writeJSON(w, 200, map[string]any{"token": tok})
}

func (s *Server) loadSessionGen() {
	if s.privateMode || s.m == nil || s.m.pg == nil {
		return
	}
	raw, ok, err := s.m.pg.GetSetting(authSessionGenKey)
	if err != nil || !ok || raw == "" {
		return
	}
	n, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil || n <= 0 {
		return
	}
	for {
		cur := s.sessionGen.Load()
		if n <= cur || s.sessionGen.CompareAndSwap(cur, n) {
			return
		}
	}
}

func (s *Server) stopActivePrivateRuns() []<-chan struct{} {
	if s == nil {
		return nil
	}
	if s.browser != nil {
		s.browser.Stop()
	}
	s.chatMu.Lock()
	cancels := make([]context.CancelCauseFunc, 0, len(s.chatCancel))
	for _, cancel := range s.chatCancel {
		if cancel != nil {
			cancels = append(cancels, cancel)
		}
	}
	s.chatMu.Unlock()
	for _, cancel := range cancels {
		cancel(agent.AbortChatStoppedByUser)
	}
	return s.cancelAllSideRuns()
}

// WipePrivateSession scrubs ephemeral signing material, invalidates active
// sessions, stops active runs, cleans up private DB rows, clears the in-memory
// log ring, and removes private session data/files on exit.
func (s *Server) WipePrivateSession() {
	s.WipePrivateRuntimeAndDB()
	s.WipePrivateDataDir()
}

// WipePrivateRuntimeAndDB stops active browser/task/chat/side runs, scrubs
// in-memory signing keys, clears the log ring, and deletes private database rows
// while PostgreSQL is still open.
func (s *Server) WipePrivateRuntimeAndDB() {
	if s == nil {
		return
	}
	priv := s.privateMode || isPrivateMode()
	ephem := priv || isEphemeralJWT()
	if !ephem {
		return
	}
	s.privateWiped.Store(true)
	s.sessionMu.Lock()
	s.sessionGen.Add(1)
	s.sessionMu.Unlock()

	s.jwtMu.Lock()
	clear(s.jwtKey)
	s.jwtKey = nil
	s.sessionID = ""
	s.jwtMu.Unlock()

	db.WipeEphemeralSecret()
	if !priv {
		return
	}
	logSink.Clear()

	sideDone := s.stopActivePrivateRuns()
	waitCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if s.engine != nil {
		_ = s.engine.Wait(waitCtx)
	}
	drained := make(chan struct{})
	go func() {
		s.archiveWG.Wait()
		s.chatWG.Wait()
		for _, ch := range sideDone {
			<-ch
		}
		if s.side != nil && s.side.done != nil {
			select {
			case <-s.side.done:
			case <-waitCtx.Done():
			}
		}
		close(drained)
	}()
	select {
	case <-drained:
	case <-waitCtx.Done():
	}

	s.chatMu.Lock()
	convIDs := make([]int64, 0, len(s.privateConvs))
	for id := range s.privateConvs {
		convIDs = append(convIDs, id)
	}
	clear(s.privateConvs)
	s.chatMu.Unlock()

	for _, id := range convIDs {
		if s.m != nil && s.m.pg != nil {
			_ = s.m.pg.DeleteConversation(id)
		}
		s.removeConversationFiles(id)
	}
}

// WipePrivateDataDir removes private session directories and temporary files.
// Callers running alongside an open Manager should call this after mgr.Close().
func (s *Server) WipePrivateDataDir() {
	if s == nil || (!s.privateMode && !isPrivateMode()) {
		return
	}
	if s.m != nil && s.m.dir != "" {
		for _, sub := range []string{
			"drafts", "sessions", "transcripts", "noa", sharedBrowserProfileDir,
			"traffic", "evidence", "tasks", "spill", "archives",
			"exec-home", "exec-scope", "exec-scripts", ".tmp",
		} {
			_ = os.RemoveAll(filepath.Join(s.m.dir, sub))
		}
	}
	_ = os.RemoveAll(filepath.Join(os.TempDir(), "norma"))
}
