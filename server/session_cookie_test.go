package server

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/Autumn-27/artex/db"
)

// sessionCookieOf returns the artex_token cookie among the response's
// Set-Cookie headers, or nil.
func sessionCookieOf(w *httptest.ResponseRecorder) *http.Cookie {
	for _, c := range w.Result().Cookies() {
		if c.Name == "artex_token" {
			return c
		}
	}
	return nil
}

// wantSessionCookie checks the attributes every handout carries: scripts
// cannot read it, other sites do not get it sent, it covers the whole host and
// lives as long as the token. Secure only when the request came over TLS.
func wantSessionCookie(t *testing.T, c *http.Cookie, value string, secure bool) {
	t.Helper()
	if c == nil {
		t.Fatal("no artex_token cookie in the response")
	}
	if c.Value != value {
		t.Errorf("cookie value=%q want the session token %q", c.Value, value)
	}
	if !c.HttpOnly {
		t.Error("cookie is not HttpOnly: a script could read the session")
	}
	if c.SameSite != http.SameSiteStrictMode {
		t.Errorf("cookie SameSite=%v want Strict", c.SameSite)
	}
	if c.Path != "/" {
		t.Errorf("cookie Path=%q want /", c.Path)
	}
	if want := int(jwtTTL / time.Second); c.MaxAge != want {
		t.Errorf("cookie Max-Age=%d want %d (the token's lifetime)", c.MaxAge, want)
	}
	if c.Secure != secure {
		t.Errorf("cookie Secure=%v want %v", c.Secure, secure)
	}
	if c.Domain != "" {
		t.Errorf("cookie Domain=%q want none (host-only)", c.Domain)
	}
}

// wantExpiredCookie checks the cookie a logout sends: the same name, path and
// protection attributes (so the browser matches the stored one) and a lifetime
// that ends it.
func wantExpiredCookie(t *testing.T, c *http.Cookie, secure bool) {
	t.Helper()
	if c == nil {
		t.Fatal("no artex_token cookie in the response")
	}
	if c.Value != "" || c.MaxAge != -1 || c.Path != "/" || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Secure != secure {
		t.Errorf("cookie=%+v want an empty value, Max-Age=0, Path=/, HttpOnly, SameSite=Strict, Secure=%v", c, secure)
	}
	if c.Expires.IsZero() || c.Expires.After(time.Now()) {
		t.Errorf("cookie Expires=%v want a date in the past", c.Expires)
	}
}

// loginStub is a Server whose login reads a stored hash of oldPassword from a
// stub instead of PostgreSQL, and a way to send it a login request.
func loginStub(t *testing.T) (*Server, func(r *http.Request) *httptest.ResponseRecorder) {
	t.Helper()
	hash, err := bcrypt.GenerateFromPassword([]byte(oldPassword), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	getSetting := func(key string) (string, bool, error) {
		if key != authPassKey {
			return "", false, nil
		}
		return string(hash), true, nil
	}
	clk := newFakeClock()
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef"), loginLimit: newLoginLimiter(clk.now), pwdLimit: newLoginLimiter(clk.now)}
	return s, func(r *http.Request) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		s.login(w, r, getSetting)
		return w
	}
}

func loginRequest(password string) *http.Request {
	r := httptest.NewRequest("POST", "/api/auth/login", strings.NewReader(fmt.Sprintf(`{"username":"ARTEX","password":%q}`, password)))
	r.RemoteAddr = "192.0.2.30:40000"
	return r
}

func bodyToken(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	var out struct {
		Token string `json:"token"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil || out.Token == "" {
		t.Fatalf("status=%d body=%s, want a token", w.Code, w.Body.String())
	}
	return out.Token
}

func TestLoginSetsHttpOnlySessionCookie(t *testing.T) {
	s, send := loginStub(t)

	w := send(loginRequest(oldPassword))
	wantSessionCookie(t, sessionCookieOf(w), bodyToken(t, w), false)
	// The body still carries the token: the launcher and the UI read it from there.
	if !s.sessionOK(bodyToken(t, w)) {
		t.Error("the handed-out token is not a session")
	}

	// Over TLS the cookie is Secure.
	r := loginRequest(oldPassword)
	r.TLS = &tls.ConnectionState{}
	w = send(r)
	wantSessionCookie(t, sessionCookieOf(w), bodyToken(t, w), true)

	// Behind a proxy: X-Forwarded-Proto counts only from a trusted peer.
	r = loginRequest(oldPassword)
	r.Header.Set("X-Forwarded-Proto", "https")
	w = send(r)
	wantSessionCookie(t, sessionCookieOf(w), bodyToken(t, w), false)
	s.trustedProxies = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
	r = loginRequest(oldPassword)
	r.Header.Set("X-Forwarded-Proto", "https")
	w = send(r)
	wantSessionCookie(t, sessionCookieOf(w), bodyToken(t, w), true)
}

// Negative control: nothing that is not a login hands out a cookie.
func TestRefusedLoginSetsNoCookie(t *testing.T) {
	s, send := loginStub(t)
	if w := send(loginRequest("wrong-password")); w.Code != 401 || w.Header().Get("Set-Cookie") != "" {
		t.Errorf("wrong password: status=%d Set-Cookie=%q, want 401 and none", w.Code, w.Header().Get("Set-Cookie"))
	}
	r := loginRequest(oldPassword)
	r.Header.Set("Origin", "https://evil.example")
	if w := send(r); w.Code != 403 || w.Header().Get("Set-Cookie") != "" {
		t.Errorf("cross-site: status=%d Set-Cookie=%q, want 403 and none", w.Code, w.Header().Get("Set-Cookie"))
	}
	for i := 0; i < loginMaxAttempts; i++ {
		send(loginRequest("wrong-password"))
	}
	if w := send(loginRequest(oldPassword)); w.Code != 429 || w.Header().Get("Set-Cookie") != "" {
		t.Errorf("blocked: status=%d Set-Cookie=%q, want 429 and none", w.Code, w.Header().Get("Set-Cookie"))
	}
	_ = s
}

func TestLogoutExpiresTheCookie(t *testing.T) {
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef")}
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	send := func(secure bool, hdr map[string]string, cookie string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/api/auth/logout", nil)
		if secure {
			r.TLS = &tlsState
		}
		if cookie != "" {
			r.AddCookie(&http.Cookie{Name: "artex_token", Value: cookie})
		}
		for k, v := range hdr {
			r.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		s.authLogout(w, r)
		return w
	}
	// With a live session, with a dead one and with none: the point of logout
	// is that it works when the session is already gone.
	for name, cookie := range map[string]string{"valid cookie": tok, "garbage cookie": "garbage", "no cookie": ""} {
		w := send(false, map[string]string{"Origin": "http://example.com", "Sec-Fetch-Site": "same-origin"}, cookie)
		if w.Code != 200 {
			t.Errorf("%s: status=%d want 200", name, w.Code)
		}
		wantExpiredCookie(t, sessionCookieOf(w), false)
	}
	wantExpiredCookie(t, sessionCookieOf(send(true, nil, tok)), true)

	// Negative control: a page of another origin cannot end the session.
	w := send(false, map[string]string{"Origin": "https://evil.example", "Sec-Fetch-Site": "cross-site"}, tok)
	if w.Code != 403 || w.Header().Get("Set-Cookie") != "" {
		t.Errorf("cross-site logout: status=%d Set-Cookie=%q, want 403 and none", w.Code, w.Header().Get("Set-Cookie"))
	}
}

var tlsState = tls.ConnectionState{}

// A cookie that does not carry a session is told to go away, so the browser
// stops sending it; a script cannot do that to an HttpOnly cookie.
func TestRequestWithInvalidCookieTokenExpiresIt(t *testing.T) {
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef")}
	good, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := signJWT([]byte("another-key-another-key-another!"))
	if err != nil {
		t.Fatal(err)
	}
	h := s.requireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	send := func(method string, secure bool, hdr map[string]string, cookie string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "/api/tasks", nil)
		if secure {
			r.TLS = &tlsState
		}
		if cookie != "" {
			r.AddCookie(&http.Cookie{Name: "artex_token", Value: cookie})
		}
		for k, v := range hdr {
			r.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	for name, cookie := range map[string]string{"garbage": "garbage", "signed with another key": foreign} {
		for _, method := range []string{"GET", "POST"} {
			w := send(method, false, map[string]string{"Sec-Fetch-Site": "same-origin"}, cookie)
			// A POST that fails the token check is answered 401 before the CSRF rule.
			if w.Code != 401 {
				t.Errorf("%s cookie, %s: status=%d want 401", name, method, w.Code)
			}
			wantExpiredCookie(t, sessionCookieOf(w), false)
		}
		wantExpiredCookie(t, sessionCookieOf(send("GET", true, nil, cookie)), true)
	}

	// Negative controls: nothing is expired when the cookie is fine or was not
	// what the request was judged by.
	for name, tc := range map[string]struct {
		hdr    map[string]string
		cookie string
		want   int
	}{
		"valid cookie":                   {nil, good, 204},
		"no token at all":                {nil, "", 401},
		"valid bearer, garbage cookie":   {map[string]string{"Authorization": "Bearer " + good}, "garbage", 204},
		"garbage bearer, valid cookie":   {map[string]string{"Authorization": "Bearer garbage"}, good, 401},
		"garbage bearer, garbage cookie": {map[string]string{"Authorization": "Bearer garbage"}, "garbage", 401},
	} {
		w := send("GET", false, tc.hdr, tc.cookie)
		if w.Code != tc.want || w.Header().Get("Set-Cookie") != "" {
			t.Errorf("%s: status=%d Set-Cookie=%q, want %d and none", name, w.Code, w.Header().Get("Set-Cookie"), tc.want)
		}
	}
}

// POST /api/auth/session gives a client that holds a valid bearer token (the
// localStorage session) the cookie again, which `next dev`'s route guard
// reads. Without it a session whose cookie is gone could not get it back
// from a script.
func TestSessionEndpointSetsTheCookieForAValidBearer(t *testing.T) {
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef")}
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	send := func(secure bool, hdr map[string]string, cookie string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/api/auth/session", nil)
		if secure {
			r.TLS = &tlsState
		}
		if cookie != "" {
			r.AddCookie(&http.Cookie{Name: "artex_token", Value: cookie})
		}
		for k, v := range hdr {
			r.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		s.authSession(w, r)
		return w
	}
	same := map[string]string{"Origin": "http://example.com", "Sec-Fetch-Site": "same-origin"}
	bearer := func(extra map[string]string, tok string) map[string]string {
		h := map[string]string{"Authorization": "Bearer " + tok}
		for k, v := range extra {
			h[k] = v
		}
		return h
	}
	w := send(false, bearer(same, tok), "")
	if w.Code != 200 {
		t.Fatalf("status=%d want 200; body=%s", w.Code, w.Body.String())
	}
	wantSessionCookie(t, sessionCookieOf(w), tok, false)
	wantSessionCookie(t, sessionCookieOf(send(true, bearer(nil, tok), "")), tok, true)
	// A stale cookie is replaced by the token the client holds.
	wantSessionCookie(t, sessionCookieOf(send(false, bearer(nil, tok), "stale")), tok, false)

	// Negative controls: no cookie is minted from anything but a valid bearer
	// token, and not for a page of another origin.
	for name, tc := range map[string]struct {
		hdr    map[string]string
		cookie string
		want   int
	}{
		"no token":                      {nil, "", 401},
		"cookie only, no bearer":        {nil, tok, 401},
		"garbage bearer":                {bearer(nil, "garbage"), "", 401},
		"garbage bearer, valid cookie":  {bearer(nil, "garbage"), tok, 401},
		"valid bearer, cross-site page": {bearer(map[string]string{"Origin": "https://evil.example", "Sec-Fetch-Site": "cross-site"}, tok), "", 403},
	} {
		w := send(false, tc.hdr, tc.cookie)
		if w.Code != tc.want || w.Header().Get("Set-Cookie") != "" {
			t.Errorf("%s: status=%d Set-Cookie=%q, want %d and none", name, w.Code, w.Header().Get("Set-Cookie"), tc.want)
		}
	}
}

// The cookie the launcher app sets itself has no HttpOnly attribute and is
// still a session.
func TestCookieWithoutHttpOnlyStillAuthenticates(t *testing.T) {
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef")}
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	h := s.requireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	r := httptest.NewRequest("GET", "/api/tasks", nil)
	r.Header.Set("Cookie", "artex_token="+tok+"; Path=/")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 204 || w.Header().Get("Set-Cookie") != "" {
		t.Fatalf("status=%d Set-Cookie=%q, want 204 and none", w.Code, w.Header().Get("Set-Cookie"))
	}
}

// The handouts that need the database, through the real routes: first-run
// setup, a change of the password that ends the session, and the routes of
// logout and session being reachable without a token.
func TestSessionCookieThroughRealMux(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	if m.pg == nil {
		db.SkipNoPG(t)
	}
	defer m.Close()
	td := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, td, td, td)
	defer stopTestServer(t, s, cancel)

	stamp := time.Now().UnixNano()
	s.authHashKey = fmt.Sprintf("test.password_hash.%d", stamp)
	s.authVersionKey = fmt.Sprintf("test.password_version.%d", stamp)
	defer func() { // deferred, not t.Cleanup: it must run before m.Close
		_, _ = m.pg.Exec(`DELETE FROM settings WHERE key=$1 OR key=$2 OR key=$3`, s.authHashKey, s.authVersionKey, authSessionGenKey)
	}()
	s.setupMu.Lock()
	s.setupToken = "setup-ok"
	s.setupMu.Unlock()
	h := s.Handler()
	same := map[string]string{"Origin": "http://example.com", "Sec-Fetch-Site": "same-origin", "Content-Type": "application/json"}

	do := func(method, path, body string, headers map[string]string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, csrfRequest(method, path, body, headers))
		return rec
	}

	// First-run setup hands out the session as a cookie too.
	rec := do("POST", "/api/auth/init", `{"password":"correct-horse-1","setup_token":"setup-ok"}`, same)
	tok := bodyToken(t, rec)
	wantSessionCookie(t, sessionCookieOf(rec), tok, false)

	// Login through the mux, and the two cookie routes.
	rec = do("POST", "/api/auth/login", `{"username":"ARTEX","password":"correct-horse-1"}`, same)
	tok = bodyToken(t, rec)
	wantSessionCookie(t, sessionCookieOf(rec), tok, false)
	rec = do("POST", "/api/auth/session", "", map[string]string{"Authorization": "Bearer " + tok, "Sec-Fetch-Site": "same-origin"})
	if rec.Code != 200 {
		t.Fatalf("POST /api/auth/session: status=%d body=%s", rec.Code, rec.Body.String())
	}
	wantSessionCookie(t, sessionCookieOf(rec), tok, false)
	rec = do("POST", "/api/auth/logout", "", map[string]string{"Sec-Fetch-Site": "same-origin"})
	if rec.Code != 200 {
		t.Fatalf("POST /api/auth/logout: status=%d body=%s", rec.Code, rec.Body.String())
	}
	wantExpiredCookie(t, sessionCookieOf(rec), false)
	rec = do("GET", "/api/tasks", "", map[string]string{"Authorization": "Bearer " + tok})
	if rec.Code != 401 {
		t.Fatalf("GET /api/tasks after logout: status=%d want 401", rec.Code)
	}
	rec = do("POST", "/api/auth/login", `{"username":"ARTEX","password":"correct-horse-1"}`, same)
	tok = bodyToken(t, rec)
	wantSessionCookie(t, sessionCookieOf(rec), tok, false)

	// A password change ends every older session. The cookie that carried it
	// is expired by the next request that shows it is dead, including this
	// endpoint's own 401.
	rec = do("POST", "/api/auth/change-password", `{"old_password":"correct-horse-1","new_password":"correct-horse-2"}`, map[string]string{"Authorization": "Bearer " + tok, "Sec-Fetch-Site": "same-origin", "Content-Type": "application/json"})
	if rec.Code != 200 {
		t.Fatalf("change-password: status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = do("POST", "/api/auth/change-password", `{"old_password":"correct-horse-2","new_password":"correct-horse-3"}`, map[string]string{"Cookie": tok, "Sec-Fetch-Site": "same-origin", "Content-Type": "application/json"})
	if rec.Code != 401 {
		t.Fatalf("change-password with the old session's cookie: status=%d want 401", rec.Code)
	}
	wantExpiredCookie(t, sessionCookieOf(rec), false)
	rec = do("GET", "/api/tasks", "", map[string]string{"Cookie": tok})
	if rec.Code != 401 {
		t.Fatalf("GET with the old session's cookie: status=%d want 401", rec.Code)
	}
	wantExpiredCookie(t, sessionCookieOf(rec), false)
	// Negative control: a request with the old token as a bearer gets no cookie action.
	rec = do("GET", "/api/tasks", "", map[string]string{"Authorization": "Bearer " + tok})
	if rec.Code != 401 || rec.Header().Get("Set-Cookie") != "" {
		t.Fatalf("GET with the old token as bearer: status=%d Set-Cookie=%q, want 401 and none", rec.Code, rec.Header().Get("Set-Cookie"))
	}
}
