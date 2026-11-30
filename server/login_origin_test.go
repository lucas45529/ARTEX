package server

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

// limiterEntries is how many keys the limiter tracks right now.
func limiterEntries(l *loginLimiter) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.entries)
}

// browserLogin is a login request as a browser would send it, with the
// headers to add. host is the request target; "" means example.com, the
// httptest default. login reads the stored hash of oldPassword from a stub.
type browserLogin func(host, remote, password string, hdr map[string]string) *httptest.ResponseRecorder

func newBrowserLogin(t *testing.T) (*Server, browserLogin) {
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
	return s, func(host, remote, password string, hdr map[string]string) *httptest.ResponseRecorder {
		if host == "" {
			host = "example.com"
		}
		body := fmt.Sprintf(`{"username":"ARTEX","password":%q}`, password)
		r := httptest.NewRequest("POST", "http://"+host+"/api/auth/login", strings.NewReader(body))
		r.RemoteAddr = remote
		for k, v := range hdr {
			r.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		s.login(w, r, getSetting)
		return w
	}
}

// What a browser sends when a page of another origin posts to the console,
// which answers at http://example.com.
var crossSiteHeaders = map[string]map[string]string{
	"foreign Origin and Sec-Fetch-Site cross-site": {"Origin": "https://evil.example", "Sec-Fetch-Site": "cross-site"},
	"foreign Origin only":                          {"Origin": "https://evil.example"},
	"opaque Origin only":                           {"Origin": "null"},
	"Sec-Fetch-Site cross-site only":               {"Sec-Fetch-Site": "cross-site"},
	"Sec-Fetch-Site same-site only":                {"Sec-Fetch-Site": "same-site"},
	"another port of the host":                     {"Origin": "http://example.com:3000", "Sec-Fetch-Site": "same-site"},
	"another port, no Sec-Fetch-Site":              {"Origin": "http://example.com:3000"},
	"same host over another scheme":                {"Origin": "https://example.com"},
}

// A page on another origin must not be able to use up the operator's login
// budget: in the usual deployment every local client has the same address, so
// ten posts from a page would block the operator with 429 for minutes.
func TestCrossSiteLoginIsRefusedBeforeTheLimiter(t *testing.T) {
	const ip = "192.0.2.20:40000"
	for name, hdr := range crossSiteHeaders {
		t.Run(name, func(t *testing.T) {
			s, post := newBrowserLogin(t)
			for i := 0; i < 30; i++ {
				// Empty posts, the cheapest thing a page can send.
				if w := post("", ip, "", hdr); w.Code != 403 {
					t.Fatalf("request %d: status=%d want 403; body=%s", i+1, w.Code, w.Body.String())
				}
			}
			if n := limiterEntries(s.loginLimit); n != 0 {
				t.Fatalf("limiter tracks %d addresses after refused requests, want 0", n)
			}
			// The operator, from the same address, still gets in: from the
			// console's own origin and with a client that sends neither header.
			if w := post("", ip, oldPassword, map[string]string{"Origin": "http://example.com", "Sec-Fetch-Site": "same-origin"}); w.Code != 200 {
				t.Fatalf("correct login after the refused requests: status=%d want 200; body=%s", w.Code, w.Body.String())
			}
			if w := post("", ip, oldPassword, nil); w.Code != 200 {
				t.Fatalf("correct login without browser headers: status=%d want 200; body=%s", w.Code, w.Body.String())
			}
		})
	}
}

// Safeguard for the limiter itself: without the browser headers the same
// requests are counted as before. The launcher's client and curl send neither.
func TestLoginWithoutBrowserHeadersIsStillCounted(t *testing.T) {
	const ip = "192.0.2.21:40000"
	s, post := newBrowserLogin(t)
	codes := map[int]int{}
	for i := 0; i < 30; i++ {
		codes[post("", ip, "", nil).Code]++
	}
	if codes[401] != loginMaxAttempts || codes[429] != 30-loginMaxAttempts {
		t.Fatalf("status counts=%v, want %d x 401 then %d x 429", codes, loginMaxAttempts, 30-loginMaxAttempts)
	}
	if w := post("", ip, oldPassword, nil); w.Code != 429 {
		t.Fatalf("correct password while blocked: status=%d want 429", w.Code)
	}
	if n := limiterEntries(s.loginLimit); n != 1 {
		t.Fatalf("limiter tracks %d addresses, want 1", n)
	}
}

// Requests the browser marks as coming from the console itself are counted
// and can log in.
func TestSameOriginBrowserLoginIsCounted(t *testing.T) {
	for _, tc := range []struct {
		name, host string
		hdr        map[string]string
	}{
		{"matching Origin and Sec-Fetch-Site same-origin", "", map[string]string{"Origin": "http://example.com", "Sec-Fetch-Site": "same-origin"}},
		{"matching Origin only (no fetch metadata)", "", map[string]string{"Origin": "http://EXAMPLE.com:80"}},
		{"Sec-Fetch-Site same-origin only", "", map[string]string{"Sec-Fetch-Site": "same-origin"}},
		{"Sec-Fetch-Site none", "", map[string]string{"Sec-Fetch-Site": "none"}},
		// `next dev` proxies /api to the backend and rewrites Host to the
		// backend's while Origin stays the page's (measured with the dev
		// server): the browser's own same-origin statement decides.
		{"dev proxy: Host rewritten, Sec-Fetch-Site same-origin", "127.0.0.1:8787", map[string]string{"Origin": "http://localhost:3000", "Sec-Fetch-Site": "same-origin"}},
		// A TLS-terminating proxy: the request reaches us over plain http.
		{"TLS proxy: Origin https, Sec-Fetch-Site same-origin", "", map[string]string{"Origin": "https://console.example.org", "Sec-Fetch-Site": "same-origin"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const ip = "192.0.2.22:40000"
			s, post := newBrowserLogin(t)
			for i := 0; i < loginMaxAttempts; i++ {
				if w := post(tc.host, ip, "wrong-password", tc.hdr); w.Code != 401 {
					t.Fatalf("attempt %d: status=%d want 401; body=%s", i+1, w.Code, w.Body.String())
				}
			}
			if n := limiterEntries(s.loginLimit); n != 1 {
				t.Fatalf("limiter tracks %d addresses after counted attempts, want 1", n)
			}
			if w := post(tc.host, ip, "wrong-password", tc.hdr); w.Code != 429 {
				t.Fatalf("attempt past the limit: status=%d want 429", w.Code)
			}
			// A fresh address with the same request shape logs in.
			if w := post(tc.host, "192.0.2.99:40000", oldPassword, tc.hdr); w.Code != 200 {
				t.Fatalf("correct login: status=%d want 200; body=%s", w.Code, w.Body.String())
			}
		})
	}
}

// The refusal says why and hands out nothing.
func TestCrossSiteLoginRefusalBody(t *testing.T) {
	_, post := newBrowserLogin(t)
	w := post("", "192.0.2.23:40000", oldPassword, map[string]string{"Sec-Fetch-Site": "cross-site"})
	if w.Code != 403 || !strings.Contains(w.Body.String(), "another origin") || strings.Contains(w.Body.String(), "token") {
		t.Fatalf("status=%d body=%s, want 403 with an explanation and no token", w.Code, w.Body.String())
	}
	if w.Header().Get("Set-Cookie") != "" {
		t.Fatalf("a refused request must not set a cookie: %q", w.Header().Get("Set-Cookie"))
	}
}

// change-password counts attempts per IP and per session token, so a page
// on another local port that rides the operator's cookie could burn both
// buckets. It is refused before anything is counted. Without a database the
// handler stops at its data-source check (503), which is what a request that
// is not refused gets here.
func TestCrossSiteChangePasswordIsRefusedBeforeTheLimiter(t *testing.T) {
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef"), m: &Manager{}, pwdLimit: newLoginLimiter(newFakeClock().now)}
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	send := func(hdr map[string]string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/api/auth/change-password", strings.NewReader(`{"old_password":"x","new_password":"y"}`))
		r.RemoteAddr = "192.0.2.24:40000"
		r.AddCookie(&http.Cookie{Name: "artex_token", Value: tok})
		for k, v := range hdr {
			r.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		s.authChangePassword(w, r)
		return w
	}
	for name, hdr := range crossSiteHeaders {
		for i := 0; i < 15; i++ {
			if w := send(hdr); w.Code != 403 {
				t.Fatalf("%s, request %d: status=%d want 403; body=%s", name, i+1, w.Code, w.Body.String())
			}
		}
	}
	if n := limiterEntries(s.pwdLimit); n != 0 {
		t.Fatalf("pwdLimit tracks %d keys after refused requests, want 0", n)
	}
	// Gegenkontrolle: the console's own request gets past the refusal.
	if w := send(map[string]string{"Origin": "http://example.com", "Sec-Fetch-Site": "same-origin"}); w.Code != 503 {
		t.Fatalf("same-origin request: status=%d want 503 (past the refusal); body=%s", w.Code, w.Body.String())
	}
	if w := send(nil); w.Code != 503 {
		t.Fatalf("request without browser headers: status=%d want 503 (past the refusal); body=%s", w.Code, w.Body.String())
	}
}

// A browser that sends Origin but no fetch metadata, behind a proxy that ends TLS:
// the request reaches the server over plain http while the page's origin is https.
// The scheme the trusted proxy reports decides, so the operator can log in; a client
// that is no trusted proxy cannot claim https for itself, and a foreign origin stays
// refused whatever the proxy reports.
func TestBrowserLoginBehindATLSProxyWithoutFetchMetadata(t *testing.T) {
	const proxy, direct = "198.51.100.7:40000", "192.0.2.24:40000"
	const host = "console.example.org"
	https := func(origin string) map[string]string {
		return map[string]string{"Origin": origin, "X-Forwarded-Proto": "https", "X-Forwarded-For": "203.0.113.9"}
	}
	newServer := func(t *testing.T) (*Server, browserLogin) {
		s, post := newBrowserLogin(t)
		s.trustedProxies = []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}
		return s, post
	}

	t.Run("the console's own origin through the proxy", func(t *testing.T) {
		s, post := newServer(t)
		if w := post(host, proxy, "wrong-password", https("https://"+host)); w.Code != 401 {
			t.Fatalf("wrong password: status=%d want 401 (counted, not refused); body=%s", w.Code, w.Body.String())
		}
		if n := limiterEntries(s.loginLimit); n != 1 {
			t.Fatalf("limiter tracks %d addresses after a counted attempt, want 1", n)
		}
		if w := post(host, proxy, oldPassword, https("https://"+host)); w.Code != 200 {
			t.Fatalf("correct login: status=%d want 200; body=%s", w.Code, w.Body.String())
		}
	})

	for name, tc := range map[string]struct {
		remote string
		hdr    map[string]string
	}{
		"a foreign origin through the proxy":            {proxy, https("https://evil.example")},
		"another port of the host through the proxy":    {proxy, https("https://" + host + ":8443")},
		"the http origin while the proxy reports https": {proxy, https("http://" + host)},
		"https claimed by a client that is no proxy":    {direct, https("https://" + host)},
		"the proxy without a report of https":           {proxy, map[string]string{"Origin": "https://" + host}},
	} {
		t.Run(name, func(t *testing.T) {
			s, post := newServer(t)
			if w := post(host, tc.remote, oldPassword, tc.hdr); w.Code != 403 {
				t.Fatalf("status=%d want 403; body=%s", w.Code, w.Body.String())
			}
			if n := limiterEntries(s.loginLimit); n != 0 {
				t.Fatalf("limiter tracks %d addresses after a refused request, want 0", n)
			}
		})
	}
}
