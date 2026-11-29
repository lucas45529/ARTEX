package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

const studioFixtureBody = `{"profile_id":42,"messages":[{"role":"user","text":"Frage eins"},{"role":"assistant","text":"Antwort eins"},{"role":"user","text":"  Nächste Frage\n"}]}`

func studioTextFixturePin(base string) studioTextPin {
	digest := sha256.Sum256([]byte("fixture-key"))
	return newStudioTextPin(base, hex.EncodeToString(digest[:]))
}

func studioTextFixture(base string) *db.LLMProfile {
	return &db.LLMProfile{ID: 42, Format: "openai", Model: "deepseek-studio", BaseURL: base, APIKey: "fixture-key"}
}

func runStudioText(t *testing.T, s *Server, body string, lookup func(int64) (*db.LLMProfile, error)) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/studio-text", strings.NewReader(body))
	s.serveStudioText(w, r, studioTextFixturePin(s.studioTextBase(os.Getenv(studioTextEndpointEnv))), lookup)
	return w
}

func TestStudioTextHTTPWire(t *testing.T) {
	for _, model := range []string{"deepseek-studio", "deepseek-studio-turbo", "deepseek-studio-1m", "mimo-studio", "mimo-studio-1m"} {
		t.Run(model, func(t *testing.T) {
			var hits atomic.Int32
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				if r.Method != "POST" || r.URL.RequestURI() != "/v1/chat/completions" || r.Header.Get("Authorization") != "Bearer fixture-key" {
					t.Errorf("wrong method, path or credentials for selected Studio profile")
				}
				var wire map[string]any
				if err := json.NewDecoder(r.Body).Decode(&wire); err != nil {
					t.Error(err)
					return
				}
				want := map[string]any{
					"model": model, "stream": false, "max_tokens": float64(4096),
					"messages": []any{
						map[string]any{"role": "user", "content": "Frage eins"},
						map[string]any{"role": "assistant", "content": "Antwort eins"},
						map[string]any{"role": "user", "content": "  Nächste Frage\n"},
					},
				}
				if !reflect.DeepEqual(wire, want) {
					t.Errorf("sent additional or changed content: %#v", wire)
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":" Antwort\n","reasoning_content":"internal"},"finish_reason":"stop"}]}`))
			}))
			defer upstream.Close()
			p := studioTextFixture(upstream.URL + "/v1")
			p.Model = model
			t.Setenv(studioTextEndpointEnv, p.BaseURL+"/chat/completions/")
			if model == "deepseek-studio-1m" {
				p.MaxTokens = 65536
			}
			body := strings.Replace(studioFixtureBody, "{", `{"expected_model":"`+model+`",`, 1)
			w := runStudioText(t, &Server{allowLoopbackModels: true}, body, func(id int64) (*db.LLMProfile, error) {
				if id != p.ID {
					t.Fatalf("wrong profile %d", id)
				}
				return p, nil
			})
			var reply map[string]any
			err := json.Unmarshal(w.Body.Bytes(), &reply)
			want := map[string]any{"model": model, "profile_id": float64(p.ID), "text": " Antwort\n"}
			if err != nil || w.Code != 200 || !reflect.DeepEqual(reply, want) || hits.Load() != 1 || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("status=%d hits=%d reply=%v err=%v", w.Code, hits.Load(), reply, err)
			}
		})
	}
}

func TestStudioTextRouteValidation(t *testing.T) {
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef"), m: &Manager{}}
	h := s.Handler()
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, body string
		auth       bool
		status     int
	}{
		{"no session", studioFixtureBody, false, 401},
		{"selected profile required", `{"messages":[{"role":"user","text":"x"}]}`, true, 400},
		{"URL override", strings.Replace(studioFixtureBody, "{", `{"base_url":"https://example.invalid",`, 1), true, 400},
		{"tools field", strings.Replace(studioFixtureBody, "{", `{"tools":[],`, 1), true, 400},
		{"tool role", strings.Replace(studioFixtureBody, "assistant", "tool", 1), true, 400},
		{"nested unknown field", strings.Replace(studioFixtureBody, `{"role":`, `{"name":"agent","role":`, 1), true, 400},
		{"system", strings.Replace(studioFixtureBody, "user", "system", 1), true, 400},
		{"assistant trigger", `{"profile_id":42,"messages":[{"role":"assistant","text":"go"}]}`, true, 400},
		{"blank", `{"profile_id":42,"messages":[{"role":"user","text":"  "}]}`, true, 400},
		{"over message size", `{"profile_id":42,"messages":[{"role":"user","text":"` + strings.Repeat("x", studioTextMessageLimit+1) + `"}]}`, true, 400},
		{"too many messages", `{"profile_id":42,"messages":[` + strings.Repeat(`{"role":"user","text":"x"},`, studioTextTurnLimit) + `{"role":"user","text":"x"}]}`, true, 400},
		{"trailing JSON", studioFixtureBody + " {}", true, 400},
		{"trailing bytes count", studioFixtureBody + strings.Repeat(" ", studioTextBodyLimit), true, 413},
		{"registered route with store unavailable", studioFixtureBody, true, 503},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "/api/studio-text", strings.NewReader(tc.body))
			if tc.auth {
				r.Header.Set("Authorization", "Bearer "+token)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tc.status {
				t.Fatalf("status=%d, want=%d: %s", w.Code, tc.status, w.Body.String())
			}
		})
	}
}

func TestStudioTextReporterWire(t *testing.T) {
	for _, model := range []string{"deepseek-studio"} {
		t.Run(model, func(t *testing.T) {
			var hits atomic.Int32
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				var wire map[string]any
				if err := json.NewDecoder(r.Body).Decode(&wire); err != nil {
					t.Error(err)
					return
				}
				want := map[string]any{
					"model": model, "stream": false, "max_tokens": float64(4096),
					"messages": []any{
						map[string]any{"role": "system", "content": "Draft a factual report from the text supplied in this conversation. Preserve the source facts, distinguish uncertainties, and use the user's requested language. Do not invent findings or claim to have verified them."},
						map[string]any{"role": "user", "content": "Frage eins"},
						map[string]any{"role": "assistant", "content": "Antwort eins"},
						map[string]any{"role": "user", "content": "  Nächste Frage\n"},
					},
				}
				if !reflect.DeepEqual(wire, want) {
					t.Errorf("reporter upstream request changed: %#v", wire)
				}
				_, _ = io.WriteString(w, `{"choices":[{"message":{"role":"assistant","content":"Report draft"},"finish_reason":"stop"}]}`)
			}))
			defer upstream.Close()
			p := studioTextFixture(upstream.URL)
			p.Model = model
			t.Setenv(studioTextEndpointEnv, p.BaseURL)
			lookup := func(int64) (*db.LLMProfile, error) { return p, nil }
			s := &Server{allowLoopbackModels: true}
			body := strings.Replace(studioFixtureBody, "{", `{"expected_model":"`+model+`","text_role":"reporter",`, 1)
			w := runStudioText(t, s, body, lookup)
			if w.Code != 200 || hits.Load() != 1 {
				t.Fatalf("expected one text completion, status=%d hits=%d", w.Code, hits.Load())
			}
			for _, role := range []string{`"auto"`, `"worker"`, `"REPORTER"`, `""`, "null", "false", `{"system":"custom"}`} {
				raw := strings.Replace(studioFixtureBody, "{", `{"text_role":`+role+",", 1)
				rec := runStudioText(t, s, raw, func(int64) (*db.LLMProfile, error) {
					t.Fatal("invalid role reached the profile store")
					return nil, nil
				})
				if rec.Code != 400 || hits.Load() != 1 {
					t.Fatalf("unsupported role %s: status=%d hits=%d", role, rec.Code, hits.Load())
				}
			}
		})
	}
}

func TestStudioTextRejectsUnsuitableProfiles(t *testing.T) {
	var hits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(500)
	}))
	defer upstream.Close()
	t.Setenv(studioTextEndpointEnv, upstream.URL)
	for _, tc := range []struct {
		name string
		set  func(*db.LLMProfile)
	}{
		{"format", func(p *db.LLMProfile) { p.Format = "openai-responses" }},
		{"similar model", func(p *db.LLMProfile) { p.Model = "deepseek-studio-custom" }},
		{"MiMo custom model", func(p *db.LLMProfile) { p.Model = "mimo-studio-custom" }},
		{"missing key", func(p *db.LLMProfile) { p.APIKey = " " }},
		{"inherited key belongs to another provider", func(p *db.LLMProfile) { p.APIKey = "other-provider-fixture" }},
		{"missing endpoint", func(p *db.LLMProfile) { p.BaseURL = " " }},
		{"normalized empty endpoint", func(p *db.LLMProfile) { p.BaseURL = "/chat/completions" }},
		{"private metadata endpoint", func(p *db.LLMProfile) { p.BaseURL = "http://169.254.169.254" }},
		{"proxy", func(p *db.LLMProfile) { p.Proxy = upstream.URL }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := studioTextFixture(upstream.URL)
			tc.set(p)
			w := runStudioText(t, &Server{allowLoopbackModels: true}, studioFixtureBody, func(int64) (*db.LLMProfile, error) { return p, nil })
			if w.Code != 400 {
				t.Fatalf("status=%d: %s", w.Code, w.Body.String())
			}
		})
	}
	for _, tc := range []struct {
		err    error
		status int
	}{{nil, 404}, {errors.New("fixture storage details"), 503}} {
		w := runStudioText(t, &Server{}, studioFixtureBody, func(int64) (*db.LLMProfile, error) { return nil, tc.err })
		if w.Code != tc.status || strings.Contains(w.Body.String(), "fixture storage details") {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("unexpected endpoint requests: %d", hits.Load())
	}
}

func TestStudioTextProviderFailures(t *testing.T) {
	var redirected atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { redirected.Add(1) }))
	defer other.Close()
	for _, tc := range []struct {
		name   string
		status int
		body   string
	}{
		{"redirect", 307, ""},
		{"provider error", 500, "fixture-secret-upstream"},
		{"oversize error", 500, strings.Repeat("x", studioTextResponseLimit+1)},
		{"oversize success after valid JSON", 200, `{"choices":[{"message":{"content":"OK"},"finish_reason":"stop"}]}` + strings.Repeat(" ", studioTextResponseLimit)},
		{"tool plus text", 200, `{"choices":[{"message":{"content":"fixture-secret-upstream","tool_calls":[{"id":"fake","type":"function","function":{"name":"unused","arguments":"{}"}}]},"finish_reason":"stop"}]}`},
		{"tool stop only", 200, `{"choices":[{"message":{"content":"fixture-secret-upstream"},"finish_reason":"tool_calls"}]}`},
		{"empty reply", 200, `{"choices":[{"message":{"content":" "},"finish_reason":"stop"}]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var hits atomic.Int32
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				if tc.status == 307 {
					w.Header().Set("Location", other.URL)
				}
				w.WriteHeader(tc.status)
				w.(http.Flusher).Flush()
				_, _ = w.Write([]byte(tc.body))
			}))
			defer upstream.Close()
			t.Setenv(studioTextEndpointEnv, upstream.URL)
			w := runStudioText(t, &Server{allowLoopbackModels: true}, studioFixtureBody, func(int64) (*db.LLMProfile, error) { return studioTextFixture(upstream.URL), nil })
			if w.Code != 502 || hits.Load() != 1 || redirected.Load() != 0 || strings.Contains(w.Body.String(), "fixture-secret-upstream") {
				t.Fatal(w.Code, hits.Load(), redirected.Load(), w.Body.String())
			}
		})
	}
}

func TestStudioTextCanceledRequest(t *testing.T) {
	var hits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { hits.Add(1); w.WriteHeader(500) }))
	defer upstream.Close()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	r := httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/studio-text", strings.NewReader(studioFixtureBody))
	w := httptest.NewRecorder()
	s := &Server{allowLoopbackModels: true}
	s.serveStudioText(w, r, studioTextFixturePin(s.studioTextBase(upstream.URL)), func(int64) (*db.LLMProfile, error) { return studioTextFixture(upstream.URL), nil })
	if w.Code != 408 || hits.Load() != 0 {
		t.Fatal(w.Code, hits.Load(), w.Body.String())
	}
}

func TestStudioTextPinnedProfiles(t *testing.T) {
	dns := 0
	s := &Server{modelLookupIP: func(context.Context, string) ([]netip.Addr, error) {
		dns++
		return nil, errors.New("unexpected lookup")
	}}
	base := s.studioTextBase("https://STUDIO.example:443/v1/chat/completions/")
	makeRow := func(id int64, url string) *db.LLMProfile {
		p := studioTextFixture(url)
		p.ID = id
		p.Name = "Studio"
		p.APIKeyHint = "hint"
		return p
	}
	valid := makeRow(1, "https://studio.example/v1/")
	rows := []*db.LLMProfile{valid}
	for _, wrong := range []string{"http://studio.example/v1", "https://example.invalid/v1", "https://studio.example:8443/v1", "https://studio.example/v2", "https://studio.example/../v1", "https://user@studio.example/v1", "https://studio.example/v1?override=1", "https://studio.example/v1#fragment"} {
		p := makeRow(2, wrong)
		rows = append(rows, p)
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/api/studio-text", strings.NewReader(studioFixtureBody))
		s.serveStudioText(w, r, studioTextFixturePin(base), func(int64) (*db.LLMProfile, error) { return p, nil })
		if w.Code != 400 {
			t.Errorf("%s: %d", wrong, w.Code)
		}
	}
	noKey := makeRow(3, valid.BaseURL)
	noKey.APIKey = ""
	proxy := makeRow(4, valid.BaseURL)
	proxy.Proxy = "http://example.invalid"
	inherited := makeRow(5, valid.BaseURL)
	inherited.APIKey = "other-provider-fixture"
	rows = append(rows, noKey, proxy, inherited)
	candidates := map[int64]*db.LLMProfile{1: valid, 3: noKey, 5: inherited}
	lookups := []int64{}
	options, err := s.studioTextProfileList(studioTextFixturePin(base), rows, func(id int64) (*db.LLMProfile, error) {
		lookups = append(lookups, id)
		return candidates[id], nil
	})
	if err != nil || !reflect.DeepEqual(lookups, []int64{1, 3, 5}) {
		t.Fatalf("credential lookups=%v error=%v", lookups, err)
	}
	raw, err := json.Marshal(options)
	if err != nil || string(raw) != `[{"id":"1","name":"Studio","model":"deepseek-studio","format":"openai"}]` || dns != 0 {
		t.Fatalf("options=%s dns calls=%d error=%v", raw, dns, err)
	}
	if s.studioTextEligible("", valid) || s.studioTextBase("http://127.0.0.1:1234/v1") != "" {
		t.Fatal("unconfigured endpoint or insecure production route was accepted")
	}
}

func TestStudioTextDeadline(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.Copy(io.Discard, r.Body); <-r.Context().Done() }))
	defer upstream.Close()
	s := &Server{allowLoopbackModels: true}
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	r := httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/studio-text", strings.NewReader(studioFixtureBody))
	w := httptest.NewRecorder()
	s.serveStudioText(w, r, studioTextFixturePin(s.studioTextBase(upstream.URL)), func(int64) (*db.LLMProfile, error) { return studioTextFixture(upstream.URL), nil })
	if w.Code != 504 {
		t.Fatal(w.Code, w.Body.String())
	}
}

func TestStudioTextRequiresOperatorCredentialPin(t *testing.T) {
	var lookups int
	s := &Server{modelLookupIP: func(context.Context, string) ([]netip.Addr, error) {
		t.Fatal("credential mismatch reached DNS")
		return nil, nil
	}}
	base := s.studioTextBase("https://studio.example/v1")
	p := studioTextFixture(base)
	for _, encoded := range []string{"", "malformed", "00", strings.Repeat("00", 32)} {
		pin := newStudioTextPin(base, encoded)
		r := httptest.NewRequest(http.MethodPost, "/api/studio-text", strings.NewReader(studioFixtureBody))
		w := httptest.NewRecorder()
		s.serveStudioText(w, r, pin, func(int64) (*db.LLMProfile, error) { return p, nil })
		if w.Code != 400 || strings.Contains(w.Body.String(), p.APIKey) || (encoded != "" && strings.Contains(w.Body.String(), encoded)) {
			t.Fatalf("credential rejection status=%d", w.Code)
		}
		lookups = 0
		rows, err := s.studioTextProfileList(pin, []*db.LLMProfile{p}, func(int64) (*db.LLMProfile, error) {
			lookups++
			return p, nil
		})
		if err != nil || len(rows) != 0 || (len(pin.digest) == 0 && lookups != 0) {
			t.Fatal("invalid pin listed a profile or loaded unrelated credentials")
		}
	}
}

func TestStudioTextProfilesRequireSession(t *testing.T) {
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef"), m: &Manager{}}
	handler := s.Handler()
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		token  string
		status int
	}{{"", 401}, {token, 503}} {
		req := httptest.NewRequest(http.MethodGet, "/api/studio-text/profiles", nil)
		if tc.token != "" {
			req.Header.Set("Authorization", "Bearer "+tc.token)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != tc.status {
			t.Fatal(rec.Code, rec.Body.String())
		}
	}
}

func TestStudioTextMiMoProfilesAndTitleScope(t *testing.T) {
	s := &Server{allowLoopbackModels: true}
	base := s.studioTextBase("http://127.0.0.1:1234/v1")
	for _, model := range []string{"mimo-studio", "mimo-studio-1m"} {
		p := studioTextFixture(base)
		p.Model = model
		options, err := s.studioTextProfileList(studioTextFixturePin(base), []*db.LLMProfile{p}, func(int64) (*db.LLMProfile, error) { return p, nil })
		if err != nil || len(options) != 1 || options[0].Model != model {
			t.Fatalf("manual profile %s: options=%+v err=%v", model, options, err)
		}
		for _, key := range []string{"auto", "reporter", "mainagent", "custom"} {
			if got := studioTextDefersTitle(model, key); got != (key == "auto") {
				t.Errorf("title deferral %s/%s=%v", key, model, got)
			}
		}
	}
	for _, model := range []string{"deepseek-studio", "deepseek-studio-1m"} {
		if !studioTextDefersTitle(model, "mainagent") {
			t.Errorf("changed existing DeepSeek title policy: %s", model)
		}
	}
	for _, model := range []string{"mimo-studio-custom", "MIMO-STUDIO", "other-provider"} {
		if studioTextModel(model) || studioTextDefersTitle(model, "auto") {
			t.Errorf("accepted unknown model: %s", model)
		}
	}
}
