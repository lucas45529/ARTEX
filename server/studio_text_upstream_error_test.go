package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestStudioTextPublicProviderErrors(t *testing.T) {
	for _, tc := range []struct {
		name     string
		provider int
		want     int
		message  string
	}{
		{"busy", 503, 503, "Der Studio-Dienst ist beschäftigt oder vorübergehend nicht verfügbar (HTTP 503). Bitte versuche es später erneut."},
		{"rate limited", 429, 429, "Der Studio-Dienst erhält zu viele Anfragen (HTTP 429). Bitte versuche es später erneut."},
		{"profile credential", 401, 502, "Der Studio-Dienst hat den Zugangsschlüssel des gewählten Profils abgelehnt (HTTP 401)."},
		{"profile access", 403, 502, "Der Studio-Dienst hat dem gewählten Profil den Zugriff verweigert (HTTP 403)."},
		{"upstream deadline", 504, 504, "Der Studio-Dienst meldet eine Zeitüberschreitung (HTTP 504)."},
		{"upstream read timeout", 408, 504, "Der Studio-Dienst meldet eine Zeitüberschreitung (HTTP 408)."},
		{"invalid request", 400, 400, "Der Studio-Dienst hat die Textanfrage abgelehnt (HTTP 400)."},
		{"input too large", 413, 413, "Der Studio-Dienst hat die Textanfrage abgelehnt (HTTP 413)."},
		{"upstream internal error", 500, 502, "Der Studio-Dienst meldet einen Fehler (HTTP 500)."},
		{"malformed successful response", 200, 502, "Der Studio-Dienst hat keine verwertbare Antwort geliefert."},
		{"connection dropped after POST", 0, 502, "Beim Verbinden mit dem Studio-Dienst oder beim Übertragen der Anfrage ist ein Netzwerkfehler aufgetreten."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var hits atomic.Int32
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				if tc.provider == 0 {
					conn, _, err := w.(http.Hijacker).Hijack()
					if err != nil {
						t.Error(err)
						return
					}
					conn.Close()
					return
				}
				// Deliberately misleading content must never influence classification
				// or appear in the response sent to the browser.
				body := "HTTP 401 invalid credentials: " + r.Header.Get("Authorization")
				w.Header().Set("Content-Length", strconv.Itoa(len(body)))
				w.WriteHeader(tc.provider)
				_, _ = w.Write([]byte(body))
			}))
			defer upstream.Close()
			t.Setenv(studioTextEndpointEnv, upstream.URL)
			w := runStudioText(t, &Server{allowLoopbackModels: true}, studioFixtureBody, func(int64) (*db.LLMProfile, error) {
				return studioTextFixture(upstream.URL), nil
			})
			var body map[string]string
			if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			if w.Code != tc.want || !reflect.DeepEqual(body, map[string]string{"error": tc.message}) || hits.Load() != 1 || w.Header().Get("Cache-Control") != "no-store" || strings.Contains(w.Body.String(), "fixture-key") {
				t.Errorf("status=%d attempts=%d body=%v", w.Code, hits.Load(), body)
			}
		})
	}
}
