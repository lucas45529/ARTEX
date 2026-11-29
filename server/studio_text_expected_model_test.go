package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestStudioTextExpectedModel(t *testing.T) {
	var hits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"OK"},"finish_reason":"stop"}]}`))
	}))
	defer upstream.Close()
	t.Setenv(studioTextEndpointEnv, upstream.URL)
	p := studioTextFixture(upstream.URL)
	s := &Server{allowLoopbackModels: true}
	for _, tc := range []struct {
		name, prefix string
		status       int
		calls        int32
	}{
		{"changed profile", `"expected_model":"deepseek-studio-1m",`, 409, 0},
		{"empty expectation", `"expected_model":"",`, 409, 0},
		{"exact model", `"expected_model":"deepseek-studio",`, 200, 1},
		{"older client", "", 200, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := hits.Load()
			body := strings.Replace(studioFixtureBody, "{", "{"+tc.prefix, 1)
			w := runStudioText(t, s, body, func(int64) (*db.LLMProfile, error) { return p, nil })
			if w.Code != tc.status || hits.Load()-before != tc.calls {
				t.Fatalf("status=%d attempts=%d", w.Code, hits.Load()-before)
			}
		})
	}
}
