package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

func TestRaceReplayHTTP2BurstAndBounds(t *testing.T) {
	var hits atomic.Int64
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()

	t.Setenv("RACE_TEST_HEADER", "Authorization: Bearer-A")
	res, err := runRaceReplay(context.Background(), raceRequest{
		URL: server.URL, Method: "POST", Scope: `^127\.0\.0\.1:\d+$`, HeaderEnv: "RACE_TEST_HEADER",
		Body: `{"name":"own"}`, Burst: 4, Iterations: 1, AllowWrite: true, OwnObjects: true, Insecure: true,
	}, &actool.ToolContext{Env: []string{}})
	if err != nil {
		t.Fatal(err)
	}
	var out struct {
		Requests     int            `json:"requests"`
		StatusCounts map[string]int `json:"status_counts"`
		Outcomes     []raceOutcome  `json:"outcomes"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatal(err)
	}
	if out.Requests != 4 || out.StatusCounts["201"] != 4 || hits.Load() != 4 {
		t.Fatalf("requests=%d status=%v hits=%d", out.Requests, out.StatusCounts, hits.Load())
	}
	for _, outcome := range out.Outcomes {
		if outcome.Error != "" || outcome.Status != http.StatusCreated || outcome.BodySHA256 == "" {
			t.Fatalf("unexpected outcome: %+v", outcome)
		}
	}
	if strings.Contains(res.Flatten(), "Bearer-A") {
		t.Fatal("credential leaked into result")
	}
}

func TestRaceDialLoopbackIgnoresProxy(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	u, _ := url.Parse(server.URL)
	conn, err := raceDial(context.Background(), u, true, &actool.ToolContext{Env: []string{"HTTPS_PROXY=http://127.0.0.1:1"}})
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
}

func TestRaceReplayScopeAndWriteValidation(t *testing.T) {
	res, err := runRaceReplay(context.Background(), raceRequest{URL: "https://example.com", Scope: "^other\\.example$"}, nil)
	if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "outside scope") {
		t.Fatalf("scope refusal: err=%v result=%s", err, res.Flatten())
	}
	res, err = runRaceReplay(context.Background(), raceRequest{URL: "https://example.com", Scope: "^example\\.com$", Method: "POST"}, nil)
	if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "allow_write") {
		t.Fatalf("write refusal: err=%v result=%s", err, res.Flatten())
	}
}
