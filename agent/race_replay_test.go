package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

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

func TestRaceReplayHTTP2ParallelBarrierAndEmptyBody(t *testing.T) {
	for _, tc := range []struct {
		name   string
		method string
		body   string
	}{
		{name: "post_last_byte_sync", method: "POST", body: `{"claim":true}`},
		{name: "get_empty_body", method: "GET", body: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const burst = 6
			var arrived atomic.Int32
			allArrived := make(chan struct{})
			var once sync.Once
			var winner atomic.Int32

			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				reqBody, _ := io.ReadAll(r.Body)
				if tc.body != "" && string(reqBody) != tc.body {
					http.Error(w, "bad body", http.StatusBadRequest)
					return
				}
				seq := arrived.Add(1)
				if seq == burst {
					once.Do(func() { close(allArrived) })
				}
				select {
				case <-allArrived:
				case <-time.After(3 * time.Second):
					http.Error(w, "requests were not parallel", http.StatusRequestTimeout)
					return
				}
				if winner.CompareAndSwap(0, seq) {
					w.WriteHeader(http.StatusCreated)
					_, _ = fmt.Fprintf(w, `{"winner":%d}`, seq)
				} else {
					w.WriteHeader(http.StatusConflict)
					_, _ = fmt.Fprintf(w, `{"conflict":%d}`, seq)
				}
			}))
			server.EnableHTTP2 = true
			server.StartTLS()
			defer server.Close()

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			res, err := runRaceReplay(ctx, raceRequest{
				URL:        server.URL + "/redeem",
				Method:     tc.method,
				Scope:      `^127\.0\.0\.1:\d+$`,
				Body:       tc.body,
				Burst:      burst,
				Iterations: 1,
				AllowWrite: tc.method != "GET",
				OwnObjects: true,
				Insecure:   true,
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
				t.Fatalf("unmarshal %s: %v", res.Flatten(), err)
			}
			if out.Requests != burst || out.StatusCounts["201"] != 1 || out.StatusCounts["409"] != burst-1 {
				t.Fatalf("unexpected burst result: requests=%d counts=%v outcomes=%+v", out.Requests, out.StatusCounts, out.Outcomes)
			}
			for _, o := range out.Outcomes {
				if o.Error != "" || o.BodySHA256 == "" {
					t.Fatalf("unexpected outcome error/hash: %+v", o)
				}
			}
		})
	}
}

func TestRaceReplayHTTP1BarrierRelease(t *testing.T) {
	const burst = 5
	var arrived atomic.Int32
	allArrived := make(chan struct{})
	var once sync.Once
	var winner atomic.Int32

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Race-Secret") != "tok-123" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		gotBody, _ := io.ReadAll(r.Body)
		if string(gotBody) != `{"step":"race"}` {
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		seq := arrived.Add(1)
		if seq == burst {
			once.Do(func() { close(allArrived) })
		}
		select {
		case <-allArrived:
		case <-time.After(3 * time.Second):
			http.Error(w, "http1 requests not concurrent", http.StatusRequestTimeout)
			return
		}
		if winner.CompareAndSwap(0, seq) {
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"won":true}`))
		} else {
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"won":false}`))
		}
	}))
	defer server.Close()

	t.Setenv("RACE_HTTP1_HEADER", "X-Race-Secret: tok-123")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	res, err := runRaceReplay(ctx, raceRequest{
		URL:        server.URL + "/coupon",
		Method:     "POST",
		Scope:      `^127\.0\.0\.1:\d+$`,
		HeaderEnv:  "RACE_HTTP1_HEADER",
		Body:       `{"step":"race"}`,
		Burst:      burst,
		Iterations: 1,
		AllowWrite: true,
		OwnObjects: true,
	}, &actool.ToolContext{Env: []string{}})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(res.Flatten(), "tok-123") {
		t.Fatal("credential leaked into result")
	}
	var out struct {
		Requests     int            `json:"requests"`
		StatusCounts map[string]int `json:"status_counts"`
		Outcomes     []raceOutcome  `json:"outcomes"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("unmarshal %s: %v", res.Flatten(), err)
	}
	if out.Requests != burst || out.StatusCounts["201"] != 1 || out.StatusCounts["409"] != burst-1 {
		t.Fatalf("unexpected http1 burst result: requests=%d counts=%v outcomes=%+v", out.Requests, out.StatusCounts, out.Outcomes)
	}
}
