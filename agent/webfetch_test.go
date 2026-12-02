package agent

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/intercept"
	actool "github.com/Autumn-27/norma/tool"
)

func deadLoopbackProxy(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return "http://" + addr
}

// WebFetch must fail closed with zero direct fallback whenever a proxy is
// configured (even with the target gate off) or ARTEX_PRIVATE_MODE=1 is set.
func TestWebFetchNoDirectRetryWithProxyWhenGateOff(t *testing.T) {
	pinNoiseOff(t)

	var hits atomic.Int64
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("direct-leak"))
	}))
	t.Cleanup(target.Close)

	deadProxy := deadLoopbackProxy(t)

	cases := []struct {
		name        string
		privateMode string
		ctx         context.Context
	}{
		{
			name: "no scope",
			ctx:  t.Context(),
		},
		{
			name: "gate flag off",
			ctx: intercept.WithTargetScope(t.Context(), intercept.TargetScope{
				TaskID:      "1",
				Enabled:     func() bool { return false },
				WaitBound:   time.Minute,
				Interceptor: intercept.New(nil),
			}),
		},
		{
			name:        "ARTEX_PRIVATE_MODE=1 with gate off",
			privateMode: "1",
			ctx:         t.Context(),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.privateMode != "" {
				t.Setenv("ARTEX_PRIVATE_MODE", tc.privateMode)
			}
			before := hits.Load()
			tools := withWebFetch(tc.ctx, nil, deadProxy, "")
			if len(tools) != 1 || tools[0].Name() != "WebFetch" {
				t.Fatalf("withWebFetch built %d tools", len(tools))
			}
			res, err := tools[0].Call(tc.ctx, json.RawMessage(fetchInputJSON(target.URL+"/")), &actool.ToolContext{})
			if err != nil {
				t.Fatalf("unexpected Go error: %v", err)
			}
			if !res.IsError {
				t.Fatalf("expected WebFetch error on dead proxy, got success: %q", res.Flatten())
			}
			if got := hits.Load() - before; got != 0 {
				t.Fatalf("direct fallback hit local server %d time(s), want 0", got)
			}
		})
	}
}

func TestWebFetchConfigDisableDirectRetry(t *testing.T) {
	gateOff := intercept.WithTargetScope(t.Context(), intercept.TargetScope{
		TaskID:      "1",
		Enabled:     func() bool { return false },
		WaitBound:   time.Minute,
		Interceptor: intercept.New(nil),
	})
	gateOn := intercept.WithTargetScope(t.Context(), intercept.TargetScope{
		TaskID:      "1",
		Enabled:     func() bool { return true },
		WaitBound:   time.Minute,
		Interceptor: intercept.New(nil),
	})

	cases := []struct {
		name        string
		ctx         context.Context
		proxy       string
		privateMode string
		want        bool
	}{
		{name: "all off", ctx: gateOff, proxy: "", privateMode: "", want: false},
		{name: "proxy set", ctx: gateOff, proxy: "http://127.0.0.1:8788", privateMode: "", want: true},
		{name: "private mode 1", ctx: gateOff, proxy: "", privateMode: "1", want: true},
		{name: "private mode true", ctx: gateOff, proxy: "", privateMode: "true", want: true},
		{name: "gate on", ctx: gateOn, proxy: "", privateMode: "", want: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("ARTEX_PRIVATE_MODE", tc.privateMode)
			cfg := webFetchConfig(tc.ctx, tc.proxy, "")
			if cfg.DisableDirectRetry != tc.want {
				t.Fatalf("DisableDirectRetry = %v, want %v", cfg.DisableDirectRetry, tc.want)
			}
		})
	}
}
