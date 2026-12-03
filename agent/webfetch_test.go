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

func TestWebFetchPrivateModeFailsClosedWithoutValidProxy(t *testing.T) {
	pinNoiseOff(t)

	var hits atomic.Int64
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("direct-leak"))
	}))
	t.Cleanup(target.Close)

	for _, tc := range []struct {
		name   string
		envKey string
		proxy  string
		caCert string
	}{
		{name: "tor strict empty proxy", envKey: "ARTEX_TOR_STRICT", proxy: ""},
		{name: "private mode invalid proxy", envKey: "ARTEX_PRIVATE_MODE", proxy: "://bad"},
		{name: "private mode unsupported scheme", envKey: "ARTEX_PRIVATE_MODE", proxy: "ftp://127.0.0.1:8080"},
		{name: "private mode unreadable CA", envKey: "ARTEX_PRIVATE_MODE", proxy: "http://127.0.0.1:8788", caCert: "/nonexistent/ca.pem"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("ARTEX_PRIVATE_MODE", "")
			t.Setenv("ARTEX_TOR_STRICT", "")
			t.Setenv(tc.envKey, "1")
			before := hits.Load()
			tools := withWebFetch(t.Context(), nil, tc.proxy, tc.caCert)
			res, err := tools[0].Call(t.Context(), json.RawMessage(fetchInputJSON(target.URL+"/")), &actool.ToolContext{})
			if err != nil {
				t.Fatalf("unexpected Go error: %v", err)
			}
			if !res.IsError {
				t.Fatalf("expected WebFetch to fail closed, got success: %q", res.Flatten())
			}
			if got := hits.Load() - before; got != 0 {
				t.Fatalf("target hit %d time(s), want 0", got)
			}
		})
	}

	// Non-Tor Private Mode (ARTEX_PRIVATE_MODE=1, ARTEX_TOR_STRICT=0) permits direct Mullvad egress when no proxy is configured.
	t.Run("non-tor private mode empty proxy", func(t *testing.T) {
		t.Setenv("ARTEX_PRIVATE_MODE", "1")
		t.Setenv("ARTEX_TOR_STRICT", "")
		before := hits.Load()
		tools := withWebFetch(t.Context(), nil, "", "")
		res, err := tools[0].Call(t.Context(), json.RawMessage(fetchInputJSON(target.URL+"/")), &actool.ToolContext{})
		if err != nil {
			t.Fatalf("unexpected Go error: %v", err)
		}
		if res.IsError || hits.Load() != before+1 {
			t.Fatalf("expected direct Mullvad fetch to succeed in non-Tor private mode: err=%v hits=%d out=%q", res.IsError, hits.Load()-before, res.Flatten())
		}
	})
}

func TestSanitizeWebSearchOptsPrivateMode(t *testing.T) {
	t.Setenv("ARTEX_PRIVATE_MODE", "1")
	t.Setenv("ARTEX_TOR_STRICT", "1")

	if got := sanitizeWebSearchOpts(WebSearchOpts{Enabled: true, Backend: "ddgs", Proxy: ""}); got.Enabled {
		t.Fatalf("expected web search disabled without proxy in strict Tor mode, got %+v", got)
	}
	t.Setenv("ARTEX_TOR_STRICT", "")
	if got := sanitizeWebSearchOpts(WebSearchOpts{Enabled: true, Backend: "ddgs", Proxy: ""}); !got.Enabled {
		t.Fatalf("expected web search enabled without proxy in non-Tor private mode, got %+v", got)
	}
	if got := sanitizeWebSearchOpts(WebSearchOpts{Enabled: true, Backend: "ddgs", Proxy: "ftp://bad:21"}); got.Enabled {
		t.Fatalf("expected web search disabled with invalid proxy scheme, got %+v", got)
	}
	if got := sanitizeWebSearchOpts(WebSearchOpts{Enabled: true, Backend: "ddgs", Proxy: "socks5h://127.0.0.1:9050"}); !got.Enabled || got.Proxy != "socks5h://127.0.0.1:9050" {
		t.Fatalf("expected valid socks5h proxy kept, got %+v", got)
	}
}
