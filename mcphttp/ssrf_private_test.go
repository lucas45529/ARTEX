package mcphttp

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestMCPStrictTorModeFailsClosedWithoutProxy(t *testing.T) {
	t.Setenv("ARTEX_PRIVATE_MODE", "1")
	t.Setenv("ARTEX_TOR_STRICT", "1")
	t.Setenv(AllowLocalTargetsEnv, "")

	tr := mcpTransport(false)
	for _, addr := range []string{"203.0.113.10:443", "10.0.0.5:8080", "remote.invalid:443"} {
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		_, err := tr.DialContext(ctx, "tcp", addr)
		cancel()
		if err == nil || !strings.Contains(err.Error(), "proxy required in strict Tor mode") {
			t.Fatalf("DialContext(%q) = %v, want error containing 'proxy required in strict Tor mode'", addr, err)
		}
	}

	// Even with ARTEX_MCP_ALLOW_LOCAL=1, non-loopback targets still require a proxy in strict Tor mode.
	t.Setenv(AllowLocalTargetsEnv, "1")
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	_, err := tr.DialContext(ctx, "tcp", "203.0.113.10:443")
	cancel()
	if err == nil || !strings.Contains(err.Error(), "proxy required in strict Tor mode") {
		t.Fatalf("DialContext non-loopback with allow-local = %v, want 'proxy required in strict Tor mode'", err)
	}

	// Streamable HTTP and legacy SSE clients fail closed without reaching external DNS/TCP.
	t.Setenv(AllowLocalTargetsEnv, "")
	if _, err := New(context.Background(), "remote", "https://remote.invalid/mcp", nil, false, 1); err == nil || !strings.Contains(err.Error(), "proxy required in strict Tor mode") {
		t.Fatalf("New() = %v, want 'proxy required in strict Tor mode'", err)
	}
	if _, err := NewSSE(context.Background(), "remote-sse", "https://remote.invalid/sse", nil, false); err == nil || !strings.Contains(err.Error(), "proxy required in strict Tor mode") {
		t.Fatalf("NewSSE() = %v, want 'proxy required in strict Tor mode'", err)
	}

	// Non-Tor Private Mode (ARTEX_PRIVATE_MODE=1, ARTEX_TOR_STRICT=0) permits direct dials without a proxy (still blocking SSRF internal targets).
	t.Setenv("ARTEX_TOR_STRICT", "")
	ctx2, cancel2 := context.WithTimeout(context.Background(), 200*time.Millisecond)
	_, err2 := tr.DialContext(ctx2, "tcp", "10.0.0.5:8080")
	cancel2()
	if err2 != nil && strings.Contains(err2.Error(), "proxy required in strict Tor mode") {
		t.Fatalf("non-Tor private mode unexpectedly blocked with Tor proxy error: %v", err2)
	}
}

func TestMCPPrivateModeAllowsLoopbackOnly(t *testing.T) {
	t.Setenv("ARTEX_PRIVATE_MODE", "1")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":%q,"capabilities":{},"serverInfo":{"name":"local","version":"0"}}}`, protocolVersion)
	}))
	defer srv.Close()

	// Without allow-local, loopback is still refused by blockInternalDial.
	t.Setenv(AllowLocalTargetsEnv, "")
	if _, err := New(context.Background(), "local", srv.URL, nil, false, 1); err == nil || !strings.Contains(err.Error(), "refusing to dial loopback") {
		t.Fatalf("loopback without opt-out: got %v, want loopback refusal", err)
	}

	// With allow-local, loopback-only connects cleanly in private mode.
	t.Setenv(AllowLocalTargetsEnv, "1")
	c, err := New(context.Background(), "local", srv.URL, nil, false, 1)
	if err != nil {
		t.Fatalf("loopback with opt-out in private mode: %v", err)
	}
	_ = c.Close()

	// IPv6 loopback DialContext check (without needing a listening v6 socket; check it does not fail with proxy error).
	ln6, err := net.Listen("tcp", "[::1]:0")
	if err == nil {
		defer ln6.Close()
		go func() {
			for {
				conn, err := ln6.Accept()
				if err != nil {
					return
				}
				_ = conn.Close()
			}
		}()
		conn, err := mcpTransport(false).DialContext(context.Background(), "tcp", ln6.Addr().String())
		if err != nil {
			t.Fatalf("IPv6 loopback DialContext in private mode: %v", err)
		}
		_ = conn.Close()
	}
}

func TestMCPPrivateModeAllowsExplicitProxyTransport(t *testing.T) {
	t.Setenv("ARTEX_PRIVATE_MODE", "1")
	t.Setenv(AllowLocalTargetsEnv, "1")

	var proxyHits atomic.Int32
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer proxySrv.Close()

	proxyURL, err := url.Parse(proxySrv.URL)
	if err != nil {
		t.Fatal(err)
	}

	tr := mcpTransport(false)
	tr.Proxy = http.ProxyURL(proxyURL)

	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://remote.invalid/mcp", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := (&http.Client{Transport: tr}).Do(req)
	if err != nil {
		t.Fatalf("explicit proxy transport in private mode failed: %v", err)
	}
	_ = resp.Body.Close()
	if proxyHits.Load() != 1 {
		t.Fatalf("proxyHits = %d, want 1", proxyHits.Load())
	}
}
