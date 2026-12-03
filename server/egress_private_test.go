package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestMCPStdioLaunchPrivateModeAndProxyInheritance(t *testing.T) {
	// Non-browser stdio MCP inherits ARTEX_EXEC_SHELL_ENV proxy + CA vars without overriding explicit m.Env.
	t.Setenv("ARTEX_EXEC_SHELL_ENV", "HTTPS_PROXY=http://127.0.0.1:8788\nALL_PROXY=http://127.0.0.1:8788\nSSL_CERT_FILE=/tmp/ca.pem")
	srv := &db.MCPServer{
		Name:      "nuclei",
		Transport: "stdio",
		Command:   "nuclei-mcp",
		Args:      encodeJSON([]string{"--stdio"}),
		Env:       encodeJSON(map[string]string{"HTTPS_PROXY": "http://127.0.0.1:9999"}),
	}
	_, _, env, err := mcpStdioLaunch(context.Background(), ExecPrivilege{}, srv)
	if err != nil {
		t.Fatalf("mcpStdioLaunch non-browser: %v", err)
	}
	if env["HTTPS_PROXY"] != "http://127.0.0.1:9999" {
		t.Fatalf("explicit m.Env overwritten: got %q, want http://127.0.0.1:9999", env["HTTPS_PROXY"])
	}
	if env["ALL_PROXY"] != "http://127.0.0.1:8788" || env["SSL_CERT_FILE"] != "/tmp/ca.pem" {
		t.Fatalf("inherited proxy/CA missing from stdio MCP env: %+v", env)
	}

	// Browser MCP without --proxy-server or --cdp-endpoint fails closed in private / tor-strict mode.
	browser := &db.MCPServer{
		Name:      browserMCPName,
		Transport: "stdio",
		Command:   "playwright-mcp",
		Args:      encodeJSON([]string{"--headless", "--browser", "chromium"}),
	}
	for _, envKey := range []string{"ARTEX_PRIVATE_MODE", "ARTEX_TOR_STRICT"} {
		t.Run(envKey, func(t *testing.T) {
			t.Setenv("ARTEX_PRIVATE_MODE", "")
			t.Setenv("ARTEX_TOR_STRICT", "")
			t.Setenv(envKey, "1")
			if _, _, _, err := mcpStdioLaunch(context.Background(), ExecPrivilege{}, browser); err == nil {
				t.Fatalf("expected browser MCP without proxy to fail closed in %s=1", envKey)
			}
		})
	}
}

func TestWebSearchPrivateModeFailClosedAndFallback(t *testing.T) {
	m := &Manager{
		webSearchOn:      true,
		webSearchBackend: "ddgs",
	}

	t.Setenv("ARTEX_PRIVATE_MODE", "1")
	t.Setenv("ARTEX_TOR_STRICT", "")

	// Empty web_search_proxy and empty globalProxy -> disabled (fail closed).
	if opts := m.WebSearchOpts(); opts.Enabled {
		t.Fatalf("WebSearchOpts without any proxy in private mode = %+v, want Enabled=false", opts)
	}

	// Falls back to globalProxy when web_search_proxy is empty.
	m.globalProxy = "socks5h://artex:anonym@127.0.0.1:9050"
	opts := m.WebSearchOpts()
	if !opts.Enabled || opts.Proxy != "socks5h://artex:anonym@127.0.0.1:9050" {
		t.Fatalf("WebSearchOpts fallback = %+v, want Enabled=true with globalProxy", opts)
	}

	// HTTP /api/settings/web-search/test fails closed without proxy in private mode.
	s := &Server{m: &Manager{webSearchBackend: "ddgs"}}
	req := httptest.NewRequest(http.MethodPost, "/api/settings/web-search/test", strings.NewReader(`{}`))
	w := httptest.NewRecorder()
	s.testWebSearch(w, req)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "private mode") {
		t.Fatalf("testWebSearch in private mode = %d %s, want private mode error", w.Code, w.Body.String())
	}
}

func TestLLMModelsAcceptsSOCKS5HWithoutLocalDNS(t *testing.T) {
	var lookupCalls atomic.Int32
	s := &Server{
		modelLookupIP: func(_ context.Context, host string) ([]netip.Addr, error) {
			if host == "api.public.example" {
				lookupCalls.Add(1)
			}
			return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
		},
	}
	// Dial fails because 127.0.0.1:1 is dead, which is fine — we verify validation
	// accepts socks5h:// and makes 0 local DNS lookups on the endpoint host.
	resp := postJSON(t, s.pgListModels, "/api/llm/models", map[string]any{
		"provider": "openai",
		"base_url": "https://api.public.example/v1",
		"proxy":    "socks5h://127.0.0.1:1",
		"api_key":  "sk-test",
	})
	if lookupCalls.Load() != 0 {
		t.Fatalf("modelLookupIP called %d time(s) for endpoint behind socks5h://, want 0", lookupCalls.Load())
	}
	if errMsg, _ := resp["error"].(string); strings.Contains(errMsg, "must use http or https") {
		t.Fatalf("socks5h:// proxy rejected: %v", resp)
	}
}
