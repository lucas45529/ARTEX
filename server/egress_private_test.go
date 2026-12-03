package server

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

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

	// Browser MCP without --proxy-server or --cdp-endpoint fails closed in strict Tor mode (and still runs in non-Tor Mullvad private mode).
	browser := &db.MCPServer{
		Name:      browserMCPName,
		Transport: "stdio",
		Command:   "playwright-mcp",
		Args:      encodeJSON([]string{"--headless", "--browser", "chromium"}),
	}
	t.Setenv("ARTEX_PRIVATE_MODE", "1")
	t.Setenv("ARTEX_TOR_STRICT", "")
	if _, _, _, err := mcpStdioLaunch(context.Background(), ExecPrivilege{}, browser); err != nil {
		t.Fatalf("expected browser MCP without proxy to succeed in non-Tor private mode: %v", err)
	}
	t.Setenv("ARTEX_TOR_STRICT", "1")
	if _, _, _, err := mcpStdioLaunch(context.Background(), ExecPrivilege{}, browser); err == nil {
		t.Fatal("expected browser MCP without proxy to fail closed in ARTEX_TOR_STRICT=1")
	}
}

func TestWebSearchPrivateModeFailClosedAndFallback(t *testing.T) {
	m := &Manager{
		webSearchOn:      true,
		webSearchBackend: "ddgs",
	}

	t.Setenv("ARTEX_PRIVATE_MODE", "1")
	t.Setenv("ARTEX_TOR_STRICT", "")

	// Empty web_search_proxy is allowed in non-Tor Mullvad private mode; invalid proxy scheme fails closed.
	if opts := m.WebSearchOpts(); !opts.Enabled {
		t.Fatalf("WebSearchOpts without proxy in non-Tor private mode = %+v, want Enabled=true", opts)
	}

	t.Setenv("ARTEX_TOR_STRICT", "1")
	// Empty web_search_proxy and empty globalProxy -> disabled (fail closed) under ARTEX_TOR_STRICT=1.
	if opts := m.WebSearchOpts(); opts.Enabled {
		t.Fatalf("WebSearchOpts without any proxy in strict Tor mode = %+v, want Enabled=false", opts)
	}

	// Falls back to globalProxy when web_search_proxy is empty.
	m.globalProxy = "socks5h://artex:anonym@127.0.0.1:9050"
	opts := m.WebSearchOpts()
	if !opts.Enabled || opts.Proxy != "socks5h://artex:anonym@127.0.0.1:9050" {
		t.Fatalf("WebSearchOpts fallback = %+v, want Enabled=true with globalProxy", opts)
	}

	// HTTP /api/settings/web-search/test fails closed without proxy in strict Tor mode.
	s := &Server{m: &Manager{webSearchBackend: "ddgs"}}
	req := httptest.NewRequest(http.MethodPost, "/api/settings/web-search/test", strings.NewReader(`{}`))
	w := httptest.NewRecorder()
	s.testWebSearch(w, req)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "strict Tor mode") {
		t.Fatalf("testWebSearch in strict Tor mode = %d %s, want strict Tor mode error", w.Code, w.Body.String())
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

func TestLLMModelsAnthropicFallbackSkipsLocalDNSAndStrictTorFailsClosed(t *testing.T) {
	var lookupCalls atomic.Int32
	s := &Server{
		modelLookupIP: func(_ context.Context, _ string) ([]netip.Addr, error) {
			lookupCalls.Add(1)
			return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
		},
	}

	// Anthropic URLs ending in /anthropic generate fallback candidates (i=1,2).
	// All candidates must skip local DNS when using socks5h:// even on retries.
	resp := postJSON(t, s.pgListModels, "/api/llm/models", map[string]any{
		"provider": "anthropic",
		"base_url": "https://api.public.example/anthropic",
		"proxy":    "socks5h://127.0.0.1:1",
		"api_key":  "sk-ant-test",
	})
	if lookupCalls.Load() != 0 {
		t.Fatalf("modelLookupIP called %d time(s) across Anthropic fallback candidates with socks5h://, want 0", lookupCalls.Load())
	}
	if ok, _ := resp["ok"].(bool); ok {
		t.Fatalf("expected closed port 127.0.0.1:1 to fail, got ok=true: %v", resp)
	}

	// Under ARTEX_TOR_STRICT=1 without a proxy, direct clearnet dials and local DNS must fail closed.
	t.Setenv("ARTEX_TOR_STRICT", "1")
	lookupCalls.Store(0)
	strictResp := postJSON(t, s.pgListModels, "/api/llm/models", map[string]any{
		"provider": "anthropic",
		"base_url": "https://api.public.example/anthropic",
		"api_key":  "sk-ant-test",
	})
	if lookupCalls.Load() != 0 {
		t.Fatalf("modelLookupIP called %d time(s) in strict Tor mode without proxy, want 0", lookupCalls.Load())
	}
	errMsg, _ := strictResp["error"].(string)
	if !strings.Contains(errMsg, "proxy required in strict Tor mode") {
		t.Fatalf("strict Tor without proxy error = %q, want proxy required refusal (full resp=%v)", errMsg, strictResp)
	}
}

func startCaptureSOCKS5HServer(t *testing.T) (addr string, atyp *atomic.Int32, gotHost *string, gotPort *uint16, mu *sync.Mutex) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	var a atomic.Int32
	var h string
	var p uint16
	var m sync.Mutex
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
				var greet [2]byte
				if _, err := io.ReadFull(conn, greet[:]); err != nil {
					return
				}
				methods := make([]byte, greet[1])
				if _, err := io.ReadFull(conn, methods); err != nil {
					return
				}
				_, _ = conn.Write([]byte{0x05, 0x00})
				var hdr [4]byte
				if _, err := io.ReadFull(conn, hdr[:]); err != nil {
					return
				}
				a.Store(int32(hdr[3]))
				if hdr[3] == 0x03 {
					var l [1]byte
					_, _ = io.ReadFull(conn, l[:])
					b := make([]byte, l[0])
					_, _ = io.ReadFull(conn, b)
					var pb [2]byte
					_, _ = io.ReadFull(conn, pb[:])
					m.Lock()
					h = string(b)
					p = binary.BigEndian.Uint16(pb[:])
					m.Unlock()
				}
				_, _ = conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			}(c)
		}
	}()
	return ln.Addr().String(), &a, &h, &p, &m
}

func TestPGListModelsAndTriageSOCKS5hATYP03(t *testing.T) {
	socksAddr, atyp, gotHost, gotPort, mu := startCaptureSOCKS5HServer(t)
	t.Setenv(LLMPrivateEndpointsEnv, socksAddr)

	var lookupCalls atomic.Int32
	s := &Server{
		modelLookupIP: func(_ context.Context, _ string) ([]netip.Addr, error) {
			lookupCalls.Add(1)
			return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
		},
	}

	_ = postJSON(t, s.pgListModels, "/api/llm/models", map[string]any{
		"provider": "openai",
		"base_url": "http://api.hidden-models.example:8080/v1",
		"proxy":    "socks5h://" + socksAddr,
		"api_key":  "sk-test",
	})
	if lookupCalls.Load() != 0 {
		t.Fatalf("modelLookupIP called %d times, want 0", lookupCalls.Load())
	}
	if atyp.Load() != 0x03 {
		t.Fatalf("SOCKS5 ATYP = 0x%02x, want 0x03 (domain name)", atyp.Load())
	}
	mu.Lock()
	h, p := *gotHost, *gotPort
	mu.Unlock()
	if h != "api.hidden-models.example" || p != 8080 {
		t.Fatalf("SOCKS5h destination = %s:%d, want api.hidden-models.example:8080", h, p)
	}

	// Triage client also forwards domain via SOCKS5h ATYP=0x03 with zero local DNS,
	// and fails closed without a proxy under ARTEX_TOR_STRICT=1.
	atyp.Store(0)
	cl := s.triageHTTPClient("http://triage-hidden.example:9000/v1", "socks5h://"+socksAddr)
	if cl == nil {
		t.Fatal("expected non-nil triageHTTPClient with socks5h proxy")
	}
	_, _ = cl.Get("http://triage-hidden.example:9000/v1/systemone")
	if lookupCalls.Load() != 0 {
		t.Fatalf("triage triggered %d local DNS lookups, want 0", lookupCalls.Load())
	}
	if atyp.Load() != 0x03 {
		t.Fatalf("triage SOCKS5 ATYP = 0x%02x, want 0x03", atyp.Load())
	}

	t.Setenv("ARTEX_TOR_STRICT", "1")
	strictCl := s.triageHTTPClient("https://api.public.example/v1", "")
	if strictCl == nil {
		t.Fatal("expected guarded triage client (loopback-only dialer) with skipDNS=true")
	}
	if lookupCalls.Load() != 0 {
		t.Fatalf("strict Tor triage validation called DNS %d times, want 0", lookupCalls.Load())
	}
	if _, err := strictCl.Get("https://api.public.example/v1/systemone"); err == nil {
		t.Fatal("expected strict Tor triage client without proxy to refuse remote clearnet dial")
	}
}
