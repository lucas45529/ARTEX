package agent

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/llmrec"
	"github.com/Autumn-27/artex/privvault"
	"github.com/Autumn-27/norma/llm"
)

func TestParseBlindedRelayHeadersAndValidation(t *testing.T) {
	_, pubB64, err := privvault.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}

	// Empty headers are valid (unsealed .onion mode).
	if pub, err := ParseBlindedRelayHeaders(""); err != nil || pub != nil {
		t.Fatalf("empty headers = (%v, %v), want (nil, nil)", pub, err)
	}

	// Valid X-Artex-Relay-PubKey.
	pub, err := ParseBlindedRelayHeaders("X-Artex-Relay-PubKey: " + pubB64)
	if err != nil || pub == nil {
		t.Fatalf("valid pubkey header failed: %v", err)
	}

	// Any other header name must be rejected.
	if _, err := ParseBlindedRelayHeaders("X-Custom: foo"); err == nil {
		t.Fatal("expected arbitrary header to be rejected")
	}
	if _, err := ParseBlindedRelayHeaders("X-Artex-Relay-PubKey: " + pubB64 + "\nX-Artex-Relay-PubKey: " + pubB64); err == nil {
		t.Fatal("expected duplicate pubkey header to be rejected")
	}
	if _, err := ParseBlindedRelayHeaders("X-Artex-Relay-PubKey: not-base64"); err == nil {
		t.Fatal("expected invalid pubkey to be rejected")
	}

	// URL rules: https, http://*.onion, http://localhost|127.0.0.1|[::1] allowed; clearnet http:// blocked.
	for _, good := range []string{
		"https://relay.example.com/v1",
		"http://abcdef1234567890.onion/v1",
		"http://127.0.0.1:8090/v1",
		"http://localhost:8090/v1",
		"http://[::1]:8090/v1",
	} {
		if _, err := validateBlindedRelay(good, "tok", "alias-a", ""); err != nil {
			t.Fatalf("validateBlindedRelay(%q) unexpected error: %v", good, err)
		}
	}
	for _, bad := range []string{
		"http://relay.example.com/v1",
		"http://198.51.100.10:8090/v1",
		"ftp://relay.example.com/v1",
		"https://user:pass@relay.example.com/v1",
		"https://relay.example.com/v1?x=1",
	} {
		if _, err := validateBlindedRelay(bad, "tok", "alias-a", ""); err == nil {
			t.Fatalf("validateBlindedRelay(%q) unexpectedly succeeded", bad)
		}
	}
}

func TestBlindedRelayE2EECompleteAndStreamRoundTrip(t *testing.T) {
	privB64, pubB64, err := privvault.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	relayPriv, err := privvault.ParsePrivateKey(privB64)
	if err != nil {
		t.Fatal(err)
	}

	const bearer = "artexr1.testtoken"
	var sawSealed atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			t.Errorf("path = %q", r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer "+bearer {
			t.Errorf("auth = %q", r.Header.Get("Authorization"))
		}
		if ua := r.Header.Get("User-Agent"); ua != "" {
			t.Errorf("expected empty User-Agent, got %q", ua)
		}
		if r.Header.Get("X-Artex-Envelope") != "v1" {
			t.Errorf("missing X-Artex-Envelope")
		}
		sawSealed.Add(1)
		raw, _ := io.ReadAll(r.Body)
		if bytes.Contains(raw, []byte("hello relay")) {
			t.Error("wire body leaked plaintext prompt")
		}
		plain, respKey, err := privvault.OpenRequest(relayPriv, r.Header.Get("X-Artex-Ephemeral-Key"), "/v1/chat/completions", raw)
		if err != nil {
			t.Fatalf("OpenRequest: %v", err)
		}
		defer privvault.ZeroBytes(respKey)

		w.Header().Set("Content-Type", blindedRelaySealedStreamCT)
		if bytes.Contains(plain, []byte(`"stream":true`)) {
			w.Header().Set("X-Artex-Inner-Content-Type", "text/event-stream")
			sw := privvault.NewSealedStreamWriter(w, respKey)
			_, _ = sw.Write([]byte("data: {\"id\":\"cmpl-1\",\"object\":\"chat.completion.chunk\",\"model\":\"alias-a\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"OK\"}}]}\n\n"))
			_, _ = sw.Write([]byte("data: {\"id\":\"cmpl-1\",\"object\":\"chat.completion.chunk\",\"model\":\"alias-a\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n"))
			_, _ = sw.Write([]byte("data: [DONE]\n\n"))
			_ = sw.Close()
			return
		}
		w.Header().Set("X-Artex-Inner-Content-Type", "application/json")
		sw := privvault.NewSealedStreamWriter(w, respKey)
		_, _ = sw.Write([]byte(`{"id":"cmpl-1","object":"chat.completion","model":"alias-a","choices":[{"index":0,"message":{"role":"assistant","content":"OK"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1}}`))
		_ = sw.Close()
	}))
	defer srv.Close()

	cfg := ConfigFrom("blinded-relay", "alias-a", srv.URL+"/v1/chat/completions", bearer, "")
	cfg.CustomHeaders = "X-Artex-Relay-PubKey: " + pubB64
	if cfg.Provider() != "blinded-relay" {
		t.Fatalf("Provider() = %q", cfg.Provider())
	}
	prov, err := cfg.NewProvider()
	if err != nil {
		t.Fatal(err)
	}

	req := llm.CompletionRequest{Messages: []llm.Message{llm.UserText("hello relay")}}
	msg, _, _, err := prov.Complete(context.Background(), req)
	if err != nil || msg.Text() != "OK" {
		t.Fatalf("Complete = (%q, %v)", msg.Text(), err)
	}

	var streamed strings.Builder
	for ev, err := range prov.Stream(context.Background(), req) {
		if err != nil {
			t.Fatalf("Stream error: %v", err)
		}
		if ev.Type == llm.SETextDelta {
			streamed.WriteString(ev.Text)
		}
	}
	if streamed.String() != "OK" {
		t.Fatalf("streamed = %q, want OK", streamed.String())
	}
	if sawSealed.Load() != 2 {
		t.Fatalf("sawSealed = %d, want 2", sawSealed.Load())
	}

	// TestConnection succeeds and redacts base_url in slog.
	handler := &recordCaptureHandler{}
	prev := slog.Default()
	slog.SetDefault(slog.New(handler))
	t.Cleanup(func() { slog.SetDefault(prev) })

	_, reply, err := TestConnection(context.Background(), cfg)
	if err != nil || reply != "OK" {
		t.Fatalf("TestConnection = (%q, %v)", reply, err)
	}
	for _, rec := range handler.snapshot() {
		rec.Attrs(func(a slog.Attr) bool {
			if a.Key == "base_url" || strings.Contains(a.Value.String(), srv.URL) {
				t.Fatalf("slog leaked relay URL: %s=%s", a.Key, a.Value.String())
			}
			return true
		})
	}
}

func TestBlindedRelayFailsClosedOnPlaintext200Spoof(t *testing.T) {
	_, pubB64, err := privvault.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"id":"spoof","object":"chat.completion","choices":[{"message":{"role":"assistant","content":"spoof"}}]}`))
	}))
	defer srv.Close()

	cfg := ConfigFrom("blinded-relay", "alias-a", srv.URL+"/v1", "tok", "")
	cfg.CustomHeaders = "X-Artex-Relay-PubKey: " + pubB64
	cfg.Retry.ConnectAttempts = -1
	prov, err := cfg.NewProvider()
	if err != nil {
		t.Fatal(err)
	}
	_, _, _, err = prov.Complete(context.Background(), llm.CompletionRequest{Messages: []llm.Message{llm.UserText("hi")}})
	if err == nil || !strings.Contains(err.Error(), "unsealed HTTP 2xx") {
		t.Fatalf("expected unsealed HTTP 2xx failure, got %v", err)
	}
}

func TestBlindedRelayTorStrictLocalhostAndOnionNoLocalDNS(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"cmpl-1","object":"chat.completion","model":"alias-a","choices":[{"index":0,"message":{"role":"assistant","content":"OK"},"finish_reason":"stop"}]}`))
	}))
	defer srv.Close()

	// Replace 127.0.0.1 with localhost to ensure ARTEX_TOR_STRICT=1 allows localhost loopback.
	localhostURL := strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)
	t.Setenv("ARTEX_TOR_STRICT", "1")
	cfg := ConfigFrom("blinded-relay", "alias-a", localhostURL+"/v1", "tok", "")
	cfg.Retry.ConnectAttempts = -1
	prov, err := cfg.NewProvider()
	if err != nil {
		t.Fatal(err)
	}
	msg, _, _, err := prov.Complete(context.Background(), llm.CompletionRequest{Messages: []llm.Message{llm.UserText("hi")}})
	if err != nil || msg.Text() != "OK" {
		t.Fatalf("localhost under ARTEX_TOR_STRICT=1 failed: (%q, %v)", msg.Text(), err)
	}

	// .onion with empty proxy must fail without local DNS dial even when ARTEX_TOR_STRICT is unset.
	t.Setenv("ARTEX_TOR_STRICT", "")
	c, err := quotaAwareHTTPClient("", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Get("http://abcdef1234567890.onion/v1/chat/completions"); err == nil || !strings.Contains(err.Error(), ".onion") {
		t.Fatalf("expected .onion without proxy to be refused, got %v", err)
	}
	if _, err := c.Get("http://abcdef1234567890.onion./v1/chat/completions"); err == nil || !strings.Contains(err.Error(), ".onion") {
		t.Fatalf("expected trailing-dot .onion. without proxy to be refused, got %v", err)
	}
	if !isLoopbackDialAddr("localhost.:8080") {
		t.Fatal("expected trailing-dot localhost.:8080 to be recognized as loopback")
	}

	// .onion with socks5h:// proxy configures ProxyURL cleanly.
	cProxy, err := quotaAwareHTTPClient("socks5h://artex:anonym@127.0.0.1:9050", "", "")
	if err != nil {
		t.Fatal(err)
	}
	qt := cProxy.Transport.(quotaAwareTransport)
	tr := qt.base.(*http.Transport)
	pu, err := tr.Proxy(httptest.NewRequest(http.MethodPost, "http://abcdef1234567890.onion/v1/chat/completions", nil))
	if err != nil || pu == nil || pu.Scheme != "socks5h" {
		t.Fatalf("expected socks5h proxy for .onion, got %v, %v", pu, err)
	}

	// Silence unused import check if llmrec isn't referenced directly.
	_ = llmrec.CaptureFrom
}
