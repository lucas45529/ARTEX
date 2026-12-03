package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/privvault"
)

func testRelaySetup(t *testing.T, upHandler http.HandlerFunc, requireE2EE bool) (relaySrv *httptest.Server, relayPubB64 string, hmacSecret []byte, staticTok string) {
	t.Helper()
	upstream := httptest.NewServer(upHandler)
	t.Cleanup(upstream.Close)

	privB64, pubB64, err := privvault.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	secret := []byte("test-hmac-secret-32-bytes-minimum")
	staticTok = "static-bearer-token-xyz"
	sum := sha256.Sum256([]byte(staticTok))

	cfg := RelayConfig{
		HMACSecretB64:      base64.StdEncoding.EncodeToString(secret),
		StaticTokensSHA256: []string{hex.EncodeToString(sum[:])},
		RelayPrivateKeyB64: privB64,
		Aliases: map[string]AliasConfig{
			"alias-fast": {
				BaseURL: upstream.URL + "/v1",
				APIKey:  "upstream-real-key-secret",
				Model:   "upstream-provider/real-model-v9",
				Format:  "openai",
			},
		},
	}
	rawCfg, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	rt, err := buildRelayRuntime(rawCfg, nil, requireE2EE, nil)
	if err != nil {
		t.Fatal(err)
	}
	relaySrv = httptest.NewServer(newRelayHandler(rt))
	t.Cleanup(relaySrv.Close)
	return relaySrv, pubB64, secret, staticTok
}

func TestRelayHealthAndAuthChecks(t *testing.T) {
	srv, pubB64, secret, _ := testRelaySetup(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"up-1","model":"real","choices":[{"message":{"role":"assistant","content":"ok"}}]}`))
	}, false)

	resp, err := http.Get(srv.URL + "/health")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("health status=%d cc=%q", resp.StatusCode, resp.Header.Get("Cache-Control"))
	}
	body, _ := io.ReadAll(resp.Body)
	if strings.TrimSpace(string(body)) != `{"ok":true}` {
		t.Fatalf("health body = %q", body)
	}

	// Missing auth -> 401
	r1, err := http.Post(srv.URL+"/v1/chat/completions", "application/json", strings.NewReader(`{"model":"alias-fast"}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = r1.Body.Close()
	if r1.StatusCode != 401 {
		t.Fatalf("missing auth status = %d, want 401", r1.StatusCode)
	}

	// Wrong token -> 401
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/chat/completions", strings.NewReader(`{"model":"alias-fast"}`))
	req.Header.Set("Authorization", "Bearer wrong-token")
	r2, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = r2.Body.Close()
	if r2.StatusCode != 401 {
		t.Fatalf("wrong token status = %d, want 401", r2.StatusCode)
	}

	// Expired HMAC token -> 401
	expiredTok, err := privvault.MintToken(secret, "alias-fast", time.Nanosecond)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(2 * time.Millisecond)
	reqExp, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/chat/completions", strings.NewReader(`{"model":"alias-fast"}`))
	reqExp.Header.Set("Authorization", "Bearer "+expiredTok)
	rExp, err := http.DefaultClient.Do(reqExp)
	if err != nil {
		t.Fatal(err)
	}
	_ = rExp.Body.Close()
	if rExp.StatusCode != 401 {
		t.Fatalf("expired HMAC token status = %d, want 401", rExp.StatusCode)
	}

	// Wrong-alias HMAC token -> 401
	wrongAliasTok, err := privvault.MintToken(secret, "other-alias", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := privvault.ParsePublicKey(pubB64)
	sealed, eph, _, _ := privvault.SealRequest(pub, "/v1/chat/completions", []byte(`{"model":"alias-fast"}`))
	reqWA, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/chat/completions", bytes.NewReader(sealed))
	reqWA.Header.Set("Authorization", "Bearer "+wrongAliasTok)
	reqWA.Header.Set("Content-Type", sealedReqCT)
	reqWA.Header.Set("X-Artex-Envelope", "v1")
	reqWA.Header.Set("X-Artex-Ephemeral-Key", eph)
	rWA, err := http.DefaultClient.Do(reqWA)
	if err != nil {
		t.Fatal(err)
	}
	_ = rWA.Body.Close()
	if rWA.StatusCode != 401 {
		t.Fatalf("wrong alias HMAC token status = %d, want 401", rWA.StatusCode)
	}
}

func TestRelayE2EEJSONAndSSEScrubsAllLeaks(t *testing.T) {
	var seenUA, seenXFF, seenCustom, seenAuth, seenModel atomic.Value
	srv, pubB64, secret, staticTok := testRelaySetup(t, func(w http.ResponseWriter, r *http.Request) {
		seenUA.Store(r.Header.Get("User-Agent"))
		seenXFF.Store(r.Header.Get("X-Forwarded-For"))
		seenCustom.Store(r.Header.Get("X-Secret-Client-Header"))
		seenAuth.Store(r.Header.Get("Authorization"))

		var reqBody map[string]any
		_ = json.NewDecoder(r.Body).Decode(&reqBody)
		seenModel.Store(reqBody["model"])

		// Emit fingerprint-heavy upstream headers that MUST all be stripped.
		w.Header().Set("Server", "cloudflare")
		w.Header().Set("Via", "1.1 upstream-gw")
		w.Header().Set("X-Request-Id", "req-leak-123")
		w.Header().Set("OpenAI-Organization", "org-secret")
		w.Header().Set("Anthropic-Request-Id", "anth-secret")
		w.Header().Set("OpenRouter-Processing", "yes")
		w.Header().Set("CF-Ray", "12345-FRA")
		w.Header().Set("X-RateLimit-Remaining", "99")
		w.Header().Set("X-Powered-By", "Express")
		w.Header().Set("Set-Cookie", "session=secret")

		if stream, _ := reqBody["stream"].(bool); !stream {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":"chatcmpl-upstream-secret-id","object":"chat.completion","model":"upstream-provider/real-model-v9","choices":[{"index":0,"message":{"role":"assistant","content":"OK"},"finish_reason":"stop"}]}`))
			return
		}

		w.Header().Set("Content-Type", "text/event-stream")
		fl, _ := w.(http.Flusher)
		for _, chunk := range []string{
			": OPENROUTER PROCESSING\n\n",
			"data: {\"id\":\"chatcmpl-upstream-999\",\"object\":\"chat.completion.chunk\",\"model\":\"upstream-provider/real-model-v9\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"hi\"}}]}\n\n",
			"data: {\"id\":\"chatcmpl-upstream-999\",\"object\":\"chat.completion.chunk\",\"model\":\"upstream-provider/real-model-v9\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n",
			"data: [DONE]\n\n",
		} {
			_, _ = io.WriteString(w, chunk)
			if fl != nil {
				fl.Flush()
			}
		}
	}, true)

	pub, err := privvault.ParsePublicKey(pubB64)
	if err != nil {
		t.Fatal(err)
	}
	hmacTok, err := privvault.MintToken(secret, "alias-fast", time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	// 1. E2EE JSON request/response
	sealed, ephPub, respKey, err := privvault.SealRequest(pub, "/v1/chat/completions", []byte(`{"model":"alias-fast","messages":[{"role":"user","content":"ping"}],"stream":false}`))
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/chat/completions", bytes.NewReader(sealed))
	req.Header.Set("Authorization", "Bearer "+hmacTok)
	req.Header.Set("Content-Type", sealedReqCT)
	req.Header.Set("X-Artex-Envelope", "v1")
	req.Header.Set("X-Artex-Ephemeral-Key", ephPub)
	req.Header.Set("User-Agent", "Leaked-Client-UA/9.9")
	req.Header.Set("X-Forwarded-For", "198.51.100.7")
	req.Header.Set("X-Secret-Client-Header", "should-not-forward")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		t.Fatalf("JSON status = %d", resp.StatusCode)
	}
	if resp.Header.Get("Content-Type") != sealedStreamCT || resp.Header.Get("X-Artex-Inner-Content-Type") != "application/json" {
		t.Fatalf("unexpected response headers: %v", resp.Header)
	}
	for _, leaked := range []string{"Server", "Via", "X-Request-Id", "OpenAI-Organization", "Anthropic-Request-Id", "OpenRouter-Processing", "CF-Ray", "X-RateLimit-Remaining", "X-Powered-By", "Set-Cookie"} {
		if v := resp.Header.Get(leaked); v != "" {
			t.Fatalf("upstream header %s leaked: %q", leaked, v)
		}
	}
	if resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", resp.Header.Get("Cache-Control"))
	}
	if seenUA.Load() != "" || seenXFF.Load() != "" || seenCustom.Load() != "" {
		t.Fatalf("client headers forwarded to upstream: ua=%q xff=%q custom=%q", seenUA.Load(), seenXFF.Load(), seenCustom.Load())
	}
	if seenAuth.Load() != "Bearer upstream-real-key-secret" || seenModel.Load() != "upstream-provider/real-model-v9" {
		t.Fatalf("upstream auth/model = (%v, %v)", seenAuth.Load(), seenModel.Load())
	}

	plainJSON, err := io.ReadAll(privvault.NewSealedStreamReader(resp.Body, respKey))
	if err != nil {
		t.Fatalf("decrypt sealed JSON response: %v", err)
	}
	if bytes.Contains(plainJSON, []byte("upstream-provider")) || bytes.Contains(plainJSON, []byte("chatcmpl-upstream")) {
		t.Fatalf("scrubbed JSON leaked upstream model/id: %s", plainJSON)
	}
	var doc map[string]any
	if err := json.Unmarshal(plainJSON, &doc); err != nil {
		t.Fatal(err)
	}
	if doc["model"] != "alias-fast" || !strings.HasPrefix(fmt.Sprint(doc["id"]), "cmpl-") {
		t.Fatalf("scrubbed doc = %v", doc)
	}

	// 2. E2EE SSE request/response using /chat/completions and static token
	sealedSSE, ephSSE, respKeySSE, err := privvault.SealRequest(pub, "/v1/chat/completions", []byte(`{"model":"alias-fast","messages":[{"role":"user","content":"ping"}],"stream":true}`))
	if err != nil {
		t.Fatal(err)
	}
	reqSSE, _ := http.NewRequest(http.MethodPost, srv.URL+"/chat/completions", bytes.NewReader(sealedSSE))
	reqSSE.Header.Set("Authorization", "Bearer "+staticTok)
	reqSSE.Header.Set("Content-Type", sealedReqCT)
	reqSSE.Header.Set("X-Artex-Envelope", "v1")
	reqSSE.Header.Set("X-Artex-Ephemeral-Key", ephSSE)

	respSSE, err := http.DefaultClient.Do(reqSSE)
	if err != nil {
		t.Fatal(err)
	}
	defer respSSE.Body.Close()

	if respSSE.Header.Get("X-Artex-Inner-Content-Type") != "text/event-stream" {
		t.Fatalf("inner ct = %q", respSSE.Header.Get("X-Artex-Inner-Content-Type"))
	}
	plainSSE, err := io.ReadAll(privvault.NewSealedStreamReader(respSSE.Body, respKeySSE))
	if err != nil {
		t.Fatalf("decrypt SSE response: %v", err)
	}
	sseStr := string(plainSSE)
	if strings.Contains(sseStr, "OPENROUTER") || strings.Contains(sseStr, "upstream-provider") || strings.Contains(sseStr, "chatcmpl-upstream") {
		t.Fatalf("SSE leaked upstream metadata: %s", sseStr)
	}
	if !strings.Contains(sseStr, `"model":"alias-fast"`) || !strings.Contains(sseStr, "data: [DONE]") {
		t.Fatalf("unexpected scrubbed SSE: %s", sseStr)
	}

	// 3. Unsealed request rejected when --require-e2ee is enabled
	reqPlain, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/chat/completions", strings.NewReader(`{"model":"alias-fast"}`))
	reqPlain.Header.Set("Authorization", "Bearer "+staticTok)
	reqPlain.Header.Set("Content-Type", "application/json")
	respPlain, err := http.DefaultClient.Do(reqPlain)
	if err != nil {
		t.Fatal(err)
	}
	_ = respPlain.Body.Close()
	if respPlain.StatusCode != 400 {
		t.Fatalf("unsealed request with require-e2ee status = %d, want 400", respPlain.StatusCode)
	}
}

func TestRelayUnsealedUnknownAliasAndErrorScrubbing(t *testing.T) {
	srv, _, _, staticTok := testRelaySetup(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "secret-provider")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`<html>panic at api.secretprovider.internal/v1/chat/completions stack trace</html>`))
	}, false)

	// Unknown alias -> 400
	reqUnknown, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/chat/completions", strings.NewReader(`{"model":"does-not-exist"}`))
	reqUnknown.Header.Set("Authorization", "Bearer "+staticTok)
	rUnknown, err := http.DefaultClient.Do(reqUnknown)
	if err != nil {
		t.Fatal(err)
	}
	_ = rUnknown.Body.Close()
	if rUnknown.StatusCode != 400 {
		t.Fatalf("unknown alias status = %d, want 400", rUnknown.StatusCode)
	}

	// Upstream 500 -> scrubbed neutral error, zero provider details
	reqErr, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/chat/completions", strings.NewReader(`{"model":"alias-fast","messages":[]}`))
	reqErr.Header.Set("Authorization", "Bearer "+staticTok)
	rErr, err := http.DefaultClient.Do(reqErr)
	if err != nil {
		t.Fatal(err)
	}
	defer rErr.Body.Close()
	if rErr.StatusCode != 502 {
		t.Fatalf("upstream 500 mapped status = %d, want 502", rErr.StatusCode)
	}
	if rErr.Header.Get("Server") != "" {
		t.Fatalf("leaked Server header on error: %q", rErr.Header.Get("Server"))
	}
	errBody, _ := io.ReadAll(rErr.Body)
	if bytes.Contains(errBody, []byte("secretprovider")) || bytes.Contains(errBody, []byte("stack trace")) {
		t.Fatalf("error body leaked upstream details: %s", errBody)
	}
	if !bytes.Contains(errBody, []byte(`"upstream relay request failed"`)) {
		t.Fatalf("unexpected error body: %s", errBody)
	}
}

func TestRelayVaultLoadRoundTrip(t *testing.T) {
	vaultFile := filepath.Join(t.TempDir(), "relay.vault")
	pass := []byte("vault-passphrase-abc")
	privB64, _, err := privvault.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("tok"))
	cfgJSON, _ := json.Marshal(RelayConfig{
		StaticTokensSHA256: []string{hex.EncodeToString(sum[:])},
		RelayPrivateKeyB64: privB64,
		Aliases: map[string]AliasConfig{
			"m1": {BaseURL: "https://example.invalid/v1", APIKey: "k", Model: "m"},
		},
	})
	sealed, err := privvault.SealVault(pass, cfgJSON)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(vaultFile, sealed, 0600); err != nil {
		t.Fatal(err)
	}

	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	_, _ = pw.Write(pass)
	_, _ = pw.WriteString("\n")
	_ = pw.Close()

	var errBuf bytes.Buffer
	raw, code := loadConfigBytes("", -1, vaultFile, int(pr.Fd()), &errBuf)
	_ = pr.Close()
	if code != 0 {
		t.Fatalf("loadConfigBytes code=%d stderr=%s", code, errBuf.String())
	}
	rt, err := buildRelayRuntime(raw, nil, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if rt.aliases["m1"] == nil || rt.relayPriv == nil {
		t.Fatal("vault runtime missing alias or relay key")
	}
}

func TestRelayRedirectScrubAndTruncatedSSEFailsAuth(t *testing.T) {
	// 1. Upstream 302 redirect mapped to neutral 502 with zero Location header
	srv302, _, _, tok302 := testRelaySetup(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "https://secret-upstream-redirect.example/login")
		w.WriteHeader(http.StatusFound)
	}, false)
	req302, _ := http.NewRequest(http.MethodPost, srv302.URL+"/v1/chat/completions", strings.NewReader(`{"model":"alias-fast","messages":[]}`))
	req302.Header.Set("Authorization", "Bearer "+tok302)
	r302, err := http.DefaultClient.Do(req302)
	if err != nil {
		t.Fatal(err)
	}
	b302, _ := io.ReadAll(r302.Body)
	_ = r302.Body.Close()
	if r302.StatusCode != 502 || r302.Header.Get("Location") != "" || bytes.Contains(b302, []byte("secret-upstream-redirect")) {
		t.Fatalf("302 leak: code=%d loc=%q body=%s", r302.StatusCode, r302.Header.Get("Location"), b302)
	}

	// 2. Truncated upstream SSE stream omits EOF sentinel so client detects truncation error
	_, pubB64Len, _, tokLen := testRelaySetup(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Content-Length", "500")
		w.WriteHeader(200)
		_, _ = w.Write([]byte("data: {\"id\":\"cmpl-u\",\"model\":\"upstream-provider/real\",\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\n"))
	}, true)
	srvLen, pubB64Len2, _, tokLen2 := testRelaySetup(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Content-Length", "500")
		w.WriteHeader(200)
		_, _ = w.Write([]byte("data: {\"id\":\"cmpl-u\",\"model\":\"upstream-provider/real\",\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\n"))
	}, true)
	_, _ = pubB64Len, tokLen
	pubKeyLen, err := privvault.ParsePublicKey(pubB64Len2)
	if err != nil {
		t.Fatal(err)
	}
	sealedReq, ephPub, respKey, err := privvault.SealRequest(pubKeyLen, "/v1/chat/completions", []byte(`{"model":"alias-fast","messages":[],"stream":true}`))
	if err != nil {
		t.Fatal(err)
	}
	reqT, _ := http.NewRequest(http.MethodPost, srvLen.URL+"/v1/chat/completions", bytes.NewReader(sealedReq))
	reqT.Header.Set("Authorization", "Bearer "+tokLen2)
	reqT.Header.Set("Content-Type", sealedReqCT)
	reqT.Header.Set("X-Artex-Envelope", "v1")
	reqT.Header.Set("X-Artex-Ephemeral-Key", ephPub)
	respT, err := http.DefaultClient.Do(reqT)
	if err != nil {
		t.Fatal(err)
	}
	defer respT.Body.Close()
	_, readErr := io.ReadAll(privvault.NewSealedStreamReader(respT.Body, respKey))
	if readErr == nil {
		t.Fatal("expected sealed stream error on upstream SSE truncation, got clean EOF")
	}
}
