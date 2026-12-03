package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/privvault"
)

func TestBlindedRelayServerDTOAndPrivateModeMasking(t *testing.T) {
	p := &db.LLMProfile{
		ID:            42,
		Name:          "tor-relay",
		Format:        "blinded-relay",
		BaseURL:       "http://secretservice1234567890.onion/v1",
		Proxy:         "socks5h://artex:anonym@127.0.0.1:9050",
		Model:         "alias-1",
		APIKeyHint:    "…abcd",
		CustomHeaders: "X-Artex-Relay-PubKey: AAAA",
	}

	// Non-private mode returns base_url as configured, while still hiding proxy and custom_headers.
	dtoPublic := llmProfileDTOForMode(p, false)
	if dtoPublic.BaseURL != p.BaseURL {
		t.Fatalf("public BaseURL = %q, want %q", dtoPublic.BaseURL, p.BaseURL)
	}
	if !dtoPublic.CustomHeadersSet || dtoPublic.Proxy == p.Proxy {
		t.Fatalf("unexpected secret exposure in DTO: %+v", dtoPublic)
	}

	// Private mode masks base_url as blinded-relay://masked.
	dtoPriv := llmProfileDTOForMode(p, true)
	if dtoPriv.BaseURL != MaskedBlindedRelayURL {
		t.Fatalf("private BaseURL = %q, want %q", dtoPriv.BaseURL, MaskedBlindedRelayURL)
	}

	// Server.getLLM masks base_url in privateMode and preserves on masked testLLM.
	privB64, pubB64, err := privvault.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	relayPriv, err := privvault.ParsePrivateKey(privB64)
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	fakeRelay := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Path != "/v1/chat/completions" || r.Header.Get("Authorization") != "Bearer relay-secret-tok" {
			t.Errorf("unexpected relay request path=%s auth=%q", r.URL.Path, r.Header.Get("Authorization"))
		}
		raw, _ := io.ReadAll(r.Body)
		plain, respKey, err := privvault.OpenRequest(relayPriv, r.Header.Get("X-Artex-Ephemeral-Key"), "/v1/chat/completions", raw)
		if err != nil {
			t.Fatalf("OpenRequest: %v", err)
		}
		defer privvault.ZeroBytes(respKey)
		if !bytes.Contains(plain, []byte(`"model":"alias-1"`)) {
			t.Errorf("expected alias-1 in sealed body, got %s", plain)
		}
		w.Header().Set("Content-Type", "application/vnd.artex-sealed-stream+bin")
		w.Header().Set("X-Artex-Inner-Content-Type", "application/json")
		sw := privvault.NewSealedStreamWriter(w, respKey)
		_, _ = sw.Write([]byte(`{"id":"cmpl-1","object":"chat.completion","model":"alias-1","choices":[{"index":0,"message":{"role":"assistant","content":"OK"},"finish_reason":"stop"}]}`))
		_ = sw.Close()
	}))
	defer fakeRelay.Close()

	cfg := agent.ConfigFrom("blinded-relay", "alias-1", fakeRelay.URL+"/v1", "relay-secret-tok", "")
	cfg.CustomHeaders = "X-Artex-Relay-PubKey: " + pubB64
	cfg.Stream = false
	s := &Server{privateMode: true, llmOn: true, llmCfg: cfg}

	rec := httptest.NewRecorder()
	s.getLLM(rec, httptest.NewRequest(http.MethodGet, "/api/llm", nil))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), MaskedBlindedRelayURL) || strings.Contains(rec.Body.String(), fakeRelay.URL) {
		t.Fatalf("getLLM leaked or failed to mask base_url: %d %s", rec.Code, rec.Body.String())
	}

	// testLLM with masked base_url resolves stored BaseURL and completes E2EE round-trip.
	resp := postJSON(t, s.testLLM, "/api/llm/test", map[string]any{
		"provider":  "blinded-relay",
		"model":     "alias-1",
		"base_url":  MaskedBlindedRelayURL,
		"streaming": false,
	})
	if resp["ok"] != true || calls.Load() != 1 {
		t.Fatalf("masked testLLM failed: resp=%v calls=%d", resp, calls.Load())
	}

	// testLLM rejects unsupported custom headers cleanly.
	badResp := postJSON(t, s.testLLM, "/api/llm/test", map[string]any{
		"provider":       "blinded-relay",
		"model":          "alias-1",
		"base_url":       fakeRelay.URL + "/v1",
		"api_key":        "relay-secret-tok",
		"custom_headers": "X-Other-Header: nope",
		"streaming":      false,
	})
	if badResp["ok"] == true {
		t.Fatalf("expected invalid header testLLM to fail, got %v", badResp)
	}

	// pgListModels returns manual-alias guidance instead of dialing relay.
	recModels := httptest.NewRecorder()
	s.pgListModels(recModels, httptest.NewRequest(http.MethodPost, "/api/llm/models", strings.NewReader(`{"provider":"blinded-relay"}`)))
	if recModels.Code != 200 || !strings.Contains(recModels.Body.String(), "model alias") {
		t.Fatalf("pgListModels = %d %s", recModels.Code, recModels.Body.String())
	}

	// Negative case: clearnet http:// non-localhost URL fails validation.
	badURL := postJSON(t, s.testLLM, "/api/llm/test", map[string]any{
		"provider":  "blinded-relay",
		"model":     "alias-1",
		"base_url":  "http://public-clearnet.example.com/v1",
		"api_key":   "relay-secret-tok",
		"streaming": false,
	})
	if badURL["ok"] == true {
		t.Fatalf("expected clearnet http:// URL to fail, got %v", badURL)
	}

	// Negative case: switching provider while leaving MaskedBlindedRelayURL rejects 400 and never dials relay URL.
	beforeCalls := calls.Load()
	reqBodySwitch, _ := json.Marshal(map[string]any{
		"provider": "openai",
		"model":    "gpt-4o",
		"base_url": MaskedBlindedRelayURL,
		"api_key":  "dummy-key",
	})
	recSwitch := httptest.NewRecorder()
	s.testLLM(recSwitch, httptest.NewRequest(http.MethodPost, "/api/llm/test", bytes.NewReader(reqBodySwitch)))
	if recSwitch.Code != 400 || calls.Load() != beforeCalls {
		t.Fatalf("expected 400 without dialing relay on provider switch, got code=%d body=%s calls=%d->%d",
			recSwitch.Code, recSwitch.Body.String(), beforeCalls, calls.Load())
	}
}

func TestBlindedRelaySavedProfileAndMaskedEditPG(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	if m.pg == nil {
		db.SkipNoPG(t)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	privB64, pubB64, err := privvault.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	relayPriv, err := privvault.ParsePrivateKey(privB64)
	if err != nil {
		t.Fatal(err)
	}

	const token = "artexr1.synthetic-relay-token"
	var calls atomic.Int32
	fakeRelay := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		raw, _ := io.ReadAll(r.Body)
		plain, respKey, err := privvault.OpenRequest(relayPriv, r.Header.Get("X-Artex-Ephemeral-Key"), "/v1/chat/completions", raw)
		if err != nil {
			t.Fatalf("OpenRequest: %v", err)
		}
		defer privvault.ZeroBytes(respKey)
		w.Header().Set("Content-Type", "application/vnd.artex-sealed-stream+bin")
		if bytes.Contains(plain, []byte(`"stream":true`)) {
			w.Header().Set("X-Artex-Inner-Content-Type", "text/event-stream")
			sw := privvault.NewSealedStreamWriter(w, respKey)
			_, _ = sw.Write([]byte("data: {\"id\":\"cmpl-1\",\"object\":\"chat.completion.chunk\",\"model\":\"alias-pg\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"OK\"}}]}\n\n"))
			_, _ = sw.Write([]byte("data: {\"id\":\"cmpl-1\",\"object\":\"chat.completion.chunk\",\"model\":\"alias-pg\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n"))
			_, _ = sw.Write([]byte("data: [DONE]\n\n"))
			_ = sw.Close()
			return
		}
		w.Header().Set("X-Artex-Inner-Content-Type", "application/json")
		sw := privvault.NewSealedStreamWriter(w, respKey)
		_, _ = sw.Write([]byte(`{"id":"cmpl-1","object":"chat.completion","model":"alias-pg","choices":[{"index":0,"message":{"role":"assistant","content":"OK"},"finish_reason":"stop"}]}`))
		_ = sw.Close()
	}))
	defer fakeRelay.Close()

	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	s.privateMode = true

	hdr := "X-Artex-Relay-PubKey: " + pubB64
	id, err := m.pg.SaveProfile(&db.LLMProfile{
		Name:          "t-blinded-relay",
		Format:        "blinded-relay",
		Model:         "alias-pg",
		BaseURL:       fakeRelay.URL + "/v1",
		APIKey:        token,
		CustomHeaders: hdr,
		Streaming:     false,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM llm_profiles WHERE id=$1`, id) })

	// GET /api/llm/profiles masks base_url in privateMode.
	recList := httptest.NewRecorder()
	s.pgListProfiles(recList, httptest.NewRequest(http.MethodGet, "/api/llm/profiles", nil))
	if recList.Code != 200 || !strings.Contains(recList.Body.String(), MaskedBlindedRelayURL) || strings.Contains(recList.Body.String(), fakeRelay.URL) {
		t.Fatalf("pgListProfiles leaked or failed to mask: %d %s", recList.Code, recList.Body.String())
	}

	// POST /api/llm/profiles with masked base_url preserves stored BaseURL, APIKey, and PubKey.
	saveBody, _ := json.Marshal(map[string]any{
		"id":       id,
		"name":     "t-blinded-relay",
		"format":   "blinded-relay",
		"model":    "alias-pg",
		"base_url": MaskedBlindedRelayURL,
	})
	recSave := httptest.NewRecorder()
	s.pgSaveProfile(recSave, httptest.NewRequest(http.MethodPost, "/api/llm/profiles", bytes.NewReader(saveBody)))
	if recSave.Code != 200 {
		t.Fatalf("pgSaveProfile with masked base_url failed: %d %s", recSave.Code, recSave.Body.String())
	}
	stored, err := m.pg.ProfileByID(id)
	if err != nil || stored.BaseURL != fakeRelay.URL+"/v1" || stored.CustomHeaders != hdr {
		t.Fatalf("stored profile lost url/headers: %+v err=%v", stored, err)
	}

	// testLLM by profile_id passes end-to-end.
	testBody, _ := json.Marshal(map[string]any{"profile_id": id})
	recTest := httptest.NewRecorder()
	s.testLLM(recTest, httptest.NewRequest(http.MethodPost, "/api/llm/test", bytes.NewReader(testBody)))
	if recTest.Code != 200 || !strings.Contains(recTest.Body.String(), `"ok":true`) || calls.Load() != 1 {
		t.Fatalf("testLLM stored blinded-relay failed: %d %s calls=%d", recTest.Code, recTest.Body.String(), calls.Load())
	}
}
