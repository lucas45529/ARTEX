package agent

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

func TestCompactionConfigPassesMaxTokens(t *testing.T) {
	t.Parallel()

	if got := compactionConfig(0); got.ContextWindow != 200_000 || got.MaxOutputTokens != 0 {
		t.Fatalf("compactionConfig(0) = %+v, want ContextWindow=200000 MaxOutputTokens=0", got)
	}
	if got := compactionConfig(64_000, 0); got.ContextWindow != 64_000 || got.MaxOutputTokens != 0 {
		t.Fatalf("compactionConfig(64000, 0) = %+v, want MaxOutputTokens=0", got)
	}
	if got := compactionConfig(64_000, -5); got.ContextWindow != 64_000 || got.MaxOutputTokens != 0 {
		t.Fatalf("compactionConfig(64000, -5) = %+v, want MaxOutputTokens=0", got)
	}
	if got := compactionConfig(64_000, 16_384); got.ContextWindow != 64_000 || got.MaxOutputTokens != 16_384 {
		t.Fatalf("compactionConfig(64000, 16384) = %+v, want ContextWindow=64000 MaxOutputTokens=16384", got)
	}

	cfg := Config{ContextWindowK: 128, MaxTokens: 32_768}
	if got := cfg.CompactionConfig(); got.ContextWindow != 128_000 || got.MaxOutputTokens != 32_768 {
		t.Fatalf("Config.CompactionConfig() = %+v, want ContextWindow=128000 MaxOutputTokens=32768", got)
	}

	small := Config{ContextWindowK: 16, MaxTokens: 4096}
	if got := small.CompactionConfig(); got.ContextWindow != 32_000 || got.MaxOutputTokens != 4096 {
		t.Fatalf("small Config.CompactionConfig() = %+v, want ContextWindow=32000 MaxOutputTokens=4096", got)
	}

	unsetMax := Config{ContextWindowK: 128}
	if got := unsetMax.CompactionConfig(); got.ContextWindow != 128_000 || got.MaxOutputTokens != 0 {
		t.Fatalf("unset MaxTokens CompactionConfig() = %+v, want ContextWindow=128000 MaxOutputTokens=0", got)
	}
}

func TestRoleRoutingEnvHooks(t *testing.T) {
	t.Run("CompactorEffort", func(t *testing.T) {
		for _, tc := range []struct {
			env  string
			want string
		}{
			{"", "low"},
			{"   ", "low"},
			{" MEDIUM ", "medium"},
			{"high", "high"},
			{"off", ""},
			{"DISABLED", ""},
		} {
			t.Setenv(EnvCompactorEffort, tc.env)
			if got := CompactorEffort(); got != tc.want {
				t.Fatalf("ARTEX_COMPACTOR_EFFORT=%q -> %q, want %q", tc.env, got, tc.want)
			}
		}
	})

	t.Run("CompactorProfileID", func(t *testing.T) {
		for _, tc := range []struct {
			env    string
			wantID int64
			wantOK bool
		}{
			{"", 0, false},
			{"  ", 0, false},
			{"0", 0, false},
			{"-7", 0, false},
			{"not-a-number", 0, false},
			{" 42 ", 42, true},
		} {
			t.Setenv(EnvCompactorProfileID, tc.env)
			gotID, gotOK := CompactorProfileID()
			if gotID != tc.wantID || gotOK != tc.wantOK {
				t.Fatalf("ARTEX_COMPACTOR_PROFILE_ID=%q -> (%d, %v), want (%d, %v)", tc.env, gotID, gotOK, tc.wantID, tc.wantOK)
			}
		}
	})

	t.Run("ReconAndRoleEffort", func(t *testing.T) {
		t.Setenv(EnvCompactorEffort, "")
		if eff, ok := RoleEffort("compactor"); !ok || eff != "low" {
			t.Fatalf("RoleEffort(compactor) = (%q, %v), want (\"low\", true)", eff, ok)
		}
		t.Setenv(EnvCompactorEffort, "off")
		if eff, ok := RoleEffort("compactor"); !ok || eff != "" {
			t.Fatalf("RoleEffort(compactor) with off = (%q, %v), want (\"\", true)", eff, ok)
		}

		t.Setenv(EnvReconEffort, "")
		if eff, ok := RoleEffort("recon"); ok || eff != "" || ReconEffort() != "" {
			t.Fatalf("RoleEffort(recon) unset = (%q, %v), want (\"\", false)", eff, ok)
		}
		t.Setenv(EnvReconEffort, " LOW ")
		if eff, ok := RoleEffort("recon"); !ok || eff != "low" || ReconEffort() != "low" {
			t.Fatalf("RoleEffort(recon) = (%q, %v), want (\"low\", true)", eff, ok)
		}
		t.Setenv(EnvReconEffort, "disabled")
		if eff, ok := RoleEffort("recon"); !ok || eff != "" || ReconEffort() != "" {
			t.Fatalf("RoleEffort(recon) disabled = (%q, %v), want (\"\", true)", eff, ok)
		}
		if eff, ok := RoleEffort("planner"); ok || eff != "" {
			t.Fatalf("RoleEffort(planner) = (%q, %v), want (\"\", false)", eff, ok)
		}
	})
}

func TestConfigWithRoleOverridesAndNewProviderWire(t *testing.T) {
	t.Setenv(EnvCompactorEffort, "")

	t.Run("anthropic compactor clone", func(t *testing.T) {
		var (
			mu   sync.Mutex
			body map[string]any
		)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			raw, _ := io.ReadAll(r.Body)
			mu.Lock()
			_ = json.Unmarshal(raw, &body)
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":"msg_1","type":"message","role":"assistant","content":[{"type":"text","text":"ok"}],"stop_reason":"end_turn","usage":{"input_tokens":1,"output_tokens":1}}`))
		}))
		defer srv.Close()

		base := Config{
			Format:          llm.FormatAnthropic,
			BaseURL:         srv.URL,
			APIKey:          "sk-ant-test",
			Model:           "claude-opus-4-8",
			ThinkingType:    "enabled",
			ReasoningEffort: "max",
			Stream:          true,
		}
		cloned := base.WithRoleOverrides(RoleOverrides{
			OverrideThinking: true,
			ThinkingType:     "disabled",
			OverrideEffort:   true,
			Effort:           CompactorEffort(),
		})
		if base.ThinkingType != "enabled" || base.ReasoningEffort != "max" {
			t.Fatalf("WithRoleOverrides mutated base config: %+v", base)
		}
		if cloned.ThinkingType != "disabled" || cloned.ReasoningEffort != "low" {
			t.Fatalf("cloned = %+v, want ThinkingType=disabled ReasoningEffort=low", cloned)
		}
		prov, err := cloned.NewProvider()
		if err != nil {
			t.Fatalf("NewProvider: %v", err)
		}
		if _, _, _, err := prov.Complete(context.Background(), llm.CompletionRequest{
			Messages:  []llm.Message{llm.UserText("digest")},
			MaxTokens: 512,
		}); err != nil {
			t.Fatalf("Complete: %v", err)
		}
		mu.Lock()
		defer mu.Unlock()
		th, _ := body["thinking"].(map[string]any)
		oc, _ := body["output_config"].(map[string]any)
		if th["type"] != "disabled" {
			t.Fatalf("thinking = %+v, want type=disabled", body["thinking"])
		}
		if oc["effort"] != "low" {
			t.Fatalf("output_config = %+v, want effort=low", body["output_config"])
		}
	})

	t.Run("openai compactor clone and recon effort", func(t *testing.T) {
		var (
			mu   sync.Mutex
			body map[string]any
		)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			raw, _ := io.ReadAll(r.Body)
			mu.Lock()
			_ = json.Unmarshal(raw, &body)
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":"chatcmpl_1","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1}}`))
		}))
		defer srv.Close()

		base := Config{
			Format:          llm.FormatOpenAI,
			BaseURL:         srv.URL,
			APIKey:          "sk-oai-test",
			Model:           "deepseek-r1",
			ThinkingType:    "enabled",
			ReasoningEffort: "high",
			Stream:          true,
		}
		t.Setenv(EnvReconEffort, "low")
		eff, ok := RoleEffort("recon")
		if !ok || eff != "low" {
			t.Fatalf("RoleEffort(recon) = (%q, %v), want (\"low\", true)", eff, ok)
		}
		reconCfg := base.WithRoleOverrides(RoleOverrides{
			OverrideEffort: true,
			Effort:         eff,
		})
		if reconCfg.ThinkingType != "enabled" || reconCfg.ReasoningEffort != "low" {
			t.Fatalf("reconCfg = %+v, want ThinkingType=enabled ReasoningEffort=low", reconCfg)
		}

		compCfg := base.WithRoleOverrides(RoleOverrides{
			OverrideThinking: true,
			ThinkingType:     "disabled",
			OverrideEffort:   true,
			Effort:           CompactorEffort(),
		})
		prov, err := compCfg.NewProvider()
		if err != nil {
			t.Fatalf("NewProvider: %v", err)
		}
		if _, _, _, err := prov.Complete(context.Background(), llm.CompletionRequest{
			Messages:  []llm.Message{llm.UserText("digest")},
			MaxTokens: 512,
		}); err != nil {
			t.Fatalf("Complete: %v", err)
		}
		mu.Lock()
		defer mu.Unlock()
		th, _ := body["thinking"].(map[string]any)
		if th["type"] != "disabled" {
			t.Fatalf("thinking = %+v, want type=disabled", body["thinking"])
		}
		if body["reasoning_effort"] != "low" {
			t.Fatalf("reasoning_effort = %v, want low", body["reasoning_effort"])
		}
	})
}
