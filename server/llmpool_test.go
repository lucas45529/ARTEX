package server

import (
	"encoding/json"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// The status list drives the "pooling order" strip in the UI, so it has to match the
// order PoolProfiles actually runs: active first, then priority DESC, then id ASC
// (input arrives id-ordered, so equal priorities must keep their relative order).
func TestSortPoolStatusMatchesChainOrder(t *testing.T) {
	in := []LLMPoolMemberStatus{
		{ProfileID: "1", Name: "low", Priority: 0},
		{ProfileID: "2", Name: "active", Priority: 0, Active: true},
		{ProfileID: "3", Name: "high", Priority: 10},
		{ProfileID: "4", Name: "mid-a", Priority: 5},
		{ProfileID: "5", Name: "mid-b", Priority: 5},
	}
	sortPoolStatus(in)

	want := []string{"active", "high", "mid-a", "mid-b", "low"}
	for i, w := range want {
		if in[i].Name != w {
			got := make([]string, len(in))
			for j, m := range in {
				got[j] = m.Name
			}
			t.Fatalf("order = %v, want %v", got, want)
		}
	}
}

// The active profile heads the chain no matter how low its own priority is —
// that's the documented precedence, and the UI must not imply otherwise.
func TestActiveProfileHeadsStatusList(t *testing.T) {
	in := []LLMPoolMemberStatus{
		{ProfileID: "1", Name: "loud", Priority: 999},
		{ProfileID: "2", Name: "active", Priority: -5, Active: true},
	}
	sortPoolStatus(in)
	if in[0].Name != "active" {
		t.Fatalf("head = %q, want the active profile regardless of priority", in[0].Name)
	}
}

func TestPublicProfileBaseURLRespectsPrivateBlindedRelayMask(t *testing.T) {
	relay := &db.LLMProfile{Format: "blinded-relay", BaseURL: "http://examplev3onionaddress.onion/v1"}
	if got := publicProfileBaseURL(relay, false); got != relay.BaseURL {
		t.Fatalf("normal mode blinded-relay = %q, want %q", got, relay.BaseURL)
	}
	if got := publicProfileBaseURL(relay, true); got != MaskedBlindedRelayURL {
		t.Fatalf("private mode blinded-relay = %q, want %q", got, MaskedBlindedRelayURL)
	}

	openai := &db.LLMProfile{Format: "openai", BaseURL: "https://api.refuseless.com/v1"}
	if got := publicProfileBaseURL(openai, true); got != openai.BaseURL {
		t.Fatalf("private mode openai = %q, want %q", got, openai.BaseURL)
	}

	if got := publicProfileBaseURL(nil, true); got != "" {
		t.Fatalf("nil profile = %q, want empty", got)
	}

	raw, err := json.Marshal(LLMPoolMemberStatus{
		ProfileID: "21", Name: "DeepSeek", Model: "deepseek-v4.1-flash-abliterated",
		Format: "openai", BaseURL: openai.BaseURL, Priority: 6, Active: true, State: "ok",
	})
	if err != nil {
		t.Fatalf("marshal failed: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal failed: %v", err)
	}
	if decoded["base_url"] != openai.BaseURL {
		t.Fatalf("base_url = %v, want %q", decoded["base_url"], openai.BaseURL)
	}
}
