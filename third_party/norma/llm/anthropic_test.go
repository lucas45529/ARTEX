package llm

import (
	"encoding/json"
	"reflect"
	"testing"
)

type decodedAnthropicBody struct {
	System   []map[string]any `json:"system"`
	Tools    []map[string]any `json:"tools"`
	Messages []struct {
		Role    string           `json:"role"`
		Content []map[string]any `json:"content"`
	} `json:"messages"`
}

func countCacheControls(t *testing.T, body decodedAnthropicBody) int {
	t.Helper()
	count := 0
	for _, sb := range body.System {
		if sb["cache_control"] != nil {
			count++
		}
	}
	for _, tl := range body.Tools {
		if tl["cache_control"] != nil {
			count++
		}
	}
	for _, msg := range body.Messages {
		for _, blk := range msg.Content {
			if blk["cache_control"] != nil {
				count++
			}
		}
	}
	return count
}

func assertEphemeral(t *testing.T, v any, label string) {
	t.Helper()
	want := map[string]any{"type": "ephemeral"}
	if !reflect.DeepEqual(v, want) {
		t.Fatalf("%s cache_control = %#v, want %#v", label, v, want)
	}
}

func TestAnthropicBuildBodyCacheBreakpointsSystemToolsAndRollingMessage(t *testing.T) {
	p := &anthropicProvider{cfg: Config{Model: "claude-sonnet-4"}}
	tools := []ToolSchema{
		{Name: "Read", Description: "read file", InputSchema: map[string]any{"type": "object"}},
		{Name: "Bash", Description: "run command", InputSchema: map[string]any{"type": "object"}},
	}

	// Turn 1: 1 user message + 2 tools + split system prompt -> 3 breakpoints.
	msgs1 := []Message{UserText("first turn")}
	raw1, err := p.buildBody(CompletionRequest{
		System:          []string{"static part", "dynamic part"},
		DynamicBoundary: 1,
		Tools:           tools,
		Messages:        msgs1,
	}, true)
	if err != nil {
		t.Fatalf("buildBody turn 1: %v", err)
	}

	var b1 decodedAnthropicBody
	if err := json.Unmarshal(raw1, &b1); err != nil {
		t.Fatalf("unmarshal turn 1: %v", err)
	}
	if len(b1.System) != 2 || b1.System[0]["cache_control"] == nil || b1.System[1]["cache_control"] != nil {
		t.Fatalf("unexpected system breakpoints: %+v", b1.System)
	}
	assertEphemeral(t, b1.System[0]["cache_control"], "system[0]")
	if len(b1.Tools) != 2 || b1.Tools[0]["cache_control"] != nil {
		t.Fatalf("tools[0] should not have cache_control: %+v", b1.Tools)
	}
	assertEphemeral(t, b1.Tools[1]["cache_control"], "tools[1]")
	if len(b1.Messages) != 1 || len(b1.Messages[0].Content) != 1 {
		t.Fatalf("unexpected messages in turn 1: %+v", b1.Messages)
	}
	assertEphemeral(t, b1.Messages[0].Content[0]["cache_control"], "turn1 messages[0].content[0]")
	if got := countCacheControls(t, b1); got != 3 {
		t.Fatalf("turn 1 total cache_control blocks = %d, want 3", got)
	}

	// Turn 2: rolling breakpoint moves to the LAST content block of the LAST message,
	// leaving earlier messages and earlier blocks in the last message unmarked.
	msgs2 := []Message{
		UserText("first turn"),
		{Role: RoleAssistant, Content: []ContentBlock{
			TextBlock("thinking aloud"),
			{Type: BlockToolUse, ID: "tu1", Name: "Bash", Input: json.RawMessage(`{"command":"ls"}`)},
		}},
		{Role: RoleUser, Content: []ContentBlock{
			ToolResultText("tu1", "file1", false),
			TextBlock("follow-up note"),
		}},
	}
	raw2, err := p.buildBody(CompletionRequest{
		System:          []string{"static part", "dynamic part"},
		DynamicBoundary: 1,
		Tools:           tools,
		Messages:        msgs2,
	}, false)
	if err != nil {
		t.Fatalf("buildBody turn 2: %v", err)
	}

	var b2 decodedAnthropicBody
	if err := json.Unmarshal(raw2, &b2); err != nil {
		t.Fatalf("unmarshal turn 2: %v", err)
	}
	if len(b2.Messages) != 3 {
		t.Fatalf("messages len = %d, want 3", len(b2.Messages))
	}
	if b2.Messages[0].Content[0]["cache_control"] != nil {
		t.Fatalf("earlier message 0 retained stale cache_control: %+v", b2.Messages[0])
	}
	for idx, blk := range b2.Messages[1].Content {
		if blk["cache_control"] != nil {
			t.Fatalf("earlier message 1 block %d has unexpected cache_control: %+v", idx, blk)
		}
	}
	if b2.Messages[2].Content[0]["cache_control"] != nil {
		t.Fatalf("last message first block should not have cache_control: %+v", b2.Messages[2].Content[0])
	}
	assertEphemeral(t, b2.Messages[2].Content[1]["cache_control"], "turn2 messages[2].content[1]")
	if got := countCacheControls(t, b2); got != 3 {
		t.Fatalf("turn 2 total cache_control blocks = %d, want 3", got)
	}
}

func TestAnthropicBuildBodyEdgeCases(t *testing.T) {
	p := &anthropicProvider{cfg: Config{Model: "claude-sonnet-4", ThinkingType: "disabled"}}

	t.Run("no tools and no dynamic boundary still caches last message block", func(t *testing.T) {
		raw, err := p.buildBody(CompletionRequest{
			System:   []string{"sys"},
			Messages: []Message{UserText("hello")},
		}, false)
		if err != nil {
			t.Fatalf("buildBody: %v", err)
		}
		var b decodedAnthropicBody
		if err := json.Unmarshal(raw, &b); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if b.System[0]["cache_control"] != nil {
			t.Fatalf("system should not be cached when DynamicBoundary=0")
		}
		assertEphemeral(t, b.Messages[0].Content[0]["cache_control"], "messages[0].content[0]")
		if got := countCacheControls(t, b); got != 1 {
			t.Fatalf("total cache_control blocks = %d, want 1", got)
		}
	})

	t.Run("empty messages with system and tools", func(t *testing.T) {
		raw, err := p.buildBody(CompletionRequest{
			System:          []string{"sys"},
			DynamicBoundary: 1,
			Tools:           []ToolSchema{{Name: "Read", Description: "read", InputSchema: map[string]any{"type": "object"}}},
		}, false)
		if err != nil {
			t.Fatalf("buildBody: %v", err)
		}
		var b decodedAnthropicBody
		if err := json.Unmarshal(raw, &b); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		assertEphemeral(t, b.System[0]["cache_control"], "system[0]")
		assertEphemeral(t, b.Tools[0]["cache_control"], "tools[0]")
		if got := countCacheControls(t, b); got != 2 {
			t.Fatalf("total cache_control blocks = %d, want 2", got)
		}
	})

	t.Run("thinking disabled drops trailing thinking-only message before placing breakpoint", func(t *testing.T) {
		raw, err := p.buildBody(CompletionRequest{
			Messages: []Message{
				UserText("question"),
				{Role: RoleAssistant, Content: []ContentBlock{{Type: BlockThinking, Thinking: "dropped", Signature: "s"}}},
			},
		}, false)
		if err != nil {
			t.Fatalf("buildBody: %v", err)
		}
		var b decodedAnthropicBody
		if err := json.Unmarshal(raw, &b); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if len(b.Messages) != 1 {
			t.Fatalf("messages=%d, want 1 after dropping empty assistant turn", len(b.Messages))
		}
		assertEphemeral(t, b.Messages[0].Content[0]["cache_control"], "messages[0].content[0]")
	})

	t.Run("empty thinking block retains thinking key and cache_control when marshaled", func(t *testing.T) {
		pEnabled := &anthropicProvider{cfg: Config{Model: "claude-sonnet-4", ThinkingType: "enabled"}}
		raw, err := pEnabled.buildBody(CompletionRequest{
			Messages: []Message{
				UserText("hi"),
				{Role: RoleAssistant, Content: []ContentBlock{{Type: BlockThinking, Thinking: "", Signature: "sig-empty"}}},
			},
		}, false)
		if err != nil {
			t.Fatalf("buildBody: %v", err)
		}
		var b decodedAnthropicBody
		if err := json.Unmarshal(raw, &b); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		blk := b.Messages[1].Content[0]
		th, hasThinking := blk["thinking"]
		if !hasThinking || th != "" {
			t.Fatalf("expected empty thinking key preserved, got %+v", blk)
		}
		assertEphemeral(t, blk["cache_control"], "empty thinking block")
	})
}

func TestApplyAnthropicCacheBreakpointsHardLimit4(t *testing.T) {
	makeSystem := func(cached int) []anthropicSystemBlock {
		out := make([]anthropicSystemBlock, 0, cached+1)
		for i := 0; i < cached; i++ {
			out = append(out, anthropicSystemBlock{
				Type:         "text",
				Text:         "cached-sys",
				CacheControl: map[string]any{"type": "ephemeral"},
			})
		}
		out = append(out, anthropicSystemBlock{Type: "text", Text: "uncached-sys"})
		return out
	}

	cases := []struct {
		name            string
		systemCached    int
		numTools        int
		numMsgs         int
		wantToolCached  bool
		wantMsgCached   bool
		wantTotalCached int
	}{
		{"0 system -> tool + msg cached (2)", 0, 2, 2, true, true, 2},
		{"1 system -> tool + msg cached (3)", 1, 2, 2, true, true, 3},
		{"2 system -> tool + msg cached (4)", 2, 2, 2, true, true, 4},
		{"3 system + tools -> tool takes 4th slot, msg skipped (4)", 3, 2, 2, true, false, 4},
		{"3 system + no tools -> msg takes 4th slot (4)", 3, 0, 2, false, true, 4},
		{"4 system -> neither tool nor msg cached (4)", 4, 2, 2, false, false, 4},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sys := makeSystem(tc.systemCached)
			tools := make([]anthropicTool, tc.numTools)
			for i := range tools {
				tools[i] = anthropicTool{Name: "t", InputSchema: map[string]any{"type": "object"}}
			}
			msgs := make([]anthropicMessage, tc.numMsgs)
			for i := range msgs {
				msgs[i] = anthropicMessage{
					Role:    RoleUser,
					Content: []anthropicContentBlock{{Type: BlockText, Text: "hi"}},
				}
			}

			applyAnthropicCacheBreakpoints(sys, tools, msgs)

			total := 0
			for _, sb := range sys {
				if sb.CacheControl != nil {
					total++
				}
			}
			toolCached := false
			for i, tl := range tools {
				if tl.CacheControl != nil {
					total++
					if i == len(tools)-1 {
						toolCached = true
					} else {
						t.Fatalf("non-last tool %d received cache_control", i)
					}
				}
			}
			msgCached := false
			for i, m := range msgs {
				for j, b := range m.Content {
					if b.CacheControl != nil {
						total++
						if i == len(msgs)-1 && j == len(m.Content)-1 {
							msgCached = true
						} else {
							t.Fatalf("non-last block (%d,%d) received cache_control", i, j)
						}
					}
				}
			}

			if toolCached != tc.wantToolCached {
				t.Fatalf("toolCached = %v, want %v", toolCached, tc.wantToolCached)
			}
			if msgCached != tc.wantMsgCached {
				t.Fatalf("msgCached = %v, want %v", msgCached, tc.wantMsgCached)
			}
			if total != tc.wantTotalCached || total > maxAnthropicCacheBreakpoints {
				t.Fatalf("total cache_control blocks = %d, want %d (<= %d)", total, tc.wantTotalCached, maxAnthropicCacheBreakpoints)
			}
		})
	}
}
