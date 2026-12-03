package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/skill"
	actool "github.com/Autumn-27/norma/tool"
)

func TestDeferredSystem_NoGlobal(t *testing.T) {
	// No global MCP names → plain single-segment system, no cache boundary.
	sys, boundary := deferredSystem("SYS", DeferredInfo{})
	if len(sys) != 1 || sys[0] != "SYS" || boundary != 0 {
		t.Fatalf("expected [SYS],0 — got %v,%d", sys, boundary)
	}
}

func TestDeferredSystem_WithGlobal(t *testing.T) {
	def := DeferredInfo{
		Deferred:    []string{"mcp__browser__navigate", "mcp__browser__click"},
		GlobalNames: []string{"mcp__browser__navigate", "mcp__browser__click"},
	}
	sys, boundary := deferredSystem("SYS", def)
	if len(sys) != 2 || sys[0] != "SYS" {
		t.Fatalf("expected [SYS, block], got %v", sys)
	}
	if !strings.Contains(sys[1], "<available-deferred-tools>") ||
		!strings.Contains(sys[1], "mcp__browser__navigate") {
		t.Fatalf("block missing names:\n%s", sys[1])
	}
	if boundary != len(sys) {
		t.Fatalf("boundary=%d want %d (whole prompt cached)", boundary, len(sys))
	}
}

func TestDeferredSystem_GatedNotInBlock(t *testing.T) {
	// A skill-gated server's tools are deferred but NOT in the global block.
	def := DeferredInfo{
		Deferred:    []string{"mcp__browser__navigate", "mcp__secret__do"},
		GlobalNames: []string{"mcp__browser__navigate"}, // secret gated → excluded
	}
	sys, _ := deferredSystem("SYS", def)
	if strings.Contains(sys[1], "mcp__secret__do") {
		t.Fatalf("gated tool must not appear in global block:\n%s", sys[1])
	}
	if !strings.Contains(sys[1], "mcp__browser__navigate") {
		t.Fatal("global tool should appear in block")
	}
}

func TestSeedUnlockFromHistory(t *testing.T) {
	skillCall := func(name string) llm.ContentBlock {
		return llm.ContentBlock{Type: llm.BlockToolUse, Name: "Skill", Input: json.RawMessage(`{"name":"` + name + `"}`)}
	}
	msgs := []llm.Message{
		{Role: llm.RoleAssistant, Content: []llm.ContentBlock{skillCall("browsing")}},
		{Role: llm.RoleAssistant, Content: []llm.ContentBlock{
			{Type: llm.BlockToolUse, Name: "Bash", Input: json.RawMessage(`{}`)}, // ignored
			skillCall("recon"),
		}},
	}
	var got []string
	seedUnlockFromHistory(msgs, func(name string) { got = append(got, name) })
	if strings.Join(got, ",") != "browsing,recon" {
		t.Fatalf("unlocked=%v want [browsing recon]", got)
	}
	seedUnlockFromHistory(msgs, nil) // nil → no-op, no panic
}

// TestUnlockGatingFlow mirrors what OnInvoke / seedUnlockFromHistory do: a gated
// tool starts locked and becomes callable only after its skill unlocks it.
func TestUnlockGatingFlow(t *testing.T) {
	serverTools := map[string][]string{"secret": {"mcp__secret__do"}}
	unlock := actool.NewUnlockSet("mcp__browser__navigate") // global only
	unlockSkill := func(name string) {
		if name == "unlock-secret" {
			unlock.Add(serverTools["secret"]...)
		}
	}
	if unlock.Has("mcp__secret__do") {
		t.Fatal("gated tool should start locked")
	}
	unlockSkill("unlock-secret")
	if !unlock.Has("mcp__secret__do") {
		t.Fatal("gated tool should be unlocked after skill load")
	}
}

func TestToolQueryFrom(t *testing.T) {
	if got := ToolQueryFrom(nil); got != "" {
		t.Fatalf("nil ctx = %q, want empty", got)
	}
	if got := ToolQueryFrom(context.Background()); got != "" {
		t.Fatalf("plain ctx = %q, want empty", got)
	}
	ctx := WithToolQuery(context.Background(), "SQL injection on /login")
	if got := ToolQueryFrom(ctx); got != "SQL injection on /login" {
		t.Fatalf("WithToolQuery round-trip = %q", got)
	}
}

func TestRankSkillsForQuery_RelevantAndCoreAtFront(t *testing.T) {
	pad := strings.Repeat(" padding", 55) // ~440 bytes per skill -> 24 skills > 8000 bytes
	skills := make([]SkillInfo, 0, 24)
	for i := 0; i < 20; i++ {
		skills = append(skills, SkillInfo{
			Name:        fmt.Sprintf("aaa-filler-%02d", i),
			Description: "Unrelated generic helper workflow" + pad,
		})
	}
	skills = append(skills,
		SkillInfo{Name: "api-recon", Description: "Discover frontend API endpoints and routes" + pad},
		SkillInfo{Name: "third-party-code-review", Description: "Mandatory review before using third-party code" + pad},
		SkillInfo{Name: "zzz-php2shell", Description: "Upgrade PHP LFI via session.upload_progress to RCE" + pad},
		SkillInfo{Name: "zzz-windows-postex", Description: "Windows post-exploitation and staged .NET payloads" + pad},
	)

	// Without ranking (alphabetical), Norma's 8,000-byte listing drops zzz-php2shell's description.
	unrankedReg := skill.NewRegistry()
	for _, s := range skills {
		unrankedReg.Add(skill.Skill{Name: s.Name, Description: s.Description})
	}
	if strings.Contains(unrankedReg.Tool().Prompt(), "Upgrade PHP LFI via session.upload_progress to RCE") {
		t.Fatal("baseline fixture expected zzz-php2shell description to be dropped after 8,000 bytes")
	}

	ranked := RankSkillsForQuery(skills, "Exploit PHP LFI session upload_progress to RCE", SkillListingMaxBytes)
	if len(ranked) != len(skills) {
		t.Fatalf("ranked len = %d, want %d (must not drop skills)", len(ranked), len(skills))
	}
	if ranked[0].Name != "zzz-php2shell" {
		t.Fatalf("top ranked = %q, want zzz-php2shell", ranked[0].Name)
	}

	// Verify inside Norma's real 8,000-byte Skill tool prompt that the relevant
	// trailing skill and core pentest skills keep their full descriptions while
	// all skills remain listed.
	reg := skill.NewRegistry()
	for _, s := range ranked {
		reg.Add(skill.Skill{Name: s.Name, Description: s.Description})
	}
	prompt := reg.Tool().Prompt()
	for _, want := range []string{
		"- zzz-php2shell: Upgrade PHP LFI via session.upload_progress to RCE",
		"- api-recon: Discover frontend API endpoints and routes",
		"- third-party-code-review: Mandatory review before using third-party code",
		"\n- aaa-filler-19",
	} {
		if !strings.Contains(prompt, want) {
			t.Fatalf("Skill tool prompt missing %q", want)
		}
	}
}

func TestRankSkillsForQuery_TightBudgetRetainsCoreAndTopMatch(t *testing.T) {
	pad := strings.Repeat(" x", 95) // ~190 bytes per skill
	skills := []SkillInfo{
		{Name: "api-recon", Description: "Core endpoint discovery" + pad},
		{Name: "graphql-fuzz-1", Description: "GraphQL introspection and batching" + pad},
		{Name: "graphql-fuzz-2", Description: "GraphQL mutations and subscriptions" + pad},
		{Name: "graphql-fuzz-3", Description: "GraphQL resolvers and directives" + pad},
		{Name: "graphql-fuzz-4", Description: "GraphQL authorization bypass" + pad},
	}
	// 5 skills * ~230 bytes ≈ 1150 bytes; cap at 700 bytes so not all matched skills fit.
	ranked := RankSkillsForQuery(skills, "GraphQL introspection batching", 700)
	if len(ranked) != len(skills) {
		t.Fatalf("len=%d want %d", len(ranked), len(skills))
	}
	if ranked[0].Name != "graphql-fuzz-1" {
		t.Fatalf("top = %q, want graphql-fuzz-1", ranked[0].Name)
	}
	cum := 0
	inFront := map[string]bool{}
	for _, s := range ranked {
		b := skillListingBytes(s)
		if cum+b > 700 {
			break
		}
		cum += b
		inFront[s.Name] = true
	}
	if !inFront["graphql-fuzz-1"] || !inFront["api-recon"] {
		t.Fatalf("front budget (700B) = %v, want both graphql-fuzz-1 and core api-recon", inFront)
	}
}

func TestRankSkillsForQuery_EmptyQueryAndEmptyInput(t *testing.T) {
	if got := RankSkillsForQuery(nil, "anything", 8000); len(got) != 0 {
		t.Fatalf("nil input = %v, want empty", got)
	}
	skills := []SkillInfo{
		{Name: "zzz-other", Description: "other"},
		{Name: "aaa-other", Description: "other"},
		{Name: "third-party-code-review", Description: "mandatory"},
		{Name: "api-recon", Description: "recon"},
	}
	ranked := RankSkillsForQuery(skills, "   ", 0)
	wantOrder := []string{"api-recon", "third-party-code-review", "aaa-other", "zzz-other"}
	for i, want := range wantOrder {
		if ranked[i].Name != want {
			t.Fatalf("ranked[%d] = %q, want %q (full=%v)", i, ranked[i].Name, want, ranked)
		}
	}
}

func TestSkillIndexBlockRanked_PreservesOrderAndCaps(t *testing.T) {
	if got := SkillIndexBlockRanked(nil); got != "" {
		t.Fatalf("empty = %q, want empty", got)
	}
	names := []string{"zzz-php2shell", "api-recon"}
	for i := 0; i < 120; i++ {
		names = append(names, fmt.Sprintf("aaa-filler-skill-%03d", i))
	}
	block := SkillIndexBlockRanked(names)
	if !strings.Contains(block, "zzz-php2shell") || !strings.Contains(block, "api-recon") {
		t.Fatalf("ranked front skills missing from SkillIndexBlockRanked:\n%s", block)
	}
	if strings.Index(block, "zzz-php2shell") > strings.Index(block, "api-recon") {
		t.Fatalf("ranked order was overwritten by alphabetical sort:\n%s", block)
	}
	if !strings.Contains(block, "more, all listed in the Skill tool") {
		t.Fatalf("cap notice missing:\n%s", block)
	}
}

func TestResolveSkill_FallbacksAndExactPrecedence(t *testing.T) {
	candidates := []SkillInfo{
		{Name: "api-recon", Dir: "api-recon"},
		{Name: "API Security", Dir: "api-security"},
		{Name: "php2shell", Dir: "php2shell"},
		{Name: "third-party-code-review", Dir: "third-party-code-review"},
		{Name: "custom_tool", Dir: "custom_tool"},
		{Name: "custom-tool", Dir: "custom-tool"},
	}

	cases := []struct {
		query    string
		wantName string
		wantOK   bool
	}{
		{query: "api-recon", wantName: "api-recon", wantOK: true},
		{query: "API-Recon", wantName: "api-recon", wantOK: true},
		{query: "api_recon", wantName: "api-recon", wantOK: true},
		{query: "API_RECON", wantName: "api-recon", wantOK: true},
		{query: "  api - recon  ", wantName: "api-recon", wantOK: true},
		{query: "api-security", wantName: "API Security", wantOK: true},
		{query: "api_security", wantName: "API Security", wantOK: true},
		{query: "php_2_shell", wantName: "php2shell", wantOK: true},
		{query: "Third_Party_Code_Review", wantName: "third-party-code-review", wantOK: true},
		// Exact match must beat normalized fallback when both custom_tool and custom-tool exist.
		{query: "custom_tool", wantName: "custom_tool", wantOK: true},
		{query: "custom-tool", wantName: "custom-tool", wantOK: true},
		{query: "", wantOK: false},
		{query: "---", wantOK: false},
		{query: "nonexistent-skill", wantOK: false},
	}

	for _, tc := range cases {
		got, ok := ResolveSkill(tc.query, candidates)
		if ok != tc.wantOK {
			t.Errorf("ResolveSkill(%q) ok=%v, want %v (got=%+v)", tc.query, ok, tc.wantOK, got)
			continue
		}
		if ok && got.Name != tc.wantName {
			t.Errorf("ResolveSkill(%q) name=%q, want %q", tc.query, got.Name, tc.wantName)
		}
	}
}
