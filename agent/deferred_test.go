package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"iter"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	"github.com/Autumn-27/norma/skill"
	actool "github.com/Autumn-27/norma/tool"
)

func TestDeferredSystem_NoGlobal(t *testing.T) {
	// No global MCP names → single-segment system, whole static prompt cached when non-empty.
	sys, boundary := deferredSystem("SYS", DeferredInfo{})
	if len(sys) != 1 || sys[0] != "SYS" || boundary != 1 {
		t.Fatalf("expected [SYS],1 — got %v,%d", sys, boundary)
	}
	emptySys, emptyBound := deferredSystem("", DeferredInfo{})
	if len(emptySys) != 1 || emptySys[0] != "" || emptyBound != 0 {
		t.Fatalf("expected [\"\"],0 — got %v,%d", emptySys, emptyBound)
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
	pad := strings.Repeat(" padding", 55) // ~440 bytes per skill
	skills := make([]SkillInfo, 0, 70)
	for i := 0; i < 65; i++ {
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

func TestRecommendedSkillsBlock_CapsAndUTF8(t *testing.T) {
	if got := RecommendedSkillsBlock(nil, 5); got != "" {
		t.Fatalf("empty slice = %q, want empty", got)
	}
	if got := RecommendedSkillsBlock([]SkillInfo{{Name: "a"}}, 0); got != "" {
		t.Fatalf("maxCount 0 = %q, want empty", got)
	}
	longDesc := strings.Repeat("ü", 120) // >200 UTF-8 bytes
	skills := []SkillInfo{
		{Name: "s1", Description: longDesc},
		{Name: "s2", WhenToUse: "Use for SSFR checks"},
		{Name: "s3"},
		{Name: "s4", Description: "d4"},
		{Name: "s5", Description: "d5"},
		{Name: "s6", Description: "d6"},
	}
	got := RecommendedSkillsBlock(skills, 5)
	if strings.Contains(got, "s6") {
		t.Fatalf("expected s6 omitted when capped at 5:\n%s", got)
	}
	for _, want := range []string{"s1", "s2", "s3", "s4", "s5", "…"} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q in:\n%s", want, got)
		}
	}
}

func TestAssembleSystem_RecommendedSkillsInDynamicTailOnly(t *testing.T) {
	skills := []SkillInfo{
		{Name: "aaa-graphql", Description: "GraphQL introspection and batching"},
		{Name: "api-recon", Description: "API discovery and enumeration"},
		{Name: "zzz-php-lfi", Description: "Exploit PHP LFI upload_progress to RCE"},
	}
	names := []string{"aaa-graphql", "api-recon", "zzz-php-lfi"}

	rec1 := RecommendedSkillsBlock(RankSkillsForQuery(skills, "PHP LFI upload_progress", SkillListingMaxBytes), 5)
	rec2 := RecommendedSkillsBlock(RankSkillsForQuery(skills, "GraphQL introspection", SkillListingMaxBytes), 5)
	if rec1 == rec2 {
		t.Fatalf("expected distinct RecommendedSkills for different queries")
	}

	def1 := DeferredInfo{
		SkillIndex:        SkillIndexBlock(names),
		RecommendedSkills: rec1,
		GlobalNames:       []string{"mcp__browser__navigate"},
	}
	def2 := DeferredInfo{
		SkillIndex:        SkillIndexBlock(names),
		RecommendedSkills: rec2,
		GlobalNames:       []string{"mcp__browser__navigate"},
	}

	ws1, wb1 := assembleWorkerStableSystem("WORKER-STATIC", "INTENT-1", def1, true)
	ws2, wb2 := assembleWorkerStableSystem("WORKER-STATIC", "INTENT-2", def2, true)
	if wb1 != 1 || wb2 != 1 || len(ws1) != 2 || len(ws2) != 2 {
		t.Fatalf("worker split shape = (%d,%d)/(%d,%d), want boundary=1 len=2", wb1, len(ws1), wb2, len(ws2))
	}
	if ws1[0] != ws2[0] {
		t.Fatalf("worker System[0] changed across sibling queries")
	}
	if !strings.Contains(ws1[1], rec1) || !strings.Contains(ws2[1], rec2) {
		t.Fatalf("worker System[1] missing RecommendedSkills")
	}

	ps1, pb1 := assemblePlannerSystem("PLANNER-STATIC", "", def1)
	ps2, pb2 := assemblePlannerSystem("PLANNER-STATIC", "", def2)
	if pb1 != pb2 || pb1 != 2 || len(ps1) != 3 || len(ps2) != 3 {
		t.Fatalf("planner split shape = (%d,%d)/(%d,%d), want boundary=2 len=3", pb1, len(ps1), pb2, len(ps2))
	}
	if ps1[0] != ps2[0] || ps1[1] != ps2[1] {
		t.Fatalf("planner cached prefix before DynamicBoundary changed across queries")
	}
	if ps1[2] == ps2[2] || !strings.Contains(ps1[2], rec1) || !strings.Contains(ps2[2], rec2) {
		t.Fatalf("planner dynamic tail should carry query-specific RecommendedSkills")
	}
}

func TestMatchSkillsForQuery_ZeroMatchAndAPIReconFiltering(t *testing.T) {
	skills := []SkillInfo{
		{Name: "api-recon", Dir: "api-recon", Description: "Discover frontend API endpoints and routes via wordlist and JS harvest"},
		{Name: "graphql-security", Dir: "graphql-security", Description: "GraphQL introspection, batching, and resolver authorization"},
		{Name: "php-lfi", Dir: "php-lfi", Description: "Exploit PHP LFI session upload_progress to RCE"},
		{Name: "sqli-exploit", Dir: "sqli-exploit", Description: "UNION and blind SQL injection exploitation"},
	}

	// Zero matches and empty/whitespace queries must return empty (never pad api-recon).
	for _, q := range []string{"", "   ", "completely unrelated xyzzy token"} {
		if got := MatchSkillsForQuery(skills, q, 3); len(got) != 0 {
			t.Fatalf("MatchSkillsForQuery(%q) = %+v, want empty", q, got)
		}
	}

	// Exploit queries referencing /api/... must NOT recommend api-recon.
	exploitCases := []struct {
		query    string
		wantHead string
	}{
		{"Exploit SQLi on /api/v1/users", "sqli-exploit"},
		{"Test SQL injection in /api/search", "sqli-exploit"},
		{"GraphQL introspection on /api/graphql", "graphql-security"},
		{"Exploit PHP LFI upload_progress to RCE on /api/upload", "php-lfi"},
		{"Test XXE on /api/xml", ""},
		{"Test SSRF via /api/fetch", ""},
		{"Test JWT alg:none on /api/auth", ""},
		{"Test IDOR on /api/orders", ""},
		{"Test SSTI on /api/template", ""},
		{"Test command injection in /api/ping", ""},
		{"Test Java deserialization on /api/session", ""},
		{"Test NoSQL injection on /api/login", ""},
		{"Test CSRF on /api/profile", ""},
		{"Test stored XSS on /api/comments", ""},
		{"Test prototype pollution on /api/merge", ""},
		{"Test race condition on /api/coupon", ""},
		{"Test zip slip on /api/archive", ""},
		{"Discover auth bypass on /api/admin", ""},
		{"Enumerate /api/users for privilege escalation", ""},
		{"Discover mass assignment in /api/profile", ""},
		{"Enumerate OAuth redirect on /api/callback", ""},
	}
	for _, tc := range exploitCases {
		got := MatchSkillsForQuery(skills, tc.query, 3)
		for _, s := range got {
			if s.Name == "api-recon" {
				t.Fatalf("MatchSkillsForQuery(%q) unexpectedly included api-recon: %+v", tc.query, got)
			}
		}
		if tc.wantHead != "" && (len(got) == 0 || got[0].Name != tc.wantHead) {
			t.Fatalf("MatchSkillsForQuery(%q) = %+v, want head %q", tc.query, got, tc.wantHead)
		}
	}

	// Explicit api-recon / frontend harvest / endpoint inventory / broad discovery queries DO return api-recon.
	for _, q := range []string{
		"Run api-recon on /api and check for SQLi",
		"Run frontend harvest on target JS bundles even with graphql",
		"Build API endpoint inventory for target",
		"Discover frontend API endpoints and routes",
		"Broad API surface enumeration",
	} {
		got := MatchSkillsForQuery(skills, q, 3)
		if len(got) == 0 || got[0].Name != "api-recon" {
			t.Fatalf("MatchSkillsForQuery(%q) = %+v, want api-recon first", q, got)
		}
	}

	// Normalized dir/name match also caught when Name differs from "api-recon".
	dirOnly := []SkillInfo{
		{Name: "API Recon", Dir: "/skills/api_recon", Description: "Discover frontend API endpoints"},
	}
	if got := MatchSkillsForQuery(dirOnly, "Test SQLi on /api/users", 3); len(got) != 0 {
		t.Fatalf("expected dir-normalized api_recon excluded on exploit query, got %+v", got)
	}
	if got := MatchSkillsForQuery(dirOnly, "Discover API endpoints", 3); len(got) != 1 {
		t.Fatalf("expected dir-normalized api_recon allowed on discovery query, got %+v", got)
	}

	// maxCount capping and deterministic order.
	many := []SkillInfo{
		{Name: "s-c", Description: "jwt validation"},
		{Name: "s-a", Description: "jwt validation"},
		{Name: "s-b", Description: "jwt validation"},
	}
	capped := MatchSkillsForQuery(many, "jwt validation", 2)
	if len(capped) != 2 || capped[0].Name != "s-a" || capped[1].Name != "s-b" {
		t.Fatalf("capped = %+v, want [s-a, s-b]", capped)
	}
}

func TestDeferSecondaryToolsEnv(t *testing.T) {
	t.Setenv(DeferSecondaryToolsEnv, "")
	if !DeferSecondaryToolsEnabled() {
		t.Fatal("expected DeferSecondaryToolsEnabled() default true")
	}
	for _, off := range []string{"0", "false", "FALSE", "off", "no"} {
		t.Setenv(DeferSecondaryToolsEnv, off)
		if DeferSecondaryToolsEnabled() {
			t.Fatalf("expected DeferSecondaryToolsEnabled()=false for %q", off)
		}
	}
	for _, on := range []string{"1", "true", "on"} {
		t.Setenv(DeferSecondaryToolsEnv, on)
		if !DeferSecondaryToolsEnabled() {
			t.Fatalf("expected DeferSecondaryToolsEnabled()=true for %q", on)
		}
	}
	names := SecondaryWorkerToolNames()
	if len(names) != 17 {
		t.Fatalf("SecondaryWorkerToolNames len = %d, want 17: %v", len(names), names)
	}
	for _, want := range []string{"red_race", "wait_for_lease", "lease_status"} {
		if !slices.Contains(names, want) {
			t.Fatalf("SecondaryWorkerToolNames missing %q", want)
		}
	}
	for _, forbidden := range []string{"MultiEdit", "save_task_credential", "list_task_credentials"} {
		if slices.Contains(names, forbidden) {
			t.Fatalf("SecondaryWorkerToolNames must not include %q", forbidden)
		}
	}

	pNames := SecondaryPlannerToolNames()
	if len(pNames) != 13 {
		t.Fatalf("SecondaryPlannerToolNames len = %d, want 13: %v", len(pNames), pNames)
	}
	for _, want := range []string{
		"list_companies", "add_company_scope", "expand_digest",
		"get_worker_trace", "search_all_worker_traces", "knowledge_lookup",
		"wait_for_lease", "Write", "Edit", "MultiEdit", "Glob", "Grep", "LS",
	} {
		if !slices.Contains(pNames, want) {
			t.Fatalf("SecondaryPlannerToolNames missing %q", want)
		}
	}
}

func TestCorePentestSkillsMatchSkillsDirectory(t *testing.T) {
	if len(corePentestSkills) == 0 {
		t.Fatal("corePentestSkills is empty")
	}
	for name := range corePentestSkills {
		dir := filepath.Join("..", "skills", name)
		fi, err := os.Stat(dir)
		if err != nil || !fi.IsDir() {
			t.Fatalf("corePentestSkills entry %q missing real directory %s: err=%v", name, dir, err)
		}
	}
}

func TestQueryWithUntrustedNotePreservesFullStaticBoundary(t *testing.T) {
	run := func(sys []string, boundary int) llm.CompletionRequest {
		t.Helper()
		var got llm.CompletionRequest
		deps := harness.QueryDeps{
			CallModel: func(_ context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
				got = req
				return func(yield func(llm.StreamEvent, error) bool) {
					if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "ok"}, nil) {
						return
					}
					yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil)
				}
			},
		}
		for range harness.Query(context.Background(), harness.QueryInput{
			System:                  sys,
			DynamicBoundary:         boundary,
			Messages:                []llm.Message{llm.UserText("go")},
			PermissionMode:          permission.ModeBypass,
			UntrustedOutputBoundary: true,
		}, deps) {
		}
		return got
	}

	// Full static prefix (boundary == len(sys)) increments to cover the appended static untrusted note.
	reqFull := run([]string{"STATIC"}, 1)
	if len(reqFull.System) != 2 || reqFull.DynamicBoundary != 2 {
		t.Fatalf("full static prefix: len(System)=%d DynamicBoundary=%d, want 2, 2", len(reqFull.System), reqFull.DynamicBoundary)
	}

	// Split static+dynamic (boundary < len(sys)) keeps boundary=1 so dynamic tail stays uncached.
	reqSplit := run([]string{"STATIC", "DYNAMIC"}, 1)
	if len(reqSplit.System) != 3 || reqSplit.DynamicBoundary != 1 {
		t.Fatalf("split prefix: len(System)=%d DynamicBoundary=%d, want 3, 1", len(reqSplit.System), reqSplit.DynamicBoundary)
	}

	// Uncached (boundary == 0) remains 0.
	reqOff := run([]string{"STATIC"}, 0)
	if len(reqOff.System) != 2 || reqOff.DynamicBoundary != 0 {
		t.Fatalf("uncached: len(System)=%d DynamicBoundary=%d, want 2, 0", len(reqOff.System), reqOff.DynamicBoundary)
	}
}

func TestPruneDeferredInfoToTools(t *testing.T) {
	mk := func(name string) actool.CoreTool {
		return actool.Build(actool.Spec{
			Name:        name,
			Description: "test tool",
			Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
				return actool.Text("ok"), nil
			},
		})
	}
	tools := []actool.CoreTool{mk("LS"), mk("WebFetch")}
	def := DeferredInfo{
		Deferred:    []string{"LS", "TodoWrite", "WebFetch", "red_race"},
		GlobalNames: []string{"LS", "TodoWrite", "red_race"},
	}
	got := pruneDeferredInfoToTools(def, tools)
	if !slices.Equal(got.Deferred, []string{"LS", "TodoWrite", "WebFetch"}) {
		t.Fatalf("Deferred = %v, want [LS TodoWrite WebFetch] (red_race pruned)", got.Deferred)
	}
	if !slices.Equal(got.GlobalNames, []string{"LS", "TodoWrite"}) {
		t.Fatalf("GlobalNames = %v, want [LS TodoWrite] (red_race pruned)", got.GlobalNames)
	}
}
