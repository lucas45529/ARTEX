package server

import (
	"context"
	"iter"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	"github.com/Autumn-27/norma/skill"
	actool "github.com/Autumn-27/norma/tool"
)

// hasSkillTool reports whether the packed tool set contains the Skill meta-tool.
func hasSkillTool(tools []actool.CoreTool) bool {
	for _, t := range tools {
		if t.Name() == "Skill" {
			return true
		}
	}
	return false
}

// TestAssembleVisibleSkill verifies a filesystem skill made visible to an agent is
// packed into that agent's tool set (as the single Skill meta-tool) via the wired
// ToolAugment hook. Skills live on disk under skillDir; visibility is a per-agent
// (agent × skill_name) row keyed by the skill's directory name.
func TestAssembleVisibleSkill(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer pg.Close()

	// Filesystem skill fixture: <skillDir>/t-assemble/SKILL.md. The directory name
	// (t-assemble) is the visibility key matched against AgentSkillNames.
	skillDir := t.TempDir()
	const skillName = "t-assemble"
	if err := os.MkdirAll(filepath.Join(skillDir, skillName), 0o755); err != nil {
		t.Fatal(err)
	}
	md := "---\nname: t-assemble\ndescription: do the thing\n---\ndo the thing"
	if err := os.WriteFile(filepath.Join(skillDir, skillName, "SKILL.md"), []byte(md), 0o644); err != nil {
		t.Fatal(err)
	}

	wireAgentAugment(pg, skillDir, nil, ExecPrivilege{}, nil)
	t.Cleanup(func() { agent.SetToolAugment(nil) })

	ag, _ := pg.GetAgentByKey("planner")
	if ag == nil {
		t.Fatal("planner agent missing")
	}

	// Isolate this test from whatever skill visibility the planner already has in the
	// shared DB: clear it now, restore it on cleanup.
	orig, _ := pg.AgentSkillNames(ag.ID)
	if err := pg.SetAgentSkillVisibility(ag.ID, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.SetAgentSkillVisibility(ag.ID, orig) })

	// before: skill not visible → no Skill meta-tool
	extra, _, cleanup := agent.ToolAugment()(context.Background(), "planner")
	cleanup()
	if hasSkillTool(extra) {
		t.Fatalf("expected no Skill meta-tool before the skill is made visible")
	}

	// make the skill visible to planner
	if err := pg.ToggleSkillVisibility(ag.ID, skillName, true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.ToggleSkillVisibility(ag.ID, skillName, false) })

	// after: the Skill meta-tool is packed in
	extra, _, cleanup = agent.ToolAugment()(context.Background(), "planner")
	defer cleanup()
	if !hasSkillTool(extra) {
		t.Fatalf("expected the Skill meta-tool after making the skill visible")
	}

	// AugmentTools appends extra to base without filtering base
	combined, _, c2 := agent.AugmentTools(context.Background(), "planner", nil)
	defer c2()
	if !hasSkillTool(combined) {
		t.Fatalf("AugmentTools should surface the Skill meta-tool")
	}
}

func TestAssembleSkillRegistryDeterministicAcrossQueries(t *testing.T) {
	allReg := skill.NewRegistry()
	allReg.Add(skill.Skill{Name: "zzz-php-lfi", Description: "PHP LFI upload_progress to RCE", Dir: "/skills/zzz-php-lfi"})
	allReg.Add(skill.Skill{Name: "aaa-graphql", Description: "GraphQL introspection and batching", Dir: "/skills/aaa-graphql"})
	allReg.Add(skill.Skill{Name: "api-recon", Description: "API discovery and enumeration", Dir: "/skills/api-recon"})

	nameSet := map[string]bool{
		"zzz-php-lfi": true,
		"aaa-graphql": true,
		"api-recon":   true,
	}

	reg1, idx1, rec1 := assembleSkillRegistryAndHints(allReg, nameSet, "PHP LFI upload_progress")
	reg2, idx2, rec2 := assembleSkillRegistryAndHints(allReg, nameSet, "GraphQL introspection")
	regEmpty, idxEmpty, recEmpty := assembleSkillRegistryAndHints(allReg, nameSet, "")

	if reg1 == nil || reg2 == nil || regEmpty == nil {
		t.Fatal("expected non-nil registries")
	}
	p1 := reg1.Tool().Prompt()
	p2 := reg2.Tool().Prompt()
	p3 := regEmpty.Tool().Prompt()
	if p1 != p2 || p1 != p3 {
		t.Fatalf("Skill tool description differed across sibling queries:\np1=%s\np2=%s", p1, p2)
	}
	if idx1 != idx2 || idx1 != idxEmpty {
		t.Fatalf("SkillIndex differed across sibling queries:\nidx1=%s\nidx2=%s", idx1, idx2)
	}
	if recEmpty != "" {
		t.Fatalf("empty query should produce empty RecommendedSkills, got %q", recEmpty)
	}
	if rec1 == rec2 || rec1 == "" || rec2 == "" {
		t.Fatalf("expected distinct non-empty RecommendedSkills for different queries: rec1=%q rec2=%q", rec1, rec2)
	}
}

func TestAssembleSkillRegistry_MatchSkillsExcludesAPIReconAndEmptyOnNoMatch(t *testing.T) {
	allReg := skill.NewRegistry()
	allReg.Add(skill.Skill{Name: "zzz-php-lfi", Description: "PHP LFI upload_progress to RCE " + strings.Repeat("detail ", 30), Dir: "/skills/zzz-php-lfi"})
	allReg.Add(skill.Skill{Name: "aaa-sqli", Description: "SQL injection exploitation", Dir: "/skills/aaa-sqli"})
	allReg.Add(skill.Skill{Name: "api-recon", Description: "Discover frontend API endpoints and routes", Dir: "/skills/api-recon"})

	nameSet := map[string]bool{
		"zzz-php-lfi": true,
		"aaa-sqli":    true,
		"api-recon":   true,
	}

	// Zero match must yield empty RecommendedSkills (never force api-recon).
	_, idxNone, recNone := assembleSkillRegistryAndHints(allReg, nameSet, "completely unmatched xyzzy")
	if recNone != "" {
		t.Fatalf("expected empty RecommendedSkills on zero match, got %q", recNone)
	}

	// Exploit intent with /api/... must NOT recommend api-recon.
	regExploit, idxExploit, recExploit := assembleSkillRegistryAndHints(allReg, nameSet, "Exploit SQLi on /api/v1/users")
	if strings.Contains(recExploit, "api-recon") {
		t.Fatalf("exploit intent must not recommend api-recon: %q", recExploit)
	}
	if !strings.Contains(recExploit, "aaa-sqli") {
		t.Fatalf("expected aaa-sqli recommended, got %q", recExploit)
	}

	// Broad discovery intent DOES recommend api-recon.
	regRecon, idxRecon, recRecon := assembleSkillRegistryAndHints(allReg, nameSet, "Discover frontend API endpoints and routes")
	if !strings.Contains(recRecon, "api-recon") {
		t.Fatalf("discovery intent should recommend api-recon: %q", recRecon)
	}

	// Alphabetical order & Skill prompt & SkillIndex stay byte-identical across sibling intents.
	pExploit := regExploit.Tool().Prompt()
	pRecon := regRecon.Tool().Prompt()
	if pExploit != pRecon || idxExploit != idxRecon || idxExploit != idxNone {
		t.Fatalf("expected Skill tool prompt and SkillIndex identical across sibling queries")
	}
	if !(strings.Index(pExploit, "- aaa-sqli:") < strings.Index(pExploit, "- api-recon:") &&
		strings.Index(pExploit, "- api-recon:") < strings.Index(pExploit, "- zzz-php-lfi:")) {
		t.Fatalf("Skill tool listing not strictly alphabetical:\n%s", pExploit)
	}
	for _, line := range strings.Split(pExploit, "\n") {
		if strings.HasPrefix(line, "- zzz-php-lfi: ") {
			summary := strings.TrimPrefix(line, "- zzz-php-lfi: ")
			if len(summary) > 120 {
				t.Fatalf("expected Skill summary clipped to <=120 bytes, got %d: %q", len(summary), summary)
			}
		}
	}
}

func TestWireAgentAugment_DefersSecondaryWorkerTools(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer pg.Close()

	skillDir := t.TempDir()
	for _, s := range []struct{ name, desc string }{
		{"api-recon", "Discover frontend API endpoints and routes"},
		{"aaa-sqli", "SQL injection exploitation"},
	} {
		if err := os.MkdirAll(filepath.Join(skillDir, s.name), 0o755); err != nil {
			t.Fatal(err)
		}
		md := "---\nname: " + s.name + "\ndescription: " + s.desc + "\n---\nFull " + s.name + " instructions"
		if err := os.WriteFile(filepath.Join(skillDir, s.name, "SKILL.md"), []byte(md), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	ag, err := pg.GetAgentByKey("worker")
	if err != nil || ag == nil {
		t.Fatalf("worker agent missing: %v", err)
	}
	origSkills, _ := pg.AgentSkillNames(ag.ID)
	origShell := ag.InteractiveShell
	t.Cleanup(func() {
		_ = pg.SetAgentSkillVisibility(ag.ID, origSkills)
		_, _ = pg.Exec(`UPDATE agents SET interactive_shell=$2 WHERE id=$1`, ag.ID, origShell)
	})
	if err := pg.SetAgentSkillVisibility(ag.ID, []string{"api-recon", "aaa-sqli"}); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.Exec(`UPDATE agents SET interactive_shell=true WHERE id=$1`, ag.ID); err != nil {
		t.Fatal(err)
	}

	oldAugment, oldResolve := agent.ToolAugment(), agent.ToolResolve()
	t.Cleanup(func() {
		agent.SetToolAugment(oldAugment)
		agent.SetToolResolve(oldResolve)
	})
	wireAgentAugment(pg, skillDir, nil, ExecPrivilege{}, nil)
	wireTools(pg, nil)

	// 1. Default ON: worker gets secondary tools in Deferred, GlobalNames, and Unlock.
	t.Setenv(agent.DeferSecondaryToolsEnv, "")
	_, defWorker, clWorker := agent.ToolAugment()(context.Background(), "worker")
	clWorker()
	wantSecondary := agent.SecondaryWorkerToolNames()
	for _, name := range wantSecondary {
		if !slices.Contains(defWorker.Deferred, name) {
			t.Errorf("worker def.Deferred missing %q", name)
		}
		if !slices.Contains(defWorker.GlobalNames, name) {
			t.Errorf("worker def.GlobalNames missing %q", name)
		}
		if defWorker.Unlock == nil || !defWorker.Unlock.Has(name) {
			t.Errorf("worker def.Unlock missing %q", name)
		}
	}

	// Non-worker, non-planner roles must NOT receive worker/planner secondary tool deferral.
	_, defMain, clMain := agent.ToolAugment()(context.Background(), "mainagent")
	clMain()
	for _, name := range wantSecondary {
		if slices.Contains(defMain.Deferred, name) {
			t.Errorf("mainagent unexpectedly deferred %q", name)
		}
	}

	// Planner receives its own secondary deferral set (not worker-only tools).
	_, defPlanner, clPlanner := agent.ToolAugment()(context.Background(), "planner")
	clPlanner()
	for _, name := range agent.SecondaryPlannerToolNames() {
		if !slices.Contains(defPlanner.Deferred, name) {
			t.Errorf("planner def.Deferred missing %q", name)
		}
		if !slices.Contains(defPlanner.GlobalNames, name) {
			t.Errorf("planner def.GlobalNames missing %q", name)
		}
		if defPlanner.Unlock == nil || !defPlanner.Unlock.Has(name) {
			t.Errorf("planner def.Unlock missing %q", name)
		}
	}
	for _, workerOnly := range []string{"WebFetch", "TodoWrite", "ingest_bbot", "ingest_scan_output", "red_race", "lease_status", "shell_open"} {
		if slices.Contains(defPlanner.Deferred, workerOnly) {
			t.Errorf("planner unexpectedly deferred worker-only tool %q", workerOnly)
		}
	}

	// 2. Opt-out via ARTEX_DEFER_SECONDARY_TOOLS=0|false|off.
	for _, optOut := range []string{"0", "false", "off"} {
		t.Setenv(agent.DeferSecondaryToolsEnv, optOut)
		_, defOff, clOff := agent.ToolAugment()(context.Background(), "worker")
		clOff()
		for _, name := range wantSecondary {
			if slices.Contains(defOff.Deferred, name) || slices.Contains(defOff.GlobalNames, name) {
				t.Fatalf("ARTEX_DEFER_SECONDARY_TOOLS=%s should not defer %q", optOut, name)
			}
		}
	}
	t.Setenv(agent.DeferSecondaryToolsEnv, "")

	// 3. End-to-end through Norma agentcore + harness deferred flow:
	// - Eager tools stay directly in req.Tools
	// - Deferred tools are withheld from req.Tools, advertised in <available-deferred-tools>
	//   inside System[0] (byte-identical across sibling intents), searchable via
	//   SearchExtraTools, and callable via ExecuteExtraTool.
	ts := agent.NewToolSet(nil, "work#1")
	ts.SetCoverageEnabled(true)
	base := append([]actool.CoreTool{}, ts.WorkerTools()...)
	base = append(base, actool.DefaultTools()...)
	base = append(base, actool.NewWebFetch(actool.WebFetchConfig{}))

	ctx1 := agent.WithToolQuery(context.Background(), "Exploit SQLi on /api/users")
	tools1, def1, cl1 := agent.AugmentTools(ctx1, "worker", base)
	defer cl1()

	ctx2 := agent.WithToolQuery(context.Background(), "Discover frontend API endpoints and routes")
	tools2, def2, cl2 := agent.AugmentTools(ctx2, "worker", base)
	defer cl2()

	block1 := actool.RenderDeferredToolsBlock(def1.GlobalNames)
	block2 := actool.RenderDeferredToolsBlock(def2.GlobalNames)
	if block1 == "" || block1 != block2 {
		t.Fatalf("deferred tools block should be non-empty and deterministic across sibling intents")
	}
	for _, name := range wantSecondary {
		if !strings.Contains(block1, name) {
			t.Errorf("deferred tools block missing %q", name)
		}
	}
	if def1.SkillIndex != def2.SkillIndex {
		t.Fatalf("SkillIndex differed across sibling intents")
	}

	// Check Skill schema byte-identical across sibling intents.
	findSkillPrompt := func(tools []actool.CoreTool) string {
		for _, tl := range tools {
			if tl.Name() == "Skill" {
				return tl.Prompt()
			}
		}
		return ""
	}
	if p1, p2 := findSkillPrompt(tools1), findSkillPrompt(tools2); p1 == "" || p1 != p2 {
		t.Fatalf("Skill tool prompt differed across sibling intents")
	}

	// Run Norma Session with SearchExtraTools + ExecuteExtraTool calling LS (deferred).
	workDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(workDir, "marker.txt"), []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	var capturedReqs []llm.CompletionRequest
	turn := 0
	callModel := func(_ context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
		capturedReqs = append(capturedReqs, req)
		var evs []llm.StreamEvent
		switch turn {
		case 0:
			evs = []llm.StreamEvent{
				{Type: llm.SEToolUseStart, ToolID: "t1", ToolName: actool.SearchExtraToolsName},
				{Type: llm.SEToolInputJSON, Text: `{"query":"select:LS,TodoWrite,WebFetch,knowledge_lookup"}`},
				{Type: llm.SEMessageDelta, StopReason: "tool_use"},
			}
		case 1:
			evs = []llm.StreamEvent{
				{Type: llm.SEToolUseStart, ToolID: "t2", ToolName: actool.ExecuteExtraToolName},
				{Type: llm.SEToolInputJSON, Text: `{"tool_name":"LS","params":{}}`},
				{Type: llm.SEMessageDelta, StopReason: "tool_use"},
			}
		default:
			evs = []llm.StreamEvent{
				{Type: llm.SETextDelta, Text: "done"},
				{Type: llm.SEMessageDelta, StopReason: "end_turn"},
			}
		}
		turn++
		return func(yield func(llm.StreamEvent, error) bool) {
			for _, e := range evs {
				if !yield(e, nil) {
					return
				}
			}
		}
	}

	sess := agentcore.NewSession(agentcore.Options{
		SystemPrompt:   []string{"WORKER_STATIC\n\n" + block1},
		Tools:          tools1,
		DeferredTools:  def1.Deferred,
		UnlockSet:      def1.Unlock,
		WorkingDir:     workDir,
		Todos:          actool.NewTodoStore(),
		PermissionMode: permission.ModeBypass,
		Deps:           harness.QueryDeps{CallModel: callModel},
	})
	defer sess.Close()

	var toolResults []llm.ContentBlock
	for ev, err := range sess.Prompt(context.Background(), "check deferred tools") {
		if err != nil {
			t.Fatalf("sess.Prompt: %v", err)
		}
		if ev.Kind == harness.KindToolResult && ev.ToolResult != nil {
			toolResults = append(toolResults, *ev.ToolResult)
		}
	}
	if len(capturedReqs) == 0 {
		t.Fatal("expected model requests")
	}
	eager := make(map[string]bool, len(capturedReqs[0].Tools))
	for _, s := range capturedReqs[0].Tools {
		eager[s.Name] = true
	}
	wantEager := []string{
		"Bash", "Read", "Write", "Edit", "Glob", "Grep",
		"list_findings", "report_finding", "record_fact",
		"insert_assets", "list_assets", "record_coverage",
		"save_task_credential", "list_task_credentials",
		"node_detail", "task_brief",
		"Skill", actool.SearchExtraToolsName, actool.ExecuteExtraToolName,
	}
	for _, name := range wantEager {
		if !eager[name] {
			t.Errorf("eager schema missing %q", name)
		}
	}
	for _, name := range wantSecondary {
		if eager[name] {
			t.Errorf("deferred tool %q leaked into eager schema", name)
		}
	}
	if len(toolResults) < 2 {
		t.Fatalf("expected 2 tool results, got %d", len(toolResults))
	}
	searchOut := toolResults[0].Content[0].Text
	for _, want := range []string{"## LS", "## TodoWrite", "## WebFetch", "## knowledge_lookup"} {
		if !strings.Contains(searchOut, want) {
			t.Errorf("SearchExtraTools missing %q in:\n%s", want, searchOut)
		}
	}
	if toolResults[1].IsError || !strings.Contains(toolResults[1].Content[0].Text, "marker.txt") {
		t.Fatalf("ExecuteExtraTool(LS) failed: %+v", toolResults[1])
	}
}

// TestSecondaryWorkerToolsDeferredFlow_NoPG verifies worker secondary-tool
// deferral, opt-out via ARTEX_DEFER_SECONDARY_TOOLS, System[0] determinism, and
// Norma's SearchExtraTools/ExecuteExtraTool unlock flow without requiring Postgres.
func TestSecondaryWorkerToolsDeferredFlow_NoPG(t *testing.T) {
	t.Setenv(agent.DeferSecondaryToolsEnv, "")
	t.Setenv("AGENT_CORE_DISABLE_INTERACTIVE_SHELL", "")

	wantSecondary := agent.SecondaryWorkerToolNames()

	// Opt-out check (0, false, off).
	for _, optOut := range []string{"0", "false", "off"} {
		t.Setenv(agent.DeferSecondaryToolsEnv, optOut)
		unlockOff := actool.NewUnlockSet()
		allOff, globalOff := applyWorkerSecondaryDeferral("worker", true, nil, nil, map[string]bool{}, unlockOff)
		if len(allOff) != 0 || len(globalOff) != 0 || len(unlockOff.List()) != 0 {
			t.Fatalf("ARTEX_DEFER_SECONDARY_TOOLS=%s deferred tools unexpectedly: all=%v global=%v", optOut, allOff, globalOff)
		}
	}
	t.Setenv(agent.DeferSecondaryToolsEnv, "")

	// Non-worker role must not defer secondary tools.
	unlockPlanner := actool.NewUnlockSet()
	allPlanner, globalPlanner := applyWorkerSecondaryDeferral("planner", true, nil, nil, map[string]bool{}, unlockPlanner)
	if len(allPlanner) != 0 || len(globalPlanner) != 0 {
		t.Fatalf("planner should not defer worker secondary tools: %v / %v", allPlanner, globalPlanner)
	}

	// Default ON for worker: Deferred + GlobalNames + Unlock populated and sorted.
	unlock := actool.NewUnlockSet()
	allNames, globalNames := applyWorkerSecondaryDeferral("worker", true, nil, nil, map[string]bool{}, unlock)
	for _, name := range wantSecondary {
		if !slices.Contains(allNames, name) {
			t.Errorf("def.Deferred missing %q", name)
		}
		if !slices.Contains(globalNames, name) {
			t.Errorf("def.GlobalNames missing %q", name)
		}
		if !unlock.Has(name) {
			t.Errorf("def.Unlock missing %q", name)
		}
	}

	allReg := skill.NewRegistry()
	allReg.Add(skill.Skill{Name: "api-recon", Description: "Discover frontend API endpoints", Dir: "/skills/api-recon"})
	allReg.Add(skill.Skill{Name: "aaa-sqli", Description: "SQL injection exploitation", Dir: "/skills/aaa-sqli"})
	nameSet := map[string]bool{"api-recon": true, "aaa-sqli": true}

	reg1, idx1, rec1 := assembleSkillRegistryAndHints(allReg, nameSet, "Exploit SQLi on /api/users")
	reg2, idx2, rec2 := assembleSkillRegistryAndHints(allReg, nameSet, "Discover frontend API endpoints")
	if reg1.Tool().Prompt() != reg2.Tool().Prompt() || idx1 != idx2 {
		t.Fatal("Skill tool prompt or SkillIndex changed across sibling intents")
	}
	if strings.Contains(rec1, "api-recon") || !strings.Contains(rec2, "api-recon") {
		t.Fatalf("unexpected RecommendedSkills: rec1=%q rec2=%q", rec1, rec2)
	}

	sysBlock := actool.RenderDeferredToolsBlock(globalNames)
	if !strings.Contains(sysBlock, "<available-deferred-tools>") {
		t.Fatalf("missing <available-deferred-tools> block")
	}
	sys0A := "WORKER_STATIC" + idx1 + "\n\n" + sysBlock
	sys0B := "WORKER_STATIC" + idx2 + "\n\n" + actool.RenderDeferredToolsBlock(globalNames)
	if sys0A != sys0B {
		t.Fatal("System[0] diverged across sibling intents")
	}

	ts := agent.NewToolSet(nil, "work#1")
	ts.SetCoverageEnabled(true)
	tools := append([]actool.CoreTool{}, ts.WorkerTools()...)
	for _, dt := range actool.DefaultTools() {
		if dt.Name() == "MultiEdit" {
			continue // worker deliberately excludes MultiEdit
		}
		tools = append(tools, dt)
	}
	tools = append(tools, actool.ShellSessionTools()...)
	tools = append(tools, actool.NewWebFetch(actool.WebFetchConfig{}))
	tools = append(tools, reg1.Tool())

	avail := make(map[string]bool, len(tools))
	for _, tl := range tools {
		avail[tl.Name()] = true
	}
	avail["TodoWrite"] = true // added by agentcore.NewSession when opts.Todos != nil (set below)
	for _, sec := range wantSecondary {
		if !avail[sec] {
			t.Fatalf("deferred worker tool %q missing from worker tool registry", sec)
		}
	}

	workDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(workDir, "probe.txt"), []byte("ok"), 0o644); err != nil {
		t.Fatal(err)
	}

	var capturedReqs []llm.CompletionRequest
	turn := 0
	callModel := func(_ context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
		capturedReqs = append(capturedReqs, req)
		var evs []llm.StreamEvent
		switch turn {
		case 0:
			evs = []llm.StreamEvent{
				{Type: llm.SEToolUseStart, ToolID: "s1", ToolName: actool.SearchExtraToolsName},
				{Type: llm.SEToolInputJSON, Text: `{"query":"select:LS,TodoWrite,WebFetch,shell_open,knowledge_lookup"}`},
				{Type: llm.SEMessageDelta, StopReason: "tool_use"},
			}
		case 1:
			evs = []llm.StreamEvent{
				{Type: llm.SEToolUseStart, ToolID: "e1", ToolName: actool.ExecuteExtraToolName},
				{Type: llm.SEToolInputJSON, Text: `{"tool_name":"LS","params":{}}`},
				{Type: llm.SEMessageDelta, StopReason: "tool_use"},
			}
		default:
			evs = []llm.StreamEvent{
				{Type: llm.SETextDelta, Text: "done"},
				{Type: llm.SEMessageDelta, StopReason: "end_turn"},
			}
		}
		turn++
		return func(yield func(llm.StreamEvent, error) bool) {
			for _, e := range evs {
				if !yield(e, nil) {
					return
				}
			}
		}
	}

	sess := agentcore.NewSession(agentcore.Options{
		SystemPrompt:    []string{sys0A, "DYNAMIC_INTENT\n\n" + rec1},
		DynamicBoundary: 1,
		Tools:           tools,
		DeferredTools:   allNames,
		UnlockSet:       unlock,
		WorkingDir:      workDir,
		Todos:           actool.NewTodoStore(),
		PermissionMode:  permission.ModeBypass,
		Deps:            harness.QueryDeps{CallModel: callModel},
	})
	defer sess.Close()

	var toolResults []llm.ContentBlock
	for ev, err := range sess.Prompt(context.Background(), "run") {
		if err != nil {
			t.Fatalf("sess.Prompt: %v", err)
		}
		if ev.Kind == harness.KindToolResult && ev.ToolResult != nil {
			toolResults = append(toolResults, *ev.ToolResult)
		}
	}
	if len(capturedReqs) == 0 {
		t.Fatal("expected model requests")
	}
	eager := make(map[string]bool, len(capturedReqs[0].Tools))
	for _, s := range capturedReqs[0].Tools {
		eager[s.Name] = true
	}
	for _, want := range []string{
		"Bash", "Read", "Write", "Edit", "Glob", "Grep",
		"list_findings", "report_finding", "record_fact",
		"insert_assets", "list_assets", "record_coverage",
		"save_task_credential", "list_task_credentials",
		"node_detail", "task_brief",
		"Skill", actool.SearchExtraToolsName, actool.ExecuteExtraToolName,
	} {
		if !eager[want] {
			t.Errorf("eager schema missing %q", want)
		}
	}
	for _, name := range wantSecondary {
		if eager[name] {
			t.Errorf("deferred tool %q leaked into eager schema", name)
		}
	}
	if len(toolResults) < 2 {
		t.Fatalf("expected 2 tool results, got %d", len(toolResults))
	}
	searchOut := toolResults[0].Content[0].Text
	for _, want := range []string{"## LS", "## TodoWrite", "## WebFetch", "## shell_open", "## knowledge_lookup"} {
		if !strings.Contains(searchOut, want) {
			t.Errorf("SearchExtraTools missing %q in:\n%s", want, searchOut)
		}
	}
	if toolResults[1].IsError || !strings.Contains(toolResults[1].Content[0].Text, "probe.txt") {
		t.Fatalf("ExecuteExtraTool(LS) failed: %+v", toolResults[1])
	}
}

func TestSecondaryPlannerToolsDeferredFlow_NoPG(t *testing.T) {
	t.Setenv(agent.DeferSecondaryToolsEnv, "")

	wantPlannerSecondary := agent.SecondaryPlannerToolNames()

	// Opt-out check (0, false, off).
	for _, optOut := range []string{"0", "false", "off"} {
		t.Setenv(agent.DeferSecondaryToolsEnv, optOut)
		unlockOff := actool.NewUnlockSet()
		allOff, globalOff := applyPlannerSecondaryDeferral("planner", nil, nil, map[string]bool{}, unlockOff)
		if len(allOff) != 0 || len(globalOff) != 0 || len(unlockOff.List()) != 0 {
			t.Fatalf("ARTEX_DEFER_SECONDARY_TOOLS=%s deferred planner tools unexpectedly: all=%v global=%v", optOut, allOff, globalOff)
		}
	}
	t.Setenv(agent.DeferSecondaryToolsEnv, "")

	// Non-planner roles must not receive planner secondary deferral.
	for _, role := range []string{"worker", "mainagent", "auto"} {
		unlockOther := actool.NewUnlockSet()
		allOther, globalOther := applyPlannerSecondaryDeferral(role, nil, nil, map[string]bool{}, unlockOther)
		if len(allOther) != 0 || len(globalOther) != 0 {
			t.Fatalf("%s should not defer planner secondary tools: %v / %v", role, allOther, globalOther)
		}
	}

	unlock := actool.NewUnlockSet()
	allNames, globalNames := applyPlannerSecondaryDeferral("planner", nil, nil, map[string]bool{}, unlock)
	for _, name := range wantPlannerSecondary {
		if !slices.Contains(allNames, name) {
			t.Errorf("planner def.Deferred missing %q", name)
		}
		if !slices.Contains(globalNames, name) {
			t.Errorf("planner def.GlobalNames missing %q", name)
		}
		if !unlock.Has(name) {
			t.Errorf("planner def.Unlock missing %q", name)
		}
	}

	ts := agent.NewToolSet(nil, "planner")
	tools := append([]actool.CoreTool{}, ts.PlannerTools()...)
	tools = append(tools, actool.DefaultTools()...)

	avail := make(map[string]bool, len(tools))
	for _, tl := range tools {
		avail[tl.Name()] = true
	}
	for _, sec := range wantPlannerSecondary {
		if !avail[sec] {
			t.Fatalf("deferred planner tool %q missing from planner tool registry", sec)
		}
	}

	captureTools := func(deferred []string, u *actool.UnlockSet, turnToolCall string) ([]llm.ToolSchema, []llm.ContentBlock) {
		var capturedReqs []llm.CompletionRequest
		turn := 0
		callModel := func(_ context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
			capturedReqs = append(capturedReqs, req)
			var evs []llm.StreamEvent
			if turn == 0 && turnToolCall != "" {
				evs = []llm.StreamEvent{
					{Type: llm.SEToolUseStart, ToolID: "p1", ToolName: actool.SearchExtraToolsName},
					{Type: llm.SEToolInputJSON, Text: turnToolCall},
					{Type: llm.SEMessageDelta, StopReason: "tool_use"},
				}
			} else {
				evs = []llm.StreamEvent{
					{Type: llm.SETextDelta, Text: "done"},
					{Type: llm.SEMessageDelta, StopReason: "end_turn"},
				}
			}
			turn++
			return func(yield func(llm.StreamEvent, error) bool) {
				for _, e := range evs {
					if !yield(e, nil) {
						return
					}
				}
			}
		}
		sess := agentcore.NewSession(agentcore.Options{
			SystemPrompt:   []string{"PLANNER_STATIC\n\n" + actool.RenderDeferredToolsBlock(globalNames)},
			Tools:          tools,
			DeferredTools:  deferred,
			UnlockSet:      u,
			WorkingDir:     t.TempDir(),
			PermissionMode: permission.ModeBypass,
			Deps:           harness.QueryDeps{CallModel: callModel},
		})
		defer sess.Close()
		var results []llm.ContentBlock
		for ev, err := range sess.Prompt(context.Background(), "plan") {
			if err != nil {
				t.Fatalf("sess.Prompt: %v", err)
			}
			if ev.Kind == harness.KindToolResult && ev.ToolResult != nil {
				results = append(results, *ev.ToolResult)
			}
		}
		if len(capturedReqs) == 0 {
			t.Fatal("expected model requests")
		}
		return capturedReqs[0].Tools, results
	}

	eagerBaseline, _ := captureTools(nil, nil, "")
	eagerDeferred, results := captureTools(allNames, unlock, `{"query":"select:list_companies,knowledge_lookup,wait_for_lease,LS"}`)

	// Baseline has all tools; deferred removes 13 secondary tools and adds 2 meta-tools (net drop >= 11).
	if gotDrop := len(eagerBaseline) - len(eagerDeferred); gotDrop < len(wantPlannerSecondary)-2 {
		t.Fatalf("planner eager schema drop = %d (baseline=%d deferred=%d), want >= %d",
			gotDrop, len(eagerBaseline), len(eagerDeferred), len(wantPlannerSecondary)-2)
	}

	eager := make(map[string]bool, len(eagerDeferred))
	for _, s := range eagerDeferred {
		eager[s.Name] = true
	}
	for _, want := range []string{
		"graph_overview", "lease_status", "list_findings", "list_facts",
		"node_detail", "list_goals", "add_intent", "prove_goal",
		"Bash", "Read", actool.SearchExtraToolsName, actool.ExecuteExtraToolName,
	} {
		if !eager[want] {
			t.Errorf("planner eager schema missing %q", want)
		}
	}
	for _, sec := range wantPlannerSecondary {
		if eager[sec] {
			t.Errorf("deferred planner tool %q leaked into eager schema", sec)
		}
	}
	if len(results) < 1 {
		t.Fatal("expected SearchExtraTools result")
	}
	searchOut := results[0].Content[0].Text
	for _, want := range []string{"## list_companies", "## knowledge_lookup", "## wait_for_lease", "## LS"} {
		if !strings.Contains(searchOut, want) {
			t.Errorf("SearchExtraTools missing %q in:\n%s", want, searchOut)
		}
	}
}
