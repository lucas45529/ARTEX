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
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
)

func TestCachePrefixEnabledDefaultAndOptOut(t *testing.T) {
	for _, val := range []string{"", "1", "true", "TRUE", "on", "yes", "anything"} {
		t.Setenv(CachePrefixEnv, val)
		if !cachePrefixEnabled() {
			t.Errorf("%s=%q: want cachePrefixEnabled=true", CachePrefixEnv, val)
		}
	}
	for _, val := range []string{"0", "false", "FALSE", " off ", "No"} {
		t.Setenv(CachePrefixEnv, val)
		if cachePrefixEnabled() {
			t.Errorf("%s=%q: want cachePrefixEnabled=false", CachePrefixEnv, val)
		}
	}
}

func TestBoundedContextEnabledAndChars(t *testing.T) {
	t.Setenv(BoundedContextEnv, "")
	t.Setenv(BoundedContextCharsEnv, "")
	if !boundedContextEnabled() {
		t.Fatal("want boundedContextEnabled=true by default")
	}
	if got := boundedToolOutputChars(); got != 12000 {
		t.Fatalf("default boundedToolOutputChars = %d, want 12000", got)
	}

	t.Setenv(BoundedContextCharsEnv, "4096")
	if got := boundedToolOutputChars(); got != 4096 {
		t.Fatalf("override boundedToolOutputChars = %d, want 4096", got)
	}

	for _, bad := range []string{"0", "-10", "notanint"} {
		t.Setenv(BoundedContextCharsEnv, bad)
		if got := boundedToolOutputChars(); got != 12000 {
			t.Fatalf("%s=%q: got %d, want fallback 12000", BoundedContextCharsEnv, bad, got)
		}
	}

	t.Setenv(BoundedContextCharsEnv, "4096")
	for _, off := range []string{"0", "false", "FALSE", " off ", "no"} {
		t.Setenv(BoundedContextEnv, off)
		if boundedContextEnabled() {
			t.Errorf("%s=%q: want boundedContextEnabled=false", BoundedContextEnv, off)
		}
		if got := boundedToolOutputChars(); got != 0 {
			t.Errorf("%s=%q: boundedToolOutputChars=%d, want 0", BoundedContextEnv, off, got)
		}
	}
}

func TestWorkerStableSystemPrefixAndBoundary(t *testing.T) {
	prev := egress.CurrentProfile()
	t.Cleanup(func() { egress.SetProfile(prev) })
	egress.SetProfile(egress.Profiles["quiet"])

	def := DeferredInfo{
		FindingGuidance: "\n\n**Traffic evidence handoff (optional)**: keep verified refs.",
		SkillIndex:      SkillIndexBlock([]string{"api-recon", "web-authz-testing"}),
		GlobalNames:     []string{"mcp__zap__scan", "mcp__burp__send"},
	}
	constraints := "\n\n[Operation constraints]:\n- deny prod.example"

	build := func(runDir, lesson, intentSummary string, split bool) ([]string, int) {
		staticPart, dynamicHead := workerTaskSystemParts("127.0.0.1:8788", "/ca.pem", "/data", runDir, constraints)
		dyn := appendPromptBlock(dynamicHead, "\n\n## Prior evidence\n- "+lesson)
		dyn = appendPromptBlock(dyn, renderIntentTask(&db.Node{ID: 9, Payload: json.RawMessage(`{"summary":"` + intentSummary + `"}`)}))
		dyn = appendPromptBlock(dyn, "Start executing the intent above: do only it, produce only facts, assets, findings, stop when done.")
		return assembleWorkerStableSystem(staticPart, dyn, def, split)
	}

	sys1, b1 := build("/data/tasks/1/i10", "lesson alpha", "probe auth", true)
	sys2, b2 := build("/data/tasks/1/i20", "lesson beta", "probe billing", true)

	if b1 != 1 || b2 != 1 || len(sys1) != 2 || len(sys2) != 2 {
		t.Fatalf("split shape = (%d,%d)/(%d,%d), want boundary=1 len=2", b1, len(sys1), b2, len(sys2))
	}
	if sys1[0] != sys2[0] {
		t.Fatalf("static prefix differs across sibling workers")
	}
	if sys1[1] == sys2[1] {
		t.Fatalf("dynamic suffix unexpectedly identical across sibling workers")
	}

	// All task-stable blocks must live BEFORE DynamicBoundary (System[0]).
	for _, stable := range []string{
		"Untrusted content handling",
		"traffic_search",
		"[Noise profile: quiet",
		"deny prod.example",
		"Traffic evidence handoff",
		"api-recon",
		"<available-deferred-tools>",
		"mcp__zap__scan",
	} {
		if !strings.Contains(sys1[0], stable) {
			t.Errorf("System[0] missing task-stable block %q", stable)
		}
		if strings.Contains(sys1[1], stable) {
			t.Errorf("System[1] unexpectedly contains task-stable block %q", stable)
		}
	}

	// Only per-intent volatile blocks must live AFTER DynamicBoundary (System[1]).
	for _, volatile := range []string{
		"/data/tasks/1/i10",
		"lesson alpha",
		"probe auth",
		"Start executing the intent above:",
	} {
		if !strings.Contains(sys1[1], volatile) {
			t.Errorf("System[1] missing volatile block %q", volatile)
		}
		if strings.Contains(sys1[0], volatile) {
			t.Errorf("System[0] unexpectedly contains volatile block %q", volatile)
		}
	}

	body := renderSystem("worker", workerDefaultTmpl, WorkerVars{ProxyAddr: "127.0.0.1:8788", DataDir: "/data", Now: nowStr()})
	if strings.Contains(sys1[0][len(body):], "\n\n\n") || strings.Contains(sys1[1], "\n\n\n") {
		t.Fatalf("assembled system blocks contain triple newline")
	}
	joined := strings.Join(sys1, "\n\n")
	if strings.HasSuffix(sys1[0], "\n") || strings.HasPrefix(sys1[1], "\n") {
		t.Fatalf("boundary segments have stray leading/trailing newline")
	}
	if strings.HasPrefix(joined, "\n") || strings.HasSuffix(joined, "\n") {
		t.Fatalf("joined system prompt has stray leading/trailing newline")
	}

	// Split off delegates to deferredSystem without boundary=1 prefix split.
	offSys, offBound := build("/data/tasks/1/i10", "lesson alpha", "probe auth", false)
	if offBound != len(offSys) {
		t.Fatalf("unsplit boundary=%d want %d", offBound, len(offSys))
	}
}

func TestWorkerExecuteCachePrefixSplitEndToEnd(t *testing.T) {
	prevProf := egress.CurrentProfile()
	t.Cleanup(func() { egress.SetProfile(prevProf) })
	egress.SetProfile(egress.Profiles["quiet"])

	prevAug := ToolAugment()
	scannerTool := actool.Build(actool.Spec{
		Name:        "mcp__demo__scanner",
		Description: "demo deferred scanner",
		Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			return actool.Text("ok"), nil
		},
	})
	SetToolAugment(func(_ context.Context, _ string) ([]actool.CoreTool, DeferredInfo, func()) {
		return []actool.CoreTool{scannerTool}, DeferredInfo{
			FindingGuidance: "\n\n**Traffic evidence handoff (optional)**: test guidance.",
			SkillIndex:      SkillIndexBlock([]string{"api-recon"}),
			Deferred:        []string{"mcp__demo__scanner"},
			GlobalNames:     []string{"mcp__demo__scanner"},
		}, func() {}
	})
	t.Cleanup(func() { SetToolAugment(prevAug) })

	workDir := t.TempDir()
	intent1 := &db.Node{ID: 11, Payload: json.RawMessage(`{"summary":"probe alpha auth"}`)}
	intent2 := &db.Node{ID: 22, Payload: json.RawMessage(`{"summary":"probe beta billing"}`)}

	run := func(intent *db.Node, lessons string) llm.CompletionRequest {
		t.Helper()
		prov := &captureReqProvider{}
		w := NewWorker(prov, "test-model", workDir, nil, 0, 2)
		w.SetProxy("127.0.0.1:8788", "/ca.pem")
		w.SetLessonsBlock(lessons)
		if _, _, err := w.Execute(t.Context(), "work#1", 42, nil, nil, intent, passHooks{}, nil, nil, nil); err != nil {
			t.Fatalf("Execute(intent=%d): %v", intent.ID, err)
		}
		return prov.last()
	}

	// Default (ARTEX_CACHE_PREFIX unset) must be ON.
	t.Setenv(CachePrefixEnv, "")
	req1 := run(intent1, "- [positive] sqli")
	req2 := run(intent2, "- [negative] xss")

	if req1.DynamicBoundary != 1 || req2.DynamicBoundary != 1 {
		t.Fatalf("DynamicBoundary = (%d, %d), want (1, 1)", req1.DynamicBoundary, req2.DynamicBoundary)
	}
	if len(req1.System) != 3 || len(req2.System) != 3 {
		t.Fatalf("len(System) = (%d, %d), want 3 (static, dynamic, norma untrusted note)", len(req1.System), len(req2.System))
	}
	if req1.System[0] != req2.System[0] {
		t.Fatalf("sibling workers static prefix System[0] differed")
	}
	if req1.System[1] == req2.System[1] {
		t.Fatalf("sibling workers dynamic suffix System[1] unexpectedly identical")
	}
	for _, stable := range []string{"traffic_search", "[Noise profile: quiet", "api-recon", "<available-deferred-tools>", "mcp__demo__scanner"} {
		if !strings.Contains(req1.System[0], stable) {
			t.Errorf("System[0] missing %q", stable)
		}
		if strings.Contains(req1.System[1], stable) {
			t.Errorf("System[1] unexpectedly contains %q", stable)
		}
	}
	runDir1 := filepath.Join(workDir, "tasks", "42", "i11")
	for _, dyn := range []string{runDir1, "sqli", "probe alpha auth", "Start executing the intent above:"} {
		if !strings.Contains(req1.System[1], dyn) {
			t.Errorf("System[1] missing %q", dyn)
		}
		if strings.Contains(req1.System[0], dyn) {
			t.Errorf("System[0] unexpectedly contains %q", dyn)
		}
	}

	// Opt-out via ARTEX_CACHE_PREFIX=0 keeps per-intent runDir inside System[0].
	t.Setenv(CachePrefixEnv, "0")
	reqOff := run(intent1, "")
	if !strings.Contains(reqOff.System[0], runDir1) {
		t.Fatalf("ARTEX_CACHE_PREFIX=0 should keep unsplit prompt with runDir in System[0]")
	}
}

type toolCallCaptureProvider struct {
	mu          sync.Mutex
	calls       int
	reqs        []llm.CompletionRequest
	toolName    string
	toolPayload string
}

func (p *toolCallCaptureProvider) Stream(_ context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	p.mu.Lock()
	p.calls++
	callNum := p.calls
	p.reqs = append(p.reqs, req)
	p.mu.Unlock()

	return func(yield func(llm.StreamEvent, error) bool) {
		if callNum == 1 {
			if !yield(llm.StreamEvent{Type: llm.SEToolUseStart, ToolID: "tc1", ToolName: p.toolName}, nil) {
				return
			}
			if !yield(llm.StreamEvent{Type: llm.SEToolInputJSON, ToolID: "tc1", Text: p.toolPayload}, nil) {
				return
			}
			yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "tool_use"}, nil)
			return
		}
		if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "done"}, nil) {
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil)
	}
}

func (p *toolCallCaptureProvider) Complete(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{}, "", llm.Usage{}, fmt.Errorf("unexpected Complete call")
}

func (p *toolCallCaptureProvider) lastToolResultText() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.reqs) < 2 {
		return ""
	}
	for _, m := range p.reqs[1].Messages {
		for _, cb := range m.Content {
			if cb.Type == llm.BlockToolResult {
				var out strings.Builder
				for _, inner := range cb.Content {
					out.WriteString(inner.Text)
				}
				return out.String()
			}
		}
	}
	return ""
}

func TestWorkerExecuteBoundedToolOutputChars(t *testing.T) {
	bigPayload := strings.Repeat("A", 25000)
	bigTool := actool.Build(actool.Spec{
		Name:        "big_probe",
		Description: "returns oversized output",
		Schema:      map[string]any{"type": "object", "properties": map[string]any{}},
		ReadOnly:    func(json.RawMessage) bool { return true },
		Run: func(_ context.Context, _ json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return actool.Text(bigPayload), nil
		},
	})

	runWithEnv := func(enabledEnv, charsEnv string) string {
		t.Helper()
		t.Setenv(BoundedContextEnv, enabledEnv)
		t.Setenv(BoundedContextCharsEnv, charsEnv)
		prov := &toolCallCaptureProvider{toolName: "big_probe", toolPayload: "{}"}
		w := NewWorker(prov, "test-model", t.TempDir(), nil, 0, 4, bigTool)
		intent := &db.Node{ID: 77, Payload: json.RawMessage(`{"summary":"test bounded output"}`)}
		if _, _, err := w.Execute(t.Context(), "work#1", 1, nil, nil, intent, passHooks{}, nil, nil, nil); err != nil {
			t.Fatalf("Execute: %v", err)
		}
		return prov.lastToolResultText()
	}

	// Default ON (12000 chars): 25k payload is bounded well below 25k (head <= 12000 + spill notice + boundary).
	boundedDefault := runWithEnv("", "")
	if len(boundedDefault) == 0 || len(boundedDefault) >= 16000 {
		t.Fatalf("default bounded tool output len = %d, want < 16000", len(boundedDefault))
	}

	// Custom override ARTEX_BOUNDED_CONTEXT_CHARS=800 bounds much tighter.
	boundedCustom := runWithEnv("", "800")
	if len(boundedCustom) == 0 || len(boundedCustom) >= 5000 {
		t.Fatalf("custom 800 bounded tool output len = %d, want < 5000", len(boundedCustom))
	}

	// Disabled (ARTEX_BOUNDED_CONTEXT=0): falls back to Norma's 30k default, so 25k passes untruncated.
	unbounded := runWithEnv("0", "")
	if len(unbounded) < 25000 {
		t.Fatalf("ARTEX_BOUNDED_CONTEXT=0 tool output len = %d, want >= 25000", len(unbounded))
	}
}

func TestTaskBriefOnlySectionsOmitsRedundantFields(t *testing.T) {
	env := newDataEnvelope()
	brief := TaskBrief{
		ActiveGoals: []map[string]any{{"id": 1, "summary": "REDUNDANT_GOAL"}},
		OpenAndRunningIntents: []map[string]any{
			{"id": 10, "state": "running", "summary": "REDUNDANT_INTENT_SUMMARY", "holder": "work#1"},
			{"id": 11, "state": "open", "summary": "UNHELD_INTENT_SUMMARY"},
		},
		LeaseStatus:          []intercept.LeaseStatus{{Host: "edge.lab.local", HolderIntentID: 10}},
		OpenHypotheses:       []map[string]any{{"id": 2, "summary": "REDUNDANT_HYP"}},
		CapabilitiesHeld:     []map[string]any{{"id": 3, "summary": "REDUNDANT_CAP_HELD"}},
		CapabilitiesRequired: []map[string]any{{"id": 4, "summary": "REDUNDANT_CAP_REQ"}},
		LastFacts:            []map[string]any{{"id": 5, "summary": "REDUNDANT_FACT"}},
		LastFindings:         []map[string]any{{"id": 6, "summary": "REDUNDANT_FINDING"}},
	}

	delta := taskBriefOnlySections(brief, env)
	if delta == "" {
		t.Fatal("expected non-empty taskBriefOnlySections when leases and holders exist")
	}
	for _, want := range []string{"[task_brief", "lease_status", "edge.lab.local", "intent_holders", "work#1", "field=task_brief]]"} {
		if !strings.Contains(delta, want) {
			t.Errorf("delta missing %q: %s", want, delta)
		}
	}
	for _, redundant := range []string{
		"active_goals", "REDUNDANT_GOAL",
		"open_hypotheses", "REDUNDANT_HYP",
		"capabilities_held", "REDUNDANT_CAP_HELD",
		"capabilities_required", "REDUNDANT_CAP_REQ",
		"last_facts", "REDUNDANT_FACT",
		"last_findings", "REDUNDANT_FINDING",
		"REDUNDANT_INTENT_SUMMARY", "UNHELD_INTENT_SUMMARY",
	} {
		if strings.Contains(delta, redundant) {
			t.Errorf("delta unexpectedly contains redundant token %q: %s", redundant, delta)
		}
	}

	// Empty leases and no holders -> returns empty string.
	empty := taskBriefOnlySections(TaskBrief{
		ActiveGoals:           brief.ActiveGoals,
		OpenAndRunningIntents: []map[string]any{{"id": 11, "state": "open", "summary": "no holder"}},
	}, env)
	if empty != "" {
		t.Fatalf("expected empty delta when leases and holders are empty, got %q", empty)
	}
}

func TestWorkerSettlementDisablesProbingTools(t *testing.T) {
	wantDisabled := []string{
		"Bash",
		"WebFetch",
		"web_search",
		"shell_open",
		"shell_send",
		"ExecuteExtraTool",
		"sleep",
		"wait_for_lease",
	}
	if !slices.Equal(workerSettlementDisabledTools, wantDisabled) {
		t.Fatalf("workerSettlementDisabledTools = %v, want %v", workerSettlementDisabledTools, wantDisabled)
	}

	noopTool := func(name string) actool.CoreTool {
		return actool.Build(actool.Spec{
			Name:        name,
			Description: "test stub for " + name,
			Schema:      map[string]any{"type": "object", "properties": map[string]any{}},
			ReadOnly:    func(json.RawMessage) bool { return true },
			Run: func(_ context.Context, _ json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
				return actool.Text("ok"), nil
			},
		})
	}

	prov := &toolCallCaptureProvider{toolName: "shell_open", toolPayload: "{}"}
	w := NewWorker(prov, "test-model", t.TempDir(), nil, 0, 1,
		noopTool("shell_open"),
		noopTool("shell_send"),
		noopTool("ExecuteExtraTool"),
		noopTool("wait_for_lease"),
	)
	w.SetWebSearch(WebSearchOpts{Enabled: true, Backend: "ddgs"})

	intent := &db.Node{ID: 88, Payload: json.RawMessage(`{"summary":"hit max turns and settle"}`)}
	reason, _, err := w.Execute(t.Context(), "work#1", 1, nil, nil, intent, passHooks{}, nil, nil, nil)
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if reason != "max_turns" {
		t.Fatalf("reason = %q, want max_turns", reason)
	}
	if len(prov.reqs) < 2 {
		t.Fatalf("expected at least 2 model calls (turn 1 + settlement), got %d", len(prov.reqs))
	}

	toolSet := func(schemas []llm.ToolSchema) map[string]bool {
		m := make(map[string]bool, len(schemas))
		for _, s := range schemas {
			m[s.Name] = true
		}
		return m
	}

	turn1Tools := toolSet(prov.reqs[0].Tools)
	settleTools := toolSet(prov.reqs[1].Tools)

	for _, name := range wantDisabled {
		if !turn1Tools[name] {
			t.Errorf("turn 1 missing expected tool %q (test setup check)", name)
		}
		if settleTools[name] {
			t.Errorf("settlement turn must disable %q, but it remained in req.Tools", name)
		}
	}
	for _, keep := range []string{"record_fact", "report_finding", "insert_assets"} {
		if !settleTools[keep] {
			t.Errorf("settlement turn unexpectedly hid write-back tool %q", keep)
		}
	}
}

func TestWorkerDefaultTmplToolEfficiencyGuidance(t *testing.T) {
	for _, marker := range []string{
		"ingest_scan_output",
		"ingest_bbot",
		"nmap",
		"nuclei",
		"httpx",
		"ffuf",
		"knowledge_lookup",
		"WSTG/CWE",
		"katana",
		"feroxbuster",
		"SARIF",
		"Live-Execution & Verbatim-Flag Extraction",
		"command on line 1, followed by one or two verbatim output lines below it",
	} {
		if !strings.Contains(workerDefaultTmpl, marker) {
			t.Errorf("workerDefaultTmpl missing tool-efficiency/contract marker %q", marker)
		}
	}
	for _, dynamicOnly := range []string{
		"red_kb_search",
		"red_kb_read",
		"red_pipeline",
		"red_program",
		"red_authz_diff",
		"red_browser_discovery",
		"red_oob",
		"red_delta_watch",
		"red_fuzz_seeds",
		"red_race",
	} {
		if strings.Contains(workerDefaultTmpl, dynamicOnly) {
			t.Errorf("workerDefaultTmpl must not hardcode %q (should be injected dynamically only when bound)", dynamicOnly)
		}
	}
}

func TestWorkerRedToolsBlockDynamicInjection(t *testing.T) {
	stub := func(name string) actool.CoreTool {
		return actool.Build(actool.Spec{
			Name:        name,
			Description: "stub " + name,
			Schema:      map[string]any{"type": "object", "properties": map[string]any{}},
			ReadOnly:    func(json.RawMessage) bool { return true },
			Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
				return actool.Text("ok"), nil
			},
		})
	}

	if got := workerRedToolsBlock([]actool.CoreTool{stub("Bash"), stub("record_fact")}); got != "" {
		t.Fatalf("expected empty block when no red_* tools are bound, got %q", got)
	}

	onlyRace := workerRedToolsBlock([]actool.CoreTool{stub("Bash"), stub("red_race")})
	if !strings.Contains(onlyRace, "red_race") {
		t.Fatalf("expected red_race guidance when red_race bound: %q", onlyRace)
	}
	for _, absent := range []string{"red_kb_search", "red_program", "red_pipeline", "red_oob"} {
		if strings.Contains(onlyRace, absent) {
			t.Fatalf("unbound tool %q leaked into red tools block: %q", absent, onlyRace)
		}
	}

	allRed := []string{
		"red_kb_search",
		"red_kb_read",
		"red_pipeline",
		"red_program",
		"red_authz_diff",
		"red_browser_discovery",
		"red_oob",
		"red_delta_watch",
		"red_fuzz_seeds",
		"red_race",
	}
	var allTools []actool.CoreTool
	for _, name := range allRed {
		allTools = append(allTools, stub(name))
	}
	full := workerRedToolsBlock(allTools)
	for _, marker := range allRed {
		if !strings.Contains(full, marker) {
			t.Errorf("full workerRedToolsBlock missing %q", marker)
		}
	}

	// End-to-end: ToolResolve dropping red_race leaves red_* guidance completely absent from System[0].
	prevResolve := ToolResolve()
	SetToolResolve(func(_ context.Context, _ string, tools []actool.CoreTool) []actool.CoreTool {
		out := make([]actool.CoreTool, 0, len(tools))
		for _, tl := range tools {
			if !strings.HasPrefix(tl.Name(), "red_") {
				out = append(out, tl)
			}
		}
		return out
	})
	t.Cleanup(func() { SetToolResolve(prevResolve) })

	prov := &captureReqProvider{}
	w := NewWorker(prov, "test-model", t.TempDir(), nil, 0, 2)
	intent := &db.Node{ID: 91, Payload: json.RawMessage(`{"summary":"no red tools bound"}`)}
	if _, _, err := w.Execute(t.Context(), "work#1", 1, nil, nil, intent, passHooks{}, nil, nil, nil); err != nil {
		t.Fatalf("Execute: %v", err)
	}
	reqNoRed := prov.last()
	if strings.Contains(reqNoRed.System[0], "red_kb_search") || strings.Contains(reqNoRed.System[0], "red_race") {
		t.Fatalf("System[0] unexpectedly included red_* instructions when none bound")
	}

	// Now bind red_kb_search + red_program and confirm they appear in System[0].
	SetToolResolve(nil)
	prov2 := &captureReqProvider{}
	w2 := NewWorker(prov2, "test-model", t.TempDir(), nil, 0, 2, stub("red_kb_search"), stub("red_program"))
	if _, _, err := w2.Execute(t.Context(), "work#1", 1, nil, nil, intent, passHooks{}, nil, nil, nil); err != nil {
		t.Fatalf("Execute with red tools: %v", err)
	}
	reqWithRed := prov2.last()
	for _, want := range []string{"red_kb_search", "red_program", "red_race"} {
		if !strings.Contains(reqWithRed.System[0], want) {
			t.Errorf("System[0] missing bound tool guidance for %q", want)
		}
	}
	if strings.Contains(reqWithRed.System[0], "red_oob") {
		t.Errorf("System[0] unexpectedly mentioned unbound red_oob")
	}
}

func TestWorkerReadCanInspectSessionTaskOutputDir(t *testing.T) {
	workDir := t.TempDir()
	intent := &db.Node{ID: 55, Payload: json.RawMessage(`{"summary":"read background output"}`)}
	sessionID := WorkerSessionID(0, intent.ID)
	taskOutputPath := filepath.Join(os.TempDir(), "norma", sessionID, "tasks", "task_bg_1.output")
	t.Cleanup(func() { _ = os.RemoveAll(filepath.Join(os.TempDir(), "norma", sessionID)) })

	bashPayload, _ := json.Marshal(map[string]any{
		"command": fmt.Sprintf("mkdir -p %q && printf 'BG_LINE_1\\nFLAG{norma_bg_ok}\\n' > %q",
			filepath.Dir(taskOutputPath), taskOutputPath),
	})
	readPayload, _ := json.Marshal(map[string]any{"file_path": taskOutputPath})

	// Tool call 1 writes a background output file into Norma's session tasks dir (simulating Bash background task);
	// Tool call 2 calls Read on that file path.
	prov := &multiStepToolProvider{
		steps: []struct{ name, payload string }{
			{name: "Bash", payload: string(bashPayload)},
			{name: "Read", payload: string(readPayload)},
		},
	}
	w := NewWorker(prov, "test-model", workDir, nil, 0, 4)
	if _, _, err := w.Execute(t.Context(), "work#1", 7, nil, nil, intent, passHooks{}, nil, nil, nil); err != nil {
		t.Fatalf("Execute: %v", err)
	}
	readOut := prov.toolResultAt(1)
	if !strings.Contains(readOut, "FLAG{norma_bg_ok}") {
		t.Fatalf("Read failed to read session tasks output file %s: %s", taskOutputPath, readOut)
	}
}

type multiStepToolProvider struct {
	mu    sync.Mutex
	calls int
	reqs  []llm.CompletionRequest
	steps []struct{ name, payload string }
}

func (p *multiStepToolProvider) Stream(_ context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	p.mu.Lock()
	p.calls++
	callNum := p.calls
	p.reqs = append(p.reqs, req)
	p.mu.Unlock()

	return func(yield func(llm.StreamEvent, error) bool) {
		if callNum <= len(p.steps) {
			st := p.steps[callNum-1]
			id := fmt.Sprintf("tc%d", callNum)
			if !yield(llm.StreamEvent{Type: llm.SEToolUseStart, ToolID: id, ToolName: st.name}, nil) {
				return
			}
			if !yield(llm.StreamEvent{Type: llm.SEToolInputJSON, ToolID: id, Text: st.payload}, nil) {
				return
			}
			yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "tool_use"}, nil)
			return
		}
		if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "done"}, nil) {
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil)
	}
}

func (p *multiStepToolProvider) Complete(_ context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{}, "", llm.Usage{}, fmt.Errorf("unexpected Complete call")
}

func (p *multiStepToolProvider) toolResultAt(stepIdx int) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.reqs) <= stepIdx+1 {
		return ""
	}
	targetID := fmt.Sprintf("tc%d", stepIdx+1)
	for _, m := range p.reqs[stepIdx+1].Messages {
		for _, cb := range m.Content {
			if cb.Type == llm.BlockToolResult && cb.ToolUseID == targetID {
				var out strings.Builder
				for _, inner := range cb.Content {
					out.WriteString(inner.Text)
				}
				return out.String()
			}
		}
	}
	return ""
}

func TestRenderIntentTaskWording(t *testing.T) {
	got := renderIntentTask(&db.Node{ID: 12, Payload: json.RawMessage(`{"summary":"test"}`)})
	if !strings.Contains(got, "write back observed facts and confirmed findings, then stop") {
		t.Fatalf("renderIntentTask missing updated wording: %q", got)
	}
	if strings.Contains(got, "produce only facts, stop when done") {
		t.Fatalf("renderIntentTask still contains old wording: %q", got)
	}
}

func TestRenderWorkerUpstreamParentsAndCap(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })

	task, err := d.CreateTask(fmt.Sprintf("upstream-parents-%d", time.Now().UnixNano()), "test upstream parents", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	ts := d.Exploration(task.ExplorationID)
	originID, err := ts.OriginFactID()
	if err != nil || originID <= 0 {
		t.Fatalf("OriginFactID = %d, %v", originID, err)
	}

	step1FactID, err := ts.AddNode(db.KindFact, map[string]any{
		"summary":    "Discovered SSTI in /render?name=",
		"evidence":   "curl 'http://target/render?name={{7*7}}'\n49",
		"detail":     "Confirmed Jinja2 SSTI; next step read /flag.txt",
		"confidence": "observed",
		"source":     "target_response",
	}, 5, "confirmed", "work#1", nil)
	if err != nil {
		t.Fatal(err)
	}
	bigDetail := strings.Repeat("Z", 10000)
	step1FindingID, err := ts.AddNode(db.KindFinding, map[string]any{
		"summary":   "SSTI on /render",
		"evidence":  "curl 'http://target/render?name={{7*7}}'\n49",
		"detail":    bigDetail,
		"vulnclass": "SSTI",
		"severity":  "high",
	}, 8, "confirmed", "work#1", nil)
	if err != nil {
		t.Fatal(err)
	}

	// Intent linked to origin fact + step1 fact + step1 finding.
	intentID, err := ts.AddIntent(map[string]any{"summary": "Read /flag.txt via SSTI"}, 8, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if err := ts.Link(originID, db.RelDerivedFrom, intentID); err != nil {
		t.Fatal(err)
	}
	if err := ts.Link(step1FactID, db.RelDerivedFrom, intentID); err != nil {
		t.Fatal(err)
	}
	if err := ts.Link(step1FindingID, db.RelDerivedFrom, intentID); err != nil {
		t.Fatal(err)
	}

	env := newDataEnvelope()
	rendered := renderWorkerUpstreamParents(ts, intentID, env)
	if rendered == "" {
		t.Fatal("expected non-empty renderWorkerUpstreamParents")
	}
	if !strings.Contains(rendered, "field=upstream_parents]]") {
		t.Fatalf("expected data envelope framing: %s", rendered)
	}
	if !strings.Contains(rendered, "Discovered SSTI in /render?name=") || !strings.Contains(rendered, "SSTI on /render") {
		t.Fatalf("missing upstream fact/finding summaries: %s", rendered)
	}
	if strings.Contains(rendered, fmt.Sprintf(`"id":%d`, originID)) {
		t.Fatalf("origin fact #%d should have been skipped: %s", originID, rendered)
	}

	// Verify serialized JSON inside envelope is <= 4096 bytes.
	lines := strings.Split(rendered, "\n")
	if len(lines) < 5 {
		t.Fatalf("unexpected envelope format: %q", rendered)
	}
	jsonPayload := lines[len(lines)-2]
	if len(jsonPayload) > workerUpstreamParentsMaxBytes {
		t.Fatalf("upstream_parents JSON len = %d, want <= %d", len(jsonPayload), workerUpstreamParentsMaxBytes)
	}
	if !json.Valid([]byte(jsonPayload)) {
		t.Fatalf("upstream_parents JSON invalid: %s", jsonPayload)
	}

	// Intent derived ONLY from origin fact yields empty string.
	topIntentID, err := ts.AddIntent(map[string]any{"summary": "Initial recon"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if err := ts.Link(originID, db.RelDerivedFrom, topIntentID); err != nil {
		t.Fatal(err)
	}
	if got := renderWorkerUpstreamParents(ts, topIntentID, env); got != "" {
		t.Fatalf("expected empty upstream parents for origin-only intent, got %q", got)
	}
}
