package agent

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/llmrec"
	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
)

// TestHarnessCachePrefixStability verifies that sibling workers and planner
// rounds share an identical static prompt prefix (even with RSI lessons set),
// eliminating cross-worker and cross-round KV-cache invalidation.
func TestHarnessCachePrefixStability(t *testing.T) {
	t.Setenv(CachePrefixEnv, "") // default must be ON
	if !cachePrefixEnabled() {
		t.Fatal("expected ARTEX_CACHE_PREFIX default to be ON")
	}

	const lessons = "- [positive, 3 evidence] check /api/BasketItems mass assignment"
	const constraints = "\n\n[Operation constraints]: Stay strictly inside target host."

	s1, d1 := workerTaskSystemParts("127.0.0.1:8788", "/tmp/ca.pem", "/data", "/data/tasks/7/i101", constraints)
	s2, d2 := workerTaskSystemParts("127.0.0.1:8788", "/tmp/ca.pem", "/data", "/data/tasks/7/i102", constraints)
	d1 = appendPromptBlock(d1, frameLessonsBlockForTask(lessons, 7))
	d2 = appendPromptBlock(d2, frameLessonsBlockForTask(lessons, 7))
	d1 = appendPromptBlock(d1, renderIntentTask(&db.Node{ID: 101, Payload: json.RawMessage(`{"summary":"Test IDOR on /rest/basket"}`)}))
	d2 = appendPromptBlock(d2, renderIntentTask(&db.Node{ID: 102, Payload: json.RawMessage(`{"summary":"Test SQLi on /rest/user/login"}`)}))

	def := DeferredInfo{
		FindingGuidance: "\n\n[Guidance]: verify PoCs.",
		SkillIndex:      "\n\n[Skills]: api-recon, codeaudit",
		GlobalNames:     []string{"mcp__browser__navigate"},
	}
	sys1, b1 := assembleWorkerStableSystem(s1, d1, def, true)
	sys2, b2 := assembleWorkerStableSystem(s2, d2, def, true)

	if b1 <= 0 || b1 != b2 {
		t.Fatalf("unexpected worker boundaries b1=%d b2=%d", b1, b2)
	}
	if len(sys1) <= b1 || len(sys2) <= b2 {
		t.Fatalf("expected dynamic segment past boundary: len1=%d b1=%d", len(sys1), b1)
	}
	for i := 0; i < b1; i++ {
		if sys1[i] != sys2[i] {
			t.Fatalf("worker static prefix segment %d diverged across sibling intents", i)
		}
	}

	// Deterministic task-scoped lessons envelope must also stay identical across rounds.
	l1 := frameLessonsBlockForTask(lessons, 7)
	l2 := frameLessonsBlockForTask(lessons, 7)
	if l1 == "" || l1 != l2 {
		t.Fatalf("expected identical task-scoped lessons frame across calls")
	}

	// Planner static prefix remains identical across rounds.
	pStatic := plannerSystem("Assess target", "/data", "/data/tasks/7/main") + constraints
	ps1, pb1 := assemblePlannerSystem(pStatic, lessons, DeferredInfo{})
	ps2, pb2 := assemblePlannerSystem(pStatic, lessons, DeferredInfo{})
	if pb1 != 1 || pb2 != 1 || ps1[0] != ps2[0] {
		t.Fatalf("planner static prefix changed across rounds")
	}
	m := llmrec.MeasureContext(llm.CompletionRequest{System: sys1, DynamicBoundary: b1})
	t.Logf("worker_prefix static_bytes=%d dynamic_bytes=%d static_ratio=%.1f%%",
		m.SystemStaticBytes, m.SystemDynamicBytes,
		float64(m.SystemStaticBytes)*100/float64(m.SystemStaticBytes+m.SystemDynamicBytes))
}

// TestHarnessLaunchContextReduction measures the exact byte savings from
// replacing duplicate renderWorkerTaskBrief with taskBriefOnlySections alongside
// graph_overview.
func TestHarnessLaunchContextReduction(t *testing.T) {
	env := newDataEnvelope()
	goals := make([]map[string]any, 0, 5)
	for i := 1; i <= 5; i++ {
		goals = append(goals, map[string]any{"id": i, "summary": "Verify security posture of endpoint group"})
	}
	intents := make([]map[string]any, 0, 12)
	for i := 1; i <= 12; i++ {
		item := map[string]any{"id": 100 + i, "state": "open", "summary": "Enumerate and test API endpoint family for auth bypass and IDOR"}
		if i == 1 {
			item["state"] = "running"
			item["holder"] = "work#1"
		}
		intents = append(intents, item)
	}
	facts := make([]map[string]any, 0, 5)
	for i := 1; i <= 5; i++ {
		facts = append(facts, map[string]any{"id": 200 + i, "summary": "Observed JSON endpoint /api/v1/users returning 200 OK with pagination"})
	}
	findings := []map[string]any{
		{"id": 301, "severity": "high", "name": "BOLA on /rest/basket/{id}", "summary": "User A can read User B basket"},
	}

	brief := TaskBrief{
		ActiveGoals:           goals,
		OpenAndRunningIntents: intents,
		LeaseStatus:           []intercept.LeaseStatus{{Host: "127.0.0.1:3000", RoutePrefix: "/rest", HolderIntentID: 101}},
		LastFacts:             facts,
		LastFindings:          findings,
	}
	legacy := renderWorkerTaskBrief(brief, env)
	delta := taskBriefOnlySections(brief, env)
	if len(delta) == 0 || len(delta) >= len(legacy) {
		t.Fatalf("expected compact delta < legacy: delta=%d legacy=%d", len(delta), len(legacy))
	}
	savedPct := float64(len(legacy)-len(delta)) * 100 / float64(len(legacy))
	t.Logf("launch_task_brief legacy_bytes=%d delta_bytes=%d saved=%.1f%%", len(legacy), len(delta), savedPct)
}

// TestHarnessGateConstantMultiProbeNoFalseKill verifies that a 10-probe Bash
// loop with 1 breakthrough and 9 rejections never collapses to the single final
// response, and that slow (>=2s) blind probes do not trip fast constant gates.
func TestHarnessGateConstantMultiProbeNoFalseKill(t *testing.T) {
	det := newGateConstantDetector(GateConstantHooks{})
	toolID := "call_multi_1"
	probes := make([]pendingGateProbe, 0, 10)
	var out strings.Builder
	for i := 0; i < 10; i++ {
		probes = append(probes, pendingGateProbe{
			host: "127.0.0.1", path: "/api/items", inputSig: "p=" + string(rune('a'+i)), hasWriteOut: true,
		})
		if i == 2 {
			out.WriteString("HTTP_STATUS:200 SIZE:1420 TIME:0.05\n{\"flag\":\"flag{ok}\"}\n")
		} else {
			out.WriteString("HTTP_STATUS:400 SIZE:32 TIME:0.02\n{\"error\":\"invalid\"}\n")
		}
	}
	det.pending[toolID] = probes
	_, sweep := det.onToolResultMulti(toolID, out.String(), false)
	if sweep {
		t.Fatal("10-probe multi-payload loop with hit at probe #3 falsely triggered sweep abort")
	}

	// Slow blind SQLi probe (2.5s) must sit in a distinct latency bucket from fast rejections.
	for i := 0; i < 9; i++ {
		id := "call_blind_" + string(rune('a'+i))
		det.pending[id] = []pendingGateProbe{{
			host: "127.0.0.1", path: "/rest/login", inputSig: "u=" + string(rune('a'+i)), hasWriteOut: true,
		}}
		delay := "0.02"
		if i == 5 {
			delay = "3.10"
		}
		_, sw := det.onToolResultMulti(id, "HTTP_STATUS:401 SIZE:20 TIME:"+delay+"\nUnauthorized", false)
		if sw {
			t.Fatalf("latency-varying blind probe #%d falsely triggered sweep abort", i)
		}
	}
}

// TestHarnessFindingFingerprintDedup verifies Juice Shop duplicate findings
// collapse while distinct privilege/endpoint findings remain separate.
func TestHarnessFindingFingerprintDedup(t *testing.T) {
	f110 := FindingFingerprint(db.RecordFindingInput{
		AssetIDs:  []int64{42},
		VulnClass: "SQL Injection",
		Name:      "Unauthenticated SQL injection in product search endpoint /rest/products/search?q= leaks credentials",
		Summary:   "GET /rest/products/search?q=a')) UNION SELECT ... leaks users",
		Evidence:  "After optional POST http://juiceshop:3000/rest/user/login check, GET http://juiceshop:3000/rest/products/search?q=x returns SQLite dump",
	})
	f131 := FindingFingerprint(db.RecordFindingInput{
		AssetIDs:  []int64{42},
		VulnClass: "CWE-89",
		Name:      "Unauthenticated UNION-based SQL Injection in GET /rest/products/search (q parameter)",
		Summary:   "Full database exfiltration via GET http://juiceshop:3000/rest/products/search?q=test'",
		Evidence:  "GET http://juiceshop:3000/rest/products/search?q=1'))-- returned password hashes",
	})
	if f110 == "" || f110 != f131 {
		t.Fatalf("expected duplicate search SQLi fingerprints to match: f110=%s f131=%s", f110, f131)
	}

	fLogin := FindingFingerprint(db.RecordFindingInput{
		AssetIDs:  []int64{42},
		VulnClass: "SQL Injection",
		Name:      "SQLi authentication bypass on POST /rest/user/login",
		Summary:   "POST http://juiceshop:3000/rest/user/login email=' OR 1=1-- logs in as admin",
	})
	if fLogin == f110 {
		t.Fatalf("login SQLi must not collide with product search SQLi")
	}
}

// TestHarnessFinalSettlementBudget verifies expired task deadlines receive
// FinalSettlementBudget (120s) instead of clamping to 1s.
func TestHarnessFinalSettlementBudget(t *testing.T) {
	expired := time.Now().Add(-30 * time.Second).Unix()
	dur, clamped := ClampPlannerDuration(TaskClock{DeadlineUnix: expired, Final: true}, 0)
	if !clamped || dur != FinalSettlementBudget {
		t.Fatalf("got (%v, %v), want (%v, true)", dur, clamped, FinalSettlementBudget)
	}
}

func BenchmarkHarnessWorkerLaunchSnapshot(b *testing.B) {
	env := newDataEnvelope()
	brief := TaskBrief{
		ActiveGoals: []map[string]any{{"id": 1, "summary": "Capture flag"}},
		OpenAndRunningIntents: []map[string]any{
			{"id": 11, "state": "running", "holder": "work#1", "summary": "Test SQLi"},
			{"id": 12, "state": "open", "summary": "Test IDOR"},
		},
		LeaseStatus: []intercept.LeaseStatus{{Host: "127.0.0.1:3000", RoutePrefix: "/rest", HolderIntentID: 11}},
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = taskBriefOnlySections(brief, env)
	}
}

func BenchmarkHarnessFindingFingerprint(b *testing.B) {
	in := db.RecordFindingInput{
		VulnClass: "SQL Injection",
		Name:      "SQL injection in /rest/products/search?q=",
		Summary:   "GET /rest/products/search?q=a' UNION SELECT 1,2,3--",
		Evidence:  "HTTP/1.1 200 OK",
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = FindingFingerprint(in)
	}
}

func BenchmarkHarnessSkillRAG(b *testing.B) {
	skills := make([]SkillInfo, 0, 40)
	for i := 0; i < 40; i++ {
		skills = append(skills, SkillInfo{
			Name:        "skill-" + string(rune('a'+i%26)),
			Description: "Pentest workflow for API recon, injection, IDOR, JWT, and SSRF validation.",
		})
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = RankSkillsForQuery(skills, "Test JWT alg:none and IDOR on /rest/basket", SkillListingMaxBytes)
	}
}

func assembleWorkerToolSchemas(ts *ToolSet) []llm.ToolSchema {
	tools := append(ts.WorkerTools(), actool.DefaultTools()...)
	schemas := make([]llm.ToolSchema, 0, len(tools))
	for _, tl := range tools {
		schemas = append(schemas, llm.ToolSchema{
			Name:        tl.Name(),
			Description: tl.Description(),
			InputSchema: tl.InputSchema(),
		})
	}
	return schemas
}

// TestHarnessWorkerToolSchemaBaselineAndBudget measures the serialized schema
// footprint of WorkerTools() + DefaultTools() and guards against unbounded schema
// bloat on every worker turn.
func TestHarnessWorkerToolSchemaBaselineAndBudget(t *testing.T) {
	const maxWorkerToolSchemaBytes = 40 << 10 // 40 KiB budget ceiling over ~32 KiB baseline

	tsx := NewToolSet(nil, "work#1")
	schemas := assembleWorkerToolSchemas(tsx)
	if len(schemas) == 0 {
		t.Fatal("expected non-empty worker tool schemas")
	}

	seen := make(map[string]bool, len(schemas))
	for _, s := range schemas {
		if strings.TrimSpace(s.Name) == "" {
			t.Fatalf("worker tool schema has empty name: %+v", s)
		}
		if strings.TrimSpace(s.Description) == "" {
			t.Fatalf("worker tool %q has empty description", s.Name)
		}
		if s.InputSchema == nil {
			t.Fatalf("worker tool %q has nil InputSchema", s.Name)
		}
		if seen[s.Name] {
			t.Fatalf("duplicate worker tool name %q", s.Name)
		}
		seen[s.Name] = true
	}

	m := llmrec.MeasureContext(llm.CompletionRequest{Tools: schemas})
	if m.ToolCount != len(schemas) {
		t.Fatalf("MeasureContext ToolCount = %d, want %d", m.ToolCount, len(schemas))
	}
	if m.ToolsBytes <= 0 {
		t.Fatalf("MeasureContext ToolsBytes = %d, want > 0", m.ToolsBytes)
	}
	t.Logf("worker_tool_schema tool_count=%d tools_bytes=%d budget_bytes=%d",
		m.ToolCount, m.ToolsBytes, maxWorkerToolSchemaBytes)
	if m.ToolsBytes > maxWorkerToolSchemaBytes {
		t.Fatalf("worker tool schemas exceed budget: got %d bytes, max %d", m.ToolsBytes, maxWorkerToolSchemaBytes)
	}
}

func BenchmarkHarnessWorkerToolAssembly(b *testing.B) {
	tsx := NewToolSet(nil, "work#1")
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		schemas := assembleWorkerToolSchemas(tsx)
		_ = llmrec.MeasureContext(llm.CompletionRequest{Tools: schemas})
	}
}
