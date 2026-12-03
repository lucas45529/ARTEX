package agent

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmrec"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
)

func TestPlannerSystemCachePrefixAcrossRounds(t *testing.T) {
	staticBody := plannerSystem("capture the flag", "/data", "/data/tasks/1/main")
	const lessons = "- [positive, 2 evidence] check auth bypass on /admin"

	// 1. Without global deferred tools: emits [staticPlannerSystem, dynamicLessons]
	// with DynamicBoundary = 1 so cross-round prompt caching holds despite per-round
	// random nonces in frameLessonsBlock.
	sys1, b1 := assemblePlannerSystem(staticBody, lessons, DeferredInfo{})
	sys2, b2 := assemblePlannerSystem(staticBody, lessons, DeferredInfo{})
	if b1 != 1 || b2 != 1 || len(sys1) != 2 || len(sys2) != 2 {
		t.Fatalf("got (boundary=%d,len=%d) and (%d,%d), want (1,2)", b1, len(sys1), b2, len(sys2))
	}
	if sys1[0] != sys2[0] {
		t.Fatalf("static prefix changed across rounds when lessons are enabled")
	}
	if sys1[1] == sys2[1] {
		t.Fatalf("expected distinct per-round nonces in dynamic lessons segment")
	}
	if !strings.Contains(sys1[1], "field=lessons]]") || !strings.Contains(sys1[1], lessons) {
		t.Fatalf("dynamic segment missing framed lessons: %q", sys1[1])
	}
	if strings.Contains(sys1[0], "field=lessons]]") || strings.Contains(sys1[0], lessons) {
		t.Fatalf("lessons leaked into static prefix")
	}

	m1 := llmrec.MeasureContext(llm.CompletionRequest{System: sys1, DynamicBoundary: b1})
	m2 := llmrec.MeasureContext(llm.CompletionRequest{System: sys2, DynamicBoundary: b2})
	if m1.SystemStaticBytes <= 0 || m1.SystemDynamicBytes <= 0 || m1.SystemStaticBytes != m2.SystemStaticBytes {
		t.Fatalf("unexpected telemetry split: m1=(%d,%d) m2=(%d,%d)",
			m1.SystemStaticBytes, m1.SystemDynamicBytes, m2.SystemStaticBytes, m2.SystemDynamicBytes)
	}

	// 2. With global deferred tools: deferred block stays in static prefix before
	// DynamicBoundary = 2, and lessons stay after DynamicBoundary.
	defWithGlobal := DeferredInfo{GlobalNames: []string{"mcp__demo__scan"}}
	gsys1, gb1 := assemblePlannerSystem(staticBody, lessons, defWithGlobal)
	gsys2, gb2 := assemblePlannerSystem(staticBody, lessons, defWithGlobal)
	if gb1 != 2 || gb2 != 2 || len(gsys1) != 3 || len(gsys2) != 3 {
		t.Fatalf("with global deferred tools got (%d,%d) and (%d,%d), want (2,3)", gb1, len(gsys1), gb2, len(gsys2))
	}
	if gsys1[0] != gsys2[0] || gsys1[1] != gsys2[1] {
		t.Fatalf("static segments changed across rounds with global deferred tools")
	}
	if !strings.Contains(gsys1[2], "field=lessons]]") {
		t.Fatalf("expected lessons in trailing dynamic segment: %q", gsys1[2])
	}

	// 3. Empty lessons preserves exact deferredSystem behavior.
	plainSys, plainBound := assemblePlannerSystem(staticBody, "", defWithGlobal)
	wantSys, wantBound := deferredSystem(staticBody, defWithGlobal)
	if plainBound != wantBound || len(plainSys) != len(wantSys) || plainSys[0] != wantSys[0] || plainSys[1] != wantSys[1] {
		t.Fatalf("empty lessons diverged from deferredSystem")
	}
}

func TestPlannerRoundMaxDurationBudgets(t *testing.T) {
	// Final round gets FinalSettlementBudget (120s) even when deadline is 0 or already expired.
	dur, clamped := plannerRoundMaxDuration(TaskClock{Final: true}, 0)
	if dur != 120*time.Second || !clamped {
		t.Fatalf("final with zero deadline = (%v, %v), want (120s, true)", dur, clamped)
	}
	expired := time.Now().Add(-30 * time.Second).Unix()
	dur, clamped = plannerRoundMaxDuration(TaskClock{Final: true, DeadlineUnix: expired}, 10)
	if dur != 120*time.Second || !clamped {
		t.Fatalf("final with expired deadline = (%v, %v), want (120s, true)", dur, clamped)
	}
	settle := wrapupSettlementForTask("planner", nil, clamped)
	if settle.PromptByReason[harness.ReasonTimeout] == "" {
		t.Fatalf("expected task-timeout prompt on clamped final settlement")
	}

	// Unbounded normal round (maxTurns==0 && DeadlineUnix==0) gets 600s default cap.
	dur, clamped = plannerRoundMaxDuration(TaskClock{}, 0)
	if dur != 600*time.Second || clamped {
		t.Fatalf("unbounded normal round = (%v, %v), want (600s, false)", dur, clamped)
	}

	// Turn-bounded normal round without deadline keeps 0 (no wall-clock cap).
	dur, clamped = plannerRoundMaxDuration(TaskClock{}, 8)
	if dur != 0 || clamped {
		t.Fatalf("turn-bounded normal round = (%v, %v), want (0, false)", dur, clamped)
	}

	// Deadlined non-final round clamps to remaining task time.
	future := time.Now().Add(90 * time.Second).Unix()
	dur, clamped = plannerRoundMaxDuration(TaskClock{DeadlineUnix: future}, 0)
	if !clamped || dur <= 0 || dur > 91*time.Second {
		t.Fatalf("deadlined normal round = (%v, %v), want clamped <= 91s", dur, clamped)
	}

	// Budget wrap-up round gets FinalSettlementBudget (120s) even with expired deadline.
	dur, clamped = plannerRoundMaxDurationFor(TaskClock{DeadlineUnix: expired, Final: false}, 0, true)
	if dur != 120*time.Second || !clamped {
		t.Fatalf("budget wrapup with expired deadline = (%v, %v), want (120s, true)", dur, clamped)
	}
}

func TestPlannerDefaultTemplateContracts(t *testing.T) {
	for _, forbidden := range []string{
		"sites_without_endpoints",
		"upstream intent/finding",
		"which facts/intents it derived from",
	} {
		if strings.Contains(plannerDefaultTmpl, forbidden) {
			t.Fatalf("plannerDefaultTmpl still contains contradictory phrase %q", forbidden)
		}
	}

	for _, required := range []string{
		"only fact or finding IDs are valid",
		"never pass intent, goal, or hint IDs",
		"surface/scope",
		"knowledge_lookup",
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
		if !strings.Contains(plannerDefaultTmpl, required) {
			t.Fatalf("plannerDefaultTmpl missing required guidance %q", required)
		}
	}

	rendered := plannerSystem("audit example.com", "/data", "/work")
	if !strings.Contains(rendered, "audit example.com") || !strings.Contains(rendered, "Intermediate artifact output rules") {
		t.Fatalf("plannerSystem output incomplete")
	}
}

func factNodeForTest(id int64, subtype, summary string) *db.Node {
	payload, _ := json.Marshal(map[string]any{
		"subtype": subtype,
		"summary": summary,
	})
	return &db.Node{ID: id, Kind: db.KindFact, State: "confirmed", Payload: payload}
}

func TestFactOnlyClassification(t *testing.T) {
	for _, sub := range []string{
		db.FactSubtypeGateConstant,
		db.FactSubtypeDiscoveryCoverage,
		db.FactSubtypeHypothesis,
		db.FactSubtypeCapability,
		db.FactSubtypeTargetFingerprint,
	} {
		if !isFactOnlyExcludedSubtype(sub) {
			t.Fatalf("expected subtype %q excluded", sub)
		}
		if isExploitLeadFact(factNodeForTest(1, sub, "Confirmed SQLi exploit")) {
			t.Fatalf("excluded subtype %q must never classify as exploit lead", sub)
		}
	}

	negatives := []string{
		"Tested /search?q= for SQLi; not injectable",
		"Endpoint /api/admin is not vulnerable to auth bypass",
		"Port 22 closed/filtered on target",
		"Tested XSS on comment field — properly escaped",
		"Tested /api/profile: clean",
	}
	for _, s := range negatives {
		if isExploitLeadFact(factNodeForTest(2, "", s)) {
			t.Fatalf("negative fact %q misclassified as exploit lead", s)
		}
	}

	recon := []string{
		"Discovered /api/v1/users endpoint returning 200 OK",
		"Fingerprint: Nginx 1.24 with Vue frontend",
		"Enumerated 14 subdomains under example.com",
	}
	for _, s := range recon {
		if isExploitLeadFact(factNodeForTest(3, "", s)) {
			t.Fatalf("pure recon fact %q misclassified as exploit lead", s)
		}
	}

	leads := []string{
		"X is injectable via union SQL injection on id parameter",
		"Confirmed reflected XSS in /search q parameter",
		"IDOR on /api/orders/{id} exposes other tenants' invoices",
		"Leaked admin API key in /static/app.js",
		"Auth bypass via X-Original-URL header on /admin",
	}
	for _, s := range leads {
		if !isExploitLeadFact(factNodeForTest(4, "", s)) {
			t.Fatalf("exploit-lead fact %q failed to classify as exploit lead", s)
		}
	}
}

func TestFactOnlyFilterBoundsAndWindow(t *testing.T) {
	rows := []db.FactOnlyIntent{
		{IntentID: 101, Summary: "check gate constant route", Facts: 1},
		{IntentID: 102, Summary: "run discovery coverage", Facts: 1},
		{IntentID: 103, Summary: "pure recon endpoint discovery", Facts: 1},
		{IntentID: 104, Summary: "negative sqli probe", Facts: 1},
		{IntentID: 105, Summary: "unacked sqli exploit lead", Facts: 1},
		{IntentID: 106, Summary: "acked sqli exploit lead", Facts: 1},
		{IntentID: 107, Summary: "cold-digest covered recon", Facts: 1},
	}

	factsByID := map[int64]*db.Node{
		201: factNodeForTest(201, db.FactSubtypeGateConstant, "Recorded gate_constant HTTP 403"),
		202: factNodeForTest(202, db.FactSubtypeDiscoveryCoverage, "Discovery quality coverage complete"),
		203: factNodeForTest(203, "", "Discovered /api/v1/health endpoint"),
		204: factNodeForTest(204, "", "Tested /search for SQLi; not injectable"),
		205: factNodeForTest(205, "", "Confirmed SQLi on /login username parameter"),
		206: factNodeForTest(206, "", "Confirmed IDOR on /api/users/{id}"),
		207: factNodeForTest(207, "", "Discovered /static/robots.txt"),
	}
	yields := map[int64][]int64{
		101: {201},
		102: {202},
		103: {203},
		104: {204},
		105: {205},
		106: {206},
		107: {207},
	}
	acked := map[int64]bool{206: true}
	covered := map[int64]int64{107: 900}

	p := NewPlanner(nil, "m", t.TempDir(), nil, 0, 0)
	runRound := func(dbRound int64, stamps map[int64]*int64) []int64 {
		r := p.advanceRound(42)
		got := filterFactOnlyIntents(rows, yields, factsByID, acked, covered, dbRound, stamps, r, func(id int64) bool {
			return p.checkAndMarkFactOnlyWindow(42, id, r, factOnlyRoundWindow)
		})
		ids := make([]int64, len(got))
		for i, item := range got {
			ids[i] = item.IntentID
		}
		return ids
	}

	// Round 1: gate_constant (101), discovery_coverage (102), acked (106), and
	// digest-covered (107) are excluded immediately. Recon (103), negative (104),
	// and unacked exploit lead (105) surface.
	got1 := runRound(0, nil)
	if len(got1) != 3 || got1[0] != 103 || got1[1] != 104 || got1[2] != 105 {
		t.Fatalf("round 1 = %v, want [103 104 105]", got1)
	}

	// Round 2: recon & negative still within 2-round window.
	got2 := runRound(0, nil)
	if len(got2) != 3 || got2[0] != 103 || got2[1] != 104 || got2[2] != 105 {
		t.Fatalf("round 2 = %v, want [103 104 105]", got2)
	}

	// Round 3: pure recon (103) and negative (104) drop out; only unacked exploit
	// lead (105) persists.
	got3 := runRound(0, nil)
	if len(got3) != 1 || got3[0] != 105 {
		t.Fatalf("round 3 = %v, want [105]", got3)
	}

	// DB cold_since_round fallback (fresh Planner after restart, dbRound=3, stamp=1):
	// recon/negative older than 2 DB rounds drop out even on a brand-new Planner.
	fresh := NewPlanner(nil, "m", t.TempDir(), nil, 0, 0)
	stamp1 := int64(1)
	stamps := map[int64]*int64{103: &stamp1, 104: &stamp1, 105: &stamp1}
	rFresh := fresh.advanceRound(42)
	gotFresh := filterFactOnlyIntents(rows, yields, factsByID, acked, covered, 3, stamps, rFresh, func(id int64) bool {
		return fresh.checkAndMarkFactOnlyWindow(42, id, rFresh, factOnlyRoundWindow)
	})
	if len(gotFresh) != 1 || gotFresh[0].IntentID != 105 {
		t.Fatalf("fresh planner with dbRound=3, stamp=1 got %+v, want only intent 105", gotFresh)
	}

	// Once exploit lead 205 is acknowledged, nothing remains.
	acked[205] = true
	gotAcked := runRound(0, nil)
	if len(gotAcked) != 0 {
		t.Fatalf("after acknowledging exploit lead, got %v, want empty", gotAcked)
	}

	// Nil store degrades safely to empty string.
	if s := factOnlyBlock(nil, newDataEnvelope()); s != "" {
		t.Fatalf("expected empty string for nil store, got %q", s)
	}
}
