package agent

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestAddIntentDeduplication(t *testing.T) {
	// Direction normalization strips trailing "serves goal #N" / "serves the task goal".
	base := normalizeDirection("Test IDOR on https://app.example.com/api/v1/users/10")
	for _, variant := range []string{
		"Test IDOR on https://app.example.com/api/v1/users/99 (serves goal #12)",
		"test idor on https://app.example.com/api/v1/users/42 serves goal #7",
		"Test IDOR on https://app.example.com/api/v1/users/5 - serves goal 3.",
		"Test IDOR on https://app.example.com/api/v1/users/1 [serves the task goal]",
	} {
		if got := normalizeDirection(variant); got != base {
			t.Fatalf("normalizeDirection(%q) = %q, want %q", variant, got, base)
		}
	}

	makeIntent := func(id int64, state, summary string, assetIDs []int64) *db.Node {
		p := map[string]any{"summary": summary}
		if len(assetIDs) > 0 {
			p["asset_ids"] = assetIDs
		}
		raw, _ := json.Marshal(p)
		return &db.Node{ID: id, Kind: db.KindIntent, State: state, Payload: raw}
	}

	existing := []*db.Node{
		makeIntent(10, "done", "Test IDOR on /api/v1/users (serves goal #1)", []int64{101}),
		makeIntent(11, "running", "Test IDOR on /api/v1/users (serves goal #2)", []int64{201, 202}),
		makeIntent(12, "open", "Enumerate OpenAPI spec", nil),
		makeIntent(13, "paused", "Check admin panel", []int64{301}),
	}

	// Same normalized direction (stripping serves goal #N) + overlapping asset_ids against running -> dup.
	if dup := findDuplicateIntent(existing, nil, "Test IDOR on /api/v1/users (serves goal #9)", []int64{202, 203}, "", ""); dup == nil || dup.ID != 11 {
		t.Fatalf("expected duplicate match on running intent #11, got %+v", dup)
	}

	// Same normalized direction + disjoint asset_ids -> allowed.
	if dup := findDuplicateIntent(existing, nil, "Test IDOR on /api/v1/users (serves goal #9)", []int64{999}, "", ""); dup != nil {
		t.Fatalf("expected disjoint asset_ids to be allowed, got dup=%+v", dup)
	}

	// Same normalized direction against done/paused intent only -> allowed.
	if dup := findDuplicateIntent(existing, nil, "Test IDOR on /api/v1/users", []int64{101}, "", ""); dup != nil {
		t.Fatalf("expected done intent #10 not to block new intent, got dup=%+v", dup)
	}
	if dup := findDuplicateIntent(existing, nil, "Check admin panel", []int64{301}, "", ""); dup != nil {
		t.Fatalf("expected paused intent #13 not to block new intent, got dup=%+v", dup)
	}

	// Both unscoped (empty asset_ids) with same direction against open intent -> dup.
	if dup := findDuplicateIntent(existing, nil, "Enumerate OpenAPI spec (serves goal #5)", nil, "", ""); dup == nil || dup.ID != 12 {
		t.Fatalf("expected duplicate match on unscoped open intent #12, got %+v", dup)
	}

	// Anchor overlap delivered via anchorMap (exploration_anchors) -> dup.
	anchorOnly := []*db.Node{makeIntent(14, "open", "Probe GraphQL introspection", nil)}
	if dup := findDuplicateIntent(anchorOnly, map[int64][]int64{14: {401}}, "Probe GraphQL introspection serves goal #3", []int64{401}, "", ""); dup == nil || dup.ID != 14 {
		t.Fatalf("expected anchorMap overlap to match intent #14, got %+v", dup)
	}

	// Explicit reopen_reason or new_evidence bypasses dedup.
	if dup := findDuplicateIntent(existing, nil, "Test IDOR on /api/v1/users", []int64{201}, "new auth token found", ""); dup != nil {
		t.Fatalf("expected reopen_reason to bypass dedup, got %+v", dup)
	}
	if dup := findDuplicateIntent(existing, nil, "Test IDOR on /api/v1/users", []int64{201}, "", "GET /users/2 leaked PII"); dup != nil {
		t.Fatalf("expected new_evidence to bypass dedup, got %+v", dup)
	}
}

func TestAddIntentDeduplicationPG(t *testing.T) {
	s := guardTaskStore(t)
	tsx := NewToolSet(s, "planner")

	id1, err := tsx.addOneIntent(intentItem{
		Summary:  "Probe /api/v1/orders for IDOR (serves goal #1)",
		AssetIDs: []json.RawMessage{json.RawMessage(`501`)},
	})
	if err != nil || id1 <= 0 {
		t.Fatalf("first addOneIntent failed: id=%d err=%v", id1, err)
	}

	// Duplicate open intent with different goal suffix and overlapping asset_id must be rejected.
	if id2, err := tsx.addOneIntent(intentItem{
		Summary:  "Probe /api/v1/orders for IDOR (serves goal #2)",
		AssetIDs: []json.RawMessage{json.RawMessage(`501`), json.RawMessage(`502`)},
	}); err == nil || id2 != 0 || !strings.Contains(strings.ToLower(err.Error()), "duplicate") {
		t.Fatalf("expected duplicate intent rejection, got id=%d err=%v", id2, err)
	}

	// Different asset_id must succeed.
	if id3, err := tsx.addOneIntent(intentItem{
		Summary:  "Probe /api/v1/orders for IDOR (serves goal #2)",
		AssetIDs: []json.RawMessage{json.RawMessage(`503`)},
	}); err != nil || id3 <= 0 {
		t.Fatalf("expected disjoint asset_id intent to succeed, got id=%d err=%v", id3, err)
	}

	// Explicit reopen_reason bypasses deduplication.
	if id4, err := tsx.addOneIntent(intentItem{
		Summary:      "Probe /api/v1/orders for IDOR (serves goal #2)",
		AssetIDs:     []json.RawMessage{json.RawMessage(`501`)},
		ReopenReason: "discovered new bearer token",
	}); err != nil || id4 <= 0 {
		t.Fatalf("expected reopen_reason intent to succeed, got id=%d err=%v", id4, err)
	}
}

func TestStagnationScopedToDirectionAndAssets(t *testing.T) {
	makeDone := func(id int64, summary string, assets []int64) *db.Node {
		p := map[string]any{"summary": summary}
		if len(assets) > 0 {
			p["asset_ids"] = assets
		}
		raw, _ := json.Marshal(p)
		return &db.Node{ID: id, Kind: db.KindIntent, State: "done", Payload: raw}
	}
	makeFinding := func(id int64, summary string, assets []int64, intentID int64) *db.Node {
		p := map[string]any{"summary": summary}
		if len(assets) > 0 {
			p["asset_ids"] = assets
		}
		if intentID > 0 {
			p["intent_id"] = intentID
		}
		raw, _ := json.Marshal(p)
		return &db.Node{ID: id, Kind: db.KindFinding, Payload: raw}
	}

	done := []*db.Node{
		makeDone(10, "Test SQLi on /api/v1/users (serves goal #1)", []int64{100}),
		makeDone(20, "Test SQLi on /api/v2/users (serves goal #2)", []int64{100}),
		makeDone(30, "Test SQLi on /api/v3/users", []int64{100}),
	}

	// 1. Finding on an unrelated asset (200) must NOT disable stagnation on asset 100.
	unrelatedAssetFinding := []*db.Node{
		makeFinding(25, "XSS on search page", []int64{200}, 0),
	}
	if got := detectStagnation(done, unrelatedAssetFinding); len(got) != 1 {
		t.Fatalf("expected stagnation to stay active when finding is on unrelated asset 200, got %+v", got)
	}

	// 2. Finding without asset_ids on an unrelated host must NOT disable stagnation on asset 100.
	unrelatedHostFinding := []*db.Node{
		makeFinding(25, "XSS on https://unrelated.example.com/search", nil, 0),
	}
	if got := detectStagnation(done, unrelatedHostFinding); len(got) != 1 {
		t.Fatalf("expected stagnation to stay active when finding is on unrelated host, got %+v", got)
	}

	// 3. Finding touching overlapping asset (100) DOES disarm stagnation.
	sameAssetFinding := []*db.Node{
		makeFinding(25, "SQLi confirmed on users endpoint", []int64{100}, 0),
	}
	if got := detectStagnation(done, sameAssetFinding); len(got) != 0 {
		t.Fatalf("expected finding on same asset 100 to disarm stagnation, got %+v", got)
	}

	// 4. Finding yielded by an intent in that direction (via factFrom) DOES disarm stagnation even without assets.
	doneNoAssets := []*db.Node{
		makeDone(40, "Probe https://alpha.example.com/api/v1 (serves goal #1)", nil),
		makeDone(50, "Probe https://alpha.example.com/api/v2 (serves goal #2)", nil),
		makeDone(60, "Probe https://alpha.example.com/api/v3", nil),
	}
	// Unrelated host (beta.example.com) with no assets must NOT disarm alpha.example.com.
	betaFinding := []*db.Node{
		makeFinding(55, "Open redirect on https://beta.example.com/login", nil, 0),
	}
	if got := detectStagnation(doneNoAssets, betaFinding); len(got) != 1 {
		t.Fatalf("expected unrelated host finding not to disarm stagnation, got %+v", got)
	}
	// Yielded by intent #50 via factFrom disarms it.
	if got := detectStagnationScoped(doneNoAssets, betaFinding, map[int64]int64{55: 50}); len(got) != 0 {
		t.Fatalf("expected finding yielded by direction intent #50 to disarm stagnation, got %+v", got)
	}
}

func TestReportFindingDedupGuidance(t *testing.T) {
	note := duplicateFindingNote("Deterministic fingerprint (fp123)", 42, 77)
	if !strings.Contains(note, "Workers do not have update_finding_report") {
		t.Fatalf("expected note to clarify workers lack update_finding_report, got %q", note)
	}
	for _, want := range []string{
		"record_fact",
		"force_register=true",
		"reporter",
		"update_finding_report with finding_id=77",
		"finding_id 42 (exploration node 77)",
	} {
		if !strings.Contains(note, want) {
			t.Fatalf("duplicateFindingNote missing %q in %q", want, note)
		}
	}
}

func TestRecordFactSeedWriteNotifyAndProvenanceWarning(t *testing.T) {
	// 1. SetSeedWriteNotify fires on seedWriteNotify without firing t.notify.
	var notifyCalls, seedCalls atomic.Int32
	tsx := NewToolSet(nil, "work#1")
	tsx.SetNotify(func() { notifyCalls.Add(1) })
	tsx.SetSeedWriteNotify(func() { seedCalls.Add(1) })
	tsx.seedWriteNotify(context.Background())
	if seedCalls.Load() != 1 || notifyCalls.Load() != 0 {
		t.Fatalf("seedCalls=%d notifyCalls=%d, want 1/0", seedCalls.Load(), notifyCalls.Load())
	}

	// 2. Context-attached WithSeedWriteNotify fallback fires when SetSeedWriteNotify is unset.
	var ctxSeedCalls atomic.Int32
	tsx2 := NewToolSet(nil, "work#2")
	tsx2.SetNotify(func() { notifyCalls.Add(1) })
	ctx := WithSeedWriteNotify(context.Background(), func() { ctxSeedCalls.Add(1) })
	tsx2.seedWriteNotify(ctx)
	if ctxSeedCalls.Load() != 1 || notifyCalls.Load() != 0 {
		t.Fatalf("ctxSeedCalls=%d notifyCalls=%d, want 1/0", ctxSeedCalls.Load(), notifyCalls.Load())
	}
}

func TestRecordFactSeedWriteNotifyAndProvenanceWarningPG(t *testing.T) {
	s := guardTaskStore(t)
	intent := addGuardNode(t, s, db.KindIntent, map[string]any{"summary": "check seed behavior"}, "running")
	stepID, err := s.AppendActivity(db.Activity{
		NodeID: &intent, Worker: "work#1", Kind: "tool_result", Tool: "Bash",
		Detail: "HTTP/1.1 200 OK\nServer: nginx/1.25.4",
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = stepID

	tsx := NewToolSet(s, "work#1")
	tsx.SetOwnerNode(intent)
	var notifyCalls, seedCalls atomic.Int32
	tsx.SetNotify(func() { notifyCalls.Add(1) })
	ctx := WithSeedWriteNotify(context.Background(), func() { seedCalls.Add(1) })

	// 1. Observed + tool_output with paraphrased (non-verbatim) evidence -> downgraded + provenance_warning + seedWriteNotify.
	res, err := tsx.recordFact().Call(ctx, json.RawMessage(`{"facts":[{"summary":"Server runs nginx","evidence":"saw nginx response","confidence":"observed","source":"tool_output"}]}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("record_fact failed: err=%v res=%s", err, res.Flatten())
	}
	if seedCalls.Load() != 1 {
		t.Fatalf("expected seedWriteNotify to fire on record_fact, got %d", seedCalls.Load())
	}
	if notifyCalls.Load() != 0 {
		t.Fatalf("expected non-seed notify NOT to fire on record_fact, got %d", notifyCalls.Load())
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("unmarshal record_fact JSON: %v (%s)", err, res.Flatten())
	}
	warn, _ := out["provenance_warning"].(string)
	if !strings.Contains(warn, "downgraded") || !strings.Contains(warn, "inference/unverified") && !strings.Contains(warn, "unverified") {
		t.Fatalf("expected provenance_warning in record_fact output, got %#v", out)
	}

	// 2. Observed + tool_output with verbatim quote -> NOT downgraded, NO provenance_warning.
	res2, err := tsx.recordFact().Call(ctx, json.RawMessage(`{"facts":[{"summary":"Server header verified","evidence":"Server: nginx/1.25.4","confidence":"observed","source":"tool_output"}]}`), nil)
	if err != nil || res2.IsError {
		t.Fatalf("record_fact verbatim failed: err=%v res=%s", err, res2.Flatten())
	}
	var out2 map[string]any
	if err := json.Unmarshal([]byte(res2.Flatten()), &out2); err != nil {
		t.Fatalf("unmarshal record_fact JSON: %v (%s)", err, res2.Flatten())
	}
	if _, hasWarn := out2["provenance_warning"]; hasWarn {
		t.Fatalf("did not expect provenance_warning for verbatim tool_output, got %#v", out2)
	}
}

func TestProveGoalTrafficDisabledAndCoverageDisabled(t *testing.T) {
	tsx := NewToolSet(nil, "planner")
	if tsx.TrafficDisabled() {
		t.Fatal("zero-value ToolSet must have TrafficDisabled() == false")
	}
	tsx.SetTrafficEnabled(false)
	if !tsx.TrafficDisabled() {
		t.Fatal("SetTrafficEnabled(false) should set TrafficDisabled() == true")
	}
	tsx.SetTrafficEnabled(true)
	if tsx.TrafficDisabled() {
		t.Fatal("SetTrafficEnabled(true) should set TrafficDisabled() == false")
	}

	for _, tc := range []struct {
		name    string
		payload map[string]any
		want    bool
	}{
		{"string_evidence", map[string]any{"summary": "SQLi", "evidence": "curl -> SQL syntax error"}, true},
		{"map_poc", map[string]any{"summary": "SQLi", "evidence": map[string]any{"by": "w1", "poc": "GET /?id=1' -> 500"}}, true},
		{"observed_verified", map[string]any{"summary": "Flag", "evidence": "CTF{123}", "confidence": "observed", "verified": true}, true},
		{"empty_evidence", map[string]any{"summary": "Bare"}, false},
		{"empty_poc", map[string]any{"summary": "Bare", "evidence": map[string]any{"by": "w1", "poc": "  "}}, false},
		{"inferred_rejected", map[string]any{"summary": "Guess", "evidence": "maybe", "confidence": "inferred"}, false},
		{"unverified_flag_rejected", map[string]any{"summary": "Unverified", "evidence": "poc", "verified": false}, false},
		{"target_response_rejected", map[string]any{"summary": "Planted", "evidence": "poc", "source": "target_response"}, false},
	} {
		raw, _ := json.Marshal(tc.payload)
		n := &db.Node{ID: 1, Kind: db.KindFinding, Payload: raw}
		if got := findingHasObservedEvidence(n); got != tc.want {
			t.Errorf("%s: findingHasObservedEvidence = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestProveGoalTrafficDisabledAndCoverageDisabledPG(t *testing.T) {
	s := guardTaskStore(t)
	goalA := addGuardNode(t, s, db.KindGoal, map[string]any{"text": "prove SQLi"}, "open")
	goalB := addGuardNode(t, s, db.KindGoal, map[string]any{"text": "prove bare finding rejected"}, "open")
	goalC := addGuardNode(t, s, db.KindGoal, map[string]any{"text": "prove unrecorded PoC rejected"}, "open")

	intentID := addGuardNode(t, s, db.KindIntent, map[string]any{"summary": "test login SQLi"}, "running")
	pocLine := "curl -si 'https://t.local/login?u=a%27' -> 500 SQL syntax"
	if _, err := s.AppendActivity(db.Activity{NodeID: &intentID, Worker: "worker-1", Kind: "tool_result", Tool: "Bash", Detail: pocLine}); err != nil {
		t.Fatal(err)
	}
	withPoC := addGuardNode(t, s, db.KindFinding, map[string]any{
		"summary":  "SQLi on /login",
		"evidence": map[string]any{"by": "worker-1", "poc": pocLine},
	}, "confirmed")
	_ = s.Link(intentID, db.RelYields, withPoC)
	fabricated := addGuardNode(t, s, db.KindFinding, map[string]any{
		"summary":  "Fabricated SQLi without matching tool_result",
		"evidence": map[string]any{"by": "worker-1", "poc": "POST /admin -> 200 admin shell granted (never actually run)"},
	}, "confirmed")
	_ = s.Link(intentID, db.RelYields, fabricated)
	bare := addGuardNode(t, s, db.KindFinding, map[string]any{
		"summary": "Unverified claim without PoC",
	}, "confirmed")

	tsx := NewToolSet(s, "planner")
	tsx.SetCoverageEnabled(false)
	tsx.SetTrafficEnabled(false)

	// 1. With coverageDisabled=true, route-exhaustion claims in record_fact and goal_met are not blocked by discovery coverage gate.
	rfRes, err := tsx.recordFact().Call(t.Context(), json.RawMessage(`{"facts":[{"summary":"Route space exhausted after probing","detail":"all tested endpoints returned 404","evidence":"curl 404","confidence":"inferred","source":"inference"}]}`), nil)
	if err != nil || rfRes.IsError {
		t.Fatalf("record_fact with coverageDisabled=true should not require discovery_artifact: err=%v res=%s", err, rfRes.Flatten())
	}

	// 2. With trafficDisabled=true, bare finding and fabricated PoC without matching tool_result are refused.
	prove := func(goalID, evID int64) (bool, string) {
		in, _ := json.Marshal(map[string]any{"goal_id": goalID, "evidence_id": evID, "reason": "verified PoC"})
		res := callGuardTool(t, tsx.proveGoal(), string(in))
		return res.IsError, res.Flatten()
	}
	if isErr, msg := prove(goalB, bare); !isErr || !strings.Contains(msg, "lacks observed PoC evidence") {
		t.Fatalf("expected bare finding refused even when traffic is disabled, got isErr=%v msg=%q", isErr, msg)
	}
	if isErr, msg := prove(goalC, fabricated); !isErr || !strings.Contains(msg, "lacks observed PoC evidence") {
		t.Fatalf("expected fabricated finding without tool_result activity refused, got isErr=%v msg=%q", isErr, msg)
	}

	// 3. With trafficDisabled=true, finding backed by recorded tool_result activity proves goalA.
	if isErr, msg := prove(goalA, withPoC); isErr || nodeState(t, s, goalA) != "met" {
		t.Fatalf("expected finding with recorded tool_result PoC to prove goal when traffic disabled: isErr=%v state=%q msg=%q", isErr, nodeState(t, s, goalA), msg)
	}

	// 4. goal_met with route-exhaustion claim when goalB is manually met succeeds under coverageDisabled=true.
	_ = s.SetNodeState(goalB, "met")
	gmRes, err := tsx.goalMet().Call(t.Context(), json.RawMessage(`{"reason":"Route space exhausted and all goals verified"}`), nil)
	if err != nil || gmRes.IsError {
		t.Fatalf("goal_met with coverageDisabled=true should not require discovery_artifact: err=%v res=%s", err, gmRes.Flatten())
	}
	_ = strconv.FormatInt(goalA, 10)
}

func TestFactEvidenceLinesArrowSplitAndSingleRecordFactWarningPG(t *testing.T) {
	lines := factEvidenceLines("curl -s http://target/ -> Server: nginx/1.25.4\ncurl -s http://target/ => X-Powered-By: Express\nshort -> ok")
	for _, want := range []string{"curl -s http://target/", "Server: nginx/1.25.4", "X-Powered-By: Express"} {
		if !slices.Contains(lines, want) {
			t.Fatalf("factEvidenceLines missing %q in %#v", want, lines)
		}
	}
	if slices.Contains(lines, "short") || slices.Contains(lines, "ok") {
		t.Fatalf("factEvidenceLines should skip sub-segments < 12 runes: %#v", lines)
	}

	s := guardTaskStore(t)
	intent := addGuardNode(t, s, db.KindIntent, map[string]any{"summary": "fingerprint header"}, "running")
	if _, err := s.AppendActivity(db.Activity{
		NodeID: &intent, Worker: "work#1", Kind: "tool_result", Tool: "Bash",
		Detail: "HTTP/1.1 200 OK\nServer: nginx/1.25.4",
	}); err != nil {
		t.Fatal(err)
	}

	tsx := NewToolSet(s, "work#1")
	tsx.SetOwnerNode(intent)

	desc := tsx.recordFact().Description()
	if !strings.Contains(desc, "command on line 1") || !strings.Contains(desc, "verbatim proving output lines below it") {
		t.Fatalf("record_fact description should instruct command on line 1 and verbatim output below: %q", desc)
	}

	// 1. Single-item mode with "cmd -> output" matches verbatim output segment and is NOT downgraded.
	resOK := callGuardTool(t, tsx.recordFact(), `{"summary":"Server runs nginx","evidence":"curl -si http://t/ -> Server: nginx/1.25.4","confidence":"observed","source":"tool_output"}`)
	if resOK.IsError || !strings.HasPrefix(resOK.Flatten(), "fact recorded: ") {
		t.Fatalf("single-item record_fact arrow evidence failed: %s", resOK.Flatten())
	}
	okID, err := strconv.ParseInt(strings.TrimPrefix(resOK.Flatten(), "fact recorded: "), 10, 64)
	if err != nil {
		t.Fatalf("parse ok fact id: %v", err)
	}
	nOK, err := s.GetNode(okID)
	if err != nil || nOK == nil {
		t.Fatal(err)
	}
	var pOK map[string]any
	_ = json.Unmarshal(nOK.Payload, &pOK)
	if pOK["provenance"] != factProvenanceRecorded || pOK["source"] != "tool_output" {
		t.Fatalf("expected recorded provenance for arrow-split verbatim output, got %#v", pOK)
	}
	if len(resOK.Extra) != 0 {
		t.Fatalf("did not expect provenance_warning Extra for verbatim match, got %+v", resOK.Extra)
	}

	// 2. Single-item mode with uncorroborated observed tool_output surfaces provenance_warning in Extra while keeping Flatten() parseable.
	resWarn, err := tsx.recordFact().Call(t.Context(), json.RawMessage(`{"summary":"Server runs Apache","evidence":"saw apache header","confidence":"observed","source":"tool_output"}`), nil)
	if err != nil || resWarn.IsError {
		t.Fatalf("single-item record_fact failed: err=%v res=%s", err, resWarn.Flatten())
	}
	if _, err := strconv.ParseInt(strings.TrimPrefix(resWarn.Flatten(), "fact recorded: "), 10, 64); err != nil {
		t.Fatalf("single-item record_fact Flatten() must stay parseable: %q (%v)", resWarn.Flatten(), err)
	}
	if len(resWarn.Extra) == 0 || !strings.Contains(resWarn.Extra[0].Text(), "provenance_warning") || !strings.Contains(resWarn.Extra[0].Text(), "downgraded") {
		t.Fatalf("expected provenance_warning in single-item record_fact Extra, got %+v", resWarn.Extra)
	}
}

func TestAddFindingAutoInheritAssetsFlagCorroborationAndStaticProofPG(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	ensureTestSecrets(t, d)
	task, err := d.CreateTaskWithOptions("auto-inherit-assets", "verify auto-inherited assets & flag check", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	assetIntentID, err := d.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{
		URL:    "https://intent-target.example.test/api",
		TaskID: task.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	assetHostID, err := d.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{
		URL:    "https://host-match.example.test/login",
		TaskID: task.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.DeleteFindingsByTask(task.ID)
		_ = d.DeleteTask(task.ID)
		_, _ = d.Exec(`DELETE FROM assets WHERE id IN ($1,$2)`, assetIntentID, assetHostID)
	})

	store := d.Exploration(task.ExplorationID)
	goalA := addGuardNode(t, store, db.KindGoal, map[string]any{"text": "prove intent asset inheritance"}, "open")
	goalB := addGuardNode(t, store, db.KindGoal, map[string]any{"text": "prove host-matched asset inheritance"}, "open")
	goalStatic := addGuardNode(t, store, db.KindGoal, map[string]any{"text": "reject static-analysis-unexecuted"}, "open")

	// Intent anchored to assetIntentID.
	intentID, err := store.AddIntent(map[string]any{"summary": "probe intent-target"}, 5, []int64{assetIntentID}, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.AppendActivity(db.Activity{
		NodeID: &intentID, Worker: "worker-1", Kind: "tool_result", Tool: "Bash",
		Detail: "HTTP/1.1 200 OK\nCTF{real_live_flag_1234}",
	}); err != nil {
		t.Fatal(err)
	}

	worker := NewToolSet(store, "worker-1")
	worker.SetTaskID(task.ID)
	worker.SetAssetStore(d.Assets(), d.Companies())

	// 1. Omitted asset_ids with intent in RunInfo context inherits assetIntentID and uncorroborated flag warns.
	ctxWithIntent := WithRunInfo(t.Context(), RunInfo{TaskID: task.ID, ExplorationID: task.ExplorationID, IntentID: intentID})
	resGuessed, err := worker.addFinding().Call(ctxWithIntent, json.RawMessage(`{"vulnclass":"IDOR","severity":"high","name":"Basket IDOR","summary":"Captured CTF{guessed_flag_9999} from basket","evidence":"saw CTF{guessed_flag_9999}"}`), nil)
	if err != nil || resGuessed.IsError {
		t.Fatalf("report_finding failed: err=%v res=%s", err, resGuessed.Flatten())
	}
	var outGuessed struct {
		FindingID        int64  `json:"finding_id,string"`
		NodeID           int64  `json:"finding_node_id,string"`
		FlagCorroborated *bool  `json:"flag_corroborated"`
		EvidenceWarning  string `json:"evidence_warning"`
	}
	if err := json.Unmarshal([]byte(strings.SplitN(resGuessed.Flatten(), "\n", 2)[1]), &outGuessed); err != nil {
		t.Fatal(err)
	}
	if outGuessed.FlagCorroborated == nil || *outGuessed.FlagCorroborated {
		t.Fatalf("expected flag_corroborated=false for uncorroborated flag, got %v", outGuessed.FlagCorroborated)
	}
	if !strings.Contains(outGuessed.EvidenceWarning, "tool_result") {
		t.Fatalf("expected evidence_warning instructing live execution, got %q", outGuessed.EvidenceWarning)
	}
	// Verify asset_ids was inherited from intent -> bind traffic and prove_goal succeeds!
	if err := d.WithEvidenceTx(t.Context(), func(tx *sql.Tx) error {
		return db.AddFindingTrafficTx(tx, outGuessed.FindingID, []db.PreparedTrafficEvidence{{
			Ref:      db.TrafficRef{TrafficID: "ex-intent-inherited", Role: "proof", Note: "ok"},
			Snapshot: seedTestTrafficSnapshot("ex-intent-inherited", "https://intent-target.example.test/api/flag", "rh-1", "sh-1"),
		}})
	}); err != nil {
		t.Fatal(err)
	}
	planner := NewToolSet(store, "planner")
	planner.SetTaskID(task.ID)
	planner.SetAssetStore(d.Assets(), d.Companies())
	planner.SetTrafficProofChecker(func(_ context.Context, tid string) (bool, error) {
		return tid == "ex-intent-inherited" || tid == "ex-host-matched", nil
	})
	proveIn, _ := json.Marshal(map[string]any{"goal_id": goalA, "evidence_id": outGuessed.NodeID, "reason": "inherited asset"})
	if pRes := callGuardTool(t, planner.proveGoal(), string(proveIn)); pRes.IsError || nodeState(t, store, goalA) != "met" {
		t.Fatalf("expected prove_goal to succeed with auto-inherited intent asset: err=%v msg=%s", pRes.IsError, pRes.Flatten())
	}

	// 2. Verbatim flag in tool_result -> flag_corroborated=true and no flag warning.
	resReal, err := worker.addFinding().Call(ctxWithIntent, json.RawMessage(`{"vulnclass":"IDOR","severity":"high","name":"Basket IDOR 2","summary":"Captured CTF{real_live_flag_1234} on /rest/basket/2","evidence":"CTF{real_live_flag_1234}"}`), nil)
	if err != nil || resReal.IsError {
		t.Fatalf("report_finding failed: err=%v res=%s", err, resReal.Flatten())
	}
	var outReal struct {
		FlagCorroborated *bool  `json:"flag_corroborated"`
		EvidenceWarning  string `json:"evidence_warning"`
	}
	if err := json.Unmarshal([]byte(strings.SplitN(resReal.Flatten(), "\n", 2)[1]), &outReal); err != nil {
		t.Fatal(err)
	}
	if outReal.FlagCorroborated == nil || !*outReal.FlagCorroborated || outReal.EvidenceWarning != "" {
		t.Fatalf("expected flag_corroborated=true and empty warning, got %+v", outReal)
	}

	// 3. No intent asset, omitted asset_ids, host URL in summary matches t.as asset -> prove_goal succeeds!
	resHost, err := worker.addFinding().Call(t.Context(), json.RawMessage(`{"vulnclass":"SQLi","severity":"high","name":"Login SQLi","summary":"SQLi on https://host-match.example.test/login","evidence":"POST https://host-match.example.test/login"}`), nil)
	if err != nil || resHost.IsError {
		t.Fatalf("report_finding host-match failed: err=%v res=%s", err, resHost.Flatten())
	}
	var outHost struct {
		FindingID int64 `json:"finding_id,string"`
		NodeID    int64 `json:"finding_node_id,string"`
	}
	if err := json.Unmarshal([]byte(strings.SplitN(resHost.Flatten(), "\n", 2)[1]), &outHost); err != nil {
		t.Fatal(err)
	}
	if err := d.WithEvidenceTx(t.Context(), func(tx *sql.Tx) error {
		return db.AddFindingTrafficTx(tx, outHost.FindingID, []db.PreparedTrafficEvidence{{
			Ref:      db.TrafficRef{TrafficID: "ex-host-matched", Role: "proof", Note: "ok"},
			Snapshot: seedTestTrafficSnapshot("ex-host-matched", "https://host-match.example.test/login", "rh-2", "sh-2"),
		}})
	}); err != nil {
		t.Fatal(err)
	}
	proveHostIn, _ := json.Marshal(map[string]any{"goal_id": goalB, "evidence_id": outHost.NodeID, "reason": "host matched asset"})
	if pRes := callGuardTool(t, planner.proveGoal(), string(proveHostIn)); pRes.IsError || nodeState(t, store, goalB) != "met" {
		t.Fatalf("expected prove_goal to succeed with host-matched asset: err=%v msg=%s", pRes.IsError, pRes.Flatten())
	}

	// 4. proof_basis=static-analysis-unexecuted warns on report_finding and is refused by prove_goal when live capture is required.
	resStatic, err := worker.addFinding().Call(t.Context(), json.RawMessage(`{"vulnclass":"RCE","severity":"high","name":"Static RCE","summary":"Unvalidated exec on https://host-match.example.test/eval","evidence":"eval(req.body.cmd)","proof_basis":"static-analysis-unexecuted"}`), nil)
	if err != nil || resStatic.IsError {
		t.Fatalf("report_finding static failed: err=%v res=%s", err, resStatic.Flatten())
	}
	var outStatic struct {
		NodeID          int64  `json:"finding_node_id,string"`
		ProofBasis      string `json:"proof_basis"`
		EvidenceWarning string `json:"evidence_warning"`
	}
	if err := json.Unmarshal([]byte(strings.SplitN(resStatic.Flatten(), "\n", 2)[1]), &outStatic); err != nil {
		t.Fatal(err)
	}
	if outStatic.ProofBasis != "static-analysis-unexecuted" || !strings.Contains(outStatic.EvidenceWarning, "static-analysis-unexecuted") {
		t.Fatalf("expected static-analysis-unexecuted warning, got %+v", outStatic)
	}
	proveStaticIn, _ := json.Marshal(map[string]any{"goal_id": goalStatic, "evidence_id": outStatic.NodeID, "reason": "static"})
	if pRes := callGuardTool(t, planner.proveGoal(), string(proveStaticIn)); !pRes.IsError || !strings.Contains(pRes.Flatten(), "static-analysis-unexecuted") {
		t.Fatalf("expected prove_goal to refuse static-analysis-unexecuted when live capture required, got err=%v msg=%s", pRes.IsError, pRes.Flatten())
	}
}

func TestGraphOverviewFindingListVulnClassSeverityAndSummaryPG(t *testing.T) {
	s := guardTaskStore(t)
	addGuardNode(t, s, db.KindFinding, map[string]any{"summary": "Search SQLi", "vulnclass": "SQL Injection", "severity": "high"}, "confirmed")
	addGuardNode(t, s, db.KindFinding, map[string]any{"summary": "Login SQLi", "vulnclass": "CWE-89", "severity": "critical"}, "confirmed")
	addGuardNode(t, s, db.KindFinding, map[string]any{"summary": "Template SSTI", "vulnclass": "SSTI", "severity": "high"}, "confirmed")
	addGuardNode(t, s, db.KindFinding, map[string]any{"summary": "Noise FP", "vulnclass": "XSS", "severity": "low", "status": "false_positive"}, "confirmed")

	ov := NewToolSet(s, "planner").graphOverviewData()
	list, _ := ov["finding_list"].([]map[string]any)
	if len(list) != 4 {
		t.Fatalf("expected 4 findings in finding_list, got %d", len(list))
	}
	for _, item := range list {
		if _, ok := item["vulnclass"]; !ok {
			t.Fatalf("finding_list entry missing vulnclass: %#v", item)
		}
		if _, ok := item["severity"]; !ok {
			t.Fatalf("finding_list entry missing severity: %#v", item)
		}
	}
	vcs, ok := ov["vuln_class_summary"].(map[string]int)
	if !ok {
		t.Fatalf("expected vuln_class_summary map[string]int, got %T", ov["vuln_class_summary"])
	}
	if vcs["sqli"] != 2 || vcs["ssti"] != 1 || vcs["xss"] != 0 {
		t.Fatalf("unexpected vuln_class_summary: %#v", vcs)
	}
}
