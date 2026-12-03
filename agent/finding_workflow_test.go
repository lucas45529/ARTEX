package agent

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
	actool "github.com/Autumn-27/norma/tool"
)

func TestFindingWorkflowSharedAssemblyAndSwitch(t *testing.T) {
	oldPolicy, oldResolve, oldAugment := FindingTrafficBindingEnabled(), ToolResolve(), ToolAugment()
	t.Cleanup(func() {
		SetFindingTrafficBindingEnabled(oldPolicy)
		SetToolResolve(oldResolve)
		SetToolAugment(oldAugment)
	})
	SetToolAugment(nil)
	on := false
	SetFindingTrafficBindingEnabled(func() bool { return on })
	ts := NewToolSet(nil, "fixture")
	SetToolResolve(func(_ context.Context, _ string, base []actool.CoreTool) []actool.CoreTool {
		out := make([]actool.CoreTool, len(base))
		for i, tool := range base {
			out[i] = DecorateTool(tool, "CUSTOM DESCRIPTION", tool.InputSchema())
		}
		return out
	})
	for _, role := range []string{"worker", "planner", "mainagent", "auto", "pentest", "custom-agent"} {
		for _, enabled := range []bool{false, true, false} {
			on = enabled
			out, def, cleanup := AugmentTools(t.Context(), role, []actool.CoreTool{ts.addFinding(), ts.addHint()})
			cleanup()
			system, _ := deferredSystem("USER CUSTOM PROMPT", def)
			if !strings.HasPrefix(system[0], "USER CUSTOM PROMPT") {
				t.Fatal("custom prompt replaced")
			}
			if strings.Contains(system[0], "traffic_refs") != on {
				t.Fatalf("%s: guidance ignored switch: %v", role, on)
			}
			if !on {
				// The switch strips the tool and the schema, so the tool descriptions
				// must say so: otherwise the agent chases bind_finding_traffic, which
				// is not in its toolset, and burns turns on it.
				if def.FindingGuidance != "" {
					t.Fatalf("%s: disabled deployment must keep the standing guidance empty, got %q", role, def.FindingGuidance)
				}
				noted := false
				for _, tool := range out {
					if !strings.Contains(tool.Description(), "automatic traffic binding is OFF") {
						continue
					}
					noted = true
					// The tool that carries traffic parameters is the one whose
					// schema lost them, so it must name the absent tool.
					if tool.Name() == "report_finding" && !strings.Contains(tool.Description(), "bind_finding_traffic") {
						t.Fatalf("%s: report_finding note must name the absent tool", role)
					}
				}
				if !noted {
					t.Fatalf("%s: disabled deployment must state on the tools that binding is off", role)
				}
			}
			if on && (!strings.Contains(system[0], "TCP") || !strings.Contains(system[0], "evidence_hint_id")) {
				t.Fatal("missing optional/handoff contract")
			}
			for _, tool := range out {
				if !strings.HasPrefix(tool.Description(), "CUSTOM DESCRIPTION") {
					t.Fatal("custom description replaced")
				}
				raw, _ := json.Marshal(tool.InputSchema())
				var schema map[string]any
				json.Unmarshal(raw, &schema)
				props := schema["properties"].(map[string]any)
				if (props["traffic_refs"] != nil) != on {
					t.Fatalf("%s: binding schema ignored switch", role)
				}
				if tool.Name() == "add_hint" {
					nested := props["hints"].(map[string]any)["items"].(map[string]any)["properties"].(map[string]any)
					if (nested["traffic_refs"] != nil) != on {
						t.Fatal("nested hint schema ignored switch")
					}
				}
			}
		}
	}
	on = true
	SetToolResolve(func(context.Context, string, []actool.CoreTool) []actool.CoreTool { return nil })
	out, def, cleanup := AugmentTools(t.Context(), "planner", []actool.CoreTool{ts.addFinding()})
	defer cleanup()
	if len(out) != 0 || def.FindingGuidance != "" {
		t.Fatal("reintroduced disabled tool or its guidance")
	}
}

func TestFindingWorkflowToolsTrafficCaptureOffNotice(t *testing.T) {
	oldPolicy, oldCapture, oldResolve, oldAugment := FindingTrafficBindingEnabled(), TrafficCaptureEnabled(), ToolResolve(), ToolAugment()
	t.Cleanup(func() {
		SetFindingTrafficBindingEnabled(oldPolicy)
		SetTrafficCaptureEnabled(oldCapture)
		SetToolResolve(oldResolve)
		SetToolAugment(oldAugment)
	})
	SetToolAugment(nil)
	SetToolResolve(nil)
	ts := NewToolSet(nil, "fixture")
	base := []actool.CoreTool{ts.proveGoal(), ts.addFinding(), ts.addHint()}

	for _, binding := range []bool{false, true} {
		SetFindingTrafficBindingEnabled(func() bool { return binding })

		calls := 0
		SetTrafficCaptureEnabled(func() bool {
			calls++
			return false
		})
		outOff, _, clOff := AugmentTools(t.Context(), "planner", base)
		clOff()
		if calls != 1 {
			t.Fatalf("binding=%v: capture hook called %d times for %d tools, want 1", binding, calls, len(base))
		}
		for _, tool := range outOff {
			desc := tool.Description()
			switch tool.Name() {
			case "prove_goal", "report_finding":
				if !strings.Contains(desc, "traffic capture is currently OFF") {
					t.Fatalf("binding=%v %s: expected capture-off notice in description, got %q", binding, tool.Name(), desc)
				}
			case "add_hint":
				if strings.Contains(desc, "traffic capture is currently OFF") {
					t.Fatalf("binding=%v add_hint: unexpected capture-off notice", binding)
				}
			}
		}

		SetTrafficCaptureEnabled(func() bool { return true })
		outOn, _, clOn := AugmentTools(t.Context(), "planner", base)
		clOn()
		for _, tool := range outOn {
			if strings.Contains(tool.Description(), "traffic capture is currently OFF") {
				t.Fatalf("binding=%v %s: unexpected capture-off notice when capture is ON", binding, tool.Name())
			}
		}
	}
}

type stubActivityReader struct {
	nodes   map[int64]*db.Node
	acts    []db.Activity
	details map[int64]string
}

func (s *stubActivityReader) GetNode(id int64) (*db.Node, error) {
	return s.nodes[id], nil
}

func (s *stubActivityReader) ActivityList(nodeID *int64, sinceID int64, limit int) ([]db.Activity, int64, error) {
	var out []db.Activity
	cursor := sinceID
	for _, a := range s.acts {
		if nodeID != nil && (a.NodeID == nil || *a.NodeID != *nodeID) {
			continue
		}
		if a.ID <= sinceID {
			continue
		}
		out = append(out, a)
		if a.ID > cursor {
			cursor = a.ID
		}
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out, cursor, nil
}

func (s *stubActivityReader) ActivityByIDs(ids []int64) ([]db.Activity, error) {
	want := map[int64]bool{}
	for _, id := range ids {
		want[id] = true
	}
	var out []db.Activity
	for _, a := range s.acts {
		if !want[a.ID] {
			continue
		}
		cp := a
		if d, ok := s.details[a.ID]; ok {
			cp.Detail = d
		}
		out = append(out, cp)
	}
	return out, nil
}

type stubAssetReader struct {
	assets map[int64]*db.Asset
}

func (s *stubAssetReader) GetByIDs(ids []int64) ([]*db.Asset, error) {
	var out []*db.Asset
	for _, id := range ids {
		if a := s.assets[id]; a != nil {
			out = append(out, a)
		}
	}
	return out, nil
}

type stubTrafficLookup struct {
	byHost map[string][]RecentTrafficExchange
}

func (s *stubTrafficLookup) SearchHostTraffic(_ context.Context, host string, _ int) ([]RecentTrafficExchange, error) {
	return append([]RecentTrafficExchange(nil), s.byHost[strings.ToLower(host)]...), nil
}

type stubTrafficBinder struct {
	findingID int64
	refs      []db.TrafficRef
	err       error
	calls     int
}

func (s *stubTrafficBinder) Bind(_ context.Context, findingID int64, refs []db.TrafficRef) (*db.FindingTraffic, error) {
	s.calls++
	s.findingID = findingID
	s.refs = append([]db.TrafficRef(nil), refs...)
	if s.err != nil {
		return nil, s.err
	}
	bindings := make([]db.FindingTrafficBinding, 0, len(refs))
	for i, r := range refs {
		bindings = append(bindings, db.FindingTrafficBinding{
			ID:        int64(i + 1),
			FindingID: findingID,
			Role:      r.Role,
			Note:      r.Note,
			Position:  i,
			Snapshot:  db.TrafficEvidenceSnapshot{SourceTrafficID: r.TrafficID},
		})
	}
	return &db.FindingTraffic{
		FindingID: findingID,
		Version:   1,
		Bindings:  bindings,
	}, nil
}

func TestFindingWorkflowAutoBindRecentFindingTrafficWhenCaptureOn(t *testing.T) {
	oldCapture := TrafficCaptureEnabled()
	SetTrafficCaptureEnabled(func() bool { return true })
	t.Cleanup(func() { SetTrafficCaptureEnabled(oldCapture) })

	now := time.Now()
	intentID := int64(42)
	actReader := &stubActivityReader{
		nodes: map[int64]*db.Node{
			intentID: {ID: intentID, Kind: db.KindIntent},
		},
		acts: []db.Activity{
			{ID: 1, NodeID: &intentID, Kind: "tool_use", Tool: "Bash", CreatedAt: now.Add(-20 * time.Second)},
			{ID: 2, NodeID: &intentID, Kind: "tool_use", Tool: "Bash", CreatedAt: now.Add(-5 * time.Second)},
		},
		details: map[int64]string{
			1: `{"command":"curl -s http://app.example.test:8080/health"}`,
			2: `{"command":"curl -s http://app.example.test:8080/api/secret?id=1"}`,
		},
	}
	lookup := &stubTrafficLookup{
		byHost: map[string][]RecentTrafficExchange{
			"app.example.test": {
				{ID: "ex-stale", TS: now.Add(-120 * time.Second).Unix(), Host: "app.example.test", Method: "GET", URL: "http://app.example.test:8080/api/secret?id=1", Status: 200},
				{ID: "ex-health", TS: now.Add(-19 * time.Second).Unix(), Host: "app.example.test", Method: "GET", URL: "http://app.example.test:8080/health", Status: 200},
				{ID: "ex-old-secret", TS: now.Add(-6 * time.Second).Unix(), Host: "app.example.test", Method: "GET", URL: "http://app.example.test:8080/api/secret?id=1", Status: 200},
				{ID: "ex-new-secret", TS: now.Add(-4 * time.Second).Unix(), Host: "app.example.test", Method: "GET", URL: "http://app.example.test:8080/api/secret?id=1", Status: 200},
				{ID: "ex-wrong-port", TS: now.Add(-2 * time.Second).Unix(), Host: "app.example.test", Method: "GET", URL: "http://app.example.test:9090/api/secret?id=1", Status: 200},
			},
		},
	}
	binder := &stubTrafficBinder{}
	assetReader := &stubAssetReader{
		assets: map[int64]*db.Asset{
			10: {ID: 10, Domain: "app.example.test"},
		},
	}

	ts := NewToolSet(nil, "worker-1")
	recorded := &db.RecordedFinding{
		FindingID: 77,
		NodeID:    88,
		Traffic:   &db.FindingTraffic{FindingID: 77, Bindings: []db.FindingTrafficBinding{}},
	}
	input := db.RecordFindingInput{
		IntentID: intentID,
		Summary:  "Unauthenticated secret disclosure on /api/secret",
		AssetIDs: []int64{10},
	}

	bound, err := ts.autoBindRecentFindingTrafficWithDeps(t.Context(), input, recorded, actReader, assetReader, binder, lookup)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !bound {
		t.Fatal("expected AutoBindRecentFindingTraffic to bind matching traffic")
	}
	if binder.calls != 1 || binder.findingID != 77 {
		t.Fatalf("unexpected bind call: calls=%d findingID=%d", binder.calls, binder.findingID)
	}
	if len(binder.refs) != 2 {
		t.Fatalf("expected 2 bound refs (proof + supporting), got %+v", binder.refs)
	}
	if binder.refs[0].TrafficID != "ex-new-secret" || binder.refs[0].Role != "proof" {
		t.Fatalf("primary ref = %+v, want ex-new-secret as proof", binder.refs[0])
	}
	if binder.refs[1].TrafficID != "ex-health" || binder.refs[1].Role != "supporting" {
		t.Fatalf("secondary ref = %+v, want ex-health as supporting", binder.refs[1])
	}
	if recorded.Traffic == nil || len(recorded.Traffic.Bindings) != 2 || recorded.Traffic.Version != 1 {
		t.Fatalf("recorded.Traffic not updated in place: %+v", recorded.Traffic)
	}
}

func TestFindingWorkflowAutoBindRecentFindingTrafficGuardsAndPrioritization(t *testing.T) {
	oldCapture := TrafficCaptureEnabled()
	t.Cleanup(func() { SetTrafficCaptureEnabled(oldCapture) })

	now := time.Now()
	intentID := int64(50)
	beginID := int64(1)
	actReader := &stubActivityReader{
		nodes: map[int64]*db.Node{
			intentID: {ID: intentID, Kind: db.KindIntent},
			beginID:  {ID: beginID, Kind: db.KindBegin},
		},
		acts: []db.Activity{
			{ID: 1, NodeID: &intentID, Kind: "tool_use", Tool: "WebFetch", CreatedAt: now.Add(-10 * time.Second)},
			{ID: 2, NodeID: &intentID, Kind: "tool_use", Tool: "Bash", CreatedAt: now.Add(-8 * time.Second)},
			{ID: 3, NodeID: &intentID, Kind: "tool_use", Tool: "traffic_search", CreatedAt: now.Add(-4 * time.Second)},
		},
		details: map[int64]string{
			1: `{"url":"https://target.example.test/vuln/idor"}`,
			2: `{"command":"curl -s https://cdn.thirdparty.test/app.js"}`,
			3: `{"host":"target.example.test","contains":"/other"}`,
		},
	}
	lookup := &stubTrafficLookup{
		byHost: map[string][]RecentTrafficExchange{
			"target.example.test": {
				{ID: "ex-idor", TS: now.Add(-9 * time.Second).Unix(), Host: "target.example.test", Method: "GET", URL: "https://target.example.test/vuln/idor", Status: 200},
				{ID: "ex-other", TS: now.Add(-3 * time.Second).Unix(), Host: "target.example.test", Method: "GET", URL: "https://target.example.test/other", Status: 200},
			},
			"cdn.thirdparty.test": {
				{ID: "ex-cdn", TS: now.Add(-7 * time.Second).Unix(), Host: "cdn.thirdparty.test", Method: "GET", URL: "https://cdn.thirdparty.test/app.js", Status: 200},
			},
		},
	}
	assetReader := &stubAssetReader{
		assets: map[int64]*db.Asset{
			20: {ID: 20, Type: "root_domain", Domain: "example.test"},
		},
	}
	ts := NewToolSet(nil, "worker-2")

	// 1. Capture OFF -> no-op.
	SetTrafficCaptureEnabled(func() bool { return false })
	binderOff := &stubTrafficBinder{}
	recOff := &db.RecordedFinding{FindingID: 1, NodeID: 2, Traffic: &db.FindingTraffic{FindingID: 1}}
	if bound, err := ts.autoBindRecentFindingTrafficWithDeps(t.Context(), db.RecordFindingInput{IntentID: intentID, AssetIDs: []int64{20}}, recOff, actReader, assetReader, binderOff, lookup); err != nil || bound || binderOff.calls != 0 {
		t.Fatalf("capture OFF must not bind: bound=%v err=%v calls=%d", bound, err, binderOff.calls)
	}

	// 2. Capture nil -> no-op.
	SetTrafficCaptureEnabled(nil)
	if bound, err := ts.autoBindRecentFindingTrafficWithDeps(t.Context(), db.RecordFindingInput{IntentID: intentID, AssetIDs: []int64{20}}, recOff, actReader, assetReader, binderOff, lookup); err != nil || bound || binderOff.calls != 0 {
		t.Fatalf("capture nil must not bind: bound=%v err=%v calls=%d", bound, err, binderOff.calls)
	}

	SetTrafficCaptureEnabled(func() bool { return true })

	// 3. Already bound -> no-op.
	recAlready := &db.RecordedFinding{
		FindingID: 1,
		Traffic: &db.FindingTraffic{
			FindingID: 1,
			Bindings:  []db.FindingTrafficBinding{{ID: 9}},
		},
	}
	if bound, err := ts.autoBindRecentFindingTrafficWithDeps(t.Context(), db.RecordFindingInput{IntentID: intentID}, recAlready, actReader, assetReader, binderOff, lookup); err != nil || bound || binderOff.calls != 0 {
		t.Fatalf("already-bound finding must not re-bind: bound=%v err=%v calls=%d", bound, err, binderOff.calls)
	}

	// 4. Non-intent node -> no-op.
	if bound, err := ts.autoBindRecentFindingTrafficWithDeps(t.Context(), db.RecordFindingInput{IntentID: beginID}, recOff, actReader, assetReader, binderOff, lookup); err != nil || bound || binderOff.calls != 0 {
		t.Fatalf("non-intent node must not bind: bound=%v err=%v calls=%d", bound, err, binderOff.calls)
	}

	// 5. Asset filtering rejects cdn.thirdparty.test; summary path /vuln/idor wins over newer /other.
	binder := &stubTrafficBinder{}
	rec := &db.RecordedFinding{FindingID: 99, NodeID: 100, Traffic: &db.FindingTraffic{FindingID: 99}}
	in := db.RecordFindingInput{
		IntentID: intentID,
		Summary:  "IDOR confirmed on /vuln/idor",
		AssetIDs: []int64{20},
	}
	bound, err := ts.autoBindRecentFindingTrafficWithDeps(t.Context(), in, rec, actReader, assetReader, binder, lookup)
	if err != nil || !bound {
		t.Fatalf("expected bind to succeed: bound=%v err=%v", bound, err)
	}
	for _, r := range binder.refs {
		if r.TrafficID == "ex-cdn" {
			t.Fatalf("bound out-of-asset exchange ex-cdn: %+v", binder.refs)
		}
	}
	if binder.refs[0].TrafficID != "ex-idor" || binder.refs[0].Role != "proof" {
		t.Fatalf("expected /vuln/idor prioritized as proof, got %+v", binder.refs)
	}

	// 6. Bind failure returns non-fatal error and leaves finding intact.
	failBinder := &stubTrafficBinder{err: errors.New("db lock timeout")}
	recFail := &db.RecordedFinding{FindingID: 101, Traffic: &db.FindingTraffic{FindingID: 101}}
	if bound, err := ts.autoBindRecentFindingTrafficWithDeps(t.Context(), in, recFail, actReader, assetReader, failBinder, lookup); err == nil || bound {
		t.Fatalf("expected non-fatal bind error, got bound=%v err=%v", bound, err)
	}
}

func TestFindingWorkflowTrafficStoreLookupRealSQLite(t *testing.T) {
	tr, err := traffic.Open(t.TempDir(), ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()

	if err := tr.RecordExternal(traffic.ExternalExchange{
		Method:       "GET",
		URL:          "https://Example.TEST/api/flag",
		Status:       200,
		ResponseBody: "FLAG{ok}",
	}); err != nil {
		t.Fatal(err)
	}

	rows, err := (trafficStoreLookup{tr: tr}).SearchHostTraffic(t.Context(), "example.test", 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || !strings.EqualFold(rows[0].Host, "example.test") {
		t.Fatalf("expected 1 exchange for example.test, got %+v", rows)
	}
}

func TestFindingWorkflowRefreshBuiltinToolSeedsIntentAndCoverage(t *testing.T) {
	byKey := map[string]ToolSeed{}
	for _, sd := range BuiltinToolSeeds() {
		byKey[sd.Key] = sd
	}

	intentSeed, ok := byKey["add_intent"]
	if !ok {
		t.Fatal("BuiltinToolSeeds missing add_intent")
	}
	intentProps, _ := intentSeed.Schema["properties"].(map[string]any)
	for _, param := range []string{"hypothesis_id", "new_evidence", "reopen_reason", "gains", "consumes", "wait_for_lease"} {
		if intentProps[param] == nil {
			t.Fatalf("add_intent seed schema missing parameter %q", param)
		}
	}

	covSeed, ok := byKey["record_coverage"]
	if !ok {
		t.Fatal("BuiltinToolSeeds missing record_coverage")
	}
	covProps, _ := covSeed.Schema["properties"].(map[string]any)
	for _, param := range []string{"surface", "risk_area", "outcome", "evidence", "reason", "discovery_artifact"} {
		if covProps[param] == nil {
			t.Fatalf("record_coverage seed schema missing parameter %q", param)
		}
	}
}

type stubRecorderAndBinder struct {
	stubTrafficBinder
}

func (stubRecorderAndBinder) Record(context.Context, db.RecordFindingInput, []db.TrafficRef) (*db.RecordedFinding, error) {
	return nil, nil
}

func TestFindingWorkflowAutoBindRecentFindingTrafficPublicHooks(t *testing.T) {
	oldHook := RecentTrafficLookupHook()
	t.Cleanup(func() { SetRecentTrafficLookup(oldHook) })

	lookup := &stubTrafficLookup{}
	SetRecentTrafficLookup(lookup)
	if RecentTrafficLookupHook() != lookup {
		t.Fatal("RecentTrafficLookupHook did not return installed lookup")
	}

	ts := NewToolSet(nil, "worker-hook")
	rec := &stubRecorderAndBinder{}
	ts.SetFindingRecorder(rec)
	binder, resolved := ts.resolveTrafficBinderAndLookup()
	if binder == nil || resolved != lookup {
		t.Fatalf("resolveTrafficBinderAndLookup = (%v, %v), want binder and hook lookup", binder, resolved)
	}

	// Calling exported AutoBindRecentFindingTraffic with nil store degrades cleanly to (false, nil).
	oldCap := TrafficCaptureEnabled()
	SetTrafficCaptureEnabled(func() bool { return true })
	t.Cleanup(func() { SetTrafficCaptureEnabled(oldCap) })
	bound, err := ts.AutoBindRecentFindingTraffic(t.Context(), db.RecordFindingInput{IntentID: 1}, &db.RecordedFinding{FindingID: 5})
	if err != nil || bound {
		t.Fatalf("expected (false, nil) with nil exploration store, got (%v, %v)", bound, err)
	}
}

func TestFindingWorkflowSleepNonTrafficAndExchangeScoring(t *testing.T) {
	if isCandidateTrafficActivity(db.Activity{Kind: "tool_use", Tool: "sleep"}) {
		t.Fatal("expected lowercase sleep tool to be treated as non-traffic")
	}

	oldCapture := TrafficCaptureEnabled()
	SetTrafficCaptureEnabled(func() bool { return true })
	t.Cleanup(func() { SetTrafficCaptureEnabled(oldCapture) })

	now := time.Now()
	intentID := int64(88)
	actReader := &stubActivityReader{
		nodes: map[int64]*db.Node{
			intentID: {ID: intentID, Kind: db.KindIntent},
		},
		acts: []db.Activity{
			{ID: 1, NodeID: &intentID, Kind: "tool_use", Tool: "Bash", CreatedAt: now.Add(-15 * time.Second)},
		},
		details: map[int64]string{
			1: `{"command":"curl -s -X POST http://app.example.test/api/items?id=2"}`,
		},
	}
	lookup := &stubTrafficLookup{
		byHost: map[string][]RecentTrafficExchange{
			"app.example.test": {
				// Older proof exchange (POST 201 with matching query id=2).
				{ID: "ex-proof-201", TS: now.Add(-10 * time.Second).Unix(), Host: "app.example.test", Method: "POST", URL: "http://app.example.test/api/items?id=2", Status: 201},
				// Newer benign cleanup call (DELETE 200) and newer 404 probe.
				{ID: "ex-cleanup-del", TS: now.Add(-4 * time.Second).Unix(), Host: "app.example.test", Method: "DELETE", URL: "http://app.example.test/api/items?id=9", Status: 200},
				{ID: "ex-newer-404", TS: now.Add(-2 * time.Second).Unix(), Host: "app.example.test", Method: "GET", URL: "http://app.example.test/api/items?id=999", Status: 404},
			},
		},
	}
	binder := &stubTrafficBinder{}
	assetReader := &stubAssetReader{
		assets: map[int64]*db.Asset{
			10: {ID: 10, Domain: "app.example.test"},
		},
	}

	ts := NewToolSet(nil, "worker-score")
	recorded := &db.RecordedFinding{
		FindingID: 77,
		NodeID:    88,
		Traffic:   &db.FindingTraffic{FindingID: 77, Bindings: []db.FindingTrafficBinding{}},
	}
	input := db.RecordFindingInput{
		IntentID: intentID,
		Summary:  "Mass assignment via POST http://app.example.test/api/items?id=2 returned HTTP 201",
		Evidence: "POST /api/items?id=2 -> 201 Created",
		AssetIDs: []int64{10},
	}

	bound, err := ts.autoBindRecentFindingTrafficWithDeps(t.Context(), input, recorded, actReader, assetReader, binder, lookup)
	if err != nil || !bound {
		t.Fatalf("expected bind to succeed: bound=%v err=%v", bound, err)
	}
	if len(binder.refs) == 0 || binder.refs[0].TrafficID != "ex-proof-201" {
		t.Fatalf("expected proof-matching non-404 exchange ex-proof-201, got %+v", binder.refs)
	}
}
