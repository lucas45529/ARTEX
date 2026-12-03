package db

import (
	"fmt"
	"testing"
	"time"
)

func TestExplorationFlow(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	expID, err := d.CreateExploration("test", "take down the test target")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID) // cascades nodes/edges/activity
	es := d.Exploration(expID)

	// goal node + two intents
	goal, err := es.AddGoal(map[string]any{"text": "getadmin", "vulnclass": "authz"}, "human")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := es.AddIntent(map[string]any{"summary": "enumerate endpoints"}, 5, nil, "planner"); err != nil {
		t.Fatal(err)
	}
	i2, err := es.AddIntent(map[string]any{"summary": "test idor"}, 8, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}

	// frontier ordered by priority desc → i2(8) before i1(5)
	fr, err := es.Frontier(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(fr) != 2 || fr[0].ID != i2 {
		t.Fatalf("frontier order wrong: %+v", fr)
	}

	// atomic claim: first wins, second on same id fails
	ok, err := es.ClaimIntent(i2, "worker-1")
	if err != nil || !ok {
		t.Fatalf("claim i2: ok=%v err=%v", ok, err)
	}
	ok2, _ := es.ClaimIntent(i2, "worker-2")
	if ok2 {
		t.Fatalf("double-claim should fail")
	}

	// finding yields from intent, proves goal
	find, err := es.AddNode("finding", map[string]any{"vulnclass": "idor", "severity": "high"}, 9, "confirmed", "worker-1", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := es.Link(i2, "yields", find); err != nil {
		t.Fatal(err)
	}
	if err := es.Link(find, "proves", goal); err != nil {
		t.Fatal(err)
	}
	if err := es.SetNodeState(goal, "met"); err != nil {
		t.Fatal(err)
	}

	// lineage: ancestors of the finding traced backward — here {i2, find} joined by
	// the yields edge. The proves→goal edge is DOWNSTREAM (goal must be excluded),
	// and the unrelated intent i1 is not on any path to the finding (excluded too).
	lnNodes, lnEdges, err := es.FindingLineage(find)
	if err != nil {
		t.Fatal(err)
	}
	got := map[int64]bool{}
	for _, n := range lnNodes {
		got[n.ID] = true
	}
	if len(lnNodes) != 2 || !got[find] || !got[i2] {
		t.Fatalf("lineage nodes: want {i2,find}, got %+v", lnNodes)
	}
	if got[goal] {
		t.Fatalf("lineage must exclude the proved goal (it is downstream of the finding)")
	}
	if len(lnEdges) != 1 || lnEdges[0].From != i2 || lnEdges[0].To != find || lnEdges[0].Rel != "yields" {
		t.Fatalf("lineage edges: want i2-yields->find, got %+v", lnEdges)
	}

	// activity poll by id cursor
	id1, err := es.AppendActivity(Activity{Worker: "worker-1", Kind: "tool_use", Tool: "Bash", Summary: "ran curl", Detail: "full output"})
	if err != nil {
		t.Fatal(err)
	}
	items, cursor, err := es.ActivityList(nil, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || cursor != id1 {
		t.Fatalf("activity list: items=%d cursor=%d", len(items), cursor)
	}
	det, _ := es.ActivityDetail(id1)
	if det != "full output" {
		t.Fatalf("detail want 'full output', got %q", det)
	}
	// incremental: nothing new after cursor
	items2, _, _ := es.ActivityList(nil, cursor, 100)
	if len(items2) != 0 {
		t.Fatalf("incremental poll should be empty, got %d", len(items2))
	}

	// stats
	st, _ := es.Stats()
	if st["intent"] != 2 || st["goal"] != 1 || st["finding"] != 1 {
		t.Fatalf("stats: %+v", st)
	}
}

func TestIntentPauseResumeAndCancelCleanup(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	expID, err := d.CreateExploration("test", "worker control cleanup")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	es := d.Exploration(expID)

	assetID, err := d.Assets().UpsertRootDomain(UpsertRootDomainReq{
		Domain: fmt.Sprintf("cancel-intent-%d.invalid", expID),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer deleteAsset(d, assetID)

	otherIntent, err := es.AddIntent(map[string]any{"summary": "keep intent"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	intentID, err := es.AddIntent(map[string]any{"summary": "cancel intent"}, 10, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if claimed, err := es.ClaimIntent(intentID, "worker-control-test"); err != nil || !claimed {
		t.Fatalf("initial claim: claimed=%v err=%v", claimed, err)
	}
	if err := es.SetIntentState(intentID, "paused"); err != nil {
		t.Fatal(err)
	}

	frontier, err := es.Frontier(10)
	if err != nil {
		t.Fatal(err)
	}
	for _, node := range frontier {
		if node.ID == intentID {
			t.Fatalf("paused intent %d must not enter frontier", intentID)
		}
	}
	if claimed, err := es.ClaimIntent(intentID, "worker-while-paused"); err != nil || claimed {
		t.Fatalf("paused intent claim: claimed=%v err=%v", claimed, err)
	}
	if err := es.SetIntentState(intentID, "open"); err != nil {
		t.Fatal(err)
	}
	if claimed, err := es.ClaimIntent(intentID, "worker-after-resume"); err != nil || !claimed {
		t.Fatalf("resumed intent claim: claimed=%v err=%v", claimed, err)
	}
	if err := es.SetIntentState(intentID, "paused"); err != nil {
		t.Fatal(err)
	}

	directFact, err := es.AddNode("fact", map[string]any{"summary": "remove fact"}, 0, "confirmed", "worker", []int64{assetID})
	if err != nil {
		t.Fatal(err)
	}
	directFinding, err := es.AddNode("finding", map[string]any{"summary": "remove finding"}, 0, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	keptFact, err := es.AddNode("fact", map[string]any{"summary": "keep fact"}, 0, "confirmed", "other-worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := es.Link(intentID, RelYields, directFact); err != nil {
		t.Fatal(err)
	}
	if err := es.Link(intentID, RelYields, directFinding); err != nil {
		t.Fatal(err)
	}
	findingRowID, err := es.AddStandaloneFinding(0, directFinding, "test", "cancelled finding", SeverityHigh, "summary", "evidence", "worker", []int64{assetID})
	if err != nil {
		t.Fatal(err)
	}
	activityID, err := es.AppendActivity(Activity{NodeID: &intentID, Worker: "worker", Kind: "result", Summary: "remove activity"})
	if err != nil {
		t.Fatal(err)
	}
	keptActivityID, err := es.AppendActivity(Activity{NodeID: &otherIntent, Worker: "other-worker", Kind: "result", Summary: "keep activity"})
	if err != nil {
		t.Fatal(err)
	}

	cleanup, err := es.CancelIntent(intentID)
	if err != nil {
		t.Fatal(err)
	}
	if cleanup.Intents != 1 || cleanup.Facts != 1 || cleanup.Findings != 1 || cleanup.Activities != 1 {
		t.Fatalf("unexpected cleanup counts: %+v", cleanup)
	}
	for _, nodeID := range []int64{intentID, directFact, directFinding} {
		node, err := es.GetNode(nodeID)
		if err != nil {
			t.Fatal(err)
		}
		if node != nil {
			t.Fatalf("node %d survived intent cancellation", nodeID)
		}
	}
	for _, nodeID := range []int64{otherIntent, keptFact} {
		node, err := es.GetNode(nodeID)
		if err != nil || node == nil {
			t.Fatalf("unrelated node %d removed: node=%v err=%v", nodeID, node, err)
		}
	}

	assertCount := func(query string, want int, args ...any) {
		t.Helper()
		var got int
		if err := d.QueryRow(query, args...).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Fatalf("query count=%d, want %d: %s", got, want, query)
		}
	}
	assertCount(`SELECT COUNT(*) FROM findings WHERE id=$1`, 0, findingRowID)
	assertCount(`SELECT COUNT(*) FROM activity WHERE id=$1`, 0, activityID)
	assertCount(`SELECT COUNT(*) FROM activity WHERE id=$1`, 1, keptActivityID)
	assertCount(`SELECT COUNT(*) FROM exploration_edges WHERE exploration_id=$1 AND (src_id=$2 OR dst_id=$2)`, 0, expID, intentID)
	assertCount(`SELECT COUNT(*) FROM exploration_anchors WHERE node_id=$1`, 0, directFact)
	assertCount(`SELECT COUNT(*) FROM assets WHERE id=$1`, 1, assetID)
}

// TestNodesPageQueryMatchesID verifies the broadcast board search filters on node id (both
// the bare number and the "#id" form the UI shows) in addition to payload/origin.
func TestNodesPageQueryMatchesID(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	expID, err := d.CreateExploration("test", "id search")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	es := d.Exploration(expID)

	target, err := es.AddNode("fact", map[string]any{"summary": "needle-alpha"}, 0, "confirmed", "worker-a", nil)
	if err != nil {
		t.Fatal(err)
	}
	other, err := es.AddNode("fact", map[string]any{"summary": "unrelated-beta"}, 0, "confirmed", "worker-b", nil)
	if err != nil {
		t.Fatal(err)
	}

	onlyTarget := func(label, q string) {
		t.Helper()
		nodes, total, err := es.NodesPage(NodeFilter{Query: q}, 1, 50)
		if err != nil {
			t.Fatalf("%s: %v", label, err)
		}
		if total != 1 || len(nodes) != 1 || nodes[0].ID != target {
			t.Fatalf("%s: q=%q total=%d nodes=%+v, want single node %d", label, q, total, nodes, target)
		}
	}

	onlyTarget("bare id", fmt.Sprint(target))
	onlyTarget("hash id", "#"+fmt.Sprint(target))
	onlyTarget("payload still works", "needle-alpha")

	// A non-matching numeric id returns nothing (and does not accidentally match other).
	if nodes, total, err := es.NodesPage(NodeFilter{Query: fmt.Sprint(target + other + 1000)}, 1, 50); err != nil {
		t.Fatal(err)
	} else if total != 0 || len(nodes) != 0 {
		t.Fatalf("non-existent id: total=%d nodes=%+v, want empty", total, nodes)
	}
}

func TestExplorationListFactsBySubtype(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	expID, err := d.CreateExploration("test", "list facts by subtype")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	otherExpID, err := d.CreateExploration("test", "other exploration")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, otherExpID)

	es := d.Exploration(expID)
	otherES := d.Exploration(otherExpID)

	h1, err := es.AddNode(KindFact, map[string]any{"subtype": FactSubtypeHypothesis, "summary": "h1"}, 0, "confirmed", "planner", nil)
	if err != nil {
		t.Fatal(err)
	}
	c1, err := es.AddNode(KindFact, map[string]any{"subtype": FactSubtypeCapability, "summary": "c1"}, 0, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	h2, err := es.AddNode(KindFact, map[string]any{"subtype": FactSubtypeHypothesis, "summary": "h2"}, 0, "confirmed", "planner", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := es.AddNode(KindFact, map[string]any{"summary": "plain fact"}, 0, "confirmed", "worker", nil); err != nil {
		t.Fatal(err)
	}
	// Non-fact node with matching subtype must be excluded.
	if _, err := es.AddIntent(map[string]any{"subtype": FactSubtypeHypothesis, "summary": "intent"}, 5, nil, "planner"); err != nil {
		t.Fatal(err)
	}
	// Fact in another exploration must be excluded.
	if _, err := otherES.AddNode(KindFact, map[string]any{"subtype": FactSubtypeHypothesis, "summary": "other"}, 0, "confirmed", "planner", nil); err != nil {
		t.Fatal(err)
	}

	var got []*ExplorationNode
	got, err = es.ListFactsBySubtype(FactSubtypeHypothesis, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].ID != h2 || got[1].ID != h1 {
		t.Fatalf("ListFactsBySubtype(hypothesis, 10) = %+v, want [%d, %d]", got, h2, h1)
	}

	// Respects positive limit (newest first).
	limited, err := es.ListFactsBySubtype(FactSubtypeHypothesis, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(limited) != 1 || limited[0].ID != h2 {
		t.Fatalf("ListFactsBySubtype(hypothesis, 1) = %+v, want [%d]", limited, h2)
	}

	// Non-positive limit falls back to default cap.
	def, err := es.ListFactsBySubtype(FactSubtypeHypothesis, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(def) != 2 {
		t.Fatalf("ListFactsBySubtype(hypothesis, 0) len=%d, want 2", len(def))
	}

	caps, err := es.ListFactsBySubtype(FactSubtypeCapability, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(caps) != 1 || caps[0].ID != c1 {
		t.Fatalf("ListFactsBySubtype(capability) = %+v, want [%d]", caps, c1)
	}

	none, err := es.ListFactsBySubtype("nonexistent", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(none) != 0 {
		t.Fatalf("ListFactsBySubtype(nonexistent) = %+v, want empty", none)
	}
}

func TestListUntestedAssetsWithSourcesPriority(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })

	task, err := d.CreateTask("asset priority test", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "task", d.DeleteTask(task.ID)) })

	domain := fmt.Sprintf("prio-%d.example.test", time.Now().UnixNano())
	assets := d.Assets()
	if _, err := assets.AddAgentScope(task.ID, "root_domain", domain, "test", "agent"); err != nil {
		t.Fatal(err)
	}

	// Insert low-signal/static assets FIRST so they have smaller IDs than high-value ones.
	var createdIDs []int64
	mustUpsertEndpoint := func(req UpsertEndpointReq) int64 {
		t.Helper()
		id, err := assets.UpsertEndpoint(req)
		if err != nil {
			t.Fatal(err)
		}
		createdIDs = append(createdIDs, id)
		return id
	}
	mustUpsertHTTP := func(rawURL string, code int) int64 {
		t.Helper()
		id, err := assets.UpsertHTTPService(UpsertHTTPServiceReq{
			URL:        rawURL,
			StatusCode: &code,
			TaskID:     task.ID,
		})
		if err != nil {
			t.Fatal(err)
		}
		createdIDs = append(createdIDs, id)
		return id
	}

	cssID := mustUpsertEndpoint(UpsertEndpointReq{URL: fmt.Sprintf("https://app.%s/static/app.css?v=1", domain), Method: "GET", TaskID: task.ID})
	pngID := mustUpsertEndpoint(UpsertEndpointReq{URL: fmt.Sprintf("https://app.%s/img/logo.png", domain), Method: "GET", TaskID: task.ID})
	svc404ID := mustUpsertHTTP(fmt.Sprintf("https://dead.%s", domain), 404)
	aboutID := mustUpsertEndpoint(UpsertEndpointReq{URL: fmt.Sprintf("https://app.%s/about", domain), Method: "GET", TaskID: task.ID})
	svc200ID := mustUpsertHTTP(fmt.Sprintf("https://live.%s", domain), 200)
	authID := mustUpsertEndpoint(UpsertEndpointReq{URL: fmt.Sprintf("https://app.%s/auth/login", domain), Method: "GET", TaskID: task.ID})
	postID := mustUpsertEndpoint(UpsertEndpointReq{URL: fmt.Sprintf("https://app.%s/submit", domain), Method: "POST", TaskID: task.ID})
	apiID := mustUpsertEndpoint(UpsertEndpointReq{URL: fmt.Sprintf("https://app.%s/api/v1/users", domain), Method: "GET", TaskID: task.ID})
	queryID := mustUpsertEndpoint(UpsertEndpointReq{URL: fmt.Sprintf("https://app.%s/search?q=1", domain), Method: "GET", TaskID: task.ID})

	t.Cleanup(func() {
		// Clean up all assets under this synthetic root domain (including side-effect root/subdomains).
		rows, err := d.Query(`SELECT id FROM assets WHERE root_domain=$1 OR domain=$1`, domain)
		if err == nil {
			var all []int64
			for rows.Next() {
				var id int64
				if rows.Scan(&id) == nil {
					all = append(all, id)
				}
			}
			_ = rows.Close()
			if len(all) > 0 {
				_, _ = assets.DeleteByIDs(all)
			}
		} else if len(createdIDs) > 0 {
			_, _ = assets.DeleteByIDs(createdIDs)
		}
	})

	all, total, err := assets.ListUntestedAssetsWithSources(task.ID, "", 50, 0)
	if err != nil {
		t.Fatal(err)
	}
	if total != len(all) || total < 9 {
		t.Fatalf("unexpected total=%d len=%d", total, len(all))
	}

	pos := map[int64]int{}
	for i, a := range all {
		pos[a.ID] = i
	}
	assertBefore := func(highID, lowID int64, label string) {
		t.Helper()
		hi, ok1 := pos[highID]
		lo, ok2 := pos[lowID]
		if !ok1 || !ok2 {
			t.Fatalf("%s: missing id in result (%d=%v, %d=%v)", label, highID, ok1, lowID, ok2)
		}
		if hi >= lo {
			t.Fatalf("%s: expected id %d (pos %d) before id %d (pos %d); got %+v", label, highID, hi, lowID, lo, all)
		}
	}

	// High-value endpoints must precede HTTP 200 services, generic endpoints, static files, and 404 services.
	for _, hv := range []int64{authID, postID, apiID, queryID} {
		assertBefore(hv, svc200ID, "high-value endpoint before 200 service")
		assertBefore(hv, aboutID, "high-value endpoint before generic endpoint")
		assertBefore(hv, cssID, "high-value endpoint before css")
		assertBefore(hv, pngID, "high-value endpoint before png")
		assertBefore(hv, svc404ID, "high-value endpoint before 404 service")
	}
	// Non-404 HTTP service must precede generic endpoints, static files, and 404 service.
	assertBefore(svc200ID, aboutID, "200 service before generic endpoint")
	assertBefore(svc200ID, cssID, "200 service before css")
	assertBefore(svc200ID, svc404ID, "200 service before 404 service")
	// Generic non-static endpoint must precede static assets and 404 service.
	assertBefore(aboutID, cssID, "generic endpoint before css")
	assertBefore(aboutID, pngID, "generic endpoint before png")
	assertBefore(aboutID, svc404ID, "generic endpoint before 404 service")

	// Filtered by type='service' still orders 200 before 404.
	svcs, svcTotal, err := assets.ListUntestedAssetsWithSources(task.ID, "service", 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if svcTotal != 2 || len(svcs) != 2 || svcs[0].ID != svc200ID || svcs[1].ID != svc404ID {
		t.Fatalf("service order=%+v, want [%d, %d]", svcs, svc200ID, svc404ID)
	}

	// Filtered by type='endpoint' preserves priority across pagination.
	eps, epTotal, err := assets.ListUntestedAssetsWithSources(task.ID, "endpoint", 4, 0)
	if err != nil {
		t.Fatal(err)
	}
	if epTotal != 7 || len(eps) != 4 {
		t.Fatalf("endpoint page: total=%d len=%d", epTotal, len(eps))
	}
	for _, ep := range eps {
		if ep.ID == cssID || ep.ID == pngID || ep.ID == aboutID {
			t.Fatalf("top-4 endpoints unexpectedly included low-priority asset %+v", ep)
		}
	}
}
