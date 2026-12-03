package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestDiscoveryQualityGateTableDriven(t *testing.T) {
	// 1. Curated wordlist exists in skills/api-recon/wordlists/api.txt and NO fake skills/wordlists skill exists.
	if _, err := os.Stat(filepath.Join("..", "skills", "wordlists")); !os.IsNotExist(err) {
		t.Fatalf("unexpected fake skills/wordlists directory; expected wordlist under skills/api-recon/wordlists/api.txt (err=%v)", err)
	}
	wlPath := filepath.Join("..", "skills", "api-recon", "wordlists", "api.txt")
	rawWL, err := os.ReadFile(wlPath)
	if err != nil {
		t.Fatalf("expected curated wordlist at %s: %v", wlPath, err)
	}
	var routes int
	for _, line := range strings.Split(string(rawWL), "\n") {
		line = strings.TrimSpace(line)
		if line != "" && !strings.HasPrefix(line, "#") {
			routes++
		}
	}
	if routes < 50 {
		t.Fatalf("expected >= 50 curated API routes in %s, got %d", wlPath, routes)
	}

	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("discovery-gate", "Map all API routes", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	store := d.Exploration(task.ExplorationID)
	as := d.Assets()

	workerTS := NewToolSet(store, "worker#1")
	workerTS.SetTaskID(task.ID)
	workerTS.SetAssetStore(as, as.Companies())

	plannerTS := NewToolSet(store, "planner")
	plannerTS.SetTaskID(task.ID)
	plannerTS.SetAssetStore(as, as.Companies())

	// Normal facts, normal hypotheses, non-route coverage, and captured flags MUST NOT require discovery_artifact.
	normalFact := json.RawMessage(`{"facts":[{"summary":"POST /api/v1/certificates/upload returns flag in proof","detail":"verified with tenant B cert ID","evidence":"HTTP 200 proof=flag1","confidence":"observed","source":"tool_output"}]}`)
	if res, err := workerTS.recordFact().Call(t.Context(), normalFact, nil); err != nil || res.IsError {
		t.Fatalf("expected normal record_fact to succeed without discovery_artifact, got err=%v res=%s", err, res.Flatten())
	}
	normalHyp := json.RawMessage(`{"hypothesis":"Check SSRF on webhook URL","status":"closed","close_reason":"Server rejects private CIDR ranges"}`)
	if res, err := plannerTS.upsertHypothesis().Call(t.Context(), normalHyp, nil); err != nil || res.IsError {
		t.Fatalf("expected normal upsert_hypothesis to succeed without discovery_artifact, got err=%v res=%s", err, res.Flatten())
	}
	normalCov := json.RawMessage(`{"surface":"https://api.lab.local/api/v1/contacts","risk_area":"idor","outcome":"no_issue_found","evidence":"cross-tenant GET returned 403"}`)
	if res, err := workerTS.recordCoverage().Call(t.Context(), normalCov, nil); err != nil || res.IsError {
		t.Fatalf("expected non-route record_coverage to succeed without discovery_artifact, got err=%v res=%s", err, res.Flatten())
	}
	if _, err := store.AddNode(db.KindFinding, map[string]any{
		"summary":    "Captured flag 2",
		"evidence":   "HTTP 200 flag2",
		"source":     "tool_output",
		"confidence": "observed",
		"verified":   true,
	}, 0, "confirmed", "worker#1", nil); err != nil {
		t.Fatal(err)
	}
	flagGoalMet := json.RawMessage(`{"reason":"Captured flag CTF{gablewrick_flag_2} from /api/v1/certificates/upload"}`)
	if res, err := plannerTS.goalMet().Call(t.Context(), flagGoalMet, nil); err != nil || res.IsError {
		t.Fatalf("expected goal_met for captured flag to succeed without discovery_artifact, got err=%v res=%s", err, res.Flatten())
	}

	// 2. Shallow exhaustion claims MUST be rejected before complete coverage exists.
	shallowHyp := json.RawMessage(`{"hypothesis":"Discover API routes","status":"closed","close_reason":"route space exhausted after 404 on 10 root nouns"}`)
	res, err := plannerTS.upsertHypothesis().Call(t.Context(), shallowHyp, nil)
	if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "discovery_artifact") {
		t.Fatalf("expected upsert_hypothesis exhaustion rejected without coverage, got err=%v res=%s", err, res.Flatten())
	}

	shallowFact := json.RawMessage(`{"facts":[{"summary":"Route space exhausted: all 20 root nouns returned 404","detail":"tested 20 root paths","evidence":"curl 404","confidence":"observed","source":"tool_output"}]}`)
	res, err = workerTS.recordFact().Call(t.Context(), shallowFact, nil)
	if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "discovery_artifact") {
		t.Fatalf("expected record_fact exhaustion rejected without coverage, got err=%v res=%s", err, res.Flatten())
	}

	exhaustGoalMet := json.RawMessage(`{"reason":"Route space exhausted on target; no more API routes exist"}`)
	res, err = plannerTS.goalMet().Call(t.Context(), exhaustGoalMet, nil)
	if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "discovery_artifact") {
		t.Fatalf("expected goal_met route-exhaustion claim rejected without coverage, got err=%v res=%s", err, res.Flatten())
	}

	partialCov := json.RawMessage(`{
		"surface": "https://api.lab.local/",
		"risk_area": "route_discovery",
		"outcome": "no_issue_found",
		"evidence": "ran partial wordlist only",
		"discovery_artifact": {
			"wordlist_run": {"wordlist": "skills/api-recon/wordlists/api.txt", "entries_tested": 120},
			"nested_paths": []
		}
	}`)
	res, err = workerTS.recordCoverage().Call(t.Context(), partialCov, nil)
	if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "(b)") {
		t.Fatalf("expected partial record_coverage rejected citing missing checks, got err=%v res=%s", err, res.Flatten())
	}

	// 3. Complete 5-part record_coverage artifact succeeds and unlocks exhaustion claim.
	fullCov := json.RawMessage(`{
		"surface": "https://api.lab.local/",
		"risk_area": "route_discovery",
		"outcome": "no_issue_found",
		"evidence": "full 5-part discovery complete",
		"discovery_artifact": {
			"wordlist_run": {"wordlist": "skills/api-recon/wordlists/api.txt", "entries_tested": 120, "discovered": ["/api/v1/users"]},
			"nested_paths": ["/api/v1/users/profile", "/api/v1/users/keys"],
			"parameters_tested": ["id", "role", "page"],
			"method_matrix": ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
			"static_docs_js_reviewed": ["/docs", "/static/app.js"]
		}
	}`)
	res, err = workerTS.recordCoverage().Call(t.Context(), fullCov, nil)
	if err != nil || res.IsError {
		t.Fatalf("expected complete record_coverage accepted, got err=%v res=%s", err, res.Flatten())
	}

	// Now closing hypothesis as exhausted succeeds.
	res, err = plannerTS.upsertHypothesis().Call(t.Context(), shallowHyp, nil)
	if err != nil || res.IsError {
		t.Fatalf("expected exhaustion claim accepted after full discovery_artifact, got err=%v res=%s", err, res.Flatten())
	}
	res, err = plannerTS.goalMet().Call(t.Context(), exhaustGoalMet, nil)
	if err != nil || res.IsError {
		t.Fatalf("expected exhaustion goal_met accepted after full discovery_artifact, got err=%v res=%s", err, res.Flatten())
	}
}

func TestExtractDiscoveryClaimHostsFiltersFalsePositives(t *testing.T) {
	cases := []struct {
		name string
		text string
		want []string
	}{
		{
			name: "version strings and prose abbreviations",
			text: "Route space exhausted in v1.2 and 1.0.0 (e.g. legacy API, i.e. old handler) using jwt.token and app.py",
			want: nil,
		},
		{
			name: "code identifiers and filenames",
			text: "Exhausted user.id lookup across main.go, static/app.js, config.yaml, schema.sql, and api.txt",
			want: nil,
		},
		{
			name: "explicit URLs keep host and ignore path tokens",
			text: "Exhausted https://api.example.org/v1.2/static/app.py and http://localhost:8080/jwt.token and http://[::1]:8080/health",
			want: []string{"api.example.org", "localhost", "::1"},
		},
		{
			name: "bare valid TLDs and explicit IPv4",
			text: "Exhausted estate.lab.local, api.example.com, svc.internal, and 10.0.0.5 after checking v2.1 and e.g. app.py",
			want: []string{"estate.lab.local", "api.example.com", "svc.internal", "10.0.0.5"},
		},
		{
			name: "many preceding false positives do not crowd out real host",
			text: "Checked v1.0 v1.1 v1.2 v1.3 v1.4 v1.5 v1.6 v1.7 v1.8 v1.9 v2.0 v2.1 v2.2 v2.3 v2.4 v2.5 v2.6 v2.7 app.py jwt.token on portal.example.com",
			want: []string{"portal.example.com"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := extractDiscoveryClaimHosts(tc.text)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("extractDiscoveryClaimHosts(%q) = %#v, want %#v", tc.text, got, tc.want)
			}
		})
	}
}

func TestDiscoveryCoverageScanBeyond500Facts(t *testing.T) {
	var nodes []*db.Node
	for id := int64(800); id > 100; id-- {
		nodes = append(nodes, makeStubFactNode(id, map[string]any{
			"summary": "generic scan fact",
		}))
	}
	nodes = append(nodes, makeStubFactNode(15, map[string]any{
		"subtype": db.FactSubtypeDiscoveryCoverage,
		"surface": "https://api.lab.local/",
		"host":    "api.lab.local",
		"artifact": DiscoveryArtifact{
			WordlistRun: DiscoveryWordlistRun{
				Wordlist:      "skills/api-recon/wordlists/api.txt",
				EntriesTested: MinDiscoveryWordlistEntries,
			},
			NestedPaths:          []string{"/api/v1/users/profile"},
			ParametersTested:     []string{"id"},
			MethodMatrix:         []string{"GET", "POST"},
			StaticDocsJSReviewed: []string{"/static/app.js"},
		},
	}))

	covNodes, err := listFactsBySubtypeFromLister(&stubFactPageLister{nodes: nodes}, db.FactSubtypeDiscoveryCoverage)
	if err != nil {
		t.Fatalf("listFactsBySubtypeFromLister failed: %v", err)
	}
	if len(covNodes) != 1 {
		t.Fatalf("expected 1 discovery_coverage node beyond 500 facts, got %d", len(covNodes))
	}
	if !hasCompleteDiscoveryCoverageWithNodes(covNodes, "route space exhausted on api.lab.local (v1.2, app.py, jwt.token)", nil) {
		t.Fatal("expected complete discovery_coverage beyond 500 facts to satisfy api.lab.local claim")
	}
	if hasCompleteDiscoveryCoverageWithNodes(covNodes, "route space exhausted on other.lab.local", nil) {
		t.Fatal("expected api.lab.local coverage NOT to satisfy other.lab.local claim")
	}
}

func TestIsValidBareDiscoveryHostAllowsLocalhostCaseInsensitively(t *testing.T) {
	cases := []struct {
		tok  string
		want bool
	}{
		{"localhost", true},
		{"LOCALHOST", true},
		{"LocalHost", true},
		{"localhost.", true},
		{"127.0.0.1", true},
		{"api.example.com", true},
		{"API.EXAMPLE.COM", true},
		{"app.py", false},
		{"v1.2", false},
		{"notahost", false},
		{"localhost.txt", false},
		{"", false},
	}
	for _, tc := range cases {
		if got := isValidBareDiscoveryHost(tc.tok); got != tc.want {
			t.Fatalf("isValidBareDiscoveryHost(%q) = %v, want %v", tc.tok, got, tc.want)
		}
	}
}
