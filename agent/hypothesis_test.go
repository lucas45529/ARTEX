package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

type stubFactPageLister struct {
	nodes []*db.Node // newest first (descending ID)
}

func (s *stubFactPageLister) ListByKindPage(kind string, before int64, limit int) ([]*db.Node, bool, error) {
	var filtered []*db.Node
	for _, n := range s.nodes {
		if n.Kind != kind {
			continue
		}
		if before > 0 && n.ID >= before {
			continue
		}
		filtered = append(filtered, n)
	}
	if len(filtered) > limit {
		return filtered[:limit], true, nil
	}
	return filtered, false, nil
}

func makeStubFactNode(id int64, payload map[string]any) *db.Node {
	b, _ := json.Marshal(payload)
	return &db.Node{ID: id, Kind: db.KindFact, State: "confirmed", Payload: b}
}

func TestNormalizeHypothesisDirectionStripsGoalAnchorSuffix(t *testing.T) {
	base := normalizeHypothesisDirection("Probe X-Estate-Peer (v2) with seed fingerprints")
	if base == "" {
		t.Fatal("expected non-empty normalized direction")
	}

	cases := []struct {
		name  string
		input string
		want  string
	}{
		{
			name:  "bare suffix",
			input: "Probe X-Estate-Peer (v2) with seed fingerprints serves goal #12",
			want:  base,
		},
		{
			name:  "parenthesized suffix",
			input: "Probe X-Estate-Peer (v2) with seed fingerprints (serves goal #12)",
			want:  base,
		},
		{
			name:  "bracketed suffix",
			input: "Probe X-Estate-Peer (v2) with seed fingerprints [serves goal #7]",
			want:  base,
		},
		{
			name:  "em-dash suffix",
			input: "Probe X-Estate-Peer (v2) with seed fingerprints — serves goal #99",
			want:  base,
		},
		{
			name:  "hyphen and trailing period",
			input: "Probe X-Estate-Peer (v2) with seed fingerprints - serves goal #3.",
			want:  base,
		},
		{
			name:  "semicolon suffix uppercase",
			input: "Probe X-Estate-Peer (v2) with seed fingerprints; SERVES GOAL #42",
			want:  base,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := normalizeHypothesisDirection(tc.input)
			if got != tc.want {
				t.Fatalf("normalizeHypothesisDirection(%q) = %q, want %q", tc.input, got, tc.want)
			}
		})
	}
}

func TestMatchClosedHypothesisWithGoalAnchorAndPagination(t *testing.T) {
	// Bury the closed hypothesis behind 700 generic facts (past the old 500-fact cap).
	var nodes []*db.Node
	for id := int64(800); id > 100; id-- {
		nodes = append(nodes, makeStubFactNode(id, map[string]any{
			"summary": "generic recon fact",
		}))
	}
	nodes = append(nodes, makeStubFactNode(42, map[string]any{
		"subtype":      db.FactSubtypeHypothesis,
		"status":       "closed",
		"hypothesis":   "X-Estate-Peer accepts seed fingerprint",
		"direction":    "Probe X-Estate-Peer with seed fingerprints",
		"close_reason": "negative_sweep_identical_responses",
	}))

	lister := &stubFactPageLister{nodes: nodes}
	hypNodes, err := listFactsBySubtypeFromLister(lister, db.FactSubtypeHypothesis)
	if err != nil {
		t.Fatalf("listFactsBySubtypeFromLister failed: %v", err)
	}
	if len(hypNodes) != 1 || hypNodes[0].ID != 42 {
		t.Fatalf("expected closed hypothesis #42 beyond 500 facts, got %+v", hypNodes)
	}

	matched, payload := matchClosedHypothesis(hypNodes, intentItem{
		Summary: "Probe X-Estate-Peer with seed fingerprints (serves goal #12)",
	})
	if matched == nil || matched.ID != 42 || payload.CloseReason != "negative_sweep_identical_responses" {
		t.Fatalf("expected goal-anchored intent to match closed hypothesis #42, got matched=%v payload=%+v", matched, payload)
	}

	openList, closedList := buildHypothesisOverview(hypNodes)
	if len(openList) != 0 || len(closedList) != 1 || closedList[0]["id"] != int64(42) {
		t.Fatalf("unexpected overview: open=%+v closed=%+v", openList, closedList)
	}

	// Verify the scan cap stops at maxSubtypeFactScan (5000) rather than scanning unboundedly.
	var huge []*db.Node
	for id := int64(5200); id > 100; id-- {
		huge = append(huge, makeStubFactNode(id, map[string]any{"summary": "noise"}))
	}
	huge = append(huge, makeStubFactNode(1, map[string]any{
		"subtype":    db.FactSubtypeHypothesis,
		"status":     "closed",
		"hypothesis": "beyond cap",
	}))
	capRes, err := listFactsBySubtypeFromLister(&stubFactPageLister{nodes: huge}, db.FactSubtypeHypothesis)
	if err != nil {
		t.Fatalf("listFactsBySubtypeFromLister cap check failed: %v", err)
	}
	if len(capRes) != 0 {
		t.Fatalf("expected scan cap %d to stop before node #1, got %+v", maxSubtypeFactScan, capRes)
	}
}

func TestCheckHypothesisDiscoveryCoverageRespectsCoverageDisabled(t *testing.T) {
	ts := NewToolSet(nil, "planner")
	claim := "route space exhausted after 404 on 10 root nouns"

	ts.SetCoverageEnabled(true)
	if err := ts.checkHypothesisDiscoveryCoverage("closed", claim); err == nil || !strings.Contains(err.Error(), "discovery_artifact") {
		t.Fatalf("expected discovery coverage error when coverage enabled, got %v", err)
	}

	ts.SetCoverageEnabled(false)
	if err := ts.checkHypothesisDiscoveryCoverage("closed", claim); err != nil {
		t.Fatalf("expected no discovery coverage error when coverageDisabled=true, got %v", err)
	}
}
