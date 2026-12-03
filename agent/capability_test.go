package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestCapabilityScanBeyond500Facts(t *testing.T) {
	ResetCapabilityStrictMode()
	t.Cleanup(ResetCapabilityStrictMode)

	var nodes []*db.Node
	for id := int64(800); id > 100; id-- {
		nodes = append(nodes, makeStubFactNode(id, map[string]any{
			"summary": "unrelated scan fact",
		}))
	}
	nodes = append(nodes,
		makeStubFactNode(30, map[string]any{
			"subtype":      db.FactSubtypeCapability,
			"status":       "closed",
			"holder":       "member_session",
			"verb":         "impersonate_edge",
			"object":       "internal_api",
			"close_reason": "mTLS peer verification enforced",
		}),
		makeStubFactNode(20, map[string]any{
			"subtype":  db.FactSubtypeCapability,
			"status":   "held",
			"holder":   "member_session",
			"verb":     "read_enrolment",
			"object":   "estate_client",
			"verified": true,
		}),
		makeStubFactNode(10, map[string]any{
			"subtype": db.FactSubtypeCapability,
			"status":  "required",
			"holder":  "edge_peer",
			"verb":    "access_origin",
			"object":  "internal_api",
		}),
	)

	capNodes, err := listFactsBySubtypeFromLister(&stubFactPageLister{nodes: nodes}, db.FactSubtypeCapability)
	if err != nil {
		t.Fatalf("listFactsBySubtypeFromLister failed: %v", err)
	}
	if len(capNodes) != 3 {
		t.Fatalf("expected 3 capability nodes beyond 500 facts, got %d", len(capNodes))
	}

	held, req, closed := buildCapabilityOverview(capNodes)
	if len(held) != 1 || len(req) != 1 || len(closed) != 1 {
		t.Fatalf("unexpected overview counts: held=%d req=%d closed=%d", len(held), len(req), len(closed))
	}

	it := intentItem{
		Summary:  "Retry internal_api via impersonate_edge",
		Consumes: []json.RawMessage{json.RawMessage(`30`)},
		Gains:    []json.RawMessage{json.RawMessage(`{"verb":"access_origin","object":"internal_api"}`)},
	}

	SetCapabilityStrictMode(false)
	warn, err := checkIntentCapabilitiesFromNodes(capNodes, it)
	if err != nil || !strings.Contains(warn, "closed capability #30") {
		t.Fatalf("expected shadow warning for closed capability #30, got warn=%q err=%v", warn, err)
	}

	SetCapabilityStrictMode(true)
	_, err = checkIntentCapabilitiesFromNodes(capNodes, it)
	if err == nil || !strings.Contains(err.Error(), "closed capability #30") {
		t.Fatalf("expected strict rejection for closed capability #30, got err=%v", err)
	}
}
