package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

type fakeCompactionProvider struct {
	mu    sync.Mutex
	calls []string
	fn    func(ctx context.Context, req llm.CompletionRequest, callIdx int) (string, error)
}

func (f *fakeCompactionProvider) Stream(_ context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {}
}

func (f *fakeCompactionProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	f.mu.Lock()
	idx := len(f.calls)
	var prompt string
	if len(req.Messages) > 0 {
		prompt = req.Messages[0].Text()
	}
	f.calls = append(f.calls, prompt)
	fn := f.fn
	f.mu.Unlock()

	body, err := fn(ctx, req, idx)
	if err != nil {
		return llm.Message{}, "", llm.Usage{}, err
	}
	return llm.Message{
		Role:    llm.RoleAssistant,
		Content: []llm.ContentBlock{llm.TextBlock(body)},
	}, "end_turn", llm.Usage{}, nil
}

type memCompactionStore struct {
	mu     sync.Mutex
	expID  int64
	round  int64
	nextID int64
	nodes  map[int64]*db.Node
	edges  []db.Edge
	stamps map[int64]*int64
	cvers  map[int64]int
	ops    []string
}

func newMemCompactionStore(expID int64) *memCompactionStore {
	return &memCompactionStore{
		expID:  expID,
		round:  100,
		nextID: 1000,
		nodes:  map[int64]*db.Node{},
		stamps: map[int64]*int64{},
		cvers:  map[int64]int{},
	}
}

func (s *memCompactionStore) addNode(id int64, kind, state string, payload map[string]any, coldSince *int64) {
	raw, _ := json.Marshal(payload)
	s.nodes[id] = &db.Node{
		ID:      id,
		Kind:    kind,
		State:   state,
		Payload: raw,
	}
	if coldSince != nil {
		v := *coldSince
		s.stamps[id] = &v
	}
	if id >= s.nextID {
		s.nextID = id + 1
	}
}

func (s *memCompactionStore) addEdge(from int64, rel string, to int64) {
	s.edges = append(s.edges, db.Edge{From: from, Rel: rel, To: to})
}

func (s *memCompactionStore) ID() int64 { return s.expID }

func (s *memCompactionStore) Nodes(_ int) ([]*db.Node, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*db.Node, 0, len(s.nodes))
	for _, n := range s.nodes {
		cp := *n
		out = append(out, &cp)
	}
	slices.SortFunc(out, func(a, b *db.Node) int {
		if a.ID < b.ID {
			return -1
		}
		if a.ID > b.ID {
			return 1
		}
		return 0
	})
	return out, nil
}

func (s *memCompactionStore) Edges(_ int) ([]db.Edge, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]db.Edge{}, s.edges...), nil
}

func (s *memCompactionStore) BumpRound() (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.round++
	return s.round, nil
}

func (s *memCompactionStore) RoundNo() (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.round, nil
}

func (s *memCompactionStore) ColdStamps() (map[int64]*int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[int64]*int64{}
	for id, n := range s.nodes {
		if n.Kind != db.KindIntent && n.Kind != db.KindFact {
			continue
		}
		if cs := s.stamps[id]; cs != nil {
			v := *cs
			out[id] = &v
		} else {
			out[id] = nil
		}
	}
	return out, nil
}

func (s *memCompactionStore) ApplyStampOps(ops []db.StampOp) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, o := range ops {
		if o.Set {
			v := o.Round
			s.stamps[o.ID] = &v
		} else {
			s.stamps[o.ID] = nil
		}
	}
	return nil
}

func (s *memCompactionStore) ContentVersions() (map[int64]int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[int64]int{}
	for id := range s.nodes {
		out[id] = s.cvers[id]
	}
	return out, nil
}

func (s *memCompactionStore) CoveredMembers() (map[int64]int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[int64]int64{}
	for _, e := range s.edges {
		if e.Rel != db.RelCovers {
			continue
		}
		d := s.nodes[e.From]
		if d == nil || d.Kind != db.KindDigest || d.State != db.StateDigestActive {
			continue
		}
		if prev, seen := out[e.To]; !seen || e.From < prev {
			out[e.To] = e.From
		}
	}
	return out, nil
}

func (s *memCompactionStore) ActiveDigests() ([]*db.Node, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []*db.Node
	for _, n := range s.nodes {
		if n.Kind == db.KindDigest && n.State == db.StateDigestActive {
			cp := *n
			out = append(out, &cp)
		}
	}
	slices.SortFunc(out, func(a, b *db.Node) int {
		if a.ID < b.ID {
			return -1
		}
		if a.ID > b.ID {
			return 1
		}
		return 0
	})
	return out, nil
}

func (s *memCompactionStore) DigestMembers(digestID int64) ([]int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []int64
	for _, e := range s.edges {
		if e.From == digestID && e.Rel == db.RelCovers {
			out = append(out, e.To)
		}
	}
	slices.Sort(out)
	return out, nil
}

func (s *memCompactionStore) AddDigest(payload map[string]any, memberIDs []int64) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := s.nextID
	s.nextID++
	raw, _ := json.Marshal(payload)
	s.nodes[id] = &db.Node{
		ID:      id,
		Kind:    db.KindDigest,
		State:   db.StateDigestActive,
		Origin:  "compactor",
		Payload: raw,
	}
	for _, m := range memberIDs {
		if m != id {
			s.edges = append(s.edges, db.Edge{From: id, Rel: db.RelCovers, To: m})
		}
	}
	s.ops = append(s.ops, fmt.Sprintf("add_digest:%d", id))
	return id, nil
}

func (s *memCompactionStore) SupersedeDigests(ids []int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(ids) == 0 {
		return nil
	}
	idSet := map[int64]bool{}
	for _, id := range ids {
		idSet[id] = true
		if n := s.nodes[id]; n != nil && n.Kind == db.KindDigest {
			n.State = db.StateDigestSuperseded
		}
	}
	kept := s.edges[:0]
	for _, e := range s.edges {
		if e.Rel == db.RelCovers && idSet[e.From] {
			continue
		}
		kept = append(kept, e)
	}
	s.edges = kept
	s.ops = append(s.ops, fmt.Sprintf("supersede:%v", ids))
	return nil
}

func TestCompactorMajor_CreatesBeforeSuperseding(t *testing.T) {
	s := newMemCompactionStore(1)
	old := int64(1)
	// Component 1 (members 1, 2, 3): old digest covered {1, 2}, now node 3 joins -> stale.
	s.addNode(1, db.KindIntent, "done", map[string]any{"summary": "scan A"}, &old)
	s.addNode(2, db.KindFact, "confirmed", map[string]any{"summary": "fact A1"}, &old)
	s.addNode(3, db.KindFact, "confirmed", map[string]any{"summary": "fact A2"}, &old)
	s.addEdge(1, db.RelYields, 2)
	s.addEdge(1, db.RelYields, 3)

	// Component 2 (members 10, 11): already matches an active digest -> reused without LLM.
	s.addNode(10, db.KindIntent, "done", map[string]any{"summary": "scan B"}, &old)
	s.addNode(11, db.KindFact, "confirmed", map[string]any{"summary": "fact B1"}, &old)
	s.addEdge(10, db.RelYields, 11)

	g, _, err := loadColdGraph(s)
	if err != nil {
		t.Fatal(err)
	}
	elig := g.eligibleCold(g.structuralCold(g.hotSet()), s.stamps, s.round, defaultColdParams())
	blocks := g.group(elig, defaultColdParams())
	if len(blocks) != 2 {
		t.Fatalf("expected 2 blocks, got %+v", blocks)
	}
	// Seed stale digest 500 covering {1,2} and unchanged digest 501 covering {10,11}.
	_, _ = s.AddDigest(digestPayload("old A", block{Members: []int64{1, 2}}, s.nodes, 1, blockSignature(block{Members: []int64{1, 2}}, s.cvers)), []int64{1, 2})
	_, _ = s.AddDigest(digestPayload("same B", blocks[1], s.nodes, 1, blockSignature(blocks[1], s.cvers)), []int64{10, 11})
	s.ops = nil // clear setup ops

	prov := &fakeCompactionProvider{
		fn: func(_ context.Context, _ llm.CompletionRequest, _ int) (string, error) {
			return "merged A (#1,#2,#3)", nil
		},
	}
	c := NewCompactor(prov, "test-model")
	c.major(context.Background(), s)

	if len(prov.calls) != 1 {
		t.Fatalf("expected exactly 1 LLM call (unchanged block reused), got %d", len(prov.calls))
	}
	if len(s.ops) != 2 || !strings.HasPrefix(s.ops[0], "add_digest:") || !strings.HasPrefix(s.ops[1], "supersede:") {
		t.Fatalf("expected add_digest before supersede, got ops=%v", s.ops)
	}
	active, _ := s.ActiveDigests()
	if len(active) != 2 {
		t.Fatalf("expected 2 active digests after major, got %d", len(active))
	}
	if s.nodes[1000].State != db.StateDigestSuperseded {
		t.Fatalf("stale digest 1000 should be superseded, got state=%q", s.nodes[1000].State)
	}
	if s.nodes[1001].State != db.StateDigestActive {
		t.Fatalf("unchanged digest 1001 should stay active, got state=%q", s.nodes[1001].State)
	}
	covered, _ := s.CoveredMembers()
	for _, id := range []int64{1, 2, 3, 10, 11} {
		if _, ok := covered[id]; !ok {
			t.Fatalf("member %d should remain covered after major, covered=%v", id, covered)
		}
	}
}

func TestCompactorMajor_LLMErrorKeepsOldDigestsActive(t *testing.T) {
	s := newMemCompactionStore(1)
	old := int64(1)
	s.addNode(1, db.KindIntent, "done", map[string]any{"summary": "scan A"}, &old)
	s.addNode(2, db.KindFact, "confirmed", map[string]any{"summary": "fact A1"}, &old)
	s.addNode(3, db.KindFact, "confirmed", map[string]any{"summary": "fact A2"}, &old)
	s.addEdge(1, db.RelYields, 2)
	s.addEdge(1, db.RelYields, 3)

	staleID, _ := s.AddDigest(
		digestPayload("old A", block{Members: []int64{1, 2}}, s.nodes, 1, blockSignature(block{Members: []int64{1, 2}}, s.cvers)),
		[]int64{1, 2},
	)
	s.ops = nil

	prov := &fakeCompactionProvider{
		fn: func(_ context.Context, _ llm.CompletionRequest, _ int) (string, error) {
			return "", context.DeadlineExceeded
		},
	}
	c := NewCompactor(prov, "test-model")
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // simulate timed-out / cancelled compaction context
	c.major(ctx, s)

	if s.nodes[staleID].State != db.StateDigestActive {
		t.Fatalf("old digest %d must stay active on LLM timeout/error, got state=%q", staleID, s.nodes[staleID].State)
	}
	covered, _ := s.CoveredMembers()
	if covered[1] != staleID || covered[2] != staleID {
		t.Fatalf("members 1,2 must remain covered by old digest %d, got covered=%v", staleID, covered)
	}
	if len(s.ops) != 0 {
		t.Fatalf("expected no add_digest or supersede ops on timeout, got %v", s.ops)
	}
}

func TestCompactorMajor_PartialLLMErrorKeepsOnlyFailedOldDigests(t *testing.T) {
	s := newMemCompactionStore(1)
	old := int64(1)

	// Block 1 (nodes 1,2,3) replaces old digest D1 ({1,2}) — will succeed.
	s.addNode(1, db.KindIntent, "done", map[string]any{"summary": "scan A"}, &old)
	s.addNode(2, db.KindFact, "confirmed", map[string]any{"summary": "fact A1"}, &old)
	s.addNode(3, db.KindFact, "confirmed", map[string]any{"summary": "fact A2"}, &old)
	s.addEdge(1, db.RelYields, 2)
	s.addEdge(1, db.RelYields, 3)

	// Block 2 (nodes 10,11,12) replaces old digest D2 ({10,11}) — will fail.
	s.addNode(10, db.KindIntent, "done", map[string]any{"summary": "scan B"}, &old)
	s.addNode(11, db.KindFact, "confirmed", map[string]any{"summary": "fact B1"}, &old)
	s.addNode(12, db.KindFact, "confirmed", map[string]any{"summary": "fact B2"}, &old)
	s.addEdge(10, db.RelYields, 11)
	s.addEdge(10, db.RelYields, 12)

	d1, _ := s.AddDigest(
		digestPayload("old A", block{Members: []int64{1, 2}}, s.nodes, 1, blockSignature(block{Members: []int64{1, 2}}, s.cvers)),
		[]int64{1, 2},
	)
	d2, _ := s.AddDigest(
		digestPayload("old B", block{Members: []int64{10, 11}}, s.nodes, 1, blockSignature(block{Members: []int64{10, 11}}, s.cvers)),
		[]int64{10, 11},
	)
	s.ops = nil

	prov := &fakeCompactionProvider{
		fn: func(_ context.Context, req llm.CompletionRequest, _ int) (string, error) {
			if strings.Contains(req.Messages[0].Text(), "scan A") {
				return "merged A (#1,#2,#3)", nil
			}
			return "", errors.New("upstream 504 gateway timeout")
		},
	}
	c := NewCompactor(prov, "test-model")
	c.major(context.Background(), s)

	if s.nodes[d1].State != db.StateDigestSuperseded {
		t.Fatalf("digest %d (whose replacement succeeded) should be superseded, got %q", d1, s.nodes[d1].State)
	}
	if s.nodes[d2].State != db.StateDigestActive {
		t.Fatalf("digest %d (whose replacement failed) must remain active, got %q", d2, s.nodes[d2].State)
	}
	covered, _ := s.CoveredMembers()
	for _, id := range []int64{1, 2, 3} {
		if cov, ok := covered[id]; !ok || cov == d1 {
			t.Fatalf("member %d should be covered by new digest, got covered[%d]=%d", id, id, cov)
		}
	}
	if covered[10] != d2 || covered[11] != d2 {
		t.Fatalf("members 10,11 must stay covered by %d on partial failure, got covered=%v", d2, covered)
	}
}

func TestCompactor_SkipsMetadataFactSubtypes(t *testing.T) {
	s := newMemCompactionStore(1)
	old := int64(1)

	// Metadata-only cold cluster: settled intent + 5 metadata fact subtypes.
	// Note: intent 1 itself is still foldable, so keep intent 1 live (or put
	// metadata facts under a hot exhausted parent with a live child) to verify
	// metadata facts alone are never counted or sent to the LLM.
	s.addNode(1, db.KindIntent, "exhausted", map[string]any{"summary": "hub"}, nil)
	s.addNode(2, db.KindIntent, "running", map[string]any{"summary": "live child"}, nil)
	s.addEdge(1, db.RelDerivedFrom, 2)

	subtypes := []string{
		db.FactSubtypeHypothesis,
		db.FactSubtypeCapability,
		db.FactSubtypeGateConstant,
		db.FactSubtypeDiscoveryCoverage,
		db.FactSubtypeTargetFingerprint,
	}
	for i, sub := range subtypes {
		id := int64(10 + i)
		s.addNode(id, db.KindFact, "confirmed", map[string]any{"subtype": sub}, &old)
		s.addEdge(1, db.RelYields, id)
	}

	prov := &fakeCompactionProvider{
		fn: func(_ context.Context, _ llm.CompletionRequest, _ int) (string, error) {
			t.Fatal("LLM must not be called when only metadata fact subtypes are cold")
			return "", nil
		},
	}
	c := NewCompactor(prov, "test-model")
	_, uncompressed, _, err := c.maintain(s)
	if err != nil {
		t.Fatal(err)
	}
	if uncompressed != 0 {
		t.Fatalf("expected 0 uncompressed nodes for metadata-only cold facts, got %d", uncompressed)
	}
	c.minor(context.Background(), s)
	c.major(context.Background(), s)
	if len(prov.calls) != 0 {
		t.Fatalf("expected 0 LLM calls, got %d", len(prov.calls))
	}

	// Now add 2 normal cold facts under hub 1: ONLY those 2 normal facts fold.
	s.addNode(30, db.KindFact, "confirmed", map[string]any{"summary": "normal fact 1"}, &old)
	s.addNode(31, db.KindFact, "confirmed", map[string]any{"summary": "normal fact 2"}, &old)
	s.addEdge(1, db.RelYields, 30)
	s.addEdge(1, db.RelYields, 31)

	prov.fn = func(_ context.Context, _ llm.CompletionRequest, _ int) (string, error) {
		return "normal facts (#30,#31)", nil
	}
	_, uncompressed, _, err = c.maintain(s)
	if err != nil {
		t.Fatal(err)
	}
	if uncompressed != 2 {
		t.Fatalf("expected 2 uncompressed normal facts, got %d", uncompressed)
	}
	c.minor(context.Background(), s)
	if len(prov.calls) != 1 {
		t.Fatalf("expected 1 LLM call for normal facts, got %d", len(prov.calls))
	}
	for _, sub := range subtypes {
		if strings.Contains(prov.calls[0], sub) {
			t.Fatalf("metadata subtype %q leaked into compression prompt: %s", sub, prov.calls[0])
		}
	}
	covered, _ := s.CoveredMembers()
	if covered[30] == 0 || covered[31] == 0 {
		t.Fatalf("normal facts 30,31 should be covered, got %v", covered)
	}
	for i := range subtypes {
		if _, ok := covered[int64(10+i)]; ok {
			t.Fatalf("metadata fact %d must not be covered", 10+i)
		}
	}
}
