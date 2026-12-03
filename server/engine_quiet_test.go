package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/harness"
)

type fakeLink struct {
	from int64
	rel  string
	to   int64
}

type fakeEngineStore struct {
	mu           sync.Mutex
	expID        int64
	goalFP       string
	hasOpenGoal  bool
	nextNodeID   int64
	nextActID    int64
	nodes        map[int64]*db.Node
	tokens       map[int64]string
	links        []fakeLink
	activities   []db.Activity
	frontierCh   chan struct{}
	settledState map[int64]string
	pendingQ     map[int64]string
}

func newFakeEngineStore() *fakeEngineStore {
	return &fakeEngineStore{
		expID:        1,
		goalFP:       "1",
		hasOpenGoal:  true,
		nextNodeID:   100,
		nextActID:    1,
		nodes:        map[int64]*db.Node{},
		tokens:       map[int64]string{},
		frontierCh:   make(chan struct{}, 64),
		settledState: map[int64]string{},
		pendingQ:     map[int64]string{},
	}
}

func (f *fakeEngineStore) ID() int64 { return f.expID }

func (f *fakeEngineStore) OpenGoalFingerprint() (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.goalFP, nil
}

func (f *fakeEngineStore) setGoalFP(fp string) {
	f.mu.Lock()
	f.goalFP = fp
	f.mu.Unlock()
}

func (f *fakeEngineStore) HasActiveIntent() (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, n := range f.nodes {
		if n.Kind == db.KindIntent && (n.State == "open" || n.State == "running") {
			return true, nil
		}
	}
	return false, nil
}

func (f *fakeEngineStore) HasOpenGoal() (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.hasOpenGoal, nil
}

func (f *fakeEngineStore) PendingOperatorQuestions() (map[int64]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make(map[int64]string, len(f.pendingQ))
	for k, v := range f.pendingQ {
		out[k] = v
	}
	return out, nil
}

func (f *fakeEngineStore) Frontier(limit int) ([]*db.Node, error) {
	f.mu.Lock()
	var out []*db.Node
	for _, n := range f.nodes {
		if n.Kind == db.KindIntent && n.State == "open" {
			cp := *n
			out = append(out, &cp)
			if limit > 0 && len(out) >= limit {
				break
			}
		}
	}
	f.mu.Unlock()
	select {
	case f.frontierCh <- struct{}{}:
	default:
	}
	return out, nil
}

func (f *fakeEngineStore) ClaimIntentToken(id int64, owner string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := f.nodes[id]
	if n == nil || n.Kind != db.KindIntent || n.State != "open" {
		return "", nil
	}
	n.State = "running"
	n.Owner = owner
	tok := fmt.Sprintf("tok-%d", id)
	f.tokens[id] = tok
	return tok, nil
}

func (f *fakeEngineStore) SettleIntentClaim(id int64, token, state string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := f.nodes[id]
	if n == nil || f.tokens[id] != token {
		return db.ErrIntentClaimLost
	}
	n.State = state
	delete(f.tokens, id)
	f.settledState[id] = state
	return nil
}

func (f *fakeEngineStore) SettleIntentClaimBlocked(id int64, token, reason string) error {
	return f.SettleIntentClaim(id, token, "blocked")
}

func (f *fakeEngineStore) ResetRunningIntents() (int64, error) { return 0, nil }

func (f *fakeEngineStore) HeartbeatIntentClaim(id int64, token string) error { return nil }

func (f *fakeEngineStore) AddNode(kind string, payload map[string]any, priority int, state, origin string, anchors []int64) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nextNodeID++
	id := f.nextNodeID
	raw, _ := json.Marshal(payload)
	f.nodes[id] = &db.Node{
		ID:       id,
		Kind:     kind,
		Payload:  raw,
		Priority: priority,
		State:    state,
		Origin:   origin,
	}
	return id, nil
}

func (f *fakeEngineStore) addIntentWithID(id int64, state, token string) *db.Node {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := &db.Node{
		ID:      id,
		Kind:    db.KindIntent,
		Payload: json.RawMessage(`{"summary":"probe"}`),
		State:   state,
		Origin:  "planner",
	}
	f.nodes[id] = n
	if token != "" {
		f.tokens[id] = token
	}
	return n
}

func (f *fakeEngineStore) Link(fromID int64, rel string, toID int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.links = append(f.links, fakeLink{from: fromID, rel: rel, to: toID})
	return nil
}

func (f *fakeEngineStore) AppendActivity(a db.Activity) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	a.ID = f.nextActID
	f.nextActID++
	f.activities = append(f.activities, a)
	return a.ID, nil
}

func (f *fakeEngineStore) EnqueueActivity(a db.Activity, cause string) error { return nil }

type fakeOpenIntentStore struct {
	*fakeEngineStore
	hasOpen bool
}

func (f *fakeOpenIntentStore) HasOpenIntent() (bool, error) {
	return f.hasOpen, nil
}

func newTestTask(id string) *Task {
	return &Task{
		ID:            id,
		Goal:          "audit target",
		PlanQuietMode: true,
		notify:        make(chan struct{}, 1),
	}
}

func TestQuietSkipEdgeRules(t *testing.T) {
	e := NewEngine(nil)
	tt := newTestTask("q1")
	store := newFakeEngineStore()
	e.setTestStore(tt.ID, store)
	store.addIntentWithID(10, "open", "")
	e.goalFP.Store(tt.ID, "1")

	if !e.quietSkipEdge(tt) {
		t.Fatal("unchanged goals + open intent + no urgent triggers must skip edge round")
	}

	// Benign worker-done trigger still skips while another open intent exists.
	tt.NotifyDone(9)
	if !e.quietSkipEdge(tt) {
		t.Fatal("benign done trigger with open frontier must still quiet-skip")
	}
	tt.drainTriggers()
	select {
	case <-tt.notify:
	default:
	}

	// Non-quiet triggers must NEVER skip.
	cases := []struct {
		name string
		fire func()
	}{
		{"finding", func() { tt.NotifyFinding(10, "found sqli") }},
		{"NotifyFinding_literal", func() {
			tt.trigMu.Lock()
			tt.pendingTriggers = append(tt.pendingTriggers, agent.TriggerEvent{Kind: "NotifyFinding", IntentID: 10})
			tt.trigMu.Unlock()
		}},
		{"hint", func() { tt.NotifyHint("human", []string{"focus auth"}) }},
		{"cancelled", func() { tt.NotifyCancelled(10, "probe", "user cancelled") }},
		{"sweep_abort", func() { tt.notifyLoopAbort(10, "sweep_abort", "sweep loop") }},
		{"poll_abort", func() { tt.notifyLoopAbort(10, "poll_abort", "poll loop") }},
		{"goal_edited", func() { tt.NotifyGoalEdited("old", "new") }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tc.fire()
			if e.quietSkipEdge(tt) {
				t.Fatalf("quietSkipEdge skipped despite %s trigger", tc.name)
			}
			tt.drainTriggers()
			select {
			case <-tt.notify:
			default:
			}
		})
	}

	// Running-only intent with NO open intents left in frontier (HasOpenIntent == false): never quiet-skip.
	store.mu.Lock()
	store.nodes[10].State = "running"
	store.mu.Unlock()
	if e.quietSkipEdge(tt) {
		t.Fatal("quietSkipEdge must return false when no open intents remain in frontier")
	}

	// Explicit openIntentChecker returning false overrides Frontier even if open node exists.
	store.mu.Lock()
	store.nodes[10].State = "open"
	store.mu.Unlock()
	e.setTestStore(tt.ID, &fakeOpenIntentStore{fakeEngineStore: store, hasOpen: false})
	if e.quietSkipEdge(tt) {
		t.Fatal("quietSkipEdge must return false when HasOpenIntent() reports false")
	}

	// OpenGoalFingerprint change -> never skip.
	e.setTestStore(tt.ID, &fakeOpenIntentStore{fakeEngineStore: store, hasOpen: true})
	store.setGoalFP("1,2")
	if e.quietSkipEdge(tt) {
		t.Fatal("quietSkipEdge must return false when goal fingerprint changed")
	}
}

func TestQuietSkipDoesNotStarveHeartbeat(t *testing.T) {
	e := NewEngine(nil)
	e.debounce = 5 * time.Millisecond
	e.heartbeatInterval = 60 * time.Millisecond

	tt := newTestTask("hb1")
	store := newFakeEngineStore()
	e.setTestStore(tt.ID, store)
	store.addIntentWithID(1, "open", "")

	var rounds atomic.Int64
	planCh := make(chan int64, 16)
	e.planRoundHook = func(ctx context.Context, taskID int64, task *Task, triggers []agent.TriggerEvent) (bool, string, error) {
		n := rounds.Add(1)
		planCh <- n
		return false, "", nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		e.plannerLoop(ctx, tt)
	}()

	// Round 1: initial round stores goalFP = "1".
	tt.Notify()
	select {
	case <-planCh:
	case <-time.After(time.Second):
		t.Fatal("initial planning round did not run")
	}

	// Spam quiet-skipped edge wakes every 15ms (4x faster than 60ms heartbeat).
	// If quiet-skip reset the heartbeat timer, round 2 would never fire!
	ticker := time.NewTicker(15 * time.Millisecond)
	defer ticker.Stop()
	deadline := time.After(500 * time.Millisecond)
	var sawHeartbeat bool
	for !sawHeartbeat {
		select {
		case r := <-planCh:
			if r >= 2 {
				sawHeartbeat = true
			}
		case <-ticker.C:
			tt.NotifyDone(1)
		case <-deadline:
			t.Fatalf("heartbeat was starved by quiet-skipped edge wakes (rounds=%d)", rounds.Load())
		}
	}

	// Verify an actual non-skipped round (finding) DOES run immediately.
	tt.NotifyFinding(1, "confirmed bug")
	select {
	case r := <-planCh:
		if r < 3 {
			t.Fatalf("expected round >= 3 after finding, got %d", r)
		}
	case <-time.After(time.Second):
		t.Fatal("finding edge wake did not trigger planning round")
	}

	cancel()
	<-done
}

func TestWorkerLoopNotifyFrontierAndTerminalExit(t *testing.T) {
	t.Run("wakes promptly on NotifyFrontier instead of sleeping 800ms", func(t *testing.T) {
		e := NewEngine(nil)
		tt := newTestTask("wl1")
		store := newFakeEngineStore()
		e.setTestStore(tt.ID, store)

		execCh := make(chan int64, 4)
		e.execIntentHook = func(ctx context.Context, name string, task *Task, intent *db.Node, hasChatMessage bool, requestID, message string) (harness.TerminalReason, agent.WriteCounts, error) {
			execCh <- intent.ID
			return harness.ReasonCompleted, agent.WriteCounts{}, nil
		}

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		done := make(chan struct{})
		go func() {
			defer close(done)
			e.workerLoop(ctx, tt, "work#1")
		}()

		// Wait until workerLoop has observed an empty frontier and entered idle wait.
		select {
		case <-store.frontierCh:
		case <-time.After(time.Second):
			t.Fatal("workerLoop did not poll frontier")
		}
		time.Sleep(25 * time.Millisecond)

		store.addIntentWithID(77, "open", "")
		start := time.Now()
		e.NotifyFrontier(tt.ID)

		select {
		case id := <-execCh:
			if id != 77 {
				t.Fatalf("executed intent %d, want 77", id)
			}
			if elapsed := time.Since(start); elapsed >= 300*time.Millisecond {
				t.Fatalf("workerLoop took %v to wake on NotifyFrontier (expected << 800ms)", elapsed)
			}
		case <-time.After(300 * time.Millisecond):
			t.Fatal("workerLoop did not wake promptly on NotifyFrontier")
		}

		tt.updateLifecycle(func(s *taskLifecycleState) { s.Status = "done" })
		e.NotifyFrontier(tt.ID)
		select {
		case <-done:
		case <-time.After(300 * time.Millisecond):
			t.Fatal("workerLoop did not exit cleanly when task became done")
		}
	})

	for _, term := range []string{"done", "failed", "timeout"} {
		t.Run("exits cleanly on terminal_"+term, func(t *testing.T) {
			e := NewEngine(nil)
			tt := newTestTask("wl-term-" + term)
			store := newFakeEngineStore()
			e.setTestStore(tt.ID, store)
			e.execIntentHook = func(ctx context.Context, name string, task *Task, intent *db.Node, hasChatMessage bool, requestID, message string) (harness.TerminalReason, agent.WriteCounts, error) {
				return harness.ReasonCompleted, agent.WriteCounts{}, nil
			}

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan struct{})
			go func() {
				defer close(done)
				e.workerLoop(ctx, tt, "work#1")
			}()

			select {
			case <-store.frontierCh:
			case <-time.After(time.Second):
				t.Fatal("workerLoop did not poll frontier")
			}

			tt.updateLifecycle(func(s *taskLifecycleState) { s.Status = term })
			e.NotifyFrontier(tt.ID)

			select {
			case <-done:
			case <-time.After(300 * time.Millisecond):
				t.Fatalf("workerLoop did not exit cleanly on terminal status %q", term)
			}
		})
	}

	t.Run("revival via Engine.Run respawns exited workerLoop", func(t *testing.T) {
		e := NewEngine(nil)
		e.debounce = 5 * time.Millisecond
		tt := newTestTask("wl-revive")
		store := newFakeEngineStore()
		e.setTestStore(tt.ID, store)

		execCh := make(chan int64, 4)
		e.execIntentHook = func(ctx context.Context, name string, task *Task, intent *db.Node, hasChatMessage bool, requestID, message string) (harness.TerminalReason, agent.WriteCounts, error) {
			execCh <- intent.ID
			return harness.ReasonCompleted, agent.WriteCounts{}, nil
		}
		e.planRoundHook = func(ctx context.Context, taskID int64, task *Task, triggers []agent.TriggerEvent) (bool, string, error) {
			return false, "", nil
		}

		ctx, cancel := context.WithCancel(context.Background())
		defer func() {
			cancel()
			_ = e.Wait(context.Background())
		}()

		store.addIntentWithID(1, "open", "")
		e.Run(ctx, tt)
		select {
		case id := <-execCh:
			if id != 1 {
				t.Fatalf("got intent %d, want 1", id)
			}
		case <-time.After(time.Second):
			t.Fatal("initial worker did not execute intent 1")
		}

		// Transition to terminal -> worker exits cleanly (liveWorkers drops to 0).
		tt.updateLifecycle(func(s *taskLifecycleState) { s.Status = "done" })
		e.NotifyFrontier(tt.ID)
		deadline := time.Now().Add(time.Second)
		for time.Now().Before(deadline) {
			e.workerMu.Lock()
			live := e.liveWorkers[tt.ID]
			e.workerMu.Unlock()
			if live == 0 {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		e.workerMu.Lock()
		live := e.liveWorkers[tt.ID]
		e.workerMu.Unlock()
		if live != 0 {
			t.Fatalf("expected 0 live workers after terminal status, got %d", live)
		}

		// Revive task and add new work -> Run respawns workerLoop.
		tt.updateLifecycle(func(s *taskLifecycleState) { s.Status = "running" })
		store.addIntentWithID(2, "open", "")
		e.Run(ctx, tt)

		select {
		case id := <-execCh:
			if id != 2 {
				t.Fatalf("got intent %d after revival, want 2", id)
			}
		case <-time.After(time.Second):
			t.Fatal("revived task did not respawn workerLoop to execute intent 2")
		}
	})
}

func TestEngineLoopDetectionMarksExhaustedAndNotifies(t *testing.T) {
	cases := []struct {
		name     string
		loopErr  error
		viaCause bool
		wantKind string
	}{
		{name: "sweep_loop_err", loopErr: agent.ErrSweepLoopDetected, viaCause: false, wantKind: "sweep_abort"},
		{name: "sweep_loop_cause", loopErr: agent.ErrSweepLoopDetected, viaCause: true, wantKind: "sweep_abort"},
		{name: "poll_loop_err", loopErr: agent.ErrPollLoopDetected, viaCause: false, wantKind: "poll_abort"},
		{name: "poll_loop_cause", loopErr: agent.ErrPollLoopDetected, viaCause: true, wantKind: "poll_abort"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := NewEngine(nil)
			tt := newTestTask("loop-" + tc.name)
			store := newFakeEngineStore()
			e.setTestStore(tt.ID, store)
			intent := store.addIntentWithID(5, "running", "tok-5")
			store.addIntentWithID(6, "open", "") // keep another open intent in frontier to verify trigger bypasses quietSkipEdge
			e.goalFP.Store(tt.ID, "1")

			e.execIntentHook = func(ctx context.Context, name string, task *Task, in *db.Node, hasChatMessage bool, requestID, message string) (harness.TerminalReason, agent.WriteCounts, error) {
				if tc.viaCause {
					e.workMu.Lock()
					run := e.work[in.ID]
					e.workMu.Unlock()
					if run != nil {
						run.cancel(tc.loopErr)
					}
					return harness.ReasonAbortedTools, agent.WriteCounts{}, context.Canceled
				}
				return harness.ReasonCompleted, agent.WriteCounts{}, tc.loopErr
			}

			if !e.beginTaskOperation(tt.ID) {
				t.Fatal("beginTaskOperation failed")
			}
			ok := e.runIntent(context.Background(), tt, "work#1", nil, intent, "tok-5", "", "")
			e.decInflight(tt.ID)
			if !ok {
				t.Fatal("runIntent returned false")
			}

			if got := store.settledState[5]; got != "exhausted" {
				t.Fatalf("intent settled state = %q, want exhausted", got)
			}

			// Verify a confirmed KindFact was recorded and linked from intent #5.
			var factCount int
			var linked bool
			store.mu.Lock()
			for _, n := range store.nodes {
				if n.Kind == db.KindFact && n.State == "confirmed" {
					factCount++
					for _, l := range store.links {
						if l.from == 5 && l.rel == db.RelYields && l.to == n.ID {
							linked = true
						}
					}
				}
			}
			acts := append([]db.Activity(nil), store.activities...)
			store.mu.Unlock()
			if factCount == 0 || !linked {
				t.Fatalf("expected confirmed fact linked via yields from intent #5, factCount=%d linked=%v", factCount, linked)
			}

			var sawResult, sawAskOp bool
			for _, a := range acts {
				if a.Kind == "result" && !a.IsError && a.NodeID != nil && *a.NodeID == 5 {
					sawResult = true
				}
				if strings.Contains(a.Summary, db.OperatorQuestionPrefix) {
					sawAskOp = true
				}
			}
			if !sawResult {
				t.Fatalf("expected non-error result activity on intent #5, got: %+v", acts)
			}
			if sawAskOp {
				t.Fatalf("loop detection must NOT emit OPERATOR INPUT REQUESTED activity: %+v", acts)
			}

			// Verify planner wake + non-quiet trigger.
			select {
			case <-tt.notify:
			default:
				t.Fatal("expected t.Notify() wake after loop detection")
			}
			if e.quietSkipEdge(tt) {
				t.Fatal("quietSkipEdge must NOT skip while sweep/poll abort trigger is pending")
			}
			triggers := tt.drainTriggers()
			if len(triggers) != 1 || triggers[0].Kind != tc.wantKind || triggers[0].IntentID != 5 {
				t.Fatalf("triggers = %+v, want [{Kind:%s IntentID:5}]", triggers, tc.wantKind)
			}
		})
	}

	t.Run("ask_operator AbortOperatorHandoff still parks in paused", func(t *testing.T) {
		e := NewEngine(nil)
		tt := newTestTask("loop-ask-op")
		store := newFakeEngineStore()
		e.setTestStore(tt.ID, store)
		intent := store.addIntentWithID(8, "running", "tok-8")

		e.execIntentHook = func(ctx context.Context, name string, task *Task, in *db.Node, hasChatMessage bool, requestID, message string) (harness.TerminalReason, agent.WriteCounts, error) {
			go func() {
				_ = e.ControlWorkWithCause(context.Background(), in.ID, "pause", agent.AbortOperatorHandoff)
			}()
			<-ctx.Done()
			return harness.ReasonAbortedTools, agent.WriteCounts{}, errors.New("cancelled for operator handoff")
		}

		if !e.beginTaskOperation(tt.ID) {
			t.Fatal("beginTaskOperation failed")
		}
		ok := e.runIntent(context.Background(), tt, "work#1", nil, intent, "tok-8", "", "")
		e.decInflight(tt.ID)
		if !ok {
			t.Fatal("runIntent returned false")
		}
		if got := store.settledState[8]; got != "paused" {
			t.Fatalf("ask_operator handoff state = %q, want paused", got)
		}
	})
}

func TestDrainIfAllQuietPreservesNonQuietTrigger(t *testing.T) {
	tt := newTestTask("q-toctou")
	tt.NotifyDone(1)
	tt.NotifyFinding(1, "sqli on /login")

	if tt.drainIfAllQuiet() {
		t.Fatal("drainIfAllQuiet must return false when a finding trigger is pending")
	}
	left := tt.drainTriggers()
	if len(left) != 2 || left[1].Kind != "finding" {
		t.Fatalf("expected triggers preserved after false drainIfAllQuiet, got %+v", left)
	}

	tt.NotifyDone(2)
	if !tt.drainIfAllQuiet() {
		t.Fatal("drainIfAllQuiet must return true and drain when only quiet triggers exist")
	}
	if left := tt.drainTriggers(); len(left) != 0 {
		t.Fatalf("expected empty pendingTriggers after true drainIfAllQuiet, got %+v", left)
	}
}

func TestConcurrentEngineRunSpawnsExactWorkers(t *testing.T) {
	e := NewEngine(nil)
	e.debounce = 5 * time.Millisecond
	tt := newTestTask("conc-run")
	store := newFakeEngineStore()
	e.setTestStore(tt.ID, store)
	e.execIntentHook = func(ctx context.Context, name string, task *Task, intent *db.Node, hasChatMessage bool, requestID, message string) (harness.TerminalReason, agent.WriteCounts, error) {
		return harness.ReasonCompleted, agent.WriteCounts{}, nil
	}
	e.planRoundHook = func(ctx context.Context, taskID int64, task *Task, triggers []agent.TriggerEvent) (bool, string, error) {
		return false, "", nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer func() {
		cancel()
		_ = e.Wait(context.Background())
	}()

	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			e.Run(ctx, tt)
		}()
	}
	close(start)
	wg.Wait()

	e.workerMu.Lock()
	live := e.liveWorkers[tt.ID]
	e.workerMu.Unlock()
	if live != 1 {
		t.Fatalf("concurrent Engine.Run liveWorkers = %d, want 1", live)
	}
}
