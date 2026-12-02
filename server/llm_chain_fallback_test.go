package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmpool"
	"github.com/Autumn-27/norma/llm"
)

// An LLM outage may be waited out; an answering model that broke the contract,
// a rejected request and every non-LLM error stay failures.
func TestGoalDecompositionCanWait(t *testing.T) {
	t.Parallel()
	wrap := func(err error) error { return fmt.Errorf("goal decomposition failed: %w", err) }
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"chain exhausted", wrap(&taskLLMError{taskID: "7", chainExhausted: true, cause: errors.New("anthropic: status 402: Insufficient Balance")}), true},
		{"no credit", wrap(errors.New(`anthropic: status 402: {"type":"error","error":{"type":"billing_error","message":"Insufficient Balance"}}`)), true},
		{"pool exhausted", wrap(fmt.Errorf("%w: openai: status 503: upstream", llmpool.ErrExhausted)), true},
		{"rejected key", wrap(errors.New("openai: status 401: invalid api key")), true},
		{"unknown model", wrap(errors.New("openai: status 404: model not found")), true},
		{"overload", wrap(errors.New("openai: status 503: overloaded")), true},
		{"rate limit", wrap(errors.New("openai: status 429: too many requests")), true},
		{"connection refused", wrap(errors.New(`Post "http://127.0.0.1:1/v1/chat/completions": dial tcp 127.0.0.1:1: connect: connection refused`)), true},
		{"contract", fmt.Errorf("%w after retry (model returned plain text instead of a structured tool call)", agent.ErrGoalDecompositionContract), false},
		{"empty input", agent.ErrGoalDecompositionEmptyInput, false},
		{"no provider", fmt.Errorf("task 7 has no available fallback LLM provider: %w", agent.ErrGoalDecompositionNoProvider), false},
		{"bad request", wrap(errors.New("openai: status 400: invalid tool schema")), false},
		{"request too long", wrap(errors.New("openai: status 400: maximum context length exceeded")), false},
		{"database", errors.New("goal decomposition failed to read persisted goals: pq: relation does not exist"), false},
		{"no goals", errors.New("goal decomposition produced no valid goals"), false},
	}
	for _, c := range cases {
		if got := goalDecompositionCanWait(c.err); got != c.want {
			t.Errorf("%s: goalDecompositionCanWait=%v, want %v (%v)", c.name, got, c.want, c.err)
		}
	}
}

func TestGoalDecompositionRetryDelayIsCapped(t *testing.T) {
	t.Parallel()
	if got := goalDecompositionRetryDelay(0); got != 15*time.Second {
		t.Fatalf("first delay=%v, want 15s", got)
	}
	previous := time.Duration(0)
	for attempt := 0; attempt < 40; attempt++ {
		got := goalDecompositionRetryDelay(attempt)
		if got < previous || got > goalDecompositionMaxDelay {
			t.Fatalf("attempt %d: delay=%v after %v (cap %v)", attempt, got, previous, goalDecompositionMaxDelay)
		}
		previous = got
	}
	if previous != goalDecompositionMaxDelay {
		t.Fatalf("delay never reached the cap: %v", previous)
	}
}

// chainThenFallbackHooks scripts a one-profile chain whose profile is out of
// credit, and a fallback provider that serves the call once the chain is marked
// exhausted. fallbackOn is what the bound-profile fallback switch says.
func chainThenFallbackHooks(chain, fallback llm.Provider, fallbackOn bool, transitions *int) taskLLMStreamHooks {
	exhausted := false
	return taskLLMStreamHooks{
		current: func(context.Context) (taskLLMSelection, error) {
			if !exhausted {
				return taskLLMSelection{profileID: 11, provider: chain}, nil
			}
			if !fallbackOn {
				return taskLLMSelection{}, &taskLLMError{taskID: "7", chainExhausted: true, cause: errors.New("all selected profiles are quota exhausted")}
			}
			return taskLLMSelection{provider: fallback}, nil
		},
		exhaust: func(taskLLMSelection, error) (db.TaskLLMTransition, error) {
			exhausted = true
			return db.TaskLLMTransition{PreviousProfileID: 11, Advanced: true, ChainExhausted: true}, nil
		},
		transition: func(taskLLMSelection, db.TaskLLMTransition, error) { *transitions++ },
		fallback:   func() bool { return fallbackOn },
	}
}

func TestTaskLLMStreamContinuesOnFallbackWhenChainExhausted(t *testing.T) {
	t.Parallel()
	chain := &scriptedLLMProvider{err: errors.New("anthropic: status 402: Insufficient Balance")}
	fallback := &scriptedLLMProvider{events: []llm.StreamEvent{{Type: llm.SETextDelta, Text: "ok"}}}
	transitions := 0
	events, err := collectTaskLLMStream(streamTaskLLM(context.Background(), "7", llm.CompletionRequest{},
		chainThenFallbackHooks(chain, fallback, true, &transitions)))
	if err != nil {
		t.Fatalf("stream with fallback: %v", err)
	}
	if len(events) != 1 || events[0].Text != "ok" {
		t.Fatalf("events=%+v, want the fallback provider's answer", events)
	}
	if chain.calls != 1 || fallback.calls != 1 || transitions != 1 {
		t.Fatalf("chain calls=%d fallback calls=%d transitions=%d, want 1/1/1", chain.calls, fallback.calls, transitions)
	}

	// Counterpart: the switch off keeps the exhausted chain a hard stop.
	chain = &scriptedLLMProvider{err: errors.New("anthropic: status 402: Insufficient Balance")}
	fallback = &scriptedLLMProvider{events: []llm.StreamEvent{{Type: llm.SETextDelta, Text: "ok"}}}
	transitions = 0
	_, err = collectTaskLLMStream(streamTaskLLM(context.Background(), "7", llm.CompletionRequest{},
		chainThenFallbackHooks(chain, fallback, false, &transitions)))
	if !isTaskLLMChainExhausted(err) {
		t.Fatalf("fallback off: err=%v, want chain exhausted", err)
	}
	if fallback.calls != 0 {
		t.Fatalf("fallback off: fallback provider was called %d times", fallback.calls)
	}
}

func TestTaskLLMCompleteContinuesOnFallbackWhenChainExhausted(t *testing.T) {
	t.Parallel()
	chain := &scriptedLLMProvider{err: errors.New("anthropic: status 402: Insufficient Balance")}
	fallback := &scriptedLLMProvider{events: []llm.StreamEvent{{Type: llm.SETextDelta, Text: "ok"}}}
	transitions := 0
	_, _, _, err := completeTaskLLM(context.Background(), "7", llm.CompletionRequest{},
		chainThenFallbackHooks(chain, fallback, true, &transitions))
	if err != nil {
		t.Fatalf("complete with fallback: %v", err)
	}
	if chain.calls != 1 || fallback.calls != 1 || transitions != 1 {
		t.Fatalf("chain calls=%d fallback calls=%d transitions=%d, want 1/1/1", chain.calls, fallback.calls, transitions)
	}

	chain = &scriptedLLMProvider{err: errors.New("anthropic: status 402: Insufficient Balance")}
	fallback = &scriptedLLMProvider{events: []llm.StreamEvent{{Type: llm.SETextDelta, Text: "ok"}}}
	transitions = 0
	_, _, _, err = completeTaskLLM(context.Background(), "7", llm.CompletionRequest{},
		chainThenFallbackHooks(chain, fallback, false, &transitions))
	if !isTaskLLMChainExhausted(err) || fallback.calls != 0 {
		t.Fatalf("fallback off: err=%v fallback calls=%d, want chain exhausted and 0", err, fallback.calls)
	}
}

// Output that already reached the caller is never replayed on the fallback. The
// call ends as a router-handled error, but not as "chain exhausted": the task
// still has the pool, so the intent must not end as quota-blocked work.
func TestTaskLLMStreamMidStreamQuotaWithFallbackIsNotChainExhausted(t *testing.T) {
	t.Parallel()
	chain := &scriptedLLMProvider{
		events: []llm.StreamEvent{{Type: llm.SETextDelta, Text: "partial"}},
		err:    errors.New("anthropic: status 402: Insufficient Balance"),
	}
	fallback := &scriptedLLMProvider{events: []llm.StreamEvent{{Type: llm.SETextDelta, Text: "ok"}}}
	transitions := 0
	events, err := collectTaskLLMStream(streamTaskLLM(context.Background(), "7", llm.CompletionRequest{},
		chainThenFallbackHooks(chain, fallback, true, &transitions)))
	if !isTaskLLMRuntimeError(err) || isTaskLLMChainExhausted(err) {
		t.Fatalf("err=%v, want a router-handled error that is not chain exhausted", err)
	}
	if len(events) != 1 || events[0].Text != "partial" || fallback.calls != 0 {
		t.Fatalf("events=%+v fallback calls=%d, want the partial output and no replay", events, fallback.calls)
	}
}

// poolSwitches sets the two failover switches for one test and restores them.
func poolSwitches(t *testing.T, m *Manager, pool, bindFallback bool) {
	t.Helper()
	prevPool, prevBind := m.LLMPoolEnabled(), m.LLMPoolBindFallback()
	if err := m.SetLLMPoolEnabled(pool); err != nil {
		t.Fatal(err)
	}
	if err := m.SetLLMPoolBindFallback(bindFallback); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = m.SetLLMPoolEnabled(prevPool)
		_ = m.SetLLMPoolBindFallback(prevBind)
	})
}

// goalsLLM is a fake OpenAI endpoint for goal decomposition. While broke it
// answers 402 "Insufficient Balance"; otherwise the first call of a
// conversation submits set_goals and every later call answers plain text.
type goalsLLM struct {
	*httptest.Server
	broke atomic.Bool
	mu    sync.Mutex
	calls int
	paid  int
}

func newGoalsLLM(t *testing.T, broke bool) *goalsLLM {
	t.Helper()
	g := &goalsLLM{}
	g.broke.Store(broke)
	g.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Stream   bool `json:"stream"`
			Messages []struct {
				Role string `json:"role"`
			} `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		g.mu.Lock()
		g.calls++
		g.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if g.broke.Load() {
			w.WriteHeader(http.StatusPaymentRequired)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"type": "billing_error", "message": "Insufficient Balance"}})
			return
		}
		g.mu.Lock()
		g.paid++
		g.mu.Unlock()
		toolAnswered := false
		for _, m := range req.Messages {
			if m.Role == "tool" {
				toolAnswered = true
			}
		}
		message := map[string]any{"role": "assistant", "content": "done"}
		finish := "stop"
		if !toolAnswered {
			message = map[string]any{"role": "assistant", "content": "", "tool_calls": []map[string]any{{
				"index": 0, "id": "call_1", "type": "function",
				"function": map[string]any{"name": "set_goals", "arguments": `{"goals":[{"text":"Audit lab target"}]}`},
			}}}
			finish = "tool_calls"
		}
		// The task router picks streaming or not from the profile it resolves at
		// that moment, so the endpoint answers both ways.
		if req.Stream {
			w.Header().Set("Content-Type", "text/event-stream")
			for _, chunk := range []map[string]any{
				{"index": 0, "delta": message, "finish_reason": nil},
				{"index": 0, "delta": map[string]any{}, "finish_reason": finish},
			} {
				blob, _ := json.Marshal(map[string]any{"id": "chatcmpl-test", "object": "chat.completion.chunk", "model": "mock-local", "choices": []map[string]any{chunk}})
				fmt.Fprintf(w, "data: %s\n\n", blob)
			}
			fmt.Fprint(w, "data: [DONE]\n\n")
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id": "chatcmpl-test", "object": "chat.completion", "model": "mock-local",
			"choices": []map[string]any{{"index": 0, "message": message, "finish_reason": finish}},
			"usage":   map[string]any{"prompt_tokens": 20, "completion_tokens": 12, "total_tokens": 32},
		})
	}))
	t.Cleanup(g.Close)
	return g
}

func (g *goalsLLM) counts() (calls, paid int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.calls, g.paid
}

func (g *goalsLLM) profile(t *testing.T, m *Manager, name string) int64 {
	t.Helper()
	id, err := m.pg.SaveProfile(&db.LLMProfile{
		Name: fmt.Sprintf("%s-%d", name, time.Now().UnixNano()), Format: "openai",
		BaseURL: g.URL + "/v1", Model: "mock-local", APIKey: "test-key", Streaming: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`UPDATE llm_profiles SET is_default=false WHERE id=$1`, id)
		_ = m.pg.DeleteProfile(id)
	})
	return id
}

func taskActivitySummaries(t *testing.T, task *Task) []string {
	t.Helper()
	acts, _, err := task.Store.ActivityList(nil, 0, 500)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]string, 0, len(acts))
	for _, a := range acts {
		out = append(out, a.Summary)
	}
	return out
}

func containsSummary(summaries []string, part string) bool {
	for _, s := range summaries {
		if strings.Contains(s, part) {
			return true
		}
	}
	return false
}

// A task whose only LLM profile is out of credit is not failed: goal
// decomposition waits, and continues once the operator resets the chain.
func TestStartTaskEngineWaitsWhileNoLLMAnswers(t *testing.T) {
	skipWithoutDSN(t)
	prevDelay := goalDecompositionRetryDelay
	goalDecompositionRetryDelay = func(int) time.Duration { return 20 * time.Millisecond }
	t.Cleanup(func() { goalDecompositionRetryDelay = prevDelay })

	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, "", m.dir, m.dir)
	t.Cleanup(func() { stopTestServer(t, s, cancel) })
	poolSwitches(t, m, false, false)
	// The planner must not run after decomposition: this test is about the start.
	s.engine.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return nil, nil })

	mock := newGoalsLLM(t, true)
	pid := mock.profile(t, m, "wait-for-llm")
	task, err := m.CreateTaskWithOptions("wait for llm", "Audit lab target 10.10.52.1", db.TaskCreateOptions{LLMProfileIDs: []int64{pid}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })

	done := make(chan struct{})
	go func() {
		defer close(done)
		s.startTaskEngine(task)
	}()

	deadline := time.Now().Add(20 * time.Second)
	for !containsSummary(taskActivitySummaries(t, task), "Goal decomposition is waiting for a working LLM") {
		if time.Now().After(deadline) {
			t.Fatalf("no waiting note; activities: %q", taskActivitySummaries(t, task))
		}
		select {
		case <-done:
			t.Fatalf("startTaskEngine returned instead of waiting; status=%q activities=%q", task.lifecycleSnapshot().Status, taskActivitySummaries(t, task))
		case <-time.After(20 * time.Millisecond):
		}
	}
	if st := task.lifecycleSnapshot().Status; isTerminalStatus(st) {
		t.Fatalf("task status=%q while no LLM answers, want a live task", st)
	}
	if goals, _ := task.Store.ListByKind(db.KindGoal, 10); len(goals) != 0 {
		t.Fatalf("goals were materialized without an LLM: %d", len(goals))
	}

	// The account is topped up and the operator resets the chain ("Save and reset").
	mock.broke.Store(false)
	if _, err := m.ReplaceTaskLLMProfiles(task.ID, []int64{pid}, pid); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatalf("goal decomposition did not continue after the chain reset; activities: %q", taskActivitySummaries(t, task))
	}
	if st := task.lifecycleSnapshot().Status; isTerminalStatus(st) {
		t.Fatalf("task status=%q after recovery, want a live task; activities: %q", st, taskActivitySummaries(t, task))
	}
	goals, err := task.Store.ListByKind(db.KindGoal, 10)
	if err != nil || len(goals) != 1 {
		t.Fatalf("goals after recovery: %d (%v), want 1", len(goals), err)
	}
	if containsSummary(taskActivitySummaries(t, task), "Goal decomposition failed") {
		t.Fatalf("task reported a failed decomposition: %q", taskActivitySummaries(t, task))
	}
}

// With failover and bound-profile fallback on, a task pinned to a profile that
// is out of credit decomposes its goals on the pool instead of failing.
func TestPinnedTaskFallsBackToPoolWhenBindFallbackOn(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, "", m.dir, m.dir)
	t.Cleanup(func() { stopTestServer(t, s, cancel) })
	poolSwitches(t, m, true, true)

	broke := newGoalsLLM(t, true)
	healthy := newGoalsLLM(t, false)
	pinned := broke.profile(t, m, "pinned-broke")
	global := healthy.profile(t, m, "global-healthy")
	if err := m.pg.SetActiveProfile(global); err != nil {
		t.Fatal(err)
	}
	s.invalidateProfileAgents()
	s.reapplyActiveProfile()
	if !s.chainFallbackAvailable() {
		t.Fatal("fallback must be available with both switches on and an active profile")
	}

	task, err := m.CreateTaskWithOptions("pinned fallback", "Audit lab target 10.10.52.1", db.TaskCreateOptions{LLMProfileIDs: []int64{pinned}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })

	goals, err := s.createGoals(ctx, task, func(r db.Activity) { s.engine.emitActivity(task, r) })
	if err != nil {
		t.Fatalf("goal decomposition with pool fallback: %v", err)
	}
	if len(goals) != 1 || goals[0].Text != "Audit lab target" {
		t.Fatalf("goals=%+v, want the one goal the healthy profile submitted", goals)
	}
	if calls, _ := broke.counts(); calls == 0 {
		t.Fatal("the pinned profile was never tried")
	}
	if _, paid := healthy.counts(); paid == 0 {
		t.Fatal("the healthy pool profile never answered")
	}
	stored, err := m.pg.GetTask(mustTaskID(t, task.ID))
	if err != nil || stored == nil {
		t.Fatalf("GetTask: %v %v", stored, err)
	}
	if stored.LLMFailoverState != "chain_exhausted" {
		t.Fatalf("chain state=%q, want chain_exhausted (the pinned profile is out of credit)", stored.LLMFailoverState)
	}
	if !s.taskRuntimeAvailable(task, "planner", "worker") {
		t.Fatal("the task must stay runnable on the pool")
	}
	resolved, err := s.resolveTaskRoleLLM(task, "worker")
	if err != nil || !resolved.Available || resolved.ProfileID == nil || *resolved.ProfileID != global {
		t.Fatalf("worker resolution=%+v err=%v, want the global profile", resolved, err)
	}
	state := s.taskState(task)
	if note, _ := state["llm_note"].(string); !strings.Contains(note, "failover pool") {
		t.Fatalf("task_state=%v, want an llm_note naming the failover pool", state)
	}
	summaries := taskActivitySummaries(t, task)
	if !containsSummary(summaries, "subsequent calls use the LLM failover pool") {
		t.Fatalf("no fallback notice in the task stream: %q", summaries)
	}
	if reason, _ := task.Store.LastTaskError(); reason != "" {
		t.Fatalf("the fallback notice counts as a task error: %q", reason)
	}

	// Counterpart: with the fallback switch off the same exhausted chain is a hard stop.
	if err := m.SetLLMPoolBindFallback(false); err != nil {
		t.Fatal(err)
	}
	if s.taskRuntimeAvailable(task, "planner", "worker") {
		t.Fatal("fallback off: an exhausted chain must not borrow the global provider")
	}
	if _, err := s.agentsForTask(task).runtime.currentFor(ctx); !isTaskLLMChainExhausted(err) {
		t.Fatalf("fallback off: currentFor err=%v, want chain exhausted", err)
	}
	resolved, err = s.resolveTaskRoleLLM(task, "worker")
	if err != nil || resolved.Available {
		t.Fatalf("fallback off: worker resolution=%+v err=%v, want unavailable", resolved, err)
	}
}

// Work an exhausted chain blocked continues once the fallback gives the task an
// LLM again, and only then.
func TestResumeQuotaBlockedTasksNeedsFallback(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	poolSwitches(t, m, true, false)

	profileID, err := m.pg.SaveProfile(&db.LLMProfile{
		Name: fmt.Sprintf("resume-quota-blocked-%d", time.Now().UnixNano()), Format: "openai", Model: "test-model", APIKey: "test-key",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteProfile(profileID) })
	blocked := func(name string) (*Task, int64) {
		task, err := m.CreateTaskWithOptions(name, "resume intent", db.TaskCreateOptions{LLMProfileIDs: []int64{profileID}})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
		intentID, err := task.Store.AddIntent(map[string]any{"action": "retry after fallback"}, 1, nil, "planner")
		if err != nil {
			t.Fatal(err)
		}
		if transition, err := m.pg.MarkTaskLLMProfileQuotaExhausted(mustTaskID(t, task.ID), profileID, "insufficient_quota"); err != nil || !transition.ChainExhausted {
			t.Fatalf("exhaust task chain: transition=%+v err=%v", transition, err)
		}
		if err := task.Store.SetIntentBlockedReason(intentID, db.IntentBlockedLLMQuota); err != nil {
			t.Fatal(err)
		}
		return task, intentID
	}
	live, liveIntent := blocked("quota blocked live")
	ended, endedIntent := blocked("quota blocked ended")
	if won, err := m.SetTaskStatusGuarded(ended.ID, "failed", ""); err != nil || !won {
		t.Fatalf("end task: won=%v err=%v", won, err)
	}
	stateOf := func(task *Task, id int64) string {
		node, err := task.Store.GetNode(id)
		if err != nil || node == nil {
			t.Fatalf("GetNode: %v %v", node, err)
		}
		return node.State
	}

	s := &Server{m: m, llmOn: true, llmProv: &scriptedLLMProvider{}, provByProfile: map[int64]*provEntry{}}
	for _, task := range []*Task{live, ended} {
		pt, err := m.pg.GetTask(mustTaskID(t, task.ID))
		if err != nil || pt == nil {
			t.Fatalf("GetTask: %v %v", pt, err)
		}
		s.syncTaskLLMState(pt)
	}

	s.resumeQuotaBlockedTasks()
	if got := stateOf(live, liveIntent); got != "blocked" {
		t.Fatalf("fallback off: intent state=%q, want blocked", got)
	}

	if err := m.SetLLMPoolBindFallback(true); err != nil {
		t.Fatal(err)
	}
	s.resumeQuotaBlockedTasks()
	if got := stateOf(live, liveIntent); got != "open" {
		t.Fatalf("fallback on: intent state=%q, want open", got)
	}
	if got := stateOf(ended, endedIntent); got != "blocked" {
		t.Fatalf("ended task: intent state=%q, want blocked (a terminal task is left alone)", got)
	}
}

// list_llm_profiles tells the orchestration agent which profile is failing, and
// spawn_task warns when a task is pinned to such a profile.
func TestListLLMProfilesReportsHealthAndSpawnWarns(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, "", m.dir, m.dir)
	t.Cleanup(func() { stopTestServer(t, s, cancel) })
	poolSwitches(t, m, true, false)
	// No planner or worker: the test is about the two tool results.
	s.engine.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return nil, nil })

	mock := newGoalsLLM(t, true)
	failing := mock.profile(t, m, "health-failing")
	healthy := mock.profile(t, m, "health-ok")
	t.Cleanup(func() { s.llmHealth.Reset(failing) })
	const secretLooking = "Insufficient Balance"
	if !s.llmHealth.Trip(failing, "openai: status 402: "+secretLooking+"\nsecond line", true) {
		t.Fatal("a hard failure must trip the breaker")
	}

	res, err := s.toolListLLMProfiles().Call(ctx, json.RawMessage(`{}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("list_llm_profiles: err=%v res=%s", err, res.Flatten())
	}
	var list struct {
		Profiles []struct {
			ID             int64  `json:"id"`
			Health         string `json:"health"`
			LastError      string `json:"last_error"`
			Cooldown       int    `json:"cooldown_seconds"`
			InFailoverPool bool   `json:"in_failover_pool"`
		} `json:"profiles"`
		FailoverPoolEnabled  bool `json:"failover_pool_enabled"`
		BoundProfileFallback bool `json:"bound_profile_fallback"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &list); err != nil {
		t.Fatalf("%v: %s", err, res.Flatten())
	}
	if !list.FailoverPoolEnabled || list.BoundProfileFallback {
		t.Fatalf("switches=%v/%v, want pool on and bound fallback off", list.FailoverPoolEnabled, list.BoundProfileFallback)
	}
	seen := map[int64]bool{}
	for _, p := range list.Profiles {
		seen[p.ID] = true
		switch p.ID {
		case failing:
			if p.Health != "tripped" || p.Cooldown <= 0 || p.LastError != "openai: status 402: "+secretLooking || !p.InFailoverPool {
				t.Fatalf("failing profile=%+v, want tripped with cool-down, the first error line and pool membership", p)
			}
		case healthy:
			if p.Health != "ok" || p.LastError != "" || p.Cooldown != 0 {
				t.Fatalf("healthy profile=%+v, want ok without error fields", p)
			}
		}
	}
	if !seen[failing] || !seen[healthy] {
		t.Fatalf("profiles missing from the list: %s", res.Flatten())
	}
	if strings.Contains(res.Flatten(), "test-key") {
		t.Fatalf("list_llm_profiles leaked an API key: %s", res.Flatten())
	}

	spawn := func(profile int64) string {
		t.Helper()
		in, _ := json.Marshal(map[string]any{"description": "pin check", "goal": "map pin.example.test", "llm_profile_id": profile})
		res, err := s.toolSpawnTask().Call(ctx, in, nil)
		if err != nil || res.IsError {
			t.Fatalf("spawn_task: err=%v res=%s", err, res.Flatten())
		}
		out := res.Flatten()
		first, _, _ := strings.Cut(out, "\n")
		taskID := strings.TrimSpace(strings.TrimPrefix(first, "task created:"))
		if _, ok := m.Task(taskID); !ok {
			t.Fatalf("spawn_task output %q names no task", out)
		}
		t.Cleanup(func() { _, _ = m.DeleteTask(taskID, DeleteTaskOptions{}) })
		return out
	}
	warned := spawn(failing)
	if !strings.Contains(warned, fmt.Sprintf("warning: LLM profile #%d is failing right now", failing)) ||
		!strings.Contains(warned, secretLooking) || !strings.Contains(warned, "waits until this profile answers again") {
		t.Fatalf("spawn_task on a tripped profile=%q, want a warning with the reason and the consequence", warned)
	}
	if clean := spawn(healthy); strings.Contains(clean, "warning") {
		t.Fatalf("spawn_task on a healthy profile warned: %q", clean)
	}
}
