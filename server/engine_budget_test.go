package server

import (
	"bytes"
	"context"
	"log"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	pgdb "github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// With the budget env vars unset the engine decides exactly as before (no round
// stopped, no claim blocked, contexts untouched, every tool call let through);
// a task budget flips the same decisions once the task cannot afford a worker.
func TestEngineBudgetPassthroughAndGate(t *testing.T) {
	for _, k := range []string{"ARTEX_TASK_BUDGET_TOKENS", "ARTEX_TASK_BUDGET_TURNS", "ARTEX_INTENT_BUDGET_TOKENS", "ARTEX_INTENT_BUDGET_TURNS"} {
		t.Setenv(k, "")
	}
	ctx, task := context.Background(), &Task{ID: "7"}
	noSteer := func() (string, bool) { return "", false }
	e := NewEngine(nil)
	wctx, meter := e.budgetIntent(ctx, task.ID)
	if e.budgetStop(ctx, task) || e.budgetBlocksClaim(task.ID) || e.budgetRoundCtx(ctx, task, false) != ctx || wctx != ctx || meter != nil {
		t.Fatal("no budget: a decision or a context changed")
	}
	if block, _, _ := (steerHooks{drain: noSteer}).PreToolUse(ctx, "Bash", nil); block {
		t.Fatal("no budget: a tool call was refused")
	}

	t.Setenv("ARTEX_TASK_BUDGET_TOKENS", "100000")
	e = NewEngine(nil)
	_, meter = e.budgetIntent(ctx, task.ID)
	meter.Record(llm.Usage{InputTokens: 60_000}) // remaining 40k < default worker estimate 50k
	h := steerHooks{drain: noSteer, budget: meter}
	if block, _, _ := h.PreToolUse(ctx, "Bash", nil); !e.budgetBlocksClaim(task.ID) || block {
		t.Fatal("budget: claim must be blocked, the running worker (above the reserve) not")
	}
	meter.Record(llm.Usage{OutputTokens: 20_000}) // reaches the 20k reserve
	if block, msg, _ := h.PreToolUse(ctx, "Bash", nil); !block || msg != agent.WorkerBudgetWrapup {
		t.Fatalf("budget: exhausted run not sent to wrap-up (block=%v msg=%q)", block, msg)
	}
	if block, _, _ := h.PreToolUse(ctx, "record_fact", nil); block {
		t.Fatal("budget: write-back tool refused during the wrap-up")
	}
}

// A finished run that settled with the budget wrap-up must not gate its revive:
// after resetSettledRun the task plans and claims again, with a fresh ledger.
func TestResetSettledRunRestartsBudget(t *testing.T) {
	t.Setenv("ARTEX_TASK_BUDGET_TOKENS", "100000")
	t.Setenv("ARTEX_TASK_BUDGET_TURNS", "")
	t.Setenv("ARTEX_INTENT_BUDGET_TOKENS", "")
	t.Setenv("ARTEX_INTENT_BUDGET_TURNS", "")
	ctx, task := context.Background(), &Task{ID: "9"}
	e := NewEngine(nil)
	e.settling.Store(task.ID, true)
	l := e.budgetFor(task.ID)
	l.Record(llm.Usage{InputTokens: 90_000})
	l.BeginWrapup()
	if !e.isSettling(task.ID) || !e.budgetStop(ctx, task) || !e.budgetBlocksClaim(task.ID) {
		t.Fatal("settled run: wrap-up must gate the planner and the workers before the revive")
	}
	e.resetSettledRun(task.ID)
	if e.isSettling(task.ID) || e.budgetStop(ctx, task) || e.budgetBlocksClaim(task.ID) {
		t.Fatal("revived run: planner or workers still gated by the previous run")
	}
	if got := e.budgetFor(task.ID).State().Spent.Tokens; got != 0 {
		t.Fatalf("revived run: ledger not fresh, spent %d tokens", got)
	}
}

// With Postgres, resetSettledRun drops the ledger and the next one is seeded
// again from llm_usage. In-memory spend that was never written does not come
// back. A restore that lands on the wrap-up reserve leaves only that reserve,
// and the worker estimate starts from the defaults.
func TestResetSettledRunReseedsBudgetFromUsage(t *testing.T) {
	for _, k := range []string{"ARTEX_TASK_BUDGET_TURNS", "ARTEX_INTENT_BUDGET_TOKENS", "ARTEX_INTENT_BUDGET_TURNS"} {
		t.Setenv(k, "")
	}
	t.Setenv("ARTEX_TASK_BUDGET_TOKENS", "100000")
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		pgdb.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = m.Close() })

	taskID := strconv.FormatInt(time.Now().UnixNano(), 10)
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM llm_usage WHERE task_id=$1`, taskID)
	})
	// 100000 - wrap-up reserve (max(5%, 20000)) = 80000. One planner row.
	if err := m.pg.InsertLLMUsage(&pgdb.LLMUsage{
		TaskID: taskID, Worker: "planner", InputTokens: 80_000, Status: "ok",
	}); err != nil {
		t.Fatal(err)
	}
	e := NewEngine(m)
	task := &Task{ID: taskID}
	l := e.budgetFor(task.ID)
	st := l.State()
	if st.Spent.Tokens != 80_000 || st.Spent.Turns != 1 {
		t.Fatalf("seed spent=%+v, want 80000 tokens and 1 turn", st.Spent)
	}
	if st.Remaining.Tokens != st.Margin.Tokens || !st.AtMargin || st.Dispatch {
		t.Fatalf("restored task near the cap: remaining=%d margin=%d at=%v dispatch=%v",
			st.Remaining.Tokens, st.Margin.Tokens, st.AtMargin, st.Dispatch)
	}
	if st.Estimate.Tokens != agent.DefaultWorkerEstimateTokens || st.Estimate.Turns != agent.DefaultWorkerEstimateTurns {
		t.Fatalf("estimate=%+v, want the defaults (worker history is not restored)", st.Estimate)
	}

	l.Record(llm.Usage{InputTokens: 1000})
	l.BeginWrapup()
	e.settling.Store(task.ID, true)
	e.resetSettledRun(task.ID)
	if e.isSettling(task.ID) {
		t.Fatal("revived run is still marked settling")
	}
	again := e.budgetFor(task.ID)
	if again == l {
		t.Fatal("revive reused the deleted ledger")
	}
	got := again.State()
	if got.Spent.Tokens != 80_000 || got.Spent.Turns != 1 {
		t.Fatalf("reseed spent=%+v, want the usage row and not the in-memory extra", got.Spent)
	}
	if got.Remaining.Tokens != got.Margin.Tokens || got.Dispatch {
		t.Fatalf("reseed still past the wrap-up margin: remaining=%d margin=%d dispatch=%v",
			got.Remaining.Tokens, got.Margin.Tokens, got.Dispatch)
	}
}

func TestEngineBudgetWorkerReservationAndRelease(t *testing.T) {
	for _, k := range []string{"ARTEX_TASK_BUDGET_TOKENS", "ARTEX_TASK_BUDGET_TURNS", "ARTEX_INTENT_BUDGET_TOKENS", "ARTEX_INTENT_BUDGET_TURNS"} {
		t.Setenv(k, "")
	}
	ctx := context.Background()
	eNoBudget := NewEngine(nil)
	ran := false
	if !eNoBudget.budgetRunWorker(ctx, "task-none", 1, func(wctx context.Context, m *agent.IntentMeter) {
		ran = true
		if wctx != ctx || m != nil {
			t.Fatal("no budget: expected passthrough context and nil meter")
		}
	}) || !ran {
		t.Fatal("no budget: budgetRunWorker must admit and run callback")
	}

	// With a 120k task budget (20k reserve, 50k default worker estimate):
	// 2 workers may reserve concurrently; the 3rd is blocked until one releases.
	t.Setenv("ARTEX_TASK_BUDGET_TOKENS", "120000")
	e := NewEngine(nil)
	const taskID = "11"
	if !e.budgetReserveWorker(taskID, 101) || e.budgetBlocksClaim(taskID) {
		t.Fatal("worker 101 should reserve and leave room for a second worker")
	}
	if !e.budgetReserveWorker(taskID, 102) || !e.budgetBlocksClaim(taskID) {
		t.Fatal("worker 102 should reserve and then block a 3rd claim")
	}
	if e.budgetReserveWorker(taskID, 103) {
		t.Fatal("worker 103 must be rejected while 101 and 102 hold reservations")
	}
	e.budgetReleaseWorker(taskID, 101)
	if e.budgetBlocksClaim(taskID) {
		t.Fatal("releasing worker 101 should allow claiming again")
	}
	e.budgetReleaseWorker(taskID, 102)

	// budgetRunWorker releases even if fn panics, and folds meter.Finish() when returning normally.
	func() {
		defer func() { _ = recover() }()
		e.budgetRunWorker(ctx, taskID, 104, func(context.Context, *agent.IntentMeter) {
			panic("boom")
		})
	}()
	if l := e.budgetFor(taskID); l.State().Remaining.Tokens != 120_000 {
		t.Fatalf("after panic in budgetRunWorker: remaining = %d, want 120000 (reservation released)", l.State().Remaining.Tokens)
	}

	// Concurrent budgetRunWorker calls against a 70k budget admit only 1 worker at a time.
	t.Setenv("ARTEX_TASK_BUDGET_TOKENS", "70000")
	eConc := NewEngine(nil)
	var admitted atomic.Int32
	gate := make(chan struct{})
	release := make(chan struct{})
	var wg sync.WaitGroup
	for i := int64(1); i <= 3; i++ {
		wg.Add(1)
		go func(id int64) {
			defer wg.Done()
			<-gate
			eConc.budgetRunWorker(ctx, "12", id, func(_ context.Context, m *agent.IntentMeter) {
				admitted.Add(1)
				m.Record(llm.Usage{OutputTokens: 10_000})
				<-release
			})
		}(i)
	}
	close(gate)
	deadline := time.Now().Add(2 * time.Second)
	for admitted.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(25 * time.Millisecond)
	if got := admitted.Load(); got != 1 {
		close(release)
		wg.Wait()
		t.Fatalf("concurrent budgetRunWorker admissions = %d, want 1", got)
	}
	close(release)
	wg.Wait()
}

func TestRunWorkerStepRollsBackClaimWhenBudgetReserveDenied(t *testing.T) {
	t.Setenv("ARTEX_TASK_BUDGET_TOKENS", "70000")
	e := NewEngine(nil)
	tt := newTestTask("step-budget-rollback")
	store := newFakeEngineStore()
	e.setTestStore(tt.ID, store)
	store.addIntentWithID(11, "open", "")

	// Saturate the 70k budget (20k reserve + 50k default worker estimate) so the next
	// worker reservation is denied.
	if !e.budgetReserveWorker(tt.ID, 999) {
		t.Fatal("expected first reservation to succeed")
	}
	defer e.budgetReleaseWorker(tt.ID, 999)

	claimed := e.runWorkerStep(context.Background(), tt, "work#2", nil)
	if claimed {
		t.Fatal("runWorkerStep should return false when budgetReserveWorker denies admission")
	}
	if got := store.settledState[11]; got != "open" {
		t.Fatalf("intent #11 settledState = %q, want open (rolled back)", got)
	}
}

func TestEngineBudgetRunWorkerDoesNotDoubleCountLiveSpend(t *testing.T) {
	for _, k := range []string{"ARTEX_TASK_BUDGET_TURNS", "ARTEX_INTENT_BUDGET_TOKENS", "ARTEX_INTENT_BUDGET_TURNS"} {
		t.Setenv(k, "")
	}
	t.Setenv("ARTEX_TASK_BUDGET_TOKENS", "120000")
	e := NewEngine(nil)
	const taskID = "no-double-count"
	ctx := context.Background()

	ready := make(chan struct{})
	release := make(chan struct{})
	done := make(chan bool, 1)
	go func() {
		done <- e.budgetRunWorker(ctx, taskID, 1, func(_ context.Context, m *agent.IntentMeter) {
			m.Record(llm.Usage{InputTokens: 30_000})
			close(ready)
			<-release
		})
	}()
	<-ready

	st := e.budgetFor(taskID).State()
	if st.ActiveWorkers != 1 || st.RawRemaining.Tokens != 90_000 || st.Remaining.Tokens != 70_000 || !st.Dispatch {
		close(release)
		<-done
		t.Fatalf("active worker spend double-counted: %+v, want ActiveWorkers=1 RawRemaining=90000 Remaining=70000 Dispatch=true", st)
	}
	// A 2nd worker can still reserve concurrently while worker 1 is running.
	if !e.budgetReserveWorker(taskID, 2) {
		close(release)
		<-done
		t.Fatal("worker 2 reservation failed while 70k net remained")
	}
	e.budgetReleaseWorker(taskID, 2)
	close(release)
	if !<-done {
		t.Fatal("budgetRunWorker returned false")
	}
}

func TestEngineBudgetStopAllowsActiveWorkersAboveMarginToFinish(t *testing.T) {
	for _, k := range []string{"ARTEX_TASK_BUDGET_TURNS", "ARTEX_INTENT_BUDGET_TOKENS", "ARTEX_INTENT_BUDGET_TURNS"} {
		t.Setenv(k, "")
	}
	t.Setenv("ARTEX_TASK_BUDGET_TOKENS", "100000")
	e := NewEngine(nil)
	ctx := context.Background()
	task := &Task{ID: "pause-not-abort"}

	var logBuf bytes.Buffer
	origOut := log.Writer()
	log.SetOutput(&logBuf)
	t.Cleanup(func() { log.SetOutput(origOut) })

	ready := make(chan struct{})
	release := make(chan struct{})
	done := make(chan bool, 1)
	var meterPtr atomic.Pointer[agent.IntentMeter]
	go func() {
		done <- e.budgetRunWorker(ctx, task.ID, 201, func(_ context.Context, m *agent.IntentMeter) {
			meterPtr.Store(m)
			// Spend 60k of 100k: RawRemaining=40k (> 20k margin), Remaining=40k (< 50k estimate) => Dispatch=false.
			m.Record(llm.Usage{InputTokens: 60_000})
			close(ready)
			<-release
		})
	}()
	<-ready

	st := e.budgetFor(task.ID).State()
	if st.Dispatch || st.ActiveWorkers != 1 || st.RawRemaining.Tokens != 40_000 {
		close(release)
		<-done
		t.Fatalf("unexpected pre-stop state: %+v", st)
	}
	if !e.budgetStop(ctx, task) {
		close(release)
		<-done
		t.Fatal("budgetStop must return true to skip spawning new intents while paused")
	}
	if e.isSettling(task.ID) {
		close(release)
		<-done
		t.Fatal("budgetStop must not enter settleTask while active workers are running above margin")
	}
	if m := meterPtr.Load(); m == nil || m.Exhausted() {
		close(release)
		<-done
		t.Fatal("budgetStop must not mark active worker meter exhausted while raw remaining is above margin")
	}
	if !strings.Contains(logBuf.String(), "dispatch paused while 1 active workers finish (raw remaining 40000 tokens /") {
		close(release)
		<-done
		t.Fatalf("expected dispatch paused log line, got:\n%s", logBuf.String())
	}

	close(release)
	if !<-done {
		t.Fatal("budgetRunWorker returned false")
	}

	// Once ActiveWorkers == 0 (or rawAtMargin), budgetStop enters forced wrap-up.
	e.settling.Store(task.ID, true) // short-circuit settleTask after markSettling so no DB is needed
	if !e.budgetStop(ctx, task) {
		t.Fatal("budgetStop must return true once workers drained without enough budget for another")
	}
	if e.budgetFor(task.ID).BeginWrapup() {
		t.Fatal("BeginWrapup must already have been triggered by budgetStop once ActiveWorkers == 0")
	}

	// If raw remaining reaches wrap-up margin while a worker is active, budgetStop DOES wrap up.
	taskRaw := &Task{ID: "raw-at-margin"}
	if !e.budgetReserveWorker(taskRaw.ID, 301) {
		t.Fatal("reserve 301 failed")
	}
	defer e.budgetReleaseWorker(taskRaw.ID, 301)
	_, rawMeter := e.budgetIntentFor(ctx, taskRaw.ID, 301)
	rawMeter.Record(llm.Usage{InputTokens: 80_000}) // raw remaining == 20k margin
	e.settling.Store(taskRaw.ID, true)
	if !e.budgetStop(ctx, taskRaw) || !rawMeter.Exhausted() {
		t.Fatal("budgetStop must force wrap-up once raw remaining reaches wrap-up margin")
	}
}
