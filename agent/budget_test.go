package agent

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

// spend records n tokens as one task-level call; finishWorker records one
// finished worker run of n tokens (it feeds the per-worker estimate).
func spend(l *BudgetLedger, n int) { l.Record(llm.Usage{InputTokens: n}) }

func finishWorker(l *BudgetLedger, n int) {
	m := l.StartIntent()
	m.Record(llm.Usage{OutputTokens: n})
	m.Finish()
}

func TestEffectiveBudgetNeverExceedsParent(t *testing.T) {
	for _, c := range []struct{ own, parent, want Budget }{
		{NewBudget(50, 5), NewBudget(100, 10), Budget{50, 5}},
		{NewBudget(200, 20), NewBudget(100, 10), Budget{100, 10}},
		{NewBudget(0, 0), NewBudget(100, 10), Budget{100, 10}}, // own unlimited
		{NewBudget(70, 7), NewBudget(0, 0), Budget{70, 7}},     // parent unlimited
		{NewBudget(0, 0), NewBudget(0, 0), Budget{Unlimited, Unlimited}},
		{NewBudget(70, 7), Budget{0, 0}, Budget{0, 0}}, // parent exhausted
	} {
		if got := EffectiveBudget(c.own, c.parent); got != c.want || got.Tokens > c.parent.Tokens || got.Turns > c.parent.Turns {
			t.Fatalf("EffectiveBudget(%+v, %+v) = %+v, want %+v", c.own, c.parent, got, c.want)
		}
	}
	// Through the meter: intent 100k is cut to the task's remaining above the
	// reserve (task 100k, reserve 20k, 70k spent → 10k); intent turns clamp MaxTurns.
	l := NewBudgetLedger(NewBudget(100_000, 0), NewBudget(100_000, 5))
	spend(l, 70_000)
	m := l.StartIntent()
	if got := m.Remaining(); got != (Budget{10_000, 5}) {
		t.Fatalf("intent remaining = %+v, want {10000 5}", got)
	}
	if got := (&Worker{maxTurns: 40}).turnCap(WithIntentMeter(context.Background(), m)); got != 5 {
		t.Fatalf("worker MaxTurns = %d, want the intent's 5", got)
	}
	if m.Record(llm.Usage{InputTokens: 10_000}); !m.Exhausted() {
		t.Fatal("intent not exhausted once the task's remaining above the reserve is spent")
	}
}

func TestWrapupMarginTriggersOnceAndStopsDispatch(t *testing.T) {
	if a, b := WrapupMargin(NewBudget(1_000_000, 100)), WrapupMargin(NewBudget(100_000, 10)); a != (Budget{50_000, 5}) || b != (Budget{20_000, 2}) {
		t.Fatalf("margins %+v %+v, want 5%% then the floors", a, b)
	}
	l := NewBudgetLedger(NewBudget(100_000, 0), NewBudget(0, 0))
	finishWorker(l, 10) // tiny estimate: only the reserve can stop dispatch here
	spend(l, 100_000-10-20_001)
	if st := l.State(); st.AtMargin || !st.Dispatch {
		t.Fatalf("one token above the reserve: %+v, want dispatch", st)
	}
	spend(l, 1) // remaining == reserve
	st := l.State()
	if !st.AtMargin || st.Dispatch {
		t.Fatalf("at the reserve: %+v, want AtMargin and no dispatch", st)
	}
	running, wrapups := l.StartIntent(), 0
	for i := 0; i < 3; i++ { // several planner wake-ups at the reserve
		if l.BeginWrapup() {
			wrapups++
		}
	}
	if wrapups != 1 || l.State().Dispatch {
		t.Fatalf("wrap-up started %d times (want 1), dispatch=%v", wrapups, l.State().Dispatch)
	}
	if !running.Exhausted() || !BudgetWrapupBlocks("Bash") || BudgetWrapupBlocks("record_fact") {
		t.Fatal("after the wrap-up a running worker must be held to its write-back tools")
	}
	block := plannerBudgetBlock(WithBudgetRound(context.Background(), BudgetRound{Line: st.Line(), WrapUp: true}))
	if strings.Count(block, plannerBudgetWrapup) != 1 || !strings.Contains(block, "[Task budget] remaining: tokens 20000 of 100000") {
		t.Fatalf("wrap-up block:\n%s", block)
	}
}

func TestDispatchStopsUnderOneWorkerEstimate(t *testing.T) {
	// No worker finished yet: the default estimate applies.
	l := NewBudgetLedger(NewBudget(200_000, 0), NewBudget(0, 0))
	spend(l, 200_000-DefaultWorkerEstimateTokens)
	if st := l.State(); !st.Dispatch {
		t.Fatalf("remaining == default estimate: %+v, want dispatch", st)
	}
	if spend(l, 1); l.State().Dispatch || l.State().AtMargin {
		t.Fatalf("below the default estimate, above the reserve: %+v, want no dispatch", l.State())
	}
	// Finished workers: their average spend is the estimate (90k, 30k → 60k).
	l = NewBudgetLedger(NewBudget(300_000, 0), NewBudget(0, 0))
	finishWorker(l, 90_000)
	finishWorker(l, 30_000)
	spend(l, 120_000) // remaining 60k
	if st := l.State(); st.Estimate.Tokens != 60_000 || !st.Dispatch {
		t.Fatalf("average estimate: %+v, want 60000 and dispatch", st)
	}
	if spend(l, 1); l.State().Dispatch || l.State().AtMargin {
		t.Fatalf("below the 60000 estimate, above the reserve: %+v, want no dispatch", l.State())
	}
}

func TestBudgetUnsetIsPassthrough(t *testing.T) {
	for _, v := range []string{"", "0", "abc"} {
		for _, k := range []string{"ARTEX_TASK_BUDGET_TOKENS", "ARTEX_TASK_BUDGET_TURNS", "ARTEX_INTENT_BUDGET_TOKENS", "ARTEX_INTENT_BUDGET_TURNS"} {
			t.Setenv(k, v)
		}
		if NewBudgetLedger(BudgetsFromEnv()) != nil {
			t.Fatalf("env %q: got a ledger, want nil (no budget)", v)
		}
	}
	// Without a budget on ctx the planner input and the worker turns are unchanged.
	ctx := context.Background()
	situational := plannerSituational(nil, triggerLookup{}, nil, newDataEnvelope())
	if plannerRoundInput("l", situational, "", "g", "") != plannerRoundInput("l", situational+plannerBudgetBlock(ctx), "", "g", "") {
		t.Fatal("planner input changed without a budget")
	}
	if got := (&Worker{maxTurns: 40}).turnCap(ctx); got != 40 {
		t.Fatalf("worker turns without budget = %d, want 40", got)
	}
}

func TestBudgetCountsMatchUsageFixture(t *testing.T) {
	// One entry per llm_usage row; InputTokens already includes the cache buckets.
	planner := []llm.Usage{
		{InputTokens: 12_000, OutputTokens: 800, CacheReadTokens: 9_000},
		{InputTokens: 15_500, OutputTokens: 1_200, CacheReadTokens: 12_000, CacheWriteTokens: 3_000},
	}
	worker := []llm.Usage{{InputTokens: 4_000, OutputTokens: 300}, {InputTokens: 6_100, CacheWriteTokens: 6_000}, {}} // {} = an errored call's row
	l := NewBudgetLedger(NewBudget(1_000_000, 1_000), NewBudget(0, 0))
	for _, u := range planner {
		l.Record(u)
	}
	m := l.StartIntent()
	for _, u := range worker {
		m.Record(u)
	}
	m.Finish()
	const want = 12_000 + 800 + 15_500 + 1_200 + 4_000 + 300 + 6_100
	if st := l.State(); st.Spent != (Spend{want, 5}) || st.Remaining != (Budget{1_000_000 - want, 995}) || st.Estimate != (Spend{10_400, 3}) {
		t.Fatalf("spent %+v remaining %+v estimate %+v, want {%d 5}, remaining, {10400 3}", st.Spent, st.Remaining, st.Estimate, want)
	}
}

func TestRestoreSpendCountsTowardCap(t *testing.T) {
	l := NewBudgetLedger(NewBudget(100, 10), NewBudget(0, 0))
	l.RestoreSpend(Spend{Tokens: 40, Turns: 4})
	st := l.State()
	if st.Spent != (Spend{40, 4}) || st.Remaining != (Budget{60, 6}) {
		t.Fatalf("spent=%+v remaining=%+v", st.Spent, st.Remaining)
	}
	var none *BudgetLedger
	none.RestoreSpend(Spend{Tokens: 1, Turns: 1})
}

func TestBudgetWorkerReservationsPreventConcurrentOvershoot(t *testing.T) {
	// 120k task budget (20k wrap-up reserve, 50k default worker estimate):
	// at most 2 concurrent workers may reserve before hitting the reserve;
	// a 3rd simultaneous claimer is blocked.
	l := NewBudgetLedger(NewBudget(120_000, 0), NewBudget(0, 0))
	if !l.ReserveWorker(1) {
		t.Fatal("worker 1 reservation failed")
	}
	// Re-reserving the same intentID is idempotent and does not double-subtract.
	if !l.ReserveWorker(1) {
		t.Fatal("idempotent re-reservation for intent 1 failed")
	}
	if st := l.State(); st.Remaining.Tokens != 70_000 || !st.Dispatch {
		t.Fatalf("after 1 reservation: %+v, want remaining 70000 and dispatch=true", st)
	}
	if !l.ReserveWorker(2) {
		t.Fatal("worker 2 reservation failed")
	}
	if st := l.State(); st.Remaining.Tokens != 20_000 || !st.AtMargin || st.Dispatch {
		t.Fatalf("after 2 reservations: %+v, want remaining 20000, AtMargin=true, dispatch=false", st)
	}
	if l.ReserveWorker(3) {
		t.Fatal("worker 3 admitted despite reservations exhausting budget to margin")
	}
	l.ReleaseWorker(1)
	if st := l.State(); st.Remaining.Tokens != 70_000 || !st.Dispatch {
		t.Fatalf("after releasing 1: %+v, want remaining 70000 and dispatch=true", st)
	}
	if !l.ReserveWorker(3) {
		t.Fatal("worker 3 should succeed after worker 1 released")
	}
	l.ReleaseWorker(2)
	l.ReleaseWorker(3)

	// Concurrent 3-worker race against a 70k budget (1 worker capacity above 20k reserve).
	conc := NewBudgetLedger(NewBudget(70_000, 0), NewBudget(0, 0))
	var admitted atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := int64(1); i <= 3; i++ {
		wg.Add(1)
		go func(id int64) {
			defer wg.Done()
			<-start
			if conc.ReserveWorker(id) {
				admitted.Add(1)
			}
		}(i)
	}
	close(start)
	wg.Wait()
	if got := admitted.Load(); got != 1 {
		t.Fatalf("concurrent admissions = %d, want 1 (preventing 3x overshoot)", got)
	}

	// Nil ledger is a passthrough.
	var none *BudgetLedger
	if !none.ReserveWorker(99) {
		t.Fatal("nil ledger ReserveWorker must return true")
	}
	none.ReleaseWorker(99)
}

func TestBudgetWrapupBlocksAllowsTriageTools(t *testing.T) {
	allowed := []string{
		"record_fact",
		"insert_assets",
		"report_finding",
		"update_finding_report",
		"record_coverage",
		"list_findings",
		"traffic_search",
		"traffic_get",
		"list_facts",
	}
	for _, tool := range allowed {
		if BudgetWrapupBlocks(tool) {
			t.Fatalf("BudgetWrapupBlocks(%q) = true, want false (allowed during wrap-up)", tool)
		}
	}
	blocked := []string{"Bash", "WebFetch", "add_intent", "prove_goal"}
	for _, tool := range blocked {
		if !BudgetWrapupBlocks(tool) {
			t.Fatalf("BudgetWrapupBlocks(%q) = false, want true (blocked during wrap-up)", tool)
		}
	}
}

func TestBudgetWrapupTurnCapOnTokenExhaustion(t *testing.T) {
	if BudgetWrapupMaxTurns != 6 {
		t.Fatalf("BudgetWrapupMaxTurns = %d, want 6", BudgetWrapupMaxTurns)
	}
	for _, tc := range []struct {
		in, want int
	}{
		{0, 6},
		{-1, 6},
		{40, 6},
		{6, 6},
		{3, 3},
	} {
		if got := WrapupTurnCap(tc.in); got != tc.want {
			t.Fatalf("WrapupTurnCap(%d) = %d, want %d", tc.in, got, tc.want)
		}
	}

	// Unlimited turns + MaxTurns==0: capped to BudgetWrapupMaxTurns when token budget hits exhaustion.
	l := NewBudgetLedger(NewBudget(100_000, 0), NewBudget(0, 0))
	m := l.StartIntent()
	ctx := WithIntentMeter(context.Background(), m)
	if got := (&Worker{maxTurns: 0}).turnCap(ctx); got != 0 {
		t.Fatalf("before token exhaustion: turnCap = %d, want 0 (unlimited)", got)
	}
	m.Record(llm.Usage{InputTokens: 80_000}) // hits 20k wrap-up reserve → Remaining().Tokens == 0
	if !m.Exhausted() {
		t.Fatal("expected meter to be exhausted at reserve")
	}
	if got := (&Worker{maxTurns: 0}).turnCap(ctx); got != BudgetWrapupMaxTurns {
		t.Fatalf("after token exhaustion with maxTurns=0: turnCap = %d, want %d", got, BudgetWrapupMaxTurns)
	}
	if got := (&Worker{maxTurns: 40}).turnCap(ctx); got != BudgetWrapupMaxTurns {
		t.Fatalf("after token exhaustion with maxTurns=40: turnCap = %d, want %d", got, BudgetWrapupMaxTurns)
	}
	if got := (&Worker{maxTurns: 4}).turnCap(ctx); got != 4 {
		t.Fatalf("after token exhaustion with maxTurns=4: turnCap = %d, want 4", got)
	}

	// Finite remaining turns tighter than BudgetWrapupMaxTurns still wins.
	lt := NewBudgetLedger(NewBudget(100_000, 10), NewBudget(0, 0))
	mt := lt.StartIntent()
	mt.Record(llm.Usage{InputTokens: 80_000}) // remaining above 2-turn reserve is 7 turns (> 6)
	if got := mt.TurnCap(0); got != BudgetWrapupMaxTurns {
		t.Fatalf("token exhausted with 7 turns left: TurnCap(0) = %d, want %d", got, BudgetWrapupMaxTurns)
	}
	lt2 := NewBudgetLedger(NewBudget(100_000, 5), NewBudget(0, 0))
	mt2 := lt2.StartIntent()
	mt2.Record(llm.Usage{InputTokens: 80_000}) // 5 - 1 - 2 = 2 turns left (< 6)
	if got := mt2.TurnCap(0); got != 2 {
		t.Fatalf("token exhausted with 2 turns left: TurnCap(0) = %d, want 2", got)
	}
}

func TestBudgetReservationDoesNotDoubleCountLiveSpend(t *testing.T) {
	l := NewBudgetLedger(NewBudget(120_000, 30), NewBudget(0, 0))
	if !l.ReserveWorker(1) {
		t.Fatal("worker 1 reservation failed")
	}
	st := l.State()
	if st.ActiveWorkers != 1 || st.RawRemaining != (Budget{120_000, 30}) || st.Remaining != (Budget{70_000, 20}) {
		t.Fatalf("before StartIntentFor: %+v", st)
	}

	m := l.StartIntentFor(1)
	if got := m.SpentSnapshot(); got != (Spend{}) {
		t.Fatalf("initial SpentSnapshot = %+v, want zero", got)
	}
	// Spend 30k tokens / 4 turns inside worker 1: remaining headroom shrinks by the
	// same amount, so Remaining must stay at 70k / 20 instead of double-counting.
	for i := 0; i < 4; i++ {
		tok := 7_500
		m.Record(llm.Usage{InputTokens: tok})
	}
	if got := m.SpentSnapshot(); got != (Spend{30_000, 4}) {
		t.Fatalf("SpentSnapshot = %+v, want {30000 4}", got)
	}
	st = l.State()
	if st.ActiveWorkers != 1 || st.RawRemaining != (Budget{90_000, 26}) {
		t.Fatalf("after partial live spend: ActiveWorkers=%d RawRemaining=%+v", st.ActiveWorkers, st.RawRemaining)
	}
	if st.Remaining != (Budget{70_000, 20}) || !st.Dispatch {
		t.Fatalf("live spend was double-counted: Remaining=%+v Dispatch=%v, want {70000 20} and true", st.Remaining, st.Dispatch)
	}
	// A second worker can still be reserved concurrently.
	if !l.ReserveWorker(2) {
		t.Fatal("worker 2 reservation should succeed when worker 1 spend is not double-counted")
	}
	// Exceeding worker 1's estimate clamps its unspent headroom at 0 (never negative).
	m.Record(llm.Usage{InputTokens: 30_000}) // worker 1 total: 60k tokens, 5 turns (raw rem = 60k, worker 2 reserves 50k -> net 10k)
	st = l.State()
	if st.RawRemaining.Tokens != 60_000 || st.Remaining.Tokens != 10_000 {
		t.Fatalf("after exceeding est: RawRemaining=%+v Remaining=%+v, want 60000 and 10000", st.RawRemaining, st.Remaining)
	}
	l.ReleaseWorker(2)
	st = l.State()
	if st.RawRemaining.Tokens != 60_000 || st.Remaining.Tokens != 60_000 {
		t.Fatalf("after releasing worker 2: RawRemaining=%+v Remaining=%+v, want 60000 and 60000", st.RawRemaining, st.Remaining)
	}

	// Concurrent State/Record/SpentSnapshot must be race- and deadlock-free.
	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				m.Record(llm.Usage{InputTokens: 1})
				_ = m.SpentSnapshot()
				_ = l.State()
			}
		}()
	}
	wg.Wait()
	l.ReleaseWorker(1)
}

func TestBudgetClampedViableWorkerDispatch(t *testing.T) {
	// Task budget 2M (margin 100k), finished worker averaged 1.2M tokens and 20 turns,
	// 800k tokens remain: clamped to MinViableWorker* so dispatch remains enabled.
	l := NewBudgetLedger(NewBudget(2_000_000, 40), NewBudget(0, 0))
	wm := l.StartIntent()
	for i := 0; i < 20; i++ {
		wm.Record(llm.Usage{InputTokens: 60_000})
	}
	wm.Finish()
	st := l.State()
	if st.Estimate != (Spend{1_200_000, 20}) {
		t.Fatalf("estimate = %+v, want {1200000 20}", st.Estimate)
	}
	if st.Remaining.Tokens != 800_000 || st.Remaining.Turns != 20 || !st.Dispatch {
		t.Fatalf("with 800k tokens / 20 turns remaining vs 1.2M/20 estimate: %+v, want Dispatch=true", st)
	}

	// Exactly Margin.Tokens + MinViableWorkerTokens (100k + 150k = 250k) still dispatches;
	// 1 token less (149,999 above margin) stops dispatch.
	spend(l, 550_000) // remaining = 250k tokens, 19 turns (17 above 2-turn margin)
	if st := l.State(); st.Remaining.Tokens != 250_000 || !st.Dispatch {
		t.Fatalf("at MinViableWorkerTokens above margin: %+v, want Dispatch=true", st)
	}
	spend(l, 1) // remaining = 249,999 tokens -> availTok = 149,999 < 150k
	if st := l.State(); st.Dispatch || st.AtMargin {
		t.Fatalf("below MinViableWorkerTokens above margin: %+v, want Dispatch=false and AtMargin=false", st)
	}

	// Turns dimension also clamps to MinViableWorkerTurns above margin.
	lt := NewBudgetLedger(NewBudget(2_000_000, 30), NewBudget(0, 0))
	wt := lt.StartIntent()
	for i := 0; i < 12; i++ {
		wt.Record(llm.Usage{InputTokens: 1_000})
	}
	wt.Finish() // est = {12000, 12}, margin turns = 2, remaining turns = 18
	for i := 0; i < 10; i++ {
		spend(lt, 1_000) // remaining turns = 8 -> availTurns = 6 >= MinViableWorkerTurns(6)
	}
	if st := lt.State(); st.Remaining.Turns != 8 || !st.Dispatch {
		t.Fatalf("at MinViableWorkerTurns above margin: %+v, want Dispatch=true", st)
	}
	spend(lt, 1_000) // remaining turns = 7 -> availTurns = 5 < 6
	if st := lt.State(); st.Dispatch || st.AtMargin {
		t.Fatalf("below MinViableWorkerTurns above margin: %+v, want Dispatch=false and AtMargin=false", st)
	}

	// Non-positive reservation IDs are refused on non-nil ledgers; nil ledgers safely no-op.
	if lt.ReserveWorker(0) || lt.ReserveWorker(-1) {
		t.Fatal("expected ReserveWorker with non-positive intent ID to be refused")
	}
	var nilLedger *BudgetLedger
	if got := nilLedger.StartIntentFor(0); got != nil {
		t.Fatalf("expected nil StartIntentFor on nil ledger, got %+v", got)
	}
	got := (*IntentMeter)(nil)
	got.Record(llm.Usage{InputTokens: 100})
	if got.Exhausted() || got.Remaining().Tokens != Unlimited || got.TurnCap(7) != 7 {
		t.Fatalf("nil IntentMeter invariants failed: rem=%+v exhausted=%v", got.Remaining(), got.Exhausted())
	}
	got.Finish()
}
