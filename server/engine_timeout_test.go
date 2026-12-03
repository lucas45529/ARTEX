package server

import (
	"context"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
)

type timeoutTestCtxKey struct{}

func TestFinalPlannerRoundContextFreshBudget(t *testing.T) {
	e := NewEngine(nil)
	past := time.Now().Add(-1 * time.Minute).Unix()
	task := &Task{
		ID:             "42",
		TimeoutSeconds: 600,
		DeadlineAt:     past,
	}

	t.Run("expired_task_deadline_gets_fresh_settlement_budget", func(t *testing.T) {
		parentValCtx := context.WithValue(context.Background(), timeoutTestCtxKey{}, "keep-me")

		fctx, cancel := e.finalPlannerRoundContext(parentValCtx, task, false)
		defer cancel()

		if err := fctx.Err(); err != nil {
			t.Fatalf("fctx.Err() = %v, want nil", err)
		}
		if got := fctx.Value(timeoutTestCtxKey{}); got != "keep-me" {
			t.Fatalf("context value lost: got %v, want keep-me", got)
		}
		dl, ok := fctx.Deadline()
		if !ok {
			t.Fatal("fctx has no deadline, want FinalSettlementBudget deadline")
		}
		rem := time.Until(dl)
		if rem < agent.FinalSettlementBudget-5*time.Second || rem > agent.FinalSettlementBudget {
			t.Fatalf("fctx remaining = %v, want ~%v", rem, agent.FinalSettlementBudget)
		}
	})

	t.Run("cancelled_parent_propagates_lifecycle_cancellation", func(t *testing.T) {
		cancelledCtx, cancelParent := context.WithCancel(context.Background())
		cancelParent()

		fctx, cancel := e.finalPlannerRoundContext(cancelledCtx, task, false)
		defer cancel()

		if err := fctx.Err(); err != context.Canceled {
			t.Fatalf("fctx.Err() = %v, want context.Canceled (StopTask/Engine.Wait must cancel final round)", err)
		}
	})

	t.Run("live_parent_with_short_task_deadline_gets_settlement_budget", func(t *testing.T) {
		shortTask := &Task{
			ID:             "43",
			TimeoutSeconds: 600,
			DeadlineAt:     time.Now().Add(50 * time.Millisecond).Unix(),
		}
		fctx, cancel := e.finalPlannerRoundContext(context.Background(), shortTask, false)
		defer cancel()

		dl, ok := fctx.Deadline()
		if !ok || time.Until(dl) < agent.FinalSettlementBudget-5*time.Second {
			t.Fatalf("fctx deadline = (%v, %v), want ~%v (not short task deadline)", dl, ok, agent.FinalSettlementBudget)
		}
	})

	t.Run("nil_parent_and_budget_mode", func(t *testing.T) {
		t.Setenv("ARTEX_TASK_BUDGET_TOKENS", "100000")
		be := NewEngine(nil)
		fctx, cancel := be.finalPlannerRoundContext(nil, task, true)
		defer cancel()

		if err := fctx.Err(); err != nil {
			t.Fatalf("fctx.Err() = %v, want nil", err)
		}
		dl, ok := fctx.Deadline()
		if !ok || time.Until(dl) < agent.FinalSettlementBudget-5*time.Second {
			t.Fatalf("fctx deadline = (%v, %v), want ~%v", dl, ok, agent.FinalSettlementBudget)
		}
	})
}

func TestRunFinalPlannerRoundGuardsAndCancelledWait(t *testing.T) {
	e := NewEngine(nil)
	task := &Task{ID: "99"}

	e.deleting.Store(task.ID, true)
	if met := e.runFinalPlannerRound(context.Background(), task, false); met {
		t.Fatal("deleting task returned met=true")
	}
	e.deleting.Delete(task.ID)

	cancelledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	done := make(chan bool, 1)
	go func() {
		done <- e.runFinalPlannerRound(cancelledCtx, task, false)
	}()
	select {
	case met := <-done:
		if met {
			t.Fatal("cancelled wait returned met=true")
		}
	case <-time.After(time.Second):
		t.Fatal("runFinalPlannerRound did not exit promptly when planner was nil and ctx cancelled")
	}
}
