package agent

import (
	"testing"
	"time"
)

func TestClampMaxDurationForClockFinalRound(t *testing.T) {
	past := time.Now().Add(-30 * time.Second).Unix()
	future := time.Now().Add(10 * time.Minute).Unix()

	// Legacy clampMaxDuration floors an already-expired deadline to 1s.
	oldEff, oldClamped := clampMaxDuration(past, 0)
	if oldEff != time.Second || !oldClamped {
		t.Fatalf("legacy clampMaxDuration(past, 0) = (%v, %v), want (1s, true)", oldEff, oldClamped)
	}

	cases := []struct {
		name      string
		tc        TaskClock
		ownBudget time.Duration
		wantEff   time.Duration
	}{
		{
			name:      "expired_deadline_gets_final_settlement_budget",
			tc:        TaskClock{DeadlineUnix: past, BudgetSeconds: 600, Final: true},
			ownBudget: 0,
			wantEff:   FinalSettlementBudget,
		},
		{
			name:      "zero_deadline_final_gets_final_settlement_budget",
			tc:        TaskClock{Final: true},
			ownBudget: 0,
			wantEff:   FinalSettlementBudget,
		},
		{
			name:      "future_deadline_final_gets_final_settlement_budget",
			tc:        TaskClock{DeadlineUnix: future, Final: true},
			ownBudget: 0,
			wantEff:   FinalSettlementBudget,
		},
		{
			name:      "smaller_own_budget_caps_final_settlement_budget",
			tc:        TaskClock{DeadlineUnix: past, Final: true},
			ownBudget: 45 * time.Second,
			wantEff:   45 * time.Second,
		},
		{
			name:      "larger_own_budget_does_not_expand_final_settlement_budget",
			tc:        TaskClock{DeadlineUnix: past, Final: true},
			ownBudget: 300 * time.Second,
			wantEff:   FinalSettlementBudget,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			eff, clamped := ClampMaxDurationForClock(tc.tc, tc.ownBudget)
			if eff != tc.wantEff || !clamped {
				t.Fatalf("ClampMaxDurationForClock(%+v, %v) = (%v, %v), want (%v, true)",
					tc.tc, tc.ownBudget, eff, clamped, tc.wantEff)
			}
		})
	}
}

func TestClampMaxDurationForClockNonFinal(t *testing.T) {
	if eff, clamped := ClampMaxDurationForClock(TaskClock{}, 0); eff != 0 || clamped {
		t.Fatalf("zero clock and budget = (%v, %v), want (0, false)", eff, clamped)
	}
	if eff, clamped := ClampMaxDurationForClock(TaskClock{}, 90*time.Second); eff != 90*time.Second || clamped {
		t.Fatalf("zero clock with ownBudget = (%v, %v), want (90s, false)", eff, clamped)
	}
	past := time.Now().Add(-5 * time.Second).Unix()
	if eff, clamped := ClampMaxDurationForClock(TaskClock{DeadlineUnix: past}, 0); eff != time.Second || !clamped {
		t.Fatalf("non-final expired deadline = (%v, %v), want (1s, true)", eff, clamped)
	}
	soon := time.Now().Add(30 * time.Second).Unix()
	eff, clamped := ClampMaxDurationForClock(TaskClock{DeadlineUnix: soon}, 300*time.Second)
	if !clamped || eff < 25*time.Second || eff > 31*time.Second {
		t.Fatalf("non-final tight deadline = (%v, %v), want (~30s, true)", eff, clamped)
	}
	far := time.Now().Add(300 * time.Second).Unix()
	if eff, clamped := ClampMaxDurationForClock(TaskClock{DeadlineUnix: far}, 30*time.Second); eff != 30*time.Second || clamped {
		t.Fatalf("non-final loose deadline = (%v, %v), want (30s, false)", eff, clamped)
	}
}

func TestClampPlannerDurationTimeoutDefaults(t *testing.T) {
	if DefaultPlannerRoundTimeout != 600*time.Second {
		t.Fatalf("DefaultPlannerRoundTimeout = %v, want 600s", DefaultPlannerRoundTimeout)
	}
	if FinalSettlementBudget != 120*time.Second {
		t.Fatalf("FinalSettlementBudget = %v, want 120s", FinalSettlementBudget)
	}

	if eff, clamped := ClampPlannerDuration(TaskClock{}, 0); eff != DefaultPlannerRoundTimeout || clamped {
		t.Fatalf("unbounded non-final planner = (%v, %v), want (%v, false)", eff, clamped, DefaultPlannerRoundTimeout)
	}
	if eff, clamped := ClampPlannerDuration(TaskClock{}, 200*time.Second); eff != 200*time.Second || clamped {
		t.Fatalf("explicit ownBudget non-final planner = (%v, %v), want (200s, false)", eff, clamped)
	}

	soon := time.Now().Add(45 * time.Second).Unix()
	eff, clamped := ClampPlannerDuration(TaskClock{DeadlineUnix: soon}, 0)
	if !clamped || eff < 40*time.Second || eff > 46*time.Second {
		t.Fatalf("deadlined non-final planner = (%v, %v), want (~45s, true)", eff, clamped)
	}

	past := time.Now().Add(-15 * time.Second).Unix()
	if eff, clamped := ClampPlannerDuration(TaskClock{DeadlineUnix: past, Final: true}, 0); eff != FinalSettlementBudget || !clamped {
		t.Fatalf("final planner with expired deadline = (%v, %v), want (%v, true)", eff, clamped, FinalSettlementBudget)
	}
}
