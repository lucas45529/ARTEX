package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"testing"
	"time"
)

func TestTaskOutcomeEnriched(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })

	suffix := time.Now().UnixNano()
	priced := fmt.Sprintf("outcome-priced-%d", suffix)
	unpriced := fmt.Sprintf("outcome-unpriced-%d", suffix)
	for _, p := range []*LLMProfile{
		{
			Name: priced, Format: "anthropic", Model: "m", APIKey: "k",
			PriceInputPerM: 2, PriceOutputPerM: 4, PriceCacheReadPerM: 0.2, PriceCacheWritePerM: 2.5,
		},
		{Name: unpriced, Format: "anthropic", Model: "m", APIKey: "k"},
	} {
		id, err := d.SaveProfile(p)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM llm_profiles WHERE id=$1`, id) })
	}

	ctx := context.Background()

	t.Run("priced_llm_usage_skills_and_confirmed_findings", func(t *testing.T) {
		task, err := d.CreateTask("outcome enriched", "goal", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		taskIDStr := strconv.FormatInt(task.ID, 10)
		t.Cleanup(func() {
			_, _ = d.DeleteFindingsByTask(task.ID)
			_, _ = d.Exec(`DELETE FROM skill_usage WHERE task_id=$1`, task.ID)
			_, _ = d.Exec(`DELETE FROM llm_usage WHERE task_id=$1 OR exploration_id=$2`, taskIDStr, task.ExplorationID)
			cleanupErr(t, "task", d.DeleteTask(task.ID))
		})

		if _, err := d.Exec(`
INSERT INTO findings(task_id,vulnclass,name,severity,status) VALUES
 ($1,'xss','A','high','confirmed'),
 ($1,'sqli','B','critical','fixed'),
 ($1,'csrf','C','medium','pending')`, task.ID); err != nil {
			t.Fatal(err)
		}
		if _, err := d.Exec(`
INSERT INTO skill_usage(skill,task_id,found) VALUES
 ('api-recon',$1,true),
 ('auth-bypass',$1,true),
 ('missing-skill',$1,false)`, task.ID); err != nil {
			t.Fatal(err)
		}

		// Priced rows: 1.00 EUR + 1.19 EUR = 2.19 EUR; unpriced row adds tokens & cached_tokens only.
		for _, u := range []LLMUsage{
			{TaskID: taskIDStr, ExplorationID: task.ExplorationID, Worker: "worker", Model: "m", ProfileName: priced, InputTokens: 600_000, CacheRead: 200_000, OutputTokens: 40_000, Status: "ok"},
			{TaskID: taskIDStr, ExplorationID: task.ExplorationID, Worker: "planner", Model: "m", ProfileName: priced, InputTokens: 400_000, CacheWrite: 300_000, OutputTokens: 60_000, Status: "ok"},
			{TaskID: taskIDStr, ExplorationID: task.ExplorationID, Worker: "worker", Model: "m", ProfileName: unpriced, InputTokens: 100_000, CacheRead: 50_000, OutputTokens: 10_000, Status: "ok"},
		} {
			row := u
			if err := d.InsertLLMUsage(&row); err != nil {
				t.Fatal(err)
			}
		}

		o, err := d.TaskOutcome(ctx, task.ID)
		if err != nil {
			t.Fatal(err)
		}
		if o.SkillsLoaded != 2 || o.SkillMisses != 1 {
			t.Fatalf("skills_loaded=%d skill_misses=%d, want 2 and 1", o.SkillsLoaded, o.SkillMisses)
		}
		if o.CachedTokens != 250_000 {
			t.Fatalf("cached_tokens=%d, want 250000", o.CachedTokens)
		}
		if o.CostEur == nil || math.Abs(*o.CostEur-2.19) > 1e-9 {
			t.Fatalf("cost_eur=%v, want 2.19", o.CostEur)
		}
		// Total llm_usage tokens = (640k + 460k + 110k) = 1_210_000 across 2 confirmed findings = 605_000.
		if o.TokensPerConfirmedFinding == nil || math.Abs(*o.TokensPerConfirmedFinding-605_000) > 1e-9 {
			t.Fatalf("tokens_per_confirmed_finding=%v, want 605000", o.TokensPerConfirmedFinding)
		}

		raw, err := json.Marshal(o)
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		for _, key := range []string{
			"task_id", "status", "findings", "retests", "tokens",
			"tool_calls", "skill_misses", "skills_loaded",
			"cached_tokens", "cost_eur", "tokens_per_confirmed_finding", "wall_seconds",
		} {
			if _, ok := doc[key]; !ok {
				t.Fatalf("missing expected json key %q in %s", key, string(raw))
			}
		}
	})

	t.Run("zero_confirmed_findings_and_unpriced_profile", func(t *testing.T) {
		task, err := d.CreateTask("outcome zero confirmed", "goal", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		taskIDStr := strconv.FormatInt(task.ID, 10)
		t.Cleanup(func() {
			_, _ = d.DeleteFindingsByTask(task.ID)
			_, _ = d.Exec(`DELETE FROM llm_usage WHERE task_id=$1 OR exploration_id=$2`, taskIDStr, task.ExplorationID)
			cleanupErr(t, "task", d.DeleteTask(task.ID))
		})

		if _, err := d.Exec(`INSERT INTO findings(task_id,vulnclass,name,severity,status) VALUES ($1,'csrf','P','medium','pending')`, task.ID); err != nil {
			t.Fatal(err)
		}
		if err := d.InsertLLMUsage(&LLMUsage{
			TaskID: taskIDStr, ExplorationID: task.ExplorationID, Worker: "worker", Model: "m", ProfileName: unpriced,
			InputTokens: 500, CacheRead: 123, OutputTokens: 50, Status: "ok",
		}); err != nil {
			t.Fatal(err)
		}

		o, err := d.TaskOutcome(ctx, task.ID)
		if err != nil {
			t.Fatal(err)
		}
		if o.CostEur != nil {
			t.Fatalf("expected nil cost_eur for unpriced profile, got %v", *o.CostEur)
		}
		if o.TokensPerConfirmedFinding != nil {
			t.Fatalf("expected nil tokens_per_confirmed_finding when confirmed=0, got %v", *o.TokensPerConfirmedFinding)
		}
		if o.CachedTokens != 123 || o.SkillsLoaded != 0 {
			t.Fatalf("cached_tokens=%d skills_loaded=%d, want 123 and 0", o.CachedTokens, o.SkillsLoaded)
		}
	})

	t.Run("activity_fallback_when_llm_usage_absent", func(t *testing.T) {
		task, err := d.CreateTask("outcome fallback", "goal", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_, _ = d.DeleteFindingsByTask(task.ID)
			cleanupErr(t, "task", d.DeleteTask(task.ID))
		})

		if _, err := d.Exec(`INSERT INTO findings(task_id,vulnclass,name,severity,status) VALUES ($1,'idor','F','high','confirmed')`, task.ID); err != nil {
			t.Fatal(err)
		}
		if _, err := d.Exec(`INSERT INTO activity(exploration_id,kind,input_tokens,output_tokens) VALUES ($1,'result',300,100)`, task.ExplorationID); err != nil {
			t.Fatal(err)
		}

		o, err := d.TaskOutcome(ctx, task.ID)
		if err != nil {
			t.Fatal(err)
		}
		if o.TokensPerConfirmedFinding == nil || math.Abs(*o.TokensPerConfirmedFinding-400) > 1e-9 {
			t.Fatalf("fallback tokens_per_confirmed_finding=%v, want 400", o.TokensPerConfirmedFinding)
		}
	})

	t.Run("missing_task_returns_err_no_rows", func(t *testing.T) {
		_, err := d.TaskOutcome(ctx, 999999999)
		if !errors.Is(err, sql.ErrNoRows) {
			t.Fatalf("err=%v, want sql.ErrNoRows", err)
		}
	})
}
