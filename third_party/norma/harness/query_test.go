package harness

import (
	"context"
	"encoding/json"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	"github.com/Autumn-27/norma/tool"
)

type turnBoundaryDelayRecorder struct {
	start       time.Time
	delayAfter  string
	targetWait  time.Duration
	hitBoundary atomic.Bool
}

func (r *turnBoundaryDelayRecorder) RecordMessage(m llm.Message, _ llm.Usage) {
	if m.Role != llm.RoleUser || len(m.Content) == 0 {
		return
	}
	for _, b := range m.Content {
		if b.Type == llm.BlockToolResult && b.ToolUseID == r.delayAfter {
			if r.hitBoundary.CompareAndSwap(false, true) {
				for time.Since(r.start) < r.targetWait {
					time.Sleep(10 * time.Millisecond)
				}
			}
		}
	}
}

func (r *turnBoundaryDelayRecorder) RecordBoundary(llm.BoundaryMeta) {}

// TestSettlementOnMaxDurationTurnBoundaryExecutesWrapUpTool proves that when
// MaxDuration expires by the turn boundary (hitTime after a fast turn-1 tool
// finishes without mid-tool abort), beginSettlement resets l.toolCtx = l.ctx so
// wrap-up settlement tools execute on the live parent context instead of failing
// immediately with context.DeadlineExceeded.
func TestSettlementOnMaxDurationTurnBoundaryExecutesWrapUpTool(t *testing.T) {
	const maxDur = 150 * time.Millisecond

	var workRuns atomic.Int32
	var checkpointRuns atomic.Int32
	var checkpointCtxErr atomic.Value

	workTool := tool.Build(tool.Spec{
		Name:   "work",
		Schema: map[string]any{"type": "object"},
		Run: func(ctx context.Context, _ json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			if err := ctx.Err(); err != nil {
				return tool.Result{}, err
			}
			workRuns.Add(1)
			return tool.Text("work-done"), nil
		},
	})
	checkpointTool := tool.Build(tool.Spec{
		Name:   "checkpoint",
		Schema: map[string]any{"type": "object"},
		Run: func(ctx context.Context, _ json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			if err := ctx.Err(); err != nil {
				checkpointCtxErr.Store(err.Error())
				return tool.Result{}, err
			}
			checkpointRuns.Add(1)
			return tool.Text("checkpoint-saved"), nil
		},
	})

	rec := &turnBoundaryDelayRecorder{
		start:      time.Now(),
		delayAfter: "t1",
		targetWait: maxDur + 30*time.Millisecond,
	}

	m := &scriptedModel{turns: [][]llm.StreamEvent{
		toolTurn("t1", "work", `{}`),       // completes before MaxDuration; recorder pushes clock past MaxDuration
		toolTurn("t2", "checkpoint", `{}`), // wrap-up settlement turn must run with live parent ctx
		textTurn("wrapped up"),             // natural stop ends settlement with ReasonTimeout
	}}

	in := QueryInput{
		Messages:       []llm.Message{llm.UserText("go")},
		Tools:          tool.NewRegistry(workTool, checkpointTool),
		PermissionMode: permission.ModeBypass,
		WorkingDir:     t.TempDir(),
		MaxDuration:    maxDur,
		Recorder:       rec,
		Settlement: &Settlement{
			Prompt:        "SETTLE_BOUNDARY_TIMEOUT write checkpoint now",
			DisabledTools: []string{"work"},
		},
	}

	term := drainWithCtx(t, context.Background(), in, QueryDeps{CallModel: m.call})

	if term.Reason != ReasonTimeout {
		t.Fatalf("reason=%v, want ReasonTimeout", term.Reason)
	}
	if term.Text != "wrapped up" {
		t.Fatalf("text=%q, want %q", term.Text, "wrapped up")
	}
	if !rec.hitBoundary.Load() {
		t.Fatal("recorder never observed t1 tool_result to advance past MaxDuration")
	}
	if workRuns.Load() != 1 {
		t.Fatalf("workRuns=%d, want 1", workRuns.Load())
	}
	if v := checkpointCtxErr.Load(); v != nil {
		t.Fatalf("settlement wrap-up tool saw expired ctx: %v", v)
	}
	if checkpointRuns.Load() != 1 {
		t.Fatalf("checkpointRuns=%d, want 1", checkpointRuns.Load())
	}
	if m.calls != 3 {
		t.Fatalf("model calls=%d, want 3 (turn 1 + settlement tool turn + final text)", m.calls)
	}

	var foundPrompt, foundCheckpointResult bool
	for _, msg := range term.Messages {
		for _, b := range msg.Content {
			if strings.Contains(b.Text, "SETTLE_BOUNDARY_TIMEOUT") {
				foundPrompt = true
			}
			if b.Type == llm.BlockToolResult && b.ToolUseID == "t2" {
				foundCheckpointResult = true
				if b.IsError {
					t.Fatalf("settlement tool_result is error: %+v", b)
				}
				if len(b.Content) == 0 || !strings.Contains(b.Content[0].Text, "checkpoint-saved") {
					t.Fatalf("settlement tool_result=%+v, want checkpoint-saved", b.Content)
				}
			}
		}
	}
	if !foundPrompt {
		t.Fatal("settlement prompt missing from transcript")
	}
	if !foundCheckpointResult {
		t.Fatal("settlement tool_result t2 missing from transcript")
	}
}

// TestSettlementOnMaxTurnsWithExpiredMaxDurationExecutesWrapUpTool verifies that
// hitting MaxTurns at the turn boundary when MaxDuration has also elapsed still
// resets l.toolCtx = l.ctx for settlement tools and preserves ReasonMaxTurns.
func TestSettlementOnMaxTurnsWithExpiredMaxDurationExecutesWrapUpTool(t *testing.T) {
	const maxDur = 150 * time.Millisecond

	var checkpointRuns atomic.Int32
	workTool := tool.Build(tool.Spec{
		Name:   "work",
		Schema: map[string]any{"type": "object"},
		Run: func(_ context.Context, _ json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			return tool.Text("work-done"), nil
		},
	})
	checkpointTool := tool.Build(tool.Spec{
		Name:   "checkpoint",
		Schema: map[string]any{"type": "object"},
		Run: func(ctx context.Context, _ json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			if err := ctx.Err(); err != nil {
				return tool.Result{}, err
			}
			checkpointRuns.Add(1)
			return tool.Text("checkpoint-saved"), nil
		},
	})

	rec := &turnBoundaryDelayRecorder{
		start:      time.Now(),
		delayAfter: "t1",
		targetWait: maxDur + 30*time.Millisecond,
	}

	m := &scriptedModel{turns: [][]llm.StreamEvent{
		toolTurn("t1", "work", `{}`),
		toolTurn("t2", "checkpoint", `{}`),
		textTurn("done"),
	}}

	in := QueryInput{
		Messages:       []llm.Message{llm.UserText("go")},
		Tools:          tool.NewRegistry(workTool, checkpointTool),
		PermissionMode: permission.ModeBypass,
		WorkingDir:     t.TempDir(),
		MaxTurns:       1,
		MaxDuration:    maxDur,
		Recorder:       rec,
		Settlement:     &Settlement{Prompt: "SETTLE_MAX_TURNS"},
	}

	term := drainWithCtx(t, context.Background(), in, QueryDeps{CallModel: m.call})
	if term.Reason != ReasonMaxTurns {
		t.Fatalf("reason=%v, want ReasonMaxTurns", term.Reason)
	}
	if checkpointRuns.Load() != 1 {
		t.Fatalf("checkpointRuns=%d, want 1", checkpointRuns.Load())
	}
}
