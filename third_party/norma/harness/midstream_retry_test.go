package harness

import (
	"context"
	"encoding/json"
	"io"
	"iter"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	"github.com/Autumn-27/norma/tool"
)

func zeroMidStreamBackoff(t *testing.T) {
	t.Helper()
	prev := midStreamRetryBackoff
	midStreamRetryBackoff = func(int) time.Duration { return 0 }
	t.Cleanup(func() { midStreamRetryBackoff = prev })
}

func countingProbeTool(ran *atomic.Int32, sawText chan<- string) tool.CoreTool {
	return tool.Build(tool.Spec{
		Name: "probe",
		Schema: map[string]any{
			"type":       "object",
			"properties": map[string]any{"text": map[string]any{"type": "string"}},
		},
		ReadOnly:   func(json.RawMessage) bool { return true },
		Concurrent: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(_ context.Context, in json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			ran.Add(1)
			if sawText != nil {
				var v struct {
					Text string `json:"text"`
				}
				_ = json.Unmarshal(in, &v)
				sawText <- v.Text
			}
			return tool.Text("ok"), nil
		},
	})
}

func TestMidStreamEOFDuringToolArgsDoesNotExecuteTruncatedTool(t *testing.T) {
	zeroMidStreamBackoff(t)
	var toolRuns atomic.Int32
	var calls int
	callModel := func(_ context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
		calls++
		return func(yield func(llm.StreamEvent, error) bool) {
			if !yield(llm.StreamEvent{Type: llm.SEToolUseStart, ToolID: "t1", ToolName: "probe"}, nil) {
				return
			}
			if !yield(llm.StreamEvent{Type: llm.SEToolInputJSON, Text: `{"text":"hel`}, nil) {
				return
			}
			yield(llm.StreamEvent{}, io.ErrUnexpectedEOF)
		}
	}
	in := QueryInput{
		Messages:       []llm.Message{llm.UserText("go")},
		Tools:          tool.NewRegistry(countingProbeTool(&toolRuns, nil)),
		PermissionMode: permission.ModeBypass,
		WorkingDir:     t.TempDir(),
	}
	term := drain(t, in, QueryDeps{CallModel: callModel})
	if term.Reason != ReasonModelError {
		t.Fatalf("Reason = %q, want %q", term.Reason, ReasonModelError)
	}
	if toolRuns.Load() != 0 {
		t.Fatalf("truncated tool ran %d time(s), want 0", toolRuns.Load())
	}
	if calls != maxMidStreamRetries+1 {
		t.Fatalf("model calls = %d, want %d", calls, maxMidStreamRetries+1)
	}
}

func TestMidStreamEOFAfterThinkingRetriesAndSucceeds(t *testing.T) {
	zeroMidStreamBackoff(t)
	var calls int
	callModel := func(_ context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
		calls++
		attempt := calls
		return func(yield func(llm.StreamEvent, error) bool) {
			if attempt == 1 {
				if !yield(llm.StreamEvent{Type: llm.SEThinkingDelta, Text: "thinking..."}, nil) {
					return
				}
				yield(llm.StreamEvent{}, io.ErrUnexpectedEOF)
				return
			}
			for _, ev := range []llm.StreamEvent{
				{Type: llm.SEThinkingDelta, Text: "done"},
				{Type: llm.SETextDelta, Text: "ok"},
				{Type: llm.SEMessageDelta, StopReason: "end_turn"},
				{Type: llm.SEMessageStop},
			} {
				if !yield(ev, nil) {
					return
				}
			}
		}
	}
	in := QueryInput{
		Messages:       []llm.Message{llm.UserText("go")},
		PermissionMode: permission.ModeBypass,
		WorkingDir:     t.TempDir(),
	}
	term := drain(t, in, QueryDeps{CallModel: callModel})
	if term.Reason != ReasonCompleted || term.Text != "ok" {
		t.Fatalf("terminal = %+v, want ReasonCompleted + ok", term)
	}
	if calls != 2 {
		t.Fatalf("model calls = %d, want 2", calls)
	}
}

func TestMidStreamEOFAfterUserTextDoesNotRetry(t *testing.T) {
	zeroMidStreamBackoff(t)
	var calls int
	callModel := func(_ context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
		calls++
		return func(yield func(llm.StreamEvent, error) bool) {
			if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "partial"}, nil) {
				return
			}
			yield(llm.StreamEvent{}, io.ErrUnexpectedEOF)
		}
	}
	in := QueryInput{
		Messages:       []llm.Message{llm.UserText("go")},
		PermissionMode: permission.ModeBypass,
		WorkingDir:     t.TempDir(),
	}
	term := drain(t, in, QueryDeps{CallModel: callModel})
	if term.Reason != ReasonModelError {
		t.Fatalf("Reason = %q, want %q", term.Reason, ReasonModelError)
	}
	if calls != 1 {
		t.Fatalf("model calls = %d, want 1 (must not duplicate user-visible text)", calls)
	}
}

func TestMidStreamEOFAfterDispatchedToolDoesNotRetry(t *testing.T) {
	zeroMidStreamBackoff(t)
	var tool1Runs atomic.Int32
	var tool2Runs atomic.Int32
	tool1 := tool.Build(tool.Spec{
		Name:   "tool1",
		Schema: map[string]any{"type": "object"},
		ReadOnly: func(json.RawMessage) bool {
			return true
		},
		Concurrent: func(json.RawMessage) bool {
			return true
		},
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(_ context.Context, _ json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			tool1Runs.Add(1)
			return tool.Text("ok"), nil
		},
	})
	tool2 := tool.Build(tool.Spec{
		Name:   "tool2",
		Schema: map[string]any{"type": "object"},
		ReadOnly: func(json.RawMessage) bool {
			return true
		},
		Concurrent: func(json.RawMessage) bool {
			return true
		},
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(_ context.Context, _ json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			tool2Runs.Add(1)
			return tool.Text("ok"), nil
		},
	})

	var calls int
	callModel := func(_ context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
		calls++
		return func(yield func(llm.StreamEvent, error) bool) {
			for _, ev := range []llm.StreamEvent{
				{Type: llm.SEToolUseStart, ToolID: "t1", ToolName: "tool1"},
				{Type: llm.SEToolInputJSON, Text: `{}`},
				// Starting t2 finalizes and dispatches t1 immediately.
				{Type: llm.SEToolUseStart, ToolID: "t2", ToolName: "tool2"},
				{Type: llm.SEToolInputJSON, Text: `{"half":`},
			} {
				if !yield(ev, nil) {
					return
				}
			}
			yield(llm.StreamEvent{}, io.ErrUnexpectedEOF)
		}
	}
	in := QueryInput{
		Messages:       []llm.Message{llm.UserText("go")},
		Tools:          tool.NewRegistry(tool1, tool2),
		PermissionMode: permission.ModeBypass,
		WorkingDir:     t.TempDir(),
	}
	term := drain(t, in, QueryDeps{CallModel: callModel})
	if term.Reason != ReasonModelError {
		t.Fatalf("Reason = %q, want %q", term.Reason, ReasonModelError)
	}
	if calls != 1 {
		t.Fatalf("model calls = %d, want 1 (must not replay after a tool dispatched)", calls)
	}
	// Give tool1's goroutine a brief moment if dispatch just happened before EOF.
	deadline := time.Now().Add(500 * time.Millisecond)
	for tool1Runs.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if tool1Runs.Load() != 1 {
		t.Fatalf("tool1Runs = %d, want 1", tool1Runs.Load())
	}
	if tool2Runs.Load() != 0 {
		t.Fatalf("truncated tool2Runs = %d, want 0", tool2Runs.Load())
	}
}

func TestMidStreamEOFBoundedAtMaxRetries(t *testing.T) {
	zeroMidStreamBackoff(t)
	var calls int
	callModel := func(_ context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
		calls++
		return func(yield func(llm.StreamEvent, error) bool) {
			if !yield(llm.StreamEvent{Type: llm.SEThinkingDelta, Text: "thinking"}, nil) {
				return
			}
			yield(llm.StreamEvent{}, io.ErrUnexpectedEOF)
		}
	}
	in := QueryInput{
		Messages:       []llm.Message{llm.UserText("go")},
		PermissionMode: permission.ModeBypass,
		WorkingDir:     t.TempDir(),
	}
	term := drain(t, in, QueryDeps{CallModel: callModel})
	if term.Reason != ReasonModelError {
		t.Fatalf("Reason = %q, want %q", term.Reason, ReasonModelError)
	}
	if calls != maxMidStreamRetries+1 {
		t.Fatalf("model calls = %d, want %d", calls, maxMidStreamRetries+1)
	}
}
