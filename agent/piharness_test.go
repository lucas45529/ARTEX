package agent

import (
	"context"
	"encoding/json"
	"errors"
	"iter"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	"github.com/Autumn-27/norma/tool"
)

type fakePiLLM struct {
	streamFn   func(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error]
	completeFn func(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error)
}

func (f *fakePiLLM) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return f.streamFn(ctx, req)
}

func (f *fakePiLLM) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	if f.completeFn != nil {
		return f.completeFn(ctx, req)
	}
	return llm.Message{}, "", llm.Usage{}, errors.New("complete not implemented")
}

func TestActiveHarnessSelectionAndFallback(t *testing.T) {
	tmp := t.TempDir()
	fakeBin := filepath.Join(tmp, "pi")
	if err := os.WriteFile(fakeBin, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	t.Setenv(envPiBin, fakeBin)
	t.Setenv(envHarnessMode, "")
	if got := ActiveHarness(); got != "pi" {
		t.Fatalf("unset ARTEX_HARNESS with executable pi: got %q, want pi", got)
	}
	if DefaultQueryRunner() == nil {
		t.Fatal("expected non-nil DefaultQueryRunner when pi active")
	}

	t.Setenv(envHarnessMode, "norma")
	if got := ActiveHarness(); got != "norma" {
		t.Fatalf("ARTEX_HARNESS=norma: got %q, want norma", got)
	}
	if DefaultQueryRunner() != nil {
		t.Fatal("expected nil DefaultQueryRunner when ARTEX_HARNESS=norma")
	}

	t.Setenv(envHarnessMode, "pi")
	t.Setenv(envPiBin, filepath.Join(tmp, "missing-pi"))
	if got := ActiveHarness(); got != "norma" {
		t.Fatalf("ARTEX_HARNESS=pi with missing binary must fall back to norma, got %q", got)
	}
}

func TestPiBridgeChatToolsMaxTurnsAndError(t *testing.T) {
	var turn atomic.Int32
	var sawHistoryLen int
	prov := &fakePiLLM{
		streamFn: func(_ context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
			n := turn.Add(1)
			sawHistoryLen = len(req.Messages)
			return func(yield func(llm.StreamEvent, error) bool) {
				if n == 1 {
					yield(llm.StreamEvent{Type: llm.SEThinkingDelta, Text: "step1"}, nil)
					yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "calling"}, nil)
					yield(llm.StreamEvent{Type: llm.SEToolUseStart, ToolID: "tc_1", ToolName: "echo_probe", ToolIndex: 0}, nil)
					yield(llm.StreamEvent{Type: llm.SEToolInputJSON, Text: `{"msg":"hello"}`, ToolIndex: 0}, nil)
					yield(llm.StreamEvent{
						Type:       llm.SEMessageDelta,
						StopReason: "tool_use",
						Usage:      llm.Usage{InputTokens: 12, OutputTokens: 6, CacheReadTokens: 3},
					}, nil)
					return
				}
				yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "stop", Usage: llm.Usage{InputTokens: 20, OutputTokens: 4}}, nil)
				yield(llm.StreamEvent{}, errors.New("upstream 502 boom"))
			}
		},
	}

	var probeCalls atomic.Int32
	reg := tool.NewRegistry(tool.Build(tool.Spec{
		Name:        "echo_probe",
		Description: "Echoes a probe message",
		Schema:      map[string]any{"type": "object", "properties": map[string]any{"msg": map[string]any{"type": "string"}}},
		Permissions: func(_ context.Context, _ json.RawMessage, _ permission.Context) permission.Decision {
			return permission.Decision{Behavior: permission.Allow}
		},
		Run: func(_ context.Context, input json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			probeCalls.Add(1)
			var p struct {
				Msg string `json:"msg"`
			}
			_ = json.Unmarshal(input, &p)
			return tool.Text("echoed:" + p.Msg), nil
		},
	}))

	var events []harness.Event
	in := harness.QueryInput{
		Provider:       prov,
		System:         []string{"sys-prompt"},
		Messages:       []llm.Message{llm.UserText("prior-user"), {Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("prior-asst")}}, llm.UserText("now-prompt")},
		Tools:          reg,
		MaxTurns:       2,
		PermissionMode: permission.ModeBypass,
		WorkingDir:     t.TempDir(),
	}
	b := &piLoopBridge{
		ctx:         context.Background(),
		in:          in,
		token:       "secret-tok",
		toolSchemas: []llm.ToolSchema{{Name: "echo_probe"}},
		emit:        func(ev harness.Event) { events = append(events, ev) },
		history:     append([]llm.Message(nil), in.Messages...),
		sigs:        make(map[string]string),
	}

	// Unauthorized request must fail 401.
	unauthRec := httptest.NewRecorder()
	unauthReq := httptest.NewRequest(http.MethodPost, "/artex/tool", strings.NewReader(`{}`))
	b.withAuth(b.handleTool)(unauthRec, unauthReq)
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthorized status=%d, want 401", unauthRec.Code)
	}

	// Authorized turn 1 SSE chat completion.
	chatBody := `{"stream":true,"messages":[{"role":"system","content":"ignored"},{"role":"user","content":"now-prompt"}]}`
	rec1 := httptest.NewRecorder()
	req1 := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(chatBody))
	req1.Header.Set("Authorization", "Bearer secret-tok")
	b.withAuth(b.handleChatCompletions)(rec1, req1)
	if rec1.Code != http.StatusOK || !strings.Contains(rec1.Body.String(), "echo_probe") || !strings.Contains(rec1.Body.String(), "data: [DONE]") {
		t.Fatalf("turn 1 response code=%d body=%s", rec1.Code, rec1.Body.String())
	}
	if sawHistoryLen != 3 {
		t.Fatalf("expected 2 prior messages + current prompt = 3, got %d", sawHistoryLen)
	}

	// Execute tool through bridge.
	trec := httptest.NewRecorder()
	treq := httptest.NewRequest(http.MethodPost, "/artex/tool", strings.NewReader(`{"tool_call_id":"tc_1","name":"echo_probe","input":{"msg":"hello"}}`))
	treq.Header.Set("Authorization", "Bearer secret-tok")
	b.withAuth(b.handleTool)(trec, treq)
	if trec.Code != http.StatusOK || probeCalls.Load() != 1 || !strings.Contains(trec.Body.String(), "echoed:hello") {
		t.Fatalf("tool response code=%d calls=%d body=%s", trec.Code, probeCalls.Load(), trec.Body.String())
	}

	// Turn 2 triggers provider error -> HTTP 502 & lastModelErr set.
	rec2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(chatBody))
	req2.Header.Set("Authorization", "Bearer secret-tok")
	b.withAuth(b.handleChatCompletions)(rec2, req2)
	if rec2.Code != http.StatusBadGateway {
		t.Fatalf("turn 2 error status=%d, want 502", rec2.Code)
	}
	term := b.buildTerminal(context.Background(), context.Background(), false, nil, nil, "")
	if term.Reason != harness.ReasonModelError || term.Err == nil || !strings.Contains(term.Err.Error(), "upstream 502 boom") {
		t.Fatalf("terminal=%+v, want ReasonModelError upstream 502 boom", term)
	}

	// Turn 3 exceeds MaxTurns=2 -> HTTP 400 max_turns_reached -> ReasonMaxTurns.
	rec3 := httptest.NewRecorder()
	req3 := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(chatBody))
	req3.Header.Set("Authorization", "Bearer secret-tok")
	b.withAuth(b.handleChatCompletions)(rec3, req3)
	if rec3.Code != http.StatusBadRequest || !b.hitMaxTurns {
		t.Fatalf("turn 3 max turns code=%d hitMaxTurns=%v", rec3.Code, b.hitMaxTurns)
	}
	termMax := b.buildTerminal(context.Background(), context.Background(), false, nil, nil, "")
	if termMax.Reason != harness.ReasonMaxTurns {
		t.Fatalf("termMax.Reason=%q, want %q", termMax.Reason, harness.ReasonMaxTurns)
	}
}

func TestPiHarnessQueryRealSubprocessWhenAvailable(t *testing.T) {
	piBin := PiBinaryPath()
	if piBin == "" {
		t.Skip("pi binary not installed in this environment")
	}
	t.Setenv(envPiBin, piBin)
	t.Setenv(envHarnessMode, "pi")

	var turn atomic.Int32
	prov := &fakePiLLM{
		streamFn: func(_ context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
			n := turn.Add(1)
			return func(yield func(llm.StreamEvent, error) bool) {
				if n == 1 {
					yield(llm.StreamEvent{Type: llm.SEThinkingDelta, Text: "checking"}, nil)
					yield(llm.StreamEvent{Type: llm.SEToolUseStart, ToolID: "call_1", ToolName: "ping_probe", ToolIndex: 0}, nil)
					yield(llm.StreamEvent{Type: llm.SEToolInputJSON, Text: `{"v":"ok"}`, ToolIndex: 0}, nil)
					yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "tool_use", Usage: llm.Usage{InputTokens: 10, OutputTokens: 5}}, nil)
					return
				}
				yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "PI_SUBPROCESS_DONE"}, nil)
				yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "stop", Usage: llm.Usage{InputTokens: 15, OutputTokens: 4}}, nil)
			}
		},
	}

	reg := tool.NewRegistry(tool.Build(tool.Spec{
		Name:        "ping_probe",
		Description: "Returns pong",
		Schema:      map[string]any{"type": "object", "properties": map[string]any{"v": map[string]any{"type": "string"}}},
		Permissions: func(_ context.Context, _ json.RawMessage, _ permission.Context) permission.Decision {
			return permission.Decision{Behavior: permission.Allow}
		},
		Run: func(_ context.Context, input json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			return tool.Text("pong:" + string(input)), nil
		},
	}))

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var term *harness.Terminal
	var sawToolUse, sawToolResult bool
	for ev, err := range PiHarnessQuery(ctx, harness.QueryInput{
		Provider:       prov,
		System:         []string{"You are a test."},
		Messages:       []llm.Message{llm.UserText("run ping_probe")},
		Tools:          reg,
		MaxTurns:       5,
		PermissionMode: permission.ModeBypass,
		WorkingDir:     t.TempDir(),
	}, harness.QueryDeps{}) {
		if err != nil {
			t.Fatal(err)
		}
		if ev.Kind == harness.KindToolUse && ev.ToolUse != nil && ev.ToolUse.Name == "ping_probe" {
			sawToolUse = true
		}
		if ev.Kind == harness.KindToolResult && ev.ToolResult != nil && !ev.ToolResult.IsError {
			sawToolResult = true
		}
		if ev.Kind == harness.KindResult {
			term = ev.Terminal
		}
	}
	if term == nil || term.Reason != harness.ReasonCompleted || term.Text != "PI_SUBPROCESS_DONE" {
		t.Fatalf("unexpected Pi terminal: %+v", term)
	}
	if !sawToolUse || !sawToolResult {
		t.Fatalf("expected tool use and result events, got use=%v result=%v", sawToolUse, sawToolResult)
	}
}

func TestPiExecPrivilegeResolution(t *testing.T) {
	t.Cleanup(resetPiExecPrivilegeForTest)

	SetPiExecPrivilege(true, 10001, 10001)
	uid, gid, ok := parsePiExecIDs()
	if !ok || uid != 10001 || gid != 10001 {
		t.Fatalf("SetPiExecPrivilege(true, 10001, 10001) = (%d, %d, %v), want (10001, 10001, true)", uid, gid, ok)
	}

	SetPiExecPrivilege(false, 0, 0)
	if _, _, ok := parsePiExecIDs(); ok {
		t.Fatal("SetPiExecPrivilege(false, 0, 0) unexpectedly enabled")
	}

	resetPiExecPrivilegeForTest()
	t.Setenv("ARTEX_EXEC_UID", "10042")
	t.Setenv("ARTEX_EXEC_GID", "10043")
	uid, gid, ok = parsePiExecIDs()
	if !ok || uid != 10042 || gid != 10043 {
		t.Fatalf("env fallback = (%d, %d, %v), want (10042, 10043, true)", uid, gid, ok)
	}
}
