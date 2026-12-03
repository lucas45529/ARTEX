package llmrec

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"iter"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

type panicDBConnector struct{ calls *atomic.Int64 }

func (c panicDBConnector) Connect(context.Context) (driver.Conn, error) {
	return panicDBConn{calls: c.calls}, nil
}
func (panicDBConnector) Driver() driver.Driver { return panicDBDriver{} }

type panicDBDriver struct{}

func (panicDBDriver) Open(string) (driver.Conn, error) { return nil, errors.New("unused") }

type panicDBConn struct{ calls *atomic.Int64 }

func (panicDBConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("unused") }
func (panicDBConn) Close() error                        { return nil }
func (panicDBConn) Begin() (driver.Tx, error)           { return nil, errors.New("unused") }

func (c panicDBConn) ExecContext(context.Context, string, []driver.NamedValue) (driver.Result, error) {
	c.calls.Add(1)
	return nil, errors.New("unexpected DB Exec in private mode")
}

func (c panicDBConn) QueryContext(context.Context, string, []driver.NamedValue) (driver.Rows, error) {
	c.calls.Add(1)
	return nil, errors.New("unexpected DB Query in private mode")
}

type streamAndCompleteProvider struct{}

func (streamAndCompleteProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		if !yield(llm.StreamEvent{Type: llm.SEMessageStart, Usage: llm.Usage{InputTokens: 5}}, nil) {
			return
		}
		if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "ok"}, nil) {
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

func (streamAndCompleteProvider) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("ok")}}, "end_turn", llm.Usage{InputTokens: 5, OutputTokens: 2}, nil
}

func TestPrivateModeDisablesTelemetryAndDBRecordingButKeepsUsageSink(t *testing.T) {
	t.Setenv("ARTEX_PRIVATE_MODE", "1")
	t.Setenv(ContextTelemetryEnv, "1")

	if ContextTelemetryEnabled() {
		t.Fatal("ContextTelemetryEnabled must be false in ARTEX_PRIVATE_MODE=1")
	}

	var dbCalls atomic.Int64
	sqlDB := sql.OpenDB(panicDBConnector{calls: &dbCalls})
	t.Cleanup(func() { _ = sqlDB.Close() })
	pg := &db.DB{DB: sqlDB}

	// nil enabled predicate normally forces recording, but privateMode must still block it.
	rec := Wrap(streamAndCompleteProvider{}, pg, "test-model", "test-prof", "", "", nil)

	var sinkInput atomic.Int64
	ctx := WithUsageSink(context.Background(), func(u llm.Usage) {
		sinkInput.Add(int64(u.InputTokens))
	})

	for _, err := range rec.Stream(ctx, llm.CompletionRequest{System: []string{"secret"}}) {
		if err != nil {
			t.Fatal(err)
		}
	}
	if _, _, _, err := rec.Complete(ctx, llm.CompletionRequest{System: []string{"secret"}}); err != nil {
		t.Fatal(err)
	}
	if got := dbCalls.Load(); got != 0 {
		t.Fatalf("private mode made %d DB calls (llm_records/llm_usage/llm_context), want 0", got)
	}
	if sinkInput.Load() != 10 {
		t.Fatalf("in-memory usage sink got %d input tokens, want 10", sinkInput.Load())
	}
}
