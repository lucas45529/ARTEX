package agent

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/llmrec"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/noaadapter"
)

func TestEnableNoaBlockedInPrivateMode(t *testing.T) {
	t.Setenv("ARTEX_PRIVATE_MODE", "1")
	orig := noaEnable
	called := false
	noaEnable = func(*agentcore.Options, noaadapter.Options) error {
		called = true
		return nil
	}
	t.Cleanup(func() { noaEnable = orig })

	opts := &agentcore.Options{Compaction: compactionConfig(128)}
	enableNoa(opts, func() bool { return true }, t.TempDir(), "chat-conv-1", nil)
	if called {
		t.Fatal("enableNoa called noaadapter.Enable in ARTEX_PRIVATE_MODE=1")
	}
	if opts.Compaction == nil {
		t.Fatal("enableNoa cleared built-in Compaction in private mode")
	}
}

func TestLogTestConnectionRedactsBodyInPrivateMode(t *testing.T) {
	t.Setenv("ARTEX_PRIVATE_MODE", "1")
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })

	_, capt := llmrec.NewCapture(context.Background())
	rc := capt.TeeResponse(401, io.NopCloser(strings.NewReader("super-secret-upstream-token-payload")))
	_, _ = io.ReadAll(rc)
	_ = rc.Close()
	logTestConnection(Config{BaseURL: "https://api.example.com", Model: "m", Format: llm.FormatAnthropic}, capt)

	out := buf.String()
	if strings.Contains(out, "super-secret-upstream-token-payload") {
		t.Fatalf("logTestConnection leaked response body in private mode: %s", out)
	}
	if !strings.Contains(out, "redacted in private mode") {
		t.Fatalf("expected redaction notice in %s", out)
	}
}
