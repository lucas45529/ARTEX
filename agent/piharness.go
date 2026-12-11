package agent

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"iter"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/tool"
)

const (
	envHarnessMode = "ARTEX_HARNESS"
	envPiBin       = "ARTEX_PI_BIN"
	defaultPiBin   = "/usr/local/bin/pi"
)

// PiBinaryPath returns the executable path for Pi when available, or "" if absent.
func PiBinaryPath() string {
	if override := strings.TrimSpace(os.Getenv(envPiBin)); override != "" {
		if isExecutableFile(override) {
			return override
		}
		return ""
	}
	if isExecutableFile(defaultPiBin) {
		return defaultPiBin
	}
	if p, err := exec.LookPath("pi"); err == nil && isExecutableFile(p) {
		return p
	}
	return ""
}

func isExecutableFile(path string) bool {
	info, err := os.Stat(path)
	if err != nil || info.IsDir() {
		return false
	}
	return info.Mode()&0o111 != 0
}

// ActiveHarness reports which agent harness ARTEX currently selects ("pi" or "norma").
func ActiveHarness() string {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(envHarnessMode))) {
	case "norma":
		return "norma"
	case "pi":
		if PiBinaryPath() != "" {
			return "pi"
		}
		return "norma"
	default:
		if PiBinaryPath() != "" {
			return "pi"
		}
		return "norma"
	}
}

// DefaultQueryRunner returns PiHarnessQuery when Pi is active and installed,
// or nil so agentcore falls back to Norma's built-in Go loop.
func DefaultQueryRunner() func(ctx context.Context, in harness.QueryInput, deps harness.QueryDeps) iter.Seq2[harness.Event, error] {
	if ActiveHarness() == "pi" {
		return PiHarnessQuery
	}
	return nil
}

// PiHarnessQuery runs one agent turn loop using @earendil-works/pi-coding-agent
// in JSON RPC mode over an authenticated per-run loopback OpenAI+tool bridge.
func PiHarnessQuery(ctx context.Context, in harness.QueryInput, deps harness.QueryDeps) iter.Seq2[harness.Event, error] {
	return func(yield func(harness.Event, error) bool) {
		piBin := PiBinaryPath()
		if piBin == "" {
			yield(harness.Event{
				Kind: harness.KindResult,
				Terminal: &harness.Terminal{
					Reason:   harness.ReasonModelError,
					Err:      errors.New("pi harness selected but pi binary was not found"),
					Messages: in.Messages,
				},
			}, nil)
			return
		}

		runCtx := ctx
		var cancelRun context.CancelFunc
		var hitWallDeadline atomic.Bool
		if in.MaxDuration > 0 {
			var cancelInner context.CancelFunc
			runCtx, cancelInner = context.WithTimeout(ctx, in.MaxDuration)
			cancelRun = func() {
				if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
					hitWallDeadline.Store(true)
				}
				cancelInner()
			}
			defer cancelRun()
		} else {
			runCtx, cancelRun = context.WithCancel(ctx)
			defer cancelRun()
		}

		runDir, err := os.MkdirTemp("", "artex-pi-*")
		if err != nil {
			yield(harness.Event{
				Kind: harness.KindResult,
				Terminal: &harness.Terminal{
					Reason:   harness.ReasonModelError,
					Err:      fmt.Errorf("pi harness temp dir: %w", err),
					Messages: in.Messages,
				},
			}, nil)
			return
		}
		defer os.RemoveAll(runDir)

		tokenBytes := make([]byte, 32)
		if _, err := rand.Read(tokenBytes); err != nil {
			yield(harness.Event{
				Kind: harness.KindResult,
				Terminal: &harness.Terminal{
					Reason:   harness.ReasonModelError,
					Err:      fmt.Errorf("pi harness token: %w", err),
					Messages: in.Messages,
				},
			}, nil)
			return
		}
		runToken := hex.EncodeToString(tokenBytes)

		toolSchemas, bridgeTools := piCollectTools(in.Tools, in.DeferredTools)
		for _, sub := range []string{"agent", ".config", ".cache"} {
			if err := os.MkdirAll(filepath.Join(runDir, sub), 0o700); err != nil {
				yield(harness.Event{
					Kind: harness.KindResult,
					Terminal: &harness.Terminal{
						Reason:   harness.ReasonModelError,
						Err:      fmt.Errorf("pi harness %s dir: %w", sub, err),
						Messages: in.Messages,
					},
				}, nil)
				return
			}
		}

		evCh := make(chan harness.Event, 256)
		stopCh := make(chan struct{})
		var evMu sync.Mutex
		evClosed := false
		closeEv := func() {
			evMu.Lock()
			if !evClosed {
				evClosed = true
				close(evCh)
			}
			evMu.Unlock()
		}
		var stopOnce sync.Once
		closeStop := func() { stopOnce.Do(func() { close(stopCh) }) }
		emit := func(ev harness.Event) {
			evMu.Lock()
			if !evClosed {
				select {
				case evCh <- ev:
				case <-stopCh:
				}
			}
			evMu.Unlock()
		}

		bridge := &piLoopBridge{
			ctx:         runCtx,
			in:          in,
			deps:        deps,
			token:       runToken,
			toolSchemas: toolSchemas,
			emit:        emit,
			history:     append([]llm.Message(nil), in.Messages...),
			sigs:        make(map[string]string),
		}
		ln, srv, err := bridge.startServer()
		if err != nil {
			closeStop()
			yield(harness.Event{
				Kind: harness.KindResult,
				Terminal: &harness.Terminal{
					Reason:   harness.ReasonModelError,
					Err:      fmt.Errorf("pi harness bridge listen: %w", err),
					Messages: in.Messages,
				},
			}, nil)
			return
		}
		defer func() {
			shutCtx, shutCancel := context.WithTimeout(context.Background(), 2*time.Second)
			_ = srv.Shutdown(shutCtx)
			shutCancel()
			_ = ln.Close()
		}()

		port := ln.Addr().(*net.TCPAddr).Port
		if err := writePiRuntimeFiles(runDir, port, runToken, bridgeTools, in.System, in.SystemReminder); err != nil {
			closeStop()
			yield(harness.Event{
				Kind: harness.KindResult,
				Terminal: &harness.Terminal{
					Reason:   harness.ReasonModelError,
					Err:      fmt.Errorf("pi harness write runtime files: %w", err),
					Messages: in.Messages,
				},
			}, nil)
			return
		}

		cmd := exec.Command(
			piBin,
			"--mode", "rpc",
			"--no-session",
			"--no-builtin-tools",
			"--no-extensions",
			"--no-skills",
			"--no-prompt-templates",
			"--no-context-files",
			"--no-themes",
			"--no-mcp",
			"-e", filepath.Join(runDir, "ext.mjs"),
			"--provider", "artex",
			"--model", "artex-model",
			"--system-prompt", filepath.Join(runDir, "system.txt"),
		)
		cmd.Dir = runDir
		cmd.Env = piSubprocessEnv(runDir)
		applyPiExecPriv(cmd, runDir)

		stdinPipe, err := cmd.StdinPipe()
		if err != nil {
			closeStop()
			yield(harness.Event{
				Kind: harness.KindResult,
				Terminal: &harness.Terminal{
					Reason:   harness.ReasonModelError,
					Err:      fmt.Errorf("pi harness stdin: %w", err),
					Messages: in.Messages,
				},
			}, nil)
			return
		}
		stdoutPipe, err := cmd.StdoutPipe()
		if err != nil {
			closeStop()
			yield(harness.Event{
				Kind: harness.KindResult,
				Terminal: &harness.Terminal{
					Reason:   harness.ReasonModelError,
					Err:      fmt.Errorf("pi harness stdout: %w", err),
					Messages: in.Messages,
				},
			}, nil)
			return
		}
		var stderrBuf strings.Builder
		cmd.Stderr = &limitedWriter{w: &stderrBuf, max: 8192}

		if err := cmd.Start(); err != nil {
			closeStop()
			yield(harness.Event{
				Kind: harness.KindResult,
				Terminal: &harness.Terminal{
					Reason:   harness.ReasonModelError,
					Err:      fmt.Errorf("pi harness start: %w", err),
					Messages: in.Messages,
				},
			}, nil)
			return
		}

		pid := 0
		if cmd.Process != nil {
			pid = cmd.Process.Pid
		}

		promptText := ""
		if len(in.Messages) > 0 {
			promptText = in.Messages[len(in.Messages)-1].Text()
		}
		promptCmd, _ := json.Marshal(map[string]any{
			"id":      "run-1",
			"type":    "prompt",
			"message": promptText,
		})
		if _, err := stdinPipe.Write(append(promptCmd, '\n')); err != nil {
			_ = stdinPipe.Close()
			killProcessGroup(pid)
			_ = cmd.Wait()
			closeStop()
			yield(harness.Event{
				Kind: harness.KindResult,
				Terminal: &harness.Terminal{
					Reason:   harness.ReasonModelError,
					Err:      fmt.Errorf("pi harness prompt write: %w", err),
					Messages: in.Messages,
				},
			}, nil)
			return
		}

		var abortOnce sync.Once
		abortChild := func() {
			abortOnce.Do(func() {
				_, _ = stdinPipe.Write([]byte(`{"type":"abort"}` + "\n"))
				_ = stdinPipe.Close()
				go func() {
					time.Sleep(500 * time.Millisecond)
					killProcessGroup(pid)
				}()
			})
		}

		// Abort Pi promptly on context cancellation / deadline.
		watchDone := make(chan struct{})
		go func() {
			select {
			case <-runCtx.Done():
				if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
					hitWallDeadline.Store(true)
				}
				abortChild()
			case <-watchDone:
			}
		}()

		var rpcErr error
		var rpcMu sync.Mutex
		go func() {
			defer closeEv()
			scanner := bufio.NewScanner(stdoutPipe)
			scanner.Buffer(make([]byte, 64*1024), 10*1024*1024)
			for scanner.Scan() {
				line := strings.TrimSpace(scanner.Text())
				if line == "" {
					continue
				}
				var rec map[string]any
				if json.Unmarshal([]byte(line), &rec) != nil {
					continue
				}
				switch rtype, _ := rec["type"].(string); rtype {
				case "response":
					id, _ := rec["id"].(string)
					okVal, _ := rec["success"].(bool)
					if id == "run-1" && !okVal {
						errMsg, _ := rec["error"].(string)
						if errMsg == "" {
							errMsg = "pi prompt rejected"
						}
						rpcMu.Lock()
						rpcErr = errors.New(errMsg)
						rpcMu.Unlock()
						_ = stdinPipe.Close()
						return
					}
				case "agent_end", "agent_settled":
					_ = stdinPipe.Close()
					return
				}
			}
			if scanErr := scanner.Err(); scanErr != nil {
				rpcMu.Lock()
				if rpcErr == nil {
					rpcErr = scanErr
				}
				rpcMu.Unlock()
			}
		}()

		consumerStopped := false
		for ev := range evCh {
			if !yield(ev, nil) {
				consumerStopped = true
				abortChild()
				closeStop()
				break
			}
		}
		// Drain remaining evCh if consumer stopped early so goroutines never block.
		if consumerStopped {
			for range evCh {
			}
		}
		close(watchDone)
		waitErr := cmd.Wait()
		if pid > 0 {
			killProcessGroup(pid)
		}
		if consumerStopped {
			return
		}

		term := bridge.buildTerminal(runCtx, ctx, hitWallDeadline.Load(), rpcMuRead(&rpcMu, &rpcErr), waitErr, stderrBuf.String())
		yield(harness.Event{Kind: harness.KindResult, Terminal: term}, nil)
	}
}

func rpcMuRead(mu *sync.Mutex, errp *error) error {
	mu.Lock()
	defer mu.Unlock()
	return *errp
}

func piSubprocessEnv(runDir string) []string {
	pathVal := os.Getenv("PATH")
	if pathVal == "" {
		pathVal = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
	}
	return []string{
		"PATH=" + pathVal,
		"HOME=" + runDir,
		"PI_CODING_AGENT_DIR=" + filepath.Join(runDir, "agent"),
		"XDG_CONFIG_HOME=" + filepath.Join(runDir, ".config"),
		"XDG_CACHE_HOME=" + filepath.Join(runDir, ".cache"),
		"NO_PROXY=127.0.0.1,localhost",
		"no_proxy=127.0.0.1,localhost",
		"TZ=UTC",
		"LANG=en_US.UTF-8",
		"LC_ALL=C.UTF-8",
	}
}

type piToolDef struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	Parameters  map[string]any `json:"parameters"`
}

func piCollectTools(reg *tool.Registry, deferred []string) ([]llm.ToolSchema, []piToolDef) {
	if reg == nil {
		return nil, nil
	}
	defSet := make(map[string]bool, len(deferred))
	for _, name := range deferred {
		defSet[name] = true
	}
	list := reg.List()
	schemas := make([]llm.ToolSchema, 0, len(list))
	defs := make([]piToolDef, 0, len(list))
	for _, t := range list {
		if defSet[t.Name()] {
			continue
		}
		desc := strings.TrimSpace(t.Description())
		if p := strings.TrimSpace(t.Prompt()); p != "" {
			if desc != "" {
				desc += "\n\n" + p
			} else {
				desc = p
			}
		}
		params := t.InputSchema()
		if len(params) == 0 {
			params = map[string]any{"type": "object", "properties": map[string]any{}}
		}
		schemas = append(schemas, llm.ToolSchema{
			Name:        t.Name(),
			Description: desc,
			InputSchema: params,
		})
		defs = append(defs, piToolDef{
			Name:        t.Name(),
			Description: desc,
			Parameters:  params,
		})
	}
	return schemas, defs
}

func writePiRuntimeFiles(runDir string, port int, token string, tools []piToolDef, system []string, reminder string) error {
	models := map[string]any{
		"providers": map[string]any{
			"artex": map[string]any{
				"baseUrl":    fmt.Sprintf("http://127.0.0.1:%d/v1", port),
				"api":        "openai-completions",
				"apiKey":     token,
				"authHeader": true,
				"models": []map[string]any{
					{
						"id":            "artex-model",
						"name":          "ARTEX Model",
						"reasoning":     true,
						"input":         []string{"text"},
						"contextWindow": 131072,
						"maxTokens":     32768,
						"cost": map[string]any{
							"input": 0, "output": 0, "cacheRead": 0, "cacheWrite": 0,
						},
					},
				},
			},
		},
	}
	modelsJSON, err := json.MarshalIndent(models, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(runDir, "agent", "models.json"), modelsJSON, 0o600); err != nil {
		return err
	}

	toolsJSON, err := json.Marshal(tools)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(runDir, "tools.json"), toolsJSON, 0o600); err != nil {
		return err
	}

	sysText := strings.Join(system, "\n\n")
	if strings.TrimSpace(reminder) != "" {
		if sysText != "" {
			sysText += "\n\n" + reminder
		} else {
			sysText = reminder
		}
	}
	if err := os.WriteFile(filepath.Join(runDir, "system.txt"), []byte(sysText), 0o600); err != nil {
		return err
	}

	toolsPathLiteral, _ := json.Marshal(filepath.Join(runDir, "tools.json"))
	bridgeURL, _ := json.Marshal(fmt.Sprintf("http://127.0.0.1:%d/artex/tool", port))
	tokLiteral, _ := json.Marshal(token)
	extJS := fmt.Sprintf(`import fs from "node:fs";

const toolDefs = JSON.parse(fs.readFileSync(%s, "utf8"));
const BRIDGE_URL = %s;
const BRIDGE_TOKEN = %s;

export default function (pi) {
  for (const def of toolDefs) {
    pi.registerTool({
      name: def.name,
      label: def.name,
      description: def.description || def.name,
      parameters: def.parameters || { type: "object", properties: {} },
      async execute(toolCallId, params) {
        const resp = await fetch(BRIDGE_URL, {
          method: "POST",
          headers: {
            "content-type": "application/json",
            "authorization": "Bearer " + BRIDGE_TOKEN,
          },
          body: JSON.stringify({
            tool_call_id: toolCallId,
            name: def.name,
            input: params ?? {},
          }),
        });
        const data = await resp.json();
        return {
          content: [{ type: "text", text: typeof data.text === "string" ? data.text : JSON.stringify(data) }],
          details: {},
          isError: Boolean(data.isError),
        };
      },
    });
  }
}
`, string(toolsPathLiteral), string(bridgeURL), string(tokLiteral))
	return os.WriteFile(filepath.Join(runDir, "ext.mjs"), []byte(extJS), 0o600)
}

type piLoopBridge struct {
	ctx         context.Context
	in          harness.QueryInput
	deps        harness.QueryDeps
	token       string
	toolSchemas []llm.ToolSchema
	emit        func(harness.Event)

	mu           sync.Mutex
	turns        int
	hitMaxTurns  bool
	lastModelErr error
	lastText     string
	usage        llm.Usage
	history      []llm.Message
	sigs         map[string]string
}

func (b *piLoopBridge) startServer() (net.Listener, *http.Server, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, nil, err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/chat/completions", b.withAuth(b.handleChatCompletions))
	mux.HandleFunc("POST /artex/tool", b.withAuth(b.handleTool))
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		_ = srv.Serve(ln)
	}()
	return ln, srv, nil
}

func (b *piLoopBridge) withAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if subtle.ConstantTimeCompare([]byte(got), []byte(b.token)) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next(w, r)
	}
}

type openAIIncomingReq struct {
	Messages []openAIIncomingMsg `json:"messages"`
	Stream   *bool               `json:"stream"`
}

type openAIIncomingMsg struct {
	Role       string               `json:"role"`
	Content    json.RawMessage      `json:"content"`
	ToolCalls  []openAIIncomingCall `json:"tool_calls"`
	ToolCallID string               `json:"tool_call_id"`
}

type openAIIncomingCall struct {
	ID       string `json:"id"`
	Type     string `json:"type"`
	Function struct {
		Name      string `json:"name"`
		Arguments string `json:"arguments"`
	} `json:"function"`
}

func (b *piLoopBridge) handleChatCompletions(w http.ResponseWriter, r *http.Request) {
	var oreq openAIIncomingReq
	if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024*1024)).Decode(&oreq); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	b.mu.Lock()
	b.turns++
	turnNum := b.turns
	if b.in.MaxTurns > 0 && turnNum > b.in.MaxTurns {
		b.hitMaxTurns = true
		b.mu.Unlock()
		writeOpenAIError(w, http.StatusBadRequest, "max_turns_reached")
		return
	}
	sigsCopy := make(map[string]string, len(b.sigs))
	for k, v := range b.sigs {
		sigsCopy[k] = v
	}
	b.mu.Unlock()

	var prior []llm.Message
	if len(b.in.Messages) > 1 {
		prior = b.in.Messages[:len(b.in.Messages)-1]
	}
	msgs := make([]llm.Message, 0, len(prior)+len(oreq.Messages))
	msgs = append(msgs, prior...)
	msgs = append(msgs, convertOpenAIMessages(oreq.Messages, sigsCopy)...)

	creq := llm.CompletionRequest{
		System:          b.in.System,
		DynamicBoundary: b.in.DynamicBoundary,
		Messages:        msgs,
		Tools:           b.toolSchemas,
		MaxTokens:       b.in.MaxTokens,
		Temperature:     b.in.Temperature,
	}

	reqCtx := r.Context()
	if b.ctx != nil {
		var cancel context.CancelFunc
		reqCtx, cancel = context.WithCancel(reqCtx)
		stop := context.AfterFunc(b.ctx, cancel)
		defer func() {
			stop()
			cancel()
		}()
	}

	var (
		asst       llm.Message
		roundUsage llm.Usage
		stopReason string
		streamErr  error
	)

	wantStream := oreq.Stream == nil || *oreq.Stream
	if b.in.NonStreaming {
		asst, stopReason, roundUsage, streamErr = b.callSync(reqCtx, creq)
		if streamErr != nil {
			b.recordModelErr(streamErr)
			writeOpenAIError(w, http.StatusBadGateway, streamErr.Error())
			return
		}
		b.finalizeRound(asst, roundUsage)
		for _, blk := range asst.Content {
			switch blk.Type {
			case llm.BlockThinking:
				if blk.Thinking != "" {
					b.emit(harness.Event{Kind: harness.KindThinking, Text: blk.Thinking})
				}
			case llm.BlockText:
				if blk.Text != "" {
					b.emit(harness.Event{Kind: harness.KindText, Text: blk.Text})
				}
			}
		}
		if wantStream {
			writeSingleAssistantAsSSE(w, asst, stopReason, roundUsage)
		} else {
			writeOpenAIJSONCompletion(w, asst, stopReason, roundUsage)
		}
		return
	}

	asst, stopReason, roundUsage, streamErr = b.callStreamAsSSE(w, reqCtx, creq, wantStream)
	if streamErr != nil {
		b.recordModelErr(streamErr)
		return
	}
	b.finalizeRound(asst, roundUsage)
}

func (b *piLoopBridge) recordModelErr(err error) {
	b.mu.Lock()
	if b.lastModelErr == nil {
		b.lastModelErr = err
	}
	b.mu.Unlock()
}

func (b *piLoopBridge) finalizeRound(asst llm.Message, roundUsage llm.Usage) {
	b.mu.Lock()
	b.usage.Add(roundUsage)
	if txt := strings.TrimSpace(asst.Text()); txt != "" {
		b.lastText = txt
	}
	for _, blk := range asst.Content {
		if blk.Type == llm.BlockToolUse && blk.ThoughtSignature != "" && blk.ID != "" {
			b.sigs[blk.ID] = blk.ThoughtSignature
		}
	}
	b.history = append(b.history, asst)
	u := b.usage
	b.mu.Unlock()

	if b.in.Recorder != nil {
		b.in.Recorder.RecordMessage(asst, roundUsage)
	}
	if u != (llm.Usage{}) {
		b.emit(harness.Event{Kind: harness.KindUsage, Usage: &u})
	}
}

func (b *piLoopBridge) callSync(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	if b.deps.CallModelSync != nil {
		return b.deps.CallModelSync(ctx, req)
	}
	if b.in.Provider != nil {
		return b.in.Provider.Complete(ctx, req)
	}
	return llm.Message{}, "", llm.Usage{}, errors.New("pi harness: nil provider")
}

func (b *piLoopBridge) callStreamAsSSE(w http.ResponseWriter, ctx context.Context, req llm.CompletionRequest, wantStream bool) (llm.Message, string, llm.Usage, error) {
	var seq iter.Seq2[llm.StreamEvent, error]
	if b.deps.CallModel != nil {
		seq = b.deps.CallModel(ctx, req)
	} else if b.in.Provider != nil {
		seq = b.in.Provider.Stream(ctx, req)
	} else {
		writeOpenAIError(w, http.StatusInternalServerError, "pi harness: nil provider")
		return llm.Message{}, "", llm.Usage{}, errors.New("pi harness: nil provider")
	}

	var (
		fl, _        = w.(http.Flusher)
		headersSent  bool
		roundUsage   llm.Usage
		stopReason   string
		thinkingBuf  strings.Builder
		textBuf      strings.Builder
		toolOrder    []*toolAccum
		toolByIdx    = map[int]*toolAccum{}
		activeTool   *toolAccum
	)

	sendHeaders := func() {
		if !wantStream || headersSent {
			return
		}
		headersSent = true
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(http.StatusOK)
	}

	writeChunk := func(payload map[string]any) {
		sendHeaders()
		raw, _ := json.Marshal(payload)
		_, _ = fmt.Fprintf(w, "data: %s\n\n", raw)
		if fl != nil {
			fl.Flush()
		}
	}

	for ev, err := range seq {
		if err != nil {
			if !headersSent {
				writeOpenAIError(w, http.StatusBadGateway, err.Error())
			} else if wantStream {
				errPayload, _ := json.Marshal(map[string]any{"error": map[string]any{"message": err.Error()}})
				_, _ = fmt.Fprintf(w, "data: %s\n\ndata: [DONE]\n\n", errPayload)
				if fl != nil {
					fl.Flush()
				}
			}
			return llm.Message{}, "", roundUsage, err
		}
		switch ev.Type {
		case llm.SEMessageStart, llm.SEMessageDelta:
			roundUsage.MergeEcho(ev.Usage)
			if ev.StopReason != "" {
				stopReason = ev.StopReason
			}
		case llm.SEThinkingDelta:
			thinkingBuf.WriteString(ev.Text)
			if ev.Text != "" {
				b.emit(harness.Event{Kind: harness.KindThinking, Text: ev.Text})
				if wantStream {
					writeChunk(openAIDeltaChunk(map[string]any{"reasoning_content": ev.Text}, nil))
				}
			}
		case llm.SETextDelta:
			textBuf.WriteString(ev.Text)
			if ev.Text != "" {
				b.emit(harness.Event{Kind: harness.KindText, Text: ev.Text})
				if wantStream {
					writeChunk(openAIDeltaChunk(map[string]any{"content": ev.Text}, nil))
				}
			}
		case llm.SEToolUseStart:
			idx := len(toolOrder)
			ta := &toolAccum{streamIndex: idx, id: ev.ToolID, name: ev.ToolName}
			toolOrder = append(toolOrder, ta)
			toolByIdx[ev.ToolIndex] = ta
			activeTool = ta
			if wantStream {
				writeChunk(openAIDeltaChunk(map[string]any{
					"tool_calls": []map[string]any{{
						"index": idx,
						"id":    ta.id,
						"type":  "function",
						"function": map[string]any{
							"name":      ta.name,
							"arguments": "",
						},
					}},
				}, nil))
			}
		case llm.SEToolInputJSON:
			ta := activeTool
			if byIdx, ok := toolByIdx[ev.ToolIndex]; ok && ev.ToolIndex != 0 {
				ta = byIdx
			}
			if ta != nil {
				ta.args.WriteString(ev.Text)
				if wantStream && ev.Text != "" {
					writeChunk(openAIDeltaChunk(map[string]any{
						"tool_calls": []map[string]any{{
							"index": ta.streamIndex,
							"function": map[string]any{
								"arguments": ev.Text,
							},
						}},
					}, nil))
				}
			}
		case llm.SEToolUseSignature:
			ta := activeTool
			if byIdx, ok := toolByIdx[ev.ToolIndex]; ok {
				ta = byIdx
			}
			if ta != nil {
				ta.sig = ev.Text
			}
		}
	}

	var blocks []llm.ContentBlock
	if thinkingBuf.Len() > 0 {
		blocks = append(blocks, llm.ContentBlock{Type: llm.BlockThinking, Thinking: thinkingBuf.String()})
	}
	if textBuf.Len() > 0 {
		blocks = append(blocks, llm.TextBlock(textBuf.String()))
	}
	for _, ta := range toolOrder {
		rawArgs := strings.TrimSpace(ta.args.String())
		if rawArgs == "" {
			rawArgs = "{}"
		}
		blocks = append(blocks, llm.ContentBlock{
			Type:             llm.BlockToolUse,
			ID:               ta.id,
			Name:             ta.name,
			Input:            json.RawMessage(rawArgs),
			ThoughtSignature: ta.sig,
		})
	}
	asst := llm.Message{Role: llm.RoleAssistant, Content: blocks}
	fr := openAIFinishReason(stopReason, len(toolOrder) > 0)
	if wantStream {
		writeChunk(openAIFinalChunk(fr, roundUsage))
		_, _ = fmt.Fprint(w, "data: [DONE]\n\n")
		if fl != nil {
			fl.Flush()
		}
	} else {
		writeOpenAIJSONCompletion(w, asst, stopReason, roundUsage)
	}
	return asst, stopReason, roundUsage, nil
}

type toolAccum struct {
	streamIndex int
	id          string
	name        string
	sig         string
	args        strings.Builder
}

func (b *piLoopBridge) handleTool(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ToolCallID string          `json:"tool_call_id"`
		Name       string          `json:"name"`
		Input      json.RawMessage `json:"input"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4*1024*1024)).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if len(req.Input) == 0 || string(req.Input) == "null" {
		req.Input = json.RawMessage(`{}`)
	}
	use := llm.ContentBlock{
		Type:  llm.BlockToolUse,
		ID:    req.ToolCallID,
		Name:  req.Name,
		Input: req.Input,
	}
	b.emit(harness.Event{Kind: harness.KindToolUse, ToolUse: &use})

	toolCtx := b.ctx
	if toolCtx == nil {
		toolCtx = r.Context()
	}
	resBlock, extraMsgs := harness.ExecTool(toolCtx, b.in, use, func(pi tool.ProgressInfo) {
		if strings.TrimSpace(pi.Message) != "" {
			b.emit(harness.Event{Kind: harness.KindProgress, Text: pi.Message})
		}
	})
	b.emit(harness.Event{Kind: harness.KindToolResult, ToolResult: &resBlock})

	resultMsg := llm.Message{Role: llm.RoleUser, Content: []llm.ContentBlock{resBlock}}
	b.mu.Lock()
	b.history = append(b.history, resultMsg)
	b.history = append(b.history, extraMsgs...)
	b.mu.Unlock()

	if b.in.Recorder != nil {
		b.in.Recorder.RecordMessage(resultMsg, llm.Usage{})
		for _, em := range extraMsgs {
			b.in.Recorder.RecordMessage(em, llm.Usage{})
		}
	}

	var flat strings.Builder
	for _, blk := range resBlock.Content {
		if blk.Type == llm.BlockText && blk.Text != "" {
			if flat.Len() > 0 {
				flat.WriteByte('\n')
			}
			flat.WriteString(blk.Text)
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"text":    flat.String(),
		"isError": resBlock.IsError,
	})
}

func (b *piLoopBridge) buildTerminal(runCtx, parentCtx context.Context, hitWall bool, rpcErr, waitErr error, stderr string) *harness.Terminal {
	b.mu.Lock()
	defer b.mu.Unlock()

	term := &harness.Terminal{
		Usage:    b.usage,
		Turns:    b.turns,
		Text:     b.lastText,
		Messages: b.history,
	}
	switch {
	case b.hitMaxTurns:
		term.Reason = harness.ReasonMaxTurns
		term.Err = errors.New("pi harness hit MaxTurns")
	case b.lastModelErr != nil:
		term.Reason = harness.ReasonModelError
		term.Err = b.lastModelErr
	case hitWall || errors.Is(runCtx.Err(), context.DeadlineExceeded):
		term.Reason = harness.ReasonTimeout
		term.Err = context.DeadlineExceeded
	case parentCtx.Err() != nil:
		term.Reason = harness.ReasonAbortedStreaming
		term.Err = parentCtx.Err()
	case rpcErr != nil:
		term.Reason = harness.ReasonModelError
		term.Err = rpcErr
	case waitErr != nil:
		term.Reason = harness.ReasonModelError
		msg := strings.TrimSpace(stderr)
		if msg != "" {
			term.Err = fmt.Errorf("pi exited (%w): %s", waitErr, msg)
		} else {
			term.Err = fmt.Errorf("pi exited: %w", waitErr)
		}
	default:
		term.Reason = harness.ReasonCompleted
	}
	return term
}

func convertOpenAIMessages(in []openAIIncomingMsg, sigs map[string]string) []llm.Message {
	out := make([]llm.Message, 0, len(in))
	var pendingResults []llm.ContentBlock
	flushResults := func() {
		if len(pendingResults) > 0 {
			out = append(out, llm.Message{Role: llm.RoleUser, Content: pendingResults})
			pendingResults = nil
		}
	}
	for _, m := range in {
		switch m.Role {
		case "system", "developer":
			continue
		case "tool":
			pendingResults = append(pendingResults, llm.ToolResultText(m.ToolCallID, extractOpenAIText(m.Content), false))
		case "user":
			flushResults()
			txt := extractOpenAIText(m.Content)
			if txt != "" {
				out = append(out, llm.UserText(txt))
			}
		case "assistant":
			flushResults()
			var blocks []llm.ContentBlock
			if txt := extractOpenAIText(m.Content); txt != "" {
				blocks = append(blocks, llm.TextBlock(txt))
			}
			for _, tc := range m.ToolCalls {
				raw := strings.TrimSpace(tc.Function.Arguments)
				if raw == "" {
					raw = "{}"
				}
				blocks = append(blocks, llm.ContentBlock{
					Type:             llm.BlockToolUse,
					ID:               tc.ID,
					Name:             tc.Function.Name,
					Input:            json.RawMessage(raw),
					ThoughtSignature: sigs[tc.ID],
				})
			}
			if len(blocks) > 0 {
				out = append(out, llm.Message{Role: llm.RoleAssistant, Content: blocks})
			}
		}
	}
	flushResults()
	return out
}

func extractOpenAIText(raw json.RawMessage) string {
	if len(raw) == 0 || string(raw) == "null" {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var parts []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	}
	if json.Unmarshal(raw, &parts) == nil {
		var b strings.Builder
		for _, p := range parts {
			if p.Text != "" {
				b.WriteString(p.Text)
			}
		}
		return b.String()
	}
	return string(raw)
}

func openAIFinishReason(stopReason string, hasTools bool) string {
	if hasTools {
		return "tool_calls"
	}
	if stopReason == "max_tokens" || stopReason == "length" {
		return "length"
	}
	return "stop"
}

func openAIDeltaChunk(delta map[string]any, finishReason any) map[string]any {
	return map[string]any{
		"id":      "artex-pi-1",
		"object":  "chat.completion.chunk",
		"created": time.Now().Unix(),
		"model":   "artex-model",
		"choices": []map[string]any{{
			"index":         0,
			"delta":         delta,
			"finish_reason": finishReason,
		}},
	}
}

func openAIFinalChunk(finishReason string, u llm.Usage) map[string]any {
	return map[string]any{
		"id":      "artex-pi-1",
		"object":  "chat.completion.chunk",
		"created": time.Now().Unix(),
		"model":   "artex-model",
		"choices": []map[string]any{{
			"index":         0,
			"delta":         map[string]any{},
			"finish_reason": finishReason,
		}},
		"usage": map[string]any{
			"prompt_tokens":     u.InputTokens,
			"completion_tokens": u.OutputTokens,
			"total_tokens":      u.InputTokens + u.OutputTokens,
		},
	}
}

func writeSingleAssistantAsSSE(w http.ResponseWriter, asst llm.Message, stopReason string, u llm.Usage) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	fl, _ := w.(http.Flusher)

	if txt := asst.Text(); txt != "" {
		raw, _ := json.Marshal(openAIDeltaChunk(map[string]any{"content": txt}, nil))
		_, _ = fmt.Fprintf(w, "data: %s\n\n", raw)
	}
	tuses := asst.ToolUses()
	for idx, tu := range tuses {
		raw, _ := json.Marshal(openAIDeltaChunk(map[string]any{
			"tool_calls": []map[string]any{{
				"index": idx,
				"id":    tu.ID,
				"type":  "function",
				"function": map[string]any{
					"name":      tu.Name,
					"arguments": string(tu.Input),
				},
			}},
		}, nil))
		_, _ = fmt.Fprintf(w, "data: %s\n\n", raw)
	}
	fr := openAIFinishReason(stopReason, len(tuses) > 0)
	fin, _ := json.Marshal(openAIFinalChunk(fr, u))
	_, _ = fmt.Fprintf(w, "data: %s\n\ndata: [DONE]\n\n", fin)
	if fl != nil {
		fl.Flush()
	}
}

func writeOpenAIJSONCompletion(w http.ResponseWriter, asst llm.Message, stopReason string, u llm.Usage) {
	tuses := asst.ToolUses()
	msg := map[string]any{
		"role":    "assistant",
		"content": asst.Text(),
	}
	if len(tuses) > 0 {
		calls := make([]map[string]any, 0, len(tuses))
		for _, tu := range tuses {
			calls = append(calls, map[string]any{
				"id":   tu.ID,
				"type": "function",
				"function": map[string]any{
					"name":      tu.Name,
					"arguments": string(tu.Input),
				},
			})
		}
		msg["tool_calls"] = calls
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"id":      "artex-pi-1",
		"object":  "chat.completion",
		"created": time.Now().Unix(),
		"model":   "artex-model",
		"choices": []map[string]any{{
			"index":         0,
			"message":       msg,
			"finish_reason": openAIFinishReason(stopReason, len(tuses) > 0),
		}},
		"usage": map[string]any{
			"prompt_tokens":     u.InputTokens,
			"completion_tokens": u.OutputTokens,
			"total_tokens":      u.InputTokens + u.OutputTokens,
		},
	})
}

func writeOpenAIError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error": map[string]any{"message": msg, "type": "server_error"},
	})
}

type limitedWriter struct {
	w   io.Writer
	max int
	n   int
}

func (l *limitedWriter) Write(p []byte) (int, error) {
	if l.n < l.max {
		take := len(p)
		if take > l.max-l.n {
			take = l.max - l.n
		}
		_, _ = l.w.Write(p[:take])
		l.n += take
	}
	return len(p), nil
}
