package tool

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestShellToolsJSONSessionID drives the tools via their JSON input (snake_case
// session_id) to guard against missing json tags — without tags session_id never
// binds and every read/send/close reports "session not found".
func TestShellToolsJSONSessionID(t *testing.T) {
	if !ptySupported() {
		t.Skip("no PTY on this platform")
	}
	m, err := NewManager("test-tools")
	if err != nil {
		t.Fatal(err)
	}
	defer m.Cleanup()
	s, err := m.openSession("cat", "", nil, 24, 80, "hands-free", nil)
	if err != nil {
		t.Fatal(err)
	}
	tc := &ToolContext{Tasks: m}
	ctx := context.Background()
	res, _ := NewShellRead().Call(ctx, []byte(`{"session_id":"`+s.id+`","view":"stream"}`), tc)
	if res.IsError {
		t.Fatalf("shell_read by session_id failed: %s", res.Flatten())
	}
	res, _ = NewShellClose().Call(ctx, []byte(`{"session_id":"`+s.id+`"}`), tc)
	if res.IsError {
		t.Fatalf("shell_close by session_id failed: %s", res.Flatten())
	}
}

// TestShellMonitor: a session in monitor mode fires a notification when a watched
// pattern shows up in the output — without ending the session.
func TestShellMonitor(t *testing.T) {
	if !ptySupported() {
		t.Skip("no PTY on this platform")
	}
	m, err := NewManager("test-mon")
	if err != nil {
		t.Fatal(err)
	}
	defer m.Cleanup()
	s, err := m.openSession("printf 'START\\n'; sleep 0.3; printf 'TRIGGERWORD\\n'; sleep 5", "", nil, 24, 80, "monitor", nil)
	if err != nil {
		t.Fatal(err)
	}
	go m.monitorWaiter(s, []*regexp.Regexp{regexp.MustCompile("TRIGGERWORD")})
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		for _, n := range m.DrainNotifications() {
			if strings.Contains(n.Summary, "TRIGGERWORD") {
				return // success
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("expected monitor notification for TRIGGERWORD")
}

// TestShellSessionEcho drives a real PTY: `cat` echoes stdin, so sending a line
// should show up in the incremental read — exercising open/send/read end to end.
func TestShellSessionEcho(t *testing.T) {
	if !ptySupported() {
		t.Skip("no PTY on this platform")
	}
	m, err := NewManager("test-shell")
	if err != nil {
		t.Fatal(err)
	}
	defer m.Cleanup()

	s, err := m.openSession("cat", "", nil, 24, 80, "hands-free", nil)
	if err != nil {
		t.Fatalf("openSession: %v", err)
	}
	if _, err := s.ptmx.Write([]byte("hello-pty\r")); err != nil {
		t.Fatalf("write: %v", err)
	}
	deadline := time.Now().Add(3 * time.Second)
	var out string
	for time.Now().Before(deadline) {
		out, _, _ = s.readSince(0, 0, 8192, true)
		if strings.Contains(out, "hello-pty") {
			return // success
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("expected echoed input in output, got %q", out)
}

func TestKeyToBytes(t *testing.T) {
	cases := map[string]string{
		"ctrl+c": "\x03", "ctrl+d": "\x04", "enter": "\r", "tab": "\t",
		"esc": "\x1b", "up": "\x1b[A", "backspace": "\x7f",
	}
	for k, want := range cases {
		got, ok := keyToBytes(k)
		if !ok || got != want {
			t.Errorf("keyToBytes(%q)=%q,%v want %q", k, got, ok, want)
		}
	}
	if _, ok := keyToBytes("bogus"); ok {
		t.Errorf("expected bogus key to be rejected")
	}
}

func TestHexToBytes(t *testing.T) {
	got := hexToBytes([]string{"0x1b", "5b", "0x41"})
	if string(got) != "\x1b[A" {
		t.Errorf("hexToBytes=%q want ESC[A", got)
	}
}

func TestReadSinceIncremental(t *testing.T) {
	s := &ptySession{notifyCh: make(chan struct{}, 1)}
	s.append([]byte("line1\nline2\n"))
	out, cur, _ := s.readSince(0, 0, 8192, false)
	if out != "line1\nline2\n" {
		t.Fatalf("got %q", out)
	}
	s.append([]byte("line3\n"))
	out2, _, _ := s.readSince(cur, 0, 8192, false)
	if out2 != "line3\n" {
		t.Fatalf("incremental got %q", out2)
	}
}

func TestShellSendAndOpenAdvanceReadCursor(t *testing.T) {
	if !ptySupported() {
		t.Skip("no PTY on this platform")
	}
	m, err := NewManager("test-cursor")
	if err != nil {
		t.Fatal(err)
	}
	defer m.Cleanup()
	tc := &ToolContext{Tasks: m}
	ctx := context.Background()

	// Interactive shell_open prints startup banner and advances cursor past it.
	openArgs, _ := json.Marshal(map[string]any{
		"command":          `printf 'BOOT_BANNER\n'; exec cat`,
		"mode":             "interactive",
		"quiet_ms":         150,
		"startup_grace_ms": 150,
	})
	openRes, err := NewShellOpen().Call(ctx, openArgs, tc)
	if err != nil || openRes.IsError {
		t.Fatalf("shell_open failed: err=%v res=%s", err, openRes.Flatten())
	}
	var opened struct {
		SessionID string `json:"session_id"`
		Output    string `json:"output"`
		Cursor    int64  `json:"cursor"`
	}
	if err := json.Unmarshal([]byte(openRes.Flatten()), &opened); err != nil {
		t.Fatalf("unmarshal open: %v (%s)", err, openRes.Flatten())
	}
	if !strings.Contains(opened.Output, "BOOT_BANNER") {
		t.Fatalf("expected BOOT_BANNER in open output, got %q", opened.Output)
	}

	// Subsequent shell_read must not replay BOOT_BANNER.
	readRes, _ := NewShellRead().Call(ctx, []byte(fmt.Sprintf(`{"session_id":%q}`, opened.SessionID)), tc)
	if readRes.IsError {
		t.Fatalf("shell_read after open failed: %s", readRes.Flatten())
	}
	var readAfterOpen struct {
		Output string `json:"output"`
		Cursor int64  `json:"cursor"`
	}
	_ = json.Unmarshal([]byte(readRes.Flatten()), &readAfterOpen)
	if strings.Contains(readAfterOpen.Output, "BOOT_BANNER") {
		t.Fatalf("shell_read replayed startup output: %q", readAfterOpen.Output)
	}

	// shell_send with wait=true returns incremental output and advances read cursor.
	sendArgs, _ := json.Marshal(map[string]any{
		"session_id": opened.SessionID,
		"text":       "PING_ONCE",
		"submit":     true,
		"wait":       true,
		"quiet_ms":   150,
		"timeout_ms": 3000,
	})
	sendRes, err := NewShellSend().Call(ctx, sendArgs, tc)
	if err != nil || sendRes.IsError {
		t.Fatalf("shell_send failed: err=%v res=%s", err, sendRes.Flatten())
	}
	var sent struct {
		Output string `json:"output"`
		Cursor int64  `json:"cursor"`
	}
	_ = json.Unmarshal([]byte(sendRes.Flatten()), &sent)
	if !strings.Contains(sent.Output, "PING_ONCE") {
		t.Fatalf("expected PING_ONCE in shell_send output, got %q", sent.Output)
	}

	// Subsequent shell_read must not replay PING_ONCE.
	readRes2, _ := NewShellRead().Call(ctx, []byte(fmt.Sprintf(`{"session_id":%q}`, opened.SessionID)), tc)
	if readRes2.IsError {
		t.Fatalf("shell_read after send failed: %s", readRes2.Flatten())
	}
	var readAfterSend struct {
		Output string `json:"output"`
		Cursor int64  `json:"cursor"`
	}
	_ = json.Unmarshal([]byte(readRes2.Flatten()), &readAfterSend)
	if strings.Contains(readAfterSend.Output, "PING_ONCE") {
		t.Fatalf("shell_read replayed duplicate scrollback after shell_send: %q", readAfterSend.Output)
	}
}

func TestPtySessionTotalBytesRaceStress(t *testing.T) {
	if !ptySupported() {
		t.Skip("no PTY on this platform")
	}
	m, err := NewManager("test-race-stress")
	if err != nil {
		t.Fatal(err)
	}
	defer m.Cleanup()
	s, err := m.openSession("cat", "", nil, 24, 80, "hands-free", nil)
	if err != nil {
		t.Fatal(err)
	}
	tc := &ToolContext{Tasks: m}
	ctx := context.Background()

	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		for i := range 20 {
			sendArgs, _ := json.Marshal(map[string]any{
				"session_id": s.id,
				"text":       fmt.Sprintf("msg-%d", i),
				"submit":     true,
				"wait":       false,
			})
			_, _ = NewShellSend().Call(ctx, sendArgs, tc)
			time.Sleep(5 * time.Millisecond)
		}
	}()
	go func() {
		defer wg.Done()
		for range 50 {
			_ = s.totalBytes()
			_, cur, _ := s.readSince(s.readCursor(), 50, 4096, false)
			s.setReadCursor(cur)
			time.Sleep(2 * time.Millisecond)
		}
	}()
	go func() {
		defer wg.Done()
		for range 30 {
			_, _ = NewShellRead().Call(ctx, []byte(fmt.Sprintf(`{"session_id":%q}`, s.id)), tc)
			time.Sleep(3 * time.Millisecond)
		}
	}()
	wg.Wait()
}
