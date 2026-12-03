package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sidequestion"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/transcript"
)

func TestDeleteConversationWaitsForActiveTurnAndRemovesBrowserProfile(t *testing.T) {
	s, _, _ := newCleanupTestServer(t, 17)
	dataDir := s.m.dir

	started := make(chan struct{})
	release := make(chan struct{})
	turnDone := make(chan struct{})
	var closeOnce sync.Once
	t.Cleanup(func() { closeOnce.Do(func() { close(release) }) })

	prov := retestProvider{
		complete: func(ctx context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
			close(started)
			select {
			case <-ctx.Done():
			case <-release:
			}
			// Simulate teardown finishing slightly after cancel before returning.
			time.Sleep(30 * time.Millisecond)
			close(turnDone)
			return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("aborted")}}, "end_turn", llm.Usage{}, ctx.Err()
		},
	}
	setRetestProvider(s, prov)

	conv := &db.Conversation{ID: 17, AgentKey: "auto", Title: "delete barrier"}
	busyKey := s.convBusyKey(conv.ID)
	runCtx, cancel := s.conversationRunContext(conv.ID, busyKey)
	s.chatMu.Lock()
	s.chatBusy[busyKey] = true
	s.chatMu.Unlock()

	createDeleteFixture(t, dataDir, filepath.Join(sharedBrowserProfileDir, "session-conv-17", "Cookies"), false)
	createDeleteFixture(t, dataDir, filepath.Join("sessions", "conv-17", "uploads", "x.txt"), false)
	createDeleteFixture(t, dataDir, filepath.Join("spill", "sessions", "conv-17", "out.txt"), false)
	createDeleteFixture(t, dataDir, filepath.Join("transcripts", "conv-17.jsonl"), false)
	createDeleteFixture(t, dataDir, filepath.Join("noa", "chat-conv-17", "archive.json"), false)

	s.runConversationWithContext(runCtx, cancel, conv, "hello", busyKey, "hello")

	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("chat turn did not start")
	}

	delDone := make(chan int, 1)
	go func() {
		req := httptest.NewRequest(http.MethodDelete, "/api/conversations/17", nil)
		req.SetPathValue("id", "17")
		rec := httptest.NewRecorder()
		s.pgDeleteConversation(rec, req)
		delDone <- rec.Code
	}()

	select {
	case <-turnDone:
	case <-time.After(3 * time.Second):
		t.Fatal("delete did not cancel active turn")
	}

	select {
	case code := <-delDone:
		if code != http.StatusOK {
			t.Fatalf("delete status=%d want 200", code)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("delete did not finish after turn exited")
	}

	for _, rel := range []string{
		filepath.Join(sharedBrowserProfileDir, "session-conv-17"),
		filepath.Join("sessions", "conv-17"),
		filepath.Join("spill", "sessions", "conv-17"),
		filepath.Join("transcripts", "conv-17.jsonl"),
		filepath.Join("noa", "chat-conv-17"),
	} {
		assertPathMissing(t, filepath.Join(dataDir, rel))
	}
}

func TestSendConversationMessageRejectsWhileDeleting(t *testing.T) {
	s, _, _ := newCleanupTestServer(t, 23)
	setRetestProvider(s, retestProvider{})

	if !s.beginConversationDelete(23) {
		t.Fatal("expected delete barrier to install")
	}
	defer s.endConversationDelete(23)

	req := httptest.NewRequest(http.MethodPost, "/api/conversations/23/messages", strings.NewReader(`{"message":"hello"}`))
	req.SetPathValue("id", "23")
	rec := httptest.NewRecorder()
	s.pgSendConversationMessage(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("send while deleting got %d want 409: %s", rec.Code, rec.Body.String())
	}

	assertPathMissing(t, filepath.Join(s.m.dir, "sessions", "conv-23"))
}

func TestChatAgentChatSkipsDirsWhenContextCancelled(t *testing.T) {
	workDir := t.TempDir()
	tx := transcript.NewStore(filepath.Join(workDir, "transcripts"))
	ca := agent.NewChatAgent(nil, "test-model", workDir, tx, 0)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := ca.Chat(ctx, "auto", "conv-99", "hi", 1, 0, false, nil)
	if err == nil {
		t.Fatal("expected error for cancelled context")
	}
	assertPathMissing(t, filepath.Join(workDir, "sessions", "conv-99"))
	assertPathMissing(t, filepath.Join(workDir, "transcripts", "conv-99.jsonl"))
}

func TestSideQuestionRespectsDeleteBarrierAndDrainsLateRun(t *testing.T) {
	s, _, _ := newCleanupTestServer(t, 41)
	s.side = &sideQuestionState{runs: map[string]sideRun{}}
	setRetestProvider(s, retestProvider{})

	// 1. Delete barrier rejects conversation side-question POST/GET/DELETE with 409.
	if !s.beginConversationDelete(41) {
		t.Fatal("expected delete barrier to install")
	}
	parent := sidequestion.Parent{ConversationID: 41}
	req := httptest.NewRequest(http.MethodPost, "/api/conversations/41/side-questions", strings.NewReader(`{"question":"hi","client_request_id":"req-1"}`))
	rec := httptest.NewRecorder()
	if s.beginConversationOperation(parent.ConversationID) {
		t.Fatal("beginConversationOperation succeeded while deleting")
	}
	s.handleSideQuestions(rec, req, parent)
	if rec.Code != http.StatusConflict {
		t.Fatalf("handleSideQuestions while deleting got %d want 409: %s", rec.Code, rec.Body.String())
	}

	// 2. waitConversationQuiescent also drains late side runs launched before inflight hit zero.
	sideDone := make(chan struct{})
	sideCancelled := make(chan struct{})
	var cancelOnce sync.Once
	s.side.mu.Lock()
	s.side.runs["req-901"] = sideRun{
		key:    parent.Key(),
		parent: parent,
		cancel: func() { cancelOnce.Do(func() { close(sideCancelled) }) },
		done:   sideDone,
	}
	s.side.mu.Unlock()
	t.Cleanup(func() {
		s.side.mu.Lock()
		delete(s.side.runs, "req-901")
		s.side.mu.Unlock()
	})

	quiesced := make(chan error, 1)
	go func() {
		quiesced <- s.waitConversationQuiescent(context.Background(), 41, nil)
	}()

	select {
	case <-sideCancelled:
	case <-time.After(2 * time.Second):
		t.Fatal("waitConversationQuiescent did not cancel late side run")
	}
	select {
	case err := <-quiesced:
		t.Fatalf("waitConversationQuiescent returned early before sideDone closed: %v", err)
	case <-time.After(30 * time.Millisecond):
	}
	s.side.mu.Lock()
	delete(s.side.runs, "req-901")
	s.side.mu.Unlock()
	close(sideDone)
	select {
	case err := <-quiesced:
		if err != nil {
			t.Fatalf("waitConversationQuiescent error = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("waitConversationQuiescent did not finish after sideDone closed")
	}
	s.endConversationDelete(41)
}
