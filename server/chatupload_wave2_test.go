package server

import (
	"bytes"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestChatUploadTaskActiveAliasUsesResolvedIDForDeleteBarrier(t *testing.T) {
	dataDir := t.TempDir()
	m := &Manager{
		dir:    dataDir,
		active: "5",
		tasks:  map[string]*Task{"5": {ID: "5"}},
	}
	s := &Server{m: m, engine: NewEngine(m)}
	if !s.engine.BeginDelete("5") {
		t.Fatal("delete barrier on task 5 should install")
	}

	body, ct := makeUploadMultipart(t, "poc.txt", "data")
	req := httptest.NewRequest(http.MethodPost, "/api/chat/upload?scope=task&id=active", body)
	req.Header.Set("Content-Type", ct)
	rec := httptest.NewRecorder()
	s.chatUpload(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("scope=task&id=active while task 5 deleting got %d want 409: %s", rec.Code, rec.Body.String())
	}
	assertPathMissing(t, filepath.Join(dataDir, "tasks", "5"))
}

func TestChatUploadSessionBlockedWhileConversationDeleting(t *testing.T) {
	s, _, _ := newCleanupTestServer(t, 42)
	if !s.beginConversationDelete(42) {
		t.Fatal("delete barrier on conv 42 should install")
	}
	defer s.endConversationDelete(42)

	body, ct := makeUploadMultipart(t, "secret.txt", "hi")
	req := httptest.NewRequest(http.MethodPost, "/api/chat/upload?scope=session&id=conv-42", body)
	req.Header.Set("Content-Type", ct)
	rec := httptest.NewRecorder()
	s.chatUpload(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("upload while conv deleting got %d want 409: %s", rec.Code, rec.Body.String())
	}
	assertPathMissing(t, filepath.Join(s.m.dir, "sessions", "conv-42"))

	delReq := httptest.NewRequest(http.MethodDelete, "/api/chat/upload?scope=session&id=conv-42&name=secret.txt", nil)
	delRec := httptest.NewRecorder()
	s.chatUploadDelete(delRec, delReq)
	if delRec.Code != http.StatusConflict {
		t.Fatalf("delete upload while conv deleting got %d want 409: %s", delRec.Code, delRec.Body.String())
	}
}

func TestChatUploadRejectsSymlinkUploadsDir(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks require privileges on Windows")
	}
	s, _, _ := newCleanupTestServer(t, 42)
	outside := t.TempDir()
	sessDir := filepath.Join(s.m.dir, "sessions", "conv-42")
	if err := os.MkdirAll(sessDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(sessDir, "uploads")); err != nil {
		t.Skipf("symlink: %v", err)
	}

	body, ct := makeUploadMultipart(t, "escape.txt", "pwned")
	req := httptest.NewRequest(http.MethodPost, "/api/chat/upload?scope=session&id=conv-42", body)
	req.Header.Set("Content-Type", ct)
	rec := httptest.NewRecorder()
	s.chatUpload(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("symlink uploads dir got %d want 400: %s", rec.Code, rec.Body.String())
	}
	assertPathMissing(t, filepath.Join(outside, "escape.txt"))
}

func TestChatUploadDeleteRemovesEmptyStagingDirs(t *testing.T) {
	s, _, _ := newCleanupTestServer(t)

	body, ct := makeUploadMultipart(t, "draft.txt", "abc")
	upReq := httptest.NewRequest(http.MethodPost, "/api/chat/upload?scope=staging&id=draft-empty-check", body)
	upReq.Header.Set("Content-Type", ct)
	upRec := httptest.NewRecorder()
	s.chatUpload(upRec, upReq)
	if upRec.Code != http.StatusOK {
		t.Fatalf("upload status=%d body=%s", upRec.Code, upRec.Body.String())
	}

	delReq := httptest.NewRequest(http.MethodDelete, "/api/chat/upload?scope=staging&id=draft-empty-check&name=draft.txt", nil)
	delRec := httptest.NewRecorder()
	s.chatUploadDelete(delRec, delReq)
	if delRec.Code != http.StatusOK {
		t.Fatalf("delete status=%d body=%s", delRec.Code, delRec.Body.String())
	}

	assertPathMissing(t, filepath.Join(s.m.dir, "drafts", "draft-empty-check", "uploads"))
	assertPathMissing(t, filepath.Join(s.m.dir, "drafts", "draft-empty-check"))
}

func TestChatUploadRollbackOnMidBatchFailure(t *testing.T) {
	s, _, _ := newCleanupTestServer(t)
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	p1, err := form.CreateFormFile("file", "first.txt")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = p1.Write([]byte("ok"))
	// Overlong filename causes uniqueUploadPath to fail on the second file.
	p2, err := form.CreateFormFile("file", string(bytes.Repeat([]byte("a"), 300))+".txt")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = p2.Write([]byte("boom"))
	_ = form.Close()

	req := httptest.NewRequest(http.MethodPost, "/api/chat/upload?scope=staging&id=rollback-test", &body)
	req.Header.Set("Content-Type", form.FormDataContentType())
	rec := httptest.NewRecorder()
	s.chatUpload(rec, req)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("mid-batch failure status=%d want 500: %s", rec.Code, rec.Body.String())
	}
	assertPathMissing(t, filepath.Join(s.m.dir, "drafts", "rollback-test", "uploads", "first.txt"))
}

func TestGCAndStageTaskFilesCleanDraftsAndOrphans(t *testing.T) {
	s, _, _ := newCleanupTestServer(t, 10)
	dataDir := s.m.dir

	keptDraftFile := filepath.Join(dataDir, "drafts", "kept-draft", "uploads", "keep.txt")
	staleDraftFile := filepath.Join(dataDir, "drafts", "stale-draft", "uploads", "old.txt")
	createDeleteFixture(t, dataDir, filepath.Join("drafts", "kept-draft", "uploads", "keep.txt"), false)
	createDeleteFixture(t, dataDir, filepath.Join("drafts", "stale-draft", "uploads", "old.txt"), false)
	if err := os.MkdirAll(filepath.Join(dataDir, "drafts", "empty-draft", "uploads"), 0o755); err != nil {
		t.Fatal(err)
	}
	createDeleteFixture(t, dataDir, filepath.Join("sessions", "conv-999", "uploads", "orphan.txt"), false)
	createDeleteFixture(t, dataDir, filepath.Join("sessions", "conv-10", "uploads", "live.txt"), false)

	oldTime := time.Now().Add(-48 * time.Hour)
	if err := os.Chtimes(filepath.Join(dataDir, "drafts", "stale-draft"), oldTime, oldTime); err != nil {
		t.Fatal(err)
	}

	s.m.tasks["1"] = &Task{
		ID:          "1",
		Description: "Analyze " + keptDraftFile,
	}

	rec := httptest.NewRecorder()
	s.gc(rec, httptest.NewRequest(http.MethodPost, "/api/gc", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("gc status=%d body=%s", rec.Code, rec.Body.String())
	}
	var res struct {
		Removed int `json:"removed"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	if res.Removed < 3 {
		t.Fatalf("gc removed=%d want >= 3", res.Removed)
	}
	assertPathExists(t, keptDraftFile)
	assertPathExists(t, filepath.Join(dataDir, "sessions", "conv-10", "uploads", "live.txt"))
	assertPathMissing(t, staleDraftFile)
	assertPathMissing(t, filepath.Join(dataDir, "drafts", "empty-draft"))
	assertPathMissing(t, filepath.Join(dataDir, "sessions", "conv-999"))

	// Deleting task 1 with stageTaskFiles cleans up its referenced kept-draft too.
	stage, err := stageTaskFiles(dataDir, "1", 0, filepath.Join(dataDir, "drafts", "kept-draft"))
	if err != nil {
		t.Fatal(err)
	}
	if err := stage.commit(); err != nil {
		t.Fatal(err)
	}
	assertPathMissing(t, keptDraftFile)
}
