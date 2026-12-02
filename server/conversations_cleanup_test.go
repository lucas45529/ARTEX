package server

import (
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

type fakeConvDB struct {
	mu    sync.Mutex
	convs map[int64]db.Conversation
}

func newFakeConvDB(ids ...int64) *fakeConvDB {
	now := time.Now().UTC()
	m := make(map[int64]db.Conversation, len(ids))
	for _, id := range ids {
		m[id] = db.Conversation{
			ID:        id,
			AgentKey:  "auto",
			Title:     "conv " + strconv.FormatInt(id, 10),
			CreatedAt: now,
			UpdatedAt: now,
		}
	}
	return &fakeConvDB{convs: m}
}

func (f *fakeConvDB) open(t *testing.T) *db.DB {
	t.Helper()
	sqlDB := sql.OpenDB(fakeConvConnector{db: f})
	t.Cleanup(func() { _ = sqlDB.Close() })
	return &db.DB{DB: sqlDB}
}

type fakeConvConnector struct{ db *fakeConvDB }

func (c fakeConvConnector) Connect(context.Context) (driver.Conn, error) {
	return fakeConvConn{db: c.db}, nil
}

func (c fakeConvConnector) Driver() driver.Driver { return fakeConvDriver{} }

type fakeConvDriver struct{}

func (fakeConvDriver) Open(string) (driver.Conn, error) {
	return nil, errors.New("use connector")
}

type fakeConvConn struct{ db *fakeConvDB }

func (fakeConvConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("not supported") }
func (fakeConvConn) Close() error                        { return nil }
func (c fakeConvConn) Begin() (driver.Tx, error)         { return fakeConvTx{}, nil }
func (c fakeConvConn) BeginTx(context.Context, driver.TxOptions) (driver.Tx, error) {
	return fakeConvTx{}, nil
}
func (fakeConvConn) CheckNamedValue(nv *driver.NamedValue) error {
	// Allow []int64 parameters passed to ANY($1::bigint[]) without driver conversion failure.
	return nil
}

func (c fakeConvConn) ExecContext(_ context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	switch {
	case strings.Contains(query, "DELETE FROM conversations WHERE id=$1"):
		id := args[0].Value.(int64)
		c.db.mu.Lock()
		_, ok := c.db.convs[id]
		delete(c.db.convs, id)
		c.db.mu.Unlock()
		if ok {
			return driver.RowsAffected(1), nil
		}
		return driver.RowsAffected(0), nil
	default:
		return driver.RowsAffected(0), nil
	}
}

func (c fakeConvConn) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	switch {
	case strings.Contains(query, "FROM conversations WHERE id=$1"):
		id := args[0].Value.(int64)
		c.db.mu.Lock()
		conv, ok := c.db.convs[id]
		c.db.mu.Unlock()
		cols := []string{"id", "agent_key", "title", "llm_profile_id", "pinned_at", "created_at", "updated_at", "target_gate"}
		if !ok {
			return &fakeConvRows{cols: cols}, nil
		}
		return &fakeConvRows{
			cols: cols,
			rows: [][]driver.Value{{conv.ID, conv.AgentKey, conv.Title, nil, nil, conv.CreatedAt, conv.UpdatedAt, conv.TargetGate}},
		}, nil
	case strings.Contains(query, "DELETE FROM conversations WHERE id=ANY($1::bigint[]) RETURNING id"):
		ids := args[0].Value.([]int64)
		c.db.mu.Lock()
		var rows [][]driver.Value
		for _, id := range ids {
			if _, ok := c.db.convs[id]; ok {
				delete(c.db.convs, id)
				rows = append(rows, []driver.Value{id})
			}
		}
		c.db.mu.Unlock()
		return &fakeConvRows{cols: []string{"id"}, rows: rows}, nil
	default:
		return &fakeConvRows{cols: []string{"col"}}, nil
	}
}

type fakeConvTx struct{}

func (fakeConvTx) Commit() error   { return nil }
func (fakeConvTx) Rollback() error { return nil }

type fakeConvRows struct {
	cols []string
	rows [][]driver.Value
	idx  int
}

func (r *fakeConvRows) Columns() []string { return r.cols }
func (r *fakeConvRows) Close() error      { return nil }
func (r *fakeConvRows) Next(dest []driver.Value) error {
	if r.idx >= len(r.rows) {
		return io.EOF
	}
	copy(dest, r.rows[r.idx])
	r.idx++
	return nil
}

func newCleanupTestServer(t *testing.T, convIDs ...int64) (*Server, *fakeConvDB, context.CancelFunc) {
	t.Helper()
	f := newFakeConvDB(convIDs...)
	pg := f.open(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	s := &Server{
		ctx:        ctx,
		m:          &Manager{pg: pg, dir: t.TempDir(), tasks: map[string]*Task{}},
		jwtKey:     []byte("cleanup-test-signing-key-only"),
		chatBusy:   map[string]bool{},
		chatCancel: map[string]context.CancelCauseFunc{},
	}
	return s, f, cancel
}

func TestPgDeleteConversationRemovesAllSessionFiles(t *testing.T) {
	s, _, _ := newCleanupTestServer(t, 5, 11, 12, 50, 51)
	dataDir := s.m.dir

	seedSessionArtifacts := func(id int64) []string {
		key := s.convBusyKey(id)
		paths := []string{
			filepath.Join("spill", "sessions", key, "output-1-1.txt"),
			filepath.Join("sessions", key, "uploads", "report.txt"),
			filepath.Join("transcripts", key+".jsonl"),
			filepath.Join("noa", "chat-"+key, "archive.json"),
		}
		for _, p := range paths {
			createDeleteFixture(t, dataDir, p, false)
		}
		return paths
	}

	removedSingle := seedSessionArtifacts(5)
	removedBatch1 := seedSessionArtifacts(11)
	removedBatch2 := seedSessionArtifacts(12)
	kept := append(seedSessionArtifacts(50), seedSessionArtifacts(51)...)

	// Single delete: DELETE /api/conversations/5
	req := httptest.NewRequest(http.MethodDelete, "/api/conversations/5", nil)
	req.SetPathValue("id", "5")
	rec := httptest.NewRecorder()
	s.pgDeleteConversation(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("single delete status=%d body=%s", rec.Code, rec.Body.String())
	}
	if c, err := s.m.pg.GetConversation(5); err != nil || c != nil {
		t.Fatalf("conversation 5 still in db: conv=%v err=%v", c, err)
	}
	for _, rel := range removedSingle {
		assertPathMissing(t, filepath.Join(dataDir, rel))
	}
	assertPathMissing(t, filepath.Join(dataDir, "sessions", "conv-5"))
	assertPathMissing(t, filepath.Join(dataDir, "noa", "chat-conv-5"))

	// Batch delete: POST /api/conversations/delete/batch
	batchBody := strings.NewReader(`{"ids":[11,12,999]}`)
	batchReq := httptest.NewRequest(http.MethodPost, "/api/conversations/delete/batch", batchBody)
	batchRec := httptest.NewRecorder()
	s.pgDeleteConversationsBatch(batchRec, batchReq)
	if batchRec.Code != http.StatusOK {
		t.Fatalf("batch delete status=%d body=%s", batchRec.Code, batchRec.Body.String())
	}
	for _, rel := range append(removedBatch1, removedBatch2...) {
		assertPathMissing(t, filepath.Join(dataDir, rel))
	}
	assertPathMissing(t, filepath.Join(dataDir, "sessions", "conv-11"))
	assertPathMissing(t, filepath.Join(dataDir, "sessions", "conv-12"))
	assertPathMissing(t, filepath.Join(dataDir, "noa", "chat-conv-11"))
	assertPathMissing(t, filepath.Join(dataDir, "noa", "chat-conv-12"))

	// Unrelated conversations stay untouched.
	for _, rel := range kept {
		assertPathExists(t, filepath.Join(dataDir, rel))
	}
}

func makeUploadMultipart(t *testing.T, filename, content string) (*bytes.Buffer, string) {
	t.Helper()
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	part, err := form.CreateFormFile("file", filename)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := part.Write([]byte(content)); err != nil {
		t.Fatal(err)
	}
	if err := form.Close(); err != nil {
		t.Fatal(err)
	}
	return &body, form.FormDataContentType()
}

func TestChatUploadSessionRejectsMissingConversation(t *testing.T) {
	s, _, _ := newCleanupTestServer(t, 42)

	// Missing conversation 9999 must return 404 and create no session directory.
	body, ct := makeUploadMultipart(t, "secret.txt", "nope")
	req := httptest.NewRequest(http.MethodPost, "/api/chat/upload?scope=session&id=conv-9999", body)
	req.Header.Set("Content-Type", ct)
	rec := httptest.NewRecorder()
	s.chatUpload(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("missing session upload status=%d want=404 body=%s", rec.Code, rec.Body.String())
	}
	assertPathMissing(t, filepath.Join(s.m.dir, "sessions", "conv-9999"))

	// Existing conversation 42 succeeds.
	body2, ct2 := makeUploadMultipart(t, "notes.txt", "hello")
	req2 := httptest.NewRequest(http.MethodPost, "/api/chat/upload?scope=session&id=conv-42", body2)
	req2.Header.Set("Content-Type", ct2)
	rec2 := httptest.NewRecorder()
	s.chatUpload(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("existing session upload status=%d want=200 body=%s", rec2.Code, rec2.Body.String())
	}
	assertPathExists(t, filepath.Join(s.m.dir, "sessions", "conv-42", "uploads", "notes.txt"))
}

func TestChatUploadDelete(t *testing.T) {
	s, _, _ := newCleanupTestServer(t, 42)
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	h := s.Handler()

	doUpload := func(scope, id, name, content string) {
		t.Helper()
		body, ct := makeUploadMultipart(t, name, content)
		req := httptest.NewRequest(http.MethodPost, "/api/chat/upload?scope="+scope+"&id="+id, body)
		req.Header.Set("Content-Type", ct)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("upload %s/%s status=%d body=%s", scope, id, rec.Code, rec.Body.String())
		}
	}

	doDelete := func(scope, id, name string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodDelete, "/api/chat/upload?scope="+scope+"&id="+id+"&name="+name, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	doUpload("session", "conv-42", "sess.txt", "session-data")
	doUpload("staging", "draft-abc", "stage.txt", "staging-data")

	// Valid deletes for both session and staging scopes.
	if rec := doDelete("session", "conv-42", "sess.txt"); rec.Code != http.StatusOK {
		t.Fatalf("delete session file status=%d body=%s", rec.Code, rec.Body.String())
	}
	assertPathMissing(t, filepath.Join(s.m.dir, "sessions", "conv-42", "uploads", "sess.txt"))

	if rec := doDelete("staging", "draft-abc", "stage.txt"); rec.Code != http.StatusOK {
		t.Fatalf("delete staging file status=%d body=%s", rec.Code, rec.Body.String())
	}
	assertPathMissing(t, filepath.Join(s.m.dir, "drafts", "draft-abc", "uploads", "stage.txt"))

	// Missing file -> 404.
	if rec := doDelete("session", "conv-42", "sess.txt"); rec.Code != http.StatusNotFound {
		t.Fatalf("delete missing session file status=%d want=404 body=%s", rec.Code, rec.Body.String())
	}
	if rec := doDelete("staging", "draft-abc", "missing.txt"); rec.Code != http.StatusNotFound {
		t.Fatalf("delete missing staging file status=%d want=404 body=%s", rec.Code, rec.Body.String())
	}

	// Path traversal & empty/dot -> 400.
	for _, bad := range []string{"", "..", "../etc/passwd", "sub/file.txt", `sub\file.txt`, "%2e%2e%2fsecret.txt", "."} {
		if rec := doDelete("staging", "draft-abc", bad); rec.Code != http.StatusBadRequest {
			t.Fatalf("traversal name %q status=%d want=400 body=%s", bad, rec.Code, rec.Body.String())
		}
		if rec := doDelete("session", "conv-42", bad); rec.Code != http.StatusBadRequest {
			t.Fatalf("session traversal name %q status=%d want=400 body=%s", bad, rec.Code, rec.Body.String())
		}
	}
}

func TestConversationShutdownWaitsForActiveChat(t *testing.T) {
	s, _, _ := newCleanupTestServer(t, 7)

	started := make(chan struct{})
	release := make(chan struct{})
	var closeRelease sync.Once
	t.Cleanup(func() { closeRelease.Do(func() { close(release) }) })

	prov := retestProvider{
		complete: func(_ context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
			close(started)
			<-release
			return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("done")}}, "end_turn", llm.Usage{}, nil
		},
	}
	setRetestProvider(s, prov)

	conv := &db.Conversation{ID: 7, AgentKey: "auto", Title: "shutdown test"}
	busyKey := s.convBusyKey(conv.ID)
	s.chatMu.Lock()
	s.chatBusy[busyKey] = true
	s.chatMu.Unlock()

	s.runConversation(conv, "hello", busyKey, "hello")

	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("chat turn did not start")
	}

	// Bounded Wait must time out while chat turn is still active.
	shortCtx, shortCancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer shortCancel()
	if err := s.Wait(shortCtx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Wait while chat active = %v, want DeadlineExceeded", err)
	}

	// Now start Wait with a generous timeout, verify it blocks until release is closed.
	waitCtx, waitCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer waitCancel()
	waitErr := make(chan error, 1)
	go func() {
		waitErr <- s.Wait(waitCtx)
	}()

	select {
	case err := <-waitErr:
		t.Fatalf("Wait returned early (%v) while chat turn was still running", err)
	case <-time.After(40 * time.Millisecond):
	}

	closeRelease.Do(func() { close(release) })

	select {
	case err := <-waitErr:
		if err != nil {
			t.Fatalf("Wait after chat completion = %v, want nil", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Wait did not unblock after active chat completed")
	}

	// Sanity check: JSON error helper unused import guard.
	_ = json.Valid([]byte(`{}`))
}
