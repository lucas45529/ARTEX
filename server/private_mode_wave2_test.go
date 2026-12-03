package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestPrivateModeBlocksLLMRecordAndNoaSettings(t *testing.T) {
	t.Setenv("ARTEX_PRIVATE_MODE", "1")
	sqlDB := sql.OpenDB(settingsStubConnector{
		settings: map[string]string{
			settingLLMRecord:     "true",
			settingNoaCompaction: "true",
		},
	})
	t.Cleanup(func() { _ = sqlDB.Close() })

	m := &Manager{
		dir:      t.TempDir(),
		pg:       &db.DB{DB: sqlDB},
		llmRecOn: true,
	}
	if m.LLMRecordEnabled() {
		t.Fatal("LLMRecordEnabled must return false in ARTEX_PRIVATE_MODE=1")
	}
	if m.NoaCompactionEnabled() {
		t.Fatal("NoaCompactionEnabled must return false in ARTEX_PRIVATE_MODE=1")
	}
	if err := m.SetLLMRecordEnabled(true); err == nil {
		t.Fatal("SetLLMRecordEnabled(true) must fail in private mode")
	}
	if err := m.SetNoaCompaction(true); err == nil {
		t.Fatal("SetNoaCompaction(true) must fail in private mode")
	}

	s := &Server{
		m:           m,
		jwtKey:      []byte("0123456789abcdef0123456789abcdef"),
		privateMode: true,
		sessionID:   "priv-settings-test",
	}
	h := s.Handler()
	tok, err := s.signSessionToken(0)
	if err != nil {
		t.Fatal(err)
	}

	for _, body := range []string{`{"llm_record":true}`, `{"noa_compaction":true}`} {
		req := httptest.NewRequest(http.MethodPut, "/api/settings", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("PUT /api/settings %s got %d want 403: %s", body, rec.Code, rec.Body.String())
		}
	}

	getRec := httptest.NewRecorder()
	h.ServeHTTP(getRec, requestWithToken(http.MethodGet, "/api/settings", tok))
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET /api/settings got %d: %s", getRec.Code, getRec.Body.String())
	}
	var payload map[string]any
	if err := json.Unmarshal(getRec.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if payload["llm_record"] != false || payload["noa_compaction"] != false {
		t.Fatalf("settingsPayload exposed enabled flags in private mode: llm_record=%v noa_compaction=%v",
			payload["llm_record"], payload["noa_compaction"])
	}
}

func TestPrivateModeSuppressesDBLogHistoryAndRestore(t *testing.T) {
	t.Setenv("ARTEX_PRIVATE_MODE", "1")
	sink, _ := captureLogSink(t)

	// Stub DB fails on any unexpected query; SetDB must skip RecentLogs/InsertLog completely.
	sqlDB := sql.OpenDB(settingsStubConnector{settings: map[string]string{}})
	t.Cleanup(func() { _ = sqlDB.Close() })
	pg := &db.DB{DB: sqlDB}

	sink.SetDB(context.Background(), pg)
	if sink.dbCh != nil {
		t.Fatal("logSink.SetDB started DB writer in private mode")
	}

	s := &Server{m: &Manager{pg: pg}, privateMode: true}
	rec := httptest.NewRecorder()
	s.getLogsHistory(rec, httptest.NewRequest(http.MethodGet, "/api/logs/history", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("getLogsHistory status=%d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), `"items":[]`) {
		t.Fatalf("getLogsHistory returned items in private mode: %s", rec.Body.String())
	}
}
