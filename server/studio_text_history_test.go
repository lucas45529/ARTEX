package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/google/uuid"
)

// Use a dedicated scratch database because Open initializes the application's schema.
func TestStudioTextHistoryHTTP(t *testing.T) {
	dsn := os.Getenv("ARTEX_STUDIO_HISTORY_TEST_DSN")
	if dsn == "" {
		t.Skip("set ARTEX_STUDIO_HISTORY_TEST_DSN to a scratch PostgreSQL database")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pg.Close() })
	c, err := pg.CreateConversation("mainagent", "Studio HTTP fixture", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteConversation(c.ID) })
	if _, err := pg.Exec(`INSERT INTO conversation_activities(conversation_id, kind, detail) VALUES($1, 'user', 'ordinary activity fixture')`, c.ID); err != nil {
		t.Fatal(err)
	}
	s := &Server{m: &Manager{pg: pg}, jwtKey: []byte("disposable Studio history fixture key")}
	h := s.Handler()
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	path := fmt.Sprintf("/api/conversations/%d/studio-history", c.ID)
	call := func(ctx context.Context, handler http.Handler, method, path, auth string, raw []byte) *httptest.ResponseRecorder {
		req := httptest.NewRequestWithContext(ctx, method, path, bytes.NewReader(raw))
		if auth != "" {
			req.Header.Set("Authorization", "Bearer "+auth)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	mustStatus := func(rec *httptest.ResponseRecorder, code int) {
		t.Helper()
		if rec.Code != code {
			t.Fatalf("status %d, want %d: %s", rec.Code, code, rec.Body.String())
		}
	}
	type turn struct {
		ID    int    `json:"id"`
		Role  string `json:"role"`
		Text  string `json:"text"`
		Model string `json:"model,omitempty"`
	}
	read := func(rec *httptest.ResponseRecorder) []turn {
		t.Helper()
		mustStatus(rec, 200)
		var out struct {
			Turns []turn `json:"turns"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || out.Turns == nil || rec.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("invalid history response: %s", rec.Body.String())
		}
		return out.Turns
	}
	exchange := func(id string, after int, user, answer, model string) []byte {
		raw, _ := json.Marshal(map[string]any{"request_id": id, "after": after, "user_text": user, "assistant_text": answer, "model": model})
		return raw
	}
	get := func() []turn { return read(call(t.Context(), h, "GET", path, token, nil)) }
	post := func(raw []byte) *httptest.ResponseRecorder { return call(t.Context(), h, "POST", path, token, raw) }
	t.Run("first saved text names the shell and preserves a manual title", func(t *testing.T) {
		var profileID int64
		err := pg.QueryRow(`INSERT INTO llm_profiles(name,format,model,api_key) VALUES($1,'openai','deepseek-studio','fixture') RETURNING id`,
			"Studio title fixture "+uuid.NewString()).Scan(&profileID)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = pg.DeleteProfile(profileID) })
		body, _ := json.Marshal(map[string]any{"agent_key": "mainagent", "llm_profile_id": profileID})
		firstLine := strings.Repeat("🪴", 41)
		for _, title := range []string{"", "My edited title", "New conversation"} {
			rec := call(t.Context(), h, "POST", "/api/conversations", token, body)
			mustStatus(rec, 200)
			var shell db.Conversation
			if err := json.Unmarshal(rec.Body.Bytes(), &shell); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = pg.DeleteConversation(shell.ID) })
			shellPath := fmt.Sprintf("/api/conversations/%d", shell.ID)
			want := strings.Repeat("🪴", 40) + "…"
			if title != "" {
				rename, _ := json.Marshal(map[string]string{"title": title})
				mustStatus(call(t.Context(), h, "PATCH", shellPath, token, rename), 200)
				want = title
			}
			first := exchange(uuid.NewString(), 0, firstLine+"\nsecond line", "answer", "deepseek-studio")
			mustStatus(call(t.Context(), h, "POST", shellPath+"/studio-history", token, first), 200)
			mustStatus(call(t.Context(), h, "POST", shellPath+"/studio-history", token, first), 200)
			got, err := pg.GetConversation(shell.ID)
			if err != nil || got == nil || got.Title != want {
				t.Fatalf("first committed exchange/title retry: got %+v (%v), want title %q", got, err, want)
			}
		}
	})
	t.Run("MiMo Auto shells defer titles without changing other roles", func(t *testing.T) {
		for _, model := range []string{"mimo-studio", "mimo-studio-1m"} {
			var profileID int64
			err := pg.QueryRow(`INSERT INTO llm_profiles(name,format,model,api_key) VALUES($1,'openai',$2,'fixture') RETURNING id`, "MiMo title fixture "+uuid.NewString(), model).Scan(&profileID)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = pg.DeleteProfile(profileID) })
			for _, key := range []string{"auto", "mainagent"} {
				body, _ := json.Marshal(map[string]any{"agent_key": key, "llm_profile_id": profileID})
				rec := call(t.Context(), h, "POST", "/api/conversations", token, body)
				mustStatus(rec, 200)
				var shell db.Conversation
				if err := json.Unmarshal(rec.Body.Bytes(), &shell); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = pg.DeleteConversation(shell.ID) })
				want := "New conversation"
				if key == "auto" {
					want = ""
				}
				if shell.Title != want {
					t.Fatalf("%s/%s title=%q want=%q", key, model, shell.Title, want)
				}
				first := exchange(uuid.NewString(), 0, "test", "answer", model)
				path := fmt.Sprintf("/api/conversations/%d/studio-history", shell.ID)
				mustStatus(call(t.Context(), h, "POST", path, token, first), 200)
				got, err := pg.GetConversation(shell.ID)
				if key == "auto" {
					want = "test"
				}
				if err != nil || got.Title != want || got.LLMProfileID == nil || *got.LLMProfileID != profileID {
					t.Fatalf("%s/%s saved title/profile changed: %+v err=%v", key, model, got, err)
				}
			}
		}
	})
	t.Run("MiMo preserves the exact archived model and existing DeepSeek turns", func(t *testing.T) {
		thread, err := pg.CreateConversation("auto", "mixed Studio models", nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = pg.DeleteConversation(thread.ID) })
		path := fmt.Sprintf("/api/conversations/%d/studio-history", thread.ID)
		var want []turn
		for i, model := range []string{"deepseek-studio", "mimo-studio", "mimo-studio-1m"} {
			user, answer := fmt.Sprintf("Notes %d", i), fmt.Sprintf("Draft %d", i)
			input := exchange(uuid.NewString(), 2*i, user, answer, model)
			if rec := call(t.Context(), h, "POST", path, token, input); rec.Code != 200 {
				t.Fatalf("archive %s: status=%d %s", model, rec.Code, rec.Body.String())
			}
			want = append(want, turn{2*i + 1, "user", user, ""}, turn{2*i + 2, "assistant", answer, model})
		}
		if got := read(call(t.Context(), h, "GET", path, token, nil)); !reflect.DeepEqual(got, want) {
			t.Fatalf("stored turns = %#v, want %#v", got, want)
		}
		// The database still enforces the exact allowlist independently of HTTP.
		_, err = pg.Exec(`INSERT INTO conversation_studio_text_exchanges
			(conversation_id, after_turn, request_id, user_text, assistant_text, model)
			VALUES($1,6,gen_random_uuid(),'notes','draft','mimo-studio-experimental')`, thread.ID)
		if err == nil {
			t.Fatal("unknown model archived by the database")
		}
	})
	firstID := uuid.NewString()
	first := exchange(firstID, 0, "Frage\n", " Antwort ", "deepseek-studio")
	for _, method := range []string{"GET", "POST"} {
		mustStatus(call(t.Context(), h, method, path, "", first), 401)
	}
	if got := get(); len(got) != 0 {
		t.Fatalf("existing agent activity leaked: %+v", got)
	}
	for _, input := range [][]byte{
		exchange(firstID, 0, "u", "a", "unlisted"), exchange("bad", 0, "u", "a", "deepseek-studio"),
		exchange(firstID, 1, "u", "a", "deepseek-studio"), exchange(firstID, 0, "u", " ", "deepseek-studio"),
		exchange(firstID, 0, "u", "a\x00", "deepseek-studio"),
		bytes.Replace(first, []byte(`"after":0,`), nil, 1),
		append(append([]byte{}, first...), []byte(" {}")...),
		append(append([]byte{}, first[:len(first)-1]...), []byte(`,"tools":[]}`)...),
	} {
		mustStatus(post(input), 400)
	}
	t.Run("store completed escaped request and response", func(t *testing.T) {
		long, err := pg.CreateConversation("mainagent", "Studio escaped exchange fixture", nil)
		if err != nil {
			t.Fatal(err)
		}
		defer pg.DeleteConversation(long.ID)
		longPath := fmt.Sprintf("/api/conversations/%d/studio-history", long.ID)
		// Each control character uses six bytes in JSON and one byte as text.
		user := strings.Repeat("\x01", (studioTextBodyLimit-512)/6)
		reply := strings.Repeat("a", studioTextResponseLimit-256)
		input, err := json.Marshal(map[string]any{
			"profile_id": 1, "expected_model": "deepseek-studio",
			"messages": []map[string]string{{"role": "user", "text": user}},
		})
		if err != nil || len(input) > studioTextBodyLimit || len(user) > studioTextMessageLimit {
			t.Fatal("fixture exceeds the Studio request limits")
		}
		archive := exchange(uuid.NewString(), 0, user, reply, "deepseek-studio")
		if len(archive) <= studioTextBodyLimit {
			t.Fatal("fixture fails to exercise a combined request and response")
		}
		result := call(t.Context(), h, "POST", longPath, token, archive)
		if result.Code != 200 {
			t.Fatalf("completed exchange returned HTTP %d", result.Code)
		}
		persisted := call(t.Context(), h, "GET", longPath, token, nil)
		var out struct {
			Turns []turn `json:"turns"`
		}
		if persisted.Code != 200 || json.Unmarshal(persisted.Body.Bytes(), &out) != nil || len(out.Turns) != 2 ||
			out.Turns[0].Text != user || out.Turns[1].Text != reply {
			t.Fatal("completed exchange was not preserved in full")
		}
	})
	// The archive cap includes 4 KiB for the JSON envelope.
	mustStatus(post(bytes.Repeat([]byte(" "), studioTextBodyLimit+studioTextResponseLimit+(4<<10)+1)), 413)
	mustStatus(call(t.Context(), h, "POST", "/api/conversations/9000000000000000000/studio-history", token, first), 404)
	req := httptest.NewRequest("POST", path, bytes.NewReader(first))
	req.AddCookie(&http.Cookie{Name: "artex_token", Value: token})
	req.Header.Set("Origin", "https://foreign.invalid")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	mustStatus(rec, 403)
	want := []turn{{1, "user", "Frage\n", ""}, {2, "assistant", " Antwort ", "deepseek-studio"}}
	if got := read(post(first)); !reflect.DeepEqual(got, want) {
		t.Fatalf("first save: %+v", got)
	}
	if got := read(post(first)); !reflect.DeepEqual(got, want) {
		t.Fatalf("retry: %+v", got)
	}
	mustStatus(post(exchange(firstID, 0, "new", "answer", "deepseek-studio")), 409)
	mustStatus(post(exchange(uuid.NewString(), 0, "stale", "tab", "deepseek-studio")), 409)
	mustStatus(post(exchange(firstID, 2, "Frage\n", " Antwort ", "deepseek-studio")), 409)

	start := make(chan struct{})
	status := make(chan int, 2)
	for _, m := range []string{"deepseek-studio-1m", "deepseek-studio-turbo"} {
		b := exchange(uuid.NewString(), 2, m, "won", m)
		go func() { <-start; status <- post(b).Code }()
	}
	close(start)
	codes := []int{<-status, <-status}
	sort.Ints(codes)
	if !reflect.DeepEqual(codes, []int{200, 409}) {
		t.Fatalf("racing tabs: %v", codes)
	}
	before := get()
	if len(before) != 4 || before[2].ID != 3 || before[3].ID != 4 || before[2].Text != before[3].Model {
		t.Fatalf("racing history: %+v", before)
	}
	if got := read(post(first)); !reflect.DeepEqual(got, before) {
		t.Fatalf("retry after later append: %+v", got)
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	mustStatus(call(ctx, h, "POST", path, token, exchange(uuid.NewString(), 4, "canceled", "answer", "deepseek-studio")), 503)
	if got := get(); !reflect.DeepEqual(got, before) {
		t.Fatalf("canceled write changed history: %+v", got)
	}

	// A new pool, fresh application schema initialization and fresh handler must
	// be able to read the same rows without replaying agent activities.
	pg2, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pg2.Close()
	s2 := &Server{m: &Manager{pg: pg2}, jwtKey: s.jwtKey}
	if got := read(call(t.Context(), s2.Handler(), "GET", path, token, nil)); !reflect.DeepEqual(got, before) {
		t.Fatalf("reopen lost history: %+v", got)
	}
	var count int
	if err := pg.QueryRow(`SELECT count(*) FROM conversation_activities WHERE conversation_id=$1 AND detail='ordinary activity fixture'`, c.ID).Scan(&count); err != nil || count != 1 {
		t.Fatalf("ordinary fixture %d, err=%v", count, err)
	}
	if err := pg.QueryRow(`SELECT count(*) FROM conversation_activities WHERE conversation_id=$1`, c.ID).Scan(&count); err != nil || count != 1 {
		t.Fatalf("manual history leaked to activities: %d, err=%v", count, err)
	}
	if _, err := pg.Exec(`INSERT INTO conversation_studio_text_exchanges (conversation_id,after_turn,request_id,user_text,assistant_text,model)
		SELECT $1,i*2,gen_random_uuid(),'u','a','deepseek-studio' FROM generate_series(2,129) i`, c.ID); err != nil {
		t.Fatal(err)
	}
	if got := get(); len(got) != 260 || got[259].ID != 260 {
		t.Fatalf("history truncated to %d turns", len(got))
	}
	if err := pg.DeleteConversation(c.ID); err != nil {
		t.Fatal(err)
	}
	last := call(t.Context(), h, "GET", path, token, nil)
	mustStatus(last, 404)
	if strings.Contains(last.Body.String(), "ordinary activity") {
		t.Fatal("leaked deleted content")
	}
	if err := pg.QueryRow(`SELECT count(*) FROM conversation_studio_text_exchanges WHERE conversation_id=$1`, c.ID).Scan(&count); err != nil || count != 0 {
		t.Fatalf("cascade: %d, err=%v", count, err)
	}
}
