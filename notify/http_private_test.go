package notify

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestPrivateModeRefusesOutboundWebhooksFailClosed(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"errcode":0,"errmsg":"ok"}`))
	}))
	defer srv.Close()

	msg := Message{
		Items: []Item{{FindingID: 1, Name: "SQLi", Severity: "high"}},
	}

	for _, allowVal := range []string{"", "0", "false"} {
		t.Run("allow="+allowVal, func(t *testing.T) {
			t.Setenv("ARTEX_PRIVATE_MODE", "1")
			t.Setenv("ARTEX_PRIVATE_ALLOW_NOTIFY", allowVal)
			t.Setenv(AllowLocalTargetsEnv, "1")
			hits.Store(0)

			if _, err := doJSON(context.Background(), http.MethodPost, srv.URL+"/hook", nil, map[string]string{"k": "v"}); err == nil {
				t.Fatal("doJSON must fail closed in private mode")
			} else if !IsPermanent(err) {
				t.Errorf("doJSON private-mode refusal should be permanent, got %v", err)
			} else if !strings.Contains(strings.ToLower(err.Error()), "private mode") {
				t.Errorf("expected private mode error message, got %v", err)
			}

			if _, err := (webhookChannel{}).Send(context.Background(), map[string]any{"url": srv.URL + "/webhook"}, msg); err == nil {
				t.Fatal("webhookChannel.Send must fail closed in private mode")
			}
			if _, err := (dingTalkChannel{}).Send(context.Background(), map[string]any{"webhook": srv.URL + "/robot/send"}, msg); err == nil {
				t.Fatal("dingTalkChannel.Send must fail closed in private mode")
			}
			if resp, err := NewGuardedClient(5 * time.Second).Get(srv.URL + "/poll"); err == nil {
				_ = resp.Body.Close()
				t.Fatal("NewGuardedClient must fail closed in private mode")
			}

			if got := hits.Load(); got != 0 {
				t.Fatalf("outbound webhook receiver hit %d time(s) in private mode, want 0", got)
			}
		})
	}
}

func TestPrivateModeAllowsNotifyWhenExplicitlyOptedIn(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	t.Setenv("ARTEX_PRIVATE_MODE", "1")
	t.Setenv("ARTEX_PRIVATE_ALLOW_NOTIFY", "1")
	t.Setenv(AllowLocalTargetsEnv, "1")

	if _, err := doJSON(context.Background(), http.MethodPost, srv.URL+"/hook", nil, map[string]string{"k": "v"}); err != nil {
		t.Fatalf("doJSON with ARTEX_PRIVATE_ALLOW_NOTIFY=1 failed: %v", err)
	}
	msg := Message{
		Items: []Item{{FindingID: 1, Name: "XSS", Severity: "medium"}},
	}
	if _, err := (webhookChannel{}).Send(context.Background(), map[string]any{"url": srv.URL + "/webhook"}, msg); err != nil {
		t.Fatalf("webhookChannel.Send with ARTEX_PRIVATE_ALLOW_NOTIFY=1 failed: %v", err)
	}
	if got := hits.Load(); got != 2 {
		t.Fatalf("hits = %d, want 2", got)
	}
}
