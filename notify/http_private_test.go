package notify

import (
	"context"
	"net"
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

func TestPrivateModeRefusesOutboundEmailFailClosed(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	var conns atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			conns.Add(1)
			_ = c.Close()
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port := 0
	for _, ch := range portStr {
		port = port*10 + int(ch-'0')
	}
	cfg := map[string]any{
		"host": host,
		"port": port,
		"from": "artex@example.com",
		"to":   []string{"ops@example.com"},
		"tls":  false,
	}
	msg := Message{Items: []Item{{FindingID: 1, Name: "SQLi", Severity: "high"}}}

	for _, envKey := range []string{"ARTEX_PRIVATE_MODE", "ARTEX_TOR_STRICT"} {
		t.Run(envKey, func(t *testing.T) {
			t.Setenv("ARTEX_PRIVATE_MODE", "")
			t.Setenv("ARTEX_TOR_STRICT", "")
			t.Setenv("ARTEX_PRIVATE_ALLOW_NOTIFY", "")
			t.Setenv(AllowLocalTargetsEnv, "1")
			t.Setenv(envKey, "1")

			if _, err := (emailChannel{}).Send(context.Background(), cfg, msg); err == nil {
				t.Fatal("emailChannel.Send must fail closed in private mode")
			} else if !IsPermanent(err) {
				t.Errorf("emailChannel.Send refusal should be permanent, got %v", err)
			}
			if _, err := emailDial(context.Background(), ln.Addr().String(), host, false); err == nil {
				t.Fatal("emailDial must fail closed in private mode")
			}
			if got := conns.Load(); got != 0 {
				t.Fatalf("SMTP listener accepted %d connection(s) in %s=1, want 0", got, envKey)
			}
		})
	}
}

func TestTorStrictBlocksDirectClearnetEvenWithAllowNotify(t *testing.T) {
	t.Setenv("ARTEX_TOR_STRICT", "1")
	t.Setenv("ARTEX_PRIVATE_MODE", "1")
	t.Setenv("ARTEX_PRIVATE_ALLOW_NOTIFY", "1")
	t.Setenv(AllowLocalTargetsEnv, "1")

	msg := Message{Items: []Item{{FindingID: 1, Name: "RCE", Severity: "critical"}}}

	if _, err := doJSON(context.Background(), http.MethodPost, "https://hooks.slack.com/services/T/B/X", nil, map[string]string{"text": "hi"}); err == nil || !strings.Contains(err.Error(), "strict Tor") {
		t.Fatalf("doJSON with ARTEX_TOR_STRICT=1 + ARTEX_PRIVATE_ALLOW_NOTIFY=1 err = %v, want strict Tor refusal", err)
	}
	if _, err := (webhookChannel{}).Send(context.Background(), map[string]any{"url": "https://hooks.example.com/hook"}, msg); err == nil {
		t.Fatal("webhookChannel.Send bypassed ARTEX_TOR_STRICT=1 via ARTEX_PRIVATE_ALLOW_NOTIFY=1")
	}
	if resp, err := NewGuardedClient(2 * time.Second).Get("https://api.telegram.org/bot123/getMe"); err == nil {
		_ = resp.Body.Close()
		t.Fatal("NewGuardedClient bypassed ARTEX_TOR_STRICT=1 via ARTEX_PRIVATE_ALLOW_NOTIFY=1")
	}
	if _, err := emailDial(context.Background(), "smtp.example.com:587", "smtp.example.com", false); err == nil || !strings.Contains(err.Error(), "strict Tor") {
		t.Fatalf("emailDial with ARTEX_TOR_STRICT=1 + ARTEX_PRIVATE_ALLOW_NOTIFY=1 err = %v, want strict Tor refusal", err)
	}
}
