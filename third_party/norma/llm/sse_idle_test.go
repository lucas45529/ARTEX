package llm

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestOpenAIStreamIdleTimeoutTriggersUnexpectedEOF(t *testing.T) {
	prev := streamIdleTimeout
	streamIdleTimeout = 100 * time.Millisecond
	t.Cleanup(func() { streamIdleTimeout = prev })

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		if fl, ok := w.(http.Flusher); ok {
			_, _ = fmt.Fprint(w, "data: {\"id\":\"1\",\"choices\":[{\"delta\":{\"reasoning_content\":\"think\"}}]}\n\n")
			fl.Flush()
		}
		// Stall silently longer than streamIdleTimeout until client closes.
		select {
		case <-r.Context().Done():
		case <-time.After(3 * time.Second):
		}
	}))
	defer srv.Close()

	p, err := NewProvider(Config{
		Format:       FormatOpenAI,
		BaseURL:      srv.URL,
		APIKey:       "test-key",
		Model:        "test-model",
		MaxRetries:   0,
		HTTPClient:   srv.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}

	var sawErr error
	for _, e := range p.Stream(context.Background(), CompletionRequest{
		Messages: []Message{UserText("hi")},
	}) {
		if e != nil {
			sawErr = e
			break
		}
	}
	if !errors.Is(sawErr, io.ErrUnexpectedEOF) {
		t.Fatalf("stream stall err = %v, want errors.Is(io.ErrUnexpectedEOF)", sawErr)
	}
}

func TestOpenAIStreamActiveChunksSucceedUnderIdleTimeout(t *testing.T) {
	prev := streamIdleTimeout
	streamIdleTimeout = 120 * time.Millisecond
	t.Cleanup(func() { streamIdleTimeout = prev })

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		fl, _ := w.(http.Flusher)
		for _, tok := range []string{"a", "b", "c", "d"} {
			select {
			case <-r.Context().Done():
				return
			case <-time.After(40 * time.Millisecond):
			}
			_, _ = fmt.Fprintf(w, "data: {\"id\":\"1\",\"choices\":[{\"delta\":{\"content\":%q}}]}\n\n", tok)
			if fl != nil {
				fl.Flush()
			}
		}
		_, _ = fmt.Fprint(w, "data: {\"id\":\"1\",\"choices\":[{\"delta\":{},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n")
		if fl != nil {
			fl.Flush()
		}
	}))
	defer srv.Close()

	p, err := NewProvider(Config{
		Format:     FormatOpenAI,
		BaseURL:    srv.URL,
		APIKey:     "test-key",
		Model:      "test-model",
		MaxRetries: 0,
		HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}

	got := collect(t, p, CompletionRequest{Messages: []Message{UserText("hi")}})
	if got.Text() != "abcd" {
		t.Fatalf("got text = %q, want abcd", got.Text())
	}
}
