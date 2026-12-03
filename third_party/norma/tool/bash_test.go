package tool

import (
	"strings"
	"testing"
	"time"
)

func TestBashTimeoutDefaultAndMax(t *testing.T) {
	for _, tc := range []struct {
		timeoutMS int
		want      time.Duration
	}{
		{0, 60 * time.Second},
		{-1, 60 * time.Second},
		{5000, 5 * time.Second},
		{60000, 60 * time.Second},
		{600000, 600 * time.Second},
		{900000, 600 * time.Second},
	} {
		if got := resolveBashTimeout(tc.timeoutMS); got != tc.want {
			t.Errorf("resolveBashTimeout(%d) = %v, want %v", tc.timeoutMS, got, tc.want)
		}
	}

	b := NewBash()
	if !strings.Contains(b.Prompt(), "default 60s, max 600s") {
		t.Fatalf("Bash prompt should state default 60s, max 600s: %q", b.Prompt())
	}
	props, _ := b.InputSchema()["properties"].(map[string]any)
	timeoutProp, _ := props["timeout_ms"].(map[string]any)
	desc, _ := timeoutProp["description"].(string)
	if !strings.Contains(desc, "default 60000, max 600000") {
		t.Fatalf("Bash timeout_ms description should state default 60000, max 600000: %q", desc)
	}
}
