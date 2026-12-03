package egress

import (
	"net/http"
	"testing"
)

func TestAdaptiveProfileRampsAndHalves(t *testing.T) {
	g := New(Profiles["adaptive"])
	s := newServer(t, 0, func(n int64, w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	for range 4 {
		if code, _ := do(t, g, task("t1"), "GET", s.URL+"/ok"); code != 200 {
			t.Fatalf("unexpected status %d", code)
		}
	}
	if got := g.hosts[s.Listener.Addr().String()].rps; got <= 5 {
		t.Fatalf("adaptive RPS did not increase: %v", got)
	}
	before := g.hosts[s.Listener.Addr().String()].rps
	do(t, g, task("t1"), "GET", s.URL+"/slow")
	if got := g.hosts[s.Listener.Addr().String()].rps; got >= before || got < 1 {
		t.Fatalf("adaptive RPS did not halve within bounds: before=%v after=%v", before, got)
	}
	for range 20 {
		do(t, g, task("t1"), "GET", s.URL+"/ok")
	}
	if got := g.hosts[s.Listener.Addr().String()].rps; got > 20 {
		t.Fatalf("adaptive RPS exceeded ceiling: %v", got)
	}
	for range 10 {
		do(t, g, task("t1"), "GET", s.URL+"/slow")
	}
	if got := g.hosts[s.Listener.Addr().String()].rps; got < 1 {
		t.Fatalf("adaptive RPS below floor: %v", got)
	}
}

func TestAdaptiveProfileDoesNotChangeOtherProfiles(t *testing.T) {
	g := New(Profiles["balanced"])
	g.reward("example.com")
	if got := g.host("example.com").rps; got != 5 {
		t.Fatalf("balanced profile changed unexpectedly: %v", got)
	}
}
