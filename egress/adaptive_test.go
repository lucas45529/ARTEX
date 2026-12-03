package egress

import (
	"context"
	"net/http"
	"sync"
	"testing"
	"time"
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

func TestObserveResponseAIMDAndBackoff(t *testing.T) {
	g := New(Profiles["adaptive"])
	host := "proxy-target.example"

	// Ramp up on 2xx.
	for range 4 {
		g.ObserveResponse(host, http.StatusOK, 0)
	}
	g.mu.Lock()
	afterRamp := g.hosts[host].rps
	g.mu.Unlock()
	if afterRamp != 7 {
		t.Fatalf("after 4x 200 OK rps = %v, want 7", afterRamp)
	}

	// 404/500 do not ramp up.
	g.ObserveResponse(host, http.StatusNotFound, 0)
	g.ObserveResponse(host, http.StatusInternalServerError, 0)
	g.mu.Lock()
	afterNon2xx := g.hosts[host].rps
	g.mu.Unlock()
	if afterNon2xx != afterRamp {
		t.Fatalf("non-2xx changed rps from %v to %v", afterRamp, afterNon2xx)
	}

	// 429 halves RPS and sets notBefore.
	g.ObserveResponse(host, http.StatusTooManyRequests, 2*time.Second)
	g.mu.Lock()
	after429 := g.hosts[host].rps
	nb := g.hosts[host].notBefore
	g.mu.Unlock()
	if after429 != 3.5 {
		t.Fatalf("after 429 rps = %v, want 3.5", after429)
	}
	if time.Until(nb) < time.Second {
		t.Fatalf("expected notBefore >= 1s from now, got %v", time.Until(nb))
	}

	// retryAfter > MaxDelay is capped at MaxDelay.
	g.ObserveResponse(host, http.StatusServiceUnavailable, 5*time.Minute)
	g.mu.Lock()
	nbCap := time.Until(g.hosts[host].notBefore)
	g.mu.Unlock()
	if nbCap > g.p.MaxDelay+time.Second {
		t.Fatalf("notBefore exceeded MaxDelay: %v > %v", nbCap, g.p.MaxDelay)
	}

	// Off governor ignores ObserveResponse.
	off := New(Profile{Name: "off"})
	off.ObserveResponse(host, http.StatusTooManyRequests, time.Second)
	if len(off.hosts) != 0 {
		t.Fatalf("off governor recorded host on ObserveResponse: %+v", off.hosts)
	}
}

func TestAdaptiveConcurrentAcquireRewardPunishCancelRace(t *testing.T) {
	p := Profiles["adaptive"]
	p.RPS = 50
	p.MinRPS = 5
	p.MaxRPS = 100
	p.Burst = 2
	p.MaxPerHost = 16
	p.MaxGlobal = 16
	p.BaseDelay = time.Millisecond
	p.MaxDelay = 5 * time.Millisecond
	g := New(p)

	const host = "race.example"
	var wg sync.WaitGroup
	for i := range 24 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := range 25 {
				switch (id + j) % 5 {
				case 0:
					ctx, cancel := context.WithTimeout(context.Background(), time.Millisecond)
					if rel, err := g.acquire(ctx, host); err == nil {
						rel()
					}
					cancel()
				case 1:
					ctx, cancel := context.WithTimeout(context.Background(), time.Millisecond)
					_ = g.Wait(ctx, host)
					cancel()
				case 2:
					g.reward(host)
				case 3:
					g.punish(host)
				case 4:
					if j%2 == 0 {
						g.ObserveResponse(host, http.StatusOK, 0)
					} else {
						g.ObserveResponse(host, http.StatusTooManyRequests, time.Millisecond)
					}
				}
			}
		}(i)
	}
	wg.Wait()

	g.mu.Lock()
	h := g.hosts[host]
	rps := h.rps
	tokens := h.tokens
	g.mu.Unlock()
	if rps < p.MinRPS || rps > p.MaxRPS {
		t.Fatalf("rps %v out of bounds [%v, %v]", rps, p.MinRPS, p.MaxRPS)
	}
	if tokens > float64(p.Burst) {
		t.Fatalf("tokens %v exceeded Burst %d", tokens, p.Burst)
	}
}
