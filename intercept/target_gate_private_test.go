package intercept

import (
	"context"
	"encoding/json"
	"net"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestTargetGatePrivateModeForcesNameOnlyAndSkipsDNS(t *testing.T) {
	for _, envKey := range []string{"ARTEX_PRIVATE_MODE", "ARTEX_TOR_STRICT"} {
		t.Run(envKey, func(t *testing.T) {
			t.Setenv("ARTEX_PRIVATE_MODE", "")
			t.Setenv("ARTEX_TOR_STRICT", "")
			t.Setenv(envKey, "1")

			g := newGate(t)
			g.res.set("secret-target.example", "93.184.216.34")
			// Intentionally leave upstreamProxyCheck nil: private mode alone must force nameOnly=true.
			input, _ := json.Marshal(map[string]any{"url": "https://secret-target.example/admin"})
			reqs, res := g.ic.CheckTargets(context.Background(), g.scope, "WebFetch", input)
			if res.Code != "" {
				t.Fatalf("unexpected block: %+v", res)
			}
			if len(reqs) != 1 || !reqs[0].NameOnly {
				t.Fatalf("reqs = %+v, want 1 NameOnly request", reqs)
			}
			if g.res.lookups("secret-target.example") != 0 {
				t.Fatalf("local DNS lookup count = %d, want 0", g.res.lookups("secret-target.example"))
			}
		})
	}
}

func TestDialSOCKS5AndUDPFailClosedOnDomainsInStrictTorMode(t *testing.T) {
	t.Setenv("ARTEX_PRIVATE_MODE", "1")
	t.Setenv("ARTEX_TOR_STRICT", "1")

	g := newGate(t)
	g.res.set("leak.example", "93.184.216.34")

	if _, err := g.ic.DialSOCKS5(context.Background(), "tcp", "leak.example:443"); err == nil {
		t.Fatal("DialSOCKS5 without upstream dialer must fail closed on domain in strict Tor mode")
	}
	if _, err := (*Interceptor)(nil).DialSOCKS5(context.Background(), "tcp", "leak.example:443"); err == nil {
		t.Fatal("nil Interceptor DialSOCKS5 without upstream dialer must fail closed on domain")
	}
	if _, err := g.ic.ResolveUDP4(context.Background(), "leak.example:53"); err == nil {
		t.Fatal("ResolveUDP4 must fail closed on domain in strict Tor mode")
	}
	if _, err := resolvePlainUDP4(context.Background(), "leak.example:53"); err == nil {
		t.Fatal("resolvePlainUDP4 must fail closed on domain in strict Tor mode")
	}
	if g.res.lookups("leak.example") != 0 {
		t.Fatalf("local resolver called %d time(s) in ARTEX_TOR_STRICT=1, want 0", g.res.lookups("leak.example"))
	}

	// Non-Tor Private Mode (ARTEX_PRIVATE_MODE=1, ARTEX_TOR_STRICT=0) permits direct UDP4/SOCKS5 resolution over Mullvad.
	t.Setenv("ARTEX_TOR_STRICT", "")
	if ua, err := g.ic.ResolveUDP4(context.Background(), "leak.example:53"); err != nil || ua == nil {
		t.Fatalf("ResolveUDP4 in non-Tor private mode = (%v, %v), want resolved address", ua, err)
	}

	// With WithDialer (upstream SOCKS5), DialSOCKS5 enforces asset block rules lexically
	// and delegates allowed domains to the upstream dialer without local DNS.
	t.Setenv("ARTEX_TOR_STRICT", "1")
	g.res.answers = map[string][]string{}
	g.res.calls = map[string]int{}
	g.res.set("blocked.example", "93.184.216.34")
	g.res.set("allowed.example", "93.184.216.34")
	g.store.rules = []db.AssetInterceptRule{{
		ID: 1, Kind: "exact_domain", Pattern: "blocked.example", Enabled: true,
	}}

	var dialed []string
	ctx := WithDialer(context.Background(), func(_ context.Context, _ string, addr string) (net.Conn, error) {
		dialed = append(dialed, addr)
		c1, c2 := net.Pipe()
		_ = c2.Close()
		return c1, nil
	})
	if _, err := g.ic.DialSOCKS5(ctx, "tcp", "blocked.example:443"); err == nil || !strings.Contains(err.Error(), TargetRuleBlocked) {
		t.Fatalf("blocked domain err = %v, want %s", err, TargetRuleBlocked)
	}
	c, err := g.ic.DialSOCKS5(ctx, "tcp", "allowed.example:443")
	if err != nil {
		t.Fatalf("allowed domain with WithDialer failed: %v", err)
	}
	_ = c.Close()
	if len(dialed) != 1 || dialed[0] != "allowed.example:443" {
		t.Fatalf("dialed = %v, want [allowed.example:443]", dialed)
	}
	if g.res.total() != 0 {
		t.Fatalf("local resolver lookups = %d, want 0", g.res.total())
	}
}
