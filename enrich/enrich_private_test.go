package enrich

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/intercept"
	"github.com/miekg/dns"
	"github.com/projectdiscovery/dnsx/libs/dnsx"
)

func TestProbeSiteFailsClosedInPrivateMode(t *testing.T) {
	// Target listener: must never receive a direct connection when private/strict mode is on
	// and the proxy is absent or broken.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	var targetHits atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			targetHits.Add(1)
			_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 22\r\n\r\n<title>Direct</title>"))
			_ = c.Close()
		}
	}()
	targetURL := "http://" + ln.Addr().String() + "/"

	// Closed port representing a failing/unavailable proxy.
	deadLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadProxyAddr := deadLn.Addr().String()
	_ = deadLn.Close()

	// Scoped context (gate off) so PinnedDialer would permit dialing directly in normal mode.
	scopedCtx := intercept.WithTargetScope(context.Background(), intercept.TargetScope{TaskID: "priv-test"})
	gatedCtx := intercept.WithTargetScope(context.Background(), intercept.TargetScope{
		TaskID:  "priv-test-gated",
		Enabled: func() bool { return true },
	})

	for _, tc := range []struct {
		name  string
		priv  string
		tor   string
		proxy func() string
		ctx   context.Context
	}{
		{"tor strict nil proxy", "1", "1", nil, scopedCtx},
		{"tor strict empty proxy", "1", "1", func() string { return "" }, scopedCtx},
		{"tor strict gated scope nil proxy", "1", "1", nil, gatedCtx},
		{"private mode dead proxy", "1", "", func() string { return "http://" + deadProxyAddr }, scopedCtx},
		{"private mode invalid proxy", "1", "", func() string { return "ftp://" + deadProxyAddr }, scopedCtx},
		{"tor strict dead proxy", "", "1", func() string { return "http://" + deadProxyAddr }, scopedCtx},
		{"tor strict gated scope dead proxy", "", "1", func() string { return "http://" + deadProxyAddr }, gatedCtx},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("ARTEX_PRIVATE_MODE", tc.priv)
			t.Setenv("ARTEX_TOR_STRICT", tc.tor)
			targetHits.Store(0)

			e := New(deadAssetStore(t), tc.proxy, 1)
			t.Cleanup(e.Close)

			e.doHTTP(tc.ctx, 1, targetURL)
			e.ProbeSite(tc.ctx, 2, targetURL)
			time.Sleep(150 * time.Millisecond)

			if got := targetHits.Load(); got != 0 {
				t.Fatalf("%s: target received %d direct connection(s), want 0", tc.name, got)
			}
		})
	}

	// Non-Tor Private Mode (ARTEX_PRIVATE_MODE=1, ARTEX_TOR_STRICT=0) permits direct Mullvad egress when no proxy is configured.
	t.Run("non-tor private mode empty proxy allows direct", func(t *testing.T) {
		t.Setenv("ARTEX_PRIVATE_MODE", "1")
		t.Setenv("ARTEX_TOR_STRICT", "")
		targetHits.Store(0)
		e := New(deadAssetStore(t), nil, 1)
		t.Cleanup(e.Close)
		e.doHTTP(scopedCtx, 4, targetURL)
		if got := targetHits.Load(); got != 1 {
			t.Fatalf("non-Tor private mode empty proxy hits = %d, want 1", got)
		}
	})

	// Positive control: with an active proxy in private mode, requests go through the proxy.
	t.Run("active proxy works in private mode", func(t *testing.T) {
		t.Setenv("ARTEX_PRIVATE_MODE", "1")
		targetHits.Store(0)

		var proxyHits atomic.Int32
		proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			proxyHits.Add(1)
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte("<title>Proxied</title>"))
		}))
		t.Cleanup(proxySrv.Close)

		e := New(deadAssetStore(t), func() string { return proxySrv.URL }, 1)
		t.Cleanup(e.Close)

		e.doHTTP(scopedCtx, 3, targetURL)
		if got := proxyHits.Load(); got != 1 {
			t.Fatalf("proxy hits = %d, want 1", got)
		}
		if got := targetHits.Load(); got != 0 {
			t.Fatalf("target hits = %d, want 0 (must go via proxy)", got)
		}
	})
}

func TestDoDNSSkipsDirectExternalQueriesInPrivateOrTorStrictMode(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })

	var udpQueries atomic.Int32
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			udpQueries.Add(1)
			var req dns.Msg
			if err := req.Unpack(buf[:n]); err == nil {
				resp := new(dns.Msg)
				resp.SetReply(&req)
				resp.Rcode = dns.RcodeNameError
				if raw, err := resp.Pack(); err == nil {
					_, _ = pc.WriteTo(raw, addr)
				}
			}
		}
	}()

	resolv, err := dnsx.New(dnsx.Options{
		BaseResolvers: []string{pc.LocalAddr().String()},
		MaxRetries:    1,
		QuestionTypes: []uint16{dns.TypeA},
		Timeout:       300 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, env := range []string{"ARTEX_PRIVATE_MODE", "ARTEX_TOR_STRICT"} {
		t.Run(env, func(t *testing.T) {
			t.Setenv(env, "1")
			udpQueries.Store(0)

			e := &Engine{
				as:     deadAssetStore(t),
				resolv: resolv,
				jobs:   make(chan job, 4),
				closed: make(chan struct{}),
			}
			e.doDNS(1, "example.com")

			if got := udpQueries.Load(); got != 0 {
				t.Fatalf("%s=1: doDNS sent %d direct UDP/53 queries, want 0", env, got)
			}
		})
	}

	// Normal mode control: verifies the stub resolver actually receives queries when neither env is set.
	t.Run("normal mode queries resolver", func(t *testing.T) {
		t.Setenv("ARTEX_PRIVATE_MODE", "")
		t.Setenv("ARTEX_TOR_STRICT", "")
		udpQueries.Store(0)

		e := &Engine{
			as:     deadAssetStore(t),
			resolv: resolv,
			jobs:   make(chan job, 4),
			closed: make(chan struct{}),
		}
		e.doDNS(1, "example.com")

		if got := udpQueries.Load(); got == 0 {
			t.Fatal("normal mode: expected doDNS to send UDP DNS query to configured resolver")
		}
	})
}

func TestNewSkipsDNSXInStrictPrivateEgress(t *testing.T) {
	for _, envKey := range []string{"ARTEX_PRIVATE_MODE", "ARTEX_TOR_STRICT"} {
		t.Run(envKey, func(t *testing.T) {
			t.Setenv("ARTEX_PRIVATE_MODE", "")
			t.Setenv("ARTEX_TOR_STRICT", "")
			t.Setenv(envKey, "1")

			e := New(deadAssetStore(t), nil, 1)
			t.Cleanup(e.Close)
			if e.resolv != nil {
				t.Fatalf("%s=1: New initialized dnsx resolver, want nil", envKey)
			}
		})
	}
}
