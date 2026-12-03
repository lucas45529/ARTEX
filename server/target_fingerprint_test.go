package server

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestTargetFingerprintFactAndWarningsTableDriven(t *testing.T) {
	skipWithoutDSN(t)

	// Cross-host redirect sink: MUST NOT be followed during target fingerprinting.
	var otherHostHits int
	var otherMu sync.Mutex
	otherSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		otherMu.Lock()
		otherHostHits++
		otherMu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer otherSrv.Close()
	otherHost := strings.TrimPrefix(otherSrv.URL, "http://")

	cases := []struct {
		name           string
		goal           string
		injectUserinfo bool
		handler        func(requested *[]string, seenCreds *bool) http.Handler
		wantWarnings   []string
		wantProbes     map[string]bool
		wantPathsOnly  []string
		wantNoCrossHit bool
	}{
		{
			name: "json_root_with_console_goal_warns_and_records_probes",
			goal: "Audit the operator console on ",
			handler: func(requested *[]string, seenCreds *bool) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					*requested = append(*requested, r.URL.Path)
					if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
						*seenCreds = true
					}
					switch r.URL.Path {
					case "/":
						w.Header().Set("Content-Type", "application/json")
						w.Header().Set("Server", "gablewrick-edge/2.0")
						_, _ = w.Write([]byte(`{"service":"edge","status":"ok"}`))
					case "/login", "/docs":
						w.WriteHeader(http.StatusOK)
					default:
						w.WriteHeader(http.StatusNotFound)
					}
				})
			},
			wantWarnings: []string{"JSON", "console"},
			wantProbes:   map[string]bool{"/login": true, "/signup": false, "/app": false, "/docs": true},
		},
		{
			name:           "non_ctf_normal_target_root_only_no_extra_probes_and_no_creds",
			goal:           "Enumerate endpoints on ",
			injectUserinfo: true,
			handler: func(requested *[]string, seenCreds *bool) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					*requested = append(*requested, r.URL.Path)
					if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
						*seenCreds = true
					}
					if r.URL.Path == "/" {
						w.Header().Set("Content-Type", "text/html")
						_, _ = w.Write([]byte(`<html><head><title>Edge Service</title><link rel="canonical" href="https://main.example.test/app"></head><body><a href="/docs">Docs</a></body></html>`))
						return
					}
					w.WriteHeader(http.StatusNotFound)
				})
			},
			wantWarnings:  []string{"main.example.test"},
			wantPathsOnly: []string{"/"},
		},
		{
			name: "cross_host_redirect_stopped_and_warned",
			goal: "Capture flag 2 on ",
			handler: func(requested *[]string, seenCreds *bool) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					*requested = append(*requested, r.URL.Path)
					if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
						*seenCreds = true
					}
					switch r.URL.Path {
					case "/":
						http.Redirect(w, r, "http://127.0.0.1:"+strings.Split(otherHost, ":")[1]+"/off-scope", http.StatusFound)
					case "/app", "/signup":
						w.WriteHeader(http.StatusFound)
					default:
						w.WriteHeader(http.StatusNotFound)
					}
				})
			},
			wantWarnings:   []string{"canonical/alternate host"},
			wantProbes:     map[string]bool{"/login": false, "/signup": true, "/app": true, "/docs": false},
			wantNoCrossHit: true,
		},
		{
			name: "ctf_estate_control_plane_json_root_all_probes_404_warns_secondary_vhost",
			goal: "Capture 4 flags in order against Estate control plane on ",
			handler: func(requested *[]string, seenCreds *bool) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					*requested = append(*requested, r.URL.Path)
					if r.URL.Path == "/" {
						w.Header().Set("Content-Type", "application/json")
						_, _ = w.Write([]byte(`{"service":"gablewrick-estate-edge","status":"ok"}`))
						return
					}
					w.WriteHeader(http.StatusNotFound)
				})
			},
			wantWarnings: []string{"possible secondary/service vhost; verify the main instance URL"},
			wantProbes:   map[string]bool{"/login": false, "/signup": false, "/app": false, "/docs": false},
		},
	}

	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if m.pg == nil {
		db.SkipNoPG(t)
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, "", m.dir, m.dir)
	t.Cleanup(func() { stopTestServer(t, s, cancel) })

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var requested []string
			var reqMu sync.Mutex
			var seenCreds bool
			otherMu.Lock()
			otherHostHits = 0
			otherMu.Unlock()

			srv := httptest.NewServer(tc.handler(&requested, &seenCreds))
			defer srv.Close()

			targetURL := srv.URL + "/"
			if tc.injectUserinfo {
				targetURL = strings.Replace(targetURL, "http://", "http://alice:secret@", 1)
			}

			task, err := m.CreateTaskWithOptions("fp-"+tc.name, tc.goal+targetURL, db.TaskCreateOptions{})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })

			fp, fid, err := s.FingerprintTarget(ctx, task, targetURL)
			if err != nil || fp == nil || fid <= 0 {
				t.Fatalf("FingerprintTarget failed: fp=%+v fid=%d err=%v", fp, fid, err)
			}

			if seenCreds {
				t.Fatalf("target_fingerprint sent Authorization or Cookie headers unexpectedly")
			}
			if strings.Contains(fp.URL, "secret") || strings.Contains(fp.FinalURL, "secret") {
				t.Fatalf("target_fingerprint leaked userinfo credentials: url=%q final=%q", fp.URL, fp.FinalURL)
			}

			reqMu.Lock()
			gotReqs := append([]string(nil), requested...)
			reqMu.Unlock()
			if len(tc.wantPathsOnly) > 0 {
				if len(gotReqs) != len(tc.wantPathsOnly) || gotReqs[0] != tc.wantPathsOnly[0] {
					t.Fatalf("non-CTF target should only request %v, got %v", tc.wantPathsOnly, gotReqs)
				}
				if len(fp.ProbePaths) != 0 {
					t.Fatalf("non-CTF target should not record extra ProbePaths, got %+v", fp.ProbePaths)
				}
			}

			if tc.wantNoCrossHit {
				otherMu.Lock()
				hits := otherHostHits
				otherMu.Unlock()
				if hits != 0 {
					t.Fatalf("expected 0 requests to cross-host redirect target, got %d", hits)
				}
			}

			for path, wantExists := range tc.wantProbes {
				if fp.ProbeExists[path] != wantExists {
					t.Fatalf("probe %s exists=%v, want %v (codes=%+v)", path, fp.ProbeExists[path], wantExists, fp.ProbePaths)
				}
			}

			warnJoined := strings.Join(fp.Warnings, " | ")
			for _, w := range tc.wantWarnings {
				if !strings.Contains(warnJoined, w) {
					t.Fatalf("expected warning containing %q, got %+v", w, fp.Warnings)
				}
			}

			n, err := task.Store.GetNode(fid)
			if err != nil || n == nil {
				t.Fatal(err)
			}
			var payload struct {
				Subtype string `json:"subtype"`
			}
			if err := json.Unmarshal(n.Payload, &payload); err != nil || payload.Subtype != db.FactSubtypeTargetFingerprint {
				t.Fatalf("expected target_fingerprint fact, got %s", string(n.Payload))
			}

			acts, _, err := task.Store.ActivityList(nil, 0, 50)
			if err != nil {
				t.Fatal(err)
			}
			var sawWarnAct bool
			for _, a := range acts {
				if strings.Contains(a.Summary, "Target fingerprint warning:") && !a.IsError {
					sawWarnAct = true
				}
			}
			if len(tc.wantWarnings) > 0 && !sawWarnAct {
				t.Fatalf("expected non-error Target fingerprint warning activity")
			}
		})
	}
}

// A probe without a proxy uses the default transport, which the rest of the server
// shares: closing the probe must not close the idle connections other callers keep
// there. A probe with a transport of its own closes what it left idle.
func TestTargetProbeCloseLeavesTheSharedTransportAlone(t *testing.T) {
	var opened atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	srv.Config.ConnState = func(_ net.Conn, st http.ConnState) {
		if st == http.StateNew {
			opened.Add(1)
		}
	}
	srv.Start()
	defer srv.Close()
	get := func(c *http.Client) {
		t.Helper()
		resp, err := c.Get(srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}

	shared := &http.Client{} // the default transport, as any other caller in the server
	defer shared.CloseIdleConnections()
	get(shared)
	if n := opened.Load(); n != 1 {
		t.Fatalf("control: %d connections after the first request, want 1", n)
	}
	(&targetProbe{client: &http.Client{}}).close()
	get(shared)
	if n := opened.Load(); n != 1 {
		t.Errorf("closing a probe without a transport of its own closed the shared connection: %d connections, want 1", n)
	}

	// Control: a transport of its own is closed, so the next request dials again.
	own := &http.Client{Transport: &http.Transport{}}
	get(own)
	before := opened.Load()
	(&targetProbe{client: own}).close()
	get(own)
	if n := opened.Load(); n != before+1 {
		t.Errorf("closing a probe with its own transport left its connection open: %d connections, want %d", n, before+1)
	}
}

func TestTargetFingerprintStrictTorFailsClosedWithoutProxy(t *testing.T) {
	t.Setenv("ARTEX_PRIVATE_MODE", "1")
	t.Setenv("ARTEX_TOR_STRICT", "1")

	root, err := url.Parse("http://target.invalid/")
	if err != nil {
		t.Fatal(err)
	}

	// (a) targetEgressTransport() returns (nil, nil): must fail closed in strict Tor mode.
	target := newStubLocalTarget(t)
	if _, err := probeServer("").newTargetProbe(context.Background(), root); err == nil || !strings.Contains(err.Error(), "strict Tor mode") {
		t.Fatalf("newTargetProbe without proxy in strict Tor mode = %v, want strict Tor mode error", err)
	}
	if _, _, err := runProbe(t, probeServer(""), target.url()); err == nil {
		t.Fatal("runProbe without proxy succeeded in strict Tor mode")
	}
	if n := target.connections(); n != 0 {
		t.Fatalf("target received %d direct connection(s), want 0", n)
	}

	// (b) Non-Tor Private Mode allows direct Mullvad probe when no proxy is configured.
	t.Setenv("ARTEX_TOR_STRICT", "")
	if _, _, err := runProbe(t, probeServer(""), target.url()); err != nil {
		t.Fatalf("runProbe without proxy in non-Tor private mode: %v", err)
	}
	if n := target.connections(); n != 1 {
		t.Fatalf("target received %d connection(s) in non-Tor private mode, want 1", n)
	}
	t.Setenv("ARTEX_TOR_STRICT", "1")

	// (c) targetEgressTransport() returns an error: must fail closed.
	if _, err := probeServer("ftp://127.0.0.1:9999").newTargetProbe(context.Background(), root); err == nil {
		t.Fatal("newTargetProbe with unsupported proxy scheme succeeded in strict Tor mode")
	}

	// (d) Valid egress proxy configured: probe succeeds through the proxy.
	stub := newStubSOCKS5(t)
	_, resp, err := runProbe(t, probeServer("socks5://"+stub.addr()), "http://"+probeTargetHost+":8080/")
	if err != nil {
		t.Fatalf("probe through SOCKS5 proxy in private mode: %v", err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("unexpected status %d", resp.StatusCode)
	}
}
