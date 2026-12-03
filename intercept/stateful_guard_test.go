package intercept

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
	"time"
)

func TestStatefulTargetGuardTableDriven(t *testing.T) {
	cases := []struct {
		name         string
		env          map[string]string
		setup        func(t *testing.T, g *StatefulTargetGuard, advance func(time.Duration))
		intentID     int64
		tool         string
		input        string
		rendered     string
		method       string
		wantErrAll   []string
		forbidErrSub []string
		recordRO     bool
		verify       func(t *testing.T, g *StatefulTargetGuard, ctx context.Context, advance func(time.Duration))
	}{
		{
			name:       "post_blocked_without_baseline",
			intentID:   1,
			tool:       "Bash",
			input:      `{"command":"curl -X POST https://target.lab.local/api/v1/certificates/upload -d '{}'"}`,
			wantErrAll: []string{"pre-mutation baseline required"},
		},
		{
			name:     "get_runs_without_baseline_and_records_it",
			intentID: 1,
			tool:     "WebFetch",
			input:    `{"url":"https://target.lab.local/api/v1/estate"}`,
			recordRO: true,
		},
		{
			name: "post_allowed_after_baseline",
			setup: func(_ *testing.T, g *StatefulTargetGuard, _ func(time.Duration)) {
				g.RecordBaseline("task-1", "target.lab.local")
			},
			intentID: 1,
			tool:     "Bash",
			input:    `{"command":"curl -X POST https://target.lab.local/api/v1/certificates/upload -d '{}'"}`,
		},
		{
			name: "concurrent_mutating_intent_rejected_with_worker_only_guidance",
			env:  map[string]string{StatefulIdleReleaseEnv: "120"},
			setup: func(t *testing.T, g *StatefulTargetGuard, advance func(time.Duration)) {
				g.RecordBaseline("task-1", "target.lab.local")
				ok, _ := g.AcquireMutationLease("task-1", "target.lab.local", 1)
				if !ok {
					t.Fatal("setup lease failed")
				}
				advance(125 * time.Second)
				if ok, _ := g.AcquireMutationLease("task-1", "target.lab.local", 1); !ok {
					t.Fatal("setup re-entrant mutation refresh failed")
				}
				advance(45 * time.Second)
			},
			intentID: 2,
			tool:     "custom_http_post",
			rendered: "https://target.lab.local/api/v1/deploy",
			method:   "POST",
			wantErrAll: []string{
				"target.lab.local",
				"intent #1",
				"held 170s",
				"last heartbeat 45s ago",
				"lease_status",
				"wait_for_lease",
				"do read-only work",
				"report blocked",
			},
			forbidErrSub: []string{"kill_work", "ask the planner to kill"},
		},
		{
			name: "readonly_runs_in_parallel_while_mutation_lease_held",
			setup: func(_ *testing.T, g *StatefulTargetGuard, _ func(time.Duration)) {
				g.RecordBaseline("task-1", "target.lab.local")
				g.AcquireMutationLease("task-1", "target.lab.local", 1)
			},
			intentID: 2,
			tool:     "WebFetch",
			input:    `{"url":"https://target.lab.local/docs"}`,
		},
		{
			name: "long_600s_tool_call_safe_under_default_900s_ttl",
			env:  map[string]string{StatefulIdleReleaseEnv: "900"},
			setup: func(t *testing.T, g *StatefulTargetGuard, advance func(time.Duration)) {
				g.RecordBaseline("task-1", "target.lab.local")
				if ok, _ := g.AcquireMutationLease("task-1", "target.lab.local", 10); !ok {
					t.Fatal("setup lease failed")
				}
				advance(600 * time.Second) // max Bash timeout = 600s (< 900s default TTL)
			},
			intentID:   11,
			tool:       "Bash",
			input:      `{"command":"curl -X POST https://target.lab.local/api/v1/mutate -d '{}'"}`,
			wantErrAll: []string{"intent #10", "held 600s", "last heartbeat 600s ago", "ttl 900s"},
		},
		{
			name: "heartbeat_refresh_prevents_steal_past_total_ttl",
			env:  map[string]string{StatefulLeaseTTLEnv: "600", StatefulIdleReleaseEnv: "1200"},
			setup: func(t *testing.T, g *StatefulTargetGuard, advance func(time.Duration)) {
				g.RecordBaseline("task-1", "target.lab.local")
				if ok, _ := g.AcquireMutationLease("task-1", "target.lab.local", 1); !ok {
					t.Fatal("setup lease failed")
				}
				advance(400 * time.Second)
				g.Heartbeat("task-1", 1)
				advance(400 * time.Second) // total held 800s > 600s
				g.Heartbeat("task-1", 1)
				advance(100 * time.Second) // lastBeat 100s < 600s
			},
			intentID:   2,
			tool:       "Bash",
			input:      `{"command":"curl -X POST https://target.lab.local/api/v1/mutate -d '{}'"}`,
			wantErrAll: []string{"intent #1", "held 900s", "last heartbeat 100s ago", "ttl 600s"},
		},
		{
			name: "stale_lease_takeover_after_ttl_logs_warn_and_blocks_old_holder",
			env:  map[string]string{StatefulLeaseTTLEnv: "300"},
			setup: func(t *testing.T, g *StatefulTargetGuard, advance func(time.Duration)) {
				g.RecordBaseline("task-1", "target.lab.local")
				if ok, _ := g.AcquireMutationLease("task-1", "target.lab.local", 77); !ok {
					t.Fatal("setup lease failed")
				}
				advance(305 * time.Second) // tool exceeded TTL
			},
			intentID: 88,
			tool:     "Bash",
			input:    `{"command":"curl -X POST https://target.lab.local/api/v1/mutate -d '{}'"}`,
			verify: func(t *testing.T, g *StatefulTargetGuard, _ context.Context, _ func(time.Duration)) {
				sts := g.LeaseStatuses("task-1", "target.lab.local")
				if len(sts) != 1 || sts[0].HolderIntentID != 88 || sts[0].Stale {
					t.Fatalf("expected intent #88 fresh holder after stale takeover, got %+v", sts)
				}
				// Old holder's late heartbeat must not steal back or refresh intent #88.
				g.Heartbeat("task-1", 77)
				// Old holder attempting another mutation after takeover must be rejected.
				oldCtx := WithStatefulActor(WithStatefulGuard(context.Background(), g), "task-1", 77)
				err := CheckStatefulTool(oldCtx, "Bash", json.RawMessage(`{"command":"curl -X POST https://target.lab.local/api/v1/mutate -d '{}'"}`), "", "")
				if err == nil || !strings.Contains(err.Error(), "intent #88") {
					t.Fatalf("expected old holder #77 blocked by new holder #88, got %v", err)
				}
			},
		},
		{
			name: "guard_off_case_insensitive_bypasses_all_hooks",
			env:  map[string]string{StatefulGuardEnv: "OfF"},
			setup: func(_ *testing.T, g *StatefulTargetGuard, advance func(time.Duration)) {
				g.AcquireMutationLease("task-1", "target.lab.local", 1)
				advance(50 * time.Second)
			},
			intentID: 2,
			tool:     "Bash",
			input:    `{"command":"curl -X POST https://target.lab.local/api/v1/mutate -d '{}'"}`,
			verify: func(t *testing.T, g *StatefulTargetGuard, _ context.Context, _ func(time.Duration)) {
				// RecordStatefulReadOnly must not record baselines when disabled.
				roCtx := WithStatefulActor(WithStatefulGuard(context.Background(), g), "task-1", 2)
				RecordStatefulReadOnly(roCtx, "WebFetch", json.RawMessage(`{"url":"https://ro.lab.local/"}`), "", "")
				if g.HasBaseline("task-1", "ro.lab.local") {
					t.Fatalf("expected RecordStatefulReadOnly bypassed when guard off")
				}
				// TouchStatefulHeartbeat must not update lastBeat when disabled.
				hbCtx := WithStatefulActor(WithStatefulGuard(context.Background(), g), "task-1", 1)
				TouchStatefulHeartbeat(hbCtx)
				sts := g.LeaseStatuses("task-1", "target.lab.local")
				if len(sts) != 1 || sts[0].LastHeartbeatAgeSeconds != 50 {
					t.Fatalf("expected TouchStatefulHeartbeat bypassed when guard off, got %+v", sts)
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			var logBuf bytes.Buffer
			if strings.Contains(tc.name, "logs_warn") {
				prev := slog.Default()
				slog.SetDefault(slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn})))
				t.Cleanup(func() { slog.SetDefault(prev) })
			}

			now := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
			advance := func(d time.Duration) { now = now.Add(d) }
			g := NewStatefulTargetGuard()
			g.SetClock(func() time.Time { return now })
			if tc.setup != nil {
				tc.setup(t, g, advance)
			}

			ctx := WithStatefulActor(WithStatefulGuard(context.Background(), g), "task-1", tc.intentID)
			err := CheckStatefulTool(ctx, tc.tool, json.RawMessage(tc.input), tc.rendered, tc.method)
			if len(tc.wantErrAll) > 0 {
				if err == nil {
					t.Fatalf("expected error containing %v, got nil", tc.wantErrAll)
				}
				msg := err.Error()
				for _, sub := range tc.wantErrAll {
					if !strings.Contains(msg, sub) {
						t.Fatalf("expected error %q to contain %q", msg, sub)
					}
				}
				for _, bad := range tc.forbidErrSub {
					if strings.Contains(msg, bad) {
						t.Fatalf("error %q must not contain %q", msg, bad)
					}
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tc.recordRO {
				RecordStatefulReadOnly(ctx, tc.tool, json.RawMessage(tc.input), tc.rendered, tc.method)
				if !g.HasBaseline("task-1", "target.lab.local") {
					t.Fatalf("expected baseline recorded after read-only call")
				}
			}
			if strings.Contains(tc.name, "logs_warn") {
				logged := logBuf.String()
				for _, want := range []string{
					"WARN",
					"host=target.lab.local",
					"old_holder_intent_id=77",
					"new_holder_intent_id=88",
					"held_age_s=305",
					"last_heartbeat_age_s=305",
				} {
					if !strings.Contains(logged, want) {
						t.Fatalf("expected WARN log containing %q, got %q", want, logged)
					}
				}
			}
			if tc.verify != nil {
				tc.verify(t, g, ctx, advance)
			}
		})
	}
}

func TestStatefulEnvValidationTableDriven(t *testing.T) {
	ttlCases := []struct {
		name string
		raw  string
		want time.Duration
	}{
		{name: "unset_default_900", raw: "", want: 900 * time.Second},
		{name: "valid_300", raw: "300", want: 300 * time.Second},
		{name: "zero_falls_back", raw: "0", want: 900 * time.Second},
		{name: "negative_falls_back", raw: "-42", want: 900 * time.Second},
		{name: "non_numeric_falls_back", raw: "ten-minutes", want: 900 * time.Second},
		{name: "huge_int64_overflow_falls_back", raw: "9223372036854775807", want: 900 * time.Second},
		{name: "huge_string_falls_back", raw: "999999999999999999999999", want: 900 * time.Second},
		{name: "above_24h_falls_back", raw: "100000", want: 900 * time.Second},
	}
	for _, tc := range ttlCases {
		t.Run("ttl/"+tc.name, func(t *testing.T) {
			t.Setenv(StatefulLeaseTTLEnv, tc.raw)
			if got := StatefulLeaseTTL(); got != tc.want {
				t.Fatalf("StatefulLeaseTTL(%q) = %v, want %v", tc.raw, got, tc.want)
			}
			if !StatefulGuardEnabled() {
				t.Fatal("invalid TTL must never disable guard")
			}
		})
	}

	flagCases := []struct {
		raw  string
		want bool
	}{
		{"", true},
		{"on", true},
		{"ON", true},
		{"true", true},
		{"off", false},
		{"OFF", false},
		{"False", false},
		{"0", false},
		{"no", false},
		{"NO", false},
	}
	for _, tc := range flagCases {
		t.Run("flag/"+tc.raw, func(t *testing.T) {
			t.Setenv(StatefulGuardEnv, tc.raw)
			if got := StatefulGuardEnabled(); got != tc.want {
				t.Fatalf("StatefulGuardEnabled(%q) = %v, want %v", tc.raw, got, tc.want)
			}
		})
	}
}

func TestWaitForMutationLeaseTableDriven(t *testing.T) {
	t.Run("wait_success_when_holder_releases", func(t *testing.T) {
		g := NewStatefulTargetGuard()
		g.AcquireMutationLease("task-1", "api.lab.local", 1)
		go func() {
			time.Sleep(25 * time.Millisecond)
			g.ReleaseIntent("task-1", 1)
		}()
		res := g.WaitForMutationLease(context.Background(), "task-1", "api.lab.local", 2, 2*time.Second, 5*time.Millisecond)
		if !res.Acquired || res.HolderIntentID != 2 {
			t.Fatalf("expected wait to acquire for #2, got %+v", res)
		}
	})

	t.Run("wait_timeout_returns_false_with_holder_details", func(t *testing.T) {
		g := NewStatefulTargetGuard()
		g.AcquireMutationLease("task-1", "api.lab.local", 10)
		res := g.WaitForMutationLease(context.Background(), "task-1", "api.lab.local", 11, 40*time.Millisecond, 10*time.Millisecond)
		if res.Acquired || res.HolderIntentID != 10 || res.Stale {
			t.Fatalf("expected wait timeout held by #10, got %+v", res)
		}
	})

	t.Run("wait_takes_over_stale_holder", func(t *testing.T) {
		t.Setenv(StatefulLeaseTTLEnv, "10")
		now := time.Date(2026, 11, 27, 13, 0, 0, 0, time.UTC)
		g := NewStatefulTargetGuard()
		g.SetClock(func() time.Time { return now })
		g.AcquireMutationLease("task-1", "api.lab.local", 10)
		now = now.Add(15 * time.Second)
		res := g.WaitForMutationLease(context.Background(), "task-1", "api.lab.local", 12, time.Second, 5*time.Millisecond)
		if !res.Acquired || res.HolderIntentID != 12 {
			t.Fatalf("expected stale takeover to #12, got %+v", res)
		}
	})
}

func TestLeaseStatusesSortingAndStaleFlag(t *testing.T) {
	t.Setenv(StatefulLeaseTTLEnv, "120")
	now := time.Date(2026, 11, 27, 15, 0, 0, 0, time.UTC)
	g := NewStatefulTargetGuard()
	g.SetClock(func() time.Time { return now })

	g.AcquireMutationLease("task-a", "z.example.test", 10)
	now = now.Add(90 * time.Second)
	g.AcquireMutationLease("task-a", "a.example.test", 20)
	now = now.Add(40 * time.Second) // z is 130s old (>=120 stale); a is 40s old (fresh)

	all := g.LeaseStatuses("task-a", "")
	if len(all) != 2 {
		t.Fatalf("expected 2 leases, got %d", len(all))
	}
	if all[0].Host != "a.example.test" || all[0].HolderIntentID != 20 || all[0].Stale || all[0].AgeSeconds != 40 || all[0].LastHeartbeatAgeSeconds != 40 {
		t.Fatalf("unexpected lease[0]: %+v", all[0])
	}
	if all[1].Host != "z.example.test" || all[1].HolderIntentID != 10 || !all[1].Stale || all[1].AgeSeconds != 130 || all[1].LastHeartbeatAgeSeconds != 130 {
		t.Fatalf("unexpected lease[1]: %+v", all[1])
	}

	filtered := g.LeaseStatuses("task-a", "Z.EXAMPLE.TEST.")
	if len(filtered) != 1 || filtered[0].Host != "z.example.test" {
		t.Fatalf("expected filtered z.example.test, got %+v", filtered)
	}
}

// Read-only curl flags (-f, -D) do not make a call mutating, and the body
// forms curl and wget accept (attached -d values, --json, -T, --post-data,
// --method) do.
func TestClassifyHTTPActionCommandFlags(t *testing.T) {
	cases := []struct {
		command  string
		mutating bool
	}{
		{`curl -f https://target.lab.local/health`, false},
		{`curl -s -D - https://target.lab.local/`, false},
		{`wget -T 10 https://target.lab.local/`, false},
		{`curl -X POST https://target.lab.local/api -d 'a=1'`, true},
		{`curl --request=put https://target.lab.local/api/1`, true},
		{`curl -d@payload.json https://target.lab.local/api/users`, true},
		{`curl -d'{"role":"admin"}' https://target.lab.local/api/users`, true},
		{`curl --json '{"role":"admin"}' https://target.lab.local/api/users`, true},
		{`curl -T shell.php https://target.lab.local/upload/`, true},
		{`curl --upload-file shell.php https://target.lab.local/upload/`, true},
		{`curl --data-ascii a=1 https://target.lab.local/api`, true},
		{`wget --post-data 'a=1' https://target.lab.local/api`, true},
		{`wget --method=DELETE https://target.lab.local/api/1`, true},
	}
	for _, c := range cases {
		input, _ := json.Marshal(map[string]string{"command": c.command})
		hosts, mutating := ClassifyHTTPAction("Bash", input, "", "")
		if len(hosts) != 1 || hosts[0] != "target.lab.local" {
			t.Errorf("%s: hosts = %v, want [target.lab.local]", c.command, hosts)
		}
		if mutating != c.mutating {
			t.Errorf("%s: mutating = %v, want %v", c.command, mutating, c.mutating)
		}
	}
}

// A first read-only curl -f call is not refused for a missing baseline, and it
// records the baseline.
func TestStatefulGuardAllowsCurlFailFlagWithoutBaseline(t *testing.T) {
	g := NewStatefulTargetGuard()
	ctx := WithStatefulActor(WithStatefulGuard(context.Background(), g), "task-1", 1)
	input := json.RawMessage(`{"command":"curl -f https://target.lab.local/health"}`)
	if err := CheckStatefulTool(ctx, "Bash", input, "", ""); err != nil {
		t.Fatalf("read-only curl -f refused: %v", err)
	}
	RecordStatefulReadOnly(ctx, "Bash", input, "", "")
	if !g.HasBaseline("task-1", "target.lab.local") {
		t.Fatal("read-only curl -f did not record a baseline")
	}
}

func TestStatefulGuardRoutePrefixIsolationAndGlobalOps(t *testing.T) {
	t.Run("distinct_route_prefixes_do_not_block_each_other", func(t *testing.T) {
		g := NewStatefulTargetGuard()
		g.RecordBaseline("task-1", "target.lab.local")

		ctx1 := WithStatefulActor(WithStatefulGuard(context.Background(), g), "task-1", 1)
		ctx2 := WithStatefulActor(WithStatefulGuard(context.Background(), g), "task-1", 2)
		ctx3 := WithStatefulActor(WithStatefulGuard(context.Background(), g), "task-1", 3)
		ctx4 := WithStatefulActor(WithStatefulGuard(context.Background(), g), "task-1", 4)

		if err := CheckStatefulTool(ctx1, "Bash", json.RawMessage(`{"command":"curl -X POST https://target.lab.local/api/v1/users -d '{}'"}`), "", ""); err != nil {
			t.Fatalf("intent 1 /api failed: %v", err)
		}
		if err := CheckStatefulTool(ctx2, "Bash", json.RawMessage(`{"command":"curl -X POST https://target.lab.local/basket/42/items -d '{}'"}`), "", ""); err != nil {
			t.Fatalf("intent 2 /basket should not block behind /api: %v", err)
		}
		if err := CheckStatefulTool(ctx3, "WebFetch", json.RawMessage(`{"url":"https://target.lab.local/rest/user/login","method":"POST"}`), "", ""); err != nil {
			t.Fatalf("intent 3 /rest should not block behind /api or /basket: %v", err)
		}
		// Same route prefix (/api) on a different intent must still be blocked.
		err := CheckStatefulTool(ctx4, "Bash", json.RawMessage(`{"command":"curl -X POST https://target.lab.local/api/v2/orders -d '{}'"}`), "", "")
		if err == nil || !strings.Contains(err.Error(), "route /api") || !strings.Contains(err.Error(), "intent #1") {
			t.Fatalf("expected intent 4 on /api blocked by intent #1, got %v", err)
		}
	})

	t.Run("global_destructive_op_takes_wildcard_and_conflicts_with_routes", func(t *testing.T) {
		g := NewStatefulTargetGuard()
		g.RecordBaseline("task-1", "target.lab.local")

		ctx1 := WithStatefulActor(WithStatefulGuard(context.Background(), g), "task-1", 1)
		ctx2 := WithStatefulActor(WithStatefulGuard(context.Background(), g), "task-1", 2)

		// reset falls back to host-wide "*"
		if err := CheckStatefulTool(ctx1, "Bash", json.RawMessage(`{"command":"curl -X POST https://target.lab.local/api/reset -d '{}'"}`), "", ""); err != nil {
			t.Fatalf("global reset failed: %v", err)
		}
		sts := g.LeaseStatuses("task-1", "target.lab.local")
		if len(sts) != 1 || sts[0].RoutePrefix != "*" {
			t.Fatalf("expected wildcard route_prefix *, got %+v", sts)
		}
		// A route-specific mutation on /basket conflicts with "*".
		err := CheckStatefulTool(ctx2, "Bash", json.RawMessage(`{"command":"curl -X POST https://target.lab.local/basket/1 -d '{}'"}`), "", "")
		if err == nil || !strings.Contains(err.Error(), "intent #1") {
			t.Fatalf("expected /basket blocked by host-wide * lease, got %v", err)
		}

		// Conversely, an active /basket lease blocks a global flush/drop op.
		g.ReleaseIntent("task-1", 1)
		if err := CheckStatefulTool(ctx2, "Bash", json.RawMessage(`{"command":"curl -X POST https://target.lab.local/basket/1 -d '{}'"}`), "", ""); err != nil {
			t.Fatalf("intent 2 /basket failed: %v", err)
		}
		err = CheckStatefulTool(ctx1, "Bash", json.RawMessage(`{"command":"curl -X POST https://target.lab.local/admin/flush -d '{}'"}`), "", "")
		if err == nil || !strings.Contains(err.Error(), "intent #2") {
			t.Fatalf("expected global flush blocked by active /basket lease, got %v", err)
		}
	})

	t.Run("route_prefix_classification_and_non_destructive_words", func(t *testing.T) {
		cases := []struct {
			cmd       string
			wantRoute string
		}{
			{`curl -X POST https://target.lab.local/api/v1/items`, "/api"},
			{`curl -X POST https://target.lab.local/basket/7`, "/basket"},
			{`curl -X POST https://target.lab.local/rest/products/1/reviews`, "/rest"},
			{`curl -X POST https://target.lab.local/`, "/"},
			{`curl -X POST https://target.lab.local/api/dropdown -d '{}'`, "/api"},
			{`curl -X POST https://target.lab.local/api/preset -d '{}'`, "/api"},
			{`curl -X POST https://target.lab.local/api/reset`, "*"},
			{`curl -X POST https://target.lab.local/admin/drop-all`, "*"},
			{`curl -X POST https://target.lab.local/cache -d '{"action":"flush"}'`, "*"},
		}
		for _, tc := range cases {
			in, _ := json.Marshal(map[string]string{"command": tc.cmd})
			routes, mut := ClassifyHTTPActionRoutes("Bash", in, "", "")
			if !mut || len(routes) != 1 || routes[0].RoutePrefix != tc.wantRoute {
				t.Fatalf("%s: got routes=%+v mut=%v, want route %q mut=true", tc.cmd, routes, mut, tc.wantRoute)
			}
		}
	})
}

func TestStatefulIdleMutationReleaseWindow(t *testing.T) {
	if DefaultLeaseWait != 25*time.Second {
		t.Fatalf("DefaultLeaseWait = %v, want 25s", DefaultLeaseWait)
	}
	if DefaultStatefulIdleRelease != 45*time.Second {
		t.Fatalf("DefaultStatefulIdleRelease = %v, want 45s", DefaultStatefulIdleRelease)
	}

	t.Run("env_validation", func(t *testing.T) {
		cases := []struct {
			raw  string
			want time.Duration
		}{
			{"", 45 * time.Second},
			{"90", 90 * time.Second},
			{"0", 45 * time.Second},
			{"-5", 45 * time.Second},
			{"bad", 45 * time.Second},
			{"999999", 45 * time.Second},
		}
		for _, tc := range cases {
			t.Setenv(StatefulIdleReleaseEnv, tc.raw)
			if got := StatefulIdleRelease(); got != tc.want {
				t.Fatalf("StatefulIdleRelease(%q) = %v, want %v", tc.raw, got, tc.want)
			}
		}
	})

	t.Run("readonly_heartbeat_does_not_prevent_45s_idle_preemption", func(t *testing.T) {
		now := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
		g := NewStatefulTargetGuard()
		g.SetClock(func() time.Time { return now })
		g.RecordBaseline("task-1", "target.lab.local")

		ctx1 := WithStatefulActor(WithStatefulGuard(context.Background(), g), "task-1", 1)
		ctx2 := WithStatefulActor(WithStatefulGuard(context.Background(), g), "task-1", 2)

		postAPI := json.RawMessage(`{"command":"curl -X POST https://target.lab.local/api/v1/items -d '{}'"}`)
		getDocs := json.RawMessage(`{"url":"https://target.lab.local/docs"}`)

		if err := CheckStatefulTool(ctx1, "Bash", postAPI, "", ""); err != nil {
			t.Fatalf("initial mutation failed: %v", err)
		}

		// Read-only work at +20s and +35s refreshes lastBeat, not lastMutation.
		now = now.Add(20 * time.Second)
		RecordStatefulReadOnly(ctx1, "WebFetch", getDocs, "", "")
		now = now.Add(15 * time.Second) // +35s total
		RecordStatefulReadOnly(ctx1, "WebFetch", getDocs, "", "")

		// At +40s (<45s), sibling intent 2 is still blocked.
		now = now.Add(5 * time.Second)
		if err := CheckStatefulTool(ctx2, "Bash", postAPI, "", ""); err == nil {
			t.Fatal("expected sibling blocked at 40s (<45s idle release)")
		}

		// At +50s (>=45s without mutating calls, even though heartbeat was 15s ago),
		// sibling intent 2 preempts the idle lease.
		now = now.Add(10 * time.Second)
		if err := CheckStatefulTool(ctx2, "Bash", postAPI, "", ""); err != nil {
			t.Fatalf("expected sibling to preempt idle lease at 50s: %v", err)
		}

		// Preempted intent 1 is now rejected if it tries to mutate again.
		if err := CheckStatefulTool(ctx1, "Bash", postAPI, "", ""); err == nil || !strings.Contains(err.Error(), "intent #2") {
			t.Fatalf("expected preempted intent #1 blocked by intent #2, got %v", err)
		}
	})

	t.Run("active_mutations_extend_lease_past_45s_total_age", func(t *testing.T) {
		now := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
		g := NewStatefulTargetGuard()
		g.SetClock(func() time.Time { return now })
		g.RecordBaseline("task-1", "target.lab.local")

		ctx1 := WithStatefulActor(WithStatefulGuard(context.Background(), g), "task-1", 1)
		ctx2 := WithStatefulActor(WithStatefulGuard(context.Background(), g), "task-1", 2)
		postAPI := json.RawMessage(`{"command":"curl -X POST https://target.lab.local/api/v1/items -d '{}'"}`)

		if err := CheckStatefulTool(ctx1, "Bash", postAPI, "", ""); err != nil {
			t.Fatalf("initial mutation failed: %v", err)
		}
		now = now.Add(30 * time.Second)
		if err := CheckStatefulTool(ctx1, "Bash", postAPI, "", ""); err != nil {
			t.Fatalf("second mutation at +30s failed: %v", err)
		}
		now = now.Add(30 * time.Second) // total age 60s > 45s, but last mutation 30s < 45s
		err := CheckStatefulTool(ctx2, "Bash", postAPI, "", "")
		if err == nil || !strings.Contains(err.Error(), "intent #1") {
			t.Fatalf("expected active mutator still holding lease at 60s total / 30s idle, got %v", err)
		}
	})
}

func TestStatefulGuardIgnoresXMLNamespaceHostsOnlyInClassification(t *testing.T) {
	t.Run("isNonNetworkNamespaceHost_table", func(t *testing.T) {
		cases := []struct {
			host string
			want bool
		}{
			{"schemas.openxmlformats.org", true},
			{"SCHEMAS.OPENXMLFORMATS.ORG.", true},
			{"office.openxmlformats.org", true},
			{"schemas.xmlsoap.org", true},
			{"schemas.microsoft.com", true},
			{"www.w3.org", true},
			{"w3.org", true},
			{"purl.org", true},
			{"ns.adobe.com", true},
			{"xml.org", true},
			{"oasis-open.org", true},
			{"target.lab.local", false},
			{"evil-openxmlformats.org", false},
			{"w3.org.attacker.test", false},
			{"", false},
		}
		for _, tc := range cases {
			if got := isNonNetworkNamespaceHost(tc.host); got != tc.want {
				t.Errorf("isNonNetworkNamespaceHost(%q) = %v, want %v", tc.host, got, tc.want)
			}
		}
	})

	t.Run("bash_curl_with_xmlns_hosts_requires_only_target_baseline_and_lease", func(t *testing.T) {
		cmd := `curl -X POST http://target.lab.local/import -H 'Content-Type: application/xml' -d '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:dc="http://purl.org/dc/elements/1.1/"/>'`
		in, _ := json.Marshal(map[string]string{"command": cmd})

		routes, mut := ClassifyHTTPActionRoutes("Bash", in, cmd, "")
		if !mut || len(routes) != 1 || routes[0] != (HostRoute{Host: "target.lab.local", RoutePrefix: "/import"}) {
			t.Fatalf("ClassifyHTTPActionRoutes = (%+v, %v), want single target.lab.local /import mutating=true", routes, mut)
		}

		// Egress target extraction must remain untouched.
		egressTargets := ExtractTargets("Bash", in)
		var sawOpenXML bool
		for _, tg := range egressTargets {
			if tg.Host == "schemas.openxmlformats.org" {
				sawOpenXML = true
			}
		}
		if !sawOpenXML {
			t.Fatalf("ExtractTargets must still include schemas.openxmlformats.org for egress scope, got %+v", egressTargets)
		}

		g := NewStatefulTargetGuard()
		g.RecordBaseline("task-1", "target.lab.local")
		ctx := WithStatefulActor(WithStatefulGuard(context.Background(), g), "task-1", 1)

		if err := CheckStatefulTool(ctx, "Bash", in, cmd, ""); err != nil {
			t.Fatalf("CheckStatefulTool unexpectedly required baseline/lease for XML namespace hosts: %v", err)
		}
		sts := g.LeaseStatuses("task-1", "")
		if len(sts) != 1 || sts[0].Host != "target.lab.local" || sts[0].RoutePrefix != "/import" {
			t.Fatalf("expected lease only on target.lab.local /import, got %+v", sts)
		}

		roCmd := `curl -s http://target.lab.local/export -d ''`
		_ = roCmd
		roIn, _ := json.Marshal(map[string]string{"command": `curl -s "http://target.lab.local/schema?ns=http://schemas.openxmlformats.org/wordprocessingml/2006/main"`})
		RecordStatefulReadOnly(ctx, "Bash", roIn, "", "")
		if g.HasBaseline("task-1", "schemas.openxmlformats.org") {
			t.Fatal("RecordStatefulReadOnly must not record baseline for XML namespace host")
		}
	})
}

func TestHasGlobalDestructiveOpBenignAuthResetCompounds(t *testing.T) {
	cases := []struct {
		name      string
		cmd       string
		wantRoute string
		wantGlob  bool
	}{
		{
			name:      "graphql_resetPassword_stays_route_scoped",
			cmd:       `curl -X POST https://target.lab.local/graphql -d '{"query":"mutation { resetPassword(email:\"a@b.com\") }"}'`,
			wantRoute: "/graphql",
			wantGlob:  false,
		},
		{
			name:      "graphql_password_reset_stays_route_scoped",
			cmd:       `curl -X POST https://target.lab.local/graphql -d '{"operationName":"password-reset"}'`,
			wantRoute: "/graphql",
			wantGlob:  false,
		},
		{
			name:      "auth_mfa_totp_token_pin_account_email_reset_compounds_stay_scoped",
			cmd:       `curl -X POST https://target.lab.local/auth/mfa-reset -d '{"action":"totp_reset","extra":"reset_token resetLink resetCode resetEmail account-reset pinReset passwd_reset pwd-reset"}'`,
			wantRoute: "/auth",
			wantGlob:  false,
		},
		{
			name:      "api_reset_still_escalates_to_wildcard",
			cmd:       `curl -X POST https://target.lab.local/api/reset -d '{}'`,
			wantRoute: "*",
			wantGlob:  true,
		},
		{
			name:      "admin_flush_still_escalates_to_wildcard",
			cmd:       `curl -X POST https://target.lab.local/admin/flush -d '{}'`,
			wantRoute: "*",
			wantGlob:  true,
		},
		{
			name:      "drop_endpoint_still_escalates_to_wildcard",
			cmd:       `curl -X POST https://target.lab.local/drop -d '{}'`,
			wantRoute: "*",
			wantGlob:  true,
		},
		{
			name:      "underscore_destructive_suffix_after_password_reset_still_escalates_to_wildcard",
			cmd:       `curl -X POST https://target.lab.local/admin/password_reset_drop -d '{}'`,
			wantRoute: "*",
			wantGlob:  true,
		},
		{
			name:      "underscore_destructive_flush_after_reset_password_still_escalates_to_wildcard",
			cmd:       `curl -X POST https://target.lab.local/api/reset_password_flush -d '{}'`,
			wantRoute: "*",
			wantGlob:  true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := HasGlobalDestructiveOp(tc.cmd); got != tc.wantGlob {
				t.Fatalf("HasGlobalDestructiveOp(%q) = %v, want %v", tc.cmd, got, tc.wantGlob)
			}
			in, _ := json.Marshal(map[string]string{"command": tc.cmd})
			routes, mut := ClassifyHTTPActionRoutes("Bash", in, tc.cmd, "")
			if !mut || len(routes) != 1 || routes[0].RoutePrefix != tc.wantRoute {
				t.Fatalf("ClassifyHTTPActionRoutes = (%+v, %v), want route %q mut=true", routes, mut, tc.wantRoute)
			}
		})
	}

	// Verify /graphql with resetPassword does not block a sibling /basket mutation.
	g := NewStatefulTargetGuard()
	g.RecordBaseline("task-1", "target.lab.local")
	ctx1 := WithStatefulActor(WithStatefulGuard(context.Background(), g), "task-1", 1)
	ctx2 := WithStatefulActor(WithStatefulGuard(context.Background(), g), "task-1", 2)

	gqlCmd := `{"command":"curl -X POST https://target.lab.local/graphql -d '{\"query\":\"mutation { resetPassword(email:\\\"a@b.com\\\") }\"}'"}`
	if err := CheckStatefulTool(ctx1, "Bash", json.RawMessage(gqlCmd), "", ""); err != nil {
		t.Fatalf("/graphql resetPassword failed: %v", err)
	}
	basketCmd := `{"command":"curl -X POST https://target.lab.local/basket/1 -d '{}'"}`
	if err := CheckStatefulTool(ctx2, "Bash", json.RawMessage(basketCmd), "", ""); err != nil {
		t.Fatalf("/basket should not be blocked by /graphql resetPassword: %v", err)
	}

	// Verify deferred WebFetch wrapped inside ExecuteExtraTool enforces baseline & leases.
	deferredPost := json.RawMessage(`{"tool_name":"WebFetch","params":{"url":"https://api2.lab.local/api/items","method":"POST"}}`)
	if err := CheckStatefulTool(ctx1, executeExtraTool, deferredPost, "", ""); err == nil || !strings.Contains(err.Error(), "baseline") {
		t.Fatalf("expected deferred ExecuteExtraTool(WebFetch POST) to require baseline, got %v", err)
	}
	g.RecordBaseline("task-1", "api2.lab.local")
	if err := CheckStatefulTool(ctx1, executeExtraTool, deferredPost, "", ""); err != nil {
		t.Fatalf("deferred ExecuteExtraTool(WebFetch POST) after baseline failed: %v", err)
	}
	if err := CheckStatefulTool(ctx2, executeExtraTool, deferredPost, "", ""); err == nil || !strings.Contains(err.Error(), "intent #1") {
		t.Fatalf("expected concurrent deferred ExecuteExtraTool(WebFetch POST) blocked by intent #1, got %v", err)
	}
}

func TestWaitForMutationLeaseImmediateWakeupOnRelease(t *testing.T) {
	g := NewStatefulTargetGuard()
	g.RecordBaseline("task-1", "api.lab.local")
	if ok, _ := g.AcquireMutationLeaseForRoute("task-1", "api.lab.local", "/api", 1); !ok {
		t.Fatal("initial lease acquire failed")
	}

	done := make(chan WaitLeaseResult, 1)
	start := time.Now()
	go func() {
		// Use a very large pollInterval (5s) so only the broadcast channel can wake up promptly.
		done <- g.WaitForMutationLeaseForRoute(context.Background(), "task-1", "api.lab.local", "/api", 2, 5*time.Second, 5*time.Second)
	}()

	time.Sleep(25 * time.Millisecond)
	g.ReleaseIntent("task-1", 1)

	select {
	case res := <-done:
		elapsed := time.Since(start)
		if !res.Acquired || res.HolderIntentID != 2 {
			t.Fatalf("expected immediate acquire by intent #2, got %+v", res)
		}
		if elapsed > 500*time.Millisecond {
			t.Fatalf("wait took %v despite ReleaseIntent broadcast (pollInterval=5s)", elapsed)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("WaitForMutationLeaseForRoute did not wake up promptly after ReleaseIntent")
	}
}

func TestLeaseConflictErrorIncludesRoutePrefixHint(t *testing.T) {
	g := NewStatefulTargetGuard()
	g.RecordBaseline("task-1", "target.lab.local")
	ctx1 := WithStatefulActor(WithStatefulGuard(context.Background(), g), "task-1", 1)
	ctx2 := WithStatefulActor(WithStatefulGuard(context.Background(), g), "task-1", 2)

	postItems := json.RawMessage(`{"command":"curl -X POST https://target.lab.local/api/v1/items -d '{}'"}`)
	if err := CheckStatefulTool(ctx1, "Bash", postItems, "", ""); err != nil {
		t.Fatalf("initial mutation failed: %v", err)
	}
	err := CheckStatefulTool(ctx2, "Bash", postItems, "", "")
	if err == nil {
		t.Fatal("expected conflict error")
	}
	want := `wait_for_lease(host="target.lab.local", route_prefix="/api")`
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("expected error %q to contain %q", err.Error(), want)
	}
}
