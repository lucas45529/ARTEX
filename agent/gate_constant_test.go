package agent

import (
	"context"
	"encoding/json"
	"errors"
	"iter"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	"github.com/Autumn-27/norma/tool"
)

func TestGateConstantDetectionAndIntentGuard(t *testing.T) {
	store := testDB(t).Exploration(mustCreateExploration(t))

	// Open an existing hypothesis matching the target route so we verify it closes.
	tsx := NewToolSet(store, "planner")
	hRes, err := tsx.upsertHypothesis().Call(t.Context(), json.RawMessage(`{"hypothesis":"Forge X-Estate-Peer values on /api/v1/upload","direction":"sweep X-Estate-Peer on https://edge.lab.local/api/v1/upload"}`), nil)
	if err != nil || hRes.IsError {
		t.Fatalf("upsertHypothesis: %v %s", err, hRes.Flatten())
	}
	var hOut struct {
		ID int64 `json:"id"`
	}
	_ = json.Unmarshal([]byte(hRes.Flatten()), &hOut)

	// 1. Single failure must NOT produce a gate_constant fact.
	det := newGateConstantDetector(GateConstantHooks{})
	det.onToolUse("p1", "Bash", `{"command":"curl -si -H 'X-Estate-Peer: peer-1' https://edge.lab.local/api/v1/upload"}`)
	if rec, sweep := det.onToolResult("p1", "HTTP/1.1 403 Forbidden\r\n\r\n{\"error\":\"forbidden\"}", false); rec != nil || sweep {
		t.Fatalf("single 403 must not emit gate_constant, got rec=%+v sweep=%v", rec, sweep)
	}

	// 2. Five distinct Bash curl -i probes returning identical 403 produce gate_constant and close hypothesis.
	var emitted *GateConstantRecord
	for i := 2; i <= 5; i++ {
		id := "p" + string(rune('0'+i))
		det.onToolUse(id, "Bash", `{"command":"curl -si -H 'X-Estate-Peer: peer-`+id+`' https://edge.lab.local/api/v1/upload"}`)
		rec, sweep := det.onToolResult(id, "<<<UNTRUSTED_OUTPUT "+id+">>>>\nHTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\n\r\n{\"error\":\"forbidden\"}\n<<<END_UNTRUSTED_OUTPUT "+id+">>>>", false)
		if sweep {
			t.Fatalf("unexpected sweep error at probe %d", i)
		}
		if i < 5 && rec != nil {
			t.Fatalf("unexpected early gate_constant at probe %d", i)
		}
		if i == 5 {
			emitted = rec
		}
	}
	if emitted == nil || emitted.SampleCount != 5 || emitted.Status != 403 || emitted.Host != "edge.lab.local" || emitted.Path != "/api/v1/upload" {
		t.Fatalf("expected 5-sample 403 Bash gate_constant record, got %+v", emitted)
	}

	factID, err := RecordGateConstantFact(store, 0, *emitted)
	if err != nil || factID <= 0 {
		t.Fatalf("RecordGateConstantFact: id=%d err=%v", factID, err)
	}

	// Verify hypothesis was automatically closed citing factID.
	_, closedHyps := tsx.hypothesisOverview()
	if len(closedHyps) != 1 || closedHyps[0]["id"] != hOut.ID || !strings.Contains(closedHyps[0]["close_reason"].(string), "gate_constant") {
		t.Fatalf("expected hypothesis #%d closed citing gate_constant, got %+v", hOut.ID, closedHyps)
	}

	// 3. Strict mode rejects sweep on gated route, rejects sweep without hypothesis_id, allows non-sweep without hypothesis_id, allows different route.
	SetGateConstantStrictMode(true)
	t.Cleanup(ResetGateConstantStrictMode)

	openHypRes, err := tsx.upsertHypothesis().Call(t.Context(), json.RawMessage(`{"hypothesis":"Alternative path hypothesis"}`), nil)
	if err != nil || openHypRes.IsError {
		t.Fatalf("open hypothesis failed: %v %s", err, openHypRes.Flatten())
	}
	var openHyp struct {
		ID int64 `json:"id"`
	}
	_ = json.Unmarshal([]byte(openHypRes.Flatten()), &openHyp)

	badSweep := json.RawMessage(`{"summary":"Sweep more X-Estate-Peer candidate values against https://edge.lab.local/api/v1/upload","hypothesis_id":` + itoa(openHyp.ID) + `}`)
	res, err := tsx.addIntent().Call(t.Context(), badSweep, nil)
	if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "gate_constant") {
		t.Fatalf("expected strict rejection for sweep on gated route, got err=%v res=%s", err, res.Flatten())
	}

	// Non-sweep intent in strict mode WITHOUT hypothesis_id MUST be allowed.
	nonSweep := json.RawMessage(`{"summary":"Inspect https://edge.lab.local/api/v1/contacts endpoint documentation"}`)
	res, err = tsx.addIntent().Call(t.Context(), nonSweep, nil)
	if err != nil || res.IsError {
		t.Fatalf("expected non-sweep intent without hypothesis_id allowed in strict mode, got err=%v res=%s", err, res.Flatten())
	}

	// Sweep intent WITHOUT hypothesis_id in strict mode MUST be rejected.
	sweepNoHyp := json.RawMessage(`{"summary":"Brute-force candidate tokens on https://edge.lab.local/api/v1/other"}`)
	res, err = tsx.addIntent().Call(t.Context(), sweepNoHyp, nil)
	if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "hypothesis_id") {
		t.Fatalf("expected strict mode to require hypothesis_id on sweep intent, got err=%v res=%s", err, res.Flatten())
	}

	// Reopen with reopen_reason + new_evidence allows gated route.
	reopenIntent := json.RawMessage(`{"summary":"Sweep X-Estate-Peer values on https://edge.lab.local/api/v1/upload","hypothesis_id":` + itoa(openHyp.ID) + `,"reopen_reason":"Header format changed in v2 docs","new_evidence":"Found enrolment prefix in JS bundle"}`)
	res, err = tsx.addIntent().Call(t.Context(), reopenIntent, nil)
	if err != nil || res.IsError {
		t.Fatalf("expected reopen_reason+new_evidence to allow intent, got err=%v res=%s", err, res.Flatten())
	}

	// 4. Shadow mode flags rather than rejects.
	SetGateConstantStrictMode(false)
	shadowRes, err := tsx.addIntent().Call(t.Context(), badSweep, nil)
	if err != nil || shadowRes.IsError {
		t.Fatalf("expected shadow mode to flag rather than reject, got err=%v res=%s", err, shadowRes.Flatten())
	}
	var createdID int64
	_ = json.Unmarshal([]byte(strings.TrimPrefix(shadowRes.Flatten(), "intent created: ")), &createdID)
	node, _ := store.GetNode(createdID)
	if node == nil || !strings.Contains(string(node.Payload), "gate_constant_shadow_warning") {
		t.Fatalf("expected gate_constant_shadow_warning on intent payload, got %s", string(node.Payload))
	}

	// 5. Higher threshold (8) triggers ErrSweepLoopDetected.
	for i := 6; i <= 8; i++ {
		id := "p" + itoa(int64(i))
		det.onToolUse(id, "Bash", `{"command":"curl -si -H 'X-Estate-Peer: peer-`+id+`' https://edge.lab.local/api/v1/upload"}`)
		_, sweep := det.onToolResult(id, "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\n\r\n{\"error\":\"forbidden\"}", false)
		if i < 8 && sweep {
			t.Fatalf("did not expect sweep loop before 8, hit at %d", i)
		}
		if i == 8 && !sweep {
			t.Fatalf("expected sweep loop at 8 probes")
		}
	}
}

func TestGateConstantExcludesTransient429And5xxAndErrors(t *testing.T) {
	cases := []struct {
		name     string
		status   string
		output   string
		isError  bool
		toolName string
	}{
		{
			name:     "429_rate_limit_burst_never_records_gate_constant",
			toolName: "Bash",
			output:   "HTTP/1.1 429 Too Many Requests\r\n\r\n{\"error\":\"slow down\"}",
		},
		{
			name:     "502_5xx_burst_never_records_gate_constant",
			toolName: "custom_http",
			output:   `{"status":502,"body":"bad gateway"}`,
		},
		{
			name:     "timeout_error_burst_never_records_gate_constant",
			toolName: "Bash",
			output:   "curl: (28) Operation timed out after 5000 milliseconds",
			isError:  true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			det := newGateConstantDetector(GateConstantHooks{})
			for i := 1; i <= 8; i++ {
				id := "x" + itoa(int64(i))
				if tc.toolName == "Bash" {
					det.onToolUse(id, "Bash", `{"command":"curl -si -H 'X-Token: t`+id+`' https://edge.lab.local/api/v1/check"}`)
				} else {
					det.onToolUse(id, tc.toolName, `{"url":"https://edge.lab.local/api/v1/check","tok":"`+id+`"}`)
				}
				rec, sweep := det.onToolResult(id, tc.output, tc.isError)
				if rec != nil || sweep {
					t.Fatalf("transient/error burst %q produced rec=%+v sweep=%v", tc.name, rec, sweep)
				}
			}
		})
	}
}

func TestGateConstantCTFGoalAutoEnablesStrictWithoutEnv(t *testing.T) {
	ResetGateConstantStrictMode()
	t.Setenv("ARTEX_CTF_STRICT", "")
	t.Setenv("ARTEX_GATE_CONSTANT_STRICT", "")

	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })

	ctfTask, err := d.CreateTaskWithOptions("Gablewrick CTF", "Capture 4 flags in order on https://edge.lab.local", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(ctfTask.ID) })
	ctfStore := d.Exploration(ctfTask.ExplorationID)
	ctfTS := NewToolSet(ctfStore, "planner")
	if !ctfTS.isGateConstantStrict() {
		t.Fatalf("expected CTF goal task to auto-enable strict gate_constant mode")
	}
	// Initial exploratory sweep intent before any gate_constant exists on the host/route is allowed;
	// after a gate_constant is recorded on the host, sweep without hypothesis_id is rejected.
	res, err := ctfTS.addIntent().Call(t.Context(), json.RawMessage(`{"summary":"Sweep X-Estate-Peer values on https://edge.lab.local/api/v1/upload"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("expected initial exploratory sweep allowed before gate_constant, got err=%v res=%s", err, res.Flatten())
	}
	if _, recErr := RecordGateConstantFact(ctfStore, 0, GateConstantRecord{
		Host:        "edge.lab.local",
		Path:        "/api/v1/upload",
		Status:      403,
		Length:      31,
		BodyHash:    "h1",
		SampleCount: 5,
	}); recErr != nil {
		t.Fatal(recErr)
	}
	res, err = ctfTS.addIntent().Call(t.Context(), json.RawMessage(`{"summary":"Sweep X-Estate-Peer values on https://edge.lab.local/api/v1/other"}`), nil)
	if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "hypothesis_id") {
		t.Fatalf("expected CTF auto-strict rejection for sweep without hypothesis_id after host gate_constant, got err=%v res=%s", err, res.Flatten())
	}
	res, err = ctfTS.addIntent().Call(t.Context(), json.RawMessage(`{"summary":"Inspect https://edge.lab.local/docs"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("expected non-sweep allowed in CTF auto-strict mode, got err=%v res=%s", err, res.Flatten())
	}

	normalTask, err := d.CreateTaskWithOptions("Standard audit", "Audit https://corp.example.test", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(normalTask.ID) })
	normalTS := NewToolSet(d.Exploration(normalTask.ExplorationID), "planner")
	if normalTS.isGateConstantStrict() {
		t.Fatalf("expected normal non-CTF task to stay in shadow mode by default")
	}
	normalTS.SetGateConstantStrict(true)
	if !normalTS.isGateConstantStrict() {
		t.Fatalf("expected per-task SetGateConstantStrict(true) to enable strict mode")
	}
}

func mustCreateExploration(t *testing.T) int64 {
	t.Helper()
	d := testDB(t)
	id, err := d.CreateExploration("gate-constant-test", "test constant gate")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, id)
		_ = d.Close()
	})
	return id
}

func itoa(v int64) string {
	b, _ := json.Marshal(v)
	return string(b)
}

type mockGateTrafficLookup struct {
	calls    int
	status   int
	length   int64
	bodyHash string
	found    bool
	err      error
}

func (m *mockGateTrafficLookup) LatestProbeResponse(host, path string, sinceTS int64) (int, int64, string, bool, error) {
	m.calls++
	return m.status, m.length, m.bodyHash, m.found, m.err
}

func TestGateConstantMultiProbeSkipsLatestProbeResponse(t *testing.T) {
	t.Run("multi_probe_uses_outputChunk_and_never_calls_traffic_lookup", func(t *testing.T) {
		traffic := &mockGateTrafficLookup{
			status:   403,
			length:   31,
			bodyHash: "proxy-const-hash",
			found:    true,
		}
		det := newGateConstantDetector(GateConstantHooks{Traffic: traffic})

		// 5 multi-probe loop runs on the same route sharing startTS, with different per-probe responses (403 vs 200).
		// If LatestProbeResponse were called per probe, both probes would receive the constant 403 proxy response.
		for i := 1; i <= 5; i++ {
			id := "mp" + itoa(int64(i))
			cmd := `{"command":"for v in a` + id + ` b` + id + `; do curl -sk -o /dev/null -w '%{http_code}:%{size_download}\n' -H 'X-Try: '$v https://edge.lab.local/api/login; done"}`
			det.onToolUse(id, "Bash", cmd)
			recs, sweep := det.onToolResultMulti(id, "403:31\n200:120", false)
			if len(recs) > 0 || sweep {
				t.Fatalf("mixed multi-probe responses must not emit gate_constant, got recs=%+v sweep=%v", recs, sweep)
			}
		}
		if traffic.calls != 0 {
			t.Fatalf("expected 0 LatestProbeResponse calls for multi-probe batches, got %d", traffic.calls)
		}

		// Multi-probe loop where all chunks genuinely return identical 403:31 still detects from outputChunk without traffic lookup.
		detConst := newGateConstantDetector(GateConstantHooks{Traffic: traffic})
		var recorded []GateConstantRecord
		for i := 1; i <= 3; i++ {
			id := "mc" + itoa(int64(i))
			cmd := `{"command":"for v in c` + id + ` d` + id + `; do curl -sk -o /dev/null -w '%{http_code}:%{size_download}\n' -H 'X-Try: '$v https://edge.lab.local/api/login; done"}`
			detConst.onToolUse(id, "Bash", cmd)
			recs, _ := detConst.onToolResultMulti(id, "403:31\n403:31", false)
			recorded = append(recorded, recs...)
		}
		if traffic.calls != 0 {
			t.Fatalf("expected 0 LatestProbeResponse calls even on constant multi-probe output, got %d", traffic.calls)
		}
		if len(recorded) != 1 || recorded[0].Status != 403 || recorded[0].Length != 31 {
			t.Fatalf("expected gate_constant from multi-probe outputChunk, got %+v", recorded)
		}
	})

	t.Run("multi_probe_unsplittable_output_never_falls_back_to_traffic_lookup", func(t *testing.T) {
		traffic := &mockGateTrafficLookup{
			status:   403,
			length:   31,
			bodyHash: "proxy-const-hash",
			found:    true,
		}
		det := newGateConstantDetector(GateConstantHooks{Traffic: traffic})
		for i := 1; i <= 5; i++ {
			id := "us" + itoa(int64(i))
			cmd := `{"command":"for v in a` + id + ` b` + id + `; do curl -sk -o /dev/null -w '%{http_code}:%{size_download}\n' -H 'X-Try: '$v https://edge.lab.local/api/login; done"}`
			det.onToolUse(id, "Bash", cmd)
			// Only 1 line for 2 probes -> splitOutputPerProbe returns nil (hasChunk == false).
			recs, sweep := det.onToolResultMulti(id, "403:31", false)
			if len(recs) > 0 || sweep {
				t.Fatalf("unsplittable multi-probe output must not emit gate_constant, got recs=%+v sweep=%v", recs, sweep)
			}
		}
		if traffic.calls != 0 {
			t.Fatalf("expected 0 LatestProbeResponse calls when multi-probe output cannot be split, got %d", traffic.calls)
		}
	})

	t.Run("single_probe_uses_traffic_lookup", func(t *testing.T) {
		traffic := &mockGateTrafficLookup{
			status:   403,
			length:   31,
			bodyHash: "proxy-const-hash",
			found:    true,
		}
		det := newGateConstantDetector(GateConstantHooks{Traffic: traffic})
		var recorded []GateConstantRecord
		for i := 1; i <= 5; i++ {
			id := "sp" + itoa(int64(i))
			cmd := `{"command":"curl -sk -H 'X-Try: ` + id + `' https://edge.lab.local/api/login"}`
			det.onToolUse(id, "Bash", cmd)
			recs, _ := det.onToolResultMulti(id, "body-"+id, false)
			recorded = append(recorded, recs...)
		}
		if traffic.calls != 5 {
			t.Fatalf("expected 5 LatestProbeResponse calls for single-probe commands, got %d", traffic.calls)
		}
		if len(recorded) != 1 || recorded[0].Status != 403 || recorded[0].BodyHash != "proxy-const-hash" {
			t.Fatalf("expected single-probe traffic lookup to record gate_constant, got %+v", recorded)
		}
	})
}

func TestGateConstantLatencyBucketPreventsTimeBasedBlindMisclassification(t *testing.T) {
	t.Run("timing_parser_buckets_and_body_hash_invariance", func(t *testing.T) {
		cases := []struct {
			out        string
			writeOut   bool
			wantStatus int
			wantLen    int64
			wantBucket string
			wantHTTP   bool
		}{
			{"403:31:time_total=0.042", true, 403, 31, latencyBucketFast, true},
			{"403:31:time_total=1.999", true, 403, 31, latencyBucketFast, true},
			{"403:31:time_total=2.000", true, 403, 31, latencyBucketSlow, true},
			{"HTTP/1.1 200 OK\r\n\r\n{\"ok\":true}\n[elapsed 2.1s]", false, 200, 11, latencyBucketSlow, true},
			{"HTTP/1.1 200 OK\r\n\r\n{\"ok\":true}\nelapsed_ms=2500", false, 200, 11, latencyBucketSlow, true},
			{"HTTP/1.1 200 OK\r\n\r\n{\"ok\":true}\nelapsed_ms=450", false, 200, 11, latencyBucketFast, true},
			{`{"status":200,"body":"hello-world","time_total":2.25}`, false, 200, 11, latencyBucketSlow, true},
		}
		for _, tc := range cases {
			st, ln, _, bucket, hasHTTP, tr := parseToolHTTPResponseWithWriteOutAndLatency(tc.out, tc.writeOut)
			if tr || st != tc.wantStatus || ln != tc.wantLen || bucket != tc.wantBucket || hasHTTP != tc.wantHTTP {
				t.Fatalf("parse(%q) = (st=%d ln=%d bucket=%q hasHTTP=%v tr=%v), want (%d %d %q %v false)",
					tc.out, st, ln, bucket, hasHTTP, tr, tc.wantStatus, tc.wantLen, tc.wantBucket, tc.wantHTTP)
			}
		}

		_, ln1, bh1, b1, _, _ := parseToolHTTPResponseWithWriteOutAndLatency("HTTP/1.1 200 OK\r\n\r\n{\"ok\":true}\ntime_total=0.041", false)
		_, ln2, bh2, b2, _, _ := parseToolHTTPResponseWithWriteOutAndLatency("HTTP/1.1 200 OK\r\n\r\n{\"ok\":true}\ntime_total=0.089", false)
		_, ln3, bh3, b3, _, _ := parseToolHTTPResponseWithWriteOutAndLatency("HTTP/1.1 200 OK\r\n\r\n{\"ok\":true}\ntime_total=2.501", false)
		if ln1 != ln2 || bh1 != bh2 || ln1 != ln3 || bh1 != bh3 {
			t.Fatalf("expected timing markers stripped before length/bodyHash: (%d,%s) (%d,%s) (%d,%s)", ln1, bh1, ln2, bh2, ln3, bh3)
		}
		if b1 != latencyBucketFast || b2 != latencyBucketFast || b3 != latencyBucketSlow {
			t.Fatalf("unexpected latency buckets: %q %q %q", b1, b2, b3)
		}
	})

	t.Run("blind_time_based_delay_breaks_constant_streak", func(t *testing.T) {
		det := newGateConstantDetector(GateConstantHooks{})
		timings := []string{"0.04", "0.05", "0.06", "0.04", "2.50", "0.05", "0.04", "0.06"}
		for i, tm := range timings {
			id := "sqli" + itoa(int64(i+1))
			cmd := `{"command":"curl -sk -o /dev/null -w '%{http_code}:%{size_download}:time_total=%{time_total}' 'https://edge.lab.local/search?q=p` + id + `'"}`
			det.onToolUse(id, "Bash", cmd)
			rec, sweep := det.onToolResult(id, "200:42:time_total="+tm, false)
			if rec != nil || sweep {
				t.Fatalf("time-based blind probe %d (time_total=%s) misclassified as constant gate: rec=%+v sweep=%v", i+1, tm, rec, sweep)
			}
		}
	})

	t.Run("single_probe_traffic_lookup_respects_slow_outputChunk_timing", func(t *testing.T) {
		traffic := &mockGateTrafficLookup{
			status:   200,
			length:   42,
			bodyHash: "samehash",
			found:    true,
		}
		det := newGateConstantDetector(GateConstantHooks{Traffic: traffic})
		timings := []string{"0.04s", "0.05s", "0.06s", "0.04s", "3.10s", "0.05s", "0.06s"}
		for i, tm := range timings {
			id := "pt" + itoa(int64(i+1))
			det.onToolUse(id, "Bash", `{"command":"curl -sk 'https://edge.lab.local/search?q=`+id+`'"}`)
			rec, sweep := det.onToolResult(id, "HTTP/1.1 200 OK\r\n\r\nok\nelapsed="+tm, false)
			if rec != nil || sweep {
				t.Fatalf("slow probe %d (elapsed=%s) with proxy lookup misclassified as constant gate: rec=%+v sweep=%v", i+1, tm, rec, sweep)
			}
		}
	})

	t.Run("multi_probe_loop_with_slow_probe_never_records_gate_constant", func(t *testing.T) {
		det := newGateConstantDetector(GateConstantHooks{})
		for i := 1; i <= 5; i++ {
			id := "ml" + itoa(int64(i))
			cmd := `{"command":"for p in fast` + id + ` slow` + id + `; do curl -sk -o /dev/null -w '%{http_code}:%{size_download}:time_total=%{time_total}\n' 'https://edge.lab.local/search?q='$p; done"}`
			det.onToolUse(id, "Bash", cmd)
			recs, sweep := det.onToolResultMulti(id, "200:42:time_total=0.04\n200:42:time_total=3.20", false)
			if len(recs) > 0 || sweep {
				t.Fatalf("multi-probe loop with >=2s blind delay misclassified: recs=%+v sweep=%v", recs, sweep)
			}
		}
	})

	t.Run("sub_2s_jitter_still_records_constant_gate", func(t *testing.T) {
		det := newGateConstantDetector(GateConstantHooks{})
		timings := []string{"0.02", "0.05", "0.11", "0.85", "1.95"}
		var emitted *GateConstantRecord
		for i, tm := range timings {
			id := "fast" + itoa(int64(i+1))
			cmd := `{"command":"curl -sk -o /dev/null -w '%{http_code}:%{size_download}:time_total=%{time_total}' -H 'X-Try: ` + id + `' https://edge.lab.local/api/v1/upload"}`
			det.onToolUse(id, "Bash", cmd)
			rec, _ := det.onToolResult(id, "403:31:time_total="+tm, false)
			if i == len(timings)-1 {
				emitted = rec
			}
		}
		if emitted == nil || emitted.Status != 403 || emitted.Length != 31 || emitted.SampleCount != 5 {
			t.Fatalf("expected 5 sub-2s probes to still record gate_constant, got %+v", emitted)
		}
	})

	t.Run("deferred_webfetch_via_ExecuteExtraTool_is_tracked", func(t *testing.T) {
		det := newGateConstantDetector(GateConstantHooks{})
		var emitted *GateConstantRecord
		for i := 1; i <= 5; i++ {
			id := "dw" + itoa(int64(i))
			det.onToolUse(id, "ExecuteExtraTool", `{"tool_name":"WebFetch","params":{"url":"https://edge.lab.local/api/check?try=`+id+`","method":"GET"}}`)
			rec, _ := det.onToolResult(id, `{"status":403,"body":"forbidden"}`, false)
			if i == 5 {
				emitted = rec
			}
		}
		if emitted == nil || emitted.Host != "edge.lab.local" || emitted.Path != "/api/check" || emitted.SampleCount != 5 {
			t.Fatalf("expected deferred WebFetch probes via ExecuteExtraTool to record gate_constant, got %+v", emitted)
		}
	})
}

func TestGateConstantMethodPathAndParamKeyIsolation(t *testing.T) {
	t.Run("different_methods_and_param_sets_on_same_path_do_not_collide", func(t *testing.T) {
		det := newGateConstantDetector(GateConstantHooks{})
		cmds := []string{
			`{"command":"curl -si https://api.lab.local/api/login"}`,
			`{"command":"curl -si -X POST -d '{\"username\":\"a\",\"password\":\"1\"}' https://api.lab.local/api/login"}`,
			`{"command":"curl -si --request PUT -d '{\"username\":\"b\",\"password\":\"2\"}' https://api.lab.local/api/login"}`,
			`{"command":"curl -si -X POST -d '{\"email\":\"c\",\"otp\":\"3\"}' https://api.lab.local/api/login"}`,
			`{"command":"curl -si -X POST -d 'user=d&token=4' https://api.lab.local/api/login"}`,
			`{"command":"python3 -c \"import requests; requests.patch('https://api.lab.local/api/login', json={'role':'admin'})\""}`,
			`{"command":"curl -si https://api.lab.local/api/login?next=/home"}`,
			`{"command":"curl -si https://api.lab.local/api/login?redirect=/admin"}`,
		}
		for i, cmd := range cmds {
			id := "m" + itoa(int64(i+1))
			det.onToolUse(id, "Bash", cmd)
			rec, sweep := det.onToolResult(id, "HTTP/1.1 403 Forbidden\r\n\r\n{\"error\":\"forbidden\"}", false)
			if rec != nil || sweep {
				t.Fatalf("different method/param set %d (%s) falsely collided into rec=%+v sweep=%v", i+1, cmd, rec, sweep)
			}
		}
	})

	t.Run("graphql_distinct_param_sets_do_not_collide_while_same_params_still_detect", func(t *testing.T) {
		det := newGateConstantDetector(GateConstantHooks{})
		// Alternating query-only vs query+variables+operationName on /graphql must stay isolated.
		for i := 1; i <= 4; i++ {
			idA := "gqa" + itoa(int64(i))
			det.onToolUse(idA, "Bash", `{"command":"curl -si -X POST -d '{\"query\":\"{user(id:`+itoa(int64(i))+`){id}}\"}' https://api.lab.local/graphql"}`)
			if rec, sweep := det.onToolResult(idA, "HTTP/1.1 403 Forbidden\r\n\r\nlocked", false); rec != nil || sweep {
				t.Fatalf("unexpected collision on query-only graphql probe %d", i)
			}
			idB := "gqb" + itoa(int64(i))
			det.onToolUse(idB, "Bash", `{"command":"curl -si -X POST -d '{\"query\":\"{node}\",\"variables\":{\"id\":`+itoa(int64(i))+`}}' https://api.lab.local/graphql"}`)
			if rec, sweep := det.onToolResult(idB, "HTTP/1.1 403 Forbidden\r\n\r\nlocked", false); rec != nil || sweep {
				t.Fatalf("unexpected collision on query+variables graphql probe %d", i)
			}
		}
		// 5th query-only probe hits threshold=5 for (POST, /graphql, "query")!
		det.onToolUse("gqa5", "Bash", `{"command":"curl -si -X POST -d '{\"query\":\"{user(id:5){id}}\"}' https://api.lab.local/graphql"}`)
		rec, sweep := det.onToolResult("gqa5", "HTTP/1.1 403 Forbidden\r\n\r\nlocked", false)
		if rec == nil || sweep || rec.Method != "POST" || rec.Path != "/graphql" || rec.ParamKeys != "query" {
			t.Fatalf("expected 5th same-key POST /graphql probe to emit gate_constant, got rec=%+v sweep=%v", rec, sweep)
		}
	})

	t.Run("normalized_path_groups_trailing_slash_variants", func(t *testing.T) {
		det := newGateConstantDetector(GateConstantHooks{})
		var emitted *GateConstantRecord
		for i := 1; i <= 5; i++ {
			id := "np" + itoa(int64(i))
			p := "/api/login"
			if i%2 == 0 {
				p = "/api/login/"
			}
			det.onToolUse(id, "Bash", `{"command":"curl -si -X POST -d '{\"user\":\"u`+id+`\"}' https://api.lab.local`+p+`"}`)
			rec, _ := det.onToolResult(id, "HTTP/1.1 403 Forbidden\r\n\r\nforbidden", false)
			if i == 5 {
				emitted = rec
			}
		}
		if emitted == nil || emitted.Path != "/api/login" || emitted.Method != "POST" || emitted.ParamKeys != "user" {
			t.Fatalf("expected normalized path /api/login gate_constant, got %+v", emitted)
		}
	})
}

func TestGateConstantRootPathBoundaryMatching(t *testing.T) {
	cases := []struct {
		name string
		text string
		host string
		path string
		want bool
	}{
		{"root_does_not_match_api_url", "Sweep http://127.0.0.1:8080/api/login", "127.0.0.1", "/", false},
		{"root_does_not_match_admin_url", "Probe http://127.0.0.1:8080/admin", "127.0.0.1", "/", false},
		{"root_does_not_match_bare_host_admin", "Probe 127.0.0.1:8080/admin", "127.0.0.1", "/", false},
		{"root_does_not_match_prose_slash_admin", "Check /admin on 127.0.0.1", "127.0.0.1", "/", false},
		{"root_matches_exact_url_slash", "Probe http://127.0.0.1:8080/", "127.0.0.1", "/", true},
		{"root_matches_url_query", "Probe http://127.0.0.1:8080/?q=1", "127.0.0.1", "/", true},
		{"root_matches_url_fragment", "Probe http://127.0.0.1:8080/#top", "127.0.0.1", "/", true},
		{"root_matches_url_no_trailing_slash", "Probe http://127.0.0.1:8080", "127.0.0.1", "/", true},
		{"root_matches_bare_host_slash_eof", "Probe 127.0.0.1:8080/", "127.0.0.1", "/", true},
		{"root_matches_bare_host_slash_space", "Probe 127.0.0.1:8080/ with header", "127.0.0.1", "/", true},
		{"root_matches_bare_host_slash_quote", "Probe '127.0.0.1:8080/'", "127.0.0.1", "/", true},
		{"root_matches_bare_host_slash_query", "Probe 127.0.0.1:8080/?x=1", "127.0.0.1", "/", true},
		{"root_matches_bare_host_slash_hash", "Probe 127.0.0.1:8080/#frag", "127.0.0.1", "/", true},
		{"subpath_does_not_match_deeper_path", "Probe https://edge.lab.local/configuration/index", "edge.lab.local", "/configuration", false},
		{"subpath_matches_exact_url", "Probe https://edge.lab.local/configuration?a=1", "edge.lab.local", "/configuration", true},
		{"other_host_does_not_match", "Probe https://other.lab.local/", "127.0.0.1", "/", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := routeMatchesText(tc.text, tc.host, tc.path); got != tc.want {
				t.Fatalf("routeMatchesText(%q, %q, %q) = %v, want %v", tc.text, tc.host, tc.path, got, tc.want)
			}
		})
	}

	// Verify root gate_constant node does NOT block /api or /admin intents, while blocking / itself.
	rootGateNode := makeStubFactNode(42, map[string]any{
		"subtype":      db.FactSubtypeGateConstant,
		"host":         "127.0.0.1",
		"path":         "/",
		"status":       403,
		"length":       20,
		"body_hash":    "roothash",
		"sample_count": 5,
	})
	if _, err := checkGateConstantIntentWithNodes(intentItem{Summary: "Probe http://127.0.0.1:8080/api/users"}, true, []*db.Node{rootGateNode}); err != nil {
		t.Fatalf("expected /api/users intent allowed despite root / gate_constant, got %v", err)
	}
	if _, err := checkGateConstantIntentWithNodes(intentItem{Summary: "Probe http://127.0.0.1:8080/admin"}, true, []*db.Node{rootGateNode}); err != nil {
		t.Fatalf("expected /admin intent allowed despite root / gate_constant, got %v", err)
	}
	if _, err := checkGateConstantIntentWithNodes(intentItem{Summary: "Probe http://127.0.0.1:8080/"}, true, []*db.Node{rootGateNode}); err == nil || !strings.Contains(err.Error(), "gate_constant") {
		t.Fatalf("expected root / intent blocked by root / gate_constant, got %v", err)
	}
}

type mockLatencyTrafficLookup struct {
	calls     int
	status    int
	length    int64
	bodyHash  string
	latencies []time.Duration
}

func (m *mockLatencyTrafficLookup) LatestProbeResponse(host, path string, sinceTS int64) (int, int64, string, bool, error) {
	return m.status, m.length, m.bodyHash, true, nil
}

func (m *mockLatencyTrafficLookup) LatestProbeResponseWithLatency(host, path string, sinceTS int64) (int, int64, string, time.Duration, bool, error) {
	idx := m.calls
	m.calls++
	var lat time.Duration
	if idx < len(m.latencies) {
		lat = m.latencies[idx]
	}
	return m.status, m.length, m.bodyHash, lat, true, nil
}

func TestGateConstantWallClockAndTrafficLatencyBreakBlindStreak(t *testing.T) {
	t.Run("wall_clock_elapsed_without_curl_w_breaks_streak", func(t *testing.T) {
		now := time.Unix(1700000000, 0)
		det := newGateConstantDetector(GateConstantHooks{})
		det.now = func() time.Time { return now }

		// Delays in seconds: 5th probe takes 5s (e.g. SLEEP(5)) without any stdout timing marker.
		delays := []time.Duration{
			50 * time.Millisecond,
			60 * time.Millisecond,
			40 * time.Millisecond,
			55 * time.Millisecond,
			5 * time.Second,
			45 * time.Millisecond,
			50 * time.Millisecond,
			55 * time.Millisecond,
		}
		for i, d := range delays {
			id := "wc" + itoa(int64(i+1))
			det.onToolUse(id, "Bash", `{"command":"curl -si 'https://edge.lab.local/search?q=p`+id+`'"}`)
			now = now.Add(d)
			rec, sweep := det.onToolResult(id, "HTTP/1.1 200 OK\r\n\r\n{\"ok\":true}", false)
			if rec != nil || sweep {
				t.Fatalf("wall-clock slow probe at step %d broke streak check: rec=%+v sweep=%v", i+1, rec, sweep)
			}
		}

		// Fast wall-clock probes still detect constant 403 gate.
		detFast := newGateConstantDetector(GateConstantHooks{})
		detFast.now = func() time.Time { return now }
		var emitted *GateConstantRecord
		for i := 1; i <= 5; i++ {
			id := "wf" + itoa(int64(i))
			detFast.onToolUse(id, "Bash", `{"command":"curl -si -H 'X-Try: `+id+`' https://edge.lab.local/locked"}`)
			now = now.Add(50 * time.Millisecond)
			rec, _ := detFast.onToolResult(id, "HTTP/1.1 403 Forbidden\r\n\r\nlocked", false)
			if i == 5 {
				emitted = rec
			}
		}
		if emitted == nil || emitted.Status != 403 || emitted.SampleCount != 5 {
			t.Fatalf("expected fast wall-clock probes to still record gate_constant, got %+v", emitted)
		}
	})

	t.Run("traffic_lookup_latency_breaks_streak", func(t *testing.T) {
		traffic := &mockLatencyTrafficLookup{
			status:   200,
			length:   11,
			bodyHash: "const-body-hash",
			latencies: []time.Duration{
				30 * time.Millisecond,
				40 * time.Millisecond,
				35 * time.Millisecond,
				45 * time.Millisecond,
				3200 * time.Millisecond,
				40 * time.Millisecond,
				35 * time.Millisecond,
				40 * time.Millisecond,
			},
		}
		det := newGateConstantDetector(GateConstantHooks{Traffic: traffic})
		for i := 1; i <= 8; i++ {
			id := "tl" + itoa(int64(i))
			det.onToolUse(id, "Bash", `{"command":"curl -sk 'https://edge.lab.local/item?id=`+id+`'"}`)
			rec, sweep := det.onToolResult(id, "ignored stdout", false)
			if rec != nil || sweep {
				t.Fatalf("traffic latency spike at probe %d should prevent gate_constant: rec=%+v sweep=%v", i, rec, sweep)
			}
		}
		if traffic.calls != 8 {
			t.Fatalf("expected 8 LatestProbeResponseWithLatency calls, got %d", traffic.calls)
		}
	})
}

func TestGateConstantWriteOutHashesNonEmptyBodyPart(t *testing.T) {
	// Distinct fixed-length JSON/boolean responses with curl -w must produce distinct hashes
	// and never falsely trigger gate_constant.
	det := newGateConstantDetector(GateConstantHooks{})
	bodies := []string{
		`{"ok":0}` + "\n200:8",
		`{"ok":1}` + "\n200:8",
		`{"ok":2}` + "\n200:8",
		`{"ok":3}` + "\n200:8",
		`{"ok":4}` + "\n200:8",
	}
	var hashes []string
	for i, out := range bodies {
		id := "wo" + itoa(int64(i+1))
		cmd := `{"command":"curl -sk -w '\n%{http_code}:%{size_download}' 'https://edge.lab.local/check?v=` + id + `'"}`
		det.onToolUse(id, "Bash", cmd)
		rec, sweep := det.onToolResult(id, out, false)
		if rec != nil || sweep {
			t.Fatalf("distinct fixed-length -w body %q falsely triggered gate_constant: rec=%+v sweep=%v", out, rec, sweep)
		}
		st, ln, bh, hasHTTP, tr := parseToolHTTPResponseForCommand(cmd, out)
		if tr || !hasHTTP || st != 200 || ln != 8 {
			t.Fatalf("parse(-w %q) = (st=%d ln=%d hasHTTP=%v tr=%v)", out, st, ln, hasHTTP, tr)
		}
		hashes = append(hashes, bh)
	}
	if hashes[0] == hashes[1] || hashes[1] == hashes[2] {
		t.Fatalf("expected distinct body hashes for distinct fixed-length -w bodies, got %v", hashes)
	}

	// Identical non-empty bodyPart across 5 probes still triggers gate_constant.
	detSame := newGateConstantDetector(GateConstantHooks{})
	var emitted *GateConstantRecord
	for i := 1; i <= 5; i++ {
		id := "ws" + itoa(int64(i))
		cmd := `{"command":"curl -sk -w '\n%{http_code}:%{size_download}' 'https://edge.lab.local/check?v=` + id + `'"}`
		detSame.onToolUse(id, "Bash", cmd)
		rec, _ := detSame.onToolResult(id, `{"ok":0}`+"\n200:8", false)
		if i == 5 {
			emitted = rec
		}
	}
	if emitted == nil || emitted.BodyHash != hashes[0] || emitted.Length != 8 {
		t.Fatalf("expected identical -w bodyPart to record bodyPart hash %q, got %+v", hashes[0], emitted)
	}
}

func TestGateConstantInteractiveSweepThresholdAndStrictInitialIntent(t *testing.T) {
	t.Run("interactive_200_400_422_raise_sweep_threshold_by_3", func(t *testing.T) {
		for _, tc := range []struct {
			status int
			line   string
		}{
			{200, "HTTP/1.1 200 OK\r\n\r\n{\"result\":\"none\"}"},
			{400, "HTTP/1.1 400 Bad Request\r\n\r\n{\"error\":\"bad\"}"},
			{422, "HTTP/1.1 422 Unprocessable Entity\r\n\r\n{\"error\":\"invalid\"}"},
		} {
			det := newGateConstantDetector(GateConstantHooks{})
			for i := 1; i <= 11; i++ {
				id := "is" + itoa(int64(tc.status)) + "-" + itoa(int64(i))
				det.onToolUse(id, "Bash", `{"command":"curl -si 'https://edge.lab.local/api/submit?v=`+id+`'"}`)
				rec, sweep := det.onToolResult(id, tc.line, false)
				if i == 5 && rec == nil {
					t.Fatalf("status %d expected gate_constant fact at probe 5", tc.status)
				}
				if i < 11 && sweep {
					t.Fatalf("status %d triggered sweep early at probe %d (want 11)", tc.status, i)
				}
				if i == 11 && !sweep {
					t.Fatalf("status %d did not trigger sweep at probe 11", tc.status)
				}
			}
		}

		// Static auth/not-found gates (401/403/404) still trigger sweep at 8.
		for _, status := range []int{401, 403, 404} {
			det := newGateConstantDetector(GateConstantHooks{})
			for i := 1; i <= 8; i++ {
				id := "sg" + itoa(int64(status)) + "-" + itoa(int64(i))
				det.onToolUse(id, "Bash", `{"command":"curl -si 'https://edge.lab.local/api/secret?v=`+id+`'"}`)
				_, sweep := det.onToolResult(id, "HTTP/1.1 "+itoa(int64(status))+" Gate\r\n\r\nno", false)
				if i < 8 && sweep {
					t.Fatalf("status %d triggered sweep early at probe %d", status, i)
				}
				if i == 8 && !sweep {
					t.Fatalf("status %d did not trigger sweep at probe 8", status)
				}
			}
		}
	})

	t.Run("strict_mode_allows_initial_sweep_before_gate_constant_and_blocks_after_host_gate", func(t *testing.T) {
		initialSweep := intentItem{Summary: "Sweep candidate endpoints on https://edge.lab.local/api/v1/upload"}
		// 1. No gate_constant nodes yet -> allowed even in strict mode without hypothesis_id.
		if _, err := checkGateConstantIntentWithNodes(initialSweep, true, nil); err != nil {
			t.Fatalf("expected initial exploratory sweep allowed without gate_constant, got %v", err)
		}
		unrelatedFact := makeStubFactNode(1, map[string]any{"summary": "Observed nginx banner"})
		if _, err := checkGateConstantIntentWithNodes(initialSweep, true, []*db.Node{unrelatedFact}); err != nil {
			t.Fatalf("expected initial exploratory sweep allowed when only unrelated facts exist, got %v", err)
		}

		// 2. Active gate_constant on edge.lab.local/api/v1/upload exists:
		hostGate := makeStubFactNode(2, map[string]any{
			"subtype":      db.FactSubtypeGateConstant,
			"host":         "edge.lab.local",
			"path":         "/api/v1/upload",
			"status":       403,
			"length":       10,
			"body_hash":    "abc",
			"sample_count": 5,
		})
		// Different host with no active gate_constant -> still allowed!
		otherHostSweep := intentItem{Summary: "Sweep candidate endpoints on https://other.lab.local/api/v1/upload"}
		if _, err := checkGateConstantIntentWithNodes(otherHostSweep, true, []*db.Node{hostGate}); err != nil {
			t.Fatalf("expected sweep on different host without gate_constant allowed, got %v", err)
		}
		// Same host, different route, no hypothesis_id -> rejected requiring hypothesis_id!
		sameHostOtherRoute := intentItem{Summary: "Brute-force candidate tokens on https://edge.lab.local/api/v1/other"}
		if _, err := checkGateConstantIntentWithNodes(sameHostOtherRoute, true, []*db.Node{hostGate}); err == nil || !strings.Contains(err.Error(), "hypothesis_id") {
			t.Fatalf("expected strict sweep without hypothesis_id rejected when host gate_constant exists, got %v", err)
		}
		// Same host, different route, WITH hypothesis_id -> allowed!
		sameHostWithHyp := intentItem{Summary: "Brute-force candidate tokens on https://edge.lab.local/api/v1/other", HypothesisID: json.RawMessage("99")}
		if _, err := checkGateConstantIntentWithNodes(sameHostWithHyp, true, []*db.Node{hostGate}); err != nil {
			t.Fatalf("expected sweep on other route of gated host with hypothesis_id allowed, got %v", err)
		}
	})
}

func TestCaptureRunSessionGracefulSweepWrapUp(t *testing.T) {
	makeProbeBashTool := func() tool.CoreTool {
		return tool.Build(tool.Spec{
			Name:   "Bash",
			Schema: map[string]any{"type": "object", "properties": map[string]any{"command": map[string]any{"type": "string"}}},
			Run: func(context.Context, json.RawMessage, *tool.ToolContext) (tool.Result, error) {
				return tool.Text("HTTP/1.1 403 Forbidden\r\n\r\nlocked"), nil
			},
		})
	}

	t.Run("first_breach_steers_and_preserves_partial_settlement_writes", func(t *testing.T) {
		var mu sync.Mutex
		var turn int
		var sawSteeringPrompt bool
		var savedFacts []string
		var recordedGate []GateConstantRecord

		writeFactTool := tool.Build(tool.Spec{
			Name:   "record_fact",
			Schema: map[string]any{"type": "object", "properties": map[string]any{"summary": map[string]any{"type": "string"}}},
			Run: func(_ context.Context, raw json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
				var in struct {
					Summary string `json:"summary"`
				}
				_ = json.Unmarshal(raw, &in)
				mu.Lock()
				savedFacts = append(savedFacts, in.Summary)
				mu.Unlock()
				return tool.Text(`{"id":101,"status":"recorded"}`), nil
			},
		})

		// Script 8 Bash probes that trigger sweepDetected on turn 8, then check that the
		// wrap-up turn receives sweepWrapUpPrompt and calls record_fact before finishing.
		scripted := &scriptedCaptureProvider{
			fn: func(req llm.CompletionRequest) []llm.StreamEvent {
				mu.Lock()
				defer mu.Unlock()
				turn++
				for _, msg := range req.Messages {
					for _, blk := range msg.Content {
						if strings.Contains(blk.Text, "STEERING WARNING: Value sweep loop detected") {
							sawSteeringPrompt = true
						}
					}
				}
				if turn <= 8 {
					id := "t" + itoa(int64(turn))
					return []llm.StreamEvent{
						{Type: llm.SEToolUseStart, ToolID: id, ToolName: "Bash"},
						{Type: llm.SEToolInputJSON, Text: `{"command":"curl -si -H 'X-Try: ` + id + `' https://edge.lab.local/api/v1/upload"}`},
						{Type: llm.SEMessageDelta, StopReason: "tool_use"},
					}
				}
				if turn == 9 {
					return []llm.StreamEvent{
						{Type: llm.SEToolUseStart, ToolID: "rf1", ToolName: "record_fact"},
						{Type: llm.SEToolInputJSON, Text: `{"summary":"Partial evidence: endpoint requires signed peer cert"}`},
						{Type: llm.SEMessageDelta, StopReason: "tool_use"},
					}
				}
				return []llm.StreamEvent{
					{Type: llm.SETextDelta, Text: "Persisted partial findings after sweep steering."},
					{Type: llm.SEMessageDelta, StopReason: "end_turn"},
				}
			},
		}

		ctx := WithGateConstantHooks(context.Background(), GateConstantHooks{
			RecordGateConstant: func(rec GateConstantRecord) (int64, error) {
				mu.Lock()
				recordedGate = append(recordedGate, rec)
				mu.Unlock()
				return 55, nil
			},
		})

		var activities []db.Activity
		text, reason, err := captureRun(ctx, agentcore.Options{
			Provider:       scripted,
			Tools:          []tool.CoreTool{makeProbeBashTool(), writeFactTool},
			PermissionMode: permission.ModeBypass,
			WorkingDir:     t.TempDir(),
			MaxTurns:       15,
		}, "investigate upload endpoint", func(a db.Activity) {
			mu.Lock()
			activities = append(activities, a)
			mu.Unlock()
		})

		if err != nil {
			t.Fatalf("expected graceful sweep wrap-up to succeed without error, got err=%v", err)
		}
		if reason != harness.ReasonMaxTurns {
			t.Fatalf("expected graceful sweep wrap-up reason=ReasonMaxTurns, got %v", reason)
		}
		if !sawSteeringPrompt {
			t.Fatal("expected wrap-up prompt to inject STEERING WARNING into session")
		}
		if len(savedFacts) != 1 || !strings.Contains(savedFacts[0], "Partial evidence") {
			t.Fatalf("expected partial fact persisted during wrap-up, got %v", savedFacts)
		}
		if len(recordedGate) != 1 || recordedGate[0].SampleCount != 5 {
			t.Fatalf("expected gate_constant fact recorded at 5 probes, got %+v", recordedGate)
		}
		if !strings.Contains(text, "Persisted partial findings") {
			t.Fatalf("unexpected finalText=%q", text)
		}
		var resultCount int
		for _, a := range activities {
			if a.Kind == "result" {
				resultCount++
				if a.IsError {
					t.Fatalf("expected non-error result activity after successful wrap-up, got %+v", a)
				}
			}
		}
		if resultCount != 1 {
			t.Fatalf("expected exactly 1 result activity, got %d", resultCount)
		}
	})

	t.Run("hard_cancels_with_ErrSweepLoopDetected_when_wrapup_ignores_steering", func(t *testing.T) {
		var mu sync.Mutex
		var turn int
		scripted := &scriptedCaptureProvider{
			fn: func(req llm.CompletionRequest) []llm.StreamEvent {
				mu.Lock()
				defer mu.Unlock()
				turn++
				id := "h" + itoa(int64(turn))
				return []llm.StreamEvent{
					{Type: llm.SEToolUseStart, ToolID: id, ToolName: "Bash"},
					{Type: llm.SEToolInputJSON, Text: `{"command":"curl -si -H 'X-Try: ` + id + `' https://edge.lab.local/api/v1/upload"}`},
					{Type: llm.SEMessageDelta, StopReason: "tool_use"},
				}
			},
		}

		_, _, err := captureRun(context.Background(), agentcore.Options{
			Provider:       scripted,
			Tools:          []tool.CoreTool{makeProbeBashTool()},
			PermissionMode: permission.ModeBypass,
			WorkingDir:     t.TempDir(),
			MaxTurns:       20,
		}, "investigate upload endpoint", nil)
		if !errors.Is(err, ErrSweepLoopDetected) {
			t.Fatalf("expected ErrSweepLoopDetected when wrap-up continues sweeping, got %v", err)
		}
	})
}

type scriptedCaptureProvider struct {
	fn func(llm.CompletionRequest) []llm.StreamEvent
}

func (p *scriptedCaptureProvider) Stream(_ context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		for _, ev := range p.fn(req) {
			if !yield(ev, nil) {
				return
			}
		}
	}
}

func (p *scriptedCaptureProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	acc := llm.NewAccumulator()
	for ev, err := range p.Stream(ctx, req) {
		if err != nil {
			return llm.Message{}, "", llm.Usage{}, err
		}
		acc.Add(ev)
	}
	return acc.Message(), acc.StopReason, acc.Usage, nil
}
