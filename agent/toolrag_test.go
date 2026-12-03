package agent

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

func ragTool(name, desc string, params ...string) actool.CoreTool {
	props := map[string]any{}
	for _, p := range params {
		props[p] = map[string]any{"type": "string"}
	}
	return actool.Build(actool.Spec{Name: name, Description: desc, Schema: map[string]any{"type": "object", "properties": props}})
}

// ragCatalog: two core tools, three meaningful fixtures, and filler up to n tools.
func ragCatalog(n int) []actool.CoreTool {
	tools := []actool.CoreTool{
		ragTool("record_fact", "Record a fact"),
		ragTool("port_scan", "Scan TCP ports on a host, nmap-like service discovery", "host", "ports"),
		ragTool("sqli_probe", "Probe web parameters for SQL injection", "url", "param"),
		ragTool("http_request", "Send an HTTP request to a web endpoint", "url", "method"),
		ragTool("list_assets", "List assets"),
	}
	for i := len(tools); i < n; i++ {
		tools = append(tools, ragTool(fmt.Sprintf("filler_%02d", i), "Unrelated helper"))
	}
	return tools
}

func ragNames(tools []actool.CoreTool) (out []string) {
	for _, t := range tools {
		out = append(out, t.Name())
	}
	return out
}

const ragQuery = "Find SQL injection in the web login form"

func TestToolRAGRanksInjectionAboveScan(t *testing.T) {
	ranked, err := rankTools(ragQuery, ragCatalog(5), bm25Score)
	if err != nil {
		t.Fatal(err)
	}
	n := ragNames(ranked)
	if scan := slices.Index(n, "port_scan"); slices.Index(n, "sqli_probe") > scan || slices.Index(n, "http_request") > scan {
		t.Fatalf("ranking = %v, want sqli_probe and http_request above port_scan", n)
	}
	if n[0] != "sqli_probe" {
		t.Fatalf("top = %s, want sqli_probe", n[0])
	}
}

func TestToolRAGCoreKeptAndKRespected(t *testing.T) {
	keep := toolRAGKeep(nil)
	for _, k := range []int{1, 3} {
		out, projected, err := projectTools(ragQuery, ragCatalog(25), keep, k, bm25Score)
		if err != nil || !projected {
			t.Fatalf("k=%d: projected=%v err=%v", k, projected, err)
		}
		n := ragNames(out)
		if !slices.Contains(n, "record_fact") || !slices.Contains(n, "list_assets") {
			t.Fatalf("k=%d: core tool hidden: %v", k, n)
		}
		if slices.Contains(n, "goal_met") {
			t.Fatalf("k=%d: unbound core tool added: %v", k, n)
		}
		if nonCore := len(out) - 2; nonCore > k {
			t.Fatalf("k=%d: %d non-core tools selected: %v", k, nonCore, n)
		}
		if !slices.Contains(n, "sqli_probe") {
			t.Fatalf("k=%d: best match missing: %v", k, n)
		}
	}
}

// The projection runs after ToolResolve, so a tool the binding/enabled filter
// dropped is never selected even when it is the best lexical match.
func TestToolRAGNeverSelectsUnboundOrDisabled(t *testing.T) {
	oldResolve, oldAugment, oldPolicy := ToolResolve(), ToolAugment(), FindingTrafficBindingEnabled()
	t.Cleanup(func() {
		SetToolResolve(oldResolve)
		SetToolAugment(oldAugment)
		SetFindingTrafficBindingEnabled(oldPolicy)
	})
	SetToolAugment(nil)
	SetFindingTrafficBindingEnabled(nil)
	t.Setenv(toolRAGEnv, "on")
	t.Setenv(toolRAGTopKEnv, "2")
	SetToolResolve(func(_ context.Context, _ string, in []actool.CoreTool) []actool.CoreTool {
		var out []actool.CoreTool
		for _, tool := range in {
			if tool.Name() != "sql_injection_exploit" {
				out = append(out, tool)
			}
		}
		return out
	})
	base := append(ragCatalog(25), ragTool("sql_injection_exploit", "Exploit SQL injection in web login form", "url"))
	out, _, cleanup := AugmentTools(WithToolQuery(t.Context(), ragQuery), "worker", base)
	defer cleanup()
	n := ragNames(out)
	if slices.Contains(n, "sql_injection_exploit") {
		t.Fatalf("unbound tool selected: %v", n)
	}
	if len(out) != 4 || !slices.Contains(n, "sqli_probe") {
		t.Fatalf("got %v, want 2 core + top 2", n)
	}
}

func TestToolRAGFallbacks(t *testing.T) {
	keep := toolRAGKeep(nil)
	failing := func(string, []actool.CoreTool) ([]float64, error) { return nil, errors.New("boom") }
	for name, c := range map[string]struct {
		query string
		n     int
		score ToolScorer
	}{"empty query": {"  ", 25, bm25Score}, "catalog under 20": {ragQuery, 19, bm25Score}, "scoring error": {ragQuery, 25, failing}} {
		in := ragCatalog(c.n)
		out, projected, err := projectTools(c.query, in, keep, 1, c.score)
		if projected || (err != nil) != (name == "scoring error") || !slices.Equal(ragNames(out), ragNames(in)) {
			t.Errorf("%s: projected=%v err=%v out=%v", name, projected, err, ragNames(out))
		}
	}
}

func TestToolRAGDeterministic(t *testing.T) {
	keep := toolRAGKeep(nil)
	// "zzz" matches nothing: every candidate ties at 0 and the name tie-break decides.
	for _, q := range []string{ragQuery, "zzz"} {
		first, _, _ := projectTools(q, ragCatalog(30), keep, 4, bm25Score)
		for i := 0; i < 20; i++ {
			again, _, _ := projectTools(q, ragCatalog(30), keep, 4, bm25Score)
			if !slices.Equal(ragNames(first), ragNames(again)) {
				t.Fatalf("%q: run %d = %v, want %v", q, i, ragNames(again), ragNames(first))
			}
		}
	}
	ranked, _ := rankTools("zzz", ragCatalog(8), bm25Score)
	if n := ragNames(ranked); !slices.IsSorted(n) {
		t.Fatalf("ties not ordered by name: %v", n)
	}
}

// Pins the keep set beyond the core list: harness tools, Skill and deferred names
// are never hidden, even when the query matches something else.
func TestToolRAGKeepsHarnessSkillAndDeferred(t *testing.T) {
	in := append(ragCatalog(15), actool.DefaultTools()...)
	in = append(in, ragTool("Skill", "Load a skill"), ragTool("mcp__srv__crawl", "Crawl pages"))
	out, projected, err := projectTools(ragQuery, in, toolRAGKeep([]string{"mcp__srv__crawl"}), 1, bm25Score)
	if err != nil || !projected || len(in) <= 20 {
		t.Fatalf("projected=%v err=%v n=%d", projected, err, len(in))
	}
	n := ragNames(out)
	for _, want := range append(ragNames(actool.DefaultTools()), "Skill", "mcp__srv__crawl", "sqli_probe") {
		if !slices.Contains(n, want) {
			t.Fatalf("%s hidden: %v", want, n)
		}
	}
	if slices.Contains(n, "http_request") {
		t.Fatalf("k=1 exceeded: %v", n)
	}
}

func TestToolRAGCoreIncludesCriticalPlannerAndWorkerTools(t *testing.T) {
	addedCore := []string{
		"kill_work",
		"upsert_hypothesis",
		"record_capability",
		"record_coverage",
		"expand_digest",
		"get_worker_trace",
		"list_facts",
		"list_goals",
		"list_untested_assets",
		"ingest_scan_output",
		"ingest_bbot",
		"traffic_search",
		"traffic_get",
		"save_task_credential",
		"list_task_credentials",
	}

	var catalog []actool.CoreTool
	for _, name := range addedCore {
		catalog = append(catalog, ragTool(name, "Core graph or verification helper"))
	}
	for i := 0; i < 10; i++ {
		catalog = append(catalog, ragTool(fmt.Sprintf("extra_tool_%02d", i), "Unrelated optional scanner"))
	}

	out, projected, err := projectTools("zzz unrelated query", catalog, toolRAGKeep(nil), 1, bm25Score)
	if err != nil || !projected {
		t.Fatalf("projected=%v err=%v", projected, err)
	}
	got := ragNames(out)
	for _, want := range addedCore {
		if !slices.Contains(got, want) {
			t.Fatalf("core tool %q was hidden by Tool RAG: %v", want, got)
		}
	}
	if len(out) != len(addedCore)+1 {
		t.Fatalf("got %d tools (%v), want %d (%d core + 1 non-core)", len(out), got, len(addedCore)+1, len(addedCore))
	}
	if slices.Contains(got, "goal_met") {
		t.Fatalf("unbound core tool goal_met added: %v", got)
	}

	oldResolve, oldAugment, oldPolicy := ToolResolve(), ToolAugment(), FindingTrafficBindingEnabled()
	t.Cleanup(func() {
		SetToolResolve(oldResolve)
		SetToolAugment(oldAugment)
		SetFindingTrafficBindingEnabled(oldPolicy)
	})
	SetToolResolve(nil)
	SetToolAugment(nil)
	SetFindingTrafficBindingEnabled(nil)
	t.Setenv(toolRAGEnv, "on")
	t.Setenv(toolRAGTopKEnv, "1")

	augOut, _, cleanup := AugmentTools(WithToolQuery(t.Context(), "zzz unrelated query"), "planner", catalog)
	defer cleanup()
	augNames := ragNames(augOut)
	for _, want := range addedCore {
		if !slices.Contains(augNames, want) {
			t.Fatalf("AugmentTools hid core tool %q: %v", want, augNames)
		}
	}
	if len(augOut) != len(addedCore)+1 {
		t.Fatalf("AugmentTools got %d tools (%v), want %d", len(augOut), augNames, len(addedCore)+1)
	}
}

func TestToolRAGSynonymExpansion(t *testing.T) {
	catalog := []actool.CoreTool{
		ragTool("sql_tester", "Test database queries for sql vulnerabilities", "url"),
		ragTool("sqli_prober", "Probe sqli payloads on endpoint parameters", "url"),
		ragTool("idor_scanner", "Check idor across object identifiers", "id"),
		ragTool("authz_checker", "Verify authorization rules on endpoints", "role"),
		ragTool("script_injector", "Inject script payloads in DOM sinks", "param"),
		ragTool("xss_verifier", "Verify xss findings in browser", "url"),
		ragTool("redirect_probe", "Test open redirect behavior", "next"),
		ragTool("url_fetcher", "Server side fetch helper for remote URLs", "url"),
		ragTool("nmap_runner", "Run nmap port and service discovery", "host"),
		ragTool("httpx_prober", "Run httpx web probing", "target"),
		ragTool("nuclei_scanner", "Execute nuclei templates", "target"),
		ragTool("recon_mapper", "Map attack surface during recon", "domain"),
		ragTool("token_decoder", "Decode bearer token claims", "value"),
		ragTool("auth_checker", "Inspect auth headers and sessions", "header"),
		ragTool("jwt_inspector", "Validate jwt signature and claims", "jwt"),
	}
	for i := len(catalog); i < 25; i++ {
		catalog = append(catalog, ragTool(fmt.Sprintf("filler_%02d", i), "Unrelated utility"))
	}

	cases := []struct {
		name  string
		query string
		k     int
		want  []string
	}{
		{name: "sqli matches sql", query: "sqli", k: 2, want: []string{"sqli_prober", "sql_tester"}},
		{name: "sql matches sqli", query: "sql", k: 2, want: []string{"sql_tester", "sqli_prober"}},
		{name: "bola matches idor and authorization", query: "bola", k: 2, want: []string{"idor_scanner", "authz_checker"}},
		{name: "xss matches script", query: "xss", k: 2, want: []string{"xss_verifier", "script_injector"}},
		{name: "script matches xss", query: "script", k: 2, want: []string{"script_injector", "xss_verifier"}},
		{name: "ssrf matches redirect and fetch", query: "ssrf", k: 2, want: []string{"redirect_probe", "url_fetcher"}},
		{name: "recon matches nmap httpx nuclei", query: "recon", k: 4, want: []string{"recon_mapper", "nmap_runner", "httpx_prober", "nuclei_scanner"}},
		{name: "nuclei matches recon", query: "nuclei", k: 4, want: []string{"nuclei_scanner", "recon_mapper"}},
		{name: "jwt matches token and auth", query: "jwt", k: 3, want: []string{"jwt_inspector", "token_decoder", "auth_checker"}},
	}

	keep := toolRAGKeep(nil)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, projected, err := projectTools(tc.query, catalog, keep, tc.k, bm25Score)
			if err != nil || !projected {
				t.Fatalf("projected=%v err=%v", projected, err)
			}
			got := ragNames(out)
			for _, w := range tc.want {
				if !slices.Contains(got, w) {
					t.Fatalf("query %q: missing %q in projected tools %v", tc.query, w, got)
				}
			}
		})
	}

	// Exact match must strictly outrank synonym-only match when descriptions have equal token lengths.
	tieCheck := []actool.CoreTool{
		ragTool("sql_runner", "Check database queries"),
		ragTool("sqli_runner", "Check database queries"),
	}
	ranked, err := rankTools("sqli", tieCheck, bm25Score)
	if err != nil {
		t.Fatal(err)
	}
	if got := ragNames(ranked); got[0] != "sqli_runner" || got[1] != "sql_runner" {
		t.Fatalf("exact match did not outrank synonym: %v", got)
	}
}
