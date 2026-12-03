package agent

import (
	"context"
	"fmt"
	"log/slog"
	"math"
	"os"
	"sort"
	"strconv"
	"strings"
	"unicode"

	actool "github.com/Autumn-27/norma/tool"
)

// Tool RAG: a lexical PROJECTION of an agent's already-bound tool list. It runs in
// AugmentTools after ToolResolve (binding + enabled filters), so it only ever
// removes tools from that list: it cannot add an unbound or disabled tool, never
// rewrites a description or schema, and never reads the database. Off by default.

const (
	toolRAGEnv        = "ARTEX_TOOL_RAG"      // "1"/"true"/"on"/"yes" enables; anything else (incl. unset) = off
	toolRAGTopKEnv    = "ARTEX_TOOL_RAG_TOPK" // non-core tools kept; default toolRAGDefaultK
	toolRAGDefaultK   = 12
	toolRAGMinCatalog = 20 // smaller catalogs are passed through whole
)

// toolRAGCore is always kept when bound and never counts against k.
var toolRAGCore = map[string]bool{
	"record_fact": true, "insert_assets": true, "report_finding": true, "list_findings": true,
	"graph_overview": true, "node_detail": true, "add_intent": true, "steer_work": true, "kill_work": true,
	"ask_operator": true, "prove_goal": true, "goal_met": true, "list_assets": true, "lease_status": true, "wait_for_lease": true, "task_brief": true,
	"upsert_hypothesis": true, "record_capability": true, "record_coverage": true, "expand_digest": true, "get_worker_trace": true,
	"list_facts": true, "list_goals": true, "list_untested_assets": true, "ingest_scan_output": true, "ingest_bbot": true,
	"traffic_search": true, "traffic_get": true, "save_task_credential": true, "list_task_credentials": true,
}

var toolRAGSynonymGroups = [][]string{
	{"sqli", "sql", "sqlinjection"},
	{"idor", "bola", "authorization", "authz"},
	{"xss", "script", "scripting"},
	{"ssrf", "redirect", "fetch"},
	{"recon", "nmap", "httpx", "nuclei", "bbot", "subfinder", "ffuf"},
	{"jwt", "token", "auth", "oauth", "session"},
	{"rce", "exec", "command", "shell"},
	{"lfi", "traversal", "path"},
	{"xxe", "xml"},
	{"csrf", "xsrf"},
	{"graphql", "gql"},
	{"web3", "solidity", "evm", "defi", "vault", "erc4626", "oracle", "flashloan", "bridge", "governance", "reentrancy"},
	{"ad", "kerberos", "ldap", "smb", "cert", "adcs", "bloodhound"},
	{"smuggling", "h2c", "cache", "desync", "clte", "tecl"},
	{"ssti", "template", "csti"},
	{"race", "toctou", "singlepacket", "lastbytesync"},
	{"fuzz", "fuzzing", "crash", "panic", "seed", "coverage", "invariant"},
	{"deserialize", "deserialization", "protobuf", "rlp"},
}

var toolRAGSynonyms = buildSynonymMap(toolRAGSynonymGroups)

func buildSynonymMap(groups [][]string) map[string][]string {
	seen := map[string]map[string]bool{}
	for _, grp := range groups {
		for _, raw := range grp {
			term := strings.ToLower(strings.TrimSpace(raw))
			if term == "" {
				continue
			}
			if seen[term] == nil {
				seen[term] = map[string]bool{}
			}
			for _, otherRaw := range grp {
				other := strings.ToLower(strings.TrimSpace(otherRaw))
				if other != "" && other != term {
					seen[term][other] = true
				}
			}
		}
	}
	out := make(map[string][]string, len(seen))
	for term, peers := range seen {
		list := make([]string, 0, len(peers))
		for p := range peers {
			list = append(list, p)
		}
		sort.Strings(list)
		out[term] = list
	}
	return out
}

// expandQueryTokens returns weighted query terms: direct tokens get weight 1.0
// and security-domain synonyms get weight 0.5 so exact matches strictly outrank
// synonym-only matches while preserving full bidirectional recall.
func expandQueryTokens(tokens []string) map[string]float64 {
	weights := make(map[string]float64, len(tokens))
	for _, tok := range tokens {
		weights[tok] = 1.0
		for _, syn := range toolRAGSynonyms[tok] {
			if weights[syn] < 0.5 {
				weights[syn] = 0.5
			}
		}
	}
	return weights
}

type toolQueryKey struct{}

// WithToolQuery attaches the retrieval query (goal + current intent/round summary)
// read by AugmentTools. No query = no projection.
func WithToolQuery(ctx context.Context, q string) context.Context {
	return context.WithValue(ctx, toolQueryKey{}, q)
}

// ToolScorer returns one relevance score per tool (same order as tools); higher is
// more relevant. It must be pure: no network, no database.
type ToolScorer func(query string, tools []actool.CoreTool) ([]float64, error)

// projectTools keeps the tools in keep (core / harness / deferred names) plus the
// k best-scoring other tools, preserving the input order. It falls back to the full
// list (projected=false) on an empty query, a catalog under toolRAGMinCatalog, or a
// scorer error.
func projectTools(query string, tools []actool.CoreTool, keep map[string]bool, k int, score ToolScorer) (out []actool.CoreTool, projected bool, err error) {
	if strings.TrimSpace(query) == "" || len(tools) < toolRAGMinCatalog {
		return tools, false, nil
	}
	var cands []actool.CoreTool
	for _, t := range tools {
		if !keep[t.Name()] {
			cands = append(cands, t)
		}
	}
	ranked, err := rankTools(query, cands, score)
	if err != nil {
		return tools, false, err
	}
	sel := map[string]bool{}
	for i := 0; i < len(ranked) && i < k; i++ {
		sel[ranked[i].Name()] = true
	}
	for _, t := range tools {
		if keep[t.Name()] || sel[t.Name()] {
			out = append(out, t)
		}
	}
	return out, true, nil
}

// rankTools orders tools by score descending, ties broken by name ascending.
func rankTools(query string, tools []actool.CoreTool, score ToolScorer) ([]actool.CoreTool, error) {
	scores, err := score(query, tools)
	if err == nil && len(scores) != len(tools) {
		err = fmt.Errorf("scorer returned %d scores for %d tools", len(scores), len(tools))
	}
	if err != nil {
		return nil, err
	}
	idx := make([]int, len(tools))
	for i := range idx {
		idx[i] = i
	}
	sort.SliceStable(idx, func(a, b int) bool {
		if sa, sb := scores[idx[a]], scores[idx[b]]; sa != sb {
			return sa > sb
		}
		return tools[idx[a]].Name() < tools[idx[b]].Name()
	})
	out := make([]actool.CoreTool, len(idx))
	for i, j := range idx {
		out[i] = tools[j]
	}
	return out, nil
}

// bm25Score is the default ToolScorer: Okapi BM25 (k1=1.2, b=0.75) over each tool's
// name + description + parameter names, IDF computed across the candidate set.
func bm25Score(query string, tools []actool.CoreTool) ([]float64, error) {
	const k1, b = 1.2, 0.75
	docs := make([]map[string]int, len(tools))
	lens := make([]float64, len(tools))
	df := map[string]int{}
	var total float64
	for i, t := range tools {
		text := t.Name() + " " + t.Description()
		if props, ok := t.InputSchema()["properties"].(map[string]any); ok {
			for p := range props {
				text += " " + p
			}
		}
		tf := map[string]int{}
		for _, w := range tokenize(text) {
			tf[w]++
			lens[i]++
		}
		for w := range tf {
			df[w]++
		}
		docs[i], total = tf, total+lens[i]
	}
	scores := make([]float64, len(tools))
	n := float64(len(tools))
	avg := math.Max(total/math.Max(n, 1), 1)
	qWeights := expandQueryTokens(tokenize(query))
	qTerms := make([]string, 0, len(qWeights))
	for q := range qWeights {
		qTerms = append(qTerms, q)
	}
	sort.Strings(qTerms)
	for _, q := range qTerms {
		if df[q] == 0 {
			continue
		}
		w := qWeights[q]
		idf := math.Log(1 + (n-float64(df[q])+0.5)/(float64(df[q])+0.5))
		for i, tf := range docs {
			if f := float64(tf[q]); f > 0 {
				scores[i] += w * idf * f * (k1 + 1) / (f + k1*(1-b+b*lens[i]/avg))
			}
		}
	}
	return scores, nil
}

// tokenize lowercases and splits on non-alphanumerics ("sql_injection" → sql, injection).
func tokenize(s string) []string {
	return strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r)
	})
}

// toolRAGKeep: names never hidden by the projection — the core set, the harness
// tools every agent relies on (file/shell tools, interactive shell, Skill
// meta-tool), and deferred tools (schemas already withheld; dropping them would
// desync the deferred block and the skill unlock gate).
func toolRAGKeep(deferred []string) map[string]bool {
	keep := map[string]bool{"Skill": true}
	for n := range toolRAGCore {
		keep[n] = true
	}
	for _, t := range append(actool.DefaultTools(), actool.ShellSessionTools()...) {
		keep[t.Name()] = true
	}
	for _, n := range deferred {
		keep[n] = true
	}
	return keep
}

// applyToolRAG is the AugmentTools hook. Off unless ARTEX_TOOL_RAG is enabled.
func applyToolRAG(ctx context.Context, agentKey string, tools []actool.CoreTool, deferred []string, score ToolScorer) []actool.CoreTool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(toolRAGEnv))) {
	case "1", "true", "on", "yes":
	default:
		return tools
	}
	k, kerr := strconv.Atoi(strings.TrimSpace(os.Getenv(toolRAGTopKEnv)))
	if kerr != nil || k <= 0 {
		k = toolRAGDefaultK
	}
	query, _ := ctx.Value(toolQueryKey{}).(string)
	out, projected, err := projectTools(query, tools, toolRAGKeep(deferred), k, score)
	if err != nil {
		slog.Warn("[tool-rag] scoring failed, using full catalog", "agent", agentKey, "tools", len(tools), "err", err)
	} else if !projected {
		slog.Info("[tool-rag] using full catalog (empty query or under threshold)", "agent", agentKey, "tools", len(tools), "min_catalog", toolRAGMinCatalog)
	} else {
		names := make([]string, len(out))
		for i, t := range out {
			names[i] = t.Name()
		}
		slog.Info("[tool-rag] selected tools", "agent", agentKey, "selected", len(out), "total", len(tools), "names", strings.Join(names, ", "))
	}
	return out
}
