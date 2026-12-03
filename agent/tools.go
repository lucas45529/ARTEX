package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/norma/llm"
	acperm "github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

var servesGoalSuffixRe = regexp.MustCompile(`(?i)[\s,;:\-—\(\[]*\bserves\s+(?:the\s+task\s+goal|goal\s*#?\s*\d+)\s*[\)\].!?;,]*\s*$`)

// stripServesGoalSuffix removes trailing "serves goal #N" / "serves the task goal"
// annotations appended by the planner so direction matching compares the core intent.
func stripServesGoalSuffix(s string) string {
	cur := strings.TrimSpace(s)
	for cur != "" {
		next := strings.TrimSpace(servesGoalSuffixRe.ReplaceAllString(cur, ""))
		if next == cur {
			break
		}
		cur = next
	}
	if cur == "" {
		return strings.TrimSpace(s)
	}
	return cur
}

// compactIntents distills intents to {id, summary, state, asset_ids, parents,
// yields} so the planner sees both the direction and its LINEAGE — parents (the
// upstream nodes it derived from: facts/intents/findings) and yields (the facts/
// findings it produced) — without pulling full payloads. parentsOf/yieldsOf are
// built from the exploration edges in graph_overview.
// normalizeDirection fingerprints an intent summary for stagnation and dedup detection:
// strips trailing "serves goal #N" tags, case-folds, collapses digits to '#', and
// normalizes whitespace. Two intents aimed at the same thing with different
// IDs/counts/URLs or goal tags fingerprint the same.
func normalizeDirection(summary string) string {
	var b strings.Builder
	digit := false
	for _, r := range strings.ToLower(strings.Join(strings.Fields(stripServesGoalSuffix(summary)), " ")) {
		if r >= '0' && r <= '9' {
			if !digit {
				b.WriteByte('#')
			}
			digit = true
			continue
		}
		digit = false
		b.WriteRune(r)
	}
	return b.String()
}

func anyToInt64(v any) int64 {
	switch x := v.(type) {
	case float64:
		if x > 0 {
			return int64(x)
		}
	case int64:
		if x > 0 {
			return x
		}
	case int:
		if x > 0 {
			return int64(x)
		}
	case string:
		if n, err := strconv.ParseInt(strings.TrimSpace(x), 10, 64); err == nil && n > 0 {
			return n
		}
	case json.Number:
		if n, err := x.Int64(); err == nil && n > 0 {
			return n
		}
	}
	return 0
}

func addAssetIDsFromAny(dst map[int64]bool, raw any) {
	switch xs := raw.(type) {
	case []int64:
		for _, id := range xs {
			if id > 0 {
				dst[id] = true
			}
		}
	case []any:
		for _, item := range xs {
			if id := anyToInt64(item); id > 0 {
				dst[id] = true
			}
		}
	default:
		if id := anyToInt64(raw); id > 0 {
			dst[id] = true
		}
	}
}

func nodeAssetIDSet(n *db.Node, payload map[string]any, extraAnchors []int64) map[int64]bool {
	out := map[int64]bool{}
	if n != nil {
		for _, id := range n.Anchors {
			if id > 0 {
				out[id] = true
			}
		}
	}
	for _, id := range extraAnchors {
		if id > 0 {
			out[id] = true
		}
	}
	for _, key := range []string{"asset_ids", "target_ids", "target_id"} {
		if v, ok := payload[key]; ok && v != nil {
			addAssetIDsFromAny(out, v)
		}
	}
	return out
}

func setsOverlap(a, b map[int64]bool) bool {
	if len(a) == 0 || len(b) == 0 {
		return false
	}
	for id := range a {
		if b[id] {
			return true
		}
	}
	return false
}

func assetsMatchOrBothEmpty(a, b map[int64]bool) bool {
	if len(a) == 0 && len(b) == 0 {
		return true
	}
	return setsOverlap(a, b)
}

func findDuplicateIntent(intents []*db.Node, anchorMap map[int64][]int64, summary string, anchors []int64, reopenReason, newEvidence string) *db.Node {
	if strings.TrimSpace(reopenReason) != "" || strings.TrimSpace(newEvidence) != "" {
		return nil
	}
	candDir := normalizeDirection(summary)
	if candDir == "" {
		return nil
	}
	candAssets := map[int64]bool{}
	for _, id := range anchors {
		if id > 0 {
			candAssets[id] = true
		}
	}
	for _, n := range intents {
		if n == nil || (n.State != "open" && n.State != "running") {
			continue
		}
		var p map[string]any
		_ = json.Unmarshal(n.Payload, &p)
		summ, _ := p["summary"].(string)
		existDir := normalizeDirection(summ)
		if existDir == "" || existDir != candDir {
			continue
		}
		existAssets := nodeAssetIDSet(n, p, anchorMap[n.ID])
		if assetsMatchOrBothEmpty(candAssets, existAssets) {
			return n
		}
	}
	return nil
}

func stringSlicesOverlap(a, b []string) bool {
	if len(a) == 0 || len(b) == 0 {
		return false
	}
	set := make(map[string]bool, len(a))
	for _, s := range a {
		set[s] = true
	}
	for _, s := range b {
		if set[s] {
			return true
		}
	}
	return false
}

func findingMatchesDirection(fp, dSummary string, firstID int64, intentIDs, dAssets map[int64]bool, f *db.Node, factFrom map[int64]int64) bool {
	if f == nil || f.ID <= firstID {
		return false
	}
	var p map[string]any
	_ = json.Unmarshal(f.Payload, &p)
	if factFrom != nil {
		if srcIntent := factFrom[f.ID]; srcIntent > 0 && intentIDs[srcIntent] {
			return true
		}
	}
	for _, k := range []string{"intent_id", "from_intent"} {
		if srcIntent := anyToInt64(p[k]); srcIntent > 0 && intentIDs[srcIntent] {
			return true
		}
	}
	fAssets := nodeAssetIDSet(f, p, nil)
	fDirRaw, _ := p["direction"].(string)
	fDir := normalizeDirection(fDirRaw)
	fSummary, _ := p["summary"].(string)
	dHosts := extractDiscoveryClaimHosts(dSummary)
	fHosts := extractDiscoveryClaimHosts(fSummary)

	if len(dAssets) > 0 && len(fAssets) > 0 {
		return setsOverlap(dAssets, fAssets)
	}
	if len(dAssets) > 0 || len(fAssets) > 0 {
		if fDir != "" && fDir == fp {
			return true
		}
		if len(dHosts) > 0 && len(fHosts) > 0 && stringSlicesOverlap(dHosts, fHosts) {
			return true
		}
		return false
	}
	if fDir != "" && fDir != fp {
		return false
	}
	if len(dHosts) > 0 && len(fHosts) > 0 && !stringSlicesOverlap(dHosts, fHosts) {
		return false
	}
	return true
}

// detectStagnation (ouroboros take, #99) flags directions whose normalized
// summary repeats stagnationMinRepeats times among finished intents while no
// finding touching the same direction/assets has been produced since the FIRST
// attempt at that direction: the planner is grinding the same shape of work
// without yield. Pure function over (finished intents, findings) so it is
// unit-testable without a store.
const stagnationMinRepeats = 3

func detectStagnation(done, findings []*db.Node) []map[string]any {
	return detectStagnationScoped(done, findings, nil)
}

func detectStagnationScoped(done, findings []*db.Node, factFrom map[int64]int64) []map[string]any {
	type dir struct {
		firstID   int64
		repeats   int
		summary   string
		intentIDs map[int64]bool
		assets    map[int64]bool
	}
	dirs := map[string]*dir{}
	order := []string{}
	for _, n := range done {
		var payload map[string]any
		_ = json.Unmarshal(n.Payload, &payload)
		summ, _ := payload["summary"].(string)
		if strings.TrimSpace(summ) == "" {
			continue
		}
		fp := normalizeDirection(summ)
		if fp == "" {
			continue
		}
		d, ok := dirs[fp]
		if !ok {
			d = &dir{
				firstID:   n.ID,
				summary:   summ,
				intentIDs: map[int64]bool{},
				assets:    map[int64]bool{},
			}
			dirs[fp] = d
			order = append(order, fp)
		}
		if n.ID < d.firstID {
			d.firstID = n.ID
			d.summary = summ
		}
		if n.ID > 0 {
			d.intentIDs[n.ID] = true
		}
		for id := range nodeAssetIDSet(n, payload, nil) {
			d.assets[id] = true
		}
		d.repeats++
	}
	var out []map[string]any
	for _, fp := range order {
		d := dirs[fp]
		if d.repeats < stagnationMinRepeats {
			continue
		}
		produced := false
		for _, f := range findings {
			if findingMatchesDirection(fp, d.summary, d.firstID, d.intentIDs, d.assets, f, factFrom) {
				produced = true
				break
			}
		}
		if produced {
			continue
		}
		out = append(out, map[string]any{
			"direction": d.summary,
			"repeats":   d.repeats,
			"since":     d.firstID,
		})
		if len(out) >= 3 {
			break
		}
	}
	return out
}

func compactIntents(ns []*db.Node, parentsOf, yieldsOf map[int64][]int64) []map[string]any {
	out := make([]map[string]any, 0, len(ns))
	for _, n := range ns {
		var p map[string]any
		_ = json.Unmarshal(n.Payload, &p)
		m := map[string]any{"id": n.ID, "summary": p["summary"], "state": n.State}
		if n.Inherited {
			m["source_task_id"] = n.SourceTaskID
			m["inherited"] = true
		}
		// asset_ids is the structured "which assets this direction covers" signal for
		// dedup; fall back to legacy payload keys (target_ids plural, then target_id
		// single) so intents stored before the rename still surface their anchors.
		if tg, ok := p["asset_ids"]; ok && tg != nil {
			m["asset_ids"] = tg
		} else if tg, ok := p["target_ids"]; ok && tg != nil {
			m["asset_ids"] = tg
		} else if tg, ok := p["target_id"]; ok && tg != nil && tg != "" {
			m["asset_ids"] = []any{tg}
		}
		if ps := parentsOf[n.ID]; len(ps) > 0 {
			m["parents"] = ps // upstream: which nodes this intent derived from (multiple facts can jointly produce one intent)
		}
		if ys := yieldsOf[n.ID]; len(ys) > 0 {
			m["yields"] = ys // downstream: which facts/findings this intent produced
		}
		out = append(out, m)
	}
	return out
}

// pausedIntents renders the parked intents for graph_overview. An intent whose
// newest transcript line is an ask_operator question carries that question and
// waiting_for=operator_reply; the others were paused by the operator or the
// orchestrator and wait for a resume.
func pausedIntents(ts *db.ExplorationStore, ns []*db.Node, parentsOf, yieldsOf map[int64][]int64) []map[string]any {
	out := compactIntents(ns, parentsOf, yieldsOf)
	questions, _ := ts.PendingOperatorQuestions()
	for i, n := range ns {
		if n.Owner != "" {
			out[i]["owner"] = n.Owner
		}
		if q, ok := questions[n.ID]; ok {
			out[i]["waiting_for"] = "operator_reply"
			out[i]["operator_question"] = q
			out[i]["note"] = "this work ran and then asked the operator a question; it continues only when that question is answered (the orchestration agent answers with answer_task_operator, the operator with a reply in the intent's chat). Do not dispatch the same direction again."
		} else {
			out[i]["waiting_for"] = "resume"
		}
	}
	return out
}

// ToolSet exposes the PG-backed dual graph (asset + exploration) to an LLM agent.
// One ToolSet is created per planner/worker run; per-run signals live here.
type ToolSet struct {
	findingRecorder FindingRecorder
	// triage, if set, is an advisory decision-model client used for closed-list
	// judgements (currently the duplicate check in report_finding). nil = the
	// judgement is left to the main model, exactly as before. See agent/triage.go.
	triage TriageClient
	// trafficProofChecker verifies that a bound snapshot's source_traffic_id
	// exists in the live capture store during prove_goal. Planner.Plan wires it
	// from the finding recorder; nil or any error fails closed.
	trafficProofChecker func(ctx context.Context, trafficID string) (bool, error)
	as                  *db.AssetStore   // asset store (optional; nil = asset tools not available)
	cs                  *db.CompanyStore // company store (optional)
	ts                  *db.ExplorationStore
	statefulGuard       *intercept.StatefulTargetGuard
	strictGateConstant  *bool
	worker              string
	taskID              int64 // PG tasks.id; 0 when unknown (tests / orchestrator cross-task reads)
	// coverageDisabled mirrors tasks.coverage_enabled=false. Stored inverted so the
	// zero value (all existing ToolSet constructions) means ENABLED — matching the
	// DB default (true). When true: graphOverviewData drops the coverage block, the
	// auto-scope hook (insertAssets) is skipped, and add_task_scope/list_untested_assets
	// are filtered out of the agent's tool list. The scope field stays regardless.
	coverageDisabled bool
	// trafficDisabled mirrors global traffic capture disabled state for this ToolSet.
	// Stored inverted so the zero value keeps strict traffic-proof checking enabled.
	trafficDisabled bool
	// workBase is the data directory the run directories live in, the base of the
	// file tools (defaultTools). ingest_bbot opens its file through the run's working
	// directory below it; empty = the tool refuses every path.
	workBase string
	// ownerNode is the exploration node that writes attach to: assets this run
	// touches get anchored to it as lineage/provenance (NOT visibility — the asset
	// graph is global and shared). Worker = its claimed intent; planner = begin root.
	ownerNode int64
	GoalMet   bool
	Reason    string
	writes    WriteCounts
	// killWork, if set, terminates a running work by intent id (engine callback,
	// wired by the planner). nil = the kill_work tool reports unavailable.
	killWork func(intentID int64) error
	// steerWork, if set, queues a mid-run course-correction for the work running an
	// intent id (engine callback, wired by the planner): the worker injects it before
	// its next tool call and re-plans, without being killed. nil = tool unavailable.
	steerWork func(intentID int64, msg string) error
	// enrich, if set, receives async auto-completion triggers (DNS resolve for a
	// domain, HTTP probe for a site). nil = no engine enrichment.
	enrich EnrichTrigger
	// notify, if set, wakes the task's planner after a graph change that should be
	// re-planned promptly (currently: a new hint). nil = no wake (the hint is still
	// stored and read on the next round triggered by other events). debounced.
	notify     func()
	seedNotify func()
	// notifyFinding, if set, wakes the task's planner when this run reports a finding,
	// carrying (intentID, summary) so the round can spell out which intent found what.
	// Wired for workers; nil elsewhere → falls back to notify (bare wake).
	notifyFinding func(intentID int64, summary string)
	// resumeTask, if set, revives the task after a graph change that should make a
	// stopped task run again (currently: set_goals adds a goal). It flips a terminal/
	// paused task back to running and (re)starts the engine loops — a plain notify()
	// can't, because the planner's terminal gate swallows wakes. Wired ONLY for the
	// main agent (human steering); nil for the goals decomposer and workers.
	resumeTask func()
	// notifyGoal, if set, wakes the planner AND records ONE "human added N goals: …"
	// trigger for a whole set_goals call (batch-aware — one call, one trigger, not
	// one per goal) so the next round spells out the added goals (instead of the
	// planner having to spot new open goals in the overview). Wired ONLY for the main
	// agent; nil for the goals decomposer (round-0 has no running planner to inform)
	// and workers → those fall back to the bare notify.
	notifyGoal func(texts []string)
	// notifyHint, if set, wakes the planner AND records ONE "<origin> added N strategic
	// hints: …" trigger for a whole add_hint call (batch-aware — one call, one
	// trigger) so the next round is told the round was fired by a new hint and spells
	// the hint out, instead of the planner having to spot it folded into the graph
	// overview. origin is the ToolSet's worker (human, orchestrator, or an agent name).
	// Wired for the main agent + cross-task orchestration; nil elsewhere → falls back
	// to the bare notify.
	notifyHint func(origin string, texts []string)
}

// SetNotifyGoal wires the goal-add trigger callback (see ToolSet.notifyGoal). Set only
// by the main-agent chat, so runtime-added goals are announced to the planner by name.
func (t *ToolSet) SetNotifyGoal(fn func([]string)) { t.notifyGoal = fn }

// SetNotifyHint wires the hint-add trigger callback (see ToolSet.notifyHint). Set by
// the main-agent chat and cross-task orchestration, so a runtime-added hint fires a
// planner round announced by name instead of a bare wake.
func (t *ToolSet) SetNotifyHint(fn func(string, []string)) { t.notifyHint = fn }

// SetResumeTask wires the task-revive callback (see ToolSet.resumeTask). Set only by
// the main-agent chat, so runtime-added goals can pull a finished task back to running.
func (t *ToolSet) SetResumeTask(fn func()) { t.resumeTask = fn }

// SetNotify wires the planner-wake callback (see ToolSet.notify). Set by callers
// that hold the task handle (main-agent chat, cross-task orchestration).
func (t *ToolSet) SetNotify(fn func()) { t.notify = fn }

// SetSeedWriteNotify wires the callback fired on a seed worker's first write.
func (t *ToolSet) SetSeedWriteNotify(fn func()) { t.seedNotify = fn }

func (t *ToolSet) seedWriteNotify(ctx context.Context) {
	if t.seedNotify != nil {
		t.seedNotify()
		return
	}
	if ctx != nil {
		if swn := seedWriteNotifyFrom(ctx); swn != nil {
			swn()
		}
	}
}

// SetNotifyFinding wires the finding-wake callback (see ToolSet.notifyFinding).
func (t *ToolSet) SetNotifyFinding(fn func(int64, string)) { t.notifyFinding = fn }

// EnrichTrigger is the enrichment engine seen from the tool layer (see package
// enrich). Kept as an interface here to avoid coupling agent → enrich.
type EnrichTrigger interface {
	ResolveDomain(id int64, host string)
	ProbeSite(ctx context.Context, id int64, url string)
}

// WriteCounts breaks down what a worker persisted this run, by node kind, so the
// engine can log an accurate "wrote back" summary instead of lumping assets and
// findings under "facts" (record_fact → Facts, insert_assets → Assets,
// report_finding → Findings; each element of a batch counts once).
type WriteCounts struct {
	Facts    int
	Assets   int
	Findings int
}

// Total is every node persisted this run, regardless of kind — the
// "explored but persisted nothing" signal (Total == 0).
func (w WriteCounts) Total() int { return w.Facts + w.Assets + w.Findings }

// String renders the per-kind breakdown for logs, e.g. "facts=1 assets=25 findings=0".
func (w WriteCounts) String() string {
	return fmt.Sprintf("facts=%d assets=%d findings=%d", w.Facts, w.Assets, w.Findings)
}

// Writes reports what this run wrote back, split by node kind (so the engine can
// tell "explored but persisted nothing" apart from a completed intent, and log an
// honest breakdown instead of calling assets/findings "facts").
func (t *ToolSet) Writes() WriteCounts { return t.writes }

func NewToolSet(ts *db.ExplorationStore, worker string) *ToolSet {
	return &ToolSet{ts: ts, worker: worker}
}

// Deprecated: shared proxy captures cannot establish the source of a task fact.
func (t *ToolSet) SetFactTraffic(FactTrafficLookup) {}

// SetTaskID sets the PG task id on this ToolSet so that report_finding can
// dual-write to the standalone findings table (which survives task deletion).
func (t *ToolSet) SetTaskID(id int64) { t.taskID = id }

// SetStatefulGuard wires the per-engine stateful target guard so graph_overview
// and lease_status can inspect live per-host mutation leases for this task.
func (t *ToolSet) SetStatefulGuard(g *intercept.StatefulTargetGuard) { t.statefulGuard = g }

// SetGateConstantStrict overrides per-task strict vs shadow mode for gate_constant.
func (t *ToolSet) SetGateConstantStrict(strict bool) { t.strictGateConstant = &strict }

func (t *ToolSet) statefulLeaseOverview() []intercept.LeaseStatus {
	if !intercept.StatefulGuardEnabled() || t.statefulGuard == nil || t.taskID <= 0 {
		return nil
	}
	return t.statefulGuard.LeaseStatuses(strconv.FormatInt(t.taskID, 10), "")
}

// SetCoverageEnabled records whether this task has the asset-coverage feature on
// (default enabled). Passing false makes graphOverviewData omit the coverage block
// and DropCoverageTools filter the two coverage-only tools out of the agent's tool
// list. It does NOT stop scope accumulation: insertAssets' auto-scope hook runs
// either way, because task_scope is the task's range boundary (the filter basis for
// asset queries), not merely a coverage denominator.
func (t *ToolSet) SetCoverageEnabled(enabled bool) { t.coverageDisabled = !enabled }

// CoverageDisabled reports whether the coverage feature is off for this task.
func (t *ToolSet) CoverageDisabled() bool { return t.coverageDisabled }

// SetTrafficEnabled records whether traffic capture is enabled for this ToolSet.
func (t *ToolSet) SetTrafficEnabled(enabled bool) { t.trafficDisabled = !enabled }

// TrafficDisabled reports whether traffic capture is explicitly disabled on this ToolSet.
func (t *ToolSet) TrafficDisabled() bool { return t.trafficDisabled }

// coverageOnlyTools are the LLM tools that only make sense when asset coverage is
// on. When the feature is off they are filtered out of the agent's tool list so
// they neither pollute the prompt nor let the model build a disabled denominator.
// add_task_scope is deliberately NOT here: task_scope is the task's range boundary
// (the filter basis for asset queries), not merely a coverage denominator, so the
// agents that own scope definition keep it either way — in lockstep with
// insertAssets' auto-scope hook, which also runs regardless of the switch.
var coverageOnlyTools = map[string]bool{"list_untested_assets": true, "record_coverage": true}

// DropCoverageTools returns tools with the coverage-only ones removed when this
// task has the feature disabled; otherwise it returns tools unchanged.
func (t *ToolSet) DropCoverageTools(tools []actool.CoreTool) []actool.CoreTool {
	if !t.coverageDisabled {
		return tools
	}
	out := tools[:0:0]
	for _, tool := range tools {
		if coverageOnlyTools[tool.Name()] {
			continue
		}
		out = append(out, tool)
	}
	return out
}

// Cross-task reuse: exported accessors returning the per-task tool logic bound to
// THIS ToolSet's store. Host-side orchestration tools build a ToolSet for an
// arbitrary task, then Call these — so cross-task reads/hint reuse the exact
// same logic as the in-task tools. (readTool ignores ToolContext, so Call(…,nil)
// is safe; add_hint is a writeTool but also doesn't deref the context here.)
func (t *ToolSet) GraphOverviewTool() actool.CoreTool      { return t.graphOverview() }
func (t *ToolSet) ListFindingsTool() actool.CoreTool       { return t.listFindings() }
func (t *ToolSet) GetWorkerTraceTool() actool.CoreTool     { return t.getWorkerTrace() }
func (t *ToolSet) ListWorkerTracesTool() actool.CoreTool   { return t.listWorkerTraces() }
func (t *ToolSet) SearchWorkerTracesTool() actool.CoreTool { return t.searchAllWorkerTraces() }
func (t *ToolSet) NodeDetailTool() actool.CoreTool         { return t.nodeDetail() }
func (t *ToolSet) AddHintTool() actool.CoreTool            { return t.addHint() }
func (t *ToolSet) SetGoalsTool() actool.CoreTool           { return t.setGoals() }
func (t *ToolSet) SetConstraintsTool() actool.CoreTool     { return t.setConstraints() }

// SetEnrich wires the async enrichment engine (DNS/HTTP auto-completion).
func (t *ToolSet) SetEnrich(e EnrichTrigger) { t.enrich = e }

// SetOwnerNode sets the exploration node that writes anchor to (worker: its
// intent node; planner/main: the begin root). Assets created/referenced while
// ownerNode is set are anchored to it as lineage (not visibility).
func (t *ToolSet) SetOwnerNode(id int64) { t.ownerNode = id }

// SetWorkBase sets the data directory the run directories live in (see
// ToolSet.workBase): the same base the run's file tools are confined under.
func (t *ToolSet) SetWorkBase(base string) { t.workBase = base }

// anchorOwner records a lineage edge from this run's owner node to an asset
// (no-op if unset). Provenance only — the asset graph is global and shared, so
// this no longer affects which assets a task can read.
func (t *ToolSet) anchorOwner(assetID int64) {
	if t.ts != nil && t.ownerNode > 0 && assetID > 0 {
		_ = t.ts.Anchor(t.ownerNode, assetID)
	}
}

// pid parses an id that may arrive as a JSON number or string ("" / 0 → 0).
func pid(raw json.RawMessage) int64 {
	if len(raw) == 0 {
		return 0
	}
	var n int64
	if json.Unmarshal(raw, &n) == nil {
		return n
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		v, _ := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
		return v
	}
	return 0
}

// pidList parses a list of ids (number|string), dropping zeros/invalids.
func pidList(raw []json.RawMessage) []int64 {
	var out []int64
	for _, r := range raw {
		if v := pid(r); v > 0 {
			out = append(out, v)
		}
	}
	return out
}

func obj(props map[string]any, required ...string) map[string]any {
	m := map[string]any{"type": "object", "properties": props}
	// Blank names are dropped, and "required" is omitted when nothing is left:
	// strict providers reject "required": [""] and fail every run carrying the tool.
	req := make([]string, 0, len(required))
	for _, r := range required {
		if strings.TrimSpace(r) != "" {
			req = append(req, r)
		}
	}
	if len(req) > 0 {
		m["required"] = req
	}
	return m
}
func str(desc string) map[string]any { return map[string]any{"type": "string", "description": desc} }
func intp(desc string) map[string]any {
	return map[string]any{"type": "integer", "description": desc}
}
func idp(desc string) map[string]any {
	return map[string]any{"type": "integer", "description": desc}
}

func readTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: name, Description: desc, Schema: schema,
		ReadOnly:    func(json.RawMessage) bool { return true },
		Concurrent:  func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return run(ctx, in)
		},
	})
}

func writeTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return buildWriteTool(name, desc, schema, false, run)
}

// writeRawTool is writeTool for a handler that validates its own input: the
// harness skips its schema check (Spec.RawInput), so the published schema can
// be stricter (required properties) than the legacy shapes the handler still
// accepts, and refusals carry the handler's own message instead of the
// SDK's generic one.
func writeRawTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return buildWriteTool(name, desc, schema, true, run)
}

func buildWriteTool(name, desc string, schema map[string]any, raw bool, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: name, Description: desc, Schema: schema, RawInput: raw,
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return run(ctx, in)
		},
	})
}

// readExpTool / writeExpTool build a domain tool whose handler dereferences the
// task-bound ExplorationStore. Two ToolSets carry a nil store: the catalog's
// seed-only shell (never called) and the server-level one behind buildDomainReg,
// which the tools table can bind to ANY agent — including ones that never run
// inside a task (auto/pentest/reporter/custom agents/side questions). Refusing
// there keeps a mis-bound tool a bad tool call; without the guard it was a nil
// deref, and tool handlers run on the harness's own goroutine, so the panic is out
// of reach of every recover() in the server and kills the whole process.
func (t *ToolSet) readExpTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return readTool(name, desc, schema, t.needExploration(name, run))
}

func (t *ToolSet) writeExpTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return writeTool(name, desc, schema, t.needExploration(name, run))
}

// writeExpToolRaw is writeExpTool with the harness schema check skipped (see
// writeRawTool); the handler validates the input itself.
func (t *ToolSet) writeExpToolRaw(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return writeRawTool(name, desc, schema, t.needExploration(name, run))
}

// needExploration wraps a handler so it only runs with an exploration store.
// Tools that degrade more usefully than "unavailable" (report_finding points at
// add_task_hint, set_goals/set_constraints at the task itself) keep their own
// bespoke guard instead.
func (t *ToolSet) needExploration(name string, run func(context.Context, json.RawMessage) (actool.Result, error)) func(context.Context, json.RawMessage) (actool.Result, error) {
	return func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		if t.ts == nil {
			return actool.Errorf(name + " requires a task context (exploration graph): the current agent is not running inside a task, so the task's exploration graph is unavailable and this tool cannot be used. Use it inside a task, or switch to a cross-task read tool that takes a task_id (get_task_node_detail / list_task_findings / get_task_graph etc.)."), nil
		}
		return run(ctx, in)
	}
}

func jsonResult(v any) (actool.Result, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	return actool.Text(string(b)), nil
}

// --- read tools (planner + worker) ---

func (t *ToolSet) graphOverview() actool.CoreTool {
	return t.readExpTool("graph_overview",
		"(Exploration graph) distilled situational summary: asset counts, sites without endpoints, frontier, findings, hints (strategic hints from the human/main agent — must be incorporated when generating intents). Call it first when planning.",
		obj(map[string]any{}),
		func(context.Context, json.RawMessage) (actool.Result, error) {
			return jsonResult(t.graphOverviewData())
		})
}

// graphOverviewData computes the distilled situational snapshot shared by the
// graph_overview tool and the planner's wake-up prompt (which pre-injects it so
// the model needn't spend a turn calling the tool — every plan round starts with
// an empty context and always needs this first).
func (t *ToolSet) graphOverviewData() map[string]any {
	out := map[string]any{}
	// goals summary folded in so the planner needn't call list_goals each round.
	goals, _ := t.ts.ListByKind(db.KindGoal, 100)
	gsum := make([]map[string]any, 0, len(goals))
	for _, g := range goals {
		var p map[string]any
		_ = json.Unmarshal(g.Payload, &p)
		text, _ := p["text"].(string)
		text = strings.TrimSpace(text)
		if text == "" {
			continue
		}
		gsum = append(gsum, map[string]any{"id": g.ID, "state": g.State, "text": text})
	}
	out["goals"] = gsum
	// hints: strategic hints attached to the graph by the human/main agent via
	// add_hint; folded in so the planner reads them every round when generating
	// intents (otherwise they'd be write-only).
	hints, _ := t.ts.ListByKind(db.KindHint, 50)
	hsum := make([]map[string]any, 0, len(hints))
	for _, h := range hints {
		var p map[string]any
		_ = json.Unmarshal(h.Payload, &p)
		// origin lets the user-message renderers keep the operator's own hints
		// outside the data envelope (#124, F3).
		hint := map[string]any{"id": h.ID, "state": h.State, "text": p["text"], "origin": h.Origin}
		if findingTrafficBindingEnabled() && p["traffic_refs"] != nil {
			hint["traffic_refs"] = p["traffic_refs"]
		}
		hsum = append(hsum, hint)
	}
	out["hints"] = hsum
	// lineage from the exploration edges: an intent's parents (what it
	// derived_from — possibly several facts combined) and its yields (the
	// facts/findings it produced). factFrom maps a fact → the intent that
	// produced it. This is the relationship layer the flat lists lacked.
	edges, _ := t.ts.Edges(5000)
	parentsOf := map[int64][]int64{}
	yieldsOf := map[int64][]int64{}
	factFrom := map[int64]int64{}
	for _, e := range edges {
		switch e.Rel {
		case db.RelDerivedFrom, db.RelSpawns: // upstream: derived_from (fact/finding/intent→intent) or spawns (origin fact→goal, legacy begin→intent)
			parentsOf[e.To] = append(parentsOf[e.To], e.From)
		case db.RelYields: // intent --yields--> fact/finding
			yieldsOf[e.From] = append(yieldsOf[e.From], e.To)
			factFrom[e.To] = e.From
		}
	}
	// cold-digest §6: members folded into an active digest are shown via cold_digests
	// (below), not the flat recent_* lists. `covered` maps member id → its digest id.
	// §6 render-time revival check: a covered member that has become hot again (a new
	// intent derived from it) must reappear this round — so `hidden` folds a member out
	// only when it is covered AND still cold.
	covered, _ := t.ts.CoveredMembers()
	// Render-time hot set (ancestor of a live intent / fact under a live intent).
	// §6 revival check: a covered member that revived (now hot) must NOT stay folded
	// — hidden() only folds a member out when it is covered AND still cold. Computed
	// every round (cheap for real graph sizes); nil map degrades safely.
	var hotAtRender map[int64]bool
	if cg, _, err := loadColdGraph(t.ts); err == nil {
		hotAtRender = cg.hotSet()
	}
	hidden := func(id int64) bool { _, c := covered[id]; return c && !hotAtRender[id] }
	const openIntentsCap = 30
	fr, _ := t.ts.Frontier(openIntentsCap) // priority DESC, id ASC — the top N by priority; the real total is in frontier_open
	out["open_intents"] = compactIntents(fr, parentsOf, yieldsOf)
	all, _ := t.ts.ListByKind(db.KindIntent, 300)
	var running, paused, recentDone []*db.Node
	for _, n := range all {
		switch n.State {
		case "running":
			running = append(running, n)
		case "paused":
			paused = append(paused, n)
		case "done", "blocked", "exhausted":
			if hidden(n.ID) {
				continue // in a cold_digest and still cold — shown via cold_digests (§6.2)
			}
			recentDone = append(recentDone, n) // newest first (all is id-DESC); folded ones are dropped, output truncated to the latest N
		}
	}
	out["running_intents"] = compactIntents(running, parentsOf, yieldsOf)
	// A paused intent has run and is parked: it is in neither open_intents nor
	// running_intents nor the finished count. Without its own list a task whose only
	// intent waits for an operator reply reads as "nothing was ever dispatched".
	if len(paused) > 0 {
		out["paused_intents"] = pausedIntents(t.ts, paused, parentsOf, yieldsOf)
		out["paused_intents_total"] = len(paused)
	}
	// done_intents_total: the total number of finished intents (done/blocked/exhausted),
	// named in parallel with recent_done_intents — the latter is just its newest windowed
	// view. Side by side the two keys are self-describing: "you're seeing N of total", so
	// the planner doesn't mistake "not shown" for "never dispatched" when deduping, with
	// no extra explanation needed in the prompt.
	if dt, err := t.ts.CountFinishedIntents(); err == nil {
		out["done_intents_total"] = dt
	}
	// frontier_open: the real total of open intents (open_intents is just the top-N-by-priority truncated view).
	if fo, err := t.ts.CountOpenIntents(); err == nil {
		out["frontier_open"] = fo
	} else {
		out["frontier_open"] = len(fr)
	}
	// findings (confirmed vulns) and facts (worker exploration results) are
	// now distinct node kinds. recent_facts surfaces fact summaries (esp.
	// negative results) so the planner sees them in one call; full content
	// via node_detail(id).
	vulnNodes, _ := t.ts.ListByKind(db.KindFinding, 1000)
	factNodes, _ := t.ts.ListByKind(db.KindFact, 1000) // newest first
	// findings_total is what goal judgment reads. A false_positive, duplicate,
	// or ignored triage label is not an open finding, so it does not count.
	// finding_list still shows those rows, with status, so the planner can see them.
	out["findings_total"] = countActionableFindings(vulnNodes)
	out["facts"] = len(factNodes) // number of exploration facts/conclusions (including negative conclusions)
	// Enrich recentDone and vulnNodes with their exploration_anchors so scoped
	// stagnation detection sees DB-anchored assets on findings and intents.
	if len(recentDone) > 0 && len(vulnNodes) > 0 {
		stagnationIDs := make([]int64, 0, len(recentDone)+len(vulnNodes))
		for _, n := range recentDone {
			stagnationIDs = append(stagnationIDs, n.ID)
		}
		for _, n := range vulnNodes {
			stagnationIDs = append(stagnationIDs, n.ID)
		}
		if anchorMap, aerr := t.ts.NodeAssets(stagnationIDs); aerr == nil && len(anchorMap) > 0 {
			for _, n := range recentDone {
				if len(n.Anchors) == 0 {
					n.Anchors = anchorMap[n.ID]
				}
			}
			for _, n := range vulnNodes {
				if len(n.Anchors) == 0 {
					n.Anchors = anchorMap[n.ID]
				}
			}
		}
	}
	// Stagnation surfacing (#99): repeated finished directions with no findings
	// touching the same direction/assets since their first attempt. Self-describing
	// payload — the instruction ships with the data so no prompt-template change is
	// needed on deployed installs.
	if stale := detectStagnationScoped(recentDone, vulnNodes, factFrom); len(stale) > 0 {
		out["stagnation_warning"] = map[string]any{
			"directions":  stale,
			"instruction": "these directions were dispatched repeatedly with zero findings produced since their first attempt — do NOT re-dispatch the same approach again; open a materially different direction, or judge the goal on the existing evidence instead of grinding",
		}
	}
	// findings are the task's highest-value output → the overview carries the latest
	// window (≤10 entries; vulnNodes is id-DESC, i.e. newest first) so the planner sees
	// the recently confirmed findings at a glance each round when judging goals; use
	// list_findings for the full/older set. Each entry keeps {id, summary,
	// status?, from_intent?}: status is the triage label mirrored onto the
	// node, and from_intent is the intent that produced this finding.
	// evidence/assets/vulnclass/severity/state etc. remain available via
	// list_findings / node_detail(id).
	const findingListCap = 10
	findingList := make([]map[string]any, 0, findingListCap)
	vulnClassSummary := map[string]int{}
	for _, n := range vulnNodes {
		var fp map[string]any
		_ = json.Unmarshal(n.Payload, &fp)
		vc, _ := fp["vulnclass"].(string)
		vc = strings.TrimSpace(vc)
		sev, _ := fp["severity"].(string)
		sev = strings.TrimSpace(sev)
		st, _ := fp["status"].(string)
		st = strings.TrimSpace(st)
		if !findingTriageBlocksGoal(strings.ToLower(st)) {
			if normVC := normalizeVulnClass(vc); normVC != "" {
				vulnClassSummary[normVC]++
			}
		}
		if len(findingList) >= findingListCap {
			continue
		}
		m := map[string]any{
			"id":        n.ID,
			"summary":   fp["summary"],
			"vulnclass": vc,
			"severity":  sev,
		}
		if st != "" {
			m["status"] = st
		}
		if from := factFrom[n.ID]; from > 0 {
			m["from_intent"] = from // which intent produced this finding
		}
		findingList = append(findingList, m)
	}
	out["finding_list"] = findingList
	out["vuln_class_summary"] = vulnClassSummary
	// recent_facts: the latest window (≤N) of non-folded facts (factNodes is id-DESC,
	// i.e. newest first). Ones folded into a digest and still cold (hidden) go through
	// cold_digests and aren't repeated here. Each entry {id, summary, origin?, source?,
	// from_intent?, confidence?}; details like evidence via node_detail(id). Older ones
	// via list_facts.
	const recentFactsCap = 20
	recentFacts := make([]map[string]any, 0, recentFactsCap)
	for _, n := range factNodes {
		if len(recentFacts) >= recentFactsCap {
			break
		}
		if _, isHyp := isHypothesisNode(n); isHyp {
			continue
		}
		if _, isCap := isCapabilityNode(n); isCap {
			continue
		}
		if hidden(n.ID) {
			continue // folded into a digest and still cold — see cold_digests
		}
		m := compactFact(n) // summary capped at factSummaryMax (#124, F3)
		if from := factFrom[n.ID]; from > 0 {
			m["from_intent"] = from // which intent produced this fact
		}
		// confidence rides in the overview: lets the planner see at a glance which
		// conclusion is only inferred (especially negative conclusions — don't treat
		// them as ironclad); evidence is long, left to node_detail(id).
		var fp map[string]any
		if json.Unmarshal(n.Payload, &fp) == nil {
			if c, ok := fp["confidence"].(string); ok && c != "" {
				m["confidence"] = c
			}
		}
		recentFacts = append(recentFacts, m)
	}
	out["recent_facts"] = recentFacts
	// recent_done_intents: the latest window (≤N) of non-folded finished intents
	// (recentDone is already id-DESC). For older ones see the done_intents_total count
	// + node_detail(id).
	const recentDoneCap = 12
	if len(recentDone) > recentDoneCap {
		recentDone = recentDone[:recentDoneCap]
	}
	out["recent_done_intents"] = compactIntents(recentDone, parentsOf, yieldsOf)
	// cold-digest §6.1: the folded cold region's digest bodies, newest-member first,
	// capped at N; truncated older digests are given as bare ids (still expandable via
	// expand_digest) so the cold region's only exit doesn't grow without bound.
	const coldDigestsCap = 15
	if cds, more := coldDigestsRecent(t.ts, coldDigestsCap); len(cds) > 0 {
		out["cold_digests"] = cds // [{id, body, member_count}] — read body directly (§6.1)
		if len(more) > 0 {
			out["cold_digests_more"] = more // ids of truncated older digests; expand with expand_digest(id)
		}
	}
	// the original task (root) so the planner always has it, not just the
	// decomposed goals.
	if description, goal, err := t.ts.Root(); err == nil {
		task := map[string]any{}
		if d := strings.TrimSpace(description); d != "" {
			task["description"] = d
		}
		if g := strings.TrimSpace(goal); g != "" {
			task["goal"] = g
		}
		if len(task) > 0 {
			out["task"] = task
		}
	}
	// Direct source tasks are a live, read-only blackboard view. Keep their
	// summaries in a separate field so their intents never enter this task's
	// frontier or get mistaken for locally claimable work.
	if heldCap, reqCap, closedCap := t.capabilityOverview(); len(heldCap) > 0 || len(reqCap) > 0 || len(closedCap) > 0 {
		if len(heldCap) > 0 {
			out["capabilities_held"] = heldCap
		}
		if len(reqCap) > 0 {
			out["capabilities_required"] = reqCap
		}
		if len(closedCap) > 0 {
			out["capabilities_closed"] = closedCap
		}
	}
	if gcs := t.gateConstantOverview(); len(gcs) > 0 {
		out["gate_constants"] = gcs
	}
	if openHyp, closedHyp := t.hypothesisOverview(); len(openHyp) > 0 || len(closedHyp) > 0 {
		if len(openHyp) > 0 {
			out["open_hypotheses"] = openHyp
		}
		if len(closedHyp) > 0 {
			out["closed_hypotheses"] = closedHyp
		}
	}
	out["related_tasks"] = t.relatedTaskOverviews()
	// coverage: a rough reference for asset test coverage — among the assets inside
	// the scope (task_scope), the share touched by facts + by_type (total/tested per
	// type). To see the concrete untested assets, the agent calls list_untested_assets
	// on demand and judges itself. Only available in a task context.
	// When the asset-coverage feature is off (coverageDisabled): keep only host_count
	// (awareness of the target host count) and drop the coverage metrics
	// denominator/tested/pct/by_type/note — avoids polluting the context and doesn't
	// invite the hidden add_task_scope/list_untested_assets.
	if t.as != nil && t.ts != nil && t.taskID > 0 {
		{
			m := map[string]any{}
			if !t.coverageDisabled {
				if cov, err := t.as.TaskCoverageWithSources(t.taskID); err == nil {
					m["denominator"] = cov.Denominator
					m["tested"] = cov.Tested
					m["by_type"] = cov.ByType
					m["note"] = "coverage = asset test coverage (including endpoints and all kinds of related assets), a rough estimate for reference only: includes the current task's and directly related tasks' scopes and fact anchors; related scopes are read-only. Container-type assets/mass enumeration skew it low — don't take it as fully tested; use add_task_scope to extend this task's scope, list_untested_assets to see untested assets [usually no need to call list_untested_assets; just proceed with the task];"
					if cov.Denominator == 0 {
						m["pct"] = nil
						m["status"] = "scope not anchored"
					} else {
						m["pct"] = cov.Pct
					}
				}
			}
			if hosts, err := t.as.HostsByTaskWithSources(t.taskID); err == nil {
				// Only the host count is given; the host list is no longer flattened into
				// graph_overview (in large-scope tasks that's a lot of repeated strings every
				// round, of limited value to planning decisions); query concrete hosts via
				// list_assets on demand.
				m["host_count"] = len(hosts)
			}
			if len(m) > 0 {
				out["coverage"] = m
			}
		}
	}
	// Task credentials (#3): test accounts for this target — user-declared (e.g. a
	// program alias) plus accounts recorded by earlier runs. Surfaced every round so
	// authenticated testing reuses them instead of re-registering, and so accounts
	// this run registers get saved back (see save_task_credential).
	if leases := t.statefulLeaseOverview(); len(leases) > 0 {
		out["mutation_leases"] = leases
	}
	if creds := t.taskCredentialOverview(); creds != nil {
		out["task_credentials"] = creds
		out["task_credentials_note"] = "test accounts for this task; use the matching entry for authenticated testing instead of registering a new account; entries with an empty password mean you must register that account first (strong unique password) and record it via save_task_credential; ALWAYS record accounts you register via save_task_credential"
	}
	return out
}

func inheritedMap(m map[string]any, sourceTaskID int64) map[string]any {
	m["source_task_id"] = sourceTaskID
	m["inherited"] = true
	return m
}

const (
	relatedOverviewTotalTextRunes      = 48_000
	relatedOverviewMaxTextPerSource    = 8_000
	relatedOverviewMaxGoalsPerSource   = 8
	relatedOverviewMaxHintsPerSource   = 6
	relatedOverviewMaxFactsPerSource   = 12
	relatedOverviewMaxFindingsPerTask  = 6
	relatedOverviewMaxIntentsPerTask   = 8
	relatedOverviewMaxScopePerSource   = 12
	relatedOverviewMaxDigestsPerSource = 6
)

// overviewTextBudget bounds inherited prompt text while preserving a fair slice
// for every direct source. Full evidence remains available through the on-demand
// read tools, so truncation here does not discard persisted blackboard data.
type overviewTextBudget struct {
	remaining int
	truncated bool
}

func relatedOverviewBudgetForSources(sourceCount int) int {
	if sourceCount <= 0 {
		return 0
	}
	if sourceCount > db.MaxTaskSourceCount {
		sourceCount = db.MaxTaskSourceCount
	}
	perSource := relatedOverviewTotalTextRunes / sourceCount
	if perSource > relatedOverviewMaxTextPerSource {
		perSource = relatedOverviewMaxTextPerSource
	}
	return perSource
}

func (b *overviewTextBudget) take(value any, fieldLimit int) string {
	var text string
	switch value := value.(type) {
	case string:
		text = strings.TrimSpace(value)
	case nil:
		return ""
	default:
		text = strings.TrimSpace(fmt.Sprint(value))
	}
	if text == "" {
		return ""
	}
	if b.remaining <= 0 || fieldLimit <= 0 {
		b.truncated = true
		return ""
	}
	runes := []rune(text)
	limit := fieldLimit
	if limit > b.remaining {
		limit = b.remaining
	}
	if len(runes) > limit {
		b.truncated = true
		if limit == 1 {
			text = "…"
		} else {
			text = string(runes[:limit-1]) + "…"
		}
		runes = []rune(text)
	}
	b.remaining -= len(runes)
	return text
}

func recentTerminalIntents(store *db.ExplorationStore, limit int) []*db.Node {
	if limit <= 0 {
		return []*db.Node{}
	}
	const batch = 300
	cursor := int64(0)
	out := make([]*db.Node, 0, limit)
	for len(out) < limit {
		page, more, err := store.ListByKindPage(db.KindIntent, cursor, batch)
		if err != nil || len(page) == 0 {
			break
		}
		for _, intent := range page {
			switch intent.State {
			case "done", "blocked", "exhausted", "stopped":
				out = append(out, intent)
			}
			if len(out) >= limit {
				break
			}
		}
		if !more {
			break
		}
		cursor = page[len(page)-1].ID
	}
	return out
}

// relatedTaskOverviews distills persistent blackboard state from direct source
// tasks. It intentionally reads each source's local store methods, never its own
// related sources, so inheritance is one level only.
func (t *ToolSet) relatedTaskOverviews() []map[string]any {
	sources, err := t.ts.DirectSourceStores()
	if err != nil {
		return []map[string]any{}
	}
	if len(sources) > db.MaxTaskSourceCount {
		sources = sources[:db.MaxTaskSourceCount]
	}
	perSourceTextBudget := relatedOverviewBudgetForSources(len(sources))
	out := make([]map[string]any, 0, len(sources))
	for _, source := range sources {
		ts := source.Store
		// §2 cross-task: render the source task's OWN folded view — fold out the
		// members it has already folded, and surface its cold_digests read-only.
		hidden := hiddenMembersFor(ts)
		budget := overviewTextBudget{remaining: perSourceTextBudget}
		item := map[string]any{
			"source_task_id": source.Task.TaskID,
			"inherited":      true,
			"task": map[string]any{
				"description": budget.take(source.Task.Description, 800),
				"goal":        budget.take(source.Task.Goal, 800),
				"status":      source.Task.Status,
			},
		}
		stats, statsErr := ts.Stats()

		edges, _ := ts.Edges(5000)
		parentsOf := map[int64][]int64{}
		yieldsOf := map[int64][]int64{}
		factFrom := map[int64]int64{}
		for _, edge := range edges {
			switch edge.Rel {
			case db.RelDerivedFrom, db.RelSpawns:
				parentsOf[edge.To] = append(parentsOf[edge.To], edge.From)
			case db.RelYields:
				yieldsOf[edge.From] = append(yieldsOf[edge.From], edge.To)
				factFrom[edge.To] = edge.From
			}
		}

		goals, _ := ts.ListByKind(db.KindGoal, relatedOverviewMaxGoalsPerSource)
		goalSummary := make([]map[string]any, 0, len(goals))
		for _, goal := range goals {
			var payload map[string]any
			_ = json.Unmarshal(goal.Payload, &payload)
			goalSummary = append(goalSummary, inheritedMap(map[string]any{
				"id": goal.ID, "state": goal.State, "text": budget.take(payload["text"], 400),
			}, source.Task.TaskID))
		}
		item["goals"] = goalSummary

		hints, _ := ts.ListByKind(db.KindHint, relatedOverviewMaxHintsPerSource)
		hintSummary := make([]map[string]any, 0, len(hints))
		for _, hint := range hints {
			var payload map[string]any
			_ = json.Unmarshal(hint.Payload, &payload)
			hintSummary = append(hintSummary, inheritedMap(map[string]any{
				"id": hint.ID, "state": hint.State, "text": budget.take(payload["text"], 400),
			}, source.Task.TaskID))
		}
		item["hints"] = hintSummary

		facts, _ := ts.ListByKind(db.KindFact, relatedOverviewMaxFactsPerSource)
		findings, _ := ts.ListByKind(db.KindFinding, relatedOverviewMaxFindingsPerTask)
		intentNodes, _ := ts.ListByKind(db.KindIntent, 300)
		terminalIntent := make(map[int64]bool, len(intentNodes))
		for _, intent := range intentNodes {
			terminalIntent[intent.ID] = inheritedIntentSummaryState(intent.State)
		}
		item["facts"] = len(facts)
		item["findings"] = len(findings)
		if statsErr == nil {
			item["facts"] = stats[db.KindFact]
			item["findings"] = stats[db.KindFinding]
			if stats[db.KindGoal] > len(goals) || stats[db.KindHint] > len(hints) ||
				stats[db.KindFact] > len(facts) || stats[db.KindFinding] > len(findings) {
				budget.truncated = true
			}
		}
		recentFindings := make([]map[string]any, 0, len(findings))
		for _, finding := range findings {
			entry := inheritedMap(compactFinding(finding), source.Task.TaskID)
			entry["summary"] = budget.take(entry["summary"], 400)
			recentFindings = append(recentFindings, entry)
		}
		item["recent_findings"] = recentFindings
		recentFacts := make([]map[string]any, 0, len(facts))
		for _, fact := range facts {
			if hidden(fact.ID) {
				continue // folded into this source's cold_digests — shown there (§2/§6.2)
			}
			m := inheritedMap(compactNode(fact), source.Task.TaskID)
			m["summary"] = budget.take(m["summary"], 400)
			if from := factFrom[fact.ID]; from > 0 && terminalIntent[from] {
				m["from_intent"] = from
			}
			var payload map[string]any
			if json.Unmarshal(fact.Payload, &payload) == nil {
				if confidence, ok := payload["confidence"].(string); ok && confidence != "" {
					m["confidence"] = confidence
				}
			}
			recentFacts = append(recentFacts, m)
		}
		item["recent_facts"] = recentFacts

		recentDoneRaw := recentTerminalIntents(ts, relatedOverviewMaxIntentsPerTask)
		recentDone := recentDoneRaw[:0] // in-place filter: drop this source's folded intents (§2)
		for _, intent := range recentDoneRaw {
			if hidden(intent.ID) {
				continue
			}
			recentDone = append(recentDone, intent)
		}
		for _, intent := range recentDone {
			intent.Inherited = true
			intent.SourceTaskID = source.Task.TaskID
		}
		intentResults := compactIntents(recentDone, parentsOf, yieldsOf)
		for i, intent := range recentDone {
			intentResults[i]["summary"] = budget.take(intentResults[i]["summary"], 400)
			acts, _, err := ts.ActivityPageForTerminalIntent(intent.ID, 0, 20)
			if err != nil {
				continue
			}
			var resultSummary, textFallback string
			for _, activity := range acts {
				switch activity.Kind {
				case "result":
					resultSummary = activity.Summary
				case "text":
					textFallback = activity.Summary
				}
			}
			if resultSummary == "" {
				resultSummary = textFallback
			}
			if resultSummary != "" {
				intentResults[i]["result_summary"] = budget.take(resultSummary, 800)
			}
		}
		item["recent_intent_results"] = intentResults
		// §2 cross-task: the source task's folded cold region, read-only, newest-member
		// first & capped like the current task's. Members (and overflow digests) are
		// resolvable via expand_digest(id)/node_detail(id), which search source tasks.
		if cds, more := coldDigestsRecent(ts, relatedOverviewMaxDigestsPerSource); len(cds) > 0 {
			for _, cd := range cds {
				cd["inherited"] = true
				cd["source_task_id"] = source.Task.TaskID
			}
			item["cold_digests"] = cds
			if len(more) > 0 {
				item["cold_digests_more"] = more // ids of truncated older digests; expand with expand_digest(id)
			}
		}
		if statsErr == nil {
			item["node_stats"] = stats
		}

		if t.as != nil {
			if scopeRows, err := t.as.ListTaskScope(source.Task.TaskID); err == nil && len(scopeRows) > 0 {
				scopeCount := len(scopeRows)
				if len(scopeRows) > relatedOverviewMaxScopePerSource {
					scopeRows = scopeRows[:relatedOverviewMaxScopePerSource]
					budget.truncated = true
				}
				scope := make([]map[string]any, 0, len(scopeRows))
				for _, row := range scopeRows {
					entry := map[string]any{"kind": row.Kind, "source": budget.take(row.Source, 300)}
					switch {
					case row.Domain != "":
						entry["value"] = budget.take(row.Domain, 400)
					case row.Net != "":
						entry["value"] = budget.take(row.Net, 400)
					case row.Value != "":
						entry["value"] = budget.take(row.Value, 400)
					case row.CompanyID != nil:
						entry["company_id"] = *row.CompanyID
					}
					scope = append(scope, entry)
				}
				item["asset_scope"] = scope
				item["asset_scope_count"] = scopeCount
			}
			if coverage, err := t.as.TaskCoverage(source.Task.TaskID, source.Task.ExplorationID); err == nil {
				item["asset_coverage"] = map[string]any{
					"denominator": coverage.Denominator,
					"tested":      coverage.Tested,
					"pct":         coverage.Pct,
					"by_type":     coverage.ByType,
				}
			}
		}
		if budget.truncated {
			item["summary_truncated"] = true
		}
		out = append(out, item)
	}
	return out
}

func inheritedIntentSummaryState(state string) bool {
	switch state {
	case "done", "blocked", "exhausted", "stopped":
		return true
	default:
		return false
	}
}

// compactNode distills any exploration node to id + summary + state, dropping the
// big detail/evidence (fetch that on demand via node_detail). It also carries the
// provenance (#124, F4): origin is the writer recorded by the server (worker-N,
// planner, human, orchestrator), source is the declared source of a fact.
func compactNode(n *db.Node) map[string]any {
	var p map[string]any
	_ = json.Unmarshal(n.Payload, &p)
	m := map[string]any{"id": n.ID, "state": n.State, "summary": p["summary"]}
	if n.Origin != "" {
		m["origin"] = n.Origin
	}
	if s, ok := p["source"].(string); ok && s != "" {
		m["source"] = s
	}
	if prov, ok := p["provenance"].(string); ok && prov != "" {
		m["provenance"] = prov
		if id, ok := p["provenance_activity_id"]; ok && id != nil {
			m["provenance_activity_id"] = id
		}
	}
	if n.Inherited {
		inheritedMap(m, n.SourceTaskID)
	}
	return m
}

// compactFinding is compactNode plus the vuln-specific vulnclass/severity and
// the triage status mirrored onto the node payload by SetFindingStatus.
func compactFinding(n *db.Node) map[string]any {
	var p map[string]any
	_ = json.Unmarshal(n.Payload, &p)
	m := map[string]any{"id": n.ID, "state": n.State, "summary": p["summary"]}
	if n.Inherited {
		inheritedMap(m, n.SourceTaskID)
	}
	if vc, ok := p["vulnclass"]; ok && vc != nil && vc != "" {
		m["vulnclass"] = vc
	}
	if sv, ok := p["severity"]; ok && sv != nil && sv != "" {
		m["severity"] = sv
	}
	if st, ok := p["status"]; ok && st != nil && st != "" {
		m["status"] = st
	}
	return m
}

func findingPayloadStatus(n *db.Node) string {
	var p map[string]any
	_ = json.Unmarshal(n.Payload, &p)
	st, _ := p["status"].(string)
	return strings.ToLower(strings.TrimSpace(st))
}

// findingTriageBlocksGoal is true when the finding's triage label says it is
// not a vulnerability to close a goal on. Delegates to db.FindingStatusInvalidatesGoal
// so prove_goal and DB goal-reopen logic share one list and cannot drift (#269).
func findingTriageBlocksGoal(status string) bool {
	return db.FindingStatusInvalidatesGoal(status)
}

func countActionableFindings(nodes []*db.Node) int {
	n := 0
	for _, node := range nodes {
		if !findingTriageBlocksGoal(findingPayloadStatus(node)) {
			n++
		}
	}
	return n
}

func (t *ToolSet) listFindings() actool.CoreTool {
	return t.readExpTool("list_findings", "List the [confirmed findings] of this task and directly related tasks (compact: id+task_id+intent_id+vulnclass+severity+summary+state+status). Related-task entries carry source_task_id/inherited=true and are read-only. Only findings here; for ordinary exploration facts use list_facts, for details node_detail(id).",
		obj(map[string]any{}),
		func(context.Context, json.RawMessage) (actool.Result, error) {
			f, _ := t.ts.ListByKindWithSources(db.KindFinding, 500)
			if err := t.ts.PopulateFindingTrafficIDs(f); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			intentOf, _ := t.ts.FindingIntentsWithSources() // finding id -> the intent id that produced it
			taskID := t.taskID
			if taskID <= 0 {
				taskID, _ = t.ts.TaskID()
			}
			out := make([]map[string]any, 0, len(f))
			for _, n := range f {
				m := compactFinding(n)
				if n.FindingID > 0 {
					m["finding_id"], m["finding_node_id"], m["traffic_count"] = n.FindingID, n.ID, n.TrafficCount
				}
				if n.Inherited {
					m["task_id"] = n.SourceTaskID
				} else {
					m["task_id"] = taskID
				}
				if iid, ok := intentOf[n.ID]; ok {
					m["intent_id"] = iid
				}
				out = append(out, m)
			}
			return jsonResult(out)
		})
}

// factsPageSize is the default page size for list_facts. Facts pile up on long
// tasks; returning all of them at once (the old behaviour) could blow up the
// context, so default to the newest page and let the agent page/filter for more.
const factsPageSize = 20

// toolPageMax is the largest page an agent list tool will return or allocate.
// list_facts already stops at 100. The same ceiling keeps a model-supplied
// limit from becoming a slice allocation or an unbounded query.
const toolPageMax = 100

// toolOffsetMax bounds a model-supplied SQL offset. The page size is already
// capped; this stops a huge offset from turning one call into a long scan.
const toolOffsetMax = 1_000_000

// toolPageIndexMax bounds the page number used with a capped page size so the
// offset multiplication cannot overflow.
const toolPageIndexMax = 10_000

func clampToolLimit(n, def int) int {
	if n <= 0 {
		return def
	}
	if n > toolPageMax {
		return toolPageMax
	}
	return n
}

func clampToolOffset(n int) int {
	if n < 0 {
		return 0
	}
	if n > toolOffsetMax {
		return toolOffsetMax
	}
	return n
}

func clampToolPage(n int) int {
	if n <= 0 {
		return 1
	}
	if n > toolPageIndexMax {
		return toolPageIndexMax
	}
	return n
}

func (t *ToolSet) listFacts() actool.CoreTool {
	return t.readExpTool("list_facts", "Page through the [exploration facts/conclusions] of this task and directly related tasks, newest first (compact: id+summary+state+origin+source; origin is the writer, source the declared source of the content; overlong summaries are truncated — full text via node_detail(id)). All parameters optional: limit (default 20, max 100), before (cursor; pass the previous page's next_before for an older page; omit/0 = the newest page), q (filter by summary keyword). Returns {facts, total, has_more, next_before}: total is the filtered count; when has_more=true, keep paging with next_before. Related-task entries carry source_task_id/inherited=true and are read-only. For findings see list_findings.",
		obj(map[string]any{
			"limit":  intp("number of entries to return, default 20, max 100"),
			"before": intp("pagination cursor: return only older facts with id below this value; omit or 0 = the newest page"),
			"q":      str("filter facts by summary keyword (case-insensitive); omit = no filter"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Limit  int    `json:"limit"`
				Before int64  `json:"before"`
				Q      string `json:"q"`
			}
			_ = json.Unmarshal(in, &a)
			limit := a.Limit
			if limit <= 0 {
				limit = factsPageSize
			}
			if limit > 100 {
				limit = 100
			}
			f, hasMore, total, err := t.ts.ListByKindPageWithSources(db.KindFact, a.Before, limit, strings.TrimSpace(a.Q))
			if err != nil {
				return actool.Result{}, err
			}
			out := make([]map[string]any, 0, len(f))
			for _, n := range f {
				out = append(out, compactFact(n))
			}
			res := map[string]any{"facts": out, "total": total, "has_more": hasMore}
			if hasMore && len(f) > 0 {
				res["next_before"] = f[len(f)-1].ID // pass it back to get the next (older) page
			}
			return jsonResult(res)
		})
}

// factSummaryMax caps a fact summary in list_facts output and in the overview's
// recent_facts (#124, F3). Facts carry one-line conclusions, but nothing enforces
// brevity; a runaway summary must not bloat a whole page, nor carry a long
// payload into every planner and worker message. Full text stays available via
// node_detail(id).
const factSummaryMax = 160

// compactFact is compactNode with the summary rune-capped for list_facts and
// recent_facts, so they stay bounded regardless of how long any summary grew.
func compactFact(n *db.Node) map[string]any {
	m := compactNode(n)
	if s, ok := m["summary"].(string); ok && len([]rune(s)) > factSummaryMax {
		m["summary"] = string([]rune(s)[:factSummaryMax]) + "…"
		m["summary_truncated"] = true
	}
	return m
}

func (t *ToolSet) nodeDetail() actool.CoreTool {
	return t.readExpTool("node_detail", "Fetch the full content of an [exploration graph node] by id from this task or a directly related task. Inherited nodes carry source_task_id/inherited=true and are read-only. Only for exploration node ids returned by list_facts/list_findings/graph_overview; for assets use list_assets/asset_neighbors.",
		obj(map[string]any{"id": idp("exploration graph node id (not an asset id)")}, "id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				ID json.RawMessage `json:"id"`
			}
			_ = json.Unmarshal(in, &a)
			id := pid(a.ID)
			if id <= 0 {
				return actool.Errorf("id is required"), nil
			}
			n, err := t.ts.GetNodeWithSources(id)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if n == nil {
				return actool.Errorf(fmt.Sprintf("exploration node %d not found. If you meant an asset, use list_assets / asset_neighbors (assets and exploration nodes are different id spaces; an asset id cannot be passed to node_detail).", id)), nil
			}
			if err := t.ts.PopulateFindingTrafficIDs([]*db.Node{n}); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(n) // full payload incl. detail / evidence, plus explicit finding IDs
		})
}

// --- planner write tools ---

// intentItem is one exploration direction of an add_intent batch/single call.
type intentItem struct {
	Summary      string            `json:"summary"`
	AssetIDs     []json.RawMessage `json:"asset_ids"`
	ParentIDs    []json.RawMessage `json:"parent_ids"`
	Priority     int               `json:"priority"`
	HypothesisID json.RawMessage   `json:"hypothesis_id"`
	NewEvidence  string            `json:"new_evidence"`
	ReopenReason string            `json:"reopen_reason"`
	Gains        []json.RawMessage `json:"gains"`
	Consumes     []json.RawMessage `json:"consumes"`
	WaitForLease bool              `json:"wait_for_lease,omitempty"`
}

// addOneIntent creates one intent node, links its upstream lineage, and returns the id.
// Constraint: an intent may anchor only on confirmed knowledge — every parent_id must
// be an existing fact/finding node (cannot attach to other intents/goals/hints). Leave
// parent_ids empty for a top-level brand-new direction; it falls back to the origin
// fact. This enforces at the creation path that "every intent links to a fact node and
// is finding-driven rather than planned out of thin air".
func (t *ToolSet) addOneIntent(it intentItem) (int64, error) {
	if strings.TrimSpace(it.Summary) == "" {
		return 0, fmt.Errorf("summary must not be empty")
	}
	if err := t.checkClosedHypothesis(it); err != nil {
		return 0, err
	}
	if err := t.checkActiveLeaseForNewIntent(it); err != nil {
		return 0, err
	}
	gateWarn, err := t.checkGateConstantIntent(it)
	if err != nil {
		return 0, err
	}
	capWarn, err := t.checkIntentCapabilities(it)
	if err != nil {
		return 0, err
	}
	// Validate anchors first (before creating the node, so a bad anchor leaves no orphan intent).
	parents := pidList(it.ParentIDs)
	for _, pidv := range parents {
		n, err := t.ts.GetNodeWithSources(pidv)
		if err != nil || n == nil {
			return 0, fmt.Errorf("parent_id %d does not exist in this task or directly related tasks: parent_ids must be ids of existing [fact/finding] nodes; leave parent_ids empty for a top-level brand-new direction", pidv)
		}
		if n.Kind != db.KindFact && n.Kind != db.KindFinding {
			return 0, fmt.Errorf("parent_id %d is a %q node and cannot anchor an intent: intents can only anchor on confirmed [fact/finding] nodes, not on intents/goals/hints; leave parent_ids empty for a top-level brand-new direction", pidv, n.Kind)
		}
	}
	priority := it.Priority
	if priority == 0 {
		priority = 5
	}
	anchors := pidList(it.AssetIDs)
	// Asset interception: if the assets bound to an intent hit the system's asset
	// interception rules, the intent is forbidden from being dispatched.
	if t.as != nil && len(anchors) > 0 {
		hits, err := t.as.CheckAssetsIntercept(t.taskID, anchors)
		if err != nil {
			return 0, fmt.Errorf("asset interception check failed: %w", err)
		}
		if len(hits) > 0 {
			var b strings.Builder
			fmt.Fprintf(&b, "the assets bound to intent \"%s\" failed the test-scope check; stop testing the related assets:", it.Summary)
			for _, h := range hits {
				fmt.Fprintf(&b, "\n - %s", h.Describe())
			}
			return 0, fmt.Errorf("%s", b.String())
		}
	}
	if t.ts != nil && strings.TrimSpace(it.ReopenReason) == "" && strings.TrimSpace(it.NewEvidence) == "" {
		if existing, err := t.ts.ListByKind(db.KindIntent, 500); err == nil && len(existing) > 0 {
			var openRunningIDs []int64
			for _, n := range existing {
				if n != nil && (n.State == "open" || n.State == "running") {
					openRunningIDs = append(openRunningIDs, n.ID)
				}
			}
			var anchorMap map[int64][]int64
			if len(openRunningIDs) > 0 {
				anchorMap, _ = t.ts.NodeAssets(openRunningIDs)
			}
			if dup := findDuplicateIntent(existing, anchorMap, it.Summary, anchors, it.ReopenReason, it.NewEvidence); dup != nil {
				return 0, fmt.Errorf("duplicate intent: %s intent #%d already covers this direction and asset(s); wait for or reuse intent #%d instead of spawning a duplicate worker (or pass reopen_reason/new_evidence if new evidence justifies re-running)", dup.State, dup.ID, dup.ID)
			}
		}
	}
	payload := map[string]any{"summary": it.Summary}
	if len(anchors) > 0 {
		payload["asset_ids"] = anchors
	}
	if len(it.Gains) > 0 {
		payload["gains"] = it.Gains
	}
	if len(it.Consumes) > 0 {
		payload["consumes"] = it.Consumes
	}
	if it.WaitForLease {
		payload["wait_for_lease"] = true
	}
	if capWarn != "" {
		payload["capability_shadow_warning"] = capWarn
	}
	if gateWarn != "" {
		payload["gate_constant_shadow_warning"] = gateWarn
	}
	id, err := t.ts.AddIntent(payload, priority, anchors, "planner")
	if err != nil {
		return 0, err
	}
	// upstream lineage: link each (validated) fact/finding parent → this intent, so
	// "multiple facts combine into one new intent" is expressible.
	for _, parent := range parents {
		_ = t.ts.Link(parent, db.RelDerivedFrom, id)
	}
	// a top-level intent (no explicit parent) connects to the origin fact, so every
	// intent still traces back to a fact node — at task start the only fact is the
	// origin, and the first intents derive from it.
	if len(parents) == 0 {
		if origin, _ := t.ts.OriginFactID(); origin > 0 {
			_ = t.ts.Link(origin, db.RelDerivedFrom, id)
		}
	}
	return id, nil
}

func (t *ToolSet) addIntent() actool.CoreTool {
	return t.writeExpTool("add_intent", "Generate [exploration directions] into the frontier and link them into the exploration graph. An intent is an open exploration direction, not a fixed type — describe freely in one summary sentence what to explore/verify/exploit.\n"+
		"★Batch preferred: put multiple new directions filtered in one round into the intents array in a single submission (saves round trips vs. one call per item). Returns an ids array, same length and order as intents (failed items get id=0, details in errors). For a single intent, omit intents and pass the top-level summary.\n"+
		"Stateful targets: check mutation_leases / lease_status before dispatching a competing mutating intent on an already-leased host (prefer read-only work, wait, or kill_work if stale).",
		obj(map[string]any{
			"intents":        map[string]any{"type": "array", "description": "[Prefer this] array of exploration directions to add, processed in order. Each element has the same fields as the top-level ones below (summary/asset_ids/parent_ids/priority). The returned ids match this array in length and order.", "items": map[string]any{"type": "object"}},
			"summary":        str("[single] one sentence describing this exploration direction: what to do + why. Just write the direction clearly; asset ids are not required."),
			"asset_ids":      map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "the [target asset ids] this direction tests/attacks (**pass whenever possible**, 0/1/many; these are asset ids from list_assets, not exploration node ids): which assets (sites/endpoints/parameters/hosts etc.) this direction targets. Whenever the direction revolves around concrete assets, be sure to pass them — it is the structured marker of 'which targets this exploration hits', used for coverage dedup and linking the intent into the asset lineage. Leave empty only for pure global recon with truly no concrete target assets."},
			"parent_ids":     map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "upstream anchor ids (optional, 0/1/many): which [confirmed fact/finding] nodes this direction is synthesized from. **Only existing fact/finding node ids may be passed — not intents/goals/hints** — an intent must anchor on confirmed knowledge, finding-driven rather than planned out of thin air. Pass several when multiple facts jointly produce one new intent; leave empty for a top-level brand-new recon direction (it is automatically attached to the task's origin fact)."},
			"priority":       intp("priority 0-10, default 5"),
			"hypothesis_id":  idp("optional: hypothesis node id this intent tests"),
			"new_evidence":   str("required when reopening a closed hypothesis"),
			"reopen_reason":  str("required when reopening a closed hypothesis"),
			"gains":          map[string]any{"type": "array", "description": "capabilities this intent aims to acquire (capability ids or {verb,object} objects)", "items": map[string]any{}},
			"consumes":       map[string]any{"type": "array", "description": "capabilities this intent depends on (capability ids or {verb,object} objects)", "items": map[string]any{}},
			"wait_for_lease": map[string]any{"type": "boolean", "description": "set true when queuing a mutating intent intentionally onto a host with an active mutation lease so the worker calls wait_for_lease first"},
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Intents    []intentItem `json:"intents"`
				intentItem              // single mode: top-level summary/asset_ids/parent_ids/priority
			}
			_ = json.Unmarshal(in, &a)
			batch := len(a.Intents) > 0
			items := a.Intents
			if !batch {
				items = []intentItem{a.intentItem}
			}

			ids := make([]int64, len(items))
			errs := map[string]string{}
			createdAny := false
			for i, it := range items {
				id, err := t.addOneIntent(it)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				ids[i] = id
				createdAny = true
			}

			// A human drops an intent directly via the main agent → if the task is done
			// (the goalless branch with no open goals), pull it back to running so a
			// worker can claim this intent. resumeTask is wired only by the main agent's
			// Chat (SetResumeTask); the planner's ToolSet has nil, so this section is a
			// no-op when the planner itself calls add_intent and doesn't disturb its
			// normal intent production. The intent node is already created above (open),
			// so it won't be misjudged as drained on revival.
			if createdAny && t.resumeTask != nil {
				t.resumeTask()
			}

			if !batch { // single: keep the original return
				if e, bad := errs["0"]; bad {
					return actool.Errorf(e), nil
				}
				return actool.Text(fmt.Sprintf("intent created: %d", ids[0])), nil
			}
			out := map[string]any{"ids": ids}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			return jsonResult(out)
		})
}

func (t *ToolSet) listGoals() actool.CoreTool {
	return t.readExpTool("list_goals", "List this task's goal nodes and their states (open/met), for judging whether they are met.",
		obj(map[string]any{}),
		func(context.Context, json.RawMessage) (actool.Result, error) {
			g, _ := t.ts.ListByKind(db.KindGoal, 100)
			return jsonResult(g)
		})
}

// SetTrafficProofChecker wires a live capture-store verifier used by prove_goal
// when checking a finding's bound traffic_ref. Returning an error fails closed.
func (t *ToolSet) SetTrafficProofChecker(fn func(ctx context.Context, trafficID string) (bool, error)) {
	t.trafficProofChecker = fn
}

// normalizeOperatorMatchText collapses runs of whitespace and lowercases text
// so prove_goal can verify that an operator_input fact's summary is contained
// in its verified human-message evidence without extrapolating new claims.
func normalizeOperatorMatchText(s string) string {
	return strings.Join(strings.Fields(strings.ToLower(s)), " ")
}

func (t *ToolSet) proveGoal() actool.CoreTool {
	return t.writeExpTool("prove_goal", "Call when you judge that a finding/fact proves a goal met: links the evidence node to the goal node and marks the goal met. Evidence must belong to this task (facts or findings from linked tasks cannot close this task's goals). A finding closes a goal ONLY when it has at least one server-verified bound traffic_ref whose host matches the finding's asset (recomputed from current bindings, so a later bind_finding_traffic counts); an unbound finding stays recorded and visible but cannot close a goal. Non-HTTP goals (TCP, DNS, cloud without packets) can close with an observed task-scoped tool_output fact tied to a recorded tool_result activity in this task, or an observed operator_input fact that quotes a human message in this task. Facts with missing, unverified, or legacy provenance fail closed. A finding whose triage status is false_positive, duplicate, or ignored is refused. Any other evidence is refused and the goal stays open.",
		obj(map[string]any{
			"goal_id":     idp("goal node id"),
			"evidence_id": idp("id of the finding/fact node that proves it"),
			"reason":      str("why this evidence satisfies the goal"),
		}, "goal_id", "evidence_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				GoalID     json.RawMessage `json:"goal_id"`
				EvidenceID json.RawMessage `json:"evidence_id"`
				Reason     string          `json:"reason"`
			}
			_ = json.Unmarshal(in, &a)
			goal, ev := pid(a.GoalID), pid(a.EvidenceID)
			if goal == 0 || ev == 0 {
				return actool.Errorf("goal_id and evidence_id are required"), nil
			}
			goalNode, err := t.ts.GetNode(goal)
			if err != nil || goalNode == nil || goalNode.Kind != db.KindGoal {
				return actool.Errorf("goal_id must be a goal node of this task (related-task goals are read-only)"), nil
			}
			// Task-local only: evidence from a linked/source task must never close this task's goal.
			evidenceNode, err := t.ts.GetNode(ev)
			if err != nil || evidenceNode == nil || (evidenceNode.Kind != db.KindFact && evidenceNode.Kind != db.KindFinding) {
				return actool.Errorf("evidence_id must be a fact/finding node of this task (evidence from linked tasks cannot close this task's goals)"), nil
			}
			// A fact proves a goal only when it was directly observed AND carries
			// server-verified task-scoped provenance (#124, F5, #602): missing,
			// unverified, or retired provenance fails closed and keeps the goal open.
			cp, isCap := isCapabilityNode(evidenceNode)
			if isCap && !cp.Verified {
				return actool.Errorf(fmt.Sprintf("prove_goal refused: capability #%d is unverified (requires a proving finding, fact, or traffic reference)", ev)), nil
			}
			if evidenceNode.Kind == db.KindFact && !isCap {
				var fp map[string]any
				_ = json.Unmarshal(evidenceNode.Payload, &fp)
				provRaw, _ := fp["provenance"].(string)
				prov := strings.ToLower(strings.TrimSpace(provRaw))
				switch prov {
				case factProvenanceOperator, factProvenanceRecorded:
					// Allowed provenances; validated against source and task activity below.
				case factProvenanceUnverified:
					note, _ := fp["provenance_note"].(string)
					if note == "" {
						note = "its evidence is not tied to a recorded activity"
					}
					return actool.Errorf(fmt.Sprintf("prove_goal refused: fact %d is unverified (%s). Goal %d stays open: use a verified finding, a task-scoped observed tool_output fact tied to recorded tool_result activity, or a fact backed by a recorded operator message.", ev, note, goal)), nil
				default:
					return actool.Errorf(fmt.Sprintf("prove_goal refused (fail-closed): fact %d has missing or unverified provenance %q. Goal %d stays open: prove it with a verified finding, a task-scoped observed tool_output fact tied to recorded tool_result activity, or an operator_input fact.", ev, provRaw, goal)), nil
				}
				confidence, _ := fp["confidence"].(string)
				if strings.ToLower(strings.TrimSpace(confidence)) != "observed" {
					if confidence == "" {
						confidence = "none"
					}
					return actool.Errorf(fmt.Sprintf("prove_goal refused: fact %d has confidence %q, and a fact proves a goal only when its confidence is \"observed\". Goal %d stays open: prove it with a finding backed by verified bound traffic, a task-scoped observed tool_output fact, or an operator_input fact.", ev, confidence, goal)), nil
				}
				sourceRaw, _ := fp["source"].(string)
				source := strings.ToLower(strings.TrimSpace(sourceRaw))
				// A fact whose declared source is the target's own response is not
				// authoritative (#124, F4): the target could have planted it.
				if source == factSourceTargetResponse {
					return actool.Errorf(fmt.Sprintf("prove_goal refused: fact %d has source \"target_response\" (its content comes from the target, which could have planted it), and such a fact never proves a goal. Goal %d stays open: prove it with a finding backed by verified bound traffic or with a verified task-scoped tool_output/operator_input fact.", ev, goal)), nil
				}
				// Verify source matches provenance and references an actual activity of THIS task.
				var wantOperator bool
				switch {
				case source == factSourceOperatorInput && prov == factProvenanceOperator:
					wantOperator = true
				case source == factSourceToolOutput && prov == factProvenanceRecorded:
					wantOperator = false
				default:
					return actool.Errorf(fmt.Sprintf("prove_goal refused (fail-closed): fact %d source %q with provenance %q cannot prove a goal. Goal %d stays open: use a verified finding, a task-scoped recorded tool_output fact, or an operator_input fact.", ev, sourceRaw, provRaw, goal)), nil
				}
				var actID int64
				if rawID, ok := fp["provenance_activity_id"].(float64); ok && rawID > 0 {
					actID = int64(rawID)
				}
				okAct, err := t.ts.ActivityMatchesProvenance(actID, wantOperator)
				if err != nil {
					return actool.Errorf(fmt.Sprintf("prove_goal refused (fail-closed): fact %d activity verification unavailable (%v). Goal %d stays open.", ev, err, goal)), nil
				}
				if !okAct {
					return actool.Errorf(fmt.Sprintf("prove_goal refused (fail-closed): fact %d is not backed by a matching recorded activity in this task. Goal %d stays open.", ev, goal)), nil
				}
				// For operator_input facts, prevent a benign real operator quote in
				// evidence from smuggling an unrelated summary claim (e.g. "admin access
				// granted"): the normalized summary must appear inside the verified
				// operator evidence quote. tool_output paths stay unchanged.
				if source == factSourceOperatorInput {
					summaryRaw, _ := fp["summary"].(string)
					evidenceRaw, _ := fp["evidence"].(string)
					normSummary := normalizeOperatorMatchText(summaryRaw)
					normEvidence := normalizeOperatorMatchText(evidenceRaw)
					if normSummary == "" || normEvidence == "" || !strings.Contains(normEvidence, normSummary) {
						return actool.Errorf(fmt.Sprintf("prove_goal refused (fail-closed): operator_input fact %d summary %q is not contained in its verified operator evidence quote. Goal %d stays open: quote the operator's actual statement in summary without extrapolating.", ev, summaryRaw, goal)), nil
					}
				}
			}
			if evidenceNode.Kind == db.KindFinding {
				triage := findingPayloadStatus(evidenceNode)
				if findingTriageBlocksGoal(triage) {
					return actool.Errorf(fmt.Sprintf("prove_goal refused: finding %d has status %q, and a false_positive, duplicate, or ignored finding never proves a goal. Goal %d stays open: prove it with a confirmed finding or with an observed fact.", ev, triage, goal)), nil
				}
			}
			// A finding closes a goal only when server-side verification confirms at least
			// one bound traffic_ref matching the finding's asset host (#124, P4.3), or
			// when traffic capture is globally disabled and the finding carries observed
			// evidence/PoC backed by a recorded tool_result activity (or S1 verified=true).
			// Lookup errors always fail closed.
			if evidenceNode.Kind == db.KindFinding {
				captureOff := t.trafficDisabled || trafficCaptureExplicitlyOff()
				if !captureOff && findingIsStaticAnalysisUnexecuted(evidenceNode) {
					return actool.Errorf(fmt.Sprintf("prove_goal refused: finding %d has proof_basis \"static-analysis-unexecuted\" and cannot close goal %d when live capture/execution is required. Execute the finding live against the target and attach verbatim tool_result / traffic_refs proof.", ev, goal)), nil
				}
				if captureOff {
					provenByTraffic := false
					if t.trafficProofChecker != nil {
						check, err := t.ts.VerifyFindingProofForNode(ctx, evidenceNode.ID, t.trafficProofChecker)
						if err != nil {
							return actool.Errorf(fmt.Sprintf("prove_goal refused (fail-closed): finding %d proof verification unavailable (%v). Goal %d stays open.", ev, err, goal)), nil
						}
						if check.Proven {
							provenByTraffic = true
						}
					}
					if !provenByTraffic && !t.findingHasVerifiedToolEvidence(evidenceNode) {
						return actool.Errorf(fmt.Sprintf("prove_goal refused: traffic capture is disabled and finding %d lacks observed PoC evidence backed by recorded tool output. Goal %d stays open: attach verbatim tool_result PoC evidence to the finding or prove with an observed task-scoped fact.", ev, goal)), nil
					}
				} else {
					check, err := t.ts.VerifyFindingProofForNode(ctx, evidenceNode.ID, t.trafficProofChecker)
					if err != nil {
						return actool.Errorf(fmt.Sprintf("prove_goal refused (fail-closed): finding %d proof verification unavailable (%v). Goal %d stays open.", ev, err, goal)), nil
					}
					if !check.Proven {
						return actool.Errorf(fmt.Sprintf("prove_goal refused: finding %d cannot close goal %d (%s). The finding remains recorded and visible; bind at least one verified traffic_ref matching the finding's asset via bind_finding_traffic, or for non-HTTP goals prove with a fact backed by a recorded operator message. Goal %d stays open.", ev, goal, check.Reason, goal)), nil
					}
				}
			}
			_ = t.ts.Link(ev, db.RelProves, goal)
			_ = t.ts.SetNodeState(goal, "met")
			// Each time a goal is marked met, check whether [all goals] of this task are
			// met; if so, automatically judge the task complete (set GoalMet) — no need to
			// rely on the model explicitly calling goal_met.
			if goals, err := t.ts.ListByKind(db.KindGoal, 1000); err == nil && len(goals) > 0 {
				allMet := true
				for _, g := range goals {
					if g.State != "met" {
						allMet = false
						break
					}
				}
				if allMet {
					t.GoalMet = true
					t.Reason = fmt.Sprintf("all %d goals are met (last triggered by goal %d)", len(goals), goal)
					return actool.Text(fmt.Sprintf("goal %d marked met; all goals of this task are met — the task is automatically judged complete", goal)), nil
				}
			}
			return actool.Text(fmt.Sprintf("goal %d marked met", goal)), nil
		})
}

func (t *ToolSet) goalMet() actool.CoreTool {
	return t.writeExpTool("goal_met", "[End the entire task immediately] — call only when you are sure [all of the task's goals are truly met and it is complete overall] (note: the task as a [whole]; having met just one goal / one flag / one finding [does not count] — in that case mark that goal with prove_goal). ⚠️ It is NOT for \"ending this planning round\": if there is no new intent to dispatch this round, or you're waiting on worker output, [just end the round — do NOT call this tool] (0 intents is a perfectly normal outcome). Prefer prove_goal to prove goals one by one; goal_met is only a means to skip per-goal proofs and complete the task globally.",
		obj(map[string]any{"reason": str("grounds for completion (must be evidence that the goals are truly met, not a round-ending reason like 'no new directions this round')")}, "reason"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct{ Reason string }
			_ = json.Unmarshal(in, &a)
			// goal_met ends the task only when no goal node is open (#124, F5). A task
			// without goal nodes keeps the old behavior.
			if !t.coverageDisabled && isRouteExhaustionClaim(a.Reason) {
				if gerr := missingDiscoveryCoverageErrorForClaim(t.ts, a.Reason); gerr != nil {
					return actool.Errorf(gerr.Error()), nil
				}
			}
			goals, err := t.ts.ListByKind(db.KindGoal, 1000)
			if err != nil {
				return actool.Errorf("goal_met refused: the goals of this task could not be read (" + err.Error() + "); the task stays open"), nil
			}
			open := 0
			for _, g := range goals {
				if g.State != "met" {
					open++
				}
			}
			if open > 0 {
				return actool.Errorf(fmt.Sprintf("goal_met refused: %d of %d goals of this task are still open; the task stays open. Prove each one with prove_goal(goal_id, evidence_id, reason): the task completes automatically when its last goal is marked met.", open, len(goals))), nil
			}
			t.GoalMet = true
			t.Reason = a.Reason
			return actool.Text("acknowledged: goal marked met"), nil
		})
}

// --- worker write tools ---

func duplicateFindingNote(matchDesc string, findingID, nodeID int64) string {
	return fmt.Sprintf("%s matched already registered finding_id %d (exploration node %d), so no new finding was created. "+
		"Workers do not have update_finding_report: attach missing evidence via record_fact (citing finding node %d), or if this is a genuinely distinct defect (different mechanics, endpoint, parameter, or root cause), call report_finding again with force_register=true. "+
		"If you are the reporter agent, use update_finding_report with finding_id=%d (exploration node ID).",
		matchDesc, findingID, nodeID, nodeID, nodeID)
}

// findingHasObservedEvidence reports whether a finding node carries non-empty
// observed PoC/evidence in its payload when traffic capture is globally disabled.
func findingHasObservedEvidence(n *db.Node) bool {
	return extractFindingEvidenceText(n) != ""
}

func extractFindingEvidenceText(n *db.Node) string {
	if n == nil || len(n.Payload) == 0 {
		return ""
	}
	var p map[string]any
	if err := json.Unmarshal(n.Payload, &p); err != nil {
		return ""
	}
	if src, ok := p["source"].(string); ok && strings.EqualFold(strings.TrimSpace(src), factSourceTargetResponse) {
		return ""
	}
	if conf, ok := p["confidence"].(string); ok && strings.TrimSpace(conf) != "" && !strings.EqualFold(strings.TrimSpace(conf), "observed") {
		return ""
	}
	if v, ok := p["verified"].(bool); ok && !v {
		return ""
	}
	if s, ok := p["evidence"].(string); ok && strings.TrimSpace(s) != "" {
		return strings.TrimSpace(s)
	}
	if m, ok := p["evidence"].(map[string]any); ok {
		if poc, ok := m["poc"].(string); ok && strings.TrimSpace(poc) != "" {
			return strings.TrimSpace(poc)
		}
	}
	if poc, ok := p["poc"].(string); ok && strings.TrimSpace(poc) != "" {
		return strings.TrimSpace(poc)
	}
	return ""
}

// findingHasVerifiedToolEvidence checks payload hygiene and corroborates the
// finding's PoC lines against recorded tool_result activity on the yielding
// intent (or explicit S1 verified=true) so speculative claims cannot close goals.
func (t *ToolSet) findingHasVerifiedToolEvidence(n *db.Node) bool {
	poc := extractFindingEvidenceText(n)
	if poc == "" {
		return false
	}
	var p map[string]any
	if err := json.Unmarshal(n.Payload, &p); err == nil {
		if v, ok := p["verified"].(bool); ok && v {
			return true
		}
	}
	if t == nil || t.ts == nil {
		return false
	}
	lines := factEvidenceLines(poc)
	if len(lines) == 0 {
		return false
	}
	intentIDs := make([]int64, 0, 2)
	seen := map[int64]bool{}
	if t.ownerNode > 0 {
		seen[t.ownerNode] = true
		intentIDs = append(intentIDs, t.ownerNode)
	}
	if edges, err := t.ts.EdgesTouching([]int64{n.ID}); err == nil {
		for _, e := range edges {
			if e.To == n.ID && e.Rel == db.RelYields && e.From > 0 && !seen[e.From] {
				seen[e.From] = true
				intentIDs = append(intentIDs, e.From)
			}
		}
	}
	for _, iid := range intentIDs {
		if _, _, ok, err := t.ts.ToolResultActivityContainingEvidence(iid, lines); err == nil && ok {
			return true
		}
	}
	return false
}

var flagTokenRe = regexp.MustCompile(`(?i)(?:flag|ctf)\{[^}\s]{4,128}\}`)

func extractFlagTokens(texts ...string) []string {
	var out []string
	seen := map[string]bool{}
	for _, txt := range texts {
		for _, tok := range flagTokenRe.FindAllString(txt, -1) {
			if !seen[tok] {
				seen[tok] = true
				out = append(out, tok)
			}
		}
	}
	return out
}

func flagEvidenceVariants(tok string) []string {
	candidates := []string{
		tok,
		url.QueryEscape(tok),
		strings.ReplaceAll(strings.ReplaceAll(tok, "{", `\u007b`), "}", `\u007d`),
		strings.ReplaceAll(strings.ReplaceAll(tok, "{", "&#123;"), "}", "&#125;"),
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(candidates))
	for _, c := range candidates {
		if c != "" && !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	return out
}

func findingIsStaticAnalysisUnexecuted(n *db.Node) bool {
	if n == nil || len(n.Payload) == 0 {
		return false
	}
	var p map[string]any
	if json.Unmarshal(n.Payload, &p) != nil {
		return false
	}
	if pb, ok := p["proof_basis"].(string); ok && strings.EqualFold(strings.TrimSpace(pb), "static-analysis-unexecuted") {
		return true
	}
	if s, ok := p["summary"].(string); ok && strings.Contains(strings.ToLower(s), "static-analysis-unexecuted") {
		return true
	}
	if s, ok := p["evidence"].(string); ok && strings.Contains(strings.ToLower(s), "static-analysis-unexecuted") {
		return true
	}
	if m, ok := p["evidence"].(map[string]any); ok {
		if poc, ok := m["poc"].(string); ok && strings.Contains(strings.ToLower(poc), "static-analysis-unexecuted") {
			return true
		}
	}
	return false
}

func (t *ToolSet) effectiveIntentID(ctx context.Context, explicit int64) int64 {
	if explicit > 0 {
		return explicit
	}
	if ctx != nil {
		if ri := RunInfoFrom(ctx); ri.IntentID > 0 {
			return ri.IntentID
		}
		if actor, ok := intercept.StatefulActorFromContext(ctx); ok && actor.IntentID > 0 {
			return actor.IntentID
		}
	}
	if t != nil {
		if ri := t.runningIntent(); ri > 0 {
			return ri
		}
		if t.ownerNode > 0 {
			return t.ownerNode
		}
	}
	return 0
}

func extractFindingHostsAndURLs(texts ...string) (hosts []string, urls []string) {
	seenHost := map[string]bool{}
	seenURL := map[string]bool{}
	addHost := func(raw string) {
		if h := normalizeTrafficHostname(raw); h != "" && !seenHost[h] {
			seenHost[h] = true
			hosts = append(hosts, h)
		}
	}
	for _, txt := range texts {
		for _, raw := range fpURLRe.FindAllString(txt, 16) {
			cleaned := strings.TrimRight(raw, ".,;:!?)`'\x22")
			if u, err := url.Parse(cleaned); err == nil && u.Hostname() != "" {
				addHost(u.Hostname())
				uNorm := strings.ToLower(strings.TrimRight(u.String(), "/"))
				if !seenURL[uNorm] {
					seenURL[uNorm] = true
					urls = append(urls, uNorm)
				}
			}
		}
		for _, pt := range extractProbeTargets("Bash", txt) {
			addHost(pt.host)
		}
	}
	return hosts, urls
}

func assetMatchesCandidateHosts(a *db.Asset, hosts []string, urls []string) (exactMatch bool, rootMatch bool) {
	if a == nil || a.ID <= 0 {
		return false, false
	}
	assetURL := ""
	assetURLHost := ""
	if strings.TrimSpace(a.URL) != "" {
		if u, err := url.Parse(strings.TrimSpace(a.URL)); err == nil {
			assetURL = strings.ToLower(strings.TrimRight(u.String(), "/"))
			assetURLHost = normalizeTrafficHostname(u.Hostname())
		}
	}
	if assetURL != "" {
		for _, cu := range urls {
			if cu == assetURL || strings.HasPrefix(cu, assetURL+"/") || strings.HasPrefix(cu, assetURL+"?") {
				return true, false
			}
		}
	}
	domain := normalizeTrafficHostname(a.Domain)
	ip := normalizeTrafficHostname(a.IP)
	specificEndpointAsset := false
	if strings.TrimSpace(a.URL) != "" {
		if u, err := url.Parse(strings.TrimSpace(a.URL)); err == nil {
			p := strings.TrimRight(u.Path, "/")
			if p != "" && p != "/" {
				specificEndpointAsset = true
			}
		}
	}
	hasURLQueryOrPath := false
	for _, cu := range urls {
		if pu, err := url.Parse(cu); err == nil {
			if p := strings.TrimRight(pu.Path, "/"); p != "" && p != "/" {
				hasURLQueryOrPath = true
				break
			}
		}
	}
	if specificEndpointAsset && hasURLQueryOrPath {
		return false, false
	}
	for _, h := range hosts {
		if h == "" {
			continue
		}
		if h == domain || h == ip || h == assetURLHost {
			return true, false
		}
		for _, bd := range a.BoundDomains {
			if h == normalizeTrafficHostname(bd) {
				return true, false
			}
		}
		if a.Type == "root_domain" && domain != "" && (h == domain || strings.HasSuffix(h, "."+domain)) {
			rootMatch = true
		}
	}
	return false, rootMatch
}

func matchAssetIDsFromSlice(assets []*db.Asset, hosts []string, urls []string) []int64 {
	var exactIDs, rootIDs []int64
	seenExact := map[int64]bool{}
	seenRoot := map[int64]bool{}
	for _, a := range assets {
		exact, root := assetMatchesCandidateHosts(a, hosts, urls)
		if exact && !seenExact[a.ID] {
			seenExact[a.ID] = true
			exactIDs = append(exactIDs, a.ID)
		} else if root && !seenRoot[a.ID] {
			seenRoot[a.ID] = true
			rootIDs = append(rootIDs, a.ID)
		}
	}
	if len(exactIDs) > 0 {
		return exactIDs
	}
	return rootIDs
}

func (t *ToolSet) autoInheritFindingAssetIDs(intentID int64, name, summary, evidence string, explicit []int64) []int64 {
	if len(explicit) > 0 {
		return explicit
	}
	if intentID > 0 && t.ts != nil {
		if anchorMap, err := t.ts.NodeAssets([]int64{intentID}); err == nil && len(anchorMap[intentID]) > 0 {
			var inherited []int64
			seen := map[int64]bool{}
			for _, id := range anchorMap[intentID] {
				if id > 0 && !seen[id] {
					seen[id] = true
					inherited = append(inherited, id)
				}
			}
			if len(inherited) > 0 {
				return inherited
			}
		}
		if node, err := t.ts.GetNode(intentID); err == nil && node != nil {
			var p map[string]any
			_ = json.Unmarshal(node.Payload, &p)
			idSet := nodeAssetIDSet(node, p, nil)
			if len(idSet) > 0 {
				inherited := make([]int64, 0, len(idSet))
				for id := range idSet {
					inherited = append(inherited, id)
				}
				sort.Slice(inherited, func(i, j int) bool { return inherited[i] < inherited[j] })
				return inherited
			}
		}
	}
	if t.as == nil {
		return nil
	}
	hosts, urls := extractFindingHostsAndURLs(name, summary, evidence)
	if len(hosts) == 0 && intentID > 0 && t.ts != nil {
		if acts, _, err := loadIntentActivities(t.ts, intentID); err == nil && len(acts) > 0 {
			seenH := map[string]bool{}
			for _, tgt := range extractRecentIntentTrafficTargets(t.ts, acts) {
				if tgt.host != "" && !seenH[tgt.host] {
					seenH[tgt.host] = true
					hosts = append(hosts, tgt.host)
				}
			}
		}
	}
	if len(hosts) == 0 && len(urls) == 0 {
		return nil
	}
	if t.taskID > 0 {
		if taskAssets, err := t.as.QueryByTask(t.taskID, "", 200, 0); err == nil && len(taskAssets) > 0 {
			if matched := matchAssetIDsFromSlice(taskAssets, hosts, urls); len(matched) > 0 {
				return matched
			}
		}
		if scopedAssets, err := t.as.QueryDSLInScope("", "", t.taskID, 200, 0); err == nil && len(scopedAssets) > 0 {
			if matched := matchAssetIDsFromSlice(scopedAssets, hosts, urls); len(matched) > 0 {
				return matched
			}
		}
		return nil
	}
	var globalCandidates []*db.Asset
	seenAsset := map[int64]bool{}
	for i, h := range hosts {
		if i >= 5 {
			break
		}
		q := strings.ReplaceAll(h, `"`, "")
		if q == "" {
			continue
		}
		if rows, err := t.as.QueryDSL(fmt.Sprintf("%q", q), "", 0, 50, 0); err == nil {
			for _, a := range rows {
				if a != nil && !seenAsset[a.ID] {
					seenAsset[a.ID] = true
					globalCandidates = append(globalCandidates, a)
				}
			}
		}
	}
	if matched := matchAssetIDsFromSlice(globalCandidates, hosts, urls); len(matched) > 0 {
		return matched
	}
	return nil
}

func (t *ToolSet) addFinding() actool.CoreTool {
	return writeTool("report_finding", "Record a confirmed finding with verifiable proof (command output/logs); pass current intent_id in task context. Returns finding_id and finding_node_id (first line). Unbound findings stay visible, but cannot close a goal via prove_goal until matching verified traffic is bound (non-HTTP goals close via recorded operator-message fact).", obj(map[string]any{
		"vulnclass": str("vulnerability class"), "name": str("vulnerability name"), "severity": str("critical|high|medium|low"), "summary": str("finding summary"),
		"intent_id": idp("current task intent id"), "asset_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "affected asset ids"},
		"evidence":         str("verifiable evidence/PoC"),
		"proof_basis":      str("optional: executed-live|executed-lab|static-analysis-unexecuted"),
		"evidence_hint_id": idp("optional: local task hint node ID carrying traffic_refs (not inherited or other findings' hints)"),
		"traffic_refs": map[string]any{"type": "array", "description": "optional: for HTTP/HTTPS, pass verified traffic IDs in reproduction order; omit/[] for non-HTTP or uncaptured (explain in evidence; never guess IDs or re-probe to pad). Roles: baseline|proof|verification|supporting.",
			"items": obj(map[string]any{"traffic_id": str("traffic ID from traffic_search"), "role": map[string]any{"type": "string", "enum": []string{"baseline", "proof", "verification", "supporting"}}, "note": str("how this traffic supports the finding")}, "traffic_id")},
		"counterevidence":      str("optional: failed variants/bypasses or negatives; fill when confidence is not high (never blocks)"),
		"confidence_rationale": str("optional: observation ruling out benign cause; fill when confidence is not high (never blocks)"),
		"force_register":       map[string]any{"type": "boolean", "description": "optional: bypass advisory duplicate suppression only after suppression when evidence proves a distinct defect"},
	}, "vulnclass", "severity", "summary"), func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		var a struct {
			VulnClass, Name, Severity, Summary, Evidence string
			ProofBasis                                   string            `json:"proof_basis"`
			Counterevidence                              string            `json:"counterevidence"`
			ConfidenceRationale                          string            `json:"confidence_rationale"`
			ForceRegister                                bool              `json:"force_register"`
			IntentID                                     json.RawMessage   `json:"intent_id"`
			AssetIDs                                     []json.RawMessage `json:"asset_ids"`
			TrafficRefs                                  []db.TrafficRef   `json:"traffic_refs"`
			EvidenceHintID                               json.RawMessage   `json:"evidence_hint_id"`
		}
		if err := json.Unmarshal(in, &a); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		if t.ts == nil {
			return actool.Errorf("report_finding requires a task context; from a platform conversation, hand the finding to the corresponding task via add_task_hint with the existing traffic_refs in the hint, and let the task agent register it. Already-registered findings can be bound later via bind_finding_traffic."), nil
		}
		// Auto-binding off: ignore the evidence params instead of rejecting the call.
		// stripTrafficParameters already removes them from the advertised schema, but
		// models routinely emit fields anyway — failing here would discard a confirmed
		// finding over a stray parameter. The success path below reports evidence_status
		// "not_bound" with the "off; link manually on the page" note, which is what the
		// caller needs.
		if !findingTrafficBindingEnabled() {
			a.TrafficRefs, a.EvidenceHintID = nil, nil
		}
		// A model routinely emits "evidence_hint_id": 0 (or null/"") meaning "absent",
		// or passes a stale/non-hint node ID. Because evidence_hint_id is optional and
		// findings without bound traffic are valid (the report agent binds traffic later),
		// a stale or non-local hint ID must degrade cleanly to whatever valid explicit
		// traffic_refs were passed (including none) instead of discarding the finding (#550).
		hintID := pid(a.EvidenceHintID)
		var ignoredHintNote string
		refs, err := t.findingRefsFromHint(hintID, a.TrafficRefs)
		if err != nil {
			if errors.Is(err, errEvidenceHintNotFound) {
				degraded, derr := db.NormalizeTrafficRefs(a.TrafficRefs)
				if derr != nil {
					return actool.Errorf(derr.Error()), nil
				}
				refs = degraded
				ignoredHintNote = fmt.Sprintf("Ignored stale or non-local evidence_hint_id=%d; finding recorded without hint references.", hintID)
			} else if degraded, derr := db.NormalizeTrafficRefs(a.TrafficRefs); derr == nil && len(degraded) > 0 {
				refs = degraded
			} else {
				return actool.Errorf(err.Error()), nil
			}
		}
		explicitIntentID := pid(a.IntentID)
		intentID := t.effectiveIntentID(ctx, explicitIntentID)
		storeIntentID := explicitIntentID
		if storeIntentID <= 0 && intentID > 0 {
			if n, nerr := t.ts.GetNode(intentID); nerr == nil && n != nil && n.Kind == db.KindIntent {
				storeIntentID = intentID
			}
		}
		assetIDs := t.autoInheritFindingAssetIDs(intentID, a.Name, a.Summary, a.Evidence, pidList(a.AssetIDs))
		input := db.RecordFindingInput{TaskID: t.taskID, ExplorationID: t.ts.ID(), IntentID: storeIntentID, VulnClass: a.VulnClass, Name: a.Name, Severity: a.Severity, Summary: a.Summary, Evidence: a.Evidence, Worker: t.worker, AssetIDs: assetIDs, Counterevidence: a.Counterevidence, ConfidenceRationale: a.ConfidenceRationale}
		// Advisory dedup (agent/triage.go): a decision model answers "same defect as
		// an already registered finding?" in one small request instead of a
		// main-model turn. A confident duplicate is not registered a second time —
		// the caller is told which finding to extend. Every failure path (no client,
		// no existing findings, transport error, low confidence) falls through to
		// the normal registration below.
		//
		// force_register is the way back out of a wrong suppression: without it the
		// advice "register it again if it is distinct" is unactionable, because the
		// retry hits the same check and is suppressed again.
		if a.ForceRegister {
			slog.Info("[triage] override: force_register set, registering without duplicate check", "candidate", a.Name)
		} else if dup, ok := t.fingerprintDuplicate(input); ok {
			res := map[string]any{
				"duplicate_of_finding_id":      dup.FindingID,
				"duplicate_of_finding_node_id": dup.NodeID,
				"dedup_source":                 "fingerprint",
				"fingerprint":                  dup.Fingerprint,
				"evidence_status":              "duplicate_not_registered",
				"note":                         duplicateFindingNote(fmt.Sprintf("Deterministic fingerprint (%s)", dup.Fingerprint), dup.FindingID, dup.NodeID),
			}
			raw, _ := json.Marshal(res)
			return actool.Text(fmt.Sprintf("finding matched existing finding_id %d (node %d, fingerprint %s) — not registered again\n%s", dup.FindingID, dup.NodeID, dup.Fingerprint, raw)), nil
		} else if ans, ok := t.triageDuplicate(ctx, input); ok && triageDuplicateHit(ans) {
			res := map[string]any{
				"duplicate_of_finding_id":      ans.DuplicateOf,
				"duplicate_of_finding_node_id": ans.DuplicateOfNode,
				"triage_confidence":            ans.Confidence,
				"evidence_status":              "duplicate_not_registered",
				"note":                         duplicateFindingNote("Triage", ans.DuplicateOf, ans.DuplicateOfNode),
			}
			raw, _ := json.Marshal(res)
			return actool.Text(fmt.Sprintf("finding matched to existing finding_id %d (node %d, triage confidence %.2f) — not registered again\n%s", ans.DuplicateOf, ans.DuplicateOfNode, ans.Confidence, raw)), nil
		}
		var recorded *db.RecordedFinding
		if t.findingRecorder != nil {
			recorded, err = t.findingRecorder.Record(ctx, input, refs)
		} else if len(refs) > 0 {
			return actool.Errorf("traffic evidence store unavailable; the finding was NOT registered"), nil
		} else {
			recorded, err = t.ts.RecordFinding(ctx, input)
		}
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		if len(refs) == 0 && (recorded.Traffic == nil || len(recorded.Traffic.Bindings) == 0) {
			_, _ = t.AutoBindRecentFindingTraffic(ctx, input, recorded)
		}
		if t.notifyFinding != nil {
			iid := input.IntentID
			if iid <= 0 {
				iid = t.ownerNode
			}
			t.notifyFinding(iid, a.Summary)
		}
		if t.notify != nil {
			t.notify()
		}
		if t.seedNotify != nil {
			t.seedNotify()
		} else if t.notify == nil {
			t.seedWriteNotify(ctx)
		}
		t.writes.Findings++
		// Keep the first line's node-ID contract for existing reporter triggers.
		if recorded.Traffic != nil {
			for i := range recorded.Traffic.Bindings {
				recorded.Traffic.Bindings[i].Snapshot.ReqHead = ""
				recorded.Traffic.Bindings[i].Snapshot.RespHead = ""
			}
		}
		result := struct {
			*db.RecordedFinding
			EvidenceStatus   string `json:"evidence_status"`
			EvidenceNote     string `json:"evidence_note,omitempty"`
			FlagCorroborated *bool  `json:"flag_corroborated,omitempty"`
			EvidenceWarning  string `json:"evidence_warning,omitempty"`
			ProofBasis       string `json:"proof_basis,omitempty"`
		}{RecordedFinding: recorded, EvidenceStatus: "bound"}
		if recorded.Traffic == nil || len(recorded.Traffic.Bindings) == 0 {
			result.EvidenceStatus = "not_bound"
			result.EvidenceNote = "Finding saved without bound traffic (recorded and visible, but cannot close a goal via prove_goal until verified traffic matching its asset is bound). Bind verified HTTP traffic via bind_finding_traffic or the findings page; for non-HTTP goals, prove the goal with a fact backed by a recorded operator message. Do not create the finding again."
			if !findingTrafficBindingEnabled() {
				result.EvidenceNote = "Finding saved without bound traffic. Automatic agent traffic binding is off: this finding remains visible but cannot close a goal unless traffic is bound manually later (or a non-HTTP goal is proven with a fact backed by a recorded operator message)."
			}
		}
		var warnings []string
		if flagTokens := extractFlagTokens(a.Summary, a.Evidence); len(flagTokens) > 0 && intentID > 0 {
			allCorroborated := true
			for _, tok := range flagTokens {
				_, _, ok, qerr := t.ts.ToolResultActivityContainingEvidence(intentID, flagEvidenceVariants(tok))
				if qerr != nil || !ok {
					allCorroborated = false
					break
				}
			}
			result.FlagCorroborated = &allCorroborated
			if !allCorroborated {
				warnings = append(warnings, "Flag token in summary/evidence was not found verbatim in this intent's recorded tool_result outputs; execute a live HTTP request against the target and copy the exact flag verbatim from tool output (do not guess, reconstruct, or read from local config files).")
			}
		}
		proofBasis := strings.ToLower(strings.TrimSpace(a.ProofBasis))
		if proofBasis == "" && (strings.Contains(strings.ToLower(a.Summary), "static-analysis-unexecuted") || strings.Contains(strings.ToLower(a.Evidence), "static-analysis-unexecuted")) {
			proofBasis = "static-analysis-unexecuted"
		}
		if proofBasis != "" {
			result.ProofBasis = proofBasis
			if recorded.NodeID > 0 {
				if fn, nerr := t.ts.GetNode(recorded.NodeID); nerr == nil && fn != nil {
					var fp map[string]any
					if json.Unmarshal(fn.Payload, &fp) == nil && fp != nil {
						fp["proof_basis"] = proofBasis
						if updatedRaw, merr := json.Marshal(fp); merr == nil {
							_ = t.ts.UpdateNodePayload(recorded.NodeID, updatedRaw)
						}
					}
				}
			}
			if proofBasis == "static-analysis-unexecuted" && !(t.trafficDisabled || trafficCaptureExplicitlyOff()) {
				warnings = append(warnings, "Finding has proof_basis=static-analysis-unexecuted while live traffic capture is enabled; execute the attack live against the target and attach verbatim tool_result / traffic_refs proof before calling prove_goal.")
			}
		}
		if len(warnings) > 0 {
			result.EvidenceWarning = strings.Join(warnings, " ")
		}
		if ignoredHintNote != "" {
			if result.EvidenceNote != "" {
				result.EvidenceNote = ignoredHintNote + " " + result.EvidenceNote
			} else {
				result.EvidenceNote = ignoredHintNote
			}
		}
		raw, _ := json.Marshal(result)
		return actool.Text(fmt.Sprintf("finding recorded: %d\n%s", recorded.NodeID, raw)), nil
	})
}

// recordFact writes a general exploration RESULT/conclusion (not a vuln, not a
// new asset) into the EXPLORATION graph, chained to the intent that produced it.
// This is the home for observations and — importantly — negative results
// ("port closed", "param not injectable", "no login found"). Such conclusions
// must NOT be stuffed into the asset graph via upsert_asset.
// factItem is one fact of a record_fact batch/single call.
type factItem struct {
	Summary        string            `json:"summary"`
	Detail         string            `json:"detail"`
	Evidence       string            `json:"evidence"`   // one line of key evidence (command + key output lines) supporting the conclusion, for later verification
	Confidence     string            `json:"confidence"` // observed (seen directly) | inferred (inferred from phenomena)
	Source         string            `json:"source"`     // where the content came from, one of factSources; empty = inference
	IntentID       json.RawMessage   `json:"intent_id"`
	AssetIDs       []json.RawMessage `json:"asset_ids"`
	TestedAssetIDs []json.RawMessage `json:"tested_asset_ids"`
}

// Fact sources (#124, F4): where a fact's content came from, as declared by the
// agent that recorded it. The writer itself is the node's origin column, set by
// the server, never by this field.
const (
	factSourceTargetResponse  = "target_response"   // content the target itself returned (pages, headers, error bodies)
	factSourceToolOutput      = "tool_output"       // a tool's own result about the target (port states, scanner verdicts)
	factSourceThirdPartyIntel = "third_party_intel" // external sources: OSINT, CVE databases, public reports
	factSourceOperatorInput   = "operator_input"    // given by the human operator
	factSourceInference       = "inference"         // the agent's own reasoning; the default
)

var factSources = []string{factSourceTargetResponse, factSourceToolOutput, factSourceThirdPartyIntel, factSourceOperatorInput, factSourceInference}

// Fact provenance (#124, row 1): the source above is declared by the agent, so
// on its own it cannot distinguish an observation from a claim. The server ties
// each fact to a recorded activity of its intent and stores the result beside
// the payload; only a tie (or an explicit operator statement) is authoritative.
const (
	factProvenanceRecorded   = "recorded_activity" // evidence quoted from this intent's activity
	factProvenanceOperator   = "operator_input"    // told to the agent by the human operator
	factProvenanceUnverified = "unverified"        // evidence is missing or its source is uncertain
)

// FactTrafficLookup is the legacy shared capture lookup accepted by SetFactTraffic.
type FactTrafficLookup interface {
	ResponseContaining(lines []string, fromTS, toTS int64) (id string, ok bool, err error)
}

// factEvidenceMinRunes keeps trivial fragments (a bare tool name, "200 OK")
// from tying a fact to unrelated activity. A real evidence line quotes the
// output; a paraphrase matches nothing, which fails safe (unverified, not
// authoritative).
const factEvidenceMinRunes = 12

// factEvidenceMaxLines bounds the lookup cost of one record_fact item.
const factEvidenceMaxLines = 20

// factEvidenceLines splits a fact's one-line evidence into the substantive lines
// the server can look for verbatim in the intent's recorded activity.
func factEvidenceLines(evidence string) []string {
	out := make([]string, 0, 4)
	seen := map[string]bool{}
	addCandidate := func(raw string) bool {
		line := strings.TrimSpace(raw)
		if len([]rune(line)) < factEvidenceMinRunes || seen[line] {
			return false
		}
		seen[line] = true
		out = append(out, line)
		return len(out) >= factEvidenceMaxLines
	}
	for _, raw := range strings.Split(evidence, "\n") {
		if addCandidate(raw) {
			break
		}
		if strings.Contains(raw, " -> ") || strings.Contains(raw, " => ") {
			for _, part := range strings.Split(raw, " -> ") {
				for _, seg := range strings.Split(part, " => ") {
					if addCandidate(seg) {
						return out
					}
				}
			}
		}
	}
	return out
}

// factProvenance can identify an activity in this intent. A shared-recorder
// text match cannot establish which task sent an exchange.
func (t *ToolSet) factProvenance(source, evidence string, intent int64) (status string, activityID int64, note string) {
	if intent <= 0 || t.ts == nil {
		return factProvenanceUnverified, 0, "no intent was recorded, so no activity could corroborate the evidence"
	}
	lines := factEvidenceLines(evidence)
	if len(lines) == 0 {
		return factProvenanceUnverified, 0, "evidence is missing or too short to quote a recorded activity; a fact proves a goal only when its evidence is tied to one"
	}
	if source == factSourceOperatorInput {
		id, err := t.ts.OperatorActivityContainingQuote(intent, strings.TrimSpace(evidence))
		if err != nil || id == 0 {
			return factProvenanceUnverified, 0, "the evidence does not quote a verified operator message in this intent"
		}
		return factProvenanceOperator, id, ""
	}
	if source == factSourceToolOutput {
		id, _, ok, err := t.ts.ToolResultActivityContainingEvidence(intent, lines)
		if err != nil {
			return factProvenanceUnverified, 0, "the recorded tool activity could not be read, so the evidence is unverified"
		}
		if !ok {
			return factProvenanceUnverified, 0, "evidence does not quote any line of this intent's recorded tool_result activity; quote the tool output verbatim instead of paraphrasing it"
		}
		return factProvenanceRecorded, id, ""
	}
	id, _, ok, err := t.ts.ActivityContainingEvidence(intent, lines)
	if err != nil {
		return factProvenanceUnverified, 0, "the recorded activity could not be read, so the evidence is unverified"
	}
	if !ok {
		return factProvenanceUnverified, 0, "evidence does not quote any line of this intent's recorded activity; quote the output verbatim instead of paraphrasing it"
	}
	if source == factSourceTargetResponse {
		return factProvenanceRecorded, id, ""
	}
	return factProvenanceUnverified, id, "the recorded activity does not establish the source of the quoted text"
}

// normalizeFactSource returns the stored source for a record_fact input: empty
// means inference, a value outside factSources is an error.
func normalizeFactSource(s string) (string, error) {
	norm := strings.ToLower(strings.TrimSpace(s))
	if norm == "" {
		return factSourceInference, nil
	}
	for _, v := range factSources {
		if norm == v {
			return v, nil
		}
	}
	return "", fmt.Errorf("source %q is not valid: use one of %s (omit it for inference)", s, strings.Join(factSources, ", "))
}

// recordOneFact writes one fact node and links it to the intent (intent→yields→fact).
// defaultIntent is the default intent for batch mode (used when this item gives no
// intent_id).
func (t *ToolSet) recordOneFact(it factItem, defaultIntent int64) (int64, error) {
	id, _, _, err := t.recordOneFactDetailed(it, defaultIntent)
	return id, err
}

func (t *ToolSet) recordOneFactDetailed(it factItem, defaultIntent int64) (id int64, downgradedObservedToolOutput bool, provNote string, err error) {
	if strings.TrimSpace(it.Summary) == "" {
		return 0, false, "", fmt.Errorf("summary must not be empty: every fact, including each batch item, requires its own one-sentence summary")
	}
	source, err := normalizeFactSource(it.Source)
	if err != nil {
		return 0, false, "", err
	}
	anchors, err := it.factAssetAnchors()
	if err != nil {
		return 0, false, "", err
	}
	intent := pid(it.IntentID)
	if intent <= 0 {
		intent = defaultIntent
	}
	if intent > 0 {
		node, err := t.ts.GetNode(intent)
		if err != nil || node == nil || node.Kind != db.KindIntent {
			return 0, false, "", fmt.Errorf("intent_id must be an intent of this task (related-task intents are read-only)")
		}
	}
	// Tie the claim to recorded work before storing it (#124 row 1). A fact the
	// server cannot corroborate loses the authority its declared source and
	// confidence imply: it is stored as inference/inferred and marked unverified,
	// so prove_goal refuses it even if the model labelled it observed.
	confidence := strings.TrimSpace(it.Confidence)
	origSource := source
	origConfidence := confidence
	var prov string
	var provActivity int64
	prov, provActivity, provNote = t.factProvenance(source, it.Evidence, intent)
	if prov == factProvenanceUnverified {
		if origSource == factSourceToolOutput && strings.EqualFold(origConfidence, "observed") {
			downgradedObservedToolOutput = true
		}
		if source == factSourceTargetResponse || source == factSourceToolOutput || source == factSourceOperatorInput {
			source = factSourceInference
		}
		if strings.EqualFold(confidence, "observed") {
			confidence = "inferred"
		}
	}
	payload := map[string]any{"summary": it.Summary, "source": source, "provenance": prov}
	if it.Detail != "" {
		payload["detail"] = it.Detail
	}
	if e := strings.TrimSpace(it.Evidence); e != "" {
		payload["evidence"] = e
	}
	if confidence != "" {
		payload["confidence"] = confidence
	}
	if provActivity > 0 {
		payload["provenance_activity_id"] = provActivity
	}
	if provNote != "" {
		payload["provenance_note"] = provNote
	}
	// a fact is its OWN node kind (distinct from a vuln finding).
	id, err = t.ts.AddNode(db.KindFact, payload, 5, "confirmed", t.worker, anchors)
	if err != nil {
		return 0, false, "", err
	}
	if intent > 0 {
		_ = t.ts.Link(intent, db.RelYields, id) // chain: intent -> fact
	}
	t.writes.Facts++
	return id, downgradedObservedToolOutput, provNote, nil
}

// runningIntent is the intent this ToolSet works for (the worker's claimed
// intent, set by SetOwnerNode), or 0 when the owner node is not an intent
// (planner: the task root) or unknown.
func (t *ToolSet) runningIntent() int64 {
	if t.ts == nil || t.ownerNode <= 0 {
		return 0
	}
	node, err := t.ts.GetNode(t.ownerNode)
	if err != nil || node == nil || node.Kind != db.KindIntent {
		return 0
	}
	return node.ID
}

func (t *ToolSet) recordFact() actool.CoreTool {
	return t.writeExpToolRaw("record_fact", "Record exploration facts/conclusions (positive or negative, e.g. fingerprinting or 'port closed'/'not injectable') into the exploration graph.\n"+
		"Consolidate observations from one exploration into ONE fact (summary = one-sentence conclusion, detail = related specifics) rather than splitting status, stack, and title across nodes.\n"+
		"facts:[{...}] is the only parameter (usually one item; omitting intent_id links the running intent); returns matching ids.\n"+
		"Record only verbatim tool-observed output (checked against recorded intent activity; shell output alone cannot prove a goal; operator_input quotes the operator message):\n"+
		"  · evidence: put command on line 1 and verbatim proving output lines below it (put longer output in detail).\n"+
		"  · confidence: observed (directly seen) | inferred (from phenomena). Negative conclusions: state observation + tentative reading; mark inferred unless exhausted and directly seen.\n"+
		"  · source: target_response (target bodies/headers/errors/banners) | tool_output (port/scanner/status/timing verdicts) | third_party_intel (OSINT/CVE/public) | operator_input | inference (default). Other values refused."+
		recordFactContractNote,
		recordFactSchema(),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			a, batch, err := decodeRecordFactInput(in)
			if err != nil {
				return actool.Errorf("invalid record_fact input: " + err.Error() + "; no facts were written"), nil
			}
			items := a.Facts
			if !batch {
				items = []factItem{a.factItem}
			}
			// Default intent of the items: a legacy top-level intent_id, else the
			// intent this worker is running (the published schema has no top level).
			defaultIntent := pid(a.factItem.IntentID)
			if defaultIntent <= 0 {
				defaultIntent = t.runningIntent()
			}

			ids := make([]int64, len(items))
			errs := map[string]string{}
			var downgradedIdx []string
			var lastProvNote string
			writtenAny := false
			for i, it := range items {
				if !t.coverageDisabled && isRouteExhaustionClaim(it.Summary+" "+it.Detail) {
					claimTxt := it.Summary + " " + it.Detail + " " + it.Evidence
					if gerr := missingDiscoveryCoverageErrorForClaim(t.ts, claimTxt); gerr != nil {
						errs[strconv.Itoa(i)] = gerr.Error()
						continue
					}
				}
				id, downgraded, provNote, err := t.recordOneFactDetailed(it, defaultIntent)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				ids[i] = id
				writtenAny = true
				if downgraded {
					downgradedIdx = append(downgradedIdx, strconv.Itoa(i))
					lastProvNote = provNote
				}
			}
			if writtenAny {
				t.seedWriteNotify(ctx)
			}

			if !batch { // single: keep the original return
				if e, bad := errs["0"]; bad {
					return actool.Errorf(e), nil
				}
				res := actool.Text(fmt.Sprintf("fact recorded: %d", ids[0]))
				if len(downgradedIdx) > 0 {
					warn := fmt.Sprintf("provenance_warning: fact(s) at index %s declared confidence=observed with source=tool_output, but were downgraded to source=inference, confidence=inferred, provenance=unverified (%s). Quote recorded tool_result activity output verbatim in evidence if an authoritative observed fact is required.", strings.Join(downgradedIdx, ", "), lastProvNote)
					res.Extra = []llm.Message{llm.UserText(warn)}
				}
				return res, nil
			}
			out := map[string]any{"ids": ids}
			if len(downgradedIdx) > 0 {
				out["provenance_warning"] = fmt.Sprintf("fact(s) at index %s declared confidence=observed with source=tool_output, but were downgraded to source=inference, confidence=inferred, provenance=unverified (%s). Quote recorded tool_result activity output verbatim in evidence if an authoritative observed fact is required.", strings.Join(downgradedIdx, ", "), lastProvNote)
			}
			if len(errs) > 0 {
				out["errors"] = errs
				out["retry_instruction"] = "Retry only failed indices with complete facts, including summary. Successful indices were already saved; do not retry them."
			}
			result, err := jsonResult(out)
			result.IsError = len(errs) > 0
			return result, err
		})
}

type hintItem struct {
	Text        string            `json:"text"`
	AssetIDs    []json.RawMessage `json:"asset_ids"`
	TrafficRefs []db.TrafficRef   `json:"traffic_refs"`
}

// addOneHint attaches a hint node (active) to the exploration graph, optionally
// anchored to assets; returns the id. Its origin is t.worker, the agent that wrote
// it: "human" for the main-agent chat, "orchestrator" for cross-task orchestration.
func (t *ToolSet) addOneHint(it hintItem) (int64, error) {
	if len(it.TrafficRefs) > 0 && !findingTrafficBindingEnabled() {
		return 0, fmt.Errorf("automatic agent traffic binding is off; the hint carrying traffic_refs was not saved — enable it in system settings, or hand over text only")
	}
	if strings.TrimSpace(it.Text) == "" {
		return 0, fmt.Errorf("text must not be empty")
	}
	var anchors []int64
	for _, raw := range it.AssetIDs {
		if tid := pid(raw); tid > 0 {
			anchors = append(anchors, tid)
		}
	}
	refs, err := db.NormalizeTrafficRefs(it.TrafficRefs)
	if err != nil {
		return 0, err
	}
	payload := map[string]any{"text": it.Text}
	if len(refs) > 0 {
		payload["traffic_refs"] = refs
	}
	// Waking the planner is not done here per item — addHint fires it once after the
	// whole batch is written (carrying the hint texts), so one add_hint with multiple
	// hints doesn't spam the planner's trigger lines one by one.
	return t.ts.AddNode(db.KindHint, payload, 0, "active", t.worker, anchors)
}

type goalItem struct {
	Text      string `json:"text"`
	VulnClass string `json:"vulnclass"`
}

// addOneGoal attaches a goal node (open) to the exploration graph: linked to the
// task root (origin fact, rel spawns). origin comes from t.worker (default system):
// the goals decomposer's writes record "goals", the main agent's runtime writes
// record "human". Waking the planner is done once by setGoals after the whole batch
// (see below); this only persists.
func (t *ToolSet) addOneGoal(it goalItem) (int64, error) {
	text := strings.TrimSpace(it.Text)
	if text == "" {
		return 0, fmt.Errorf("text must not be empty")
	}
	payload := map[string]any{"text": text}
	if vc := strings.TrimSpace(it.VulnClass); vc != "" {
		payload["vulnclass"] = vc
	}
	origin := t.worker
	if origin == "" {
		origin = "system"
	}
	id, err := t.ts.AddNode(db.KindGoal, payload, 0, "open", origin, nil)
	if err != nil {
		return 0, err
	}
	if of, _ := t.ts.OriginFactID(); of > 0 && id > 0 {
		_ = t.ts.Link(of, db.RelSpawns, id) // goals descend from the task root (origin fact)
	}
	return id, nil
}

// setGoals adds exploration goals (goal nodes) to [this task]. It is both the goal
// decomposer's submission tool and the main agent's tool for adding goals at runtime
// — the same managed tool, with description/schema editable in the web UI and
// bindable per agent.
func (t *ToolSet) setGoals() actool.CoreTool {
	return writeTool("set_goals",
		"Add exploration goals (goals) to [this task]. A goal = a final deliverable/verifiable result, not an attack step or recon action.\n"+
			"★Batch preferred: put multiple goals in the goals array in a single submission; the returned ids match it in length and order (failed items get id=0, details in errors). For a single goal, omit goals and pass the top-level text.\n"+
			"vulnclass is optional: the corresponding vulnerability class (e.g. SQLi/IDOR); leave empty for business-logic goals. Whether a goal is met is judged and marked met by the system; this tool only adds.",
		obj(map[string]any{
			"task_id":   str("optional: target task id (required when called from a task-less chat agent such as Auto)"),
			"goals":     map[string]any{"type": "array", "description": "[Prefer this] array of goals to add, processed in order. Each element: text (required, an independently verifiable final goal) + vulnclass (optional). The returned ids match this array in length and order.", "items": map[string]any{"type": "object"}},
			"text":      str("[single] one independently verifiable final goal"),
			"vulnclass": str("[single] the corresponding vulnerability class (if clear), e.g. SQLi/IDOR; may be empty for business-logic goals"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.ts == nil {
				return actool.Errorf("set_goals is not enabled: ExplorationStore is not initialized"), nil
			}
			var a struct {
				Goals    []goalItem `json:"goals"`
				goalItem            // single mode: top-level text/vulnclass
			}
			_ = json.Unmarshal(in, &a)
			batch := len(a.Goals) > 0
			items := a.Goals
			if !batch {
				items = []goalItem{a.goalItem}
			}

			ids := make([]int64, len(items))
			errs := map[string]string{}
			var addedTexts []string
			for i, it := range items {
				id, err := t.addOneGoal(it)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				ids[i] = id
				addedTexts = append(addedTexts, strings.TrimSpace(it.Text))
			}
			if len(addedTexts) > 0 {
				// Wake the planner (once for the whole batch). Prefer notifyGoal: one
				// set_goals records a single "human added N goals: …" trigger instead of
				// spamming one per item; the decomposer/worker don't have this callback →
				// fall back to plain notify (the decomposer's round-0 doesn't even have
				// notify wired, i.e. a no-op, because the planner hasn't started yet).
				switch {
				case t.notifyGoal != nil:
					t.notifyGoal(addedTexts)
				case t.notify != nil:
					t.notify()
				}
				// The main agent adds a goal at runtime → pull a completed/paused task back
				// to running (the terminal gate swallows plain notifies; an explicit revive
				// is required). Only mainagent has this callback wired; decomposer/worker are nil.
				if t.resumeTask != nil {
					t.resumeTask()
				}
			}

			if !batch { // single: keep the original return
				if e, bad := errs["0"]; bad {
					return actool.Errorf(e), nil
				}
				return actool.Text(fmt.Sprintf("goal added: %d", ids[0])), nil
			}
			out := map[string]any{"ids": ids}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			return jsonResult(out)
		})
}

type constraintItem struct {
	Text string `json:"text"`
	Type string `json:"type"` // allow | deny
}

// addOneConstraint persists one operation constraint into task_constraints. origin
// comes from t.worker (default system): the decomposer writes "goals", the main
// agent writes "human".
func (t *ToolSet) addOneConstraint(it constraintItem) (int64, error) {
	text := strings.TrimSpace(it.Text)
	if text == "" {
		return 0, fmt.Errorf("text must not be empty")
	}
	kind := strings.TrimSpace(strings.ToLower(it.Type))
	if kind == "" {
		kind = "deny" // default to deny: more conservative when the type is unmarked
	}
	if kind != "allow" && kind != "deny" {
		return 0, fmt.Errorf("type must be allow or deny")
	}
	return t.ts.AddConstraint(kind, text, t.worker)
}

// setConstraints adds operation constraints to [this task] (allow = what's permitted
// / deny = what's forbidden). It is both the goal decomposer's round-0
// constraint-extraction submission tool and the main agent's tool for adding
// constraints at runtime — the same managed tool, with description/schema editable
// in the web UI and bindable per agent. Constraints are injected into the
// planner/worker system prompts to bound exploration.
func (t *ToolSet) setConstraints() actool.CoreTool {
	return writeTool("set_constraints",
		"Add operation constraints to [this task] to bound exploration: type=allow (operations permitted) or deny (operations forbidden).\n"+
			"A constraint = a rule about 'which operations may/may not be performed' (e.g. 'test only the current port, don't scan others' / 'no write operations on the production database' / 'passive reconnaissance only') — not a goal, not an attack step.\n"+
			"★Batch preferred: put multiple constraints in the constraints array in a single submission; the returned ids match it in length and order (failed items get id=0, details in errors). For a single constraint, omit constraints and pass the top-level text/type.\n"+
			"Register only constraints [explicitly stated] in the task goal/description — don't invent any; when unsure about the type, use deny (more conservative).",
		obj(map[string]any{
			"task_id":     str("optional: target task id (required when called from a task-less chat agent such as Auto)"),
			"constraints": map[string]any{"type": "array", "description": "[Prefer this] array of constraints to add, processed in order. Each element: text (required, one constraint) + type (allow|deny). The returned ids match this array in length and order.", "items": map[string]any{"type": "object"}},
			"text":        str("[single] the content of one operation constraint"),
			"type":        str("[single] allow or deny; defaults to deny when omitted"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.ts == nil {
				return actool.Errorf("set_constraints is not enabled: ExplorationStore is not initialized"), nil
			}
			var a struct {
				Constraints    []constraintItem `json:"constraints"`
				constraintItem                  // single mode: top-level text/type
			}
			_ = json.Unmarshal(in, &a)
			batch := len(a.Constraints) > 0
			items := a.Constraints
			if !batch {
				items = []constraintItem{a.constraintItem}
			}
			ids := make([]int64, len(items))
			errs := map[string]string{}
			for i, it := range items {
				id, err := t.addOneConstraint(it)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				ids[i] = id
			}
			if !batch { // single: keep the simple return
				if e, bad := errs["0"]; bad {
					return actool.Errorf(e), nil
				}
				return actool.Text(fmt.Sprintf("constraint added: %d", ids[0])), nil
			}
			out := map[string]any{"ids": ids}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			return jsonResult(out)
		})
}

func (t *ToolSet) addHint() actool.CoreTool {
	return t.writeExpTool("add_hint", "Attach a strategic hint to the exploration graph; the planner reads it the next time it generates intents. The hint is stored with the calling agent as its origin (human for the main-agent chat, orchestrator for cross-task orchestration, otherwise the agent's name).\n"+
		"★Batch preferred: put multiple hints in the hints array in a single submission (saves round trips vs. one call per item). Returns an ids array, same length and order as hints (failed items get id=0, details in errors). For a single hint, omit hints and pass the top-level text.",
		obj(map[string]any{
			"hints":        map[string]any{"type": "array", "description": "[Prefer this] array of hints to add, processed in order. Each element has the same fields as the top-level ones below (text/asset_ids/traffic_refs). The returned ids match this array in length and order.", "items": obj(map[string]any{"text": str("hint content"), "asset_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}}, "traffic_refs": HintTrafficSchema()})},
			"text":         str("[single] hint content, e.g. 'focus on post-auth endpoints'"),
			"traffic_refs": HintTrafficSchema(),
			"asset_ids":    map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "asset ids to anchor (optional, 0/1/many)"},
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Hints    []hintItem `json:"hints"`
				hintItem            // single mode: top-level text/asset_ids
			}
			_ = json.Unmarshal(in, &a)
			batch := len(a.Hints) > 0
			items := a.Hints
			if !batch {
				items = []hintItem{a.hintItem}
			}

			ids := make([]int64, len(items))
			errs := map[string]string{}
			var addedTexts []string
			for i, it := range items {
				id, err := t.addOneHint(it)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				ids[i] = id
				addedTexts = append(addedTexts, strings.TrimSpace(it.Text))
			}
			if len(addedTexts) > 0 {
				// Wake the planner (once for the whole batch). Prefer notifyHint: one
				// add_hint records a single "<origin> added N strategic hints: …" trigger,
				// so the planner knows "this round was fired by a new hint", who wrote it,
				// and sees its content; when the callback isn't wired, fall back to plain
				// notify (bare wake; the hint is still folded into the graph for it to read).
				switch {
				case t.notifyHint != nil:
					t.notifyHint(t.worker, addedTexts)
				case t.notify != nil:
					t.notify()
				}
			}

			if !batch { // single: keep the original return
				if e, bad := errs["0"]; bad {
					return actool.Errorf(e), nil
				}
				return actool.Text(fmt.Sprintf("hint added: %d", ids[0])), nil
			}
			out := map[string]any{"ids": ids}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			return jsonResult(out)
		})
}

// killWorkTool lets the planner terminate a single running work (by intent id).
func (t *ToolSet) killWorkTool() actool.CoreTool {
	return t.writeExpTool("kill_work", "Terminate a running intent (work). Used to stop off-track/meaningless exploration; the terminated intent is marked stopped and won't be re-claimed automatically. Check what it's doing with get_worker_output before deciding.",
		obj(map[string]any{"intent_id": idp("the id of the intent to terminate (= the work handle)")}, "intent_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.killWork == nil {
				return actool.Errorf("kill_work is currently unavailable"), nil
			}
			var a struct {
				IntentID json.RawMessage `json:"intent_id"`
			}
			_ = json.Unmarshal(in, &a)
			id := pid(a.IntentID)
			if id <= 0 {
				return actool.Errorf("intent_id is required"), nil
			}
			node, err := t.ts.GetNode(id)
			if err != nil || node == nil || node.Kind != db.KindIntent {
				return actool.Errorf("intent_id must be an intent of this task (related-task intents are read-only)"), nil
			}
			if err := t.killWork(id); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return actool.Text(fmt.Sprintf("termination signal sent to the work of intent %d", id)), nil
		})
}

// steerWorkTool lets the planner inject a mid-run course-correction into a running
// work WITHOUT killing it: the message reaches the worker before its next tool call,
// which re-plans its next step (already-gathered context is kept). For in-intent
// nudges ("stop doing X, focus on Y"); if the whole direction is wrong use kill_work
// + a new intent.
func (t *ToolSet) steerWorkTool() actool.CoreTool {
	return t.writeExpTool("steer_work", "Inject a course-correction instruction into a running intent (work) in real time, without interrupting it or losing progress: the worker receives your instruction before its next action and adjusts accordingly. For [in-intent] corrections like 'stop doing X, focus on Y'; if the whole direction is wrong, use kill_work and dispatch a new intent instead. Check what it's doing with get_worker_output first.",
		obj(map[string]any{
			"intent_id": idp("the id of the intent to steer (= the work handle)"),
			"message":   str("the course-correction instruction for the worker — state clearly what to stop and what to turn to"),
		}, "intent_id", "message"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.steerWork == nil {
				return actool.Errorf("steer_work is currently unavailable"), nil
			}
			var a struct {
				IntentID json.RawMessage `json:"intent_id"`
				Message  string          `json:"message"`
			}
			_ = json.Unmarshal(in, &a)
			id := pid(a.IntentID)
			if id <= 0 {
				return actool.Errorf("intent_id is required"), nil
			}
			node, err := t.ts.GetNode(id)
			if err != nil || node == nil || node.Kind != db.KindIntent {
				return actool.Errorf("intent_id must be an intent of this task (related-task intents are read-only)"), nil
			}
			if strings.TrimSpace(a.Message) == "" {
				return actool.Errorf("message is required"), nil
			}
			if err := t.steerWork(id, a.Message); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return actool.Text(fmt.Sprintf("course-correction instruction injected into the work of intent %d (takes effect at its next step)", id)), nil
		})
}

// getWorkerOutput returns a work's final (or as-of-abort) conclusion text by intent id.
func (t *ToolSet) getWorkerOutput() actool.CoreTool {
	return t.readExpTool("get_worker_output", "Fetch the final output conclusion of an intent (work) in this task or a directly related task. Related-task results carry source_task_id/inherited=true and are read-only. A normally finished work returns its summary; a terminated (stopped)/failed work returns its last output as of abort.",
		obj(map[string]any{"intent_id": idp("intent id (= the work handle)")}, "intent_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				IntentID json.RawMessage `json:"intent_id"`
			}
			_ = json.Unmarshal(in, &a)
			id := pid(a.IntentID)
			if id <= 0 {
				return actool.Errorf("intent_id is required"), nil
			}
			intentNode, err := t.ts.GetNodeWithSources(id)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if intentNode == nil || intentNode.Kind != db.KindIntent {
				return actool.Errorf("intent_id does not belong to this task or its directly related tasks"), nil
			}
			acts, _, err := t.ts.ActivityListWithSources(id, 0, 1000)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var chosen, fallback *db.Activity
			for i := range acts {
				switch acts[i].Kind {
				case "result":
					chosen = &acts[i]
					fallback = &acts[i]
				case "text":
					fallback = &acts[i]
				}
			}
			pick := chosen
			if pick == nil {
				pick = fallback
			}
			if pick == nil {
				if intentNode.Inherited {
					return jsonResult(inheritedMap(map[string]any{
						"intent_id": id, "final_text": "(this work has no output yet)",
					}, intentNode.SourceTaskID))
				}
				return actool.Text("(this work has no output yet)"), nil
			}
			detail, _ := t.ts.ActivityDetailWithSources(pick.ID)
			if detail == "" {
				detail = pick.Summary
			}
			result := map[string]any{
				"intent_id": id, "final_text": detail,
				"summary": pick.Summary, "is_error": pick.IsError,
			}
			if intentNode.Inherited {
				inheritedMap(result, intentNode.SourceTaskID)
			}
			return jsonResult(result)
		})
}

// traceSteps renders summary-only trace rows, re-truncating each summary to 100
// chars — the stored summary is capped at 200 for the UI transcript; the trace
// tools want it tighter since a whole work's step list is many rows.
func traceSteps(acts []db.Activity) []map[string]any {
	steps := make([]map[string]any, 0, len(acts))
	for i := range acts {
		step := map[string]any{
			"step_id": acts[i].ID, "kind": acts[i].Kind, "tool": acts[i].Tool,
			"is_error": acts[i].IsError, "summary": firstLine(acts[i].Summary, 100),
		}
		if acts[i].Inherited {
			inheritedMap(step, acts[i].SourceTaskID)
		}
		steps = append(steps, step)
	}
	return steps
}

// getWorkerTrace exposes a work's execution PROCESS (not just its final output):
// list step summaries, keyword-search within one work, or pull full detail of a
// few specific steps. Thinking steps are excluded everywhere.
func (t *ToolSet) getWorkerTrace() actool.CoreTool {
	return t.readExpTool("get_worker_trace",
		"View an intent (work)'s [execution process] (unlike get_worker_output, which gives only the final conclusion). Three usages:\n"+
			"① intent_id only → returns a summary stream of the work's steps (summary≤100 chars, with step_id; just an action outline, no full output);\n"+
			"② intent_id + q → returns only the summaries of steps matching the keyword (searches both summaries and full output; still gives only summary — use ③ for content);\n"+
			"③ intent_id + step_ids → returns the full content (detail) of those steps; at most 5 per call — extras are dropped after the first 5 and reported in notice/omitted_step_ids.\n"+
			"Typical flow: locate suspicious steps' step_ids with ①/②, then fetch their full output with ③. Thinking steps are excluded. Historical traces of directly related tasks are supported; their results carry source_task_id/inherited=true and are read-only.",
		obj(map[string]any{
			"intent_id": idp("intent id (= the work handle)"),
			"q":         str("keyword: return only steps whose summary/full output matches it (optional; mutually exclusive with step_ids)"),
			"step_ids":  map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "step_ids to fetch full content for (from ①/② returns; at most 5 per call — extras beyond the first 5 are listed in omitted_step_ids)"},
			"limit":     intp("return cap for the summary stream/search (optional)"),
		}, "intent_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				IntentID json.RawMessage   `json:"intent_id"`
				Q        string            `json:"q"`
				StepIDs  []json.RawMessage `json:"step_ids"`
				Limit    int               `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			id := pid(a.IntentID)
			if id <= 0 {
				return actool.Errorf("intent_id is required"), nil
			}
			intentNode, nodeErr := t.ts.GetNodeWithSources(id)
			if nodeErr != nil {
				return actool.Errorf(nodeErr.Error()), nil
			}
			if intentNode == nil || intentNode.Kind != db.KindIntent {
				return actool.Errorf("intent_id does not belong to this task or its directly related tasks"), nil
			}
			// ③ detail drill-down by step ids, thinking excluded by the store.
			if len(a.StepIDs) > 0 {
				// Dedup + drop invalid ids first so garbage/duplicates don't eat into
				// the per-call cap. detail is returned in full (untruncated), so the
				// cap bounds one tool result; over the cap we serve the first N and
				// tell the model exactly which ids were deferred, instead of erroring
				// and forcing it to re-plan the call.
				const maxStepIDs = 5
				var ids []int64
				seen := make(map[int64]bool)
				for _, raw := range a.StepIDs {
					if v := pid(raw); v > 0 && !seen[v] {
						seen[v] = true
						ids = append(ids, v)
					}
				}
				var omitted []int64
				if len(ids) > maxStepIDs {
					omitted = append(omitted, ids[maxStepIDs:]...)
					ids = ids[:maxStepIDs]
				}
				acts, err := t.ts.ActivityByIDsWithSources(ids)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				steps := make([]map[string]any, 0, len(acts))
				for i := range acts {
					if acts[i].NodeID == nil || *acts[i].NodeID != id || acts[i].Inherited != intentNode.Inherited ||
						(acts[i].Inherited && acts[i].SourceTaskID != intentNode.SourceTaskID) {
						continue
					}
					step := map[string]any{
						"step_id": acts[i].ID, "kind": acts[i].Kind, "tool": acts[i].Tool,
						"is_error": acts[i].IsError, "detail": acts[i].Detail,
					}
					if acts[i].Inherited {
						inheritedMap(step, acts[i].SourceTaskID)
					}
					steps = append(steps, step)
				}
				result := map[string]any{"intent_id": id, "steps": steps, "returned_step_ids": ids}
				if len(omitted) > 0 {
					// returned_step_ids/omitted_step_ids let the model decide programmatically
					// whether another call is worth it; the notice states the same in prose.
					result["omitted_step_ids"] = omitted
					result["notice"] = fmt.Sprintf(
						"At most %d steps' full content per call; this call returned the first %d (%v); the %d not fetched are %v."+
							"If these are enough to locate the issue, no need to fetch the rest; if you really need to continue, call again with those step_ids.",
						maxStepIDs, len(ids), ids, len(omitted), omitted)
				}
				if intentNode.Inherited {
					inheritedMap(result, intentNode.SourceTaskID)
				}
				return jsonResult(result)
			}
			// ①/② summary stream, optionally keyword-filtered; 100-char summaries.
			var acts []db.Activity
			var err error
			if strings.TrimSpace(a.Q) != "" {
				acts, err = t.ts.ActivityTraceSearchWithSources(id, a.Q, a.Limit)
			} else {
				acts, err = t.ts.ActivityTraceWithSources(id, a.Limit)
			}
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			result := map[string]any{"intent_id": id, "steps": traceSteps(acts)}
			if intentNode.Inherited {
				inheritedMap(result, intentNode.SourceTaskID)
			}
			return jsonResult(result)
		})
}

// searchAllWorkerTraces keyword-searches EVERY work's process in this task — for
// finding what a worker saw but never wrote back as a fact. Returns only matching
// summaries (≤100 chars), each tagged with its intent_id for follow-up drill-down.
func (t *ToolSet) searchAllWorkerTraces() actool.CoreTool {
	return t.readExpTool("search_all_worker_traces",
		"[Usually not recommended — the system already provides most of the information] Keyword-search (q) across [the execution processes of this task's other works] — to recover something a worker saw but never wrote into a fact (a path/token/error etc.)."+
			"Your own intent's steps are automatically excluded (those are already in your context)."+
			"Returns only the matching steps' summaries (summary≤100 chars), each with its intent_id; then fetch full content via get_worker_trace(intent_id, step_ids=[...]).",
		obj(map[string]any{
			"q":     str("keyword (searched in all work steps' summaries + full output)"),
			"limit": intp("return cap, default 100 (optional)"),
		}, "q"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Q     string `json:"q"`
				Limit int    `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			if strings.TrimSpace(a.Q) == "" {
				return actool.Errorf("q is required"), nil
			}
			// Exclude the caller's own intent's steps (a worker's own trace is already in its context).
			acts, err := t.ts.ActivityTraceSearchAllWithSources(t.ownerNode, a.Q, a.Limit)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			hits := make([]map[string]any, 0, len(acts))
			for i := range acts {
				var intent int64
				if acts[i].NodeID != nil {
					intent = *acts[i].NodeID
				}
				hit := map[string]any{
					"intent_id": intent, "step_id": acts[i].ID, "worker": acts[i].Worker,
					"kind": acts[i].Kind, "tool": acts[i].Tool, "is_error": acts[i].IsError,
					"summary": firstLine(acts[i].Summary, 100),
				}
				if acts[i].Inherited {
					inheritedMap(hit, acts[i].SourceTaskID)
				}
				hits = append(hits, hit)
			}
			return jsonResult(map[string]any{"query": a.Q, "hits": hits})
		})
}

// listWorkerTraces gives a worker (which has no graph_overview and can't see the
// intent graph) a lightweight index of the works in this task — intent_id +
// one-line summary + state — so it can DISCOVER which works to inspect via
// get_worker_trace. Without this a worker only knows intent_ids that come back
// from search_all_worker_traces hits. Excludes still-open intents (not yet run →
// no process to inspect).
func (t *ToolSet) listWorkerTraces() actool.CoreTool {
	return t.readExpTool("list_worker_traces",
		"[Usually not recommended — the system already provides most of the information] List the index of [works (intents) that have run] in this task: intent_id + one-line direction (summary) + state."+
			"You (worker) can't see the exploration graph; use it to discover which works are worth reviewing — then view their steps with get_worker_trace(intent_id) and fetch details with get_worker_trace(intent_id, step_ids=[...])."+
			"Only executed ones are listed (running/paused/done/exhausted/blocked/stopped), not the not-yet-run open ones. A paused work that waits for an operator reply carries waiting_for=operator_reply. Note: your task boundary is still the intent you claimed; looking at other works is only for reusing observations/avoiding duplicate work.",
		obj(map[string]any{
			"q":     str("filter by summary keyword (optional)"),
			"limit": intp("return cap, default 50, max 100 (optional)"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Q     string `json:"q"`
				Limit int    `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			limit := clampToolLimit(a.Limit, 50)
			all, err := t.ts.ListByKindWithSources(db.KindIntent, 500)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			q := strings.ToLower(strings.TrimSpace(a.Q))
			out := make([]map[string]any, 0, limit)
			var questions map[int64]string // loaded on the first paused work
			for _, n := range all {
				if n.Inherited && n.State == "running" {
					continue
				}
				switch n.State {
				case "running", "paused", "done", "exhausted", "blocked", "stopped": // has run → has a process
				default:
					continue
				}
				var p map[string]any
				_ = json.Unmarshal(n.Payload, &p)
				summary, _ := p["summary"].(string)
				if q != "" && !strings.Contains(strings.ToLower(summary), q) {
					continue
				}
				item := map[string]any{"intent_id": n.ID, "summary": summary, "state": n.State}
				if n.Inherited {
					inheritedMap(item, n.SourceTaskID)
				}
				if n.State == "paused" {
					if questions == nil {
						questions, _ = t.ts.PendingOperatorQuestions()
						if questions == nil {
							questions = map[int64]string{}
						}
					}
					if oq, ok := questions[n.ID]; ok {
						item["waiting_for"] = "operator_reply"
						item["operator_question"] = oq
					}
				}
				out = append(out, item)
				if len(out) >= limit {
					break
				}
			}
			return jsonResult(map[string]any{"works": out})
		})
}

// PlannerTools is the read + intent-generation + goal-judgement tool set.
func (t *ToolSet) PlannerTools() []actool.CoreTool {
	return []actool.CoreTool{
		t.graphOverview(), t.leaseStatus(), t.waitForLease(), t.listFindings(), t.listFacts(), t.nodeDetail(), t.knowledgeLookup(),
		// cold-digest §6.1: restore folded cold nodes (digest body → members → detail).
		t.expandDigest(),
		t.getWorkerOutput(), t.getWorkerTrace(), t.searchAllWorkerTraces(), t.listGoals(), t.upsertHypothesis(), t.recordCapability(), t.addIntent(), t.proveGoal(), t.goalMet(),
		t.killWorkTool(), t.steerWorkTool(),
		// report_finding: if the planner itself has confirmed a finding during
		// situational assessment, it can register it directly (same tool as the worker's).
		t.addFinding(),
		// list_companies: view the company list + scopes + asset counts (to get
		// company_id / understand attribution scopes).
		t.listCompanies(),
		// list_assets: DSL search of the whole asset library while planning
		// (complementing list_untested_assets' "in-scope untested" view with the ability
		// to "query the whole library by domain/fingerprint/port/status code etc.").
		t.listAssets(),
		// add_company_scope: while planning, pull domains/IPs/CIDRs/ICP
		// registrations/keywords into a company's asset scope (matching assets are
		// auto-claimed).
		t.addCompanyScope(),
		// add_task_scope: deliberately pull a whole root domain / whole company / a
		// subdomain / an IP into this task's test scope (the coverage denominator).
		t.addTaskScope(),
		// list_untested_assets: query untested assets in this task's scope on demand
		// (by type + paginated), and decide on supplementary testing yourself.
		t.listUntestedAssets(),
	}
}

// leaseStatus reports the live per-host mutation leases held within this task
// (holder intent, acquired time, age, last heartbeat, and staleness against
// ARTEX_STATEFUL_LEASE_TTL_S). Read-only; shared by planner and workers.
func (t *ToolSet) leaseStatus() actool.CoreTool {
	return readTool("lease_status",
		"Inspect live per-host mutation leases for stateful targets in this task. Shows, per host, the holder intent id, acquired_at, age_seconds, last_heartbeat, last_heartbeat_age_seconds, ttl_seconds, and stale status. Read-only: if another intent holds the lease on a host you need to mutate, do read-only work, wait for it to finish, or ask the planner to kill_work the holder if stale.",
		obj(map[string]any{
			"host": str("optional hostname to filter to (omit to list all active host leases in this task)"),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Host string `json:"host"`
			}
			if len(in) > 0 {
				_ = json.Unmarshal(in, &a)
			}
			sg := t.statefulGuard
			if sg == nil {
				sg = intercept.StatefulGuardFromContext(ctx)
			}
			taskID := ""
			if t.taskID > 0 {
				taskID = strconv.FormatInt(t.taskID, 10)
			}
			if actor, ok := intercept.StatefulActorFromContext(ctx); ok && actor.TaskID != "" {
				taskID = actor.TaskID
			}
			enabled := intercept.StatefulGuardEnabled()
			ttl := intercept.StatefulLeaseTTL()
			if sg != nil {
				ttl = sg.EffectiveTTL()
			}
			leases := []intercept.LeaseStatus{}
			if enabled && sg != nil && taskID != "" {
				leases = sg.LeaseStatuses(taskID, a.Host)
			}
			return jsonResult(map[string]any{
				"enabled":     enabled,
				"ttl_seconds": int64(ttl / time.Second),
				"leases":      leases,
			})
		})
}

const (
	waitForLeaseDefault = 25 * time.Second
	waitForLeaseMax     = 45 * time.Second
)

func resolveWaitForLeaseDuration(maxWaitS int) time.Duration {
	if maxWaitS <= 0 {
		return waitForLeaseDefault
	}
	d := time.Duration(maxWaitS) * time.Second
	if d > waitForLeaseMax {
		return waitForLeaseMax
	}
	return d
}

// waitForLease waits server-side on the per-host mutation lease inside
// StatefulTargetGuard (no network polling) so blocked workers wait cleanly
// instead of burning turns or sleeping in Bash.
func (t *ToolSet) waitForLease() actool.CoreTool {
	return readTool("wait_for_lease",
		"Wait server-side (no Bash sleep) for a host's mutation lease to free/release/expire per ARTEX_STATEFUL_LEASE_TTL_S, acquiring immediately when available. Default max_wait_s=25, max 45.",
		obj(map[string]any{
			"host":         str("target hostname"),
			"route_prefix": str("optional route prefix (default *)"),
			"max_wait_s":   intp("max seconds to wait (default 25, max 45)"),
		}, "host"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Host        string `json:"host"`
				RoutePrefix string `json:"route_prefix"`
				MaxWaitS    int    `json:"max_wait_s"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			host := strings.TrimSpace(a.Host)
			if host == "" {
				return actool.Errorf("host is required"), nil
			}
			routePrefix := strings.TrimSpace(a.RoutePrefix)
			if routePrefix == "" {
				routePrefix = "*"
			}
			sg := t.statefulGuard
			if sg == nil {
				sg = intercept.StatefulGuardFromContext(ctx)
			}
			taskID := ""
			if t.taskID > 0 {
				taskID = strconv.FormatInt(t.taskID, 10)
			}
			var intentID int64
			if actor, ok := intercept.StatefulActorFromContext(ctx); ok {
				if actor.TaskID != "" {
					taskID = actor.TaskID
				}
				intentID = actor.IntentID
			}
			maxWait := resolveWaitForLeaseDuration(a.MaxWaitS)
			res := sg.WaitForMutationLeaseForRoute(ctx, taskID, host, routePrefix, intentID, maxWait, 250*time.Millisecond)
			return jsonResult(res)
		})
}
