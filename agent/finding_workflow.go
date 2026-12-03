package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/evidence"
	"github.com/Autumn-27/artex/traffic"
	actool "github.com/Autumn-27/norma/tool"
)

const findingIDGuidance = "\n\n**Finding ID conventions**: finding_id is the standalone vulnerability record ID; finding_node_id is the exploration node ID. The id returned by list_findings / list_task_findings / node_detail / get_task_node_detail remains the exploration node ID; read the standalone ID from the finding_id in the same response. get_finding_traffic / bind_finding_traffic use the standalone finding_id. The legacy update_finding_report's finding_id parameter still takes finding_node_id. Do not feed the number on the first line of report_finding to the evidence tools, and do not guess other numbers after an ID error."

// The server supplies the persisted setting. A missing setting/host is off.
// Consulted at assembly and again on writes so an already-running session
// cannot keep binding after the user switches the feature off.
// Note: when finding traffic binding is disabled in configuration, findings
// remain saved and visible but cannot close a goal via prove_goal unless
// traffic is bound manually later (non-HTTP goals still close via an observed
// tool_output fact).
// Guarded by a lock for the same reason as the tool hooks.
var (
	findingTrafficBindingMu   sync.RWMutex
	findingTrafficBindingHook func() bool
)

// SetFindingTrafficBindingEnabled installs (or, with nil, removes) the hook.
func SetFindingTrafficBindingEnabled(f func() bool) {
	findingTrafficBindingMu.Lock()
	findingTrafficBindingHook = f
	findingTrafficBindingMu.Unlock()
}

// FindingTrafficBindingEnabled returns the current hook, or nil when none is set.
func FindingTrafficBindingEnabled() func() bool {
	findingTrafficBindingMu.RLock()
	defer findingTrafficBindingMu.RUnlock()
	return findingTrafficBindingHook
}

func findingTrafficBindingEnabled() bool {
	f := FindingTrafficBindingEnabled()
	return f != nil && f()
}

var (
	trafficCaptureMu   sync.RWMutex
	trafficCaptureHook func() bool
)

// SetTrafficCaptureEnabled installs (or, with nil, removes) the hook that
// reports whether the server's global traffic capture switch is currently on.
func SetTrafficCaptureEnabled(f func() bool) {
	trafficCaptureMu.Lock()
	trafficCaptureHook = f
	trafficCaptureMu.Unlock()
}

// TrafficCaptureEnabled returns the current hook, or nil when none is set.
func TrafficCaptureEnabled() func() bool {
	trafficCaptureMu.RLock()
	defer trafficCaptureMu.RUnlock()
	return trafficCaptureHook
}

func trafficCaptureExplicitlyOff() bool {
	f := TrafficCaptureEnabled()
	return f != nil && !f()
}

func trafficCaptureEnabled() bool {
	f := TrafficCaptureEnabled()
	return f != nil && f()
}

const (
	trafficCaptureOffProveGoalNote     = "\nNote: traffic capture is currently OFF on this server, so no HTTP traffic is being recorded and findings cannot be bound to captured traffic to prove HTTP goals. Recorded findings stay visible, and non-HTTP goals can still be proved with a fact backed by a recorded operator message; enable traffic capture in System settings to make HTTP findings provable."
	trafficCaptureOffReportFindingNote = "\nNote: traffic capture is currently OFF on this server, so no HTTP traffic is being recorded. Findings still save with textual/command evidence, but cannot prove goals via prove_goal until traffic capture is enabled in System settings and verified traffic is bound."
)

func trafficCaptureOffToolNote(toolName string, captureOff bool) string {
	if !captureOff {
		return ""
	}
	switch toolName {
	case "prove_goal":
		return trafficCaptureOffProveGoalNote
	case "report_finding":
		return trafficCaptureOffReportFindingNote
	default:
		return ""
	}
}

// Automatic traffic binding off is a DIFFERENT switch from capture off: capture
// can be on while binding is off, and then the disabled branch below strips
// bind_finding_traffic and every traffic parameter from the schemas while the
// tool descriptions keep promising the binding path. An agent then chases a tool
// that is not in its toolset (observed: "the tool bind_finding_traffic must be
// invoked as a tool", a bare Bash true, then grepping the transcripts and the
// binary). These notes ride on the tool descriptions, exactly like the capture
// notes above, so the standing guidance stays empty when the feature is off.
const (
	findingBindingOffProveGoalNote     = "\nNote: automatic traffic binding is OFF on this server, so a finding cannot be bound to captured traffic here and cannot close an HTTP goal. Recorded findings stay visible; non-HTTP goals still close with a fact backed by a recorded operator message. An operator can enable binding (System settings) or bind captured traffic manually on the finding page, after which a bound finding closes the goal."
	findingBindingOffReportFindingNote = "\nNote: automatic traffic binding is OFF on this server, so report_finding carries no traffic parameters and the bind_finding_traffic tool is not in your toolset. Findings still save with their evidence, but stay unverified and cannot prove a goal. Register a reproducible PoC in evidence as usual; do not guess traffic IDs and do not re-probe only to capture packets."
	findingBindingOffHintNote          = "\nNote: automatic traffic binding is OFF on this server, so hint traffic parameters are not in this schema. Keep the verified evidence and the known real traffic IDs in the hint text; the receiving task registers the finding and the operator can bind captured traffic later."
)

func findingBindingOffToolNote(toolName string) string {
	switch toolName {
	case "prove_goal":
		return findingBindingOffProveGoalNote
	case "report_finding":
		return findingBindingOffReportFindingNote
	case "add_hint", "add_task_hint":
		return findingBindingOffHintNote
	default:
		return ""
	}
}

// Applied after ToolResolve: user descriptions and prompts remain intact, while
// all actual reporters (including Planner and custom chat agents) see the same
// API contract. Disabled/unbound tools are never reintroduced here.
func findingWorkflowTools(agentKey string, tools []actool.CoreTool) ([]actool.CoreTool, string) {
	captureOff := trafficCaptureExplicitlyOff()
	if !findingTrafficBindingEnabled() {
		out := make([]actool.CoreTool, 0, len(tools))
		for _, tool := range tools {
			if tool.Name() == "bind_finding_traffic" {
				continue
			}
			if agentKey == "reporter" && (tool.Name() == "traffic_search" || tool.Name() == "traffic_get" || tool.Name() == "traffic_blob" || tool.Name() == "traffic_messages") {
				continue
			}
			desc := tool.Description()
			schema := tool.InputSchema()
			decorated := false
			switch tool.Name() {
			case "report_finding", "add_hint", "add_task_hint":
				// Work on a copy: toggling back on must restore the original schema.
				raw, _ := json.Marshal(tool.InputSchema())
				var s map[string]any
				if json.Unmarshal(raw, &s) == nil {
					stripTrafficParameters(s)
					schema = s
					decorated = true
				}
			}
			if note := trafficCaptureOffToolNote(tool.Name(), captureOff); note != "" {
				desc += note
				decorated = true
			}
			if note := findingBindingOffToolNote(tool.Name()); note != "" {
				desc += note
				decorated = true
			}
			if decorated {
				tool = DecorateTool(tool, desc, schema)
			}
			out = append(out, tool)
		}
		// The standing guidance stays empty: the binding-off notes ride on the
		// tool descriptions, so a disabled deployment keeps the same contract the
		// PG test asserts (def.FindingGuidance == "").
		return out, ""
	}
	out := append([]actool.CoreTool(nil), tools...)
	has := map[string]bool{}
	for i, tool := range out {
		has[tool.Name()] = true
		note := ""
		switch tool.Name() {
		case "report_finding":
			note = "\nBy default the report agent verifies and binds traffic before writing the report. The reporter keeps verification commands, key output, any known real traffic IDs and their purpose in evidence, so the report agent can check them against the execution records; no extra packet capture is needed for binding. Explicit immediate binding is still supported: traffic_refs or evidence_hint_id may submit already-verified references, the latter reading the structured references of the given hint in this task; if either is invalid the whole report fails. A finding without bound traffic stays recorded and visible, but cannot close a goal via prove_goal until verified traffic matching its asset host is bound (non-HTTP goals close via a fact backed by a recorded operator message). The returned finding_id and finding_node_id denote the standalone record and the exploration node respectively."
		case "add_hint", "add_task_hint":
			note = "\nWhen handing off a confirmed vulnerability, keep the verified traffic's IDs, purpose, notes, and order in the corresponding hint's traffic_refs (top-level for a single hint, inside the corresponding hints element for a batch), and state in text exactly which vulnerability it proves. The caller must not hand off only text while dropping existing traffic references. Unverified candidates must not be passed as evidence."
		case "get_finding_traffic", "bind_finding_traffic", "list_findings", "list_task_findings", "node_detail", "get_task_node_detail", "update_finding_report":
			note = findingIDGuidance
		}
		if capNote := trafficCaptureOffToolNote(tool.Name(), captureOff); capNote != "" {
			note += capNote
		}
		if note != "" {
			out[i] = DecorateTool(tool, tool.Description()+note, tool.InputSchema())
		}
	}
	guidance := ""
	if has["report_finding"] || has["add_task_hint"] || has["add_hint"] {
		guidance = "\n\n**Traffic evidence handoff (optional)**: automatic binding is done by default by the report agent after the vulnerability is stored and before the report is written. Reporters should keep verification commands, key output, known real traffic IDs and their purpose in evidence, with the intent_id in the task, so the report agent can trace them; no extra packet capture is needed for binding. When Auto / Planner reports on someone's behalf, do not drop the executor's existing references. add_hint / add_task_hint can hand off via traffic_refs; explicit immediate binding via report_finding's traffic_refs / evidence_hint_id is still supported. For TCP or no-capture cases, register normally — do not guess IDs, and do not re-probe just to capture packets."
		if has["add_task_hint"] && !has["add_hint"] {
			guidance += "\nWhen a platform conversation has no task context, do not call report_finding directly; hand off via add_task_hint to the existing corresponding task, let the task agent register it, and verify the result with list_task_findings."
		}
		if has["prove_goal"] || has["goal_met"] {
			guidance += "\nBefore judging a goal complete, finish reporting/handing off the evidence at hand. A finding only closes a goal via prove_goal once it has at least one server-verified bound traffic_ref matching its asset host (an unbound finding stays recorded and visible, and non-HTTP goals close via a fact backed by a recorded operator message). Do not end the task or cancel Workers while evidence binding is still pending."
		}
	}
	if has["update_finding_report"] && has["bind_finding_traffic"] && has["get_finding_traffic"] {
		guidance += "\n\n**Auto-link traffic before reporting (enabled)**: you are responsible for verifying and binding traffic for the vulnerability that triggered this run, then writing the report. First obtain the unambiguous finding_id and finding_node_id from the report_finding return JSON or get_task_node_detail / list_task_findings. Read the vulnerability details, the corresponding intent's execution records, and the existing evidence list, preferring the real IDs handed off by the reporter. If this verification is HTTP and the traffic tools are available, use traffic_search to filter candidates, then traffic_get to verify item by item that the request/response truly supports the vulnerability; domains and times are only for filtering and do not prove attribution. Bind the confirmed evidence in reproduction order via bind_finding_traffic(finding_id, traffic_refs), choosing baseline / proof / verification / supporting and stating the purpose. Operate only on this vulnerability — do not recreate vulnerabilities or re-probe the target. After a successful bind, call get_finding_traffic again for the latest version, read the bodies you need, then pass the version you actually read as evidence_version to update_finding_report (whose finding_id parameter still takes finding_node_id). Do not re-append existing bindings. For TCP, no-capture, unavailable tools, or no exact match, skip auto-binding, write the report from textual/command evidence with the reason stated, and never guess to force traffic in. Do not claim success when binding fails; keep the existing evidence and explain in the report why nothing was bound."
	}
	if has["update_finding_report"] {
		guidance += findingVerificationGuidance
	}
	if guidance != "" || has["get_finding_traffic"] || has["update_finding_report"] {
		guidance += findingIDGuidance
	}
	return out, guidance
}

func stripTrafficParameters(schema map[string]any) {
	props, _ := schema["properties"].(map[string]any)
	delete(props, "traffic_refs")
	delete(props, "evidence_hint_id")
	if required, ok := schema["required"].([]any); ok {
		kept := required[:0]
		for _, key := range required {
			if key != "traffic_refs" && key != "evidence_hint_id" {
				kept = append(kept, key)
			}
		}
		schema["required"] = kept
	}
	if hints, ok := props["hints"].(map[string]any); ok {
		if items, ok := hints["items"].(map[string]any); ok {
			stripTrafficParameters(items)
		}
	}
}

// HintTrafficSchema is shared by the task-local and cross-task hint tools.
func HintTrafficSchema() map[string]any {
	return map[string]any{"type": "array", "description": "Optional: verified traffic references corresponding to the specific vulnerability in this hint, order preserved; after handoff, report_finding can carry these references via evidence_hint_id.", "items": obj(map[string]any{"traffic_id": str("real traffic ID"), "role": str("baseline / proof / verification / supporting"), "note": str("which conclusion this traffic supports")}, "traffic_id")}
}

// errEvidenceHintNotFound marks an evidence_hint_id that does not resolve to a
// local hint node of the current task (e.g. stale/deleted ID, inherited hint, or
// non-hint node ID). report_finding degrades cleanly instead of discarding the
// finding (#550).
var errEvidenceHintNotFound = errors.New("evidence_hint_id is not a local hint node")

func (t *ToolSet) findingRefsFromHint(hintID int64, explicit []db.TrafficRef) ([]db.TrafficRef, error) {
	if hintID <= 0 {
		return db.NormalizeTrafficRefs(explicit)
	}
	n, err := t.ts.GetNode(hintID) // local store only: inherited hints cannot supply evidence
	if err != nil {
		return nil, err
	}
	if n == nil || n.Kind != db.KindHint {
		return nil, fmt.Errorf("%w: evidence_hint_id=%d must be a hint node of this task (inherited hints cannot be bound directly)", errEvidenceHintNotFound, hintID)
	}
	var payload struct {
		Refs []db.TrafficRef `json:"traffic_refs"`
	}
	if err := json.Unmarshal(n.Payload, &payload); err != nil {
		return nil, err
	}
	return db.NormalizeTrafficRefs(append(append([]db.TrafficRef{}, explicit...), payload.Refs...))
}

// findingVerificationGuidance tells the report writer how to declare proof
// (S1). The server downgrades any finding whose declaration does not hold up,
// so the agent must never state a level or quote it cannot read in the bound body.
const findingVerificationGuidance = "\n\n**Verification (S1)**: when you call update_finding_report, also declare poe_level (0-4) and evidence_quotes. poe_level 1 = error, timing or response variation; 2 = structural manipulation (boolean, UNION, parser difference); 3 = actual data extracted; 4 = critical impact (admin credentials, code execution). L3 is the minimum for a verified finding. evidence_quotes must be exact lines copied from a bound proof or verification response body (read it with get_finding_traffic first), never from memory or from the report text; the server checks each quote verbatim after whitespace normalization. If you cannot quote the proof, omit the quotes: the finding then stays unverified, which is acceptable. Do not raise poe_level to get a verified status."

const (
	maxIntentTrafficActivities = 40
	maxAutoBindTrafficRefs     = 3
	intentClockSkewSeconds     = 5
)

// RecentTrafficExchange describes a captured HTTP exchange candidate
// considered by AutoBindRecentFindingTraffic.
type RecentTrafficExchange struct {
	ID          string
	TS          int64
	Host        string
	Method      string
	URL         string
	URLTemplate string
	Status      int
}

// RecentTrafficLookup queries captured traffic exchanges for a given host.
type RecentTrafficLookup interface {
	SearchHostTraffic(ctx context.Context, host string, limit int) ([]RecentTrafficExchange, error)
}

// FindingTrafficBinder binds captured traffic references to a finding.
// *evidence.Store implements this interface.
type FindingTrafficBinder interface {
	Bind(ctx context.Context, findingID int64, refs []db.TrafficRef) (*db.FindingTraffic, error)
}

type intentActivityReader interface {
	GetNode(id int64) (*db.Node, error)
	ActivityList(nodeID *int64, sinceID int64, limit int) ([]db.Activity, int64, error)
	ActivityByIDs(ids []int64) ([]db.Activity, error)
}

type assetHostReader interface {
	GetByIDs(ids []int64) ([]*db.Asset, error)
}

var (
	recentTrafficLookupMu   sync.RWMutex
	recentTrafficLookupHook RecentTrafficLookup
)

// SetRecentTrafficLookup installs (or, with nil, removes) an optional global
// lookup used by AutoBindRecentFindingTraffic when the recorder does not expose
// its own traffic store.
func SetRecentTrafficLookup(l RecentTrafficLookup) {
	recentTrafficLookupMu.Lock()
	recentTrafficLookupHook = l
	recentTrafficLookupMu.Unlock()
}

// RecentTrafficLookupHook returns the current global lookup hook, or nil.
func RecentTrafficLookupHook() RecentTrafficLookup {
	recentTrafficLookupMu.RLock()
	defer recentTrafficLookupMu.RUnlock()
	return recentTrafficLookupHook
}

type trafficStoreLookup struct {
	tr *traffic.Traffic
}

func (l trafficStoreLookup) SearchHostTraffic(_ context.Context, host string, limit int) ([]RecentTrafficExchange, error) {
	if l.tr == nil {
		return nil, nil
	}
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	// Page performs case-insensitive host filtering via SQLite LIKE; callers
	// verify exact hostname equality afterwards.
	rows, _, err := l.tr.Page(traffic.PageQuery{
		Host:    host,
		RespMin: -1,
		RespMax: -1,
	}, 0, limit)
	if err != nil {
		return nil, err
	}
	out := make([]RecentTrafficExchange, 0, len(rows))
	for _, r := range rows {
		out = append(out, RecentTrafficExchange{
			ID:          r.ID,
			TS:          r.TS,
			Host:        r.Host,
			Method:      r.Method,
			URL:         r.URL,
			URLTemplate: r.URLTemplate,
			Status:      r.Status,
		})
	}
	return out, nil
}

func (t *ToolSet) resolveTrafficBinderAndLookup() (FindingTrafficBinder, RecentTrafficLookup) {
	if t == nil || t.findingRecorder == nil {
		return nil, nil
	}
	binder, ok := t.findingRecorder.(FindingTrafficBinder)
	if !ok {
		return nil, nil
	}
	if l, ok := t.findingRecorder.(RecentTrafficLookup); ok {
		return binder, l
	}
	if ev, ok := t.findingRecorder.(*evidence.Store); ok && ev != nil && ev.Traffic != nil {
		return binder, trafficStoreLookup{tr: ev.Traffic}
	}
	if hook := RecentTrafficLookupHook(); hook != nil {
		return binder, hook
	}
	return binder, nil
}

// AutoBindRecentFindingTraffic synchronously binds matching captured traffic
// exchanges (by host/path from the worker's recent recorded traffic calls in
// this intent) immediately at finding registration time when traffic_capture
// is ON, preventing the race where planner wakes up and calls prove_goal
// before the async reporter runs.
//
// When bound, recorded.Traffic is updated in place and (true, nil) is returned.
// When traffic_capture is off, the finding already has bound traffic, no intent
// calls match, or no capture lookup/binder is available, it returns (false, nil).
// Binding errors are returned non-fatally so finding registration never aborts.
func (t *ToolSet) AutoBindRecentFindingTraffic(ctx context.Context, input db.RecordFindingInput, recorded *db.RecordedFinding) (bool, error) {
	if t == nil {
		return false, nil
	}
	var actReader intentActivityReader
	if t.ts != nil {
		actReader = t.ts
	}
	var assetReader assetHostReader
	if t.as != nil {
		assetReader = t.as
	}
	binder, lookup := t.resolveTrafficBinderAndLookup()
	return t.autoBindRecentFindingTrafficWithDeps(ctx, input, recorded, actReader, assetReader, binder, lookup)
}

func (t *ToolSet) autoBindRecentFindingTrafficWithDeps(
	ctx context.Context,
	input db.RecordFindingInput,
	recorded *db.RecordedFinding,
	actReader intentActivityReader,
	assetReader assetHostReader,
	binder FindingTrafficBinder,
	lookup RecentTrafficLookup,
) (bool, error) {
	if t == nil || recorded == nil || recorded.FindingID <= 0 {
		return false, nil
	}
	if recorded.Traffic != nil && len(recorded.Traffic.Bindings) > 0 {
		return false, nil
	}
	if !trafficCaptureEnabled() {
		return false, nil
	}
	if actReader == nil || binder == nil || lookup == nil {
		return false, nil
	}
	intentID := t.effectiveIntentID(ctx, input.IntentID)
	if intentID <= 0 {
		return false, nil
	}
	if node, err := actReader.GetNode(intentID); err == nil && node != nil && node.Kind != db.KindIntent {
		return false, nil
	}

	acts, intentStartTS, err := loadIntentActivities(actReader, intentID)
	if err != nil || len(acts) == 0 {
		return false, nil
	}
	targets := extractRecentIntentTrafficTargets(actReader, acts)
	if len(targets) == 0 {
		return false, nil
	}

	if len(input.AssetIDs) > 0 && assetReader != nil {
		allowed, err := loadAllowedAssetHosts(assetReader, input.AssetIDs)
		if err == nil && allowed.configured() {
			filtered := make([]intentTrafficTarget, 0, len(targets))
			for _, tgt := range targets {
				if allowed.matches(tgt.host) {
					filtered = append(filtered, tgt)
				}
			}
			targets = filtered
			if len(targets) == 0 {
				return false, nil
			}
		}
	}

	targets = prioritizeTargetsForFinding(targets, input.Summary, input.Evidence)
	signals := extractFindingTrafficSignals(input.Name, input.Summary, input.Evidence)

	byHost := map[string][]RecentTrafficExchange{}
	var refs []db.TrafficRef
	seenIDs := map[string]bool{}
	for _, tgt := range targets {
		exchanges, ok := byHost[tgt.host]
		if !ok {
			rows, qerr := lookup.SearchHostTraffic(ctx, tgt.host, 100)
			if qerr != nil {
				continue
			}
			sort.SliceStable(rows, func(i, j int) bool {
				if rows[i].TS != rows[j].TS {
					return rows[i].TS > rows[j].TS
				}
				return rows[i].ID > rows[j].ID
			})
			byHost[tgt.host] = rows
			exchanges = rows
		}
		match, found := matchExchangeForTarget(exchanges, tgt, intentStartTS, seenIDs, signals)
		if !found {
			continue
		}
		seenIDs[match.ID] = true
		role := "supporting"
		if len(refs) == 0 {
			role = "proof"
		}
		note := fmt.Sprintf("auto-bound from recent intent traffic call (%s %s)", strings.TrimSpace(match.Method), exchangePathOrRoot(match.URL))
		refs = append(refs, db.TrafficRef{
			TrafficID: match.ID,
			Role:      role,
			Note:      note,
		})
		if len(refs) >= maxAutoBindTrafficRefs {
			break
		}
	}
	if len(refs) == 0 {
		return false, nil
	}
	bound, err := binder.Bind(ctx, recorded.FindingID, refs)
	if err != nil {
		return false, err
	}
	if bound != nil {
		recorded.Traffic = bound
	}
	return true, nil
}

type intentTrafficTarget struct {
	host     string
	port     string
	path     string
	contains string
}

type allowedHostMatcher struct {
	hosts       []string
	rootDomains []string
}

func (m allowedHostMatcher) configured() bool {
	return len(m.hosts) > 0 || len(m.rootDomains) > 0
}

func (m allowedHostMatcher) matches(host string) bool {
	h := normalizeTrafficHostname(host)
	if h == "" {
		return false
	}
	for _, ah := range m.hosts {
		if h == ah {
			return true
		}
	}
	for _, rd := range m.rootDomains {
		if h == rd || strings.HasSuffix(h, "."+rd) {
			return true
		}
	}
	return false
}

func loadAllowedAssetHosts(reader assetHostReader, assetIDs []int64) (allowedHostMatcher, error) {
	assets, err := reader.GetByIDs(assetIDs)
	if err != nil {
		return allowedHostMatcher{}, err
	}
	var out allowedHostMatcher
	addHost := func(raw string) {
		if h := normalizeTrafficHostname(raw); h != "" {
			out.hosts = append(out.hosts, h)
		}
	}
	for _, a := range assets {
		if a == nil {
			continue
		}
		if a.Type == "root_domain" {
			if rd := normalizeTrafficHostname(a.Domain); rd != "" {
				out.rootDomains = append(out.rootDomains, rd)
			}
		}
		addHost(a.Domain)
		addHost(a.IP)
		for _, bd := range a.BoundDomains {
			addHost(bd)
		}
		if a.URL != "" {
			if u, perr := url.Parse(a.URL); perr == nil {
				addHost(u.Hostname())
			}
		}
	}
	return out, nil
}

func loadIntentActivities(reader intentActivityReader, intentID int64) ([]db.Activity, int64, error) {
	const pageSize = 500
	const maxPages = 10
	var all []db.Activity
	var sinceID int64
	var earliestUnix int64
	for range maxPages {
		batch, cursor, err := reader.ActivityList(&intentID, sinceID, pageSize)
		if err != nil {
			return nil, 0, err
		}
		for _, a := range batch {
			if !a.CreatedAt.IsZero() {
				ts := a.CreatedAt.Unix()
				if earliestUnix == 0 || ts < earliestUnix {
					earliestUnix = ts
				}
			}
		}
		all = append(all, batch...)
		if len(batch) < pageSize || cursor <= sinceID {
			break
		}
		sinceID = cursor
	}
	var sinceTS int64
	if earliestUnix > 0 {
		sinceTS = max(earliestUnix-intentClockSkewSeconds, 0)
	}
	return all, sinceTS, nil
}

var nonTrafficTools = map[string]bool{
	"Read":                  true,
	"Write":                 true,
	"Edit":                  true,
	"MultiEdit":             true,
	"LS":                    true,
	"Glob":                  true,
	"Grep":                  true,
	"sleep":                 true,
	"TodoWrite":             true,
	"report_finding":        true,
	"record_fact":           true,
	"record_coverage":       true,
	"list_findings":         true,
	"list_assets":           true,
	"graph_overview":        true,
	"node_detail":           true,
	"ask_operator":          true,
	"add_hint":              true,
	"add_intent":            true,
	"prove_goal":            true,
	"goal_met":              true,
	"insert_assets":         true,
	"update_finding_report": true,
	"get_finding_traffic":   true,
	"bind_finding_traffic":  true,
}

func isCandidateTrafficActivity(a db.Activity) bool {
	if a.Kind == "tool_use" {
		return !nonTrafficTools[a.Tool]
	}
	return a.Kind == "tool_result" && a.Tool == "traffic_search" && !a.IsError
}

func extractRecentIntentTrafficTargets(reader intentActivityReader, acts []db.Activity) []intentTrafficTarget {
	candidates := make([]db.Activity, 0, maxIntentTrafficActivities)
	var ids []int64
	for i := len(acts) - 1; i >= 0 && len(candidates) < maxIntentTrafficActivities; i-- {
		a := acts[i]
		if !isCandidateTrafficActivity(a) {
			continue
		}
		candidates = append(candidates, a)
		if a.ID > 0 && a.Detail == "" {
			ids = append(ids, a.ID)
		}
	}
	if len(candidates) == 0 {
		return nil
	}
	detailsByID := map[int64]string{}
	if len(ids) > 0 {
		if detailed, err := reader.ActivityByIDs(ids); err == nil {
			for _, d := range detailed {
				if d.Detail != "" {
					detailsByID[d.ID] = d.Detail
				}
			}
		}
	}

	var out []intentTrafficTarget
	seen := map[intentTrafficTarget]bool{}
	addTarget := func(tgt intentTrafficTarget) {
		if tgt.host == "" {
			return
		}
		if !seen[tgt] {
			seen[tgt] = true
			out = append(out, tgt)
		}
	}
	for _, a := range candidates {
		body := a.Detail
		if body == "" {
			body = detailsByID[a.ID]
		}
		if body == "" {
			body = a.Summary
		}
		for _, tgt := range extractTargetsFromActivityBody(a.Kind, a.Tool, body) {
			addTarget(tgt)
		}
	}
	return out
}

func extractTargetsFromActivityBody(kind, toolName, body string) []intentTrafficTarget {
	body = strings.TrimSpace(body)
	if body == "" {
		return nil
	}
	var out []intentTrafficTarget
	if kind == "tool_result" && toolName == "traffic_search" {
		var rows []struct {
			URL string `json:"url"`
		}
		if json.Unmarshal([]byte(body), &rows) == nil {
			for _, r := range rows {
				if tgt, ok := parseTrafficTargetURL(r.URL); ok {
					out = append(out, tgt)
				}
			}
		}
		return out
	}

	switch toolName {
	case "Bash":
		var m struct {
			Command string `json:"command"`
		}
		cmd := body
		if json.Unmarshal([]byte(body), &m) == nil && strings.TrimSpace(m.Command) != "" {
			cmd = m.Command
		}
		rawURLs := probeURLRe.FindAllString(cmd, 32)
		urlPorts := map[string]string{}
		for _, raw := range rawURLs {
			if tgt, ok := parseTrafficTargetURL(raw); ok {
				out = append(out, tgt)
				if tgt.port != "" {
					urlPorts[tgt.host] = tgt.port
				}
			}
		}
		for _, pt := range extractProbeTargets("Bash", body) {
			out = append(out, intentTrafficTarget{
				host: pt.host,
				port: urlPorts[pt.host],
				path: pt.path,
			})
		}
	case "WebFetch":
		var m struct {
			URL string `json:"url"`
		}
		if json.Unmarshal([]byte(body), &m) == nil {
			if tgt, ok := parseTrafficTargetURL(m.URL); ok {
				out = append(out, tgt)
			}
		}
	case "traffic_search":
		var m struct {
			Host     string `json:"host"`
			Contains string `json:"contains"`
		}
		if json.Unmarshal([]byte(body), &m) == nil {
			if host, port, ok := parseTrafficHostPort(m.Host); ok {
				tgt := intentTrafficTarget{host: host, port: port}
				c := strings.TrimSpace(m.Contains)
				if strings.HasPrefix(c, "/") {
					if idx := strings.IndexByte(c, '?'); idx >= 0 {
						c = c[:idx]
					}
					tgt.path = c
				} else if c != "" {
					tgt.contains = c
				}
				out = append(out, tgt)
			}
		}
	default:
		var m map[string]any
		if json.Unmarshal([]byte(body), &m) == nil {
			if u, _ := m["url"].(string); u != "" {
				if tgt, ok := parseTrafficTargetURL(u); ok {
					out = append(out, tgt)
				}
			}
		}
		for _, raw := range probeURLRe.FindAllString(body, 16) {
			if tgt, ok := parseTrafficTargetURL(raw); ok {
				out = append(out, tgt)
			}
		}
	}
	return out
}

func prioritizeTargetsForFinding(targets []intentTrafficTarget, summary, evidenceText string) []intentTrafficTarget {
	if len(targets) <= 1 {
		return targets
	}
	haystack := strings.ToLower(summary + "\n" + evidenceText)
	if strings.TrimSpace(haystack) == "" {
		return targets
	}
	var preferred, rest []intentTrafficTarget
	for _, tgt := range targets {
		if tgt.path != "" && tgt.path != "/" && strings.Contains(haystack, strings.ToLower(tgt.path)) {
			preferred = append(preferred, tgt)
		} else {
			rest = append(rest, tgt)
		}
	}
	if len(preferred) == 0 {
		return targets
	}
	return append(preferred, rest...)
}

var (
	fwMethodTokenRe     = regexp.MustCompile(`\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b`)
	fwMethodPathTokenRe = regexp.MustCompile(`(?i)\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(?:/|https?://)`)
	fwStatusHTTPRe      = regexp.MustCompile(`(?i)\bHTTP(?:/\d(?:\.\d)?)?\s+([1-5]\d{2})\b`)
	fwStatusLabelRe     = regexp.MustCompile(`(?i)\b(?:status(?:\s+code)?|code|http)\s*[:=]?\s*([1-5]\d{2})\b`)
	fwStatusArrowRe     = regexp.MustCompile(`(?:->|=>)\s*([1-5]\d{2})\b`)
	fwStatusPhraseRe    = regexp.MustCompile(`(?i)\b([1-5]\d{2})\s+(?:OK|Created|Accepted|No Content|Moved|Found|Redirect|Bad Request|Unauthorized|Forbidden|Not Found|Method Not Allowed|Conflict|Unprocessable|Too Many Requests|Internal Server Error|Bad Gateway|Service Unavailable)\b`)
	fwTokenRe           = regexp.MustCompile(`[a-z0-9_.-]{4,}`)
)

type findingTrafficSignals struct {
	rawLower    string
	methods     map[string]bool
	statuses    map[int]bool
	pathQueries map[string]bool
	queryPairs  map[string]bool
	queryKeys   map[string]bool
	proofTokens []string
}

func extractFindingTrafficSignals(name, summary, evidence string) findingTrafficSignals {
	corpus := strings.TrimSpace(strings.Join([]string{name, summary, evidence}, "\n"))
	sig := findingTrafficSignals{
		rawLower:    strings.ToLower(corpus),
		methods:     map[string]bool{},
		statuses:    map[int]bool{},
		pathQueries: map[string]bool{},
		queryPairs:  map[string]bool{},
		queryKeys:   map[string]bool{},
	}
	if corpus == "" {
		return sig
	}
	for _, m := range fwMethodTokenRe.FindAllStringSubmatch(corpus, -1) {
		if len(m) >= 2 {
			sig.methods[strings.ToUpper(m[1])] = true
		}
	}
	for _, m := range fwMethodPathTokenRe.FindAllStringSubmatch(corpus, -1) {
		if len(m) >= 2 {
			sig.methods[strings.ToUpper(m[1])] = true
		}
	}
	for _, re := range []*regexp.Regexp{fwStatusHTTPRe, fwStatusLabelRe, fwStatusArrowRe, fwStatusPhraseRe} {
		for _, m := range re.FindAllStringSubmatch(corpus, -1) {
			if len(m) >= 2 {
				if code, err := strconv.Atoi(m[1]); err == nil && code >= 100 && code <= 599 {
					sig.statuses[code] = true
				}
			}
		}
	}
	addQuery := func(rawQuery string) {
		for _, pair := range strings.Split(rawQuery, "&") {
			if pair == "" {
				continue
			}
			k, v, hasEq := strings.Cut(pair, "=")
			if dec, err := url.QueryUnescape(k); err == nil {
				k = dec
			}
			k = strings.ToLower(strings.TrimSpace(k))
			if k != "" {
				sig.queryKeys[k] = true
			}
			if hasEq {
				if dec, err := url.QueryUnescape(v); err == nil {
					v = dec
				}
				v = strings.ToLower(strings.TrimSpace(v))
				if k != "" && v != "" {
					sig.queryPairs[k+"="+v] = true
				}
			}
		}
	}
	for _, raw := range fpURLRe.FindAllString(corpus, 16) {
		raw = strings.TrimRight(raw, ".,;:!?)`'\x22")
		if u, err := url.Parse(raw); err == nil {
			p := u.Path
			if p == "" {
				p = "/"
			}
			if u.RawQuery != "" {
				sig.pathQueries[strings.ToLower(p+"?"+u.RawQuery)] = true
				addQuery(u.RawQuery)
			}
		}
	}
	for _, m := range fpBarePathRe.FindAllStringSubmatch(corpus, 16) {
		if len(m) == 2 {
			raw := strings.TrimRight(m[1], ".,;:!?)`'\x22")
			if p, q, ok := strings.Cut(raw, "?"); ok && q != "" {
				if p == "" {
					p = "/"
				}
				sig.pathQueries[strings.ToLower(p+"?"+q)] = true
				addQuery(q)
			}
		}
	}
	seenTok := map[string]bool{}
	for _, tok := range fwTokenRe.FindAllString(sig.rawLower, 64) {
		if fpNameGenericTokens[tok] || seenTok[tok] {
			continue
		}
		seenTok[tok] = true
		sig.proofTokens = append(sig.proofTokens, tok)
		if len(sig.proofTokens) >= 32 {
			break
		}
	}
	return sig
}

func scoreExchangeForTargetAndSignals(ex RecentTrafficExchange, exactPath bool, signals findingTrafficSignals) int {
	score := 0
	if exactPath {
		score += 100
	} else {
		score += 40
	}

	if ex.Status == 404 && !signals.statuses[404] {
		score -= 80
	} else if ex.Status > 0 && ex.Status != 404 {
		score += 20
		if ex.Status >= 200 && ex.Status < 400 {
			score += 10
		}
	}
	if ex.Status > 0 && signals.statuses[ex.Status] {
		score += 50
	}

	if m := strings.ToUpper(strings.TrimSpace(ex.Method)); m != "" && len(signals.methods) > 0 {
		if signals.methods[m] {
			score += 40
		} else {
			score -= 20
		}
	}

	if u, err := url.Parse(strings.TrimSpace(ex.URL)); err == nil {
		p := u.Path
		if p == "" {
			p = "/"
		}
		if u.RawQuery != "" {
			pq := strings.ToLower(p + "?" + u.RawQuery)
			if signals.pathQueries[pq] {
				score += 60
			}
			pairHits := 0
			keyHits := 0
			for _, pair := range strings.Split(u.RawQuery, "&") {
				if pair == "" {
					continue
				}
				k, v, hasEq := strings.Cut(pair, "=")
				if dec, err := url.QueryUnescape(k); err == nil {
					k = dec
				}
				k = strings.ToLower(strings.TrimSpace(k))
				if hasEq {
					if dec, err := url.QueryUnescape(v); err == nil {
						v = dec
					}
					v = strings.ToLower(strings.TrimSpace(v))
					if k != "" && v != "" && pairHits < 3 {
						kv := k + "=" + v
						if signals.queryPairs[kv] || strings.Contains(signals.rawLower, kv) {
							score += 25
							pairHits++
							continue
						}
					}
				}
				if k != "" && keyHits < 3 && signals.queryKeys[k] {
					score += 10
					keyHits++
				}
			}
		}
	}

	exCorpus := strings.ToLower(ex.URL + " " + ex.URLTemplate)
	tokHits := 0
	for _, tok := range signals.proofTokens {
		if strings.Contains(exCorpus, tok) {
			score += 10
			tokHits++
			if tokHits >= 4 {
				break
			}
		}
	}
	return score
}

func matchExchangeForTarget(exchanges []RecentTrafficExchange, tgt intentTrafficTarget, sinceTS int64, seen map[string]bool, signals findingTrafficSignals) (RecentTrafficExchange, bool) {
	var best RecentTrafficExchange
	bestScore := -1 << 30
	found := false

	for i := range exchanges {
		ex := exchanges[i]
		if ex.ID == "" || seen[ex.ID] {
			continue
		}
		if sinceTS > 0 && ex.TS > 0 && ex.TS < sinceTS {
			continue
		}
		exHost, exPort, exPath, ok := parseExchangeURL(ex)
		if !ok || exHost != tgt.host {
			continue
		}
		if tgt.port != "" && !portsMatch(ex.URL, exPort, tgt.port) {
			continue
		}
		exactPath := true
		if tgt.path != "" {
			if exPath != tgt.path {
				if len(tgt.path) > 1 && (strings.TrimRight(exPath, "/") == strings.TrimRight(tgt.path, "/") || ex.URLTemplate == tgt.path) {
					exactPath = false
				} else {
					continue
				}
			}
		} else if tgt.contains != "" {
			needle := strings.ToLower(tgt.contains)
			if !strings.Contains(strings.ToLower(ex.URL), needle) && !strings.Contains(strings.ToLower(ex.URLTemplate), needle) {
				continue
			}
			exactPath = false
		}
		score := scoreExchangeForTargetAndSignals(ex, exactPath, signals)
		if !found || score > bestScore || (score == bestScore && (ex.TS > best.TS || (ex.TS == best.TS && ex.ID > best.ID))) {
			best = ex
			bestScore = score
			found = true
		}
	}
	return best, found
}

func parseTrafficTargetURL(raw string) (intentTrafficTarget, bool) {
	cleaned := strings.TrimRight(strings.TrimSpace(raw), ".,;:'\")")
	u, err := url.Parse(cleaned)
	if err != nil || u.Hostname() == "" || containsUnexpandedShellVar(u.Hostname()) {
		return intentTrafficTarget{}, false
	}
	host := normalizeTrafficHostname(u.Hostname())
	if host == "" {
		return intentTrafficTarget{}, false
	}
	p := u.Path
	if p == "" {
		p = "/"
	}
	return intentTrafficTarget{
		host: host,
		port: u.Port(),
		path: p,
	}, true
}

func parseTrafficHostPort(raw string) (host, port string, ok bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "", false
	}
	if strings.Contains(raw, "://") {
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() == "" {
			return "", "", false
		}
		return normalizeTrafficHostname(u.Hostname()), u.Port(), true
	}
	if h, p, err := net.SplitHostPort(raw); err == nil {
		if _, perr := strconv.Atoi(p); perr == nil {
			return normalizeTrafficHostname(h), p, true
		}
	}
	return normalizeTrafficHostname(strings.Trim(raw, "[]")), "", true
}

func parseExchangeURL(ex RecentTrafficExchange) (host, port, path string, ok bool) {
	if strings.TrimSpace(ex.URL) != "" {
		if u, err := url.Parse(strings.TrimSpace(ex.URL)); err == nil && u.Hostname() != "" {
			p := u.Path
			if p == "" {
				p = "/"
			}
			return normalizeTrafficHostname(u.Hostname()), u.Port(), p, true
		}
	}
	h := normalizeTrafficHostname(ex.Host)
	if h == "" {
		return "", "", "", false
	}
	p := ex.URLTemplate
	if p == "" {
		p = "/"
	}
	return h, "", p, true
}

func portsMatch(rawURL, exPort, targetPort string) bool {
	if exPort == targetPort {
		return true
	}
	if exPort != "" {
		return false
	}
	lower := strings.ToLower(strings.TrimSpace(rawURL))
	switch targetPort {
	case "80":
		return strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "ws://")
	case "443":
		return strings.HasPrefix(lower, "https://") || strings.HasPrefix(lower, "wss://")
	default:
		return false
	}
}

func normalizeTrafficHostname(raw string) string {
	return strings.ToLower(strings.TrimSuffix(strings.Trim(strings.TrimSpace(raw), "[]"), "."))
}

func exchangePathOrRoot(rawURL string) string {
	if u, err := url.Parse(strings.TrimSpace(rawURL)); err == nil && u.Path != "" {
		return u.Path
	}
	return "/"
}
