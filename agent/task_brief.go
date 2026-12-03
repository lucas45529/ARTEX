package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	actool "github.com/Autumn-27/norma/tool"
)

// TaskBrief is a compact coordination snapshot giving a worker immediate visibility
// into active goals, live intents and their worker holders, host mutation leases,
// open hypotheses/capabilities, and the latest 5 facts/findings — eliminating turns
// spent reading peer worker traces just to coordinate.
type TaskBrief struct {
	ActiveGoals              []map[string]any        `json:"active_goals"`
	OpenAndRunningIntents    []map[string]any        `json:"open_and_running_intents"`
	LeaseStatus              []intercept.LeaseStatus `json:"lease_status"`
	PendingOperatorQuestions map[int64]string        `json:"pending_operator_questions,omitempty"`
	OpenHypotheses           []map[string]any        `json:"open_hypotheses"`
	CapabilitiesHeld         []map[string]any        `json:"capabilities_held"`
	CapabilitiesRequired     []map[string]any        `json:"capabilities_required"`
	LastFacts                []map[string]any        `json:"last_facts"`
	LastFindings             []map[string]any        `json:"last_findings"`
}

// TaskBriefData aliases TaskBrief for callers building or rendering worker
// task-brief deltas.
type TaskBriefData = TaskBrief

const taskBriefRecentCap = 5

func (t *ToolSet) taskBriefData(ctx context.Context) TaskBrief {
	brief := TaskBrief{
		ActiveGoals:           []map[string]any{},
		OpenAndRunningIntents: []map[string]any{},
		LeaseStatus:           []intercept.LeaseStatus{},
		OpenHypotheses:        []map[string]any{},
		CapabilitiesHeld:      []map[string]any{},
		CapabilitiesRequired:  []map[string]any{},
		LastFacts:             []map[string]any{},
		LastFindings:          []map[string]any{},
	}

	sg := t.statefulGuard
	if sg == nil {
		sg = intercept.StatefulGuardFromContext(ctx)
	}
	taskIDStr := ""
	if t.taskID > 0 {
		taskIDStr = strconv.FormatInt(t.taskID, 10)
	}
	if actor, ok := intercept.StatefulActorFromContext(ctx); ok && actor.TaskID != "" {
		taskIDStr = actor.TaskID
	}
	if intercept.StatefulGuardEnabled() && sg != nil && taskIDStr != "" {
		brief.LeaseStatus = sg.LeaseStatuses(taskIDStr, "")
	}

	if t.ts == nil {
		return brief
	}

	if goals, err := t.ts.ListByKind(db.KindGoal, 50); err == nil {
		for _, g := range goals {
			if g.State == "met" {
				continue
			}
			var p map[string]any
			_ = json.Unmarshal(g.Payload, &p)
			txt, _ := p["text"].(string)
			txt = strings.TrimSpace(txt)
			if txt == "" {
				continue
			}
			brief.ActiveGoals = append(brief.ActiveGoals, map[string]any{
				"id":      g.ID,
				"state":   g.State,
				"summary": truncOutput(txt, 160),
			})
		}
	}

	if intents, err := t.ts.ListByKind(db.KindIntent, 100); err == nil {
		for _, in := range intents {
			if in.State != "open" && in.State != "running" && in.State != "paused" {
				continue
			}
			var p map[string]any
			_ = json.Unmarshal(in.Payload, &p)
			summ, _ := p["summary"].(string)
			entry := map[string]any{
				"id":      in.ID,
				"state":   in.State,
				"summary": truncOutput(strings.TrimSpace(summ), 160),
			}
			if in.Owner != "" {
				entry["holder"] = in.Owner
			}
			brief.OpenAndRunningIntents = append(brief.OpenAndRunningIntents, entry)
		}
	}

	if qs, err := t.ts.PendingOperatorQuestions(); err == nil && len(qs) > 0 {
		brief.PendingOperatorQuestions = qs
	}

	if openHyp, _ := t.hypothesisOverview(); len(openHyp) > 0 {
		brief.OpenHypotheses = openHyp
	}
	if heldCap, reqCap, _ := t.capabilityOverview(); len(heldCap) > 0 || len(reqCap) > 0 {
		if len(heldCap) > 0 {
			brief.CapabilitiesHeld = heldCap
		}
		if len(reqCap) > 0 {
			brief.CapabilitiesRequired = reqCap
		}
	}

	if facts, err := t.ts.ListByKind(db.KindFact, 100); err == nil {
		for _, f := range facts {
			if len(brief.LastFacts) >= taskBriefRecentCap {
				break
			}
			if _, ok := isHypothesisNode(f); ok {
				continue
			}
			if _, ok := isCapabilityNode(f); ok {
				continue
			}
			cf := compactFact(f)
			summ, _ := cf["summary"].(string)
			brief.LastFacts = append(brief.LastFacts, map[string]any{
				"id":      f.ID,
				"summary": truncOutput(strings.TrimSpace(summ), 160),
			})
		}
	}

	if findings, err := t.ts.ListByKind(db.KindFinding, 25); err == nil {
		for _, fd := range findings {
			if len(brief.LastFindings) >= taskBriefRecentCap {
				break
			}
			var fp map[string]any
			_ = json.Unmarshal(fd.Payload, &fp)
			summ, _ := fp["summary"].(string)
			brief.LastFindings = append(brief.LastFindings, map[string]any{
				"id":      fd.ID,
				"summary": truncOutput(strings.TrimSpace(summ), 160),
			})
		}
	}

	return brief
}

func renderWorkerTaskBrief(brief TaskBrief, env dataEnvelope) string {
	// Keep operator goals and guard lease statuses structured; wrap agent/target
	// summaries inside env so derived content never leaves the data envelope.
	headerData := map[string]any{
		"active_goals": brief.ActiveGoals,
		"lease_status": brief.LeaseStatus,
	}
	derivedData := map[string]any{
		"open_and_running_intents": brief.OpenAndRunningIntents,
		"open_hypotheses":          brief.OpenHypotheses,
		"capabilities_held":        brief.CapabilitiesHeld,
		"capabilities_required":    brief.CapabilitiesRequired,
		"last_facts":               brief.LastFacts,
		"last_findings":            brief.LastFindings,
	}
	if len(brief.PendingOperatorQuestions) > 0 {
		derivedData["pending_operator_questions"] = brief.PendingOperatorQuestions
	}
	hb, err1 := json.Marshal(headerData)
	dbBytes, err2 := json.Marshal(derivedData)
	if err1 != nil || err2 != nil {
		return ""
	}
	return "\n\n[task_brief (live coordination summary — avoid reading peer traces unless debugging)]:\n" +
		string(hb) + "\n" +
		env.wrap("task_brief", string(dbBytes))
}

// RenderWorkerTaskBriefDelta renders only the coordination items in d that are
// NOT already carried by graph_overview (omitting active_goals,
// open_and_running_intents, last_facts, and last_findings), keeping active
// leases outside the data envelope and wrapping agent/target-derived fields
// (pending_operator_questions, open_hypotheses, capabilities_held,
// capabilities_required) inside env. Returns "" when no delta items exist.
func RenderWorkerTaskBriefDelta(d TaskBriefData, env dataEnvelope) string {
	var activeLeases []intercept.LeaseStatus
	for _, ls := range d.LeaseStatus {
		if ls.Stale || ls.IdleReleasable {
			continue
		}
		activeLeases = append(activeLeases, ls)
	}

	headerData := map[string]any{}
	if len(activeLeases) > 0 {
		headerData["lease_status"] = activeLeases
	}

	derivedData := map[string]any{}
	if len(d.PendingOperatorQuestions) > 0 {
		derivedData["pending_operator_questions"] = d.PendingOperatorQuestions
	}
	if len(d.OpenHypotheses) > 0 {
		derivedData["open_hypotheses"] = d.OpenHypotheses
	}
	if len(d.CapabilitiesHeld) > 0 {
		derivedData["capabilities_held"] = d.CapabilitiesHeld
	}
	if len(d.CapabilitiesRequired) > 0 {
		derivedData["capabilities_required"] = d.CapabilitiesRequired
	}

	if len(headerData) == 0 && len(derivedData) == 0 {
		return ""
	}

	var b strings.Builder
	b.WriteString("\n\n[task_brief (live coordination delta — avoid reading peer traces unless debugging)]:")
	if len(headerData) > 0 {
		hb, err := json.Marshal(headerData)
		if err != nil {
			return ""
		}
		b.WriteByte('\n')
		b.Write(hb)
	}
	if len(derivedData) > 0 {
		dbBytes, err := json.Marshal(derivedData)
		if err != nil {
			return ""
		}
		b.WriteByte('\n')
		b.WriteString(env.wrap("task_brief", string(dbBytes)))
	}
	return b.String()
}

func (t *ToolSet) taskBriefTool() actool.CoreTool {
	return readTool("task_brief",
		"Read a compact task coordination summary: active goals, open/running intents and holders, live host lease_status, open hypotheses and capabilities, and the latest 5 facts and findings with ids and one-line summaries. Use this instead of reading peer worker traces to coordinate.",
		obj(map[string]any{}),
		func(ctx context.Context, _ json.RawMessage) (actool.Result, error) {
			return jsonResult(t.taskBriefData(ctx))
		})
}

var (
	mutatingIntentURLRe     = regexp.MustCompile(`(?i)https?://[^\s]+`)
	mutatingIntentPathRe    = regexp.MustCompile(`(?:^|[^a-zA-Z0-9_])/[a-zA-Z0-9_./-]+(?:\?[^\s"'<>\)\]]*)?`)
	mutatingIntentSummaryRe = regexp.MustCompile(`(?i)\b(post|put|patch|delete|mutate|upload|deploy|create|update|modify|submit|register|renew|retire|rotate|revoke|write|overwrite|tamper|exploit|trigger)\b`)
)

func intentLooksMutating(summary string) bool {
	stripped := mutatingIntentURLRe.ReplaceAllString(summary, " ")
	stripped = mutatingIntentPathRe.ReplaceAllString(stripped, " ")
	return mutatingIntentSummaryRe.MatchString(stripped)
}

func (t *ToolSet) extractIntentTargetHosts(it intentItem) []string {
	var hosts []string
	seen := map[string]bool{}
	for _, hr := range t.extractIntentTargetHostRoutes(it) {
		if seen[hr.Host] {
			continue
		}
		seen[hr.Host] = true
		hosts = append(hosts, hr.Host)
	}
	return hosts
}

func (t *ToolSet) extractIntentTargetHostRoutes(it intentItem) []intercept.HostRoute {
	var hosts []string
	seenHost := map[string]bool{}
	addHost := func(h string) {
		h = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
		if h == "" || seenHost[h] {
			return
		}
		seenHost[h] = true
		hosts = append(hosts, h)
	}

	forceGlobal := intercept.HasGlobalDestructiveOp(it.Summary)
	hostRoutes := map[string][]string{}
	seenHR := map[intercept.HostRoute]bool{}
	addRoute := func(h, rp string) {
		h = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
		if h == "" {
			return
		}
		addHost(h)
		if forceGlobal {
			rp = "*"
		}
		hr := intercept.HostRoute{Host: h, RoutePrefix: rp}
		if seenHR[hr] {
			return
		}
		seenHR[hr] = true
		hostRoutes[h] = append(hostRoutes[h], rp)
	}

	for _, raw := range probeURLRe.FindAllString(it.Summary, 8) {
		cleaned := strings.TrimRight(raw, `.,;:'")`)
		if u, err := url.Parse(cleaned); err == nil && u.Hostname() != "" {
			addRoute(u.Hostname(), intercept.RoutePrefixForURL(cleaned))
		}
	}
	if t.as != nil {
		if ids := pidList(it.AssetIDs); len(ids) > 0 {
			if assets, err := t.as.GetByIDs(ids); err == nil {
				for _, a := range assets {
					if a == nil {
						continue
					}
					if a.Domain != "" {
						addHost(a.Domain)
					}
					if a.URL != "" {
						if u, perr := url.Parse(a.URL); perr == nil && u.Hostname() != "" {
							addRoute(u.Hostname(), intercept.RoutePrefixForURL(a.URL))
						}
					}
					if a.IP != "" {
						addHost(a.IP)
					}
				}
			}
		}
	}

	var out []intercept.HostRoute
	for _, h := range hosts {
		rps := hostRoutes[h]
		if len(rps) == 0 || slices.Contains(rps, "*") {
			out = append(out, intercept.HostRoute{Host: h, RoutePrefix: "*"})
			continue
		}
		for _, rp := range rps {
			out = append(out, intercept.HostRoute{Host: h, RoutePrefix: rp})
		}
	}
	return out
}

// checkActiveLeaseForNewIntent prevents the planner from queuing a competing
// mutating intent against a (host, routePrefix) with an active (non-stale,
// non-idle-released) mutation lease, unless the intent is read-only or
// explicitly sets wait_for_lease=true.
func (t *ToolSet) checkActiveLeaseForNewIntent(it intentItem) error {
	if !intercept.StatefulGuardEnabled() || t.statefulGuard == nil || t.taskID <= 0 {
		return nil
	}
	if !intentLooksMutating(it.Summary) {
		return nil
	}
	if it.WaitForLease {
		return nil
	}
	taskIDStr := strconv.FormatInt(t.taskID, 10)
	for _, hr := range t.extractIntentTargetHostRoutes(it) {
		for _, ls := range t.statefulGuard.LeaseStatuses(taskIDStr, hr.Host) {
			if ls.Stale || ls.IdleReleasable {
				continue
			}
			if !intercept.RoutesConflict(ls.RoutePrefix, hr.RoutePrefix) {
				continue
			}
			return fmt.Errorf(
				"host %s (route %s) has an active mutation lease held by intent #%d (held %ds, last heartbeat %ds ago): pick a read-only direction, wait for intent #%d to finish, or set wait_for_lease: true on add_intent",
				ls.Host, ls.RoutePrefix, ls.HolderIntentID, ls.AgeSeconds, ls.LastHeartbeatAgeSeconds, ls.HolderIntentID,
			)
		}
	}
	return nil
}
