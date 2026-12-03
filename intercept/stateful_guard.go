package intercept

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// StatefulGuardEnv controls whether the per-(task, host) stateful target
	// guard is active ("on" by default; "off"/"false"/"0"/"no" disables it).
	StatefulGuardEnv = "ARTEX_STATEFUL_GUARD"
	// StatefulLeaseTTLEnv sets the heartbeat inactivity TTL in integer seconds
	// before a held mutation lease becomes stale and reclaimable (default 900).
	StatefulLeaseTTLEnv = "ARTEX_STATEFUL_LEASE_TTL_S"
	// StatefulIdleReleaseEnv sets the idle-mutation release window in integer
	// seconds before a lease holder with no mutating calls may be preempted
	// by a sibling intent (default 45).
	StatefulIdleReleaseEnv = "ARTEX_STATEFUL_IDLE_RELEASE_S"
	// DefaultStatefulLeaseTTL is 900s (15m): provides a 300s safety margin over
	// Norma's 600s maximum Bash tool timeout so a single legitimate long tool
	// call cannot lose its lease mid-call while a pathological hang (ignoring
	// context past 900s) still frees the host.
	//
	// Residual risk: if a subprocess ignores cancellation and remains in-flight
	// past the 900s TTL, another intent may take over the lease; any subsequent
	// mutation call from the old holder is rejected once the new holder owns it.
	DefaultStatefulLeaseTTL    = 900 * time.Second
	DefaultStatefulIdleRelease = 45 * time.Second
	maxStatefulLeaseTTLSeconds = 86400 // 24h cap to prevent time.Duration overflow

	DefaultLeaseWait = 25 * time.Second
	MaxLeaseWait     = 300 * time.Second
)

// StatefulGuardEnabled reports whether the stateful target guard is enabled
// (default on; disabled only by ARTEX_STATEFUL_GUARD=off|false|0|no,
// case-insensitive).
func StatefulGuardEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(StatefulGuardEnv))) {
	case "0", "false", "off", "no":
		return false
	default:
		return true
	}
}

func parsePositiveSecondsEnv(envKey string, fallback time.Duration) time.Duration {
	raw := strings.TrimSpace(os.Getenv(envKey))
	if raw == "" {
		return fallback
	}
	secs, err := strconv.Atoi(raw)
	if err != nil || secs <= 0 || secs > maxStatefulLeaseTTLSeconds {
		return fallback
	}
	return time.Duration(secs) * time.Second
}

// StatefulLeaseTTL returns the mutation-lease heartbeat TTL configured via
// ARTEX_STATEFUL_LEASE_TTL_S (integer seconds), defaulting to 900s.
// Zero, negative, non-numeric, or oversized values (>86400s) fall back safely
// to DefaultStatefulLeaseTTL without disabling the guard or overflowing.
func StatefulLeaseTTL() time.Duration {
	return parsePositiveSecondsEnv(StatefulLeaseTTLEnv, DefaultStatefulLeaseTTL)
}

// StatefulIdleRelease returns the idle-mutation release window configured via
// ARTEX_STATEFUL_IDLE_RELEASE_S (integer seconds), defaulting to 45s.
// Zero, negative, non-numeric, or oversized values (>86400s) fall back safely
// to DefaultStatefulIdleRelease.
func StatefulIdleRelease() time.Duration {
	return parsePositiveSecondsEnv(StatefulIdleReleaseEnv, DefaultStatefulIdleRelease)
}

// LeaseStatus describes an active (or stale/idle-releasable) per-(host, routePrefix) mutation lease.
type LeaseStatus struct {
	Host                    string    `json:"host"`
	RoutePrefix             string    `json:"route_prefix,omitempty"`
	HolderIntentID          int64     `json:"holder_intent_id"`
	AcquiredAt              time.Time `json:"acquired_at"`
	AgeSeconds              int64     `json:"age_seconds"`
	LastHeartbeat           time.Time `json:"last_heartbeat"`
	LastHeartbeatAgeSeconds int64     `json:"last_heartbeat_age_seconds"`
	LastMutation            time.Time `json:"last_mutation,omitempty"`
	LastMutationAgeSeconds  int64     `json:"last_mutation_age_seconds"`
	TTLSeconds              int64     `json:"ttl_seconds"`
	IdleReleaseSeconds      int64     `json:"idle_release_seconds,omitempty"`
	Stale                   bool      `json:"stale"`
	IdleReleasable          bool      `json:"idle_releasable,omitempty"`
}

// WaitLeaseResult is returned by WaitForMutationLease / the wait_for_lease tool.
type WaitLeaseResult struct {
	Acquired                bool   `json:"acquired"`
	Host                    string `json:"host"`
	RoutePrefix             string `json:"route_prefix,omitempty"`
	HolderIntentID          int64  `json:"holder_intent_id"`
	WaitedSeconds           int64  `json:"waited_s"`
	LastHeartbeatAgeSeconds int64  `json:"last_heartbeat_age_s"`
	TTLSeconds              int64  `json:"ttl_s"`
	Stale                   bool   `json:"stale"`
}

type mutationLease struct {
	intentID     int64
	acquiredAt   time.Time
	lastBeat     time.Time
	lastMutation time.Time
}

// HostRoute identifies a canonical target host and route prefix (first URL path
// segment such as "/api", "/basket", "/rest", "/" for root, or "*" for
// host-wide global/destructive ops).
type HostRoute struct {
	Host        string
	RoutePrefix string
}

// StatefulTargetGuard enforces two per-(task, host) safety invariants on
// stateful targets, completely independent of the MITM traffic store:
//  1. Pre-mutation baseline gate: any mutating HTTP call is refused until at
//     least one read-only GET/HEAD call to that task+host has completed.
//  2. Mutation lease: only one intent per task may hold the mutation lease for
//     a given (host, routePrefix) at a time (or host-wide "*" for global ops
//     like reset/drop/flush). Leases are kept alive by tool heartbeats up to
//     ARTEX_STATEFUL_LEASE_TTL_S and allow preemption after
//     DefaultStatefulIdleRelease (45s) without mutating calls; read-only calls
//     remain parallel.
type StatefulTargetGuard struct {
	mu          sync.Mutex
	leases      map[string]mutationLease // taskID+"\x00"+host+"\x00"+routePrefix -> lease entry
	baselines   map[string]bool          // taskID+"\x00"+host -> true once read-only GET completed
	changed     chan struct{}
	now         func() time.Time
	ttl         time.Duration
	idleRelease time.Duration
}

func NewStatefulTargetGuard() *StatefulTargetGuard {
	return &StatefulTargetGuard{
		leases:    map[string]mutationLease{},
		baselines: map[string]bool{},
		changed:   make(chan struct{}),
		now:       time.Now,
	}
}

func (g *StatefulTargetGuard) notifyChangedLocked() {
	if g.changed != nil {
		close(g.changed)
	}
	g.changed = make(chan struct{})
}

func (g *StatefulTargetGuard) changedCh() <-chan struct{} {
	g.mu.Lock()
	if g.changed == nil {
		g.changed = make(chan struct{})
	}
	ch := g.changed
	g.mu.Unlock()
	return ch
}

// SetClock overrides the clock used for lease timestamps and staleness checks (tests).
func (g *StatefulTargetGuard) SetClock(fn func() time.Time) {
	if g == nil || fn == nil {
		return
	}
	g.mu.Lock()
	g.now = fn
	g.mu.Unlock()
}

// SetTTL overrides the lease heartbeat TTL on this guard instance (0 = read env).
func (g *StatefulTargetGuard) SetTTL(d time.Duration) {
	if g == nil {
		return
	}
	g.mu.Lock()
	g.ttl = d
	g.mu.Unlock()
}

// SetIdleRelease overrides the idle-mutation release window on this guard instance (0 = read env).
func (g *StatefulTargetGuard) SetIdleRelease(d time.Duration) {
	if g == nil {
		return
	}
	g.mu.Lock()
	g.idleRelease = d
	g.mu.Unlock()
}

func (g *StatefulTargetGuard) clockNow() time.Time {
	if g.now != nil {
		return g.now().UTC()
	}
	return time.Now().UTC()
}

func (g *StatefulTargetGuard) effectiveTTL() time.Duration {
	if g != nil && g.ttl > 0 {
		return g.ttl
	}
	return StatefulLeaseTTL()
}

func (g *StatefulTargetGuard) effectiveIdleRelease() time.Duration {
	if g != nil && g.idleRelease > 0 {
		return g.idleRelease
	}
	return StatefulIdleRelease()
}

// EffectiveTTL returns the heartbeat TTL currently applied by this guard.
func (g *StatefulTargetGuard) EffectiveTTL() time.Duration {
	if g == nil {
		return StatefulLeaseTTL()
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.effectiveTTL()
}

// EffectiveIdleRelease returns the idle-mutation release window currently applied by this guard.
func (g *StatefulTargetGuard) EffectiveIdleRelease() time.Duration {
	if g == nil {
		return StatefulIdleRelease()
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.effectiveIdleRelease()
}

type statefulGuardKey struct{}
type statefulActorKey struct{}

// StatefulActor identifies the task and intent executing a tool call.
type StatefulActor struct {
	TaskID   string
	IntentID int64
}

func WithStatefulGuard(ctx context.Context, g *StatefulTargetGuard) context.Context {
	if g == nil {
		return ctx
	}
	return context.WithValue(ctx, statefulGuardKey{}, g)
}

func StatefulGuardFromContext(ctx context.Context) *StatefulTargetGuard {
	g, _ := ctx.Value(statefulGuardKey{}).(*StatefulTargetGuard)
	return g
}

func WithStatefulActor(ctx context.Context, taskID string, intentID int64) context.Context {
	return context.WithValue(ctx, statefulActorKey{}, StatefulActor{TaskID: taskID, IntentID: intentID})
}

func StatefulActorFromContext(ctx context.Context) (StatefulActor, bool) {
	a, ok := ctx.Value(statefulActorKey{}).(StatefulActor)
	return a, ok && a.TaskID != ""
}

func canonicalHost(host string) string {
	h := strings.ToLower(strings.TrimSpace(host))
	return strings.TrimSuffix(h, ".")
}

func canonicalRoutePrefix(route string) string {
	r := strings.TrimSpace(route)
	if r == "" || r == "*" {
		return "*"
	}
	if i := strings.IndexAny(r, "?#"); i >= 0 {
		r = r[:i]
	}
	trimmed := strings.TrimLeft(r, "/")
	if trimmed == "" {
		return "/"
	}
	seg, _, _ := strings.Cut(trimmed, "/")
	return "/" + strings.ToLower(seg)
}

func canonicalGuardKey(taskID, host string) string {
	return taskID + "\x00" + canonicalHost(host)
}

func canonicalLeaseKey(taskID, host, routePrefix string) string {
	return canonicalGuardKey(taskID, host) + "\x00" + canonicalRoutePrefix(routePrefix)
}

func routesConflict(a, b string) bool {
	ca, cb := canonicalRoutePrefix(a), canonicalRoutePrefix(b)
	return ca == cb || ca == "*" || cb == "*"
}

// RoutesConflict reports whether two route prefixes overlap for mutation leasing.
func RoutesConflict(a, b string) bool {
	return routesConflict(a, b)
}

var (
	globalDestructiveOpRe = regexp.MustCompile(`(?i)(?:^|[^a-z0-9])(reset|drop|flush)(?:[^a-z0-9]|$)`)
	benignAuthResetRe     = regexp.MustCompile(`(?i)\b(?:password|passwd|pwd|mfa|totp|token|pin|account|email)[-_]?reset[a-z0-9]*\b|\breset[-_]?(?:password|passwd|pwd|token|link|code|email)[a-z0-9]*\b`)
)

// HasGlobalDestructiveOp reports whether text references an explicitly global or
// destructive operation (such as reset, drop, or flush) requiring a host-wide lease.
// Benign auth-reset compounds (e.g. password-reset, resetPassword) are stripped
// before matching so they remain route-scoped.
func HasGlobalDestructiveOp(text string) bool {
	cleaned := benignAuthResetRe.ReplaceAllString(text, " ")
	return globalDestructiveOpRe.MatchString(cleaned)
}

// RoutePrefixForURL extracts the canonical first-segment route prefix for rawURL
// (e.g. "/api", "/basket", "/rest", or "/" for root), falling back to "*" when
// the URL specifies an explicitly global/destructive op (reset/drop/flush) or
// cannot be parsed.
func RoutePrefixForURL(rawURL string) string {
	cleaned := strings.TrimRight(strings.TrimSpace(rawURL), `.,;:`)
	if cleaned == "" {
		return "*"
	}
	if HasGlobalDestructiveOp(cleaned) {
		return "*"
	}
	u, err := url.Parse(cleaned)
	if err != nil || u.Hostname() == "" {
		return "*"
	}
	return canonicalRoutePrefix("/" + strings.TrimLeft(u.Path, "/"))
}

func nonNegDuration(d time.Duration) time.Duration {
	if d < 0 {
		return 0
	}
	return d
}

func buildLeaseStatus(host, routePrefix string, entry mutationLease, now time.Time, ttl, idleRelease time.Duration) LeaseStatus {
	heldAge := nonNegDuration(now.Sub(entry.acquiredAt))
	beatAge := nonNegDuration(now.Sub(entry.lastBeat))
	lastMut := entry.lastMutation
	if lastMut.IsZero() {
		lastMut = entry.acquiredAt
	}
	idleAge := nonNegDuration(now.Sub(lastMut))
	return LeaseStatus{
		Host:                    canonicalHost(host),
		RoutePrefix:             canonicalRoutePrefix(routePrefix),
		HolderIntentID:          entry.intentID,
		AcquiredAt:              entry.acquiredAt.UTC(),
		AgeSeconds:              int64(heldAge / time.Second),
		LastHeartbeat:           entry.lastBeat.UTC(),
		LastHeartbeatAgeSeconds: int64(beatAge / time.Second),
		LastMutation:            lastMut.UTC(),
		LastMutationAgeSeconds:  int64(idleAge / time.Second),
		TTLSeconds:              int64(ttl / time.Second),
		IdleReleaseSeconds:      int64(idleRelease / time.Second),
		Stale:                   beatAge >= ttl,
		IdleReleasable:          idleAge >= idleRelease,
	}
}

// RecordBaseline records that a read-only baseline request succeeded for host
// in taskID.
func (g *StatefulTargetGuard) RecordBaseline(taskID, host string) {
	if g == nil || taskID == "" || strings.TrimSpace(host) == "" {
		return
	}
	g.mu.Lock()
	g.baselines[canonicalGuardKey(taskID, host)] = true
	g.mu.Unlock()
}

// HasBaseline reports whether a read-only baseline has been recorded for host
// in taskID.
func (g *StatefulTargetGuard) HasBaseline(taskID, host string) bool {
	if g == nil || taskID == "" || strings.TrimSpace(host) == "" {
		return false
	}
	g.mu.Lock()
	ok := g.baselines[canonicalGuardKey(taskID, host)]
	g.mu.Unlock()
	return ok
}

// AcquireMutationLease acquires the host-wide ("*") mutation lease for
// (taskID, host, intentID). Returns false and the holding intentID if another
// active (non-stale, non-idle-released) intent holds a conflicting lease.
func (g *StatefulTargetGuard) AcquireMutationLease(taskID, host string, intentID int64) (bool, int64) {
	ok, status := g.AcquireMutationLeaseStatusForRoute(taskID, host, "*", intentID)
	return ok, status.HolderIntentID
}

// AcquireMutationLeaseForRoute acquires the per-(taskID, host, routePrefix)
// mutation lease for intentID.
func (g *StatefulTargetGuard) AcquireMutationLeaseForRoute(taskID, host, routePrefix string, intentID int64) (bool, int64) {
	ok, status := g.AcquireMutationLeaseStatusForRoute(taskID, host, routePrefix, intentID)
	return ok, status.HolderIntentID
}

// AcquireMutationLeaseStatus behaves like AcquireMutationLease and also returns
// the full LeaseStatus for diagnostics and conflict reporting.
func (g *StatefulTargetGuard) AcquireMutationLeaseStatus(taskID, host string, intentID int64) (bool, LeaseStatus) {
	return g.AcquireMutationLeaseStatusForRoute(taskID, host, "*", intentID)
}

// AcquireMutationLeaseStatusForRoute acquires the per-(taskID, host, routePrefix)
// mutation lease for intentID (re-entrant for the same intentID). Route-scoped
// leases (e.g. "/api", "/basket", "/rest") do not conflict with each other; "*"
// conflicts with every route on that host. Conflicting leases whose heartbeat
// exceeded TTL or whose last mutation exceeded idleRelease are preempted.
func (g *StatefulTargetGuard) AcquireMutationLeaseStatusForRoute(taskID, host, routePrefix string, intentID int64) (bool, LeaseStatus) {
	if g == nil || taskID == "" || strings.TrimSpace(host) == "" || intentID <= 0 {
		return true, LeaseStatus{}
	}
	return g.acquireMutationLeasesForRoutes(taskID, []HostRoute{{Host: host, RoutePrefix: routePrefix}}, intentID)
}

func (g *StatefulTargetGuard) acquireMutationLeasesForRoutes(taskID string, routes []HostRoute, intentID int64) (bool, LeaseStatus) {
	if g == nil || taskID == "" || intentID <= 0 || len(routes) == 0 {
		return true, LeaseStatus{}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.clockNow()
	ttl := g.effectiveTTL()
	idleRelease := g.effectiveIdleRelease()

	type preemptCandidate struct {
		key         string
		host        string
		route       string
		entry       mutationLease
		beatAge     time.Duration
		idleAge     time.Duration
		staleByBeat bool
	}
	var toPreempt []preemptCandidate
	preemptSeen := map[string]bool{}
	var selfRefresh []string

	for _, hr := range routes {
		chost := canonicalHost(hr.Host)
		croute := canonicalRoutePrefix(hr.RoutePrefix)
		if chost == "" {
			continue
		}
		hostPrefix := canonicalGuardKey(taskID, chost) + "\x00"
		for k, entry := range g.leases {
			if !strings.HasPrefix(k, hostPrefix) || entry.intentID == 0 {
				continue
			}
			heldRoute := canonicalRoutePrefix(strings.TrimPrefix(k, hostPrefix))
			if !routesConflict(heldRoute, croute) {
				continue
			}
			if entry.intentID == intentID {
				selfRefresh = append(selfRefresh, k)
				continue
			}
			beatAge := nonNegDuration(now.Sub(entry.lastBeat))
			lastMut := entry.lastMutation
			if lastMut.IsZero() {
				lastMut = entry.acquiredAt
			}
			idleAge := nonNegDuration(now.Sub(lastMut))
			if beatAge < ttl && idleAge < idleRelease {
				return false, buildLeaseStatus(chost, heldRoute, entry, now, ttl, idleRelease)
			}
			if !preemptSeen[k] {
				preemptSeen[k] = true
				toPreempt = append(toPreempt, preemptCandidate{
					key:         k,
					host:        chost,
					route:       heldRoute,
					entry:       entry,
					beatAge:     beatAge,
					idleAge:     idleAge,
					staleByBeat: beatAge >= ttl,
				})
			}
		}
	}

	for _, p := range toPreempt {
		heldAge := nonNegDuration(now.Sub(p.entry.acquiredAt))
		if p.staleByBeat {
			slog.Warn("[stateful-guard] taking over stale mutation lease",
				"task_id", taskID,
				"host", p.host,
				"route_prefix", p.route,
				"old_holder_intent_id", p.entry.intentID,
				"new_holder_intent_id", intentID,
				"held_age_s", int64(heldAge/time.Second),
				"last_heartbeat_age_s", int64(p.beatAge/time.Second),
				"ttl_s", int64(ttl/time.Second),
			)
		} else {
			slog.Warn("[stateful-guard] preempting idle mutation lease",
				"task_id", taskID,
				"host", p.host,
				"route_prefix", p.route,
				"old_holder_intent_id", p.entry.intentID,
				"new_holder_intent_id", intentID,
				"held_age_s", int64(heldAge/time.Second),
				"idle_mutation_age_s", int64(p.idleAge/time.Second),
				"idle_release_s", int64(idleRelease/time.Second),
			)
		}
		delete(g.leases, p.key)
	}
	if len(toPreempt) > 0 {
		g.notifyChangedLocked()
	}

	for _, k := range selfRefresh {
		if entry, ok := g.leases[k]; ok && entry.intentID == intentID {
			entry.lastBeat = now
			entry.lastMutation = now
			g.leases[k] = entry
		}
	}

	var lastStatus LeaseStatus
	for _, hr := range routes {
		chost := canonicalHost(hr.Host)
		croute := canonicalRoutePrefix(hr.RoutePrefix)
		if chost == "" {
			continue
		}
		key := canonicalLeaseKey(taskID, chost, croute)
		entry, ok := g.leases[key]
		if ok && entry.intentID == intentID {
			entry.lastBeat = now
			entry.lastMutation = now
		} else {
			entry = mutationLease{
				intentID:     intentID,
				acquiredAt:   now,
				lastBeat:     now,
				lastMutation: now,
			}
		}
		g.leases[key] = entry
		lastStatus = buildLeaseStatus(chost, croute, entry, now, ttl, idleRelease)
	}
	return true, lastStatus
}

// WaitForMutationLease polls the internal guard (never the network) until the
// host-wide lease for (taskID, host) is free/stale/idle-released/acquired by
// intentID or maxWait expires.
func (g *StatefulTargetGuard) WaitForMutationLease(ctx context.Context, taskID, host string, intentID int64, maxWait, pollInterval time.Duration) WaitLeaseResult {
	return g.WaitForMutationLeaseForRoute(ctx, taskID, host, "*", intentID, maxWait, pollInterval)
}

// WaitForMutationLeaseForRoute polls the internal guard (never the network)
// until the lease for (taskID, host, routePrefix) is free/stale/idle-released/acquired
// by intentID or maxWait expires.
func (g *StatefulTargetGuard) WaitForMutationLeaseForRoute(ctx context.Context, taskID, host, routePrefix string, intentID int64, maxWait, pollInterval time.Duration) WaitLeaseResult {
	chost := canonicalHost(host)
	croute := canonicalRoutePrefix(routePrefix)
	if maxWait <= 0 {
		maxWait = DefaultLeaseWait
	}
	if maxWait > MaxLeaseWait {
		maxWait = MaxLeaseWait
	}
	if pollInterval <= 0 {
		pollInterval = 250 * time.Millisecond
	}
	if !StatefulGuardEnabled() || g == nil || taskID == "" || chost == "" {
		ttlS := int64(StatefulLeaseTTL() / time.Second)
		if g != nil {
			ttlS = int64(g.EffectiveTTL() / time.Second)
		}
		return WaitLeaseResult{
			Acquired:       true,
			Host:           chost,
			RoutePrefix:    croute,
			HolderIntentID: intentID,
			TTLSeconds:     ttlS,
		}
	}

	startWall := time.Now()
	startClock := g.clockNowSnapshot()
	elapsedSeconds := func() int64 {
		wallS := int64(time.Since(startWall) / time.Second)
		clkS := int64(nonNegDuration(g.clockNowSnapshot().Sub(startClock)) / time.Second)
		if clkS > wallS {
			return clkS
		}
		return wallS
	}

	tryOnce := func() (WaitLeaseResult, bool) {
		if intentID > 0 {
			ok, st := g.AcquireMutationLeaseStatusForRoute(taskID, chost, croute, intentID)
			return WaitLeaseResult{
				Acquired:                ok,
				Host:                    chost,
				RoutePrefix:             st.RoutePrefix,
				HolderIntentID:          st.HolderIntentID,
				WaitedSeconds:           elapsedSeconds(),
				LastHeartbeatAgeSeconds: st.LastHeartbeatAgeSeconds,
				TTLSeconds:              st.TTLSeconds,
				Stale:                   st.Stale,
			}, ok
		}
		sts := g.LeaseStatuses(taskID, chost)
		ttlS := int64(g.EffectiveTTL() / time.Second)
		for _, st := range sts {
			if !routesConflict(st.RoutePrefix, croute) {
				continue
			}
			reclaimable := st.Stale || st.IdleReleasable
			if !reclaimable {
				return WaitLeaseResult{
					Acquired:                false,
					Host:                    chost,
					RoutePrefix:             st.RoutePrefix,
					HolderIntentID:          st.HolderIntentID,
					WaitedSeconds:           elapsedSeconds(),
					LastHeartbeatAgeSeconds: st.LastHeartbeatAgeSeconds,
					TTLSeconds:              st.TTLSeconds,
					Stale:                   st.Stale,
				}, false
			}
		}
		return WaitLeaseResult{
			Acquired:      true,
			Host:          chost,
			RoutePrefix:   croute,
			WaitedSeconds: elapsedSeconds(),
			TTLSeconds:    ttlS,
		}, true
	}

	for {
		ch := g.changedCh()
		res, done := tryOnce()
		if done {
			return res
		}
		rem := maxWait - time.Since(startWall)
		if rem <= 0 {
			return res
		}
		step := pollInterval
		if rem < step {
			step = rem
		}
		timer := time.NewTimer(step)
		select {
		case <-ctx.Done():
			timer.Stop()
			res, _ = tryOnce()
			return res
		case <-ch:
			timer.Stop()
		case <-timer.C:
		}
	}
}

func (g *StatefulTargetGuard) clockNowSnapshot() time.Time {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.clockNow()
}

// Heartbeat refreshes lastBeat on all active mutation leases currently held by
// (taskID, intentID). Does nothing for leases held by a different intent, and
// deliberately does NOT refresh lastMutation so read-only calls do not starve
// sibling workers past DefaultStatefulIdleRelease.
func (g *StatefulTargetGuard) Heartbeat(taskID string, intentID int64) {
	if g == nil || taskID == "" || intentID <= 0 {
		return
	}
	prefix := taskID + "\x00"
	g.mu.Lock()
	now := g.clockNow()
	for k, entry := range g.leases {
		if strings.HasPrefix(k, prefix) && entry.intentID == intentID {
			entry.lastBeat = now
			g.leases[k] = entry
		}
	}
	g.mu.Unlock()
}

// TouchStatefulHeartbeat refreshes the lease heartbeat for the actor on ctx if
// both guard and actor are present and the stateful guard is enabled.
func TouchStatefulHeartbeat(ctx context.Context) {
	if !StatefulGuardEnabled() {
		return
	}
	g := StatefulGuardFromContext(ctx)
	actor, ok := StatefulActorFromContext(ctx)
	if g == nil || !ok {
		return
	}
	g.Heartbeat(actor.TaskID, actor.IntentID)
}

// LeaseStatuses returns sorted lease status entries for taskID (optionally
// filtered to a single canonical host when hostFilter is non-empty).
func (g *StatefulTargetGuard) LeaseStatuses(taskID, hostFilter string) []LeaseStatus {
	if g == nil || taskID == "" {
		return []LeaseStatus{}
	}
	prefix := taskID + "\x00"
	filter := canonicalHost(hostFilter)
	g.mu.Lock()
	now := g.clockNow()
	ttl := g.effectiveTTL()
	idleRelease := g.effectiveIdleRelease()
	out := make([]LeaseStatus, 0, len(g.leases))
	for k, entry := range g.leases {
		if !strings.HasPrefix(k, prefix) || entry.intentID <= 0 {
			continue
		}
		rest := strings.TrimPrefix(k, prefix)
		host, routePrefix, hasRoute := strings.Cut(rest, "\x00")
		if !hasRoute {
			routePrefix = "*"
		}
		if filter != "" && host != filter {
			continue
		}
		out = append(out, buildLeaseStatus(host, routePrefix, entry, now, ttl, idleRelease))
	}
	g.mu.Unlock()
	slices.SortFunc(out, func(a, b LeaseStatus) int {
		if c := strings.Compare(a.Host, b.Host); c != 0 {
			return c
		}
		return strings.Compare(a.RoutePrefix, b.RoutePrefix)
	})
	return out
}

// ReleaseIntent releases all mutation leases held by (taskID, intentID).
func (g *StatefulTargetGuard) ReleaseIntent(taskID string, intentID int64) {
	if g == nil || taskID == "" || intentID <= 0 {
		return
	}
	prefix := taskID + "\x00"
	released := false
	g.mu.Lock()
	for k, entry := range g.leases {
		if strings.HasPrefix(k, prefix) && entry.intentID == intentID {
			delete(g.leases, k)
			released = true
		}
	}
	if released {
		g.notifyChangedLocked()
	}
	g.mu.Unlock()
}

var (
	// Flags are case-sensitive: curl -x is the proxy, -f fails on HTTP errors
	// and -D dumps headers; none of them sends a body. --method is wget's.
	mutatingMethodFlagRe = regexp.MustCompile(`(?:^|\s)(?:-X|--request|--method)\s*=*\s*\\?["']?(?i:POST|PUT|PATCH|DELETE)\b`)
	// A short flag takes its value attached or separate (-d@body.json, -d'{}').
	// --json, curl -T/--upload-file and wget's --post-data/--post-file send a
	// body too. -T is read only after curl: wget -T is a timeout.
	mutatingBodyFlagRe   = regexp.MustCompile(`(?:^|\s)(?:-d|-F|--data[\w-]*|--json|--form[\w-]*|--upload-file|--post-data|--post-file)(?:[\s=@'"{\\]|$)|\bcurl\b[^;&|]*\s-T(?:\s|$)`)
	mutatingScriptCallRe = regexp.MustCompile(`(?i)(?:\.(?:post|put|patch|delete)\s*\(|http\.Post|method\s*[=:]\s*["'](?:POST|PUT|PATCH|DELETE)["']|urlopen\s*\([^)]*data\s*=)`)
	scriptURLRe          = regexp.MustCompile(`(?i)https?://[^\s"'<>\\)\]]+`)
)

func isMutatingHTTPMethod(method string) bool {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case "POST", "PUT", "PATCH", "DELETE":
		return true
	default:
		return false
	}
}

// ClassifyHTTPAction extracts target hosts and whether the action performs a
// mutating HTTP request across WebFetch, Bash/shell tools, and custom tools
// (including runScriptTool).
func ClassifyHTTPAction(toolName string, input json.RawMessage, renderedText string, explicitMethod string) (hosts []string, mutating bool) {
	routes, mutating := ClassifyHTTPActionRoutes(toolName, input, renderedText, explicitMethod)
	seen := map[string]bool{}
	for _, r := range routes {
		if seen[r.Host] {
			continue
		}
		seen[r.Host] = true
		hosts = append(hosts, r.Host)
	}
	return hosts, mutating
}

func isNonNetworkNamespaceHost(host string) bool {
	h := canonicalHost(host)
	if h == "" {
		return false
	}
	switch h {
	case "schemas.openxmlformats.org",
		"schemas.xmlsoap.org",
		"schemas.microsoft.com",
		"www.w3.org",
		"w3.org",
		"purl.org",
		"ns.adobe.com",
		"xml.org",
		"oasis-open.org":
		return true
	}
	return strings.HasSuffix(h, ".openxmlformats.org")
}

// ClassifyHTTPActionRoutes extracts target (host, routePrefix) pairs and
// whether the action performs a mutating HTTP request across WebFetch,
// Bash/shell tools, and custom tools. Explicitly global/destructive ops
// (reset/drop/flush) fall back to routePrefix "*".
func ClassifyHTTPActionRoutes(toolName string, input json.RawMessage, renderedText string, explicitMethod string) (targets []HostRoute, mutating bool) {
	var hosts []string
	seenHost := map[string]bool{}
	addHost := func(h string) {
		h = canonicalHost(h)
		if h == "" || seenHost[h] || isNonNetworkNamespaceHost(h) {
			return
		}
		seenHost[h] = true
		hosts = append(hosts, h)
	}

	var urls []string
	if len(input) > 0 {
		decl := extractDeclared(toolName, input)
		for _, t := range decl.targets {
			addHost(t.Host)
		}
		urls = append(urls, decl.urls...)
	}
	if renderedText != "" {
		var l targetList
		l.scan(renderedText)
		for _, t := range l.targets {
			addHost(t.Host)
		}
		urls = append(urls, l.urls...)
		for _, raw := range scriptURLRe.FindAllString(renderedText, 16) {
			if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
				addHost(u.Hostname())
				urls = append(urls, raw)
			}
		}
	}

	innerTool, innerInput := toolName, input
	if toolName == executeExtraTool && len(input) > 0 {
		var wrapper struct {
			ToolName string          `json:"tool_name"`
			Params   json.RawMessage `json:"params"`
		}
		if json.Unmarshal(input, &wrapper) == nil && wrapper.ToolName != "" && wrapper.ToolName != executeExtraTool {
			innerTool, innerInput = wrapper.ToolName, wrapper.Params
		}
	}

	if explicitMethod != "" {
		mutating = isMutatingHTTPMethod(explicitMethod)
	} else {
		switch innerTool {
		case "WebFetch":
			var in struct {
				Method string `json:"method"`
			}
			_ = json.Unmarshal(innerInput, &in)
			mutating = isMutatingHTTPMethod(in.Method)
		default:
			text := renderedText
			if text == "" && len(innerInput) > 0 {
				text = string(innerInput)
			}
			mutating = mutatingMethodFlagRe.MatchString(text) ||
				mutatingBodyFlagRe.MatchString(text) ||
				mutatingScriptCallRe.MatchString(text)
		}
	}

	actionText := renderedText
	if actionText == "" && len(innerInput) > 0 {
		actionText = string(innerInput)
	}
	forceGlobal := HasGlobalDestructiveOp(actionText)

	hostRoutes := map[string][]string{}
	seenHR := map[HostRoute]bool{}
	addRoute := func(h, rp string) {
		h = canonicalHost(h)
		rp = canonicalRoutePrefix(rp)
		if h == "" || isNonNetworkNamespaceHost(h) {
			return
		}
		if forceGlobal {
			rp = "*"
		}
		hr := HostRoute{Host: h, RoutePrefix: rp}
		if seenHR[hr] {
			return
		}
		seenHR[hr] = true
		hostRoutes[h] = append(hostRoutes[h], rp)
	}

	for _, raw := range urls {
		cleaned := strings.TrimRight(strings.TrimSpace(raw), `.,;:`)
		u, err := url.Parse(cleaned)
		if err != nil || u.Hostname() == "" {
			continue
		}
		addRoute(u.Hostname(), RoutePrefixForURL(cleaned))
	}

	for _, h := range hosts {
		rps := hostRoutes[h]
		if len(rps) == 0 {
			targets = append(targets, HostRoute{Host: h, RoutePrefix: "*"})
			continue
		}
		if slices.Contains(rps, "*") {
			targets = append(targets, HostRoute{Host: h, RoutePrefix: "*"})
			continue
		}
		for _, rp := range rps {
			targets = append(targets, HostRoute{Host: h, RoutePrefix: rp})
		}
	}
	return targets, mutating
}

// CheckStatefulTool enforces the pre-mutation baseline gate and
// per-(task, host, routePrefix) mutation lease using the StatefulTargetGuard
// and StatefulActor on ctx.
func CheckStatefulTool(ctx context.Context, toolName string, input json.RawMessage, renderedText string, explicitMethod string) error {
	if !StatefulGuardEnabled() {
		return nil
	}
	g := StatefulGuardFromContext(ctx)
	actor, ok := StatefulActorFromContext(ctx)
	if g == nil || !ok {
		return nil
	}
	g.Heartbeat(actor.TaskID, actor.IntentID)
	routes, mutating := ClassifyHTTPActionRoutes(toolName, input, renderedText, explicitMethod)
	if len(routes) == 0 || !mutating {
		return nil
	}
	seenBaseline := map[string]bool{}
	for _, hr := range routes {
		if seenBaseline[hr.Host] {
			continue
		}
		seenBaseline[hr.Host] = true
		if !g.HasBaseline(actor.TaskID, hr.Host) {
			return fmt.Errorf("pre-mutation baseline required for host %s: perform a read-only GET baseline before mutating state", hr.Host)
		}
	}
	if acquired, st := g.acquireMutationLeasesForRoutes(actor.TaskID, routes, actor.IntentID); !acquired {
		waitHint := fmt.Sprintf("wait_for_lease(host=%q)", st.Host)
		if st.RoutePrefix != "" && st.RoutePrefix != "*" {
			waitHint = fmt.Sprintf("wait_for_lease(host=%q, route_prefix=%q)", st.Host, st.RoutePrefix)
		}
		return fmt.Errorf(
			"mutation lease for host %s (route %s) is held by intent #%d (held %ds, last heartbeat %ds ago, last mutation %ds ago, ttl %ds, idle release %ds); "+
				"call lease_status or %s (never sleep in Bash), do read-only work on this host, or report blocked if it remains stuck",
			st.Host, st.RoutePrefix, st.HolderIntentID, st.AgeSeconds, st.LastHeartbeatAgeSeconds, st.LastMutationAgeSeconds, st.TTLSeconds, st.IdleReleaseSeconds, waitHint,
		)
	}
	return nil
}

// RecordStatefulReadOnly records a baseline snapshot for each host touched by a
// completed non-mutating HTTP call, and refreshes the holder's heartbeat.
func RecordStatefulReadOnly(ctx context.Context, toolName string, input json.RawMessage, renderedText string, explicitMethod string) {
	if !StatefulGuardEnabled() {
		return
	}
	g := StatefulGuardFromContext(ctx)
	actor, ok := StatefulActorFromContext(ctx)
	if g == nil || !ok {
		return
	}
	g.Heartbeat(actor.TaskID, actor.IntentID)
	hosts, mutating := ClassifyHTTPAction(toolName, input, renderedText, explicitMethod)
	if mutating || len(hosts) == 0 {
		return
	}
	for _, h := range hosts {
		g.RecordBaseline(actor.TaskID, h)
	}
}
