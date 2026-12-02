package server

import (
	"context"
	"log/slog"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Scope reaper. A command an agent starts ends with its run, but a program that
// detaches itself (setsid, a daemon, a forwarder) outlives the run, and nothing
// stopped it when its task was paused, ended or deleted: it kept sending traffic
// for a task the operator had stopped. Every agent process carries the gid of its
// task or chat session (execscope.go), so the leftovers of a scope can be told
// from everything else and are killed once the scope is idle:
//
//   - a task scope is idle when every task with that gid is finished or paused
//     by the operator and none of them has a run in flight, or when no such task
//     exists any more;
//   - a chat session scope is idle when its conversation is deleted and its last
//     run has returned.
//
// A running or queued task and an existing conversation keep their processes,
// whether a run is in flight or not: a listener or a tunnel started in one step
// is there for the next. Processes with the shared executor gid (the shared
// browser, tools outside any scope) and everything that is not the executor's
// are never touched.

// scopeReapInterval is how often idle scopes are looked for. Pausing or deleting
// a task asks for a sweep at once; the interval catches a task that finished.
const scopeReapInterval = 15 * time.Second

// execProc is one process of the executor uid.
type execProc struct {
	PID   int
	Start uint64 // start time in clock ticks since boot: tells a reused pid apart
	GID   uint32
	Comm  string
}

func isTaskScopeGID(gid, execGID uint32) bool {
	return gid != execGID && ((gid >= taskScopeBase && gid < taskScopeBase+taskScopeCount) || gid == taskScopeSpare)
}

func isSessionScopeGID(gid, execGID uint32) bool {
	return gid != execGID && ((gid >= sessionScopeBase && gid < sessionScopeBase+sessionScopeCount) || gid == sessionScopeSpare)
}

// scopeActivity is what a sweep knows about the scopes of this server.
type scopeActivity struct {
	activeTask    map[uint32]bool // a task with this gid runs, is queued, or has a run in flight
	knownTask     map[uint32]bool // a task with this gid is registered
	activeSession map[uint32]bool // a chat run with this gid is in flight
	// liveTask and liveSession ask the database whether a task or conversation with
	// the gid exists. ok is false when the answer is not known.
	liveTask    func(gid uint32) (exists, ok bool)
	liveSession func(gid uint32) (exists, ok bool)
}

// idle reports whether the scope of gid may have no process left. A gid that is
// no scope, and every case that cannot be decided, is not idle.
func (a scopeActivity) idle(gid, execGID uint32) bool {
	switch {
	case isTaskScopeGID(gid, execGID):
		if a.activeTask[gid] {
			return false
		}
		if a.knownTask[gid] {
			return true
		}
		exists, ok := a.liveTask(gid)
		return ok && !exists
	case isSessionScopeGID(gid, execGID):
		if a.activeSession[gid] {
			return false
		}
		exists, ok := a.liveSession(gid)
		return ok && !exists
	}
	return false
}

// taskScopeActive reports whether a task may have agent processes: it is neither
// finished nor paused by the operator, or one of its runs is still in flight.
func (s *Server) taskScopeActive(t *Task) bool {
	lc := t.lifecycleSnapshot()
	if !isTerminalStatus(lc.Status) && !lc.Paused {
		return true
	}
	s.chatMu.Lock()
	busy := s.chatBusy[t.ID]
	s.chatMu.Unlock()
	return busy || s.engine.inflightCount(t.ID) > 0
}

// scopeActivityNow reads the activity of every scope. It must be read after the
// process list: a process that was listed while its scope had nothing in flight
// belongs to no run, whatever starts afterwards.
func (s *Server) scopeActivityNow() scopeActivity { return s.scopeActivityAt(s.execPriv.GID) }

// scopeActivityAt is scopeActivityNow for the executor group execGID.
func (s *Server) scopeActivityAt(execGID uint32) scopeActivity {
	a := scopeActivity{activeTask: map[uint32]bool{}, knownTask: map[uint32]bool{}, activeSession: map[uint32]bool{}}
	for _, t := range s.m.List() {
		gid, err := scopeGIDFor("tasks", t.ID, execGID)
		if err != nil {
			continue
		}
		a.knownTask[gid] = true
		if s.taskScopeActive(t) {
			a.activeTask[gid] = true
		}
	}
	s.chatMu.Lock()
	for key, busy := range s.chatBusy {
		if !busy || !strings.HasPrefix(key, sessionScopePrefix) {
			continue
		}
		if gid, err := scopeGIDFor("sessions", key, execGID); err == nil {
			a.activeSession[gid] = true
		}
	}
	s.chatMu.Unlock()
	a.liveTask = s.scopeExists("tasks", func() ([]int64, error) { return s.m.pg.LiveTaskIDs() })
	a.liveSession = s.scopeExists("sessions", func() ([]int64, error) { return s.m.pg.ConversationIDs() })
	return a
}

// scopeExists answers whether a row with the scope gid exists, reading the ids
// once per sweep and only when a process of an unknown scope asks.
func (s *Server) scopeExists(kind string, ids func() ([]int64, error)) func(uint32) (bool, bool) {
	var gids map[uint32]bool
	var failed bool
	return func(gid uint32) (bool, bool) {
		if gids == nil && !failed {
			if s.m.pg == nil {
				failed = true
			} else if list, err := ids(); err != nil {
				failed = true
				slog.Warn("[exec-reap] cannot read which scopes exist; their processes stay", "kind", kind, "err", err)
			} else {
				gids = make(map[uint32]bool, len(list))
				for _, id := range list {
					name := strconv.FormatInt(id, 10)
					if kind == "sessions" {
						name = sessionScopePrefix + name
					}
					if g, err := scopeGIDFor(kind, name, s.execPriv.GID); err == nil {
						gids[g] = true
					}
				}
			}
		}
		if failed {
			return false, false
		}
		return gids[gid], true
	}
}

// reapIdle kills the processes of the executor that are left in idle scopes and
// returns them. activity is read after the process list, see scopeActivityNow.
func reapIdle(p ExecPrivilege, activity func() scopeActivity) ([]execProc, error) {
	if !p.Enabled {
		return nil, nil
	}
	procs, err := listExecProcs(p.UID)
	if err != nil {
		return nil, err
	}
	var scoped []execProc
	for _, proc := range procs {
		if isTaskScopeGID(proc.GID, p.GID) || isSessionScopeGID(proc.GID, p.GID) {
			scoped = append(scoped, proc)
		}
	}
	if len(scoped) == 0 {
		return nil, nil
	}
	a := activity()
	var killed []execProc
	for _, proc := range scoped {
		if a.idle(proc.GID, p.GID) && killExecProc(proc, p.UID) {
			killed = append(killed, proc)
		}
	}
	return killed, nil
}

// reapIdleScopes kills the agent processes left in idle scopes and returns how
// many it killed.
func (s *Server) reapIdleScopes() int {
	killed, err := reapIdle(s.execPriv, s.scopeActivityNow)
	if err != nil {
		logExecOnce("[exec-reap] cannot list processes, leftovers of stopped tasks are not removed: %v", err)
		return 0
	}
	byGID := map[uint32][]string{}
	for _, p := range killed {
		byGID[p.GID] = append(byGID[p.GID], p.Comm)
	}
	gids := make([]uint32, 0, len(byGID))
	for gid := range byGID {
		gids = append(gids, gid)
	}
	sort.Slice(gids, func(i, j int) bool { return gids[i] < gids[j] })
	for _, gid := range gids {
		slog.Info("[exec-reap] stopped the processes left in an idle scope", "scope_gid", gid, "count", len(byGID[gid]), "commands", strings.Join(byGID[gid], ","))
	}
	return len(killed)
}

// kickScopeReaper asks for a sweep now. It never blocks.
func (s *Server) kickScopeReaper() {
	if s.scopeReapKick == nil {
		return
	}
	select {
	case s.scopeReapKick <- struct{}{}:
	default:
	}
}

// runScopeReaper sweeps on every kick and every interval until ctx ends. After a
// kick it sweeps again a little later: the runs of a task that was just paused
// or deleted take a moment to return, and until then the scope is not idle.
func (s *Server) runScopeReaper(ctx context.Context) {
	ticker := time.NewTicker(scopeReapInterval)
	defer ticker.Stop()
	var soon <-chan time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.scopeReapKick:
			soon = time.After(2 * time.Second)
		case <-soon:
			soon = nil
		case <-ticker.C:
		}
		s.reapIdleScopes()
	}
}
