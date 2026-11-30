package server

import (
	"fmt"
	"log"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/agent"
)

// Every task and every chat session is an execution scope: its agent processes run
// with their own group id, and its directories belong to root:<that gid> with no
// access for others. All scopes share the one executor uid, so the owner class of a
// directory can never tell them apart; the group does, and only a process of the scope
// (or root) can enter. The gid is derived from the name of the run directory alone, so
// a restart or a restored archive finds the same id again and no table has to be kept.
//
// The ranges stay clear of the usual system and user ids and of the default executor
// gid. Past 40000 tasks or 5000 conversations an id is reused; two scopes then share a
// gid, which weakens their separation to what the shared executor gid gave before.
// The spare ids lie outside both ranges: one of them replaces the one id of a range
// that the configured executor gid takes, so that scope shares its gid with no other.
const (
	taskScopeBase     uint32 = 20000
	taskScopeCount    uint32 = 40000
	sessionScopeBase  uint32 = 60000
	sessionScopeCount uint32 = 5000
	taskScopeSpare    uint32 = 65000
	sessionScopeSpare uint32 = 65001

	sessionScopePrefix = "conv-"
)

// scopeGIDFor is the scope gid of the task (kind "tasks", name its decimal id) or the
// chat session (kind "sessions", name "conv-<id>") called name. It is never execGID:
// an id that would be is replaced by the spare id of its kind. A name that is neither
// a task id nor a conversation id has no scope and is an error: the caller fails
// closed instead of giving the run the shared gid.
func scopeGIDFor(kind, name string, execGID uint32) (uint32, error) {
	var base, count, spare uint32
	var digits string
	switch kind {
	case "tasks":
		base, count, spare, digits = taskScopeBase, taskScopeCount, taskScopeSpare, name
	case "sessions":
		rest, ok := strings.CutPrefix(name, sessionScopePrefix)
		if !ok {
			return 0, fmt.Errorf("session %q is no conversation id", name)
		}
		base, count, spare, digits = sessionScopeBase, sessionScopeCount, sessionScopeSpare, rest
	default:
		return 0, fmt.Errorf("no execution scope for %q", kind)
	}
	n, ok := decimalID(digits)
	if !ok {
		return 0, fmt.Errorf("%s %q has no decimal id", kind, name)
	}
	gid := base + uint32(n%uint64(count))
	if gid == execGID {
		gid = spare
	}
	return gid, nil
}

// decimalID parses s when it is nothing but decimal digits that fit a uint64.
func decimalID(s string) (uint64, bool) {
	if s == "" {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseUint(s, 10, 64)
	return n, err == nil
}

// execScopeOfPath is the scope of path inside dataDir. Under tasks/<id>, sessions/<id>,
// spill/tasks/<id> and spill/sessions/<id> it is the scope gid of that task or session;
// anywhere else (the data directory, tasks/ itself, the shared executor home) scoped is
// false and the caller keeps the configured executor gid. A path that is under one of
// those four but names no scope is an error. Paths are compared after Clean, so ".."
// cannot move a path into another scope.
func execScopeOfPath(dataDir, path string, execGID uint32) (gid uint32, scoped bool, err error) {
	base, err := filepath.Abs(dataDir)
	if err != nil {
		return 0, false, err
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return 0, false, err
	}
	rel, err := filepath.Rel(base, abs)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return 0, false, nil
	}
	parts := strings.Split(rel, string(filepath.Separator))
	if parts[0] == "spill" {
		if len(parts) < 3 {
			return 0, false, nil
		}
		parts = parts[1:]
	}
	if (parts[0] != "tasks" && parts[0] != "sessions") || len(parts) < 2 {
		return 0, false, nil
	}
	gid, err = scopeGIDFor(parts[0], parts[1], execGID)
	if err != nil {
		return 0, false, err
	}
	return gid, true, nil
}

// execScopeOfRun is the scope of the agent run ri describes: the scope of its task or
// of its chat session, the same one execScopeOfPath finds for the run's directory. A
// run with neither is unscoped.
func execScopeOfRun(ri agent.RunInfo, execGID uint32) (gid uint32, scoped bool, err error) {
	switch {
	case ri.TaskID > 0:
		gid, err = scopeGIDFor("tasks", strconv.FormatInt(ri.TaskID, 10), execGID)
	case ri.SessionID != "":
		gid, err = scopeGIDFor("sessions", ri.SessionID, execGID)
	default:
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	return gid, true, nil
}

// dropTaskScope removes what the execution scope of a deleted task keeps outside the
// task's own directories, once nothing of the task runs any more. A failure leaves
// the directories behind and is logged: the task is deleted either way.
func (s *Server) dropTaskScope(id string) {
	if err := s.execPriv.dropTaskScope(id); err != nil {
		log.Printf("[task %s] remove the directories of its execution scope: %v", id, err)
	}
}
