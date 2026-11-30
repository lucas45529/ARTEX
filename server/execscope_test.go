package server

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Autumn-27/artex/agent"
)

// The scope of an agent run, the task or chat session it works for, is a group id
// derived from its name alone: no table, so a restart or a restored archive finds the
// same id. Pure functions; no root needed.

func TestScopeGIDForTasksAndSessions(t *testing.T) {
	const execGID = DefaultExecGID
	for _, tc := range []struct {
		kind, name string
		want       uint32
	}{
		{"tasks", "1", 20001},
		{"tasks", "39999", 59999},
		{"tasks", "40000", 20000}, // wraps inside the task range
		{"tasks", "40001", 20001},
		{"tasks", "0", 20000},
		{"sessions", "conv-3", 60003},
		{"sessions", "conv-4999", 64999},
		{"sessions", "conv-5000", 60000}, // wraps inside the session range
		{"sessions", "conv-5003", 60003},
	} {
		got, err := scopeGIDFor(tc.kind, tc.name, execGID)
		if err != nil || got != tc.want {
			t.Errorf("scopeGIDFor(%q, %q) = %d, %v; want %d", tc.kind, tc.name, got, err, tc.want)
		}
	}
	// The same input gives the same id, and two tasks that differ get two ids.
	a, _ := scopeGIDFor("tasks", "7", execGID)
	b, _ := scopeGIDFor("tasks", "7", execGID)
	c, _ := scopeGIDFor("tasks", "8", execGID)
	if a != b || a == c {
		t.Errorf("task 7 -> %d and %d, task 8 -> %d: want a stable id that differs per task", a, b, c)
	}
	// A task and a session never share an id inside their ranges.
	task, _ := scopeGIDFor("tasks", "3", execGID)
	session, _ := scopeGIDFor("sessions", "conv-3", execGID)
	if task == session {
		t.Errorf("task 3 and session conv-3 both map to %d", task)
	}
}

// An executor gid inside a range takes the id of one task or session. That scope gets
// the spare id of its kind and shares it with no other: not with its neighbour, whose
// id it would get by counting on, and not with a scope of the other kind.
func TestScopeGIDForTheTakenIDIsTheSpareOfItsKind(t *testing.T) {
	for _, tc := range []struct {
		execGID            uint32
		kind, taken, other string
		neighbours         []string
		want               uint32
	}{
		{20005, "tasks", "5", "sessions", []string{"4", "6", "40004", "40006"}, 65000},
		{59999, "tasks", "39999", "sessions", []string{"39998", "0", "40000"}, 65000},
		{60003, "sessions", "conv-3", "tasks", []string{"conv-2", "conv-4", "conv-5002", "conv-5004"}, 65001},
		{64999, "sessions", "conv-4999", "tasks", []string{"conv-4998", "conv-0", "conv-5000"}, 65001},
	} {
		got, err := scopeGIDFor(tc.kind, tc.taken, tc.execGID)
		if err != nil || got != tc.want {
			t.Errorf("exec gid %d: %s %s maps to %d, %v; want the spare id %d", tc.execGID, tc.kind, tc.taken, got, err, tc.want)
		}
		for _, n := range tc.neighbours {
			if other, err := scopeGIDFor(tc.kind, n, tc.execGID); err != nil || other == got || other == tc.execGID {
				t.Errorf("exec gid %d: %s %s maps to %d, %v; %s has %d", tc.execGID, tc.kind, n, other, err, tc.taken, got)
			}
		}
		// The two kinds have two spares: a task and a session never meet there.
		for _, id := range []string{"0", "3", "5", "4999", "39999"} {
			name := id
			if tc.other == "sessions" {
				name = "conv-" + id
			}
			if other, err := scopeGIDFor(tc.other, name, tc.execGID); err != nil || other == got {
				t.Errorf("exec gid %d: %s %s maps to %d, %v; %s %s has %d", tc.execGID, tc.other, name, other, err, tc.kind, tc.taken, got)
			}
		}
	}
	// The default executor gid lies in no range: no scope uses a spare id.
	for _, name := range []string{"0", "1", "39999", "40000"} {
		if got, _ := scopeGIDFor("tasks", name, DefaultExecGID); got == taskScopeSpare || got == sessionScopeSpare {
			t.Errorf("task %s maps to the spare id %d with the default executor gid", name, got)
		}
	}
}

// The scope id is never the configured executor gid, whatever that is set to: a run
// would otherwise share its gid with the unscoped executor.
func TestScopeGIDForNeverTheExecGID(t *testing.T) {
	for _, execGID := range []uint32{20000, 20001, 59999, 60000, 60003, 64999} {
		for _, tc := range []struct{ kind, name string }{
			{"tasks", "0"}, {"tasks", "1"}, {"tasks", "39999"}, {"tasks", "40001"},
			{"sessions", "conv-0"}, {"sessions", "conv-3"}, {"sessions", "conv-4999"},
		} {
			got, err := scopeGIDFor(tc.kind, tc.name, execGID)
			if err != nil {
				t.Fatalf("exec gid %d, %s %s: %v", execGID, tc.kind, tc.name, err)
			}
			if got == execGID {
				t.Errorf("exec gid %d: %s %s maps to the executor gid", execGID, tc.kind, tc.name)
			}
			// Inside the range of its kind, or its spare id (the test above).
			inTasks := got >= 20000 && got < 60000 || got == taskScopeSpare
			inSessions := got >= 60000 && got < 65000 || got == sessionScopeSpare
			if tc.kind == "tasks" && !inTasks || tc.kind == "sessions" && !inSessions {
				t.Errorf("exec gid %d: %s %s maps to %d, outside its range", execGID, tc.kind, tc.name, got)
			}
			again, _ := scopeGIDFor(tc.kind, tc.name, execGID)
			if again != got {
				t.Errorf("exec gid %d: %s %s is not stable: %d, then %d", execGID, tc.kind, tc.name, got, again)
			}
		}
	}
}

// A name that is no task id and no session id has no scope: the caller fails closed.
func TestScopeGIDForRejectsOtherNames(t *testing.T) {
	for _, tc := range []struct{ kind, name string }{
		{"tasks", ""}, {"tasks", "abc"}, {"tasks", "-1"}, {"tasks", "1a"}, {"tasks", "1/2"}, {"tasks", ".."},
		{"tasks", "99999999999999999999999"},
		{"sessions", ""}, {"sessions", "foo"}, {"sessions", "conv-"}, {"sessions", "conv-x"}, {"sessions", "conv--1"},
		{"sessions", "conv-1/2"}, {"sessions", "3"}, {"sessions", "conv-99999999999999999999999"},
		{"drafts", "1"}, {"", "1"},
	} {
		if got, err := scopeGIDFor(tc.kind, tc.name, DefaultExecGID); err == nil {
			t.Errorf("scopeGIDFor(%q, %q) = %d, want an error", tc.kind, tc.name, got)
		}
	}
}

func TestExecScopeOfPath(t *testing.T) {
	data := filepath.Join(t.TempDir(), "data")
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	rel, err := filepath.Rel(wd, data)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		path   string
		want   uint32
		scoped bool
		fail   bool
	}{
		{"task main", filepath.Join(data, "tasks", "12", "main"), 20012, true, false},
		{"task intent", filepath.Join(data, "tasks", "12", "i3"), 20012, true, false},
		{"below a run directory", filepath.Join(data, "tasks", "12", "i3", "recon", "x"), 20012, true, false},
		{"the task directory", filepath.Join(data, "tasks", "12"), 20012, true, false},
		{"session", filepath.Join(data, "sessions", "conv-3"), 60003, true, false},
		{"below a session", filepath.Join(data, "sessions", "conv-3", "uploads"), 60003, true, false},
		{"task spill", filepath.Join(data, "spill", "tasks", "12"), 20012, true, false},
		{"session spill", filepath.Join(data, "spill", "sessions", "conv-3"), 60003, true, false},
		{"unclean path", filepath.Join(data, "tasks", "99", "..", "12", "main"), 20012, true, false},
		{"the data directory", data, 0, false, false},
		{"tasks itself", filepath.Join(data, "tasks"), 0, false, false},
		{"sessions itself", filepath.Join(data, "sessions"), 0, false, false},
		{"spill itself", filepath.Join(data, "spill"), 0, false, false},
		{"spill tasks itself", filepath.Join(data, "spill", "tasks"), 0, false, false},
		{"another directory of the data directory", filepath.Join(data, "exec-home"), 0, false, false},
		{"another spill kind", filepath.Join(data, "spill", "other", "1"), 0, false, false},
		{"outside the data directory", filepath.Join(filepath.Dir(data), "tasks", "12", "main"), 0, false, false},
		{"sibling with the data directory as a prefix", data + "x/tasks/12/main", 0, false, false},
		{"escape by ..", filepath.Join(data, "tasks", "..", "x"), 0, false, false},
		{"task name that is no id", filepath.Join(data, "tasks", "abc", "main"), 0, false, true},
		{"session name that is no conversation", filepath.Join(data, "sessions", "foo"), 0, false, true},
		{"spill name that is no id", filepath.Join(data, "spill", "tasks", "x"), 0, false, true},
	} {
		got, scoped, err := execScopeOfPath(data, tc.path, DefaultExecGID)
		if (err != nil) != tc.fail || scoped != tc.scoped || got != tc.want {
			t.Errorf("%s: execScopeOfPath(%q) = %d, %v, %v; want %d, %v, fail=%v", tc.name, tc.path, got, scoped, err, tc.want, tc.scoped, tc.fail)
		}
	}
	// The data directory given in another form (relative) finds the same scope.
	got, scoped, err := execScopeOfPath(rel, filepath.Join(data, "tasks", "12", "main"), DefaultExecGID)
	if err != nil || !scoped || got != 20012 {
		t.Errorf("relative data directory: %d, %v, %v; want 20012, true, nil", got, scoped, err)
	}
}

// The scope of a run read from its RunInfo is the scope of its directory: the MCP
// servers of a run start in the same scope as the run's shells.
func TestExecScopeOfRun(t *testing.T) {
	data := t.TempDir()
	for _, tc := range []struct {
		name   string
		ri     agent.RunInfo
		dir    string
		scoped bool
		fail   bool
	}{
		{"task", agent.RunInfo{TaskID: 12}, filepath.Join(data, "tasks", "12", "main"), true, false},
		{"intent of a task", agent.RunInfo{TaskID: 12, IntentID: 3}, filepath.Join(data, "tasks", "12", "i3"), true, false},
		{"session", agent.RunInfo{SessionID: "conv-3"}, filepath.Join(data, "sessions", "conv-3"), true, false},
		{"session that is no conversation", agent.RunInfo{SessionID: "foo"}, "", false, true},
		{"task wins over a session id", agent.RunInfo{TaskID: 12, SessionID: "conv-3"}, filepath.Join(data, "tasks", "12", "main"), true, false},
		{"no run", agent.RunInfo{}, "", false, false},
	} {
		got, scoped, err := execScopeOfRun(tc.ri, DefaultExecGID)
		if (err != nil) != tc.fail || scoped != tc.scoped {
			t.Errorf("%s: execScopeOfRun = %d, %v, %v; want scoped=%v fail=%v", tc.name, got, scoped, err, tc.scoped, tc.fail)
			continue
		}
		if tc.dir != "" {
			want, _, _ := execScopeOfPath(data, tc.dir, DefaultExecGID)
			if got != want {
				t.Errorf("%s: execScopeOfRun = %d, the scope of %s is %d", tc.name, got, tc.dir, want)
			}
		}
	}
}
