package server

import (
	"strconv"
	"testing"
)

func TestScopeActivityIdle(t *testing.T) {
	const exec = DefaultExecGID
	answer := func(exists, ok bool) func(uint32) (bool, bool) {
		return func(uint32) (bool, bool) { return exists, ok }
	}
	unasked := func(t *testing.T) func(uint32) (bool, bool) {
		return func(gid uint32) (bool, bool) {
			t.Errorf("the database was asked about gid %d", gid)
			return false, true
		}
	}
	cases := []struct {
		name        string
		gid         uint32
		execGID     uint32
		activeTask  bool
		knownTask   bool
		activeSess  bool
		liveTask    func(uint32) (bool, bool)
		liveSession func(uint32) (bool, bool)
		idle        bool
	}{
		{name: "running task", gid: 20007, execGID: exec, activeTask: true, knownTask: true},
		{name: "stopped task", gid: 20007, execGID: exec, knownTask: true, idle: true},
		{name: "task gone, database agrees", gid: 20007, execGID: exec, liveTask: answer(false, true), idle: true},
		{name: "task not registered but in the database", gid: 20007, execGID: exec, liveTask: answer(true, true)},
		{name: "task not registered, database unreadable", gid: 20007, execGID: exec, liveTask: answer(false, false)},
		{name: "first task gid", gid: taskScopeBase, execGID: exec, knownTask: true, idle: true},
		{name: "last task gid", gid: taskScopeBase + taskScopeCount - 1, execGID: exec, knownTask: true, idle: true},
		{name: "task spare gid", gid: taskScopeSpare, execGID: exec, knownTask: true, idle: true},
		{name: "chat with a run in flight", gid: 60003, execGID: exec, activeSess: true},
		{name: "chat that exists", gid: 60003, execGID: exec, liveSession: answer(true, true)},
		{name: "deleted chat", gid: 60003, execGID: exec, liveSession: answer(false, true), idle: true},
		{name: "chat, database unreadable", gid: 60003, execGID: exec, liveSession: answer(false, false)},
		{name: "session spare gid, deleted", gid: sessionScopeSpare, execGID: exec, liveSession: answer(false, true), idle: true},
		{name: "last session gid, deleted", gid: sessionScopeBase + sessionScopeCount - 1, execGID: exec, liveSession: answer(false, true), idle: true},
		{name: "shared executor gid", gid: exec, execGID: exec},
		{name: "executor gid inside the task range", gid: 20007, execGID: 20007, knownTask: true},
		{name: "executor gid inside the session range", gid: 60003, execGID: 60003},
		{name: "root group", gid: 0, execGID: exec},
		{name: "below the task range", gid: taskScopeBase - 1, execGID: exec},
		{name: "past the spare ids", gid: sessionScopeSpare + 1, execGID: exec},
		{name: "a user's group", gid: 1000, execGID: exec},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			a := scopeActivity{activeTask: map[uint32]bool{}, knownTask: map[uint32]bool{}, activeSession: map[uint32]bool{},
				liveTask: c.liveTask, liveSession: c.liveSession}
			if a.liveTask == nil {
				a.liveTask = unasked(t)
			}
			if a.liveSession == nil {
				a.liveSession = unasked(t)
			}
			a.activeTask[c.gid], a.knownTask[c.gid], a.activeSession[c.gid] = c.activeTask, c.knownTask, c.activeSess
			if got := a.idle(c.gid, c.execGID); got != c.idle {
				t.Fatalf("idle = %v, want %v", got, c.idle)
			}
		})
	}
}

// The activity a sweep reads from a real server: which task and chat scopes may
// still have processes.
func TestScopeActivityNow(t *testing.T) {
	f := newRelayFixture(t)
	f.s.execPriv.GID = DefaultExecGID
	gidOf := func(kind, name string) uint32 {
		t.Helper()
		gid, err := scopeGIDFor(kind, name, DefaultExecGID)
		if err != nil {
			t.Fatal(err)
		}
		return gid
	}
	idle := func(gid uint32) bool { return f.s.scopeActivityNow().idle(gid, DefaultExecGID) }

	task := f.newTask(t, f.conv.ID)
	gid := gidOf("tasks", task.ID)
	if idle(gid) {
		t.Fatal("a task that is neither finished nor paused is idle")
	}
	// Paused by the operator: idle, unless a run is still in flight.
	if err := f.m.ApplyTaskPause(task.ID); err != nil {
		t.Fatal(err)
	}
	if !idle(gid) {
		t.Fatal("a paused task with nothing in flight is not idle")
	}
	if !f.s.engine.beginTaskOperation(task.ID) {
		t.Fatal("begin operation refused")
	}
	if idle(gid) {
		t.Fatal("a paused task with an operation in flight is idle")
	}
	f.s.engine.decInflight(task.ID)
	f.s.chatMu.Lock()
	f.s.chatBusy[task.ID] = true
	f.s.chatMu.Unlock()
	if idle(gid) {
		t.Fatal("a paused task whose main agent is answering is idle")
	}
	f.s.chatMu.Lock()
	delete(f.s.chatBusy, task.ID)
	f.s.chatMu.Unlock()
	if !idle(gid) {
		t.Fatal("the paused task is not idle again after its runs returned")
	}

	// Finished: idle. A second task that still runs is not affected.
	done := f.newTask(t, f.conv.ID)
	doneGID := gidOf("tasks", done.ID)
	done.updateLifecycle(func(st *taskLifecycleState) { st.Status = "done" })
	if !idle(doneGID) {
		t.Fatal("a finished task is not idle")
	}
	running := f.newTask(t, f.conv.ID)
	if idle(gidOf("tasks", running.ID)) {
		t.Fatal("the running task became idle")
	}

	// A task that exists in the database but not in the registry keeps its
	// processes; one that exists nowhere does not.
	f.m.mu.Lock()
	delete(f.m.tasks, running.ID)
	f.m.mu.Unlock()
	hidden := idle(gidOf("tasks", running.ID))
	f.m.mu.Lock()
	f.m.tasks[running.ID] = running
	f.m.mu.Unlock()
	if hidden {
		t.Fatal("a task missing from the registry but present in the database is idle")
	}
	last, _ := strconv.ParseInt(running.ID, 10, 64)
	if !idle(gidOf("tasks", strconv.FormatInt(last+1000, 10))) {
		t.Fatal("the scope of a task that does not exist is not idle")
	}

	// Chat sessions: an existing conversation keeps its processes; a deleted one
	// only while its last run is in flight.
	convGID := gidOf("sessions", f.s.convBusyKey(f.conv.ID))
	if idle(convGID) {
		t.Fatal("an existing conversation is idle")
	}
	gone, err := f.m.pg.CreateConversation("auto", "reap test", nil)
	if err != nil {
		t.Fatal(err)
	}
	goneGID := gidOf("sessions", f.s.convBusyKey(gone.ID))
	if err := f.m.pg.DeleteConversation(gone.ID); err != nil {
		t.Fatal(err)
	}
	f.s.chatMu.Lock()
	f.s.chatBusy[f.s.convBusyKey(gone.ID)] = true
	f.s.chatMu.Unlock()
	busy := idle(goneGID)
	f.s.chatMu.Lock()
	delete(f.s.chatBusy, f.s.convBusyKey(gone.ID))
	f.s.chatMu.Unlock()
	if busy {
		t.Fatal("a deleted conversation whose run is in flight is idle")
	}
	if !idle(goneGID) {
		t.Fatal("a deleted conversation with nothing in flight is not idle")
	}
	if idle(DefaultExecGID) {
		t.Fatal("the shared executor gid is idle")
	}
}

// Without a privilege drop there are no scopes and nothing is listed or killed.
func TestReapIdleNeedsPrivilegeDrop(t *testing.T) {
	killed, err := reapIdle(ExecPrivilege{}, func() scopeActivity {
		t.Fatal("activity read without a privilege drop")
		return scopeActivity{}
	})
	if err != nil || len(killed) != 0 {
		t.Fatalf("reapIdle = %v, %v", killed, err)
	}
}
