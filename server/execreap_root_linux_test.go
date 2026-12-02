//go:build linux

package server

import (
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"
)

// Root test of the scope reaper against real processes. Each one is detached from
// the test (its own session), the way a daemon an agent started outlives its run.

type reapProc struct {
	name string
	cmd  *exec.Cmd
	done chan struct{}
}

func startDetached(t *testing.T, name string, uid, gid uint32, argv ...string) *reapProc {
	t.Helper()
	c := exec.Command(argv[0], argv[1:]...)
	c.Dir = "/"
	c.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Credential: &syscall.Credential{Uid: uid, Gid: gid, Groups: []uint32{gid}}}
	if err := c.Start(); err != nil {
		t.Fatalf("start %s: %v", name, err)
	}
	p := &reapProc{name: name, cmd: c, done: make(chan struct{})}
	go func() { _ = c.Wait(); close(p.done) }()
	t.Cleanup(func() {
		// The whole session: a child the process started must not outlive a failed run.
		_ = syscall.Kill(-c.Process.Pid, syscall.SIGKILL)
		_ = c.Process.Kill()
		<-p.done
	})
	return p
}

func (p *reapProc) exited(wait time.Duration) bool {
	select {
	case <-p.done:
		return true
	case <-time.After(wait):
		return false
	}
}

func TestReapIdleKillsOnlyIdleScopesAsRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	priv := ExecPrivilege{Enabled: true, UID: DefaultExecUID, GID: DefaultExecGID}
	gidOf := func(kind, name string) uint32 {
		gid, err := scopeGIDFor(kind, name, DefaultExecGID)
		if err != nil {
			t.Fatal(err)
		}
		return gid
	}
	stopped, running := gidOf("tasks", "1"), gidOf("tasks", "2")
	chat, deletedChat := gidOf("sessions", "conv-1"), gidOf("sessions", "conv-2")

	idleTask := startDetached(t, "daemon of the stopped task", DefaultExecUID, stopped, "sleep", "300")
	// A shell with a child: both are the scope's.
	idleTree := startDetached(t, "shell with a child in the stopped task", DefaultExecUID, stopped, "sh", "-c", "sleep 300 & wait")
	idleChat := startDetached(t, "daemon of the deleted chat", DefaultExecUID, deletedChat, "sleep", "300")
	survivors := []*reapProc{
		startDetached(t, "daemon of the running task", DefaultExecUID, running, "sleep", "300"),
		startDetached(t, "daemon of the existing chat", DefaultExecUID, chat, "sleep", "300"),
		startDetached(t, "process with the shared executor gid", DefaultExecUID, DefaultExecGID, "sleep", "300"),
		startDetached(t, "another user with the stopped task's gid", 12345, stopped, "sleep", "300"),
		startDetached(t, "root with the stopped task's gid", 0, stopped, "sleep", "300"),
	}
	time.Sleep(200 * time.Millisecond) // let the shell start its child

	listed, err := listExecProcs(DefaultExecUID)
	if err != nil {
		t.Fatal(err)
	}
	inStopped := 0
	for _, p := range listed {
		if p.GID == stopped {
			inStopped++
		}
		if p.PID == os.Getpid() || p.PID == 1 {
			t.Fatalf("the list holds pid %d", p.PID)
		}
	}
	if inStopped != 3 { // sleep, sh and its sleep; not the other user's and not root's
		t.Fatalf("%d executor processes listed in the stopped task's scope, want 3: %+v", inStopped, listed)
	}

	// A pid whose start time differs is another process and is not killed.
	for _, p := range listed {
		if p.PID == idleTask.cmd.Process.Pid {
			wrong := p
			wrong.Start++
			if killExecProc(wrong, DefaultExecUID) {
				t.Fatal("killed a process whose start time did not match")
			}
			wrong = p
			wrong.GID = running
			if killExecProc(wrong, DefaultExecUID) {
				t.Fatal("killed a process whose gid did not match")
			}
			if killExecProc(p, DefaultExecUID+1) {
				t.Fatal("killed a process as another executor uid")
			}
		}
	}
	if idleTask.exited(200 * time.Millisecond) {
		t.Fatal("the process is gone after the refused kills")
	}

	activity := func() scopeActivity {
		return scopeActivity{
			activeTask:    map[uint32]bool{running: true},
			knownTask:     map[uint32]bool{running: true, stopped: true},
			activeSession: map[uint32]bool{},
			liveTask:      func(uint32) (bool, bool) { return false, true },
			liveSession:   func(gid uint32) (bool, bool) { return gid == chat, true },
		}
	}
	killed, err := reapIdle(priv, activity)
	if err != nil {
		t.Fatal(err)
	}
	if len(killed) != 4 {
		t.Fatalf("killed %d processes, want 4 (three of the stopped task, one of the deleted chat): %+v", len(killed), killed)
	}
	for _, p := range []*reapProc{idleTask, idleTree, idleChat} {
		if !p.exited(3 * time.Second) {
			t.Fatalf("%s is still running", p.name)
		}
	}
	for _, p := range survivors {
		if p.exited(300 * time.Millisecond) {
			t.Fatalf("%s was killed", p.name)
		}
	}
	// Nothing of the stopped scope is left, the shell's child included, and a
	// second sweep finds nothing more to do.
	after, err := listExecProcs(DefaultExecUID)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range after {
		if p.GID == stopped || p.GID == deletedChat {
			t.Fatalf("left in an idle scope: %+v", p)
		}
	}
	if again, err := reapIdle(priv, activity); err != nil || len(again) != 0 {
		t.Fatalf("second sweep killed %+v (%v)", again, err)
	}
	// When the scopes cannot be decided, nothing is killed.
	undecided := startDetached(t, "daemon of an unknown task", DefaultExecUID, gidOf("tasks", "3"), "sleep", "300")
	killed, err = reapIdle(priv, func() scopeActivity {
		return scopeActivity{activeTask: map[uint32]bool{}, knownTask: map[uint32]bool{}, activeSession: map[uint32]bool{},
			liveTask:    func(uint32) (bool, bool) { return false, false },
			liveSession: func(uint32) (bool, bool) { return false, false }}
	})
	if err != nil || len(killed) != 0 {
		t.Fatalf("killed %+v with an unreadable database (%v)", killed, err)
	}
	if undecided.exited(200 * time.Millisecond) {
		t.Fatal("the process of an undecided scope is gone")
	}
}
