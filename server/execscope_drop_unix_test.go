//go:build unix

package server

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Autumn-27/artex/agent"
)

// The directories a task's execution scope keeps outside the task's own (its home and
// the scripts of its tools) go when the task's files are gone, and only then: a task
// deleted without its files keeps them, and so does a later task with the same gid.
func TestDropTaskScopeRemovesTheScopeDirsOnceNoTaskUsesThem(t *testing.T) {
	data := t.TempDir()
	p := ExecPrivilege{Enabled: true, UID: DefaultExecUID, GID: DefaultExecGID, DataDir: data}
	mk := func(parts ...string) string {
		t.Helper()
		dir := filepath.Join(append([]string{data}, parts...)...)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	exists := func(path string) bool {
		_, err := os.Lstat(path)
		return err == nil
	}
	scope := func(gid string) string { return filepath.Join(data, execScopeDir, gid) }
	// Tasks 1, 2 and 40001: 1 and 40001 share gid 20001, task 2 has 20002. Task 3
	// (20003) has a spill directory and no run directory left.
	run1, run2, run40001 := mk("tasks", "1", "main"), mk("tasks", "2", "main"), mk("tasks", "40001", "main")
	spill3 := agent.TaskSpillDir(data, "3")
	mk("spill", "tasks", "3")
	for _, gid := range []string{"20001", "20002", "20003"} {
		mk(execScopeDir, gid, execScopeHomeDir)
		mk(execScopeDir, gid, execScopeTools)
		if err := os.WriteFile(filepath.Join(scope(gid), execScopeHomeDir, "left-by-the-run"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	drop := func(id string) {
		t.Helper()
		if err := p.dropTaskScope(id); err != nil {
			t.Fatalf("dropTaskScope(%s): %v", id, err)
		}
	}

	// Deleted without its files: the run directory is still there, the scope stays.
	drop("1")
	if !exists(scope("20001")) {
		t.Fatal("the scope of a task that still has its run directory was removed")
	}
	// Its files are gone, but task 40001 has the same gid: the scope stays.
	if err := os.RemoveAll(filepath.Dir(run1)); err != nil {
		t.Fatal(err)
	}
	drop("1")
	if !exists(scope("20001")) {
		t.Fatal("the scope was removed while another task with the same gid still has files")
	}
	// The last task of the gid is gone: the scope goes, with what the runs left in it.
	if err := os.RemoveAll(filepath.Dir(run40001)); err != nil {
		t.Fatal(err)
	}
	drop("40001")
	if exists(scope("20001")) {
		t.Error("the scope directories of a deleted task are still there")
	}
	// Nothing else went with it.
	if !exists(scope("20002")) || !exists(run2) || !exists(scope("20003")) {
		t.Error("the scope or the run directory of another task was removed")
	}
	// A spill directory alone keeps the scope too; without it the scope goes.
	drop("3")
	if !exists(scope("20003")) {
		t.Fatal("the scope was removed while the task still has a spill directory")
	}
	if err := os.RemoveAll(spill3); err != nil {
		t.Fatal(err)
	}
	drop("3")
	if exists(scope("20003")) {
		t.Error("the scope directories of a task without files are still there")
	}
	// A task that never ran has no scope directories: nothing to do, no error.
	drop("77")
	// No privilege drop, no scopes: nothing is touched.
	if err := (ExecPrivilege{DataDir: data}).dropTaskScope("2"); err != nil || !exists(scope("20002")) {
		t.Errorf("without the privilege drop: %v, scope there: %v", err, exists(scope("20002")))
	}
	// An id that is no task id is an error and removes nothing.
	if err := p.dropTaskScope("../2"); err == nil || !exists(scope("20002")) {
		t.Errorf("a name that is no task id: err=%v, scope there: %v", err, exists(scope("20002")))
	}
}
