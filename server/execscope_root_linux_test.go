//go:build linux

package server

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	pgdb "github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// Root tests of the execution scopes. Every task and every chat session runs its
// agent processes with a group id of its own, and its directories belong to
// root:<that gid> with no access for others. All scopes share the executor uid, so
// each probe below runs as the executor uid with the gid of one scope, the way the
// shims leave a process, and every denial has its positive control in the same test:
// the same probe, in the scope's own directory, succeeds.

// testScope is one task or chat session with its directories.
type testScope struct {
	name  string
	gid   uint32
	run   string // run directory
	spill string // spill directory
	home  string // scope home
}

// scopeFixture has four scopes: tasks 1 and 2 and the chat sessions conv-1 and conv-2.
type scopeFixture struct {
	*execRootFixture
	scopes []testScope
}

func newScopeFixture(t *testing.T) *scopeFixture {
	t.Helper()
	f := &scopeFixture{execRootFixture: newExecRootFixture(t)}
	add := func(name, kind, id, run string, spill func(string) string) {
		gid, err := scopeGIDFor(kind, id, DefaultExecGID)
		if err != nil {
			t.Fatal(err)
		}
		dir := spill(run)
		sp, err := f.priv.forDir(run)
		if err != nil {
			t.Fatalf("scope of %s: %v", run, err)
		}
		if sp.Home == "" || sp.GID != gid {
			t.Fatalf("scope of %s: home %q gid %d, want a scope home and gid %d", run, sp.Home, sp.GID, gid)
		}
		f.scopes = append(f.scopes, testScope{name: name, gid: gid, run: run, spill: dir, home: sp.Home})
	}
	taskSpill := func(id int64) func(string) string {
		return func(run string) string { return agent.TaskToolOutputDir(f.data, id, run) }
	}
	sessionSpill := func(id string) func(string) string {
		return func(run string) string { return agent.SessionToolOutputDir(f.data, id, run) }
	}
	add("task 1", "tasks", "1", f.work, taskSpill(1))
	add("task 2", "tasks", "2", agent.EnsureRunDir(f.data, 2, 0), taskSpill(2))
	add("session conv-1", "sessions", "conv-1", agent.EnsureSessionDir(f.data, "conv-1"), sessionSpill("conv-1"))
	add("session conv-2", "sessions", "conv-2", agent.EnsureSessionDir(f.data, "conv-2"), sessionSpill("conv-2"))
	// A file the server put in each directory: the read probes need something to read.
	for _, s := range f.scopes {
		for _, dir := range []string{s.run, s.home, s.spill} {
			putKnown(t, dir, s.gid, "known "+s.name+"\n")
		}
		// The spill file goes through the hook the agent runs after a tool call.
		agent.SpillHooks(nil, s.spill).PostToolUse(context.Background(), "Bash", nil, []byte("persisted-output"), false)
	}
	return f
}

// runAs runs script with sh as the executor uid and gid, the way a shim leaves a
// process, in /: the run directories are not its working directory.
func runAs(t *testing.T, gid uint32, script string, args ...string) string {
	t.Helper()
	c := exec.Command("sh", append([]string{"-c", script, "sh"}, args...)...)
	c.Dir = "/"
	c.Env = []string{"PATH=" + os.Getenv("PATH")}
	c.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: DefaultExecUID, Gid: gid, Groups: []uint32{gid}}}
	out, err := c.CombinedOutput()
	if err != nil {
		t.Fatalf("probe as gid %d: %v\n%s", gid, err, out)
	}
	return string(out)
}

// putKnown writes the file "known" in dir the way the server leaves one for a group:
// root:gid, readable by the group and by nobody else, so a probe that cannot read it
// was kept out by the directory or the group and not by the file.
func putKnown(t *testing.T, dir string, gid uint32, content string) {
	t.Helper()
	path := filepath.Join(dir, "known")
	if err := os.WriteFile(path, []byte(content), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(path, 0, int(gid)); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o640); err != nil {
		t.Fatal(err)
	}
}

// probeDir creates, reads and lists in dir as the executor with the gid, and returns
// what worked: "create", "read" and "list".
func probeDir(t *testing.T, gid uint32, dir string) map[string]bool {
	t.Helper()
	out := runAs(t, gid, `d="$1"
if touch "$d/probe-new" 2>/dev/null; then echo create=ok; else echo create=denied; fi
if cat "$d/known" >/dev/null 2>&1; then echo read=ok; else echo read=denied; fi
if ls "$d" >/dev/null 2>&1; then echo list=ok; else echo list=denied; fi
`, dir)
	got := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		k, v, _ := strings.Cut(line, "=")
		got[k] = v == "ok"
	}
	if len(got) != 3 {
		t.Fatalf("probe of %s as gid %d: %q", dir, gid, out)
	}
	return got
}

// Acceptance 1: a process of scope A gets EACCES when it creates, reads or lists in
// scope B's run directory, spill directory and home, and succeeds in its own.
func TestScopesAreIsolatedFromEachOtherAsRoot(t *testing.T) {
	f := newScopeFixture(t)
	for _, a := range f.scopes {
		for _, b := range f.scopes {
			for _, d := range []struct {
				kind, dir string
				spill     bool
			}{{"run directory", b.run, false}, {"spill directory", b.spill, true}, {"home", b.home, false}} {
				got := probeDir(t, a.gid, d.dir)
				// The executor cannot write a spill directory, not even its own: only
				// the server puts files there.
				want := map[string]bool{"create": a.gid == b.gid && !d.spill, "read": a.gid == b.gid, "list": a.gid == b.gid}
				for op, w := range want {
					if got[op] != w {
						t.Errorf("%s in the %s of %s: %s worked = %v, want %v", a.name, d.kind, b.name, op, got[op], w)
					}
				}
			}
		}
	}
	// The gid of the executor before scopes (the shared one) enters none of them.
	for _, b := range f.scopes {
		for _, dir := range []string{b.run, b.spill, b.home} {
			if got := probeDir(t, DefaultExecGID, dir); got["create"] || got["read"] || got["list"] {
				t.Errorf("the shared executor gid reached %s of %s: %v", dir, b.name, got)
			}
		}
	}
}

// Acceptance 4: the main, planner and intent directories of one task share its gid;
// another task's gid is not theirs.
func TestRunDirsOfOneTaskShareItsGIDAsRoot(t *testing.T) {
	f := newScopeFixture(t)
	gid5, _ := scopeGIDFor("tasks", "5", DefaultExecGID)
	gid6, _ := scopeGIDFor("tasks", "6", DefaultExecGID)
	if gid5 == gid6 {
		t.Fatalf("tasks 5 and 6 share gid %d", gid5)
	}
	main5 := agent.EnsureRunDir(f.data, 5, 0)
	intent2 := agent.EnsureRunDir(f.data, 5, 2)
	intent7 := agent.EnsureRunDir(f.data, 5, 7)
	main6 := agent.EnsureRunDir(f.data, 6, 0)
	for _, dir := range []string{main5, intent2, intent7} {
		checkDir(t, dir, gid5, 0o770|os.ModeSetgid)
		putKnown(t, dir, gid5, "k")
	}
	checkDir(t, main6, gid6, 0o770|os.ModeSetgid)
	checkDir(t, filepath.Join(f.data, "tasks", "5"), 0, 0o755)
	for _, dir := range []string{main5, intent2, intent7} {
		if got := probeDir(t, gid5, dir); !got["create"] || !got["read"] || !got["list"] {
			t.Errorf("task 5 in its own %s: %v, want all to work", dir, got)
		}
		if got := probeDir(t, gid6, dir); got["create"] || got["read"] || got["list"] {
			t.Errorf("task 6 in %s of task 5: %v, want none to work", dir, got)
		}
	}
}

// The root of every scope directory made by the server names its scope: setgid
// directories pass the gid on to what the server and the executor create in them.
func TestScopeDirsPassTheirGIDOnAsRoot(t *testing.T) {
	f := newScopeFixture(t)
	for _, s := range f.scopes {
		for _, dir := range []string{s.run, s.home} {
			checkDir(t, dir, s.gid, 0o770|os.ModeSetgid)
			out := runAs(t, s.gid, `mkdir "$1/made" && touch "$1/made/file" && stat -c '%u:%g' "$1/made" "$1/made/file"`, dir)
			if want := fmt.Sprintf("%d:%d\n%d:%d\n", DefaultExecUID, s.gid, DefaultExecUID, s.gid); out != want {
				t.Errorf("%s: what the executor creates in %s is owned %q, want %q", s.name, dir, out, want)
			}
		}
		checkDir(t, s.spill, s.gid, 0o750)
		fi, err := os.Lstat(filepath.Join(s.spill, "known"))
		if err != nil {
			t.Fatal(err)
		}
		if st := fi.Sys().(*syscall.Stat_t); st.Uid != 0 || st.Gid != s.gid || fi.Mode().Perm() != 0o640 {
			t.Errorf("%s: spill file %v uid %d gid %d, want 0640 root:%d", s.name, fi.Mode(), st.Uid, st.Gid, s.gid)
		}
	}
}

// Acceptance 2: the identity of the file tools for a session is that session's
// scope: a write in its own run directory works and one in another scope's fails.
func TestFileToolsRunAsTheScopeOfTheWorkingDirectoryAsRoot(t *testing.T) {
	f := newScopeFixture(t)
	a, b := f.scopes[2], f.scopes[3] // two chat sessions
	// write is a file tool call of the run working in from that writes into target.
	write := func(from, target string) error {
		var werr error
		if err := agent.RunAsFileToolIdentityIn(from, func() { werr = os.WriteFile(filepath.Join(target, "by-file-tool"), []byte("x"), 0o660) }); err != nil {
			t.Fatalf("file tool identity for %s: %v", from, err)
		}
		return werr
	}
	if err := write(a.run, a.run); err != nil {
		t.Errorf("a write in the own run directory failed: %v", err)
	}
	if err := write(b.run, b.run); err != nil {
		t.Errorf("a write of conv-2 in its own run directory failed: %v", err)
	}
	if err := write(a.run, b.run); err == nil {
		t.Error("a write from the working directory of conv-1 in the run directory of conv-2 worked")
	}
	if err := write(a.run, f.scopes[0].run); err == nil {
		t.Error("a write from the working directory of conv-1 in the run directory of task 1 worked")
	}
	if err := write(a.run, a.home); err != nil {
		t.Errorf("a write in the home of the own scope failed: %v", err)
	}
	if err := write(a.run, b.home); err == nil {
		t.Error("a write from the working directory of conv-1 in the home of conv-2 worked")
	}
	// The one file in conv-2's run directory is the one conv-2 wrote itself.
	if fi, err := os.Stat(filepath.Join(b.run, "by-file-tool")); err != nil {
		t.Errorf("conv-2 file: %v", err)
	} else if st := fi.Sys().(*syscall.Stat_t); st.Gid != b.gid {
		t.Errorf("the file tool of conv-2 wrote with gid %d, want %d", st.Gid, b.gid)
	}
	if fi, err := os.Stat(filepath.Join(a.run, "by-file-tool")); err != nil {
		t.Errorf("conv-1 file: %v", err)
	} else if st := fi.Sys().(*syscall.Stat_t); st.Gid != a.gid {
		t.Errorf("the file tool of conv-1 wrote with gid %d, want %d", st.Gid, a.gid)
	}
	if _, err := os.Stat(filepath.Join(f.scopes[0].run, "by-file-tool")); err == nil {
		t.Error("the file tool of a session wrote in the run directory of a task")
	}
	// Seen from session conv-1, every other run directory is closed to the file tools.
	for _, other := range []testScope{f.scopes[0], f.scopes[1], b} {
		var rerr error
		if err := agent.RunAsFileToolIdentityIn(a.run, func() { _, rerr = os.ReadFile(filepath.Join(other.run, "known")) }); err != nil {
			t.Fatal(err)
		}
		if rerr == nil {
			t.Errorf("the file tools of conv-1 read a file of %s", other.name)
		}
	}
	// Control: without a scope (the data directory) the file tools keep the executor gid.
	var werr error
	if err := agent.RunAsFileToolIdentityIn(f.data, func() { _, werr = os.ReadFile(f.secret) }); err != nil || werr == nil {
		t.Errorf("the unscoped file tool identity read a root-only file: %v %v", err, werr)
	}
	// A working directory under sessions/ that names no session has no scope: fail closed.
	ran := false
	if err := agent.RunAsFileToolIdentityIn(filepath.Join(f.data, "sessions", "not-a-conversation"), func() { ran = true }); err == nil || ran {
		t.Errorf("a file tool call without a scope ran: err %v, ran %v", err, ran)
	}
}

// Acceptance 3: a script tool run for scope A reads its script; a process of scope B
// cannot, nor can one of the shared executor gid.
func TestScriptToolScriptIsReadableByItsScopeOnlyAsRoot(t *testing.T) {
	f := newScopeFixture(t)
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Fatalf("python3 is needed for the custom-tool path: %v", err)
	}
	a, b := f.scopes[0], f.scopes[1]
	marker := filepath.Join(a.run, "release")
	code := fmt.Sprintf(`import os, time
open(os.path.join(%q, "script-path"), "w").write(os.path.abspath(__file__))
print("uid=%%d gid=%%d groups=%%s home=%%s" %% (os.getuid(), os.getgid(), os.getgroups(), os.environ["HOME"]))
print("own=" + str(len(open(__file__).read()) > 0))
for _ in range(100):
    if os.path.exists(%q):
        break
    time.sleep(0.1)
`, a.run, marker)
	var (
		wg   sync.WaitGroup
		out  string
		rerr error
	)
	wg.Add(1)
	go func() {
		defer wg.Done()
		out, rerr = execPython(context.Background(), py, "probe", code, nil, a.run, nil, 30*time.Second, f.priv)
	}()
	var script string
	for i := 0; i < 100 && script == ""; i++ {
		if b, err := os.ReadFile(filepath.Join(a.run, "script-path")); err == nil && len(b) > 0 {
			script = string(b)
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if script == "" {
		os.WriteFile(marker, nil, 0o600)
		wg.Wait()
		t.Fatalf("the script did not start: %v\n%s", rerr, out)
	}
	read := func(gid uint32) string {
		return strings.TrimSpace(runAs(t, gid, `if cat "$1" >/dev/null 2>&1; then echo read; else echo denied; fi`, script))
	}
	gotA, gotB, gotShared := read(a.gid), read(b.gid), read(DefaultExecGID)
	if err := os.WriteFile(marker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	if rerr != nil {
		t.Fatal(rerr)
	}
	if gotA != "read" || gotB != "denied" || gotShared != "denied" {
		t.Errorf("script %s read by scope A: %s, by scope B: %s, by the shared gid: %s; want read, denied, denied", script, gotA, gotB, gotShared)
	}
	if want := fmt.Sprintf("uid=%d gid=%d groups=[%d] home=%s\n", DefaultExecUID, a.gid, a.gid, a.home); !strings.Contains(out, want) {
		t.Errorf("want %q in the script output:\n%s", want, out)
	}
	if !strings.Contains(out, "own=True") {
		t.Errorf("the script could not read itself:\n%s", out)
	}
	if _, err := os.Stat(script); err == nil {
		t.Errorf("the script %s was not removed", script)
	}
	// A working directory that names no scope: the tool does not run.
	bad := filepath.Join(f.data, "tasks", "not-a-task", "main")
	if err := os.MkdirAll(bad, 0o700); err != nil {
		t.Fatal(err)
	}
	ranMarker := filepath.Join(f.tmp, "script-ran")
	if _, err := execPython(context.Background(), py, "probe", fmt.Sprintf("open(%q, 'w').close()", ranMarker), nil, bad, nil, 30*time.Second, f.priv); err == nil {
		t.Error("a script tool ran in a directory that names no scope")
	}
	if _, err := os.Stat(ranMarker); err == nil {
		t.Error("the script of a run without a scope ran")
	}
}

// Acceptance 5: shareRunDirs over a tree of the shared-gid layout (a restart after
// the upgrade) gives every directory its scope gid and closes the old gid out;
// shareRestored* does the same for an archive that was restored.
func TestShareRunDirsMovesAnOldTreeToItsScopesAsRoot(t *testing.T) {
	f := newScopeFixture(t)
	old := int(DefaultExecGID)
	own := func(path string, uid, gid int, mode os.FileMode) {
		t.Helper()
		if err := os.Chown(path, uid, gid); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
	}
	mkdir := func(path string, uid, gid int, mode os.FileMode) {
		t.Helper()
		if err := os.MkdirAll(path, 0o755); err != nil {
			t.Fatal(err)
		}
		own(path, uid, gid, mode)
	}
	file := func(path string, uid, gid int) {
		t.Helper()
		if err := os.WriteFile(path, []byte("old"), 0o660); err != nil {
			t.Fatal(err)
		}
		own(path, uid, gid, 0o664)
	}
	// Task 7: the layout before scopes. Run directories and everything in them are
	// shared with the executor group; the entries of the task directory predate run
	// directories and belong to the executor uid.
	task7 := filepath.Join(f.data, "tasks", "7")
	mkdir(task7, 0, 0, 0o755)
	for _, run := range []string{"main", "i1", "i9"} {
		mkdir(filepath.Join(task7, run), 0, old, 0o775|os.ModeSetgid)
		mkdir(filepath.Join(task7, run, "recon", "deep"), DefaultExecUID, old, 0o775|os.ModeSetgid)
		file(filepath.Join(task7, run, "recon", "deep", "out.txt"), DefaultExecUID, old)
	}
	mkdir(filepath.Join(task7, "uploads"), DefaultExecUID, DefaultExecUID, 0o775|os.ModeSetgid)
	file(filepath.Join(task7, "uploads", "x.txt"), DefaultExecUID, old)
	file(filepath.Join(task7, "notes.txt"), DefaultExecUID, DefaultExecUID)
	session := filepath.Join(f.data, "sessions", "conv-4")
	mkdir(filepath.Join(session, "work"), DefaultExecUID, old, 0o775|os.ModeSetgid)
	own(session, 0, old, 0o775|os.ModeSetgid)
	file(filepath.Join(session, "work", "a.txt"), DefaultExecUID, old)
	spill7 := filepath.Join(f.data, "spill", "tasks", "7")
	mkdir(spill7, 0, old, 0o750)
	file(filepath.Join(spill7, "spilled"), 0, old)
	spillS := filepath.Join(f.data, "spill", "sessions", "conv-4")
	mkdir(spillS, 0, old, 0o750)
	file(filepath.Join(spillS, "spilled"), 0, old)
	// Names that are no task and no session: nobody gets them.
	mkdir(filepath.Join(f.data, "tasks", "abc", "main"), 0, old, 0o775|os.ModeSetgid)
	mkdir(filepath.Join(f.data, "sessions", "stray"), 0, old, 0o775|os.ModeSetgid)

	for round := 1; round <= 2; round++ { // the second run changes nothing
		if err := shareRunDirs(f.data, old); err != nil {
			t.Fatalf("round %d: %v", round, err)
		}
		gid7, _ := scopeGIDFor("tasks", "7", DefaultExecGID)
		gid4, _ := scopeGIDFor("sessions", "conv-4", DefaultExecGID)
		checkDir(t, task7, 0, 0o755)
		// Every directory below a run directory carries the scope gid, and no file does
		// the old one.
		walk := func(root string, gid uint32) {
			t.Helper()
			err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
				if err != nil {
					return err
				}
				fi, err := os.Lstat(path)
				if err != nil {
					return err
				}
				if st := fi.Sys().(*syscall.Stat_t); st.Gid != gid {
					t.Errorf("round %d: %s has gid %d, want %d", round, path, st.Gid, gid)
				}
				if fi.IsDir() && fi.Mode()&os.ModeSetgid == 0 {
					t.Errorf("round %d: %s lost the setgid bit: %v", round, path, fi.Mode())
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
		}
		for _, run := range []string{"main", "i1", "i9"} {
			checkDir(t, filepath.Join(task7, run), gid7, 0o770|os.ModeSetgid)
			walk(filepath.Join(task7, run), gid7)
		}
		walk(session, gid4)
		checkDir(t, session, gid4, 0o770|os.ModeSetgid)
		// The entries of the task directory are reachable through it, so they are root's.
		checkDir(t, filepath.Join(task7, "uploads"), gid7, 0o770|os.ModeSetgid)
		walk(filepath.Join(task7, "uploads"), gid7)
		for _, path := range []string{filepath.Join(task7, "notes.txt")} {
			fi, err := os.Lstat(path)
			if err != nil {
				t.Fatal(err)
			}
			if st := fi.Sys().(*syscall.Stat_t); st.Uid != 0 || st.Gid != gid7 || fi.Mode().Perm()&0o007 != 0 {
				t.Errorf("round %d: %s is %v uid %d gid %d, want root:%d without access for others", round, path, fi.Mode(), st.Uid, st.Gid, gid7)
			}
		}
		checkDir(t, spill7, gid7, 0o750)
		checkDir(t, spillS, gid4, 0o750)
		for _, path := range []string{filepath.Join(spill7, "spilled"), filepath.Join(spillS, "spilled")} {
			fi, _ := os.Lstat(path)
			wantGID := gid7
			if strings.Contains(path, "conv-4") {
				wantGID = gid4
			}
			if st := fi.Sys().(*syscall.Stat_t); st.Gid != wantGID || fi.Mode().Perm() != 0o640 {
				t.Errorf("round %d: %s is %v gid %d, want 0640 gid %d", round, path, fi.Mode(), st.Gid, wantGID)
			}
		}
		checkDir(t, filepath.Join(f.data, "tasks", "abc"), 0, 0o700)
		checkDir(t, filepath.Join(f.data, "sessions", "stray"), 0, 0o700)

		// The old shared gid reaches none of it; the scope's own gid reaches all of it;
		// another scope's gid reaches none of it.
		otherGID, _ := scopeGIDFor("tasks", "8", DefaultExecGID)
		reach := func(gid uint32, path string) string {
			return strings.TrimSpace(runAs(t, gid, `if ls "$1" >/dev/null 2>&1; then echo list; else echo denied; fi`, path))
		}
		for _, path := range []string{
			filepath.Join(task7, "main"), filepath.Join(task7, "i1", "recon", "deep"), filepath.Join(task7, "uploads"),
			filepath.Join(session, "work"), spill7, spillS,
		} {
			scopeGID := gid7
			if strings.HasPrefix(path, session) || path == spillS {
				scopeGID = gid4
			}
			if got := reach(scopeGID, path); got != "list" {
				t.Errorf("round %d: the scope gid %d cannot list %s: %s", round, scopeGID, path, got)
			}
			for name, gid := range map[string]uint32{"the old shared gid": DefaultExecGID, "another scope's gid": otherGID} {
				if got := reach(gid, path); got != "denied" {
					t.Errorf("round %d: %s lists %s: %s", round, name, path, got)
				}
			}
		}
		if got := strings.TrimSpace(runAs(t, otherGID, `if cat "$1" >/dev/null 2>&1; then echo read; else echo denied; fi`, filepath.Join(task7, "notes.txt"))); got != "denied" {
			t.Errorf("round %d: another scope read the old executor-owned notes file of task 7: %s", round, got)
		}
		if got := strings.TrimSpace(runAs(t, gid7, `if cat "$1" >/dev/null 2>&1; then echo read; else echo denied; fi`, filepath.Join(task7, "notes.txt"))); got != "read" {
			t.Errorf("round %d: task 7 cannot read its own notes file: %s", round, got)
		}
	}

	// An archive restore leaves root-only directories; the restore hooks give them
	// the scope they belong to.
	gid9, _ := scopeGIDFor("tasks", "9", DefaultExecGID)
	task9 := filepath.Join(f.data, "tasks", "9")
	for _, dir := range []string{filepath.Join(task9, "main", "sub"), filepath.Join(task9, "i3"), filepath.Join(task9, "uploads")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(task9, "main", "sub", "f"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	spill9 := filepath.Join(f.data, "spill", "tasks", "9")
	if err := os.MkdirAll(spill9, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(spill9, "spilled"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := shareRestoredTaskDir(f.priv, task9); err != nil {
		t.Fatal(err)
	}
	if err := shareRestoredSpillDir(f.priv, spill9); err != nil {
		t.Fatal(err)
	}
	checkDir(t, task9, 0, 0o755)
	checkDir(t, filepath.Join(task9, "main"), gid9, 0o770|os.ModeSetgid)
	checkDir(t, filepath.Join(task9, "main", "sub"), gid9, 0o770|os.ModeSetgid)
	checkDir(t, filepath.Join(task9, "i3"), gid9, 0o770|os.ModeSetgid)
	checkDir(t, spill9, gid9, 0o750)
	if got := strings.TrimSpace(runAs(t, gid9, `if cat "$1" >/dev/null 2>&1; then echo read; else echo denied; fi`, filepath.Join(spill9, "spilled"))); got != "read" {
		t.Errorf("task 9 cannot read its restored spill file: %s", got)
	}
	if got := strings.TrimSpace(runAs(t, DefaultExecGID, `if ls "$1" >/dev/null 2>&1; then echo list; else echo denied; fi`, filepath.Join(task9, "main"))); got != "denied" {
		t.Errorf("the old shared gid lists the restored run directory: %s", got)
	}
}

// Acceptance 6: /proc/<pid>/environ and the other ptrace-guarded entries of a
// scope-A process are closed to scope B and to the shared gid; scope A reads them.
func TestProcEntriesOfAScopeAreClosedToOthersAsRoot(t *testing.T) {
	f := newScopeFixture(t)
	a, b := f.scopes[0], f.scopes[1]
	c := exec.Command("sh", "-c", "exec sleep 60")
	c.Dir = a.run
	c.Env = []string{"PATH=" + os.Getenv("PATH"), "SCOPE_SECRET=a-secret"}
	c.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: DefaultExecUID, Gid: a.gid, Groups: []uint32{a.gid}}}
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Process.Kill(); _ = c.Wait() })
	pid := fmt.Sprint(c.Process.Pid)
	// Wait until the shell has exec'd sleep, so the environment is the final one.
	for i := 0; i < 100; i++ {
		if b, _ := os.ReadFile("/proc/" + pid + "/comm"); strings.TrimSpace(string(b)) == "sleep" {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	probe := `p="$1"
if grep -q SCOPE_SECRET "/proc/$p/environ" 2>/dev/null; then echo environ=read; else echo environ=denied; fi
if ls "/proc/$p/cwd/" >/dev/null 2>&1; then echo cwd=read; else echo cwd=denied; fi
if readlink "/proc/$p/fd/0" >/dev/null 2>&1; then echo fd=read; else echo fd=denied; fi
if readlink "/proc/$p/exe" >/dev/null 2>&1; then echo exe=read; else echo exe=denied; fi
`
	own := runAs(t, a.gid, probe, pid)
	if !strings.Contains(own, "environ=read") || !strings.Contains(own, "cwd=read") || !strings.Contains(own, "fd=read") || !strings.Contains(own, "exe=read") {
		t.Fatalf("control: scope A cannot read the /proc entries of its own process:\n%s", own)
	}
	for name, gid := range map[string]uint32{"scope B": b.gid, "the shared executor gid": DefaultExecGID} {
		out := runAs(t, gid, probe, pid)
		if strings.Contains(out, "=read") {
			t.Errorf("%s reads the /proc entries of a process of scope A:\n%s", name, out)
		}
	}
}

// The Bash tool as the agent starts it: the environment the server hands the run
// carries the scope, the shim applies it, and the shell runs as the scope.
func TestBashToolRunsAsItsScopeAsRoot(t *testing.T) {
	f := newScopeFixture(t)
	if err := InstallBashShim(f.priv); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(filepath.SplitList(os.Getenv("PATH"))[0]) })
	a, b := f.scopes[0], f.scopes[3]
	bash := func(dir, command string, env []string) string {
		t.Helper()
		in, _ := json.Marshal(map[string]string{"command": command})
		res, err := actool.NewBash().Call(context.Background(), in, &actool.ToolContext{WorkingDir: dir, Env: env})
		if err != nil {
			t.Fatal(err)
		}
		return res.Flatten()
	}
	env := append([]string{"HTTP_PROXY=http://127.0.0.1:9"}, f.priv.runScopeEnv(a.run)...)
	out := bash(a.run, fmt.Sprintf(`echo "ids=$(id -u):$(id -g):$(id -G)"
echo "home=$HOME cache=$XDG_CACHE_HOME proxy=$HTTP_PROXY"
echo "cwd=$(pwd)"
touch here && echo wrote=cwd
cat '%[1]s/known' >/dev/null 2>&1 && echo other-read=yes || echo other-read=no
mkdir -p "$XDG_CACHE_HOME/x" && echo cache=written
grep NoNewPrivs /proc/self/status
`, b.run), env)
	for _, want := range []string{
		fmt.Sprintf("ids=%d:%d:%d\n", DefaultExecUID, a.gid, a.gid),
		fmt.Sprintf("home=%s cache=%s proxy=http://127.0.0.1:9\n", a.home, filepath.Join(a.home, ".cache")),
		"wrote=cwd\n", "other-read=no\n", "cache=written\n", "NoNewPrivs:\t1",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("want %q in the Bash output:\n%s", want, out)
		}
	}
	if fi, err := os.Stat(filepath.Join(a.run, "here")); err != nil || fi.Sys().(*syscall.Stat_t).Gid != a.gid {
		t.Errorf("the file the shell made in its run directory: %v %v", fi, err)
	}

	// A run whose scope cannot be determined (a directory under tasks/ that names no
	// task): the environment refuses and nothing runs.
	bad := filepath.Join(f.data, "tasks", "not-a-task", "main")
	if err := os.MkdirAll(bad, 0o755); err != nil {
		t.Fatal(err)
	}
	badEnv := f.priv.runScopeEnv(bad)
	if !strings.Contains(strings.Join(badEnv, "\n"), envExecDeny+"=") {
		t.Fatalf("no refusal in the environment of a run without a scope: %v", badEnv)
	}
	ran := filepath.Join(f.tmp, "bash-ran")
	out = bash(bad, "touch "+ran+"; id -u", badEnv)
	if _, err := os.Stat(ran); err == nil {
		t.Errorf("Bash ran in a run without a scope:\n%s", out)
	}
	if !strings.Contains(out, "agent process not started") {
		t.Errorf("want the shim's refusal in the output:\n%s", out)
	}
	// A directory outside tasks/ and sessions/ has no scope and is no error: the
	// shell keeps the configured executor identity (the console and its test).
	if env := f.priv.runScopeEnv(f.data); len(env) != 0 {
		t.Errorf("the environment of an unscoped directory is %v, want none", env)
	}
	out = bash(f.data, `echo "ids=$(id -u):$(id -g):$(id -G) home=$HOME"`, nil)
	if want := fmt.Sprintf("ids=%d:%d:%d home=%s\n", DefaultExecUID, DefaultExecGID, DefaultExecGID, f.home); !strings.Contains(out, want) {
		t.Errorf("unscoped Bash: want %q in:\n%s", want, out)
	}
}

// bashToolIn runs command with the library's Bash tool in dir, with env as the
// environment of the run (nil: none, the way Monitor and a session without a shell
// environment start a shell), and returns what the tool hands the model.
func bashToolIn(t *testing.T, dir, command string, env []string) string {
	t.Helper()
	in, _ := json.Marshal(map[string]string{"command": command})
	res, err := actool.NewBash().Call(context.Background(), in, &actool.ToolContext{WorkingDir: dir, Env: env})
	if err != nil {
		t.Fatal(err)
	}
	return res.Flatten()
}

// A shell the library starts without the environment of its run: the Monitor tool
// always, the Bash tool of a session that has no shell environment (the main agent,
// a subagent). The shim finds the run in the working directory the server set: the
// shell runs as the scope of that directory and gets the proxy variables the agents'
// shells get, so it can use its run directory and its traffic does not leave directly.
func TestShellWithoutRunEnvGetsTheScopeOfItsWorkingDirectoryAsRoot(t *testing.T) {
	f := newScopeFixture(t)
	if err := InstallBashShim(f.priv); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(filepath.SplitList(os.Getenv("PATH"))[0]) })
	a, b := f.scopes[0], f.scopes[3]

	// What the agents give their shells right now. Only the proxy and CA trust names
	// are recorded: no other name reaches a shell this way, the shim's own least of all.
	publishShellEnvDefault([]string{
		"HTTP_PROXY=http://127.0.0.1:9", "ALL_PROXY=socks5h://127.0.0.1:9",
		"SECRET_X=1", envExecGID + "=0", envExecHome + "=/", envExecDeny + "=",
	})
	if got, want := os.Getenv(envExecShellEnv), "HTTP_PROXY=http://127.0.0.1:9\nALL_PROXY=socks5h://127.0.0.1:9"; got != want {
		t.Fatalf("recorded shell environment %q, want %q", got, want)
	}

	probe := fmt.Sprintf(`echo "ids=$(id -u):$(id -g):$(id -G)"
echo "home=$HOME"
echo "proxy=$HTTP_PROXY all=$ALL_PROXY secret=${SECRET_X:-unset}"
touch "$PROBE_FILE" 2>/dev/null && echo wrote=cwd || echo wrote=denied
cat '%[1]s/known' >/dev/null 2>&1 && echo other-read=yes || echo other-read=no
grep NoNewPrivs /proc/self/status
echo end
`, b.run)
	wantInScope := []string{
		fmt.Sprintf("ids=%d:%d:%d\n", DefaultExecUID, a.gid, a.gid),
		"home=" + a.home + "\n",
		"proxy=http://127.0.0.1:9 all=socks5h://127.0.0.1:9 secret=unset\n",
		"wrote=cwd\n", "other-read=no\n", "NoNewPrivs:\t1",
	}
	check := func(t *testing.T, what, out, file string) {
		t.Helper()
		for _, want := range wantInScope {
			if !strings.Contains(out, want) {
				t.Errorf("%s: want %q in the output:\n%s", what, want, out)
			}
		}
		if fi, err := os.Stat(filepath.Join(a.run, file)); err != nil || fi.Sys().(*syscall.Stat_t).Gid != a.gid {
			t.Errorf("%s: the file the shell made in its run directory: %v %v", what, fi, err)
		}
	}
	bash := func(dir, command string, env []string) string {
		t.Helper()
		return bashToolIn(t, dir, command, env)
	}

	t.Run("Monitor", func(t *testing.T) {
		mgr, err := actool.NewManager("scope-monitor")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { mgr.KillAll() })
		in, _ := json.Marshal(map[string]string{"command": "PROBE_FILE=monitor-here\n" + probe + "sleep 30\n"})
		res, err := actool.NewMonitor().Call(context.Background(), in, &actool.ToolContext{WorkingDir: a.run, Tasks: mgr})
		if err != nil {
			t.Fatal(err)
		}
		started := res.Flatten()
		_, rest, ok := strings.Cut(started, "Output file: ")
		if !ok {
			t.Fatalf("Monitor did not start: %s", started)
		}
		outPath, _, _ := strings.Cut(rest, "\n")
		var out string
		for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
			raw, _ := os.ReadFile(outPath)
			if out = string(raw); strings.Contains(out, "end\n") || strings.Contains(out, "agent process not started") {
				break
			}
		}
		check(t, "Monitor", out, "monitor-here")
	})

	t.Run("Bash without an environment", func(t *testing.T) {
		check(t, "Bash", bash(a.run, "PROBE_FILE=bash-here\n"+probe, nil), "bash-here")
	})

	// The environment of a run stays what the agent made it: a run that goes direct,
	// or through a proxy of its own, gets nothing from the record.
	t.Run("the environment of a run wins", func(t *testing.T) {
		env := append([]string{"HTTP_PROXY=http://127.0.0.1:7"}, f.priv.runScopeEnv(a.run)...)
		out := bash(a.run, "PROBE_FILE=run-here\n"+probe, env)
		for _, want := range []string{
			fmt.Sprintf("ids=%d:%d:%d\n", DefaultExecUID, a.gid, a.gid),
			"proxy=http://127.0.0.1:7 all= secret=unset\n",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("want %q in the output:\n%s", want, out)
			}
		}
	})

	// The shell the working directory put into a scope cannot use the same way to
	// reach another one: it is not root, so the shim of a nested shell derives nothing.
	t.Run("a nested shell stays in its scope", func(t *testing.T) {
		out := bash(a.run, fmt.Sprintf(`echo "nested=$(cd / && env -u %[1]s bash -c 'id -g')"
echo "other=$(cd '%[2]s' 2>/dev/null && env -u %[1]s bash -c 'id -g'; echo rc=$?)"
`, envExecRun, b.run), nil)
		if !strings.Contains(out, fmt.Sprintf("nested=%d\n", a.gid)) {
			t.Errorf("a nested shell left its scope:\n%s", out)
		}
		if strings.Contains(out, fmt.Sprintf("other=%d", b.gid)) || !strings.Contains(out, "other=rc=1") {
			t.Errorf("a nested shell reached the other scope:\n%s", out)
		}
	})

	// A directory under tasks/ that names no task: nothing starts, with or without
	// the environment of a run.
	t.Run("a run without a scope does not start", func(t *testing.T) {
		bad := filepath.Join(f.data, "tasks", "not-a-task", "main")
		if err := os.MkdirAll(bad, 0o755); err != nil {
			t.Fatal(err)
		}
		ran := filepath.Join(f.tmp, "plain-bash-ran")
		out := bash(bad, "touch "+ran+"; id -u", nil)
		if _, err := os.Stat(ran); err == nil {
			t.Errorf("Bash ran in a run without a scope:\n%s", out)
		}
		if !strings.Contains(out, "agent process not started") {
			t.Errorf("want the shim's refusal in the output:\n%s", out)
		}
	})

	// A directory in no scope keeps the configured executor identity, and its shell
	// gets the proxy variables too.
	t.Run("an unscoped directory", func(t *testing.T) {
		out := bash(f.data, `echo "ids=$(id -u):$(id -g):$(id -G) home=$HOME proxy=$HTTP_PROXY"`, nil)
		if want := fmt.Sprintf("ids=%d:%d:%d home=%s proxy=http://127.0.0.1:9\n", DefaultExecUID, DefaultExecGID, DefaultExecGID, f.home); !strings.Contains(out, want) {
			t.Errorf("unscoped Bash: want %q in:\n%s", want, out)
		}
	})

	// What the server's own environment says about a proxy does not outrank the
	// record: a run gets its proxy over the server's as well, the Bash tool puts the
	// environment of the run on top of the server's.
	t.Run("the record outranks a proxy variable of the server", func(t *testing.T) {
		t.Setenv("HTTP_PROXY", "http://127.0.0.1:5")
		out := bash(a.run, `echo "proxy=$HTTP_PROXY all=$ALL_PROXY"`, nil)
		if want := "proxy=http://127.0.0.1:9 all=socks5h://127.0.0.1:9\n"; !strings.Contains(out, want) {
			t.Errorf("want %q in:\n%s", want, out)
		}
	})

	// Without the record of where the scopes lie the shim cannot tell the scope of
	// the run. Nothing starts then, in a run directory or anywhere else, rather than
	// a shell with the shared identity.
	t.Run("without the scope record nothing starts", func(t *testing.T) {
		record := os.Getenv(envExecScopes)
		t.Cleanup(func() { os.Setenv(envExecScopes, record) })
		ran := filepath.Join(f.tmp, "no-record-ran")
		for _, tc := range []struct {
			name  string
			unset bool
			value string
		}{
			{name: "unset", unset: true},
			{name: "empty", value: ""},
			{name: "no data directory part", value: fmt.Sprint(DefaultExecGID)},
			{name: "no executor gid", value: ":" + f.data},
		} {
			if tc.unset {
				os.Unsetenv(envExecScopes)
			} else {
				os.Setenv(envExecScopes, tc.value)
			}
			for _, dir := range []string{a.run, f.data} {
				out := bash(dir, "touch "+ran+"; id -g", nil)
				if _, err := os.Stat(ran); err == nil {
					os.Remove(ran)
					t.Errorf("%s: a shell ran in %s:\n%s", tc.name, dir, out)
				}
				if !strings.Contains(out, "agent process not started") {
					t.Errorf("%s: want the shim's refusal for %s in the output:\n%s", tc.name, dir, out)
				}
			}
		}
		// Control: with the record back the same call starts in its scope.
		os.Setenv(envExecScopes, record)
		if out := bash(a.run, "id -g", nil); !strings.Contains(out, fmt.Sprint(a.gid)) {
			t.Errorf("with the record back: want gid %d in:\n%s", a.gid, out)
		}
	})

	// No proxy for the agents: the record is gone and such a shell goes direct as well.
	t.Run("no proxy", func(t *testing.T) {
		publishShellEnvDefault(nil)
		if v, set := os.LookupEnv(envExecShellEnv); set {
			t.Fatalf("the record is still %q", v)
		}
		out := bash(a.run, `echo "ids=$(id -g) proxy=${HTTP_PROXY:-none}"`, nil)
		if want := fmt.Sprintf("ids=%d proxy=none\n", a.gid); !strings.Contains(out, want) {
			t.Errorf("want %q in:\n%s", want, out)
		}
	})
}

// A server without a data directory has no execution scopes: its shim says so, and a
// shell without the environment of a run keeps the configured executor identity
// there instead of being refused for a missing record.
func TestShimWithoutADataDirectoryKeepsTheSharedIdentityAsRoot(t *testing.T) {
	f := newScopeFixture(t)
	p := f.priv
	p.DataDir = ""
	if err := InstallBashShim(p); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(filepath.SplitList(os.Getenv("PATH"))[0]) })
	if got, want := os.Getenv(envExecScopes), fmt.Sprint(DefaultExecGID)+":"; got != want {
		t.Fatalf("scope record %q, want %q", got, want)
	}
	out := bashToolIn(t, f.tmp, `echo "ids=$(id -u):$(id -g):$(id -G)"`, nil)
	if want := fmt.Sprintf("ids=%d:%d:%d\n", DefaultExecUID, DefaultExecGID, DefaultExecGID); !strings.Contains(out, want) {
		t.Errorf("want %q in:\n%s", want, out)
	}
}

// The shim compares the data directory with the path the kernel reports for a working
// directory. A data directory that cannot be resolved would make every working
// directory look like one outside all scopes, so the shim is not installed then.
func TestInstallBashShimNeedsAResolvableDataDirectoryAsRoot(t *testing.T) {
	f := newScopeFixture(t)
	p := f.priv
	p.DataDir = filepath.Join(f.tmp, "no-such-data-directory")
	path := os.Getenv("PATH")
	if err := InstallBashShim(p); err == nil {
		os.RemoveAll(filepath.SplitList(os.Getenv("PATH"))[0])
		t.Fatal("the shim was installed for a data directory that does not exist")
	}
	if got := os.Getenv("PATH"); got != path {
		t.Errorf("PATH changed to %q although the shim was not installed", got)
	}
}

// A staged upload is read by the path the task description carries. An agent process
// that was not given the path cannot list the drafts to find it; one that has the path
// reads the file, and cannot change it.
func TestStagedUploadIsReachableByItsPathOnlyAsRoot(t *testing.T) {
	f := newScopeFixture(t)
	abs := stageUpload(t, f.data, "5f0c1d6e-draft", "brief.txt", "staged brief")
	drafts := filepath.Join(f.data, "drafts")
	for _, sc := range f.scopes {
		out := runAs(t, sc.gid, `if ls "$1" >/dev/null 2>&1; then echo list=ok; else echo list=denied; fi
echo "read=$(cat "$2" 2>/dev/null)"
if echo x >> "$2" 2>/dev/null; then echo write=ok; else echo write=denied; fi
if touch "$1/planted" 2>/dev/null; then echo plant=ok; else echo plant=denied; fi
`, drafts, abs)
		for _, want := range []string{"list=denied\n", "read=staged brief\n", "write=denied\n", "plant=denied\n"} {
			if !strings.Contains(out, want) {
				t.Errorf("%s: want %q in:\n%s", sc.name, want, out)
			}
		}
	}
}

// Acceptance 7: a process cannot move into another scope by changing its
// environment. The shim refuses when it is not root and the identity differs; a
// nested shell of the same scope still starts.
func TestShimRefusesANestedSwitchToAnotherScopeAsRoot(t *testing.T) {
	f := newScopeFixture(t)
	if err := InstallBashShim(f.priv); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(filepath.SplitList(os.Getenv("PATH"))[0]) })
	a, b := f.scopes[0], f.scopes[1]
	cmd := fmt.Sprintf(`echo "own=$(bash -c 'id -g')"
echo "plain=$(bash -c 'echo $HOME')"
echo "other=$(ARTEX_EXEC_GID=%[1]d ARTEX_EXEC_HOME=%[2]s bash -c 'id -g; touch %[3]s/planted' 2>&1; echo rc=$?)"
echo "shared=$(ARTEX_EXEC_GID=%[4]d bash -c 'id -g' 2>&1; echo rc=$?)"
`, b.gid, b.home, b.run, DefaultExecGID)
	in, _ := json.Marshal(map[string]string{"command": cmd})
	res, err := actool.NewBash().Call(context.Background(), in, &actool.ToolContext{WorkingDir: a.run, Env: f.priv.runScopeEnv(a.run)})
	if err != nil {
		t.Fatal(err)
	}
	out := res.Flatten()
	if !strings.Contains(out, fmt.Sprintf("own=%d\n", a.gid)) || !strings.Contains(out, "plain="+a.home+"\n") {
		t.Errorf("control: a nested shell of the same scope did not start in it:\n%s", out)
	}
	for _, name := range []string{"other", "shared"} {
		i := strings.Index(out, name+"=")
		if i < 0 || !strings.Contains(out[i:], "agent process not started") || !strings.Contains(out[i:], "rc=126") {
			t.Errorf("the nested shell that asked for another gid (%s) was not refused:\n%s", name, out)
		}
	}
	if _, err := os.Stat(filepath.Join(b.run, "planted")); err == nil {
		t.Error("a nested shell planted a file in another scope's run directory")
	}
}

// An MCP stdio server starts in the scope of the run that connects it, with that
// scope's home; a connection with no run keeps the shared executor identity; a run
// whose scope cannot be determined starts nothing.
func TestMCPStdioStartsInTheScopeOfTheRunAsRoot(t *testing.T) {
	f := newScopeFixture(t)
	a, b := f.scopes[0], f.scopes[3]
	probe := fmt.Sprintf(`echo "ids=$(id -u):$(id -g):$(id -G) home=$HOME token=$MCP_TOKEN"
if cat '%s/known' >/dev/null 2>&1; then echo own=read; else echo own=denied; fi
if cat '%s/known' >/dev/null 2>&1; then echo other=read; else echo other=denied; fi
`, a.run, b.run)
	args, _ := json.Marshal([]string{"-c", probe})
	srv := &pgdb.MCPServer{Name: "probe", Transport: "stdio", Command: "sh", Args: args, Env: json.RawMessage(`{"MCP_TOKEN":"configured"}`)}
	start := func(ctx context.Context) (string, error) {
		command, cargs, env, err := mcpStdioLaunch(ctx, f.priv, srv)
		if err != nil {
			return "", err
		}
		// mcp.NewStdioClient: the server environment plus the configured entries.
		c := exec.Command(command, cargs...)
		c.Env = os.Environ()
		for k, v := range env {
			c.Env = append(c.Env, k+"="+v)
		}
		out, err := c.CombinedOutput()
		return string(out), err
	}
	out, err := start(agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: 1}))
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, want := range []string{
		fmt.Sprintf("ids=%d:%d:%d home=%s token=configured\n", DefaultExecUID, a.gid, a.gid, a.home),
		"own=read\n", "other=denied\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("task 1: want %q in the MCP output:\n%s", want, out)
		}
	}
	out, err = start(agent.WithRunInfo(context.Background(), agent.RunInfo{SessionID: "conv-2"}))
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if want := fmt.Sprintf("ids=%d:%d:%d home=%s token=configured\n", DefaultExecUID, b.gid, b.gid, b.home); !strings.Contains(out, want) || !strings.Contains(out, "other=read\n") {
		t.Errorf("session conv-2: want %q and its own read in the MCP output:\n%s", want, out)
	}
	// No run (the connection test of the settings page): the shared executor identity.
	out, err = start(context.Background())
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if want := fmt.Sprintf("ids=%d:%d:%d home=%s token=configured\n", DefaultExecUID, DefaultExecGID, DefaultExecGID, f.home); !strings.Contains(out, want) || strings.Contains(out, "=read") {
		t.Errorf("no run: want %q and no read in the MCP output:\n%s", want, out)
	}
	// A run whose session is no conversation has no scope: nothing starts.
	if _, err := start(agent.WithRunInfo(context.Background(), agent.RunInfo{SessionID: "not-a-conversation"})); err == nil {
		t.Error("an MCP server started for a run without a scope")
	}
}

// The profile directory of the shared browser is not the executor's: every scope
// has the executor uid, so a directory the uid owns is open to all of them.
func TestBrowserProfileDirIsClosedToScopesAsRoot(t *testing.T) {
	f := newScopeFixture(t)
	root := filepath.Join(f.data, "browser-profiles")
	legacy := filepath.Join(root, "task-1")
	// The profile of an earlier start: owned by the executor, with its files.
	if err := os.MkdirAll(legacy, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(legacy, "known"), []byte("cookies"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{legacy, filepath.Join(legacy, "known")} {
		if err := os.Chown(p, DefaultExecUID, DefaultExecGID); err != nil {
			t.Fatal(err)
		}
	}
	dir, err := prepareSharedBrowserProfileDir(root, "task-1", f.priv)
	if err != nil {
		t.Fatal(err)
	}
	if dir != legacy {
		t.Fatalf("profile directory %s, want %s", dir, legacy)
	}
	// The browser runs as the executor with the shared gid: its profile is open to it.
	if got := probeDir(t, DefaultExecGID, dir); !got["create"] || !got["read"] || !got["list"] {
		t.Errorf("the browser identity in its own profile directory: %v, want all to work", got)
	}
	// A scope has the same uid and another gid: it must not enter any profile.
	for _, s := range f.scopes {
		if got := probeDir(t, s.gid, dir); got["create"] || got["read"] || got["list"] {
			t.Errorf("%s reached the browser profile %s: %v", s.name, dir, got)
		}
	}
}

// The shared executor home is no longer the executor uid's own directory: a scope
// shares that uid and would enter it. It is open to the shared gid and to nobody
// else, and every scope has a home of its own that only it enters.
func TestExecutorHomesAreClosedToOtherScopesAsRoot(t *testing.T) {
	f := newScopeFixture(t)
	checkDir(t, f.home, DefaultExecGID, 0o770)
	putKnown(t, f.home, DefaultExecGID, "shared home")
	// What the executor kept in its home before scopes: owned by its uid.
	old := filepath.Join(f.home, ".cache", "pip")
	if err := os.MkdirAll(old, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{filepath.Join(f.home, ".cache"), old} {
		if err := os.Chown(p, DefaultExecUID, DefaultExecUID); err != nil {
			t.Fatal(err)
		}
	}
	if got := probeDir(t, DefaultExecGID, f.home); !got["create"] || !got["read"] || !got["list"] {
		t.Errorf("the shared gid in the shared home: %v, want all to work", got)
	}
	for _, s := range f.scopes {
		if got := probeDir(t, s.gid, f.home); got["create"] || got["read"] || got["list"] {
			t.Errorf("%s reached the shared executor home: %v", s.name, got)
		}
		if out := runAs(t, s.gid, `if ls "$1" >/dev/null 2>&1; then echo list; else echo denied; fi`, old); strings.TrimSpace(out) != "denied" {
			t.Errorf("%s reached a cache the executor kept in the shared home: %s", s.name, out)
		}
		// The home of a scope is for that scope.
		checkDir(t, s.home, s.gid, 0o770|os.ModeSetgid)
		checkDir(t, filepath.Dir(s.home), s.gid, 0o750)
	}
	checkDir(t, filepath.Join(f.data, "exec-scope"), 0, 0o755)
	// A scope that asks again finds its home as it was, and its content is kept.
	again, err := f.priv.forDir(f.scopes[0].run)
	if err != nil || again.Home != f.scopes[0].home {
		t.Errorf("home of task 1 on the second request: %q %v, want %q", again.Home, err, f.scopes[0].home)
	}
	if _, err := os.Stat(filepath.Join(f.scopes[0].home, "known")); err != nil {
		t.Errorf("the second request changed the home: %v", err)
	}
	// An unscoped directory keeps the privilege as configured.
	same, err := f.priv.forDir(f.data)
	if err != nil || same != f.priv {
		t.Errorf("forDir of an unscoped directory: %+v %v, want the privilege unchanged", same, err)
	}
}

// forRun finds the scope of a run from its RunInfo, the same one forDir finds from
// its directory.
func TestForRunMatchesForDirAsRoot(t *testing.T) {
	f := newScopeFixture(t)
	for _, tc := range []struct {
		ri  agent.RunInfo
		dir string
	}{
		{agent.RunInfo{TaskID: 1}, f.scopes[0].run},
		{agent.RunInfo{TaskID: 2, IntentID: 4}, f.scopes[1].run},
		{agent.RunInfo{SessionID: "conv-1"}, f.scopes[2].run},
	} {
		byRun, err := f.priv.forRun(tc.ri)
		if err != nil {
			t.Fatal(err)
		}
		byDir, err := f.priv.forDir(tc.dir)
		if err != nil {
			t.Fatal(err)
		}
		if byRun != byDir || byRun.GID == f.priv.GID || byRun.Home == "" {
			t.Errorf("%+v: forRun %+v, forDir(%s) %+v", tc.ri, byRun, tc.dir, byDir)
		}
	}
	if p, err := f.priv.forRun(agent.RunInfo{}); err != nil || p != f.priv {
		t.Errorf("forRun without a run: %+v %v, want the privilege unchanged", p, err)
	}
	if _, err := f.priv.forRun(agent.RunInfo{SessionID: "not-a-conversation"}); err == nil {
		t.Error("forRun accepted a session that is no conversation")
	}
}
