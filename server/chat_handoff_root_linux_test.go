//go:build linux

package server

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// Root test of the chat hand-over with the real directory layout. A task cannot
// read a file of the chat it was started from; the copy the server hands over is
// readable for the agents of that task and for no other scope, and nothing the
// chat's own agent plants in its directory makes the server copy a file from
// somewhere else. Every denial has its control in the same test.
func TestChatHandOffReachesOnlyTheTaskAsRoot(t *testing.T) {
	f := newScopeFixture(t)
	task1, task2, conv1, conv2 := f.scopes[0], f.scopes[1], f.scopes[2], f.scopes[3]
	canRead := func(gid uint32, path string) bool {
		t.Helper()
		out := runAs(t, gid, `if cat "$1" >/dev/null 2>&1; then echo ok; else echo denied; fi`, path)
		return strings.TrimSpace(out) == "ok"
	}
	// The upload as the chat upload leaves it: uploads/ and the file are the
	// server's, inside the session's run directory.
	uploads := filepath.Join(conv1.run, "uploads")
	if err := os.MkdirAll(uploads, 0o755); err != nil {
		t.Fatal(err)
	}
	note := filepath.Join(uploads, "note from chat.txt")
	if err := os.WriteFile(note, []byte("chat upload\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if !canRead(conv1.gid, note) {
		t.Fatal("the chat cannot read its own upload: the probes below prove nothing")
	}
	if canRead(task1.gid, note) {
		t.Fatal("task 1 reads the chat's upload directly: there is no denial for the hand-over to lift")
	}
	// What the chat's agent can plant in its own run directory: links to a
	// root-only file, to a file of a task and to a file of another chat.
	links := map[string]string{
		"key-link":   f.secret,
		"task2-link": filepath.Join(task2.run, "known"),
		"conv2-link": filepath.Join(conv2.run, "known"),
	}
	for name, target := range links {
		runAs(t, conv1.gid, `ln -s "$1" "$2"`, target, filepath.Join(conv1.run, name))
	}
	p := &handOffPlan{parent: filepath.Join(f.data, "sessions"), session: "conv-1", root: conv1.run}
	p.scan("read " + note + " (12 B) first")
	for name := range links {
		p.attach(filepath.Join(conv1.run, name))
	}
	if len(p.files) != 1 || len(p.refused) != len(links) {
		t.Fatalf("planned %q refused %q, want the upload alone and %d refusals", plannedRels(p), p.refused, len(links))
	}
	p.copyInto(task1.run)
	if len(p.files) != 1 || len(p.refused) != len(links) {
		t.Fatalf("after the copy: files %q refused %q", plannedRels(p), p.refused)
	}
	handed := p.files[0].to
	if want := filepath.Join(task1.run, "uploads", "note from chat.txt"); handed != want {
		t.Fatalf("copied to %q, want %q", handed, want)
	}
	if got, err := os.ReadFile(handed); err != nil || string(got) != "chat upload\n" {
		t.Fatalf("copy = %q (%v)", got, err)
	}
	info, err := os.Stat(handed)
	if err != nil {
		t.Fatal(err)
	}
	st := info.Sys().(*syscall.Stat_t)
	if st.Uid != 0 || st.Gid != task1.gid || info.Mode().Perm()&0o007 != 0 {
		t.Fatalf("copy is %d:%d %v, want root:%d with no access for others", st.Uid, st.Gid, info.Mode().Perm(), task1.gid)
	}
	if !canRead(task1.gid, handed) {
		t.Fatal("task 1 cannot read the file handed to it")
	}
	for _, other := range []testScope{task2, conv1, conv2} {
		if canRead(other.gid, handed) {
			t.Fatalf("%s reads the file handed to task 1", other.name)
		}
	}
	if got := p.rewrite("read " + note + " (12 B) first"); got != "read "+handed+" (12 B) first" {
		t.Fatalf("rewritten text %q", got)
	}

	// A task whose agent replaced uploads/ by a link out of its run directory
	// gets no copy, and nothing is written where the link points.
	outside := filepath.Join(f.data, "outside")
	if err := os.Mkdir(outside, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(outside, 0o777); err != nil {
		t.Fatal(err)
	}
	runAs(t, task2.gid, `ln -s "$1" "$2"`, outside, filepath.Join(task2.run, "uploads"))
	p = &handOffPlan{parent: filepath.Join(f.data, "sessions"), session: "conv-1", root: conv1.run}
	p.attach(note)
	p.copyInto(task2.run)
	if len(p.files) != 0 || len(p.refused) != 1 {
		t.Fatalf("copy through a planted uploads link: files %q refused %q", plannedRels(p), p.refused)
	}
	if entries, err := os.ReadDir(outside); err != nil || len(entries) != 0 {
		t.Fatalf("the link target received %d entries (%v)", len(entries), err)
	}
}
