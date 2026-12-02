package server

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

// chatFile writes a file into the directory of a conversation the way the chat
// upload leaves one and returns its absolute path.
func chatFile(t *testing.T, dataDir, session, rel, content string) string {
	t.Helper()
	path := filepath.Join(dataDir, "sessions", session, rel)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func planFor(dataDir, session string) *handOffPlan {
	p := &handOffPlan{parent: filepath.Join(dataDir, "sessions")}
	if session != "" {
		p.session = session
		p.root = filepath.Join(p.parent, session)
	}
	return p
}

func plannedRels(p *handOffPlan) []string {
	var out []string
	for _, f := range p.files {
		out = append(out, f.rel)
	}
	return out
}

// The scan finds a chat path inside free text, also one with spaces, and takes
// exactly the path: the size the attachment list appends, a closing bracket or
// the full stop of the sentence are not part of it.
func TestHandOffScanFindsPathsWithSpaces(t *testing.T) {
	dir := t.TempDir()
	shot := chatFile(t, dir, "conv-7", "uploads/Bildschirmfoto 2026-11-30 um 16.15.56.png", "png")
	note := chatFile(t, dir, "conv-7", "uploads/note.txt", "note")
	deep := chatFile(t, dir, "conv-7", "work/out/result v2.json", "{}")
	for name, tc := range map[string]struct {
		text string
		want []string
		from []string
	}{
		"attachment list":  {"look at this\n\n[User-uploaded attachments] (absolute paths; use Read/Bash to view them):\n- " + shot + " (3 B)\n- " + note + " (4 B)", []string{"uploads/Bildschirmfoto 2026-11-30 um 16.15.56.png", "uploads/note.txt"}, []string{shot, note}},
		"end of sentence":  {"Analyse the screenshot " + shot + ". Then report.", []string{"uploads/Bildschirmfoto 2026-11-30 um 16.15.56.png"}, []string{shot}},
		"in brackets":      {"the note (" + note + ") matters", []string{"uploads/note.txt"}, []string{note}},
		"quoted":           {`read "` + note + `", then stop`, []string{"uploads/note.txt"}, []string{note}},
		"own working file": {"result: " + deep, []string{"work/out/result v2.json"}, []string{deep}},
		"twice":            {note + " and again " + note, []string{"uploads/note.txt"}, []string{note}},
		"two on one line":  {note + " " + shot, []string{"uploads/note.txt", "uploads/Bildschirmfoto 2026-11-30 um 16.15.56.png"}, []string{note, shot}},
	} {
		p := planFor(dir, "conv-7")
		p.scan(tc.text)
		if got := plannedRels(p); strings.Join(got, "|") != strings.Join(tc.want, "|") {
			t.Fatalf("%s: planned %q, want %q (refused %q)", name, got, tc.want, p.refused)
		}
		if len(p.refused) != 0 {
			t.Fatalf("%s: refused %q", name, p.refused)
		}
		for i, f := range p.files {
			if len(f.named) != 1 || f.named[0] != tc.from[i] {
				t.Fatalf("%s: file %d named %q, want exactly %q", name, i, f.named, tc.from[i])
			}
		}
	}
}

// Only a regular file with one name inside the calling conversation's own
// directory is accepted. Each refusal has its control: the plain upload next to
// it is accepted by the same plan.
func TestHandOffRefusesEverythingButOwnRegularFiles(t *testing.T) {
	dir := t.TempDir()
	own := chatFile(t, dir, "conv-7", "uploads/note.txt", "own note")
	foreign := chatFile(t, dir, "conv-8", "uploads/secret.txt", "foreign")
	outside := filepath.Join(dir, "root-only.key")
	if err := os.WriteFile(outside, []byte("key"), 0o600); err != nil {
		t.Fatal(err)
	}
	uploads := filepath.Dir(own)
	if err := os.Symlink(outside, filepath.Join(uploads, "key-link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(foreign, filepath.Join(uploads, "foreign-link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "sessions", "conv-8"), filepath.Join(uploads, "dir-link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(uploads, "folder"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(uploads, "pipe"), 0o644); err != nil {
		t.Fatal(err)
	}
	chatFile(t, dir, "conv-7", "uploads/linked.txt", "two names")
	if err := os.Link(filepath.Join(uploads, "linked.txt"), filepath.Join(dir, "second-name")); err != nil {
		t.Fatal(err)
	}
	sessions := filepath.Join(dir, "sessions")
	for name, path := range map[string]string{
		"another conversation":     foreign,
		"traversal to another":     filepath.Join(sessions, "conv-7", "uploads") + "/../../conv-8/uploads/secret.txt",
		"traversal out of data":    filepath.Join(sessions, "conv-7") + "/../../root-only.key",
		"symlink to a root file":   filepath.Join(uploads, "key-link"),
		"symlink to another chat":  filepath.Join(uploads, "foreign-link"),
		"through a directory link": filepath.Join(uploads, "dir-link", "uploads", "secret.txt"),
		"a directory":              filepath.Join(uploads, "folder"),
		"a fifo":                   filepath.Join(uploads, "pipe"),
		"a hard-linked file":       filepath.Join(uploads, "linked.txt"),
		"a missing file":           filepath.Join(uploads, "missing.txt"),
		"no session directory":     filepath.Join(sessions, "conv-7"),
		"not a conversation":       filepath.Join(sessions, "main", "uploads", "x.txt"),
	} {
		// In text, next to the accepted upload.
		p := planFor(dir, "conv-7")
		p.scan("use " + own + "\nand " + path + "\n")
		if got := plannedRels(p); len(got) != 1 || got[0] != "uploads/note.txt" {
			t.Fatalf("%s in text: planned %q, want only the own upload (refused %q)", name, got, p.refused)
		}
		if name != "no session directory" && len(p.refused) != 1 {
			t.Fatalf("%s in text: refusals %q, want exactly one", name, p.refused)
		}
		// As an explicit attachment.
		p = planFor(dir, "conv-7")
		p.attach(own)
		p.attach(path)
		if got := plannedRels(p); len(got) != 1 || got[0] != "uploads/note.txt" {
			t.Fatalf("%s as attachment: planned %q, want only the own upload", name, got)
		}
		if len(p.refused) != 1 {
			t.Fatalf("%s as attachment: refusals %q, want exactly one", name, p.refused)
		}
	}
	// The path of another conversation never selects the own file of the same name.
	chatFile(t, dir, "conv-7", "uploads/twin.txt", "own twin")
	twin := chatFile(t, dir, "conv-8", "uploads/twin.txt", "foreign twin")
	p := planFor(dir, "conv-7")
	p.scan("read " + twin)
	p.attach(twin)
	if len(p.files) != 0 || len(p.refused) != 2 {
		t.Fatalf("the twin of another conversation: files %q refused %q, want none and two refusals", plannedRels(p), p.refused)
	}
	// A path that only ends in the sessions directory of this server is no chat path.
	p = planFor(dir, "conv-7")
	p.scan("see /mnt/copy" + own)
	if len(p.files) != 0 || len(p.refused) != 0 {
		t.Fatalf("a longer path was read as a chat path: files %q refused %q", plannedRels(p), p.refused)
	}
	// Without a calling conversation nothing is handed over, the own file included.
	p = planFor(dir, "")
	p.scan("use " + own)
	p.attach(own)
	if len(p.files) != 0 || len(p.refused) != 1 {
		t.Fatalf("no conversation: files %q refused %q, want none and one refusal", plannedRels(p), p.refused)
	}
}

// An attachment may be named by its upload name or by a path relative to the
// conversation's directory; it is the same file as its absolute path.
func TestHandOffAttachResolvesNames(t *testing.T) {
	dir := t.TempDir()
	own := chatFile(t, dir, "conv-7", "uploads/a b.txt", "x")
	p := planFor(dir, "conv-7")
	p.attach("a b.txt")
	p.attach("uploads/a b.txt")
	p.attach(own)
	p.attach("  ")
	if got := plannedRels(p); len(got) != 1 || got[0] != "uploads/a b.txt" || len(p.refused) != 0 {
		t.Fatalf("planned %q refused %q, want the one upload once", got, p.refused)
	}
}

// The copy lands in uploads/ of the run directory under a free name, the source
// stays as it was, and a name that is taken (also by a symlink) is never written
// through.
func TestHandOffCopyKeepsExistingEntries(t *testing.T) {
	dir := t.TempDir()
	own := chatFile(t, dir, "conv-7", "uploads/note.txt", "from the chat")
	run := filepath.Join(dir, "tasks", "5", "main")
	if err := os.MkdirAll(filepath.Join(run, "uploads"), 0o755); err != nil {
		t.Fatal(err)
	}
	existing := filepath.Join(run, "uploads", "note.txt")
	if err := os.WriteFile(existing, []byte("the task's own"), 0o644); err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(dir, "victim")
	if err := os.WriteFile(victim, []byte("untouched"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, filepath.Join(run, "uploads", "note-1.txt")); err != nil {
		t.Fatal(err)
	}
	p := planFor(dir, "conv-7")
	p.scan("read " + own + " now")
	p.copyInto(run)
	if len(p.files) != 1 || len(p.refused) != 0 {
		t.Fatalf("files %d refused %q", len(p.files), p.refused)
	}
	want := filepath.Join(run, "uploads", "note-2.txt")
	if p.files[0].to != want {
		t.Fatalf("copied to %q, want %q", p.files[0].to, want)
	}
	for path, content := range map[string]string{want: "from the chat", own: "from the chat", existing: "the task's own", victim: "untouched"} {
		if got, err := os.ReadFile(path); err != nil || string(got) != content {
			t.Fatalf("%s = %q (%v), want %q", path, got, err, content)
		}
	}
	if got := p.rewrite("read " + own + " now"); got != "read "+want+" now" {
		t.Fatalf("rewritten text %q", got)
	}
	if note := p.note("5"); !strings.Contains(note, own+" -> "+want) {
		t.Fatalf("note does not name the hand-over: %q", note)
	}
}

// A run directory whose uploads entry points out of it gets no copy, and nothing
// is written where the link points.
func TestHandOffCopyRefusesUploadsLinkOutOfRunDir(t *testing.T) {
	dir := t.TempDir()
	own := chatFile(t, dir, "conv-7", "uploads/note.txt", "from the chat")
	run := filepath.Join(dir, "tasks", "5", "main")
	elsewhere := filepath.Join(dir, "elsewhere")
	for _, d := range []string{run, elsewhere} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(elsewhere, filepath.Join(run, "uploads")); err != nil {
		t.Fatal(err)
	}
	p := planFor(dir, "conv-7")
	p.attach(own)
	p.copyInto(run)
	if len(p.files) != 0 || len(p.refused) != 1 {
		t.Fatalf("files %q refused %q, want no copy and one refusal", plannedRels(p), p.refused)
	}
	if entries, err := os.ReadDir(elsewhere); err != nil || len(entries) != 0 {
		t.Fatalf("the link target received %d entries (%v)", len(entries), err)
	}
}

// The limits of one hand-over: the number of files and their size together.
func TestHandOffLimits(t *testing.T) {
	dir := t.TempDir()
	p := planFor(dir, "conv-7")
	for i := 0; i <= maxHandOffFiles; i++ {
		p.attach(chatFile(t, dir, "conv-7", "uploads/f"+strconv.Itoa(i)+".txt", "x"))
	}
	if len(p.files) != maxHandOffFiles || len(p.refused) != 1 {
		t.Fatalf("files %d refused %q, want %d and one refusal", len(p.files), p.refused, maxHandOffFiles)
	}
	big := chatFile(t, dir, "conv-9", "uploads/big.bin", "")
	if err := os.Truncate(big, maxChatUpload); err != nil {
		t.Fatal(err)
	}
	p = planFor(dir, "conv-9")
	p.attach(big)
	p.attach(chatFile(t, dir, "conv-9", "uploads/one-more.txt", "x"))
	if got := plannedRels(p); len(got) != 1 || got[0] != "uploads/big.bin" || len(p.refused) != 1 {
		t.Fatalf("planned %q refused %q, want the big file and one refusal", got, p.refused)
	}
	tooBig := chatFile(t, dir, "conv-9", "uploads/too-big.bin", "")
	if err := os.Truncate(tooBig, maxChatUpload+1); err != nil {
		t.Fatal(err)
	}
	p = planFor(dir, "conv-9")
	p.attach(tooBig)
	if len(p.files) != 0 || len(p.refused) != 1 {
		t.Fatalf("a file over the limit was planned: %q refused %q", plannedRels(p), p.refused)
	}
}

// spawnedTaskID reads the task id from the first line of a spawn_task result.
func spawnedTaskID(t *testing.T, f relayFixture, out string) string {
	t.Helper()
	first, _, _ := strings.Cut(out, "\n")
	id := strings.TrimSpace(strings.TrimPrefix(first, "task created:"))
	if _, err := strconv.ParseInt(id, 10, 64); err != nil {
		t.Fatalf("no task id in %q", out)
	}
	t.Cleanup(func() { _, _ = f.m.DeleteTask(id, DeleteTaskOptions{}) })
	return id
}

func taskCount(f relayFixture) int { return len(f.m.List()) }

// spawn_task from a chat: the upload the goal names is copied into the task, the
// task's text carries the path of the copy everywhere it is stored, and a path
// of another conversation stays as it is and is reported.
func TestSpawnTaskHandsChatUploadToTask(t *testing.T) {
	f := newRelayFixture(t)
	session := f.s.convBusyKey(f.conv.ID)
	shot := chatFile(t, f.m.dir, session, "uploads/Bildschirmfoto 2026-11-30 um 16.15.56.png", "screenshot bytes")
	extra := chatFile(t, f.m.dir, session, "uploads/extra.txt", "extra bytes")
	foreign := chatFile(t, f.m.dir, "conv-999999", "uploads/secret.txt", "foreign bytes")
	ctx := intercept.WithConvID(f.ctx, f.conv.ID)
	spawn := func(ctx context.Context, args map[string]any) (string, bool) {
		t.Helper()
		in, _ := json.Marshal(args)
		res, err := f.s.toolSpawnTask().Call(ctx, in, nil)
		if err != nil {
			t.Fatal(err)
		}
		return res.Flatten(), res.IsError
	}

	// An attachment that cannot be handed over creates no task.
	before := taskCount(f)
	for name, att := range map[string]string{"another conversation": foreign, "missing": "nope.txt"} {
		out, isErr := spawn(ctx, map[string]any{"description": "refused", "goal": "read the file", "attachments": []string{att}})
		if !isErr || !strings.Contains(out, "no task created") {
			t.Fatalf("%s: attachment accepted: %s", name, out)
		}
	}
	if got := taskCount(f); got != before {
		t.Fatalf("a refused attachment created a task: %d tasks, had %d", got, before)
	}

	goal := "Describe the screenshot " + shot + " (16 B). Ignore " + foreign + " entirely."
	out, isErr := spawn(ctx, map[string]any{"description": "check " + shot, "goal": goal, "attachments": []string{"extra.txt"}})
	if isErr {
		t.Fatalf("spawn_task: %s", out)
	}
	id := spawnedTaskID(t, f, out)
	taskID, _ := strconv.ParseInt(id, 10, 64)
	uploads := filepath.Join(agent.EnsureRunDir(f.m.dir, taskID, 0), "uploads")
	shotCopy := filepath.Join(uploads, filepath.Base(shot))
	extraCopy := filepath.Join(uploads, "extra.txt")
	for path, content := range map[string]string{shotCopy: "screenshot bytes", extraCopy: "extra bytes", shot: "screenshot bytes", extra: "extra bytes"} {
		if got, err := os.ReadFile(path); err != nil || string(got) != content {
			t.Fatalf("%s = %q (%v), want %q", path, got, err, content)
		}
	}
	if entries, _ := os.ReadDir(uploads); len(entries) != 2 {
		t.Fatalf("uploads of the task holds %d entries, want the two handed over", len(entries))
	}
	wantGoal := "Describe the screenshot " + shotCopy + " (16 B). Ignore " + foreign + " entirely." +
		"\n\n[Files handed over from the operator's chat] (absolute paths; use Read/Bash to view them):\n- " + extraCopy + " (11 B)"
	wantDescription := "check " + shotCopy
	task, ok := f.m.Task(id)
	if !ok {
		t.Fatal("task not found")
	}
	if task.Goal != wantGoal || task.Description != wantDescription {
		t.Fatalf("task in memory:\n goal %q\n want %q\n description %q\n want %q", task.Goal, wantGoal, task.Description, wantDescription)
	}
	stored, err := f.m.pg.GetTask(taskID)
	if err != nil || stored.Goal != wantGoal || stored.Description != wantDescription {
		t.Fatalf("task row (%v):\n goal %q\n description %q", err, stored.Goal, stored.Description)
	}
	if d, g, err := task.Store.Root(); err != nil || g != wantGoal || d != wantDescription {
		t.Fatalf("exploration (%v):\n goal %q\n description %q", err, g, d)
	}
	var origin string
	if err := f.m.pg.QueryRow(`SELECT payload::text FROM exploration_nodes WHERE exploration_id=$1 AND kind='fact' AND state='origin'`, task.ExpID).Scan(&origin); err != nil {
		t.Fatal(err)
	}
	var originDoc struct{ Summary, Description, Goal string }
	if err := json.Unmarshal([]byte(origin), &originDoc); err != nil {
		t.Fatal(err)
	}
	if originDoc.Goal != wantGoal || originDoc.Description != wantDescription || strings.Contains(originDoc.Summary, session) {
		t.Fatalf("origin fact still carries the chat path: %s", origin)
	}
	for _, want := range []string{shot + " -> " + shotCopy, extra + " -> " + extraCopy, "NOT handed over", foreign + ": it belongs to another conversation"} {
		if !strings.Contains(out, want) {
			t.Fatalf("result does not say %q:\n%s", want, out)
		}
	}
	if _, err := os.Stat(filepath.Join(uploads, "secret.txt")); !os.IsNotExist(err) {
		t.Fatalf("the file of another conversation was copied (%v)", err)
	}

	// Outside a conversation the same goal hands nothing over and stays as written.
	out, isErr = spawn(f.ctx, map[string]any{"description": "no chat", "goal": goal})
	if isErr {
		t.Fatalf("spawn_task outside a chat: %s", out)
	}
	other := spawnedTaskID(t, f, out)
	otherTask, _ := f.m.Task(other)
	if otherTask.Goal != goal {
		t.Fatalf("goal outside a chat was rewritten: %q", otherTask.Goal)
	}
	otherID, _ := strconv.ParseInt(other, 10, 64)
	if _, err := os.Stat(filepath.Join(agent.EnsureRunDir(f.m.dir, otherID, 0), "uploads")); !os.IsNotExist(err) {
		t.Fatalf("a task spawned outside a chat received files (%v)", err)
	}
	if !strings.Contains(out, "NOT handed over") {
		t.Fatalf("result does not report the unreadable chat paths:\n%s", out)
	}
}

// add_task_hint from a chat: the upload a hint names is copied into the task and
// the stored hint carries the path of the copy; the other fields stay as sent.
func TestAddTaskHintHandsChatUploadToTask(t *testing.T) {
	f := newRelayFixture(t)
	session := f.s.convBusyKey(f.conv.ID)
	note := chatFile(t, f.m.dir, session, "uploads/hint note.txt", "hint bytes")
	task := f.newTask(t, f.conv.ID)
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	hints := func() []string {
		t.Helper()
		nodes, err := task.Store.ListByKind(db.KindHint, 50)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, n := range nodes {
			out = append(out, string(n.Payload))
		}
		return out
	}
	in, _ := json.Marshal(map[string]any{"task_id": task.ID, "hints": []map[string]any{
		{"text": "use the note at " + note + ", it lists the accounts"},
		{"text": "plain hint without a file"},
	}})
	res, err := f.s.toolAddHint().Call(intercept.WithConvID(f.ctx, f.conv.ID), in, nil)
	if err != nil || res.IsError {
		t.Fatalf("add_task_hint: err=%v res=%s", err, res.Flatten())
	}
	copyPath := filepath.Join(agent.EnsureRunDir(f.m.dir, taskID, 0), "uploads", "hint note.txt")
	if got, err := os.ReadFile(copyPath); err != nil || string(got) != "hint bytes" {
		t.Fatalf("copy = %q (%v)", got, err)
	}
	stored := strings.Join(hints(), "\n")
	if !strings.Contains(stored, "use the note at "+copyPath+", it lists the accounts") || strings.Contains(stored, session) {
		t.Fatalf("stored hints do not carry the copy's path:\n%s", stored)
	}
	if !strings.Contains(stored, "plain hint without a file") {
		t.Fatalf("the second hint was lost:\n%s", stored)
	}
	if out := res.Flatten(); !strings.Contains(out, note+" -> "+copyPath) {
		t.Fatalf("result does not name the hand-over:\n%s", out)
	}

	// Called outside the conversation, the hint is stored as written and no file moves.
	in, _ = json.Marshal(map[string]any{"task_id": task.ID, "text": "second look at " + note})
	res, err = f.s.toolAddHint().Call(f.ctx, in, nil)
	if err != nil || res.IsError {
		t.Fatalf("add_task_hint outside a chat: err=%v res=%s", err, res.Flatten())
	}
	if stored := strings.Join(hints(), "\n"); !strings.Contains(stored, "second look at "+note) {
		t.Fatalf("hint outside a chat was rewritten:\n%s", stored)
	}
	if entries, _ := os.ReadDir(filepath.Dir(copyPath)); len(entries) != 1 {
		t.Fatalf("uploads holds %d entries after the call outside a chat, want 1", len(entries))
	}
	if !strings.Contains(res.Flatten(), "NOT handed over") {
		t.Fatalf("result does not report the unreadable chat path:\n%s", res.Flatten())
	}
}

// The numbers of a tool input survive the rewrite as they were sent.
func TestHandOffInJSONKeepsOtherValues(t *testing.T) {
	f := newRelayFixture(t)
	session := f.s.convBusyKey(f.conv.ID)
	note := chatFile(t, f.m.dir, session, "uploads/n.txt", "n")
	task := f.newTask(t, f.conv.ID)
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	in := json.RawMessage(`{"task_id":"` + task.ID + `","text":"see ` + note + `","asset_ids":[9007199254740993,2],"flag":true,"nested":{"n":1.5,"none":null}}`)
	out, note2 := f.s.handOffInJSON(intercept.WithConvID(f.ctx, f.conv.ID), task, in)
	copyPath := filepath.Join(agent.EnsureRunDir(f.m.dir, taskID, 0), "uploads", "n.txt")
	want := `{"asset_ids":[9007199254740993,2],"flag":true,"nested":{"n":1.5,"none":null},"task_id":"` + task.ID + `","text":"see ` + copyPath + `"}`
	if string(out) != want {
		t.Fatalf("rewritten input\n got %s\nwant %s", out, want)
	}
	if !strings.Contains(note2, note+" -> "+copyPath) {
		t.Fatalf("note %q", note2)
	}
	// An input that names no chat file comes back byte for byte.
	plain := json.RawMessage(`{"task_id":"` + task.ID + `",  "text":"sessions are fine", "asset_ids":[1]}`)
	if out, n := f.s.handOffInJSON(intercept.WithConvID(f.ctx, f.conv.ID), task, plain); string(out) != string(plain) || n != "" {
		t.Fatalf("plain input changed: %s (%q)", out, n)
	}
}

// answer_task_operator from a chat: the upload the answer names is copied into
// the task and the worker receives the path of the copy.
func TestAnswerTaskOperatorHandsChatUploadToTask(t *testing.T) {
	f := newRelayFixture(t)
	prov := &usageAttemptProvider{}
	f.s.engine.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) {
		return agent.NewPlanner(prov, "test-model", f.m.dir, nil, 0, 0), agent.NewWorker(prov, "test-model", f.m.dir, nil, 0, 0)
	})
	note := chatFile(t, f.m.dir, f.s.convBusyKey(f.conv.ID), "uploads/answer file.txt", "answer bytes")
	task := f.newTask(t, f.conv.ID)
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	asked := pausedIntent(t, task, "read the upload", "where is the file?")
	in, _ := json.Marshal(map[string]any{"task_id": task.ID, "intent_id": asked, "answer": "it is at " + note})
	res, err := f.s.toolAnswerTaskOperator().Call(intercept.WithConvID(f.ctx, f.conv.ID), in, nil)
	if err != nil || res.IsError {
		t.Fatalf("answer_task_operator: err=%v res=%s", err, res.Flatten())
	}
	copyPath := filepath.Join(agent.EnsureRunDir(f.m.dir, taskID, 0), "uploads", "answer file.txt")
	if got, err := os.ReadFile(copyPath); err != nil || string(got) != "answer bytes" {
		t.Fatalf("copy = %q (%v)", got, err)
	}
	acts, _, err := task.Store.ActivityList(&asked, 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, a := range acts {
		if a.Kind == "user" && a.Worker == operatorRelayAuthor {
			if a.Summary != "it is at "+copyPath {
				t.Fatalf("relayed answer %q, want the path of the copy %q", a.Summary, copyPath)
			}
			found = true
		}
	}
	if !found {
		t.Fatalf("the answer is not in the intent transcript: %+v", acts)
	}
	if out := res.Flatten(); !strings.Contains(out, note+" -> "+copyPath) {
		t.Fatalf("result does not name the hand-over:\n%s", out)
	}
}
