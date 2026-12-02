package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
)

// A chat conversation and a task are separate execution scopes: the agents of a
// task cannot read sessions/conv-<id>/, where the files the operator uploaded
// into the chat live. This file hands such a file to a task when the
// orchestration agent of the chat names it for the task: the server copies it
// into the main run directory of the task (uploads/, where the task's own
// uploads go) and rewrites the path in the text the task receives.
//
// Only the calling conversation's own directory is a source. The conversation id
// comes from the run's context, never from a tool argument, and the file is
// opened below that directory through os.Root: a path or symlink that leaves it
// is refused, and so is anything that is not a regular file with one name.

const (
	// maxHandOffFiles caps the files of one hand-off.
	maxHandOffFiles = 20
	// handOffLineScan is how much of one line is examined for a path.
	handOffLineScan = 4096
	// handOffShrinkTries bounds the search for the end of a path with spaces.
	handOffShrinkTries = 64
)

// handOffFile is one file of the calling conversation that goes to a task.
type handOffFile struct {
	rel   string   // path inside the conversation's directory
	named []string // the texts that named it, as written
	size  int64
	to    string // absolute path of the copy, "" until copied
}

// handOffPlan is what one tool call hands to a task.
type handOffPlan struct {
	root    string // the calling conversation's directory, "" without one
	session string // its directory name, conv-<id>
	parent  string // <data dir>/sessions
	files   []*handOffFile
	refused []string
	total   int64
}

// newHandOffPlan starts a plan for the conversation the tool call runs in.
func (s *Server) newHandOffPlan(ctx context.Context) *handOffPlan {
	p := &handOffPlan{parent: filepath.Join(s.m.dir, "sessions")}
	if convID := intercept.ConvIDFromContext(ctx); convID > 0 {
		p.session = s.convBusyKey(convID)
		p.root = filepath.Join(p.parent, p.session)
	}
	return p
}

func (p *handOffPlan) refuse(what, why string) {
	entry := what + ": " + why
	for _, r := range p.refused {
		if r == entry {
			return
		}
	}
	p.refused = append(p.refused, entry)
}

// pathByte reports whether c can be part of the path component before a match:
// a match that continues a longer path is not a chat path.
func pathByte(c byte) bool {
	return c == '/' || c == '.' || c == '_' || c == '-' || c >= 0x80 ||
		(c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

// scan finds the chat-file paths in text and adds them to the plan. A path may
// contain spaces: from each "<data dir>/sessions/" on, the longest text on the
// line that names a file is the path.
func (p *handOffPlan) scan(text string) {
	prefix := p.parent + string(filepath.Separator)
	for off := 0; off < len(text); {
		i := strings.Index(text[off:], prefix)
		if i < 0 {
			return
		}
		i += off
		off = i + len(prefix)
		if i > 0 && pathByte(text[i-1]) {
			continue
		}
		line := text[i:]
		if nl := strings.IndexAny(line, "\r\n"); nl >= 0 {
			line = line[:nl]
		}
		if len(line) > handOffLineScan {
			line = line[:handOffLineScan]
		}
		if n := p.match(line, len(prefix)); n > 0 {
			off = i + n
		}
	}
}

// match takes the chat path line starts with and returns how much of line it is,
// 0 when line names no file of the calling conversation.
func (p *handOffPlan) match(line string, prefixLen int) int {
	session, _, ok := strings.Cut(line[prefixLen:], string(filepath.Separator))
	if !ok {
		return 0
	}
	token := line
	if sp := strings.IndexAny(token, " \t"); sp >= 0 {
		token = token[:sp]
	}
	if p.root == "" {
		p.refuse(token, "files of a chat can only be handed over by the agent of that chat")
		return 0
	}
	if session != p.session {
		p.refuse(token, "it belongs to another conversation")
		return 0
	}
	floor := prefixLen + len(session) + 1
	cand := strings.TrimRight(line, " \t")
	var lastErr error
	for try := 0; try < handOffShrinkTries && len(cand) > floor; try++ {
		for _, c := range []string{cand, strings.TrimRight(cand, " \t\"'`)]}>,;:.!?")} {
			if len(c) <= floor {
				continue
			}
			err := p.add(c[len(p.root)+1:], c)
			if err == nil {
				return len(c)
			}
			if lastErr == nil || !errors.Is(err, fs.ErrNotExist) {
				lastErr = err
			}
		}
		cut := strings.LastIndexAny(cand, " \t")
		if cut < 0 {
			break
		}
		cand = strings.TrimRight(cand[:cut], " \t")
	}
	why := "no such file in this conversation's directory"
	if lastErr != nil && !errors.Is(lastErr, fs.ErrNotExist) {
		why = lastErr.Error()
	}
	p.refuse(token, why)
	return 0
}

// attach adds a file the tool call names explicitly: an absolute path below the
// conversation's directory, a path relative to it, or the name of an upload.
func (p *handOffPlan) attach(name string) {
	name = strings.TrimSpace(name)
	if name == "" {
		return
	}
	if p.root == "" {
		p.refuse(name, "files of a chat can only be handed over by the agent of that chat")
		return
	}
	rels := []string{name, filepath.Join("uploads", name)}
	if filepath.IsAbs(name) {
		rest, ok := strings.CutPrefix(name, p.root+string(filepath.Separator))
		if !ok {
			p.refuse(name, "it is not a file of this conversation")
			return
		}
		rels = []string{rest}
	}
	var lastErr error
	for _, rel := range rels {
		err := p.add(rel, "")
		if err == nil {
			return
		}
		if lastErr == nil || !errors.Is(err, fs.ErrNotExist) {
			lastErr = err
		}
	}
	if errors.Is(lastErr, fs.ErrNotExist) {
		p.refuse(name, "no such file in this conversation's directory")
		return
	}
	p.refuse(name, lastErr.Error())
}

// add checks the file rel of the conversation's directory and puts it in the
// plan; named is the text that names it, "" for an explicit attachment.
func (p *handOffPlan) add(rel, named string) error {
	rel = filepath.Clean(rel)
	if !filepath.IsLocal(rel) {
		return errors.New("the path leaves this conversation's directory")
	}
	for _, f := range p.files {
		if f.rel == rel {
			if named != "" {
				f.named = appendUnique(f.named, named)
			}
			return nil
		}
	}
	root, err := os.OpenRoot(p.root)
	if err != nil {
		return err
	}
	defer root.Close()
	src, size, err := openHandOffSource(root, rel)
	if err != nil {
		return err
	}
	src.Close()
	if len(p.files) >= maxHandOffFiles {
		return fmt.Errorf("more than %d files in one hand-over", maxHandOffFiles)
	}
	if p.total+size > maxChatUpload {
		return errors.New("the files of one hand-over exceed 512 MiB")
	}
	p.total += size
	f := &handOffFile{rel: rel, size: size}
	if named != "" {
		f.named = []string{named}
	}
	p.files = append(p.files, f)
	return nil
}

func appendUnique(list []string, s string) []string {
	for _, have := range list {
		if have == s {
			return list
		}
	}
	return append(list, s)
}

// openHandOffSource opens the file rel below root for reading. root does not
// follow a path or a symlink out of its directory; what was opened must be a
// regular file with one name.
func openHandOffSource(root *os.Root, rel string) (*os.File, int64, error) {
	f, err := root.OpenFile(rel, handOffReadFlags, 0)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, 0, fs.ErrNotExist
		}
		return nil, 0, errors.New("it cannot be opened inside this conversation's directory")
	}
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, 0, err
	}
	switch {
	case info.IsDir():
		err = errors.New("it is a directory, hand over its files one by one")
	case !info.Mode().IsRegular():
		err = errors.New("it is not a regular file")
	case hardLinkCount(info) > 1:
		err = errors.New("it has another hard link")
	}
	if err != nil {
		f.Close()
		return nil, 0, err
	}
	return f, info.Size(), nil
}

// deliverHandOff copies the planned files into uploads/ of the main run
// directory of the task. A file that cannot be copied leaves the plan and is
// reported.
func (s *Server) deliverHandOff(p *handOffPlan, t *Task) {
	if len(p.files) == 0 {
		return
	}
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil {
		p.failAll(err)
		return
	}
	if !s.engine.beginTaskOperation(t.ID) {
		p.failAll(errors.New("the task is being deleted"))
		return
	}
	defer s.engine.decInflight(t.ID)
	p.copyInto(agent.EnsureRunDir(s.m.dir, taskID, 0))
}

// failAll reports every planned file as not copied.
func (p *handOffPlan) failAll(err error) {
	for _, f := range p.files {
		p.refuse(filepath.Join(p.root, f.rel), "copy failed: "+err.Error())
	}
	p.files = nil
}

// copyInto copies the planned files into uploads/ below the run directory
// runDir. Both directories are opened as roots: neither the source nor the copy
// can be reached through a path or symlink that leaves its directory.
func (p *handOffPlan) copyInto(runDir string) {
	src, err := os.OpenRoot(p.root)
	if err != nil {
		p.failAll(err)
		return
	}
	defer src.Close()
	dst, err := os.OpenRoot(runDir)
	if err != nil {
		p.failAll(err)
		return
	}
	defer dst.Close()
	if err := dst.Mkdir("uploads", 0o755); err != nil && !errors.Is(err, fs.ErrExist) {
		p.failAll(err)
		return
	}
	kept := p.files[:0]
	for _, f := range p.files {
		name, err := copyHandOff(src, dst, f)
		if err != nil {
			p.refuse(filepath.Join(p.root, f.rel), "copy failed: "+err.Error())
			continue
		}
		f.to = filepath.Join(runDir, "uploads", name)
		kept = append(kept, f)
	}
	p.files = kept
}

// copyHandOff copies one file to uploads/ below dst under a name that is free
// there and returns that name. The copy is created exclusively: an existing
// entry, also a symlink, is never written through.
func copyHandOff(src, dst *os.Root, f *handOffFile) (string, error) {
	in, size, err := openHandOffSource(src, f.rel)
	if err != nil {
		return "", err
	}
	defer in.Close()
	if size > f.size {
		// It grew since the plan; the plan's total holds what was checked.
		return "", errors.New("the file changed while it was handed over")
	}
	base := filepath.Base(f.rel)
	ext := filepath.Ext(base)
	stem := strings.TrimSuffix(base, ext)
	var out *os.File
	name := base
	for i := 1; ; i++ {
		out, err = dst.OpenFile(filepath.Join("uploads", name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o640)
		if err == nil {
			break
		}
		if !errors.Is(err, fs.ErrExist) || i > maxUploadNameTries {
			return "", err
		}
		name = fmt.Sprintf("%s-%d%s", stem, i, ext)
	}
	n, err := io.Copy(out, io.LimitReader(in, f.size+1))
	if err == nil && n > f.size {
		err = errors.New("the file changed while it was handed over")
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = dst.Remove(filepath.Join("uploads", name))
		return "", err
	}
	f.size = n
	return name, nil
}

// rewrite replaces the chat paths of the handed-over files in text with the
// paths of their copies.
func (p *handOffPlan) rewrite(text string) string {
	type pair struct{ from, to string }
	var pairs []pair
	for _, f := range p.files {
		for _, from := range f.named {
			pairs = append(pairs, pair{from, f.to})
		}
	}
	sort.SliceStable(pairs, func(i, j int) bool { return len(pairs[i].from) > len(pairs[j].from) })
	for _, pr := range pairs {
		text = strings.ReplaceAll(text, pr.from, pr.to)
	}
	return text
}

// manifest lists the handed-over files that no text names, for the end of the
// text the task receives.
func (p *handOffPlan) manifest() string {
	var b strings.Builder
	for _, f := range p.files {
		if len(f.named) > 0 {
			continue
		}
		if b.Len() == 0 {
			b.WriteString("\n\n[Files handed over from the operator's chat] (absolute paths; use Read/Bash to view them):")
		}
		fmt.Fprintf(&b, "\n- %s (%s)", f.to, humanBytes(f.size))
	}
	return b.String()
}

// note tells the calling agent what was handed over and what was not.
func (p *handOffPlan) note(taskID string) string {
	var b strings.Builder
	if len(p.files) > 0 {
		fmt.Fprintf(&b, "files handed over to task %s (it reads them under the new path; the chat path is not readable for a task):", taskID)
		for _, f := range p.files {
			fmt.Fprintf(&b, "\n- %s -> %s (%s)", filepath.Join(p.root, f.rel), f.to, humanBytes(f.size))
		}
	}
	if len(p.refused) > 0 {
		if b.Len() > 0 {
			b.WriteString("\n")
		}
		b.WriteString("NOT handed over (the task cannot read these paths):")
		for _, r := range p.refused {
			b.WriteString("\n- " + r)
		}
	}
	return b.String()
}

// handOffInJSON hands the chat files named in the string values of a tool input
// to the task and returns the input with their paths rewritten, plus the note
// for the calling agent ("" when the input names no chat file).
func (s *Server) handOffInJSON(ctx context.Context, t *Task, in json.RawMessage) (json.RawMessage, string) {
	prefix := filepath.Join(s.m.dir, "sessions") + string(filepath.Separator)
	if !bytes.Contains(in, []byte("sessions")) {
		return in, ""
	}
	dec := json.NewDecoder(bytes.NewReader(in))
	dec.UseNumber()
	var doc any
	if err := dec.Decode(&doc); err != nil {
		return in, ""
	}
	p := s.newHandOffPlan(ctx)
	walkJSONStrings(doc, func(v string) string {
		if strings.Contains(v, prefix) {
			p.scan(v)
		}
		return v
	})
	if len(p.files) == 0 && len(p.refused) == 0 {
		return in, ""
	}
	s.deliverHandOff(p, t)
	if len(p.files) > 0 {
		doc = walkJSONStrings(doc, p.rewrite)
		if out, err := json.Marshal(doc); err == nil {
			in = out
		} else {
			log.Printf("[handoff] task %s: rewritten input not encoded: %v", t.ID, err)
		}
	}
	return in, p.note(t.ID)
}

// walkJSONStrings replaces every string value of a decoded JSON document (not
// its object keys) by fn of it.
func walkJSONStrings(doc any, fn func(string) string) any {
	switch v := doc.(type) {
	case string:
		return fn(v)
	case []any:
		for i := range v {
			v[i] = walkJSONStrings(v[i], fn)
		}
	case map[string]any:
		for k := range v {
			v[k] = walkJSONStrings(v[k], fn)
		}
	}
	return doc
}

// withHandOffNote adds the hand-over note to a tool result.
func withHandOffNote(res actool.Result, note string) actool.Result {
	if note != "" {
		res.Content = append(res.Content, llm.TextBlock(note))
	}
	return res
}

// delegateToTaskWithHandOff is delegateToTask for a tool whose input carries
// text for the task: chat files that text names are handed to the task first.
func (s *Server) delegateToTaskWithHandOff(ctx context.Context, in json.RawMessage, pick func(*agent.ToolSet) actool.CoreTool) (actool.Result, error) {
	var head struct {
		TaskID string `json:"task_id"`
	}
	_ = json.Unmarshal(in, &head)
	t, ok := s.m.Task(strings.TrimSpace(head.TaskID))
	if !ok {
		return s.delegateToTask(ctx, in, pick)
	}
	in, note := s.handOffInJSON(ctx, t, in)
	res, err := s.delegateToTask(ctx, in, pick)
	return withHandOffNote(res, note), err
}
