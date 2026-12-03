package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

const (
	// maxChatUpload caps the combined file data in one attachment upload.
	maxChatUpload = 512 << 20 // 512 MiB
	// Allow multipart headers and boundaries in addition to the file data.
	chatUploadMultipartOverhead = 1 << 20 // 1 MiB
	chatUploadLimitMessage      = "files exceed the 512 MiB upload limit"
	// maxUploadNameTries bounds the name-1, name-2, … search. A Stat error that
	// is not "not exist" (a component the filesystem rejects) must stop the
	// search instead of spinning.
	maxUploadNameTries = 10000
)

// safeChatID guards the {id} path segment against traversal — task ids are numeric,
// session ids are alnum/_/- ; anything with "/" or ".." is rejected.
var safeChatID = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// chatAttachment is one uploaded file as the frontend + agent see it. Path is relative
// to the chat's working dir (e.g. "uploads/report.txt"), which is the agent's CWD, so
// it can Read/Bash the file directly; Name/Size drive the UI card.
type chatAttachment struct {
	Name string `json:"name"`
	Path string `json:"path"`
	Size int64  `json:"size"`
	// Abs is the absolute on-disk path (m.dir is already absolute). For pre-task staging
	// (scope=staging) the frontend uses it to write the prompt into the description; task/session use composeAgentMessage, which builds the path in the backend.
	Abs string `json:"abs,omitempty"`
}

// chatUpload implements method-1 file support: it saves one or more files into a chat's
// working dir under uploads/, so the agent opens them with its existing Read/Bash tools
// and the sent message carries their paths. No LLM-layer change, no multimodal.
//
// POST /api/chat/upload?scope=task|session|staging&id=<id>, multipart field "file"
// (repeatable). Returns {attachments:[{name,path,size,abs}]}. Target dir mirrors the
// agent CWD layout (the run directory is created like the agent creates it):
//
//	scope=task    → <workDir>/tasks/<id>/main/uploads/   (the main agent's run directory)
//	scope=session → <workDir>/sessions/<id>/uploads/
//	scope=staging → <workDir>/drafts/<id>/uploads/   (pre-task staging: the task has no ID yet;
//	                files land here first and the frontend writes their abs paths into the task description)
func parseSessionConvID(id string) (int64, bool) {
	rest, ok := strings.CutPrefix(id, sessionScopePrefix)
	if !ok {
		return 0, false
	}
	n, ok := decimalID(rest)
	if !ok || n == 0 || n > math.MaxInt64 {
		return 0, false
	}
	convID := int64(n)
	if id != sessionScopePrefix+strconv.FormatInt(convID, 10) {
		return 0, false
	}
	return convID, true
}

func validUploadFilename(name string) bool {
	if name == "" || name == "." || name == ".." {
		return false
	}
	if strings.ContainsAny(name, `/\`) || strings.ContainsRune(name, '\x00') {
		return false
	}
	return filepath.Base(name) == name && filepath.Clean(name) == name
}

func (s *Server) resolveUploadDir(w http.ResponseWriter, r *http.Request, create bool) (dir string, cleanup func(), ok bool) {
	scope := r.URL.Query().Get("scope")
	id := r.URL.Query().Get("id")
	if scope != "task" && scope != "session" && scope != "staging" {
		writeErr(w, 400, "scope must be task / session / staging")
		return "", nil, false
	}
	if !safeChatID.MatchString(id) {
		writeErr(w, 400, "invalid id")
		return "", nil, false
	}
	switch scope {
	case "task":
		t := s.m.ResolveTask(id)
		if t == nil {
			writeErr(w, 404, "task not found")
			return "", nil, false
		}
		if s.engine != nil {
			if !s.engine.beginTaskOperation(t.ID) {
				writeErr(w, http.StatusConflict, "Task is being deleted; cannot upload attachments")
				return "", nil, false
			}
		}
		taskID, _ := strconv.ParseInt(t.ID, 10, 64)
		var base string
		if create {
			base = agent.EnsureRunDir(s.m.dir, taskID, 0)
		} else {
			base = filepath.Join(s.m.dir, "tasks", strconv.FormatInt(taskID, 10), "main")
		}
		var done func()
		if s.engine != nil {
			resolvedID := t.ID
			done = func() { s.engine.decInflight(resolvedID) }
		}
		return filepath.Join(base, "uploads"), done, true
	case "session":
		convID, valid := parseSessionConvID(id)
		if !valid {
			writeErr(w, 400, "invalid conversation id")
			return "", nil, false
		}
		if !s.beginConversationOperation(convID) {
			writeErr(w, http.StatusConflict, "Conversation is being deleted; cannot modify attachments")
			return "", nil, false
		}
		pg := s.pg(w)
		if pg == nil {
			s.endConversationOperation(convID)
			return "", nil, false
		}
		c, err := pg.GetConversation(convID)
		if err != nil {
			s.endConversationOperation(convID)
			writeErr(w, 500, err.Error())
			return "", nil, false
		}
		if c == nil {
			s.endConversationOperation(convID)
			writeErr(w, 404, "conversation not found")
			return "", nil, false
		}
		var base string
		if create {
			base = agent.EnsureSessionDir(s.m.dir, id)
		} else {
			base = filepath.Join(s.m.dir, "sessions", id)
		}
		return filepath.Join(base, "uploads"), func() { s.endConversationOperation(convID) }, true
	default: // staging
		if create {
			if err := closeDraftListing(filepath.Join(s.m.dir, "drafts")); err != nil {
				writeErr(w, 500, "failed to create directory: "+err.Error())
				return "", nil, false
			}
		}
		return filepath.Join(s.m.dir, "drafts", id, "uploads"), nil, true
	}
}

func refuseSymlinkPathComponents(baseDir, targetDir string) error {
	cleanBase := filepath.Clean(baseDir)
	cleanTarget := filepath.Clean(targetDir)
	rel, err := filepath.Rel(cleanBase, cleanTarget)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return fmt.Errorf("upload directory escapes data root")
	}
	cur := cleanBase
	for _, seg := range strings.Split(rel, string(filepath.Separator)) {
		if seg == "" || seg == "." {
			continue
		}
		cur = filepath.Join(cur, seg)
		fi, err := os.Lstat(cur)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing symlink in upload directory path")
		}
		if !fi.IsDir() {
			return fmt.Errorf("upload path component is not a directory")
		}
	}
	return nil
}

func saveUploadInRoot(root *os.Root, hdr *multipart.FileHeader, name string) error {
	src, err := hdr.Open()
	if err != nil {
		return err
	}
	defer src.Close()
	out, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(out, src)
	closeErr := out.Close()
	if copyErr != nil {
		_ = root.Remove(name)
		return copyErr
	}
	if closeErr != nil {
		_ = root.Remove(name)
		return closeErr
	}
	return nil
}

func removeIfEmptyDir(dir string) {
	entries, err := os.ReadDir(dir)
	if err == nil && len(entries) == 0 {
		_ = os.Remove(dir)
	}
}

func (s *Server) chatUpload(w http.ResponseWriter, r *http.Request) {
	dir, cleanup, ok := s.resolveUploadDir(w, r, true)
	if !ok {
		return
	}
	if cleanup != nil {
		defer cleanup()
	}
	if err := refuseSymlinkPathComponents(s.m.dir, dir); err != nil {
		writeErr(w, 400, "invalid upload directory: "+err.Error())
		return
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		writeErr(w, 500, "failed to create directory: "+err.Error())
		return
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		writeErr(w, 500, "failed to open upload directory: "+err.Error())
		return
	}
	defer root.Close()
	r.Body = http.MaxBytesReader(w, r.Body, maxChatUpload+chatUploadMultipartOverhead)
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		var sizeErr *http.MaxBytesError
		if errors.As(err, &sizeErr) {
			writeErr(w, http.StatusRequestEntityTooLarge, chatUploadLimitMessage)
			return
		}
		writeErr(w, 400, "failed to parse the upload: "+err.Error())
		return
	}
	defer r.MultipartForm.RemoveAll()
	files := r.MultipartForm.File["file"]
	if len(files) == 0 {
		writeErr(w, 400, "missing upload file (form field file)")
		return
	}
	var totalSize int64
	for _, hdr := range files {
		totalSize += hdr.Size
	}
	if totalSize > maxChatUpload {
		writeErr(w, http.StatusRequestEntityTooLarge, chatUploadLimitMessage)
		return
	}
	out := make([]chatAttachment, 0, len(files))
	created := make([]string, 0, len(files))
	rollbackCreated := func() {
		for _, base := range created {
			_ = root.Remove(base)
		}
	}
	for _, hdr := range files {
		name := filepath.Base(hdr.Filename) // strip any path component
		if !validUploadFilename(name) {
			continue
		}
		dest, err := uniqueUploadPath(dir, name)
		if err != nil {
			rollbackCreated()
			writeErr(w, 500, "Save failed: "+err.Error())
			return
		}
		base := filepath.Base(dest)
		if err := saveUploadInRoot(root, hdr, base); err != nil {
			rollbackCreated()
			writeErr(w, 500, "Save failed: "+err.Error())
			return
		}
		created = append(created, base)
		out = append(out, chatAttachment{Name: base, Path: "uploads/" + base, Size: hdr.Size, Abs: dest})
	}
	if len(out) == 0 {
		writeErr(w, 400, "missing valid upload file")
		return
	}
	writeJSON(w, 200, map[string]any{"attachments": out})
}

// DELETE /api/chat/upload?scope=task|session|staging&id=<id>&name=<filename>
// deletes a previously uploaded attachment inside that scope's uploads directory.
func (s *Server) chatUploadDelete(w http.ResponseWriter, r *http.Request) {
	scope := r.URL.Query().Get("scope")
	dir, cleanup, ok := s.resolveUploadDir(w, r, false)
	if !ok {
		return
	}
	if cleanup != nil {
		defer cleanup()
	}
	name := r.URL.Query().Get("name")
	if !validUploadFilename(name) {
		writeErr(w, 400, "invalid file name")
		return
	}
	if err := refuseSymlinkPathComponents(s.m.dir, dir); err != nil {
		writeErr(w, 400, "invalid upload directory: "+err.Error())
		return
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeErr(w, 404, "file not found")
			return
		}
		writeErr(w, 500, "failed to open upload directory: "+err.Error())
		return
	}
	info, err := root.Lstat(name)
	if err != nil {
		root.Close()
		if errors.Is(err, os.ErrNotExist) {
			writeErr(w, 404, "file not found")
			return
		}
		writeErr(w, 500, "failed to inspect file: "+err.Error())
		return
	}
	if info.IsDir() {
		root.Close()
		writeErr(w, 400, "cannot delete a directory")
		return
	}
	if info.Mode()&os.ModeSymlink != 0 {
		root.Close()
		writeErr(w, 400, "refusing to delete a symlink")
		return
	}
	if err := root.Remove(name); err != nil {
		root.Close()
		if errors.Is(err, os.ErrNotExist) {
			writeErr(w, 404, "file not found")
			return
		}
		writeErr(w, 500, "failed to delete file: "+err.Error())
		return
	}
	root.Close()
	removeIfEmptyDir(dir)
	if scope == "staging" {
		removeIfEmptyDir(filepath.Dir(dir))
	}
	writeJSON(w, 200, map[string]any{"deleted": name})
}

// closeDraftListing creates the folder that holds the upload drafts and leaves it
// enterable but not listable for everybody but the server. A staged file has no task
// yet: the agents of the task created from the draft read it by the path the
// description carries, so it stays readable by path. The draft ids are random, and
// without the listing an agent of another task cannot find a draft it was not given.
func closeDraftListing(dir string) error {
	if err := os.MkdirAll(dir, 0o711); err != nil {
		return err
	}
	return os.Chmod(dir, 0o711)
}

// uniqueUploadPath returns dir/name, or dir/name-1, dir/name-2… when it already exists,
// so re-uploading the same filename never clobbers a prior attachment.
func uniqueUploadPath(dir, name string) (string, error) {
	if dest, ok, err := uploadPathFree(filepath.Join(dir, name)); err != nil || ok {
		return dest, err
	}
	ext := filepath.Ext(name)
	stem := strings.TrimSuffix(name, ext)
	for i := 1; i <= maxUploadNameTries; i++ {
		cand := filepath.Join(dir, fmt.Sprintf("%s-%d%s", stem, i, ext))
		dest, ok, err := uploadPathFree(cand)
		if err != nil || ok {
			return dest, err
		}
	}
	return "", fmt.Errorf("no free name for upload %q", name)
}

// uploadPathFree reports whether path can be created. ok is false when a file
// or a symlink (including a dangling one) is already there. Any other Lstat
// error is returned so the caller stops.
func uploadPathFree(path string) (dest string, ok bool, err error) {
	_, err = os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return path, true, nil
	}
	if err != nil {
		return "", false, err
	}
	return "", false, nil
}

// composeAgentMessage appends an attachment manifest to the user's message so the agent
// knows which files were uploaded and where to Read them. baseDir is the agent's working
// dir (its CWD); we emit ABSOLUTE paths (baseDir + relative) so the agent can Read/Bash
// them unambiguously regardless of how it interprets relative paths.
func composeAgentMessage(msg string, atts []chatAttachment, baseDir string) string {
	if len(atts) == 0 {
		return msg
	}
	var b strings.Builder
	b.WriteString(msg)
	b.WriteString("\n\n[User-uploaded attachments] (absolute paths; use Read/Bash to view them):")
	for _, a := range atts {
		fmt.Fprintf(&b, "\n- %s (%s)", filepath.Join(baseDir, a.Path), humanBytes(a.Size))
	}
	return b.String()
}

// userActivityWithAttachments builds the persisted 'user' activity. With attachments,
// Detail holds JSON {text, attachments} so the transcript renders text + attachment
// cards; Summary stays the plain text (the list payload omits Detail, lazy-loaded).
func userActivityWithAttachments(worker, text string, atts []chatAttachment) db.Activity {
	a := db.Activity{Worker: worker, Kind: "user", Summary: text}
	if len(atts) > 0 {
		blob, _ := json.Marshal(map[string]any{"text": text, "attachments": atts})
		a.Detail = string(blob)
	}
	return a
}

func humanBytes(n int64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KB", float64(n)/(1<<10))
	default:
		return fmt.Sprintf("%d B", n)
	}
}

var draftPathPattern = regexp.MustCompile(`drafts[/\\]([A-Za-z0-9_-]+)[/\\]uploads[/\\]`)

// extractDraftIDs finds distinct valid staging draft IDs referenced inside texts.
func extractDraftIDs(texts ...string) []string {
	seen := map[string]struct{}{}
	var out []string
	for _, txt := range texts {
		for _, m := range draftPathPattern.FindAllStringSubmatch(txt, -1) {
			id := m[1]
			if !safeChatID.MatchString(id) {
				continue
			}
			if _, ok := seen[id]; ok {
				continue
			}
			seen[id] = struct{}{}
			out = append(out, id)
		}
	}
	return out
}

const staleDraftAge = 24 * time.Hour

// cleanupOrphanDrafts removes empty staging draft directories and stale drafts
// older than maxAge that are not referenced by any active task description/goal.
func (s *Server) cleanupOrphanDrafts(maxAge time.Duration) int {
	if s.m == nil || s.m.dir == "" {
		return 0
	}
	draftsRoot := filepath.Join(s.m.dir, "drafts")
	entries, err := os.ReadDir(draftsRoot)
	if err != nil {
		return 0
	}
	referenced := map[string]struct{}{}
	for _, t := range s.m.List() {
		for _, did := range extractDraftIDs(t.Description, t.Goal) {
			referenced[did] = struct{}{}
		}
	}
	removed := 0
	cutoff := time.Now().Add(-maxAge)
	for _, ent := range entries {
		name := ent.Name()
		if !ent.IsDir() || !safeChatID.MatchString(name) {
			continue
		}
		if _, keep := referenced[name]; keep {
			continue
		}
		draftDir := filepath.Join(draftsRoot, name)
		uploadsDir := filepath.Join(draftDir, "uploads")
		upEntries, upErr := os.ReadDir(uploadsDir)
		isEmpty := upErr != nil || len(upEntries) == 0
		if isEmpty {
			if os.RemoveAll(draftDir) == nil {
				removed++
			}
			continue
		}
		if info, err := ent.Info(); err == nil && info.ModTime().Before(cutoff) {
			if os.RemoveAll(draftDir) == nil {
				removed++
			}
		}
	}
	return removed
}

// cleanupOrphanConversationArtifacts removes leftover session directories for
// conversations that no longer exist in PostgreSQL and are not active/deleting.
func (s *Server) cleanupOrphanConversationArtifacts() int {
	if s.m == nil || s.m.dir == "" || s.m.pg == nil {
		return 0
	}
	sessionsDir := filepath.Join(s.m.dir, "sessions")
	entries, err := os.ReadDir(sessionsDir)
	if err != nil {
		return 0
	}
	removed := 0
	for _, ent := range entries {
		if !ent.IsDir() {
			continue
		}
		convID, ok := parseSessionConvID(ent.Name())
		if !ok {
			continue
		}
		busyKey := s.convBusyKey(convID)
		s.chatMu.Lock()
		active := s.chatBusy[busyKey] || s.chatDeleting[busyKey] || s.convInflight[convID] > 0
		s.chatMu.Unlock()
		if active {
			continue
		}
		c, err := s.m.pg.GetConversation(convID)
		if err != nil || c != nil {
			continue
		}
		s.removeConversationFiles(convID)
		removed++
	}
	return removed
}
