package server

import (
	"bytes"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// stageUpload posts one file to the staging scope of the draft id and returns where
// the server put it.
func stageUpload(t *testing.T, workDir, id, name, content string) string {
	t.Helper()
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	part, err := form.CreateFormFile("file", name)
	if err != nil {
		t.Fatal(err)
	}
	part.Write([]byte(content))
	form.Close()
	req := httptest.NewRequest(http.MethodPost, "/api/chat/upload?scope=staging&id="+id, &body)
	req.Header.Set("Content-Type", form.FormDataContentType())
	rec := httptest.NewRecorder()
	(&Server{m: &Manager{dir: workDir}}).chatUpload(rec, req)
	var reply struct {
		Attachments []chatAttachment `json:"attachments"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &reply); err != nil || rec.Code != 200 || len(reply.Attachments) != 1 {
		t.Fatalf("staging upload: status %d, %v: %s", rec.Code, err, rec.Body.String())
	}
	return reply.Attachments[0].Abs
}

// A staged upload has no task yet, so no execution scope can own it: it is read by
// the path the task description carries. The folder that holds all drafts can be
// entered but not listed by others than the server, so that path is the only way to
// a draft; the file and its own folders stay readable through it.
func TestStagedUploadsFolderCannotBeListedByOthers(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no unix permission bits")
	}
	workDir := t.TempDir()
	drafts := filepath.Join(workDir, "drafts")
	// A folder an earlier version left listable is put in order by the next upload.
	if err := os.Mkdir(drafts, 0o755); err != nil {
		t.Fatal(err)
	}
	abs := stageUpload(t, workDir, "0b9c4a52-draft", "notes.txt", "staged")
	if fi, err := os.Stat(drafts); err != nil || fi.Mode().Perm() != 0o711 {
		t.Fatalf("drafts folder: %v %v, want mode 0711", fi, err)
	}
	if want := filepath.Join(drafts, "0b9c4a52-draft", "uploads", "notes.txt"); abs != want {
		t.Fatalf("staged at %s, want %s", abs, want)
	}
	// Others get through the draft's own folders to the file.
	for path, bit := range map[string]os.FileMode{filepath.Dir(filepath.Dir(abs)): 0o001, filepath.Dir(abs): 0o001, abs: 0o004} {
		if fi, err := os.Stat(path); err != nil || fi.Mode().Perm()&bit == 0 {
			t.Errorf("%s: %v %v, want it open to others by path", path, fi, err)
		}
	}
	if got, err := os.ReadFile(abs); err != nil || string(got) != "staged" {
		t.Errorf("staged file: %q %v", got, err)
	}
}

func TestUniqueUploadPathSuffixesCollisions(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "note.txt"), []byte("a"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "note-1.txt"), []byte("b"), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := uniqueUploadPath(dir, "note.txt")
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(got) != "note-2.txt" {
		t.Fatalf("got %s", got)
	}
}

func TestUniqueUploadPathStopsOnUnstorableName(t *testing.T) {
	dir := t.TempDir()
	name := strings.Repeat("a", 300) + ".txt"
	if _, err := uniqueUploadPath(dir, name); err == nil {
		t.Fatal("an overlong file name must not be searched forever")
	}
}
