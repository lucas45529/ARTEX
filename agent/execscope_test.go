package agent

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/guard"
)

// The execution scope of a run reaches the Bash tool through its BashEnv, and the
// file tools through the identity resolver (see execscope.go and
// filetools_identity.go). The server sets both hooks; these tests use stand-ins.

func TestScopedBashEnv(t *testing.T) {
	env := []string{"HTTP_PROXY=http://127.0.0.1:9", "ARTEX_EXEC_GID=10001", "KEEP=1"}
	t.Cleanup(func() { SetRunScope(nil) })

	// Without a hook the environment is returned as it is.
	SetRunScope(nil)
	if got := scopedBashEnv(env, "/run/a"); !reflect.DeepEqual(got, env) {
		t.Errorf("no hook: %v, want %v", got, env)
	}

	// A hook that names no scope for the directory changes nothing.
	SetRunScope(func(string) []string { return nil })
	if got := scopedBashEnv(env, "/run/a"); !reflect.DeepEqual(got, env) {
		t.Errorf("hook without a scope: %v, want %v", got, env)
	}

	// A scope is asked for by the run directory, replaces an entry of the same name
	// (the run cannot choose its scope) and keeps the rest in order.
	var asked []string
	SetRunScope(func(dir string) []string {
		asked = append(asked, dir)
		return []string{"ARTEX_EXEC_GID=20001", "ARTEX_EXEC_HOME=/data/exec-scope/20001/home"}
	})
	want := []string{"HTTP_PROXY=http://127.0.0.1:9", "KEEP=1", "ARTEX_EXEC_GID=20001", "ARTEX_EXEC_HOME=/data/exec-scope/20001/home"}
	if got := scopedBashEnv(env, "/run/a"); !reflect.DeepEqual(got, want) {
		t.Errorf("scoped: %v, want %v", got, want)
	}
	if !reflect.DeepEqual(asked, []string{"/run/a"}) {
		t.Errorf("the hook was asked for %v, want the run directory once", asked)
	}
	// The caller's slice is not changed, and nil is a valid environment.
	if env[1] != "ARTEX_EXEC_GID=10001" {
		t.Errorf("the input environment changed: %v", env)
	}
	if got := scopedBashEnv(nil, "/run/b"); len(got) != 2 {
		t.Errorf("scoped nil environment: %v, want the two scope entries", got)
	}

	// A denial is an entry like any other: the shim reads it.
	SetRunScope(func(string) []string { return []string{"ARTEX_EXEC_DENY=no scope"} })
	if got := scopedBashEnv(env, "/run/c"); got[len(got)-1] != "ARTEX_EXEC_DENY=no scope" {
		t.Errorf("denial entry missing: %v", got)
	}
}

func TestRunAsFileToolIdentityIn(t *testing.T) {
	t.Cleanup(func() {
		SetFileToolIdentityFor(nil)
		SetFileToolIdentity(nil)
	})

	// No hook: fn runs directly, as RunAsFileToolIdentity does.
	ran := 0
	if err := RunAsFileToolIdentityIn("/run/a", func() { ran++ }); err != nil || ran != 1 {
		t.Fatalf("no hook: err %v, ran %d, want it run once", err, ran)
	}

	// A hook that has no identity for the directory (nil, nil): fn runs once, and the
	// hook was asked for that directory.
	var asked []string
	SetFileToolIdentityFor(func(dir string) (*FileToolIdentity, error) {
		asked = append(asked, dir)
		return nil, nil
	})
	ran = 0
	if err := RunAsFileToolIdentityIn("/run/b", func() { ran++ }); err != nil || ran != 1 {
		t.Fatalf("no identity: err %v, ran %d, want it run once", err, ran)
	}
	if !reflect.DeepEqual(asked, []string{"/run/b"}) {
		t.Errorf("the hook was asked for %v, want the directory once", asked)
	}

	// A scope that cannot be determined: the error comes back and fn does not run,
	// not even with the shared identity.
	denied := errors.New("no scope")
	SetFileToolIdentityFor(func(string) (*FileToolIdentity, error) { return nil, denied })
	SetFileToolIdentity(&FileToolIdentity{UID: 10001, GID: 10001})
	ran = 0
	if err := RunAsFileToolIdentityIn("/run/c", func() { ran++ }); !errors.Is(err, denied) || ran != 0 {
		t.Errorf("scope error: err %v, ran %d, want the error and no run", err, ran)
	}

	// With an identity the call goes through runWithFileIdentity: fn runs, or the
	// platform refuses and fn does not. It never runs without the identity.
	SetFileToolIdentityFor(func(string) (*FileToolIdentity, error) {
		return &FileToolIdentity{UID: 1, GID: 2}, nil
	})
	SetFileToolIdentity(nil)
	ran = 0
	err := RunAsFileToolIdentityIn("/run/d", func() { ran++ })
	if (err == nil) != (ran == 1) {
		t.Errorf("identity: err %v, ran %d, want fn to run exactly when there is no error", err, ran)
	}
}

// The chat agent gives its Bash tool the scope of the session: the hook is asked for
// the work directory of the session, and the shell sees the entry it names. No
// database.
func TestChatBashEnvCarriesTheSessionScope(t *testing.T) {
	work := t.TempDir()
	var asked []string
	SetRunScope(func(dir string) []string {
		asked = append(asked, dir)
		return []string{"ARTEX_TEST_SCOPE=scope-of-" + filepath.Base(dir)}
	})
	t.Cleanup(func() { SetRunScope(nil) })

	chat := NewChatAgent(toolCallThenStop("Bash", `{"command":"printenv ARTEX_TEST_SCOPE > seen.txt"}`), "test-model", work, nil, 0)
	chat.SetGuard(guard.New())
	if _, err := chat.Chat(t.Context(), "assistant", "conv-scope-1", "run it", 3, 0, false, nil); err != nil {
		t.Fatal(err)
	}
	session := filepath.Join(work, "sessions", "conv-scope-1")
	if len(asked) == 0 {
		t.Fatal("the scope hook was not asked")
	}
	for _, dir := range asked {
		if dir != session {
			t.Errorf("the hook was asked for %q, want the work directory of the session %q", dir, session)
		}
	}
	got, err := os.ReadFile(filepath.Join(session, "seen.txt"))
	if err != nil {
		t.Fatalf("the shell wrote nothing: %v", err)
	}
	if want := "scope-of-conv-scope-1"; strings.TrimSpace(string(got)) != want {
		t.Errorf("the shell saw ARTEX_TEST_SCOPE=%q, want %q", got, want)
	}
}
