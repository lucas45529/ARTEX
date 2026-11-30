//go:build linux

package server

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// failNoNewPrivsEnv makes the executor shim of this test binary behave as if the
// prctl were refused. The shim is a separate process, so the hook travels in the
// environment of the script tool: a session env entry reaches the shim unchanged.
const failNoNewPrivsEnv = "ARTEX_TEST_FAIL_NNP"

func init() {
	if os.Getenv(failNoNewPrivsEnv) == "1" {
		setNoNewPrivsFn = func() error { return errors.New("prctl refused (test)") }
	}
}

func pythonOrFatal(t *testing.T) string {
	t.Helper()
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Fatalf("python3 is needed for the custom-tool path: %v", err)
	}
	return py
}

// A script custom tool runs through execPython, which starts the interpreter
// with the executor credential. It must also start with no_new_privs set, the way
// Bash, the shell and MCP servers do: without the flag a setuid-root binary in the
// image turns the executor back into root.
func TestExecPythonNoNewPrivsAsRoot(t *testing.T) {
	f := newExecRootFixture(t)
	py := pythonOrFatal(t)
	code := `import os
print("uid=%d gid=%d groups=%s" % (os.getuid(), os.getgid(), os.getgroups()))
for line in open("/proc/self/status"):
    if line.startswith("NoNewPrivs:"):
        print(line.rstrip("\n"))
`
	out, err := execPython(context.Background(), py, "probe", code, nil, f.work, nil, 30*time.Second, f.priv)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("probe output:\n%s", out)
	for _, want := range []string{
		// f.work is the run directory of task 1: its scope has the gid 20001.
		fmt.Sprintf("uid=%d gid=%d groups=[%d]\n", DefaultExecUID, 20001, 20001),
		"NoNewPrivs:\t1\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("want %q in the probe output:\n%s", want, out)
		}
	}
}

// copySetuidID copies the id binary to a root-owned 4755 file on the root file
// system (the tmpfs of the test container is mounted nosuid).
func copySetuidID(t *testing.T) string {
	t.Helper()
	src, err := exec.LookPath("id")
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp("/var/tmp", "artex-suid-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	in, err := os.Open(src)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	dst := filepath.Join(dir, "id-suid")
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o755)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(out, in); err != nil {
		t.Fatal(err)
	}
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(dst, 0, 0); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dst, 0o755|os.ModeSetuid); err != nil {
		t.Fatal(err)
	}
	return dst
}

// A root-owned setuid binary must not give the script root. The control starts the
// same binary as the executor without the flag and shows it does become root here,
// so the assertion for the script is not vacuous.
func TestExecPythonCannotUseSetuidRootAsRoot(t *testing.T) {
	f := newExecRootFixture(t)
	py := pythonOrFatal(t)
	suid := copySetuidID(t)

	ctl := exec.Command(suid, "-u")
	ctl.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: DefaultExecUID, Gid: DefaultExecGID, Groups: []uint32{DefaultExecGID}}}
	got, err := ctl.CombinedOutput()
	if err != nil {
		t.Fatalf("control run: %v\n%s", err, got)
	}
	if strings.TrimSpace(string(got)) != "0" {
		t.Skipf("the setuid control did not become root (euid %q): the file system is mounted nosuid", strings.TrimSpace(string(got)))
	}

	code := `import os, subprocess
print("uid=%d" % os.getuid())
r = subprocess.run([os.environ["SUID_ID"], "-u"], capture_output=True, text=True)
print("suid_euid=" + r.stdout.strip())
`
	out, err := execPython(context.Background(), py, "probe", code, nil, f.work, []string{"SUID_ID=" + suid}, 30*time.Second, f.priv)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("probe output:\n%s", out)
	for _, want := range []string{fmt.Sprintf("uid=%d\n", DefaultExecUID), fmt.Sprintf("suid_euid=%d\n", DefaultExecUID)} {
		if !strings.Contains(out, want) {
			t.Errorf("want %q in the probe output:\n%s", want, out)
		}
	}
}

// Going through the shim must not change what the script sees: exactly the
// allowlisted server environment, the session entries, TOOL_<NAME> for the scalar
// parameters, and the executor's HOME and cache. Nothing of the server's own
// secrets crosses.
func TestExecPythonEnvironmentUnchangedAsRoot(t *testing.T) {
	f := newExecRootFixture(t)
	py := pythonOrFatal(t)
	t.Setenv("ARTEX_ISOLATION_CANARY", "server-only")
	t.Setenv("OPENAI_API_KEY", "server-only")
	session := []string{"HTTP_PROXY=http://127.0.0.1:8899", "ARTEX_SESSION_MARK=kept"}
	params := map[string]any{"target": "example.com", "port": float64(8080)}

	code := `import json, os
print("ENV=" + json.dumps(dict(os.environ)))
`
	out, err := execPython(context.Background(), py, "probe", code, params, f.work, session, 30*time.Second, f.priv)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]string
	for _, line := range strings.Split(out, "\n") {
		if raw, ok := strings.CutPrefix(line, "ENV="); ok {
			if err := json.Unmarshal([]byte(raw), &got); err != nil {
				t.Fatalf("environment line: %v\n%s", err, out)
			}
		}
	}
	if got == nil {
		t.Fatalf("no environment line in the output:\n%s", out)
	}

	// The environment execPython builds, last entry wins as in exec.Cmd.
	want := map[string]string{}
	build := append(agentProcessEnv(f.priv), session...)
	build = append(build, "TOOL_TARGET=example.com", "TOOL_PORT=8080")
	// f.work is the run directory of task 1: the script has the home of that scope, and
	// the scope's gid and home for a shell it starts (the shim reads them).
	gid, home := f.task1Scope()
	build = append(build, homeEnvOf(home)...)
	build = append(build, envExecGID+"="+fmt.Sprint(gid), envExecHome+"="+home)
	for _, kv := range build {
		k, v, _ := strings.Cut(kv, "=")
		want[k] = v
	}
	for k, v := range want {
		if gv, ok := got[k]; !ok || gv != v {
			t.Errorf("%s = %q (present %v), want %q", k, gv, ok, v)
		}
	}
	for k, v := range got {
		if _, ok := want[k]; !ok && k != "LC_CTYPE" { // python adds LC_CTYPE itself in the C locale
			t.Errorf("unexpected %s=%q reached the script", k, v)
		}
	}
	for _, k := range []string{"ARTEX_ISOLATION_CANARY", "OPENAI_API_KEY", "ARTEX_SECRET_KEY", envExecKeep, failNoNewPrivsEnv} {
		if _, ok := got[k]; ok {
			t.Errorf("%s reached the script", k)
		}
	}
	if got["TOOL_TARGET"] != "example.com" || got["TOOL_PORT"] != "8080" {
		t.Errorf("TOOL_ parameters: %q %q", got["TOOL_TARGET"], got["TOOL_PORT"])
	}
	if got["ARTEX_SESSION_MARK"] != "kept" || got["HTTP_PROXY"] != "http://127.0.0.1:8899" {
		t.Errorf("session entries: %q %q", got["ARTEX_SESSION_MARK"], got["HTTP_PROXY"])
	}
}

// Fail closed: when the flag cannot be set, the script does not run at all, and the
// output says why. The shim reads the hook from the environment of the script tool
// (see init above), so this fails the prctl in the very process that must set it.
func TestExecPythonFailsClosedWithoutNoNewPrivsAsRoot(t *testing.T) {
	f := newExecRootFixture(t)
	py := pythonOrFatal(t)
	marker := filepath.Join(f.work, "ran")
	code := fmt.Sprintf(`open(%q, "w").close()
print("SCRIPT-RAN")
`, marker)
	out, err := execPython(context.Background(), py, "probe", code, nil, f.work, []string{failNoNewPrivsEnv + "=1"}, 30*time.Second, f.priv)
	if err != nil {
		t.Fatal(err) // either an error or an output that says it did not start
	}
	if strings.Contains(out, "SCRIPT-RAN") {
		t.Fatalf("the script ran without no_new_privs:\n%s", out)
	}
	if _, err := os.Lstat(marker); err == nil {
		t.Fatal("the script created its marker file without no_new_privs")
	}
	if !strings.Contains(out, "no_new_privs") {
		t.Errorf("the output does not name the failed step:\n%s", out)
	}
}

// The shared browser is built through the same path as a script tool: the server
// binary in drop mode in front of the browser, the executor credential and the
// executor's environment on the command. This is the command it would start.
func TestSharedBrowserCommandUsesDropShim(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	priv := ExecPrivilege{Enabled: true, UID: DefaultExecUID, GID: DefaultExecGID}
	t.Setenv(envExecHome, "/exec-home")
	cmd, err := sharedBrowserCommand("/usr/bin/chromium", []string{"--headless", "--user-data-dir=/p"}, priv)
	if err != nil {
		t.Fatal(err)
	}
	wantArgs := []string{self, execDropArg, "10001", "10001", "--", "/usr/bin/chromium", "--headless", "--user-data-dir=/p"}
	if cmd.Path != self || strings.Join(cmd.Args, "\x00") != strings.Join(wantArgs, "\x00") {
		t.Errorf("command = %q %q, want the drop shim %q", cmd.Path, cmd.Args, wantArgs)
	}
	cred := cmd.SysProcAttr.Credential
	if cmd.SysProcAttr == nil || cred == nil || cred.Uid != DefaultExecUID || cred.Gid != DefaultExecGID || len(cred.Groups) != 1 || cred.Groups[0] != DefaultExecGID {
		t.Errorf("credential = %+v, want the executor identity with no other group", cmd.SysProcAttr)
	}
	env := strings.Join(cmd.Env, "\n")
	for _, want := range []string{"HOME=/exec-home", "XDG_CACHE_HOME=/exec-home/.cache"} {
		if !strings.Contains(env, want) {
			t.Errorf("environment lacks %s", want)
		}
	}

	// Without the privilege drop the browser starts directly, as before.
	plain, err := sharedBrowserCommand("/usr/bin/chromium", []string{"--headless"}, ExecPrivilege{})
	if err != nil {
		t.Fatal(err)
	}
	if plain.Path != "/usr/bin/chromium" || len(plain.Args) != 2 || plain.SysProcAttr != nil {
		t.Errorf("command without the drop = %q %q %+v", plain.Path, plain.Args, plain.SysProcAttr)
	}
}

// The shim execs the browser: the PID that exec.Cmd holds belongs to the real
// program, which has no_new_privs and the executor identity, the stderr pipe carries
// its output, and Kill and Wait act on it. A stand-in script plays Chromium.
func TestSharedBrowserCommandProcessHandlingAsRoot(t *testing.T) {
	f := newExecRootFixture(t)
	script := filepath.Join(f.tmp, "fake-chromium")
	body := "#!/bin/sh\necho \"args=$*\" >&2\ngrep NoNewPrivs /proc/$$/status >&2\nexec sleep 300\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd, err := sharedBrowserCommand(script, []string{"--headless", "--x=1"}, f.priv)
	if err != nil {
		t.Fatal(err)
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	killed := false
	t.Cleanup(func() {
		if !killed {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	})
	// The program stays up with the pipe open, so read the two lines it prints.
	var text string
	lines := bufio.NewScanner(stderr)
	for i := 0; i < 2 && lines.Scan(); i++ {
		text += lines.Text() + "\n"
	}
	if !strings.Contains(text, "args=--headless --x=1") || !strings.Contains(text, "NoNewPrivs:\t1") {
		t.Errorf("stderr of the browser = %q, want its args and NoNewPrivs 1", text)
	}
	status, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", cmd.Process.Pid))
	if err != nil {
		t.Fatal(err)
	}
	// The script prints its lines, then execs sleep: wait for the exec to show.
	var cmdline []byte
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		cmdline, _ = os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", cmd.Process.Pid))
		if strings.Contains(string(cmdline), "sleep") {
			break
		}
	}
	if !strings.Contains(string(cmdline), "sleep") {
		t.Errorf("the PID runs %q, want the program the browser script execs", cmdline)
	}
	for _, want := range []string{"NoNewPrivs:\t1", fmt.Sprintf("Uid:\t%d\t%d\t%d\t%d", DefaultExecUID, DefaultExecUID, DefaultExecUID, DefaultExecUID)} {
		if !strings.Contains(string(status), want) {
			t.Errorf("/proc/%d/status lacks %q:\n%s", cmd.Process.Pid, want, status)
		}
	}
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	killed = true
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		var ee *exec.ExitError
		if !errors.As(err, &ee) {
			t.Errorf("Wait = %v, want the exit error of a killed process", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Wait did not return after Kill")
	}
}
