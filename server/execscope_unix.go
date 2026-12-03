//go:build unix

package server

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"

	"github.com/Autumn-27/artex/agent"
)

// The per-scope state under the data directory: exec-scope/<gid>/ is root:<gid> 0750
// and holds the scope's home (what its HOME points at) and the directory its script
// tools are written to. exec-scope itself is root:root 0755, so a scope cannot create,
// rename or remove any of it.
const (
	execScopeDir     = "exec-scope"
	execScopeHomeDir = "home"
	execScopeTools   = "scripts"
)

// scopeGIDOf is the group the directories of path carry: the gid of the scope path
// lies in, or the configured executor gid for a path in no scope. It fails for a path
// that is under tasks/ or sessions/ but names no task or session.
func (p ExecPrivilege) scopeGIDOf(path string) (int, error) {
	gid, scoped, err := execScopeOfPath(p.DataDir, path, p.GID)
	if err != nil {
		return 0, err
	}
	if !scoped {
		return int(p.GID), nil
	}
	return int(gid), nil
}

// forDir returns the privilege for agent processes whose working directory is dir:
// the one in p when dir lies in no scope (the console, a connection test), otherwise
// a copy that has the gid of dir's scope, the home of the scope and its script
// directory. The scope's directories are created when they are missing. It fails
// when dir is under tasks/ or sessions/ and names no task or session: the caller does
// not start the process.
func (p ExecPrivilege) forDir(dir string) (ExecPrivilege, error) {
	if !p.Enabled || p.DataDir == "" || dir == "" {
		return p, nil
	}
	gid, scoped, err := execScopeOfPath(p.DataDir, dir, p.GID)
	if err != nil {
		return ExecPrivilege{}, err
	}
	if !scoped {
		return p, nil
	}
	return p.inScope(gid)
}

// forRun is forDir for the run ri describes, found by its task or session instead of
// by its directory: the MCP servers a run starts have no working directory to look at.
func (p ExecPrivilege) forRun(ri agent.RunInfo) (ExecPrivilege, error) {
	if !p.Enabled || p.DataDir == "" {
		return p, nil
	}
	gid, scoped, err := execScopeOfRun(ri, p.GID)
	if err != nil {
		return ExecPrivilege{}, err
	}
	if !scoped {
		return p, nil
	}
	return p.inScope(gid)
}

// inScope is p as the scope with the group gid: that gid, its home, its script
// directory.
func (p ExecPrivilege) inScope(gid uint32) (ExecPrivilege, error) {
	home, scripts, err := ensureScopeDirs(p.DataDir, gid)
	if err != nil {
		return ExecPrivilege{}, fmt.Errorf("directories of execution scope %d: %w", gid, err)
	}
	p.GID, p.Home, p.ScriptDir = gid, home, scripts
	return p, nil
}

// ensureScopeDirs creates, or puts back in order, the directories of the scope gid and
// returns its home and script directory. Each is checked first and left alone when it
// is as it should be: this runs for every tool call of a run.
func ensureScopeDirs(dataDir string, gid uint32) (home, scripts string, err error) {
	root := filepath.Join(dataDir, execScopeDir)
	dir := filepath.Join(root, execIDString(gid))
	home = filepath.Join(dir, execScopeHomeDir)
	scripts = filepath.Join(dir, execScopeTools)
	for _, d := range []struct {
		path string
		gid  int
		mode os.FileMode
	}{
		{root, 0, 0o755},
		{dir, int(gid), 0o750},
		{home, int(gid), runDirMode},
		{scripts, int(gid), 0o750},
	} {
		if err := ensureDirOwned(d.path, d.gid, d.mode); err != nil {
			return "", "", err
		}
	}
	return home, scripts, nil
}

// ensureDirOwned makes path a directory that root owns with the group gid and mode,
// changing nothing when it already is one.
func ensureDirOwned(path string, gid int, mode os.FileMode) error {
	if fi, err := os.Lstat(path); err == nil && fi.IsDir() {
		st, ok := fi.Sys().(*syscall.Stat_t)
		if ok && st.Uid == 0 && int(st.Gid) == gid && fi.Mode()&(os.ModePerm|os.ModeSetgid|os.ModeSticky) == mode {
			return nil
		}
	}
	if err := os.Mkdir(path, mode.Perm()); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	return setDirOwner(path, gid, mode)
}

// dropTaskScope removes the directories of the scope of the deleted task id: its home
// and the scripts of its tools (ensureScopeDirs). They stay while a task that has this
// scope still has files: the task itself when it was deleted without its files, or,
// past 40000 tasks, another one with the same gid.
func (p ExecPrivilege) dropTaskScope(taskID string) error {
	if !p.Enabled || p.DataDir == "" {
		return nil
	}
	gid, err := scopeGIDFor("tasks", taskID, p.GID)
	if err != nil {
		return err
	}
	for _, parent := range []string{filepath.Join(p.DataDir, "tasks"), filepath.Dir(agent.TaskSpillDir(p.DataDir, taskID))} {
		entries, err := os.ReadDir(parent)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		for _, e := range entries {
			if other, err := scopeGIDFor("tasks", e.Name(), p.GID); err == nil && other == gid {
				return nil
			}
		}
	}
	return os.RemoveAll(filepath.Join(p.DataDir, execScopeDir, execIDString(gid)))
}

// runScopeEnv is the environment entries that put the Bash tool of the run working in
// dir into its scope: the shim reads the gid and the home from them, and the mark that
// this is the environment of a run (envExecRun). A directory in no scope gets none,
// and its shell keeps the configured executor identity. When the scope cannot be
// determined the entries mark the run as denied, and the shim refuses to start
// anything for it.
func (p ExecPrivilege) runScopeEnv(dir string) []string {
	if !p.Enabled {
		return nil
	}
	sp, err := p.forDir(dir)
	if err != nil {
		return []string{envExecDeny + "=" + err.Error()}
	}
	if sp.Home == "" {
		if isPrivateMode() {
			return append([]string(nil), privateShellHygieneEnvVars...)
		}
		return nil
	}
	out := []string{envExecGID + "=" + execIDString(sp.GID), envExecHome + "=" + sp.Home, envExecRun + "=1"}
	if isPrivateMode() {
		out = append(out, privateShellHygieneEnvVars...)
	}
	return out
}

// withScopeEnv adds the scope of p to the environment entries of an MCP stdio server:
// the home, which the drop shim reads, and the gid, so that a shell the server starts
// passes through its own shim as the identity it has and not as the shared one. env is
// not changed; a privilege that is no scope gets it back as it is.
func withScopeEnv(p ExecPrivilege, env map[string]string) map[string]string {
	if p.Home == "" {
		return env
	}
	out := make(map[string]string, len(env)+2)
	for k, v := range env {
		out[k] = v
	}
	out[envExecHome] = p.Home
	out[envExecGID] = execIDString(p.GID)
	return out
}

// fileToolIdentityFor is the identity of the file tools for a run working in dir: the
// scope's. It is nil for a directory in no scope, and an error when the scope cannot be
// determined.
func (p ExecPrivilege) fileToolIdentityFor(dir string) (*agent.FileToolIdentity, error) {
	sp, err := p.forDir(dir)
	if err != nil {
		return nil, err
	}
	if sp.Home == "" {
		return nil, nil
	}
	return &agent.FileToolIdentity{UID: sp.UID, GID: sp.GID}, nil
}
